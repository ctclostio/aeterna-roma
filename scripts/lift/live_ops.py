"""Atomic forms of LOCK-prefixed instructions / XCHG with memory, and the inline leaves.

The trial tier (ops/arith.py, ops/logic.py, ops/move.py) stays untouched because its file hashes key the verified
ledger (`scripts/test_lift_ledger.py`): `atomic()` swaps wrapped/extra handlers into `ops.REGISTRY` while the live
build lifts in process.

The C helpers are `live_lock_*` in port/lifted_live/live_rt.c. VEX-encoded and x87 environment instructions keep the
trial tier's forms (ops/thunks.py), which the ledger and selftest_e2e.py verify.
"""
from __future__ import annotations

import contextlib

import capstone

import ops
from image import IMAGE_BASE, load_image
from ops.arith import ACC
from ops.base import GPR, OP_IMM, OP_MEM, OP_REG, XMM, Unsupported, ea, rd, reg_rd, reg_wr, sz
from ops.thunks import lift_thunk

PREFIXES = frozenset({0xF0, 0xF2, 0xF3, 0x2E, 0x36, 0x3E, 0x26, 0x64, 0x65, 0x66, 0x67})


def _xadd(e, i):
    dst, src = i.ops
    e.decl(f"uint32_t a = live_lock_xadd{sz(dst.size)}(c, {ea(i, dst)}, {reg_rd(src.reg)});")
    e.line(reg_wr(src.reg, "a"))


def _unary(name):
    def handler(e, i):
        dst = i.ops[0]
        e.line(f"live_lock_{name}{sz(dst.size)}(c, {ea(i, dst)});")
    return handler


def _logic(name):
    def handler(e, i):
        dst, src = i.ops
        e.line(f"live_lock_{name}{sz(dst.size)}(c, {ea(i, dst)}, {rd(i, src, dst.size)});")
    return handler


def _cmpxchg(e, i):
    dst, src = i.ops
    if dst.size not in ACC:
        raise Unsupported("cmpxchg size")
    acc = ACC[dst.size]
    e.decl(f"uint32_t d = live_lock_cmpxchg{sz(dst.size)}(c, {ea(i, dst)}, {reg_rd(acc)}, {reg_rd(src.reg)});")
    e.line(f"if (!c->zf) {{ {reg_wr(acc, 'd')} }}")


def _xchg(e, i):
    mem, reg = i.ops
    if mem.type == OP_REG:
        mem, reg = reg, mem
    e.decl(f"uint32_t x = live_lock_xchg{sz(mem.size)}(c, {ea(i, mem)}, {reg_rd(reg.reg)});")
    e.line(reg_wr(reg.reg, "x"))


def _inline_1011fe30(e, i):
    # 0x1011fe30: mov eax, [esp+4]; mov eax, [eax]; mov [ecx], eax; mov eax, ecx; ret 4
    e.decl("uint32_t _arg = lift_pop32(c);")
    e.decl("uint32_t _val = lift_r32(c, _arg);")
    e.line("lift_w32(c, c->r[LM_ECX], _val);")
    e.line("c->r[LM_EAX] = c->r[LM_ECX];")


def _inline_101206e0(e, i):
    # 0x101206e0: mov eax, [ecx]; cmp eax, [esp+4]; sete al; ret 4
    e.decl("uint32_t _rhs = lift_pop32(c);")
    e.decl("uint32_t _lhs = lift_r32(c, c->r[LM_ECX]);")
    e.line("(void)lift_sub32(c, _lhs, _rhs);")
    e.line("c->r[LM_EAX] = (_lhs & ~0xffu) | (uint32_t)c->zf;")


def _inline_10101a40(e, i):
    # 0x10101a40: mov eax, [ecx + 8]; ret
    e.line("c->r[LM_EAX] = lift_r32(c, c->r[LM_ECX] + 8u);")


def _inline_101028f0(e, i):
    # 0x101028f0: mov eax, [ecx]; ret
    e.line("c->r[LM_EAX] = lift_r32(c, c->r[LM_ECX]);")


INLINE_LEAFS = {
    0x1011FE30: _inline_1011fe30,
    0x101206E0: _inline_101206e0,
    0x10101A40: _inline_10101a40,
    0x101028F0: _inline_101028f0,
}
FORCE_RELIFT = frozenset({0x112DDEE0})
# Functions (inventory functions or rows of port/lifted_live/extra_functions.tsv) whose row of the live function table
# is hand-written C: live_native_<entry> in port/native/live_native.c. build_live.py still lifts each as
# atomic_<entry>, the stand-in's fallback.
NATIVE = frozenset({0x1156A650, 0x1018CE70, 0x1156D710, 0x11357E10, 0x11448AA0, 0x1038A6A0, 0x103C0230, 0x100FF8F0, 0x100F28A0,
                    0x10D99350, 0x10D9A080, 0x11450EA0, 0x113E1550, 0x1033FD90, 0x11464310, 0x11464040, 0x11456D10,
                    0x10340DA0, 0x112C1130, 0x112DA500, 0x112DDEE0, 0x100EF2C0, 0x100EF330})
# The stand-ins of NATIVE that leave by returning, as a lifted function of the live build does (live_only.h), not
# through lift_leave: build_live.py leaves their atomic_<entry>'s leave to live_only.h (it returns to the stand-in,
# which returns), and live.exe links calls to them (live_main.c g_native_returns, which names the same entries).
NATIVE_RETURNS = frozenset({0x103C0230, 0x100FF8F0, 0x100F28A0, 0x10D99350, 0x10D9A080, 0x1033FD90, 0x11464310, 0x11464040,
                            0x11456D10, 0x10340DA0, 0x112C1130, 0x112DA500, 0x112DDEE0, 0x100EF2C0, 0x100EF330})
# The stand-ins of NATIVE_RETURNS whose fallback keeps its hot form's linked call sites (linked()), so that the rest of
# a call the stand-in hands back runs as it does in a build without the stand-in. Unlinked, each call there would go
# back through run() and unwind the linked callers above it. 0x11464040: an update's calls (0x114640ee, 0x11464103,
# 0x11464113, 0x11464128, 0x11464131). run() reaches its resume point 0x11464133 only when the last one does not come
# back to its site linked (the link declined, or the callee left through run()).
NATIVE_LINKED = frozenset({0x11464040})

LOCKED = {"xadd": _xadd, "inc": _unary("inc"), "dec": _unary("dec"), "or": _logic("or"), "and": _logic("and"),
          "cmpxchg": _cmpxchg}


def _is_xmm(o) -> bool:
    return o.type == OP_REG and o.reg in XMM


def _is_gpr32(o) -> bool:
    return o.type == OP_REG and GPR.get(o.reg, (0, 0, ""))[1] == 4


def _sse_bin(name: str):
    def handler(e, i):
        if len(i.ops) == 2 and _is_xmm(i.ops[0]):
            d = XMM[i.ops[0].reg]
            o1 = i.ops[1]
            if _is_xmm(o1):
                e.line(f"live_sse_{name}_rr(c, {d}u, {XMM[o1.reg]}u);")
                return
            if o1.type == OP_MEM:
                e.line(f"live_sse_{name}_rm(c, {d}u, {ea(i, o1)});")
                return
        lift_thunk(e, i)
    return handler


def _sse_movss(e, i):
    if len(i.ops) == 2:
        o0, o1 = i.ops
        if _is_xmm(o0) and _is_xmm(o1):
            e.line(f"live_sse_movss_rr(c, {XMM[o0.reg]}u, {XMM[o1.reg]}u);")
            return
        if _is_xmm(o0) and o1.type == OP_MEM:
            e.line(f"live_sse_movss_rm(c, {XMM[o0.reg]}u, {ea(i, o1)});")
            return
        if o0.type == OP_MEM and _is_xmm(o1):
            e.line(f"live_sse_movss_mr(c, {ea(i, o0)}, {XMM[o1.reg]}u);")
            return
    lift_thunk(e, i)


def _wrap_movsd(saved_movsd):
    def handler(e, i):
        if len(i.ops) == 2:
            o0, o1 = i.ops
            if _is_xmm(o0) and _is_xmm(o1):
                e.line(f"live_sse_movsd_rr(c, {XMM[o0.reg]}u, {XMM[o1.reg]}u);")
                return
            if _is_xmm(o0) and o1.type == OP_MEM:
                e.line(f"live_sse_movsd_rm(c, {XMM[o0.reg]}u, {ea(i, o1)});")
                return
            if o0.type == OP_MEM and _is_xmm(o1):
                e.line(f"live_sse_movsd_mr(c, {ea(i, o0)}, {XMM[o1.reg]}u);")
                return
        saved_movsd(e, i)
    return handler


def _sse_mov128(aligned: bool):
    sfx = "_a16" if aligned else ""

    def handler(e, i):
        if len(i.ops) == 2:
            o0, o1 = i.ops
            if _is_xmm(o0) and _is_xmm(o1):
                e.line(f"live_sse_mov128_rr(c, {XMM[o0.reg]}u, {XMM[o1.reg]}u);")
                return
            if _is_xmm(o0) and o1.type == OP_MEM:
                e.line(f"live_sse_mov128_rm{sfx}(c, {XMM[o0.reg]}u, {ea(i, o1)});")
                return
            if o0.type == OP_MEM and _is_xmm(o1):
                e.line(f"live_sse_mov128_mr{sfx}(c, {ea(i, o0)}, {XMM[o1.reg]}u);")
                return
        lift_thunk(e, i)
    return handler


def _sse_movd(e, i):
    if len(i.ops) == 2:
        o0, o1 = i.ops
        if _is_xmm(o0) and _is_gpr32(o1):
            e.line(f"live_sse_movd_xr(c, {XMM[o0.reg]}u, {reg_rd(o1.reg)});")
            return
        if _is_xmm(o0) and o1.type == OP_MEM:
            e.line(f"live_sse_movd_xm(c, {XMM[o0.reg]}u, {ea(i, o1)});")
            return
        if _is_gpr32(o0) and _is_xmm(o1):
            e.line(reg_wr(o0.reg, f"live_sse_movd_rx(c, {XMM[o1.reg]}u)"))
            return
        if o0.type == OP_MEM and _is_xmm(o1):
            e.line(f"live_sse_movd_mx(c, {ea(i, o0)}, {XMM[o1.reg]}u);")
            return
    lift_thunk(e, i)


def _sse_movq(e, i):
    if len(i.ops) == 2:
        o0, o1 = i.ops
        if _is_xmm(o0) and _is_xmm(o1):
            e.line(f"live_sse_movq_rr(c, {XMM[o0.reg]}u, {XMM[o1.reg]}u);")
            return
        if _is_xmm(o0) and o1.type == OP_MEM and o1.size == 8:
            e.line(f"live_sse_movq_rm(c, {XMM[o0.reg]}u, {ea(i, o1)});")
            return
        if o0.type == OP_MEM and o0.size == 8 and _is_xmm(o1):
            e.line(f"live_sse_movq_mr(c, {ea(i, o0)}, {XMM[o1.reg]}u);")
            return
    lift_thunk(e, i)


def _sse_cvt_to_xmm(name: str):
    def handler(e, i):
        if len(i.ops) == 2 and _is_xmm(i.ops[0]):
            d = XMM[i.ops[0].reg]
            o1 = i.ops[1]
            if _is_gpr32(o1):
                e.line(f"live_sse_{name}_xr(c, {d}u, {reg_rd(o1.reg)});")
                return
            if o1.type == OP_MEM:
                e.line(f"live_sse_{name}_xm(c, {d}u, {ea(i, o1)});")
                return
        lift_thunk(e, i)
    return handler


def _sse_cvt_to_gpr(name: str):
    def handler(e, i):
        if len(i.ops) == 2 and _is_gpr32(i.ops[0]):
            o0, o1 = i.ops
            if _is_xmm(o1):
                e.line(reg_wr(o0.reg, f"live_sse_{name}_rx(c, {XMM[o1.reg]}u)"))
                return
            if o1.type == OP_MEM:
                e.line(reg_wr(o0.reg, f"live_sse_{name}_rm(c, {ea(i, o1)})"))
                return
        lift_thunk(e, i)
    return handler


def _sse_shuf(macro_name: str):
    def handler(e, i):
        if len(i.ops) == 3 and _is_xmm(i.ops[0]) and i.ops[2].type == OP_IMM:
            d = XMM[i.ops[0].reg]
            o1 = i.ops[1]
            imm8 = i.ops[2].imm & 0xFF
            if _is_xmm(o1):
                e.line(f"{macro_name}_RR(c, {d}u, {XMM[o1.reg]}u, 0x{imm8:02x}u);")
                return
            if o1.type == OP_MEM:
                e.line(f"{macro_name}_RM(c, {d}u, {ea(i, o1)}, 0x{imm8:02x}u);")
                return
        lift_thunk(e, i)
    return handler


FAST_SSE_OPS = {
    "movss": _sse_movss,
    "movaps": _sse_mov128(True),
    "movapd": _sse_mov128(True),
    "movdqa": _sse_mov128(True),
    "movups": _sse_mov128(False),
    "movupd": _sse_mov128(False),
    "movdqu": _sse_mov128(False),
    "movd": _sse_movd,
    "movq": _sse_movq,
    **{op: _sse_bin(op) for op in (
        "addss", "subss", "mulss", "divss", "minss", "maxss", "sqrtss",
        "addsd", "subsd", "mulsd", "divsd", "minsd", "maxsd", "sqrtsd",
        "addps", "subps", "mulps", "divps", "minps", "maxps", "sqrtps",
        "xorps", "andps", "orps", "andnps",
        "xorpd", "andpd", "orpd", "andnpd",
        "pxor", "pand", "por", "pandn",
        "comiss", "ucomiss", "comisd", "ucomisd",
        "cvtss2sd", "cvtsd2ss",
    )},
    "cvtsi2ss": _sse_cvt_to_xmm("cvtsi2ss"),
    "cvtsi2sd": _sse_cvt_to_xmm("cvtsi2sd"),
    "cvttss2si": _sse_cvt_to_gpr("cvttss2si"),
    "cvtss2si": _sse_cvt_to_gpr("cvtss2si"),
    "cvttsd2si": _sse_cvt_to_gpr("cvttsd2si"),
    "cvtsd2si": _sse_cvt_to_gpr("cvtsd2si"),
    "shufps": _sse_shuf("LIVE_SSE_SHUFPS"),
    "pshufd": _sse_shuf("LIVE_SSE_PSHUFD"),
}


@contextlib.contextmanager
def fast_sse():
    """While active, hot-function lifting lowers common SSE/SSE2 ops to live_sse.h intrinsics."""
    keys = (*FAST_SSE_OPS, "movsd")
    saved = {mnem: ops.REGISTRY.get(mnem) for mnem in keys}
    ops.REGISTRY.update(FAST_SSE_OPS)
    if saved["movsd"] is not None:
        ops.REGISTRY["movsd"] = _wrap_movsd(saved["movsd"])
    try:
        yield
    finally:
        for mnem, prev in saved.items():
            if prev is None:
                ops.REGISTRY.pop(mnem, None)
            else:
                ops.REGISTRY[mnem] = prev


def _wrap(mnem: str, plain, leafs=INLINE_LEAFS):
    if mnem == "call":
        return lambda e, i: (leafs[i.ops[0].imm] if i.ops[0].type == OP_IMM and i.ops[0].imm in leafs else plain)(e, i)
    if mnem == "xchg":  # locked by the CPU whenever one operand is memory
        return lambda e, i: (_xchg if any(o.type == OP_MEM for o in i.ops) else plain)(e, i)
    return lambda e, i: (LOCKED[mnem] if i.lock and i.ops[0].type == OP_MEM else plain)(e, i)


@contextlib.contextmanager
def atomic(entry: int | None = None):
    """While active, lift_function emits the atomic forms and the inline leaves, except in the function at entry when
    it is a native stand-in's fallback (NATIVE): that one calls each leaf as the trial form does. A fallback hands
    every call back to the dispatch loop anyway (linked), and without the leaves its hot form is the form the hot
    check runs (live_verify.py: form exact), which a stand-in's admission needs (verify_native.py (a); decision A of
    docs/m5_hand_order.md section 5, option (i))."""
    leafs = {} if entry in NATIVE else INLINE_LEAFS
    keys = (*LOCKED, "xchg", "call")
    saved = {mnem: ops.REGISTRY.get(mnem) for mnem in keys}
    for mnem in keys:
        ops.REGISTRY[mnem] = _wrap(mnem, saved[mnem], leafs)
    try:
        yield
    finally:
        for mnem, prev in saved.items():
            if prev is None:
                ops.REGISTRY.pop(mnem, None)
            else:
                ops.REGISTRY[mnem] = prev


def _linked_call(plain):
    """call: the trial form's text with a LIVE_CALL / LIVE_ICALL at the site, or LIVE_JMP when the return address is not
    an instruction of the function. A call to an inline leaf, or one inside the function, stays as plain makes it."""
    def handler(e, i):
        target = i.ops[0] if i.ops else None
        if target is None or i.opsize16 or (target.type == OP_IMM and (target.imm & 0xFFFFFFFF) in INLINE_LEAFS):
            plain(e, i)
            return
        nxt = i.next
        if target.type == OP_IMM:
            t = target.imm & 0xFFFFFFFF
            if t in e.starts:
                plain(e, i)
                return
            site = f"LIVE_CALL(0x{t:08x}u, 0x{nxt:08x}u, L_{nxt:08x})" if nxt in e.starts else f"LIVE_JMP(0x{t:08x}u)"
            e.line(f"lift_push32(c, 0x{nxt:08x}u);")
            e.line(f"{{ c->eip = 0x{t:08x}u; {site} goto leave; }}")
            e.fallthrough = False
            return
        if nxt not in e.starts:
            plain(e, i)
            return
        # As ops/control.py's call: the target is read before the return address is pushed (call [esp+n], call esp).
        e.decl(f"uint32_t t = {rd(i, target)};")
        e.line(f"lift_push32(c, 0x{nxt:08x}u);")
        e.line(f"c->eip = t; LIVE_ICALL(0x{nxt:08x}u, L_{nxt:08x}) goto dispatch;")
        e.fallthrough = False
    return handler


def _linked_jmp(plain):
    """jmp to a known address outside the function (a tail call): the trial form's text with a LIVE_JMP."""
    def handler(e, i):
        target = i.ops[0] if i.ops else None
        if target is None or i.opsize16 or target.type != OP_IMM or (target.imm & 0xFFFFFFFF) in e.starts:
            plain(e, i)
            return
        t = target.imm & 0xFFFFFFFF
        e.line(f"{{ c->eip = 0x{t:08x}u; LIVE_JMP(0x{t:08x}u) goto leave; }}")
        e.fallthrough = False
    return handler


@contextlib.contextmanager
def linked(entry: int):
    """While active, the call sites and the jumps out of the function lifted (a hot form: build_live.write_extra,
    live_verify.py) carry LIVE_CALL, LIVE_ICALL or LIVE_JMP (port/lifted_live/live_only.h): empty in the trial form's
    headers, linked calls in the live build. Not for a native stand-in's fallback (NATIVE), which hands each call back
    to the dispatch loop so that the stand-in, not the fallback, runs from the call's return, unless NATIVE_LINKED
    names it."""
    if entry in NATIVE and entry not in NATIVE_LINKED:
        yield
        return
    saved = {mnem: ops.REGISTRY.get(mnem) for mnem in ("call", "jmp")}
    ops.REGISTRY["call"] = _linked_call(saved["call"])
    ops.REGISTRY["jmp"] = _linked_jmp(saved["jmp"])
    try:
        yield
    finally:
        for mnem, prev in saved.items():
            if prev is None:
                ops.REGISTRY.pop(mnem, None)
            else:
                ops.REGISTRY[mnem] = prev


def scan(functions) -> tuple[list[int], list[str]]:
    """(entries of the functions that need live-only overrides, LOCK-prefixed instructions with no atomic form)."""
    image = load_image()
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    entries, unhandled = [], []
    for fn in functions:
        hit = fn.addr in FORCE_RELIFT
        for lo, hi in fn.ranges:
            for addr, size, mnem, operands in md.disasm_lite(image[lo - IMAGE_BASE:hi - IMAGE_BASE], lo):
                code = image[addr - IMAGE_BASE:addr - IMAGE_BASE + size]
                n = next((k for k, b in enumerate(code) if b not in PREFIXES), size)
                name = mnem.rsplit(" ", 1)[-1]
                if 0xF0 in code[:n]:
                    hit = True
                    if name not in LOCKED:
                        unhandled.append(f"{addr:08x} {mnem} {operands}")
                elif (name == "xchg" and "[" in operands) or (
                    0x112A0000 <= fn.addr <= 0x112F0000
                    and name == "call"
                    and operands.startswith("0x")
                    and int(operands, 16) in (0x1011FE30, 0x101206E0)
                ):
                    hit = True
        if hit:
            entries.append(fn.addr)
    return entries, unhandled
