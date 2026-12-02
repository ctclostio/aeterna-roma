"""Raises a lifted function's C to C with the guest state in locals: the M5 prototype (docs/m5_method_proposal.md).

The input is the lifter's own output for the function in the form the live build compiles for a hot function
(live_verify.live_form: lifter.lift_function with live_ops' atomic and fast-SSE forms). Each instruction there is
one labelled statement that reads and writes the guest state in lift_ctx (c->r[], c->cf..c->of, c->eip, the step
count and the coverage byte). The raised function keeps every statement's semantics and order and changes where the
state lives (raised_rt.h):

  registers      c->r[i] become the locals eax..edi, loaded from c at the entry and at each resume point (a return
                 address of one of the function's calls) and stored back at every exit;
  status flags   c->cf..c->of become fl.cf..fl.of, written by raised_rt.h's copies of the fast_inc helpers, so the
                 C compiler drops a flag nothing reads; every exit stores all six, so the state the function leaves
                 is the lifted function's, bit for bit;
  bookkeeping    LIFT_I (step count, budget check, c->eip store, coverage byte) is gone, as for the native
                 stand-ins and the import shims;
  memory         each instruction that touches memory first checks every byte it may touch (raised_rt.h rz_ok, from
                 the capstone operands and the stack rules below) and then accesses it directly; when a check fails
                 it hands back: the registers and the six flags go to c, c->eip is set, and the lifted function
                 runs from there (its fault, if any, is the lifted code's own, with the lifted code's state); with
                 --flags live only the flags live at that instruction go to c (the others are dead on every path
                 to an exit, so a run that returns is the same; a run that faults there leaves them stale in c);
  calls, exits   unchanged protocol: push the return address, store the state, set c->eip, lift_leave; a return
                 into the function re-enters the raised function at the resume point;
  XMM, x87       unchanged: c->xmm through live_sse.h, the x87 unit and MXCSR through the same thunks; a
                 function with x87, MMX or SSE instructions (is_fp: also the conversions from memory that name no
                 XMM register, such as cvttss2si r32, m32) runs raised only while every FP exception is masked and
                 none is pending (raised_rt.h rz_fp_masked: at the entry, at a resume point and after an instruction
                 that loads the control word or MXCSR), since a trapping instruction is reported from c->eip and c.
                 A 16-byte operand is checked for alignment too where the lifter requires it (ops/thunks.py
                 UNALIGNED_OK), before live_sse.h's packed forms would raise #GP from inside the helper.

The memory check sees only whether a page is mapped (c->pt), which is the whole rule in the harness (every guest page
read/write). live.exe also applies the guest's page protections (read-only, PAGE_GUARD, committed PAGE_NOACCESS) with
host VirtualProtect and keeps those pages in c->pt: an access the guest's protection forbids passes the check and
faults on the host inside raised code, with c->eip and c->r stale. Installing raised code needs a protection-aware
check first (docs/m5_method_proposal.md, risk 4).

An instruction outside the raised vocabulary (string instructions, LOCK forms, helpers lift_rt.c keeps out of line
such as DIV, MUL with EDX:EAX, rotates, BSF, x87 environment images, an inlined leaf) is handed back at that
instruction, unconditionally: the rest of that call runs lifted.

Flag liveness, for what a hand-back stores under --flags live: from the lifted statements themselves (which helper
writes which flag, which condition reads which), over the function's control flow from capstone; every exit, call
and indirect jump counts as reading all six flags, and an instruction handed back unconditionally as reading all six.

    python scripts/lift/raise/raiser.py <entry> [<entry> ...] [--out DIR] [--flags exact|live]
                                                                        writes raised_<entry>.c per entry
"""
from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

LIFT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(LIFT))

FLAGS = ("cf", "pf", "af", "zf", "sf", "of")
ALL = frozenset(FLAGS)
NAMES = ("eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi")
CC_READS = {
    "O": {"of"}, "NO": {"of"}, "B": {"cf"}, "AE": {"cf"}, "E": {"zf"}, "NE": {"zf"}, "BE": {"cf", "zf"},
    "A": {"cf", "zf"}, "S": {"sf"}, "NS": {"sf"}, "P": {"pf"}, "NP": {"pf"}, "L": {"sf", "of"}, "GE": {"sf", "of"},
    "LE": {"zf", "sf", "of"}, "G": {"zf", "sf", "of"},
}
STRING_OPS = frozenset(f"{op}{w}" for op in ("movs", "stos", "lods", "cmps", "scas", "ins", "outs") for w in "bwd")
# Helpers of fast_inc/lift_rt.h (and lift_rt.c's IMUL) that raised_rt.h has with the flags in rz_flags.
FLAG_HELPERS = re.compile(r"\blift_(add|adc|sub|sbb|logic|inc|dec|neg|shl|shr|sar|imul)(8|16|32)\(c, ")
MEM_HELPERS = re.compile(r"\blift_(r|w)(8|16|32)\(c, ")
LINE = re.compile(r"^L_([0-9a-f]{8}): LIFT_I\(0x([0-9a-f]{8})u, (\d+)\) ?(.*)$")
# What a statement may still name once raised: anything else is handed back.
ALLOWED_CALL = re.compile(r"\b(rz_\w+|RZ_\w+|live_sse_\w+|LIVE_SSE_\w+|LIFT_TXR?|LIFT_TS|LIFT_SX8|LIFT_SX16|"
                          r"_mm_\w+|if|switch|sizeof)\s*\(")
SSE_FLAG_WRITERS = re.compile(r"\blive_sse_u?comis[sd]_")
FP_OPERAND = re.compile(r"\b(x?mm\d|st\(\d\)|st)\b")
# A lifted statement that runs an instruction on the host's x87 or SIMD unit: live_sse.h's helpers and macros, an
# intrinsic, or a thunk (ops/thunks.py). Such an instruction traps on the host when its exception is unmasked.
HOST_FP = re.compile(r"\b(live_sse_\w+|LIVE_SSE_\w+|_mm_\w+|LIFT_TXR?|LIFT_TS)\s*\(")
# Instructions that load the x87 control word or MXCSR: they may unmask an exception (raised_rt.h rz_fp_masked).
FP_CONTROL = frozenset(("fldcw", "ldmxcsr", "fldenv", "frstor", "fxrstor"))


@dataclass
class Insn:
    addr: int
    k: int
    body: str          # the lifted statement
    text: str = ""     # disassembly, for the comment
    raised: str | None = None
    why: str = ""      # why it is handed back
    accesses: list = field(default_factory=list)  # (C expression, bytes, aligned16)
    reads: frozenset = ALL
    kills: frozenset = frozenset()
    succ: list = field(default_factory=list)       # successor addresses inside the function; None = leaves
    live_in: frozenset = ALL


@dataclass
class Raised:
    entry: int
    code: str
    insns: list
    resume: list
    thunks: dict
    calls: dict        # return address -> (pop bytes, fp_ret), meta.calls
    lifted_lines: int
    stats: dict


def regs(text: str) -> str:
    return re.sub(r"c->r\[(\d)\]", lambda m: NAMES[int(m.group(1))], text)


def shift_kills(body: str) -> bool:
    """A shift writes the flags only for a count that is not 0 mod 32: true when every shift here has such a
    constant count."""
    for m in re.finditer(r"\blift_(shl|shr|sar)(8|16|32)\(c, .*?, (0x[0-9a-f]+)u\)", body):
        if int(m.group(3), 16) & 31 == 0:
            return False
    return len(re.findall(r"\blift_(?:shl|shr|sar)(?:8|16|32)\(", body)) == \
        len(re.findall(r"\blift_(?:shl|shr|sar)(?:8|16|32)\(c, .*?, 0x[0-9a-f]+u\)", body))


def flag_effects(body: str) -> tuple[frozenset, frozenset]:
    """(flags the lifted statement may read, flags it surely writes), from its text."""
    reads, kills = set(), set()
    for m in re.finditer(r"\bLIFT_CC_(\w+)", body):
        reads |= CC_READS[m.group(1)]
    reads |= {f for f in FLAGS if re.search(rf"c->{f}\b(?!\s*=[^=])", body)}
    if re.search(r"\blift_(adc|sbb|rcl|rcr)\d+\(", body):
        reads.add("cf")
    if "lift_flags_pack(c)" in body or "lift_eflags_get(c)" in body:
        reads |= ALL
    for m in FLAG_HELPERS.finditer(body):
        name = m.group(1)
        if name in ("inc", "dec"):
            kills |= ALL - {"cf"}
        elif name in ("shl", "shr", "sar"):
            if shift_kills(body):
                kills |= ALL
        else:
            kills |= ALL
    if "lift_bt_flags(c, " in body:
        kills.add("cf")
    if "lift_sahf(c, " in body:
        kills |= ALL - {"of"}
    if "lift_flags_unpack(c, " in body:
        kills |= ALL
    if SSE_FLAG_WRITERS.search(body):
        kills |= ALL
    for m in re.finditer(r"c->(cf|pf|af|zf|sf|of)\s*=[^=]", body):
        kills.add(m.group(1))
    return frozenset(reads), frozenset(kills)


def stack_accesses(i, ea_text) -> list | None:
    """The bytes an instruction may touch, as (C expression over the raised locals, size, aligned): explicit memory
    operands and the stack rules. None when the raiser has no rule for the instruction."""
    from capstone import x86_const as X
    from ops.thunks import MEM_SIZE_FIX, UNALIGNED_OK  # noqa: PLC0415
    mnem, ops_ = i.mnem, i.ops
    out = []
    for o in ops_:
        if o.type != X.X86_OP_MEM or mnem in ("lea", "nop") or mnem.startswith("prefetch"):
            continue
        if o.mem.segment not in (0, X.X86_REG_FS, X.X86_REG_DS, X.X86_REG_SS) or i.addr16:
            return None
        if o.mem.segment in (X.X86_REG_DS, X.X86_REG_SS):
            return None
        # the lifter's rule (ops/thunks.py): a 16-byte operand must be aligned unless the instruction is one of
        # UNALIGNED_OK; live_sse.h's packed forms (live_sse_addps_rm, LIVE_SSE_SHUFPS_RM, ...) check it inside
        # the helper, where a failure would be lift_fault_gp from raised code, so the check here comes first
        size = MEM_SIZE_FIX.get(mnem, o.size)
        out.append((ea_text(o), size, size == 16 and mnem not in UNALIGNED_OK))
    if mnem in ("push", "call"):
        out.append(("esp - 4u", 4 if mnem == "call" or ops_[0].size == 4 else 2, False))
        if mnem == "push" and ops_[0].size != 4:
            return None
    elif mnem in ("pop", "ret"):
        if mnem == "pop" and ops_[0].type == X.X86_OP_MEM:
            return None
        out.append(("esp", 4, False))
    elif mnem == "leave":
        out.append(("ebp", 4, False))
    elif mnem in ("pushal", "pushad", "popal", "popad", "pushfd", "popfd", "pushf", "popf", "enter", "xlatb",
                  "cmpxchg8b"):
        return None
    return out


def raise_text(body: str, cs, i) -> tuple[str | None, str]:
    """(raised statement, '') or (None, why it is handed back)."""
    from capstone import x86_const as X
    if i.mnem in STRING_OPS and not any(o.type == X.X86_OP_REG and o.reg in range(X.X86_REG_XMM0, X.X86_REG_XMM7 + 1)
                                        for o in i.ops):
        return None, "string instruction"
    if i.lock:
        return None, "LOCK prefix"
    if "live_lock_" in body:
        return None, "atomic form"
    if "LIFT_UNSUPPORTED" in body or "lift_stub_insn" in body:
        return None, "untranslated or stubbed instruction"
    if "lift_mptr_env" in body or "lift_x87_" in body:
        return None, "x87 environment"
    if i.mnem == "call" and "goto leave" not in body and "goto dispatch" not in body and "goto L_" not in body:
        return None, "inlined leaf call"
    t = body
    is_ret = i.mnem == "ret"
    # exits
    t = re.sub(r"\{ c->eip = (0x[0-9a-f]{8}u); goto leave; \}", r"RZ_LEAVE(\1);", t)
    if is_ret or i.mnem == "call":
        t = re.sub(r"c->eip = (\w+); goto dispatch;", r"RZ_LEAVE(\1);", t)
    else:
        t = re.sub(r"c->eip = ([^;]+); goto dispatch;", r"{ rz_target = \1; goto rz_dispatch; }", t)
    if re.search(r"c->eip|goto leave|goto dispatch", t):
        return None, "transfer form"
    # registers, flags, memory
    t = regs(t)
    t = re.sub(r"\bLIFT_(R16|R8L|R8H|W16|W8L|W8H)\(", r"RZ_\1(", t)
    t = re.sub(r"\bLIFT_CC_(\w+)", r"RZ_CC_\1", t)
    t = re.sub(r"c->(cf|pf|af|zf|sf|of)\b", r"fl.\1", t)
    t = FLAG_HELPERS.sub(lambda m: f"rz_{m.group(1)}{m.group(2)}(&fl, ", t)
    t = t.replace("lift_bt_flags(c, ", "rz_bt_flags(&fl, ").replace("lift_sahf(c, ", "rz_sahf(&fl, ")
    t = t.replace("lift_flags_pack(c)", "rz_flags_pack(&fl)").replace("lift_flags_unpack(c, ", "rz_flags_unpack(&fl, ")
    t = MEM_HELPERS.sub(lambda m: f"rz_{'ld' if m.group(1) == 'r' else 'st'}{m.group(2)}(", t)
    t = t.replace("lift_push32(c, ", "rz_push32(&esp, ").replace("lift_pop32(c)", "rz_pop32(&esp)")
    t = re.sub(r"\blift_mptr(_a16)?\(c, ", "RZ_MPTR(", t)
    t = re.sub(r"\s*LIFT_MDONE\(\);", "", t)
    if re.search(r"\blift_\w+", t):
        return None, "helper " + re.search(r"\blift_\w+", t).group(0)
    if re.search(r"c->(?!xmm\b)", t):
        return None, "lift_ctx field " + re.search(r"c->\w+", t).group(0)
    for m in re.finditer(r"\b([A-Za-z_]\w*)\s*\(", t):
        if not ALLOWED_CALL.match(t, m.start()):
            return None, f"call of {m.group(1)}"
    if SSE_FLAG_WRITERS.search(t):
        t += " RZ_RELOAD_F();"  # live_sse.h's COMISS/UCOMISS forms write the flags into c
    if "LIFT_TS(" in t:
        touches = cs.eflags != 0 or any(not (X.X86_REG_XMM0 <= r <= X.X86_REG_XMM7) and r not in (X.X86_REG_EFLAGS,)
                                        for r in (*cs.regs_access()[0], *cs.regs_access()[1]))
        if touches:  # a SIMD thunk that reads or writes general registers or EFLAGS in c
            t = "RZ_SPILL_R(); RZ_SPILL_F(); " + t + " RZ_LOAD();"
    return t, ""


def successors(cs, i, starts: set) -> list:
    """Successor addresses inside the function; None for leaving it (an exit, a call, an indirect jump)."""
    from capstone import x86_const as X
    nxt = (cs.address + cs.size) & 0xFFFFFFFF
    fall = [nxt if nxt in starts else None]
    m = i.mnem
    if m in ("ret", "iret", "int3", "ud2", "hlt", "int", "into"):
        return [None]
    if m == "call":
        return [None]
    if m == "jmp":
        o = i.ops[0]
        if o.type == X.X86_OP_IMM:
            return [o.imm & 0xFFFFFFFF if (o.imm & 0xFFFFFFFF) in starts else None]
        return [None]
    if m.startswith("j") or m.startswith("loop"):
        o = i.ops[0]
        t = o.imm & 0xFFFFFFFF
        return [t if t in starts else None, *fall]
    return fall


def liveness(insns: list) -> None:
    by_addr = {x.addr: x for x in insns}
    out = {x.addr: frozenset() for x in insns}
    changed = True
    while changed:
        changed = False
        for x in reversed(insns):
            o = set()
            for s in x.succ:
                o |= ALL if s is None else by_addr[s].live_in
            new = frozenset(x.reads | (o - x.kills))
            if new != x.live_in or frozenset(o) != out[x.addr]:
                x.live_in, out[x.addr] = new, frozenset(o)
                changed = True


def handback(x: Insn, flags, at: int | None = None) -> str:
    stores = " ".join(f"c->{f} = fl.{f};" for f in FLAGS if f in flags)
    addr = x.addr if at is None else at
    return f"{{ RZ_SPILL_R(); {stores + ' ' if stores else ''}c->eip = 0x{addr:08x}u; RZ_FALLBACK(); }}"


@lru_cache(maxsize=1)
def fp_groups() -> frozenset:
    """Capstone's instruction groups of the x87 and SIMD units: ops/thunks.py's SIMD_GROUPS, the x87 group and the
    other SIMD extensions."""
    from capstone import x86_const as X  # noqa: PLC0415
    from ops.thunks import SIMD_GROUPS  # noqa: PLC0415
    return SIMD_GROUPS | {X.X86_GRP_FPU, X.X86_GRP_SSE4A, X.X86_GRP_AVX, X.X86_GRP_AVX2, X.X86_GRP_AVX512,
                          X.X86_GRP_FMA, X.X86_GRP_FMA4, X.X86_GRP_F16C, X.X86_GRP_XOP}


def is_fp(cs, body: str = "") -> bool:
    """An x87, MMX or SSE instruction: one that may raise a floating-point exception on the host. By its mnemonic
    (x87, cvt*, the control loads), an x87/MMX/XMM register operand, capstone's x87 and SIMD groups (which take the
    SSE conversions with a memory source, cvttss2si r32, m32 and the like, that name no XMM register), or its lifted
    statement (body) running a host FP or SIMD instruction."""
    mnem = cs.mnemonic.split()[-1]
    return (mnem.startswith(("f", "cvt")) or mnem in FP_CONTROL or mnem == "stmxcsr"
            or bool(FP_OPERAND.search(cs.op_str)) or not fp_groups().isdisjoint(cs.groups)
            or bool(HOST_FP.search(body)))


def raise_function(entry: int, flags: str = "exact") -> Raised:
    import live_verify  # noqa: PLC0415 (imports the lifter)
    import ops  # noqa: PLC0415
    from ops.base import ea  # noqa: PLC0415
    from image import function_index  # noqa: PLC0415
    from meta import build_meta  # noqa: PLC0415

    fn = function_index()[entry]
    meta = build_meta(fn)
    lifted = live_verify.live_form(meta)
    lines = {}
    for line in lifted.code.splitlines():
        m = LINE.match(line)
        if m:
            lines[int(m.group(1), 16)] = (int(m.group(3)), m.group(4))
    starts = {cs.address for cs in meta.insns}
    fp = any(is_fp(cs, lines[cs.address][1]) for cs in meta.insns)
    fp_control = {cs.address: (cs.address + cs.size) & 0xFFFFFFFF for cs in meta.insns
                  if cs.mnemonic.split()[-1] in FP_CONTROL}
    insns, resume = [], []
    for cs in meta.insns:
        k, body = lines[cs.address]
        i = ops.Ins(cs)
        x = Insn(cs.address, k, body, f"{cs.mnemonic} {cs.op_str}".strip())
        x.succ = successors(cs, i, starts)
        if i.mnem == "call":
            resume.append(i.next)
        try:
            acc = stack_accesses(i, lambda o: regs(ea(i, o)))
        except ops.Unsupported as why:
            acc, x.why = None, str(why)
        raised, why = raise_text(body, cs, i)
        if raised is not None and acc is None:
            raised, why = None, x.why or f"no memory rule for {i.mnem}"
        if raised is not None and not acc and re.search(r"\brz_(ld|st|push|pop)|RZ_MPTR|live_sse_\w+_(rm|mr|xm|mx)", raised):
            raised, why = None, "memory access with no operand"
        if raised is not None:
            x.raised = raised
            x.accesses = acc
            x.reads, x.kills = flag_effects(body)
        else:
            x.why = why
        insns.append(x)
    liveness(insns)

    targets = set()
    for x in insns:
        targets |= {int(t, 16) for t in re.findall(r"goto L_([0-9a-f]{8});", x.raised or "")}
    dispatch = any("goto rz_dispatch" in (x.raised or "") for x in insns)
    if dispatch:
        targets |= starts
    targets |= set(resume) & starts
    targets.add(entry)
    name = f"{entry:08x}"
    out = [f"/* raised_{name}: lifted_{name} (live_verify.live_form) raised by scripts/lift/raise/raiser.py "
           f"(--flags {flags}).",
           f" * {len(insns)} instructions, {sum(x.raised is None for x in insns)} handed back to the lifted function. */",
           f"void (*rz_fb_{name})(lift_ctx *c); /* the lifted function: set by whoever installs this one */",
           f"#define RZ_FALLBACK() (rz_fb_{name}(c), __assume(0))",
           f"void raised_{name}(lift_ctx *c) {{",
           "    RZ_LOCALS;",
           "    uint8_t *const *pt = c->pt;"]
    if dispatch:
        out.append("    uint32_t rz_target;")
    out.append("    RZ_LOAD();")
    if fp:
        out.append("    if (!rz_fp_masked()) RZ_FALLBACK(); /* an FP exception unmasked or pending: lifted */")
    out += ["    switch (c->eip) {", f"    case 0x{entry:08x}u: goto L_{name};"]
    for r in resume:
        if r in starts and r != entry:
            out.append(f"    case 0x{r:08x}u: goto L_{r:08x}; /* a return */")
    out += ["    default: RZ_FALLBACK(); /* any other address: the lifted function */", "    }"]
    for x in insns:
        label = f"L_{x.addr:08x}: " if x.addr in targets else ""
        out.append(f"{label}/* {x.addr:08x}  {x.text} */")
        if x.raised is None:
            out.append(f"    {handback(x, ALL)} /* handed back: {x.why} */")
            continue
        if x.accesses:
            checks = " && ".join(f"RZ_OK16({a})" if al else f"RZ_OK({a}, {n}u)" for a, n, al in x.accesses)
            out.append(f"    if (!({checks})) {handback(x, ALL if flags == 'exact' else x.live_in)}")
        if x.raised.strip():
            out.append(f"    {x.raised}")
        else:
            out.append("    ;")
        if x.addr in fp_control:
            out.append(f"    if (!rz_fp_masked()) {handback(x, ALL, fp_control[x.addr])}")
    if dispatch:
        out.append("rz_dispatch:")
        out.append("    switch (rz_target) {")
        out += [f"    case 0x{a:08x}u: goto L_{a:08x};" for a in sorted(starts)]
        out += ["    default: RZ_LEAVE(rz_target);", "    }"]
    out += ["}", "#undef RZ_FALLBACK", ""]
    code = "\n".join(out)
    handed = [x for x in insns if x.raised is None]
    stats = {"instructions": len(insns), "handed_back": len(handed),
             "handed_back_why": sorted({f"{x.addr:08x} {x.text}: {x.why}" for x in handed}),
             "checked_instructions": sum(bool(x.accesses) for x in insns), "resume_points": len(resume),
             "fp_guard": fp, "fp_control_loads": len(fp_control),
             "raised_lines": len(out), "lifted_lines": len(lines) + len(starts) + 6}
    return Raised(entry, code, insns, resume, dict(lifted.thunks), dict(meta.calls), len(lifted.code.splitlines()), stats)


def thunk_defs(thunks: dict) -> str:
    out = []
    for name, (code, _flags) in sorted(thunks.items()):
        out.append(f"static __declspec(allocate(\".lthk\")) const unsigned char {name}[] = {{"
                   + ", ".join(f"0x{b:02x}" for b in code) + "};")
    return "\n".join(out)


def unit(r: Raised) -> str:
    """A translation unit for one raised function: built like a hot shard (build_live.HOT_INC, LIVE_GEN_CFLAGS)."""
    return "\n".join([
        "/* Generated by scripts/lift/raise/raiser.py. */",
        '#include "lift_rt.h"', '#include "live.h"', '#include "live_sse.h"', '#include "raised_rt.h"', "",
        thunk_defs(r.thunks), "", r.code])


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("entries", nargs="+")
    ap.add_argument("--out", type=Path, default=None)
    ap.add_argument("--flags", choices=("exact", "live"), default="exact",
                    help="what a hand-back at a failed check stores: all six flags (exact) or the live ones")
    args = ap.parse_args(argv)
    from image import GENERATED  # noqa: PLC0415
    out = args.out or GENERATED / "raised"
    out.mkdir(parents=True, exist_ok=True)
    for e in args.entries:
        r = raise_function(int(e, 16), args.flags)
        path = out / f"raised_{r.entry:08x}.c"
        path.write_text(unit(r), encoding="ascii", newline="\n")
        print(f"{r.entry:08x}: {r.stats['instructions']} instructions, {r.stats['handed_back']} handed back, "
              f"{r.stats['raised_lines']} lines -> {path}")
        for why in r.stats["handed_back_why"][:12]:
            print(f"    {why}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
