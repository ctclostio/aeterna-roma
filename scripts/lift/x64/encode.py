"""One x86 instruction of the game's image to x64 machine code: the encoder of translate.py.

The guest's state sits in host registers for as long as translated code runs, so most instructions are the original's
own bytes. What the registers hold:

    eax ecx edx ebx ebp esi edi   the same host registers, upper halves zero
    esp                           r15d (rsp is the host's stack: host return addresses only)
    xmm0-7, x87, MXCSR, EFLAGS    the host's own
    fs:[0]                        [r14]: the thread's TEB, a guest address
    r13                           lift_ctx
    r12                           the map: [r12 + 8 * guest address] is the host address to go to for it
    r11                           the host stack where translated code was entered
    r8 r9                         scratch between two guest instructions

Guest memory is the identity (live_main.c GP): guest address a is host address a. A 64-bit address computation differs
from the guest's only where the guest's wraps at 4 GiB, so an operand that could wrap to a mapped page (an index
register, or a large displacement on a base) keeps 32-bit addressing (prefix 67). One base register with a small
displacement can wrap only into the first or last 64 KiB, which are never mapped: the access faults either way.

No template touches the guest's flags except the check after a call's return (Call.check), which translate.py replaces
where the flags are read there. Every template does its memory accesses before it changes a guest register, so an
instruction that faults leaves the guest's state as it was before it, and the lifted code can run it again.

What has no direct form raises Fallback with the reason; translate.py hands that instruction to the lifted function.
"""
from __future__ import annotations

import struct

SMALL_DISP = 0x10000
DF_OFF = 0x2A  # lift_ctx.df (port/lifted_runtime/lift_rt.h; x64_rt.h asserts it)
POLL = b"\x45\x8b\x44\x24\xf8"  # mov r8d, [r12-8]: a function's entry; the page is taken away to stop threads

PREFIXES = frozenset((0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0x66, 0x67, 0xF0, 0xF2, 0xF3))
ONE_MODRM = frozenset([b + k for b in range(0, 0x40, 8) for k in range(4)]
                      + [0x69, 0x6B, *range(0x80, 0x90), 0xC0, 0xC1, 0xC6, 0xC7, *range(0xD0, 0xD4), *range(0xD8, 0xE0),
                         0xF6, 0xF7, 0xFE, 0xFF])
TWO_PLAIN = frozenset((0x77, *range(0xC8, 0xD0)))  # emms, bswap: no ModRM and valid as they are
TWO_FALLBACK = frozenset((*range(0x00, 0x0D), 0x0E, 0x0F, *range(0x20, 0x28), *range(0x30, 0x38), 0x78, 0x79,
                          0xA0, 0xA1, 0xA2, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xB2, 0xB4, 0xB5, 0xB9, 0xFF))
PLAIN = frozenset((0x90, 0x98, 0x99, 0x9B, 0x9E, 0x9F, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE,
                   0xAF, 0xD7, 0xF5, 0xF8, 0xF9, *[b + k for b in range(0, 0x40, 8) for k in (4, 5)],
                   *range(0xB0, 0xB8)))
STRIP_REP = frozenset((0xC2, 0xC3, 0xE8, 0xE9, 0xEB, *range(0x70, 0x80)))  # bnd / rep before a branch or return

LEA_PUSH = b"\x45\x8d\x7f\xfc"  # lea r15d, [r15-4]
LEA_POP = b"\x45\x8d\x7f\x04"   # lea r15d, [r15+4]
STORE_R8 = b"\x45\x89\x47\xfc"  # mov [r15-4], r8d
LOAD_R8 = b"\x45\x8b\x07"       # mov r8d, [r15]
MAP_R9 = b"\x4f\x8b\x0c\xc4"    # mov r9, [r12+r8*8]

# Targets that are not guest addresses: the islands at the start of the code (translate.py ISLANDS).
EXIT, FALLBACK, PROBE = -1, -2, -3


class Fallback(Exception):
    """This instruction runs in the lifted function."""


def i32(v: int) -> bytes:
    return struct.pack("<I", v & 0xFFFFFFFF)


def s32(v: int) -> int:
    v &= 0xFFFFFFFF
    return v - 0x100000000 if v & 0x80000000 else v


class Out:
    """Host code of one guest instruction. rels: (position of a rel32 field, target). jump: a jump that is the whole
    instruction, (short opcode, long opcode, target), laid out by translate.py. ends: control never falls through."""
    __slots__ = ("code", "rels", "jump", "ends", "ret_site")

    def __init__(self, code: bytes = b"", rels=(), jump=None, ends=False, ret_site=None):
        self.code, self.rels, self.jump, self.ends, self.ret_site = code, rels, jump, ends, ret_site


def one_classes(op: int) -> tuple[str, str]:
    """What the reg and r/m register fields of a one-byte opcode name: g a 16/32-bit register, b an 8-bit one, x
    anything else (an opcode extension, x87)."""
    if op < 0x40 or 0x84 <= op <= 0x8B:
        return ("g", "g") if op & 1 else ("b", "b")
    if op in (0x69, 0x6B):
        return "g", "g"
    if op == 0x8D:
        return "g", "x"
    if 0xD8 <= op <= 0xDF:
        return "x", "x"
    return ("x", "g") if op & 1 else ("x", "b")


def two_classes(op: int, rep: bool) -> tuple[str, str]:
    if 0x40 <= op <= 0x4F or op in (0xA3, 0xA4, 0xA5, 0xAB, 0xAC, 0xAD, 0xAF, 0xB1, 0xB3, 0xB7, 0xB8, 0xBB, 0xBC, 0xBD, 0xBF, 0xC1):
        return "g", "g"
    if 0x90 <= op <= 0x9F:
        return "x", "b"
    if op in (0xB0, 0xC0):
        return "b", "b"
    if op in (0xB6, 0xBE):
        return "g", "b"
    if op in (0xBA, 0x6E, 0xC4):
        return "x", "g"
    if op == 0x7E:
        return ("x", "x") if rep else ("x", "g")
    if op == 0x2A:
        return ("x", "g") if rep else ("x", "x")
    if op in (0x2C, 0x2D):
        return ("g", "x") if rep else ("x", "x")
    if op in (0x50, 0xC3, 0xC5, 0xD7):
        return "g", "x"
    return "x", "x"


def three_classes(esc: int, op: int) -> tuple[str, str]:
    if esc == 0x3A and op in (0x14, 0x15, 0x16, 0x17, 0x20, 0x22):
        return "x", "g"
    if esc == 0x38 and op in (0xF0, 0xF1):
        raise Fallback("crc32 or movbe")
    return "x", "x"


def memory(reg: int, modrm: int, sib: int, disp: int, fs: bool, extra: int = 0) -> tuple[int, bool, bytes]:
    """The r/m operand of a guest ModRM in memory as x64: (REX.B, 32-bit addressing, ModRM SIB disp) with reg (0-7) in
    the reg field. extra is added to the displacement where esp is the base (pop to memory)."""
    mod, rm = modrm >> 6, modrm & 7
    index = None
    if rm == 4:
        base, index, scale = sib & 7, (sib >> 3) & 7, sib >> 6
        if index == 4:
            index = None
        if base == 5 and mod == 0:
            base = None
    else:
        base = None if rm == 5 and mod == 0 else rm
    r = reg << 3
    if fs:
        if base is not None or index is not None:
            raise Fallback("fs: with a register")
        disp = s32(disp)
        if -128 <= disp <= 127:
            return 1, False, bytes((0x46 | r, disp & 0xFF))  # [r14+disp8]
        return 1, False, bytes((0x86 | r,)) + i32(disp)
    if base is None:
        if index is None:  # an absolute address: SIB without base (mod 0 r/m 5 is RIP-relative in 64-bit code)
            return 0, disp & 0x80000000 != 0, bytes((0x04 | r, 0x25)) + i32(disp)
        return 0, True, bytes((0x04 | r, scale << 6 | index << 3 | 5)) + i32(disp)
    rexb, low = 0, base
    if base == 4:
        rexb, low, disp = 1, 7, disp + extra
    disp = s32(disp)
    size = 0 if disp == 0 and low != 5 else 1 if -128 <= disp <= 127 else 2
    tail = b"" if size == 0 else bytes((disp & 0xFF,)) if size == 1 else i32(disp)
    if index is None:
        return rexb, not -SMALL_DISP < disp < SMALL_DISP, bytes((size << 6 | r | low,)) + tail
    return rexb, True, bytes((size << 6 | r | 4, scale << 6 | index << 3 | low)) + tail


def split_modrm(raw: bytes, at: int) -> tuple[int, int, int, int]:
    """(ModRM, SIB, displacement, position after them) of the ModRM byte at raw[at]."""
    modrm = raw[at]
    at += 1
    mod, rm, sib, disp = modrm >> 6, modrm & 7, 0, 0
    if mod == 3:
        return modrm, 0, 0, at
    if rm == 4:
        sib = raw[at]
        at += 1
    if mod == 1:
        disp = raw[at] - 256 if raw[at] & 0x80 else raw[at]
        at += 1
    elif mod == 2 or rm == 5 or (rm == 4 and sib & 7 == 5):
        disp = int.from_bytes(raw[at:at + 4], "little")
        at += 4
    return modrm, sib, disp, at


def with_modrm(pre: bytes, opcode: bytes, raw: bytes, at: int, classes: tuple[str, str], fs: bool, lea: bool = False) -> bytes:
    """An instruction with a ModRM byte at raw[at], immediates after it: the same opcode with the operands mapped."""
    modrm, sib, disp, end = split_modrm(raw, at)
    reg, rm, rex, high = (modrm >> 3) & 7, modrm & 7, 0, False
    if classes[0] == "g" and reg == 4:
        rex, reg = 0x44, 7
    elif classes[0] == "b" and reg >= 4:
        high = True
    if modrm >> 6 == 3:
        if classes[1] == "g" and rm == 4:
            rex, rm = rex | 0x41, 7
        elif classes[1] == "b" and rm >= 4:
            high = True
        operand, a32 = bytes((0xC0 | reg << 3 | rm,)), False
    else:
        rexb, a32, operand = memory(reg, modrm, sib, disp, fs)
        if rexb:
            rex |= 0x41
    if rex and high:
        raise Fallback("ah, ch, dh or bh with esp")
    return pre + (b"\x67" if a32 and not lea else b"") + (bytes((rex,)) if rex else b"") + opcode + operand + raw[end:]


def r8_with_memory(opcode: int, raw: bytes, at: int, fs: bool, extra: int = 0) -> bytes:
    """mov r8d, [m] (opcode 8b) or mov [m], r8d (89) for the memory operand of the ModRM at raw[at]."""
    modrm, sib, disp, _ = split_modrm(raw, at)
    rexb, a32, operand = memory(0, modrm, sib, disp, fs, extra)
    return (b"\x67" if a32 else b"") + bytes((0x44 | rexb, opcode)) + operand


def push_return(ret: int) -> bytes:
    return b"\x41\xc7\x47\xfc" + i32(ret) + LEA_PUSH  # mov dword [r15-4], ret; lea r15d, [r15-4]


def return_check(ret: int, keep_flags: bool) -> tuple[bytes, int]:
    """After a call: r8d is the address the guest returned to; any other than ret leaves translated code there. Returns
    the code and the position of its rel32 to EXIT."""
    if not keep_flags:
        return b"\x41\x81\xf8" + i32(ret) + b"\x0f\x85" + b"\0\0\0\0", 9  # cmp r8d, ret; jne EXIT
    code = (b"\x49\x89\xc9"                    # mov r9, rcx
            + b"\x41\x8d\x88" + i32(-ret)      # lea ecx, [r8-ret]
            + b"\x67\xe3\x08"                  # jecxz over the next two
            + b"\x44\x89\xc9" + b"\xe9\0\0\0\0"  # mov ecx, r9d; jmp EXIT
            + b"\x44\x89\xc9")                 # mov ecx, r9d
    return code, 17


def is_call(raw: bytes) -> bool:
    """A near call, whatever prefixes it has."""
    at = 0
    while raw[at] in PREFIXES:
        at += 1
    return raw[at] == 0xE8 or raw[at] == 0xFF and (raw[at + 1] >> 3) & 7 == 2


def fallback(addr: int) -> Out:
    return Out(b"\x41\xb8" + i32(addr) + b"\xe9\0\0\0\0", ((7, FALLBACK),), ends=True)  # mov r8d, addr; jmp


def translate(raw: bytes, addr: int, keep_flags: bool) -> Out:
    """The x64 code of the instruction raw at addr. keep_flags: the flags are read after this call returns."""
    at, fs, rep, lock, op16 = 0, False, 0, False, False
    while raw[at] in PREFIXES:
        p = raw[at]
        if p == 0x64:
            fs = True
        elif p == 0x66:
            op16 = True
        elif p in (0xF2, 0xF3):
            rep = p
        elif p == 0xF0:
            lock = True
        elif p in (0x65, 0x67):
            raise Fallback("gs: or 16-bit addressing")
        at += 1
    op, nxt = raw[at], addr + len(raw)
    if rep and op in STRIP_REP:
        rep = 0
    pre = (b"\xf0" if lock else b"") + (bytes((rep,)) if rep else b"") + (b"\x66" if op16 else b"")

    if op == 0x0F:
        return two_byte(raw, addr, at + 1, pre, rep, fs, op16)
    if op in ONE_MODRM:
        ext = (raw[at + 1] >> 3) & 7
        if op == 0xFF and ext >= 2:
            return group_ff(raw, addr, at + 1, ext, fs, op16, keep_flags)
        if op == 0x8F:
            if ext != 0 or op16:
                raise Fallback("pop form")
            if raw[at + 1] >> 6 == 3:
                return pop_reg(raw[at + 1] & 7)
            return Out(LOAD_R8 + r8_with_memory(0x89, raw, at + 1, fs, 4) + LEA_POP)
        if op in (0x8C, 0x8E):
            raise Fallback("segment register")
        if op == 0x82:
            op = 0x80
        if raw[at + 1] >> 6 != 3 and (op, ext) in ((0xD9, 4), (0xD9, 6), (0xDD, 4), (0xDD, 6)):
            raise Fallback("x87 environment")
        if one_classes(op) == ("b", "b") and ext >= 4 and raw[at + 1] & 0xC7 in (0x04, 0x44, 0x84) and raw[at + 2] & 7 == 4:
            return high_byte_and_stack(op, pre, raw, at + 1, ext - 4, fs)
        return Out(with_modrm(pre, bytes((op,)), raw, at + 1, one_classes(op), fs, op == 0x8D))
    if op in PLAIN:
        if fs:
            raise Fallback("fs: string instruction")
        return Out(pre + raw[at:])
    if 0x40 <= op <= 0x4F:  # inc, dec: the one-byte forms are REX prefixes in 64-bit code
        r = op & 7
        return Out(pre + (b"\x41" if r == 4 else b"") + bytes((0xFF, 0xC0 | (op & 8) | (7 if r == 4 else r))))
    if op16 and not (0x90 <= op <= 0x97 or 0xA0 <= op <= 0xA3 or 0xB8 <= op <= 0xBF):
        raise Fallback("16-bit form")
    if 0x50 <= op <= 0x57:
        return push_reg(op & 7)
    if 0x58 <= op <= 0x5F:
        return pop_reg(op & 7)
    if op == 0x68 or op == 0x6A:
        imm = raw[at + 1:at + 5] if op == 0x68 else i32(raw[at + 1] - 256 if raw[at + 1] & 0x80 else raw[at + 1])
        return Out(b"\x41\xc7\x47\xfc" + imm + LEA_PUSH)
    if 0x70 <= op <= 0x7F or op == 0xEB:
        target = (nxt + (raw[at + 1] - 256 if raw[at + 1] & 0x80 else raw[at + 1])) & 0xFFFFFFFF
        long = b"\xe9" if op == 0xEB else bytes((0x0F, op + 0x10))
        return Out(jump=(bytes((op,)), long, target), ends=op == 0xEB)
    if op == 0xE9:
        return Out(jump=(b"\xeb", b"\xe9", (nxt + s32(int.from_bytes(raw[at + 1:at + 5], "little"))) & 0xFFFFFFFF), ends=True)
    if op == 0xE8:
        target = (nxt + s32(int.from_bytes(raw[at + 1:at + 5], "little"))) & 0xFFFFFFFF
        head = push_return(nxt) + b"\xe8\0\0\0\0"
        check, rel = return_check(nxt, keep_flags)
        return Out(head + check, ((len(head) - 4, target), (len(head) + rel, EXIT)), ret_site=nxt)
    if op in (0xC2, 0xC3):
        n = 4 + (int.from_bytes(raw[at + 1:at + 3], "little") if op == 0xC2 else 0)
        lea = b"\x45\x8d\x7f" + bytes((n,)) if n <= 127 else b"\x45\x8d\xbf" + i32(n)
        return Out(LOAD_R8 + lea + b"\xc3", ends=True)
    if op == 0xC9:  # mov r8d, [rbp]; lea r15d, [rbp+4]; mov ebp, r8d
        return Out(b"\x44\x8b\x45\x00\x44\x8d\x7d\x04\x44\x89\xc5")
    if 0x90 < op <= 0x97:
        return Out(pre + (b"\x41\x97" if op == 0x94 else raw[at:at + 1]))
    if 0xB8 <= op <= 0xBF:
        return Out(pre + (b"\x41\xbf" if op == 0xBC else raw[at:at + 1]) + raw[at + 1:])
    if 0xA0 <= op <= 0xA3:  # moffs: as the ModRM form
        _, a32, operand = memory(0, 0x05, 0, int.from_bytes(raw[at + 1:at + 5], "little"), fs)
        return Out(pre + (b"\x67" if a32 else b"") + (b"\x41" if fs else b"") + bytes(((0x8A, 0x8B, 0x88, 0x89)[op & 3],)) + operand)
    if 0xE0 <= op <= 0xE3:  # loop, jecxz: rel8 only, so over a jump
        target = (nxt + (raw[at + 1] - 256 if raw[at + 1] & 0x80 else raw[at + 1])) & 0xFFFFFFFF
        return Out(b"\x67" + bytes((op,)) + b"\x02\xeb\x05\xe9\0\0\0\0", ((6, target),))
    if op in (0xFC, 0xFD):  # cld, std: and lift_ctx.df, which the stubs go by
        return Out(raw[at:at + 1] + b"\x41\xc6\x45" + bytes((DF_OFF, op & 1)))
    if op in (0xC4, 0xC5):
        return vex(raw, at, pre, fs)
    raise Fallback(f"opcode {op:02x}")


def rorx(dst: int, src: int, count: int) -> bytes:
    """rorx dst32, src32, count: writes no flags. dst 8 is r8d."""
    return bytes((0xC4, 0x63 if dst == 8 else 0xE3, 0x7B, 0xF0, 0xC0 | (dst & 7) << 3 | src, count))


def high_byte_and_stack(op: int, pre: bytes, raw: bytes, at: int, low: int, fs: bool) -> Out:
    """An 8-bit instruction of ah, ch, dh or bh (bits 8-15 of register low) and an operand on the stack: esp's
    register needs a REX prefix, with which those four do not exist, so the byte goes through r8b."""
    modrm, sib, disp, end = split_modrm(raw, at)
    _, a32, operand = memory(0, modrm, sib, disp, fs)
    a32 = b"\x67" if a32 else b""
    if op in (0x88, 0x38, 0x3A, 0x84):  # the register is only read: r8b = it, then the instruction with r8b
        return Out(rorx(8, low, 8) + pre + a32 + bytes((0x45, op)) + operand + raw[end:])
    if op == 0x8A:  # movzx r8d, byte [m]; rorx r, r, 8; mov r's low byte, r8b; rorx r, r, 24
        return Out(a32 + b"\x45\x0f\xb6" + operand + rorx(low, low, 8) + bytes((0x44, 0x88, 0xC0 | low)) + rorx(low, low, 24))
    raise Fallback("ah, ch, dh or bh with esp")


def vex(raw: bytes, at: int, pre: bytes, fs: bool) -> Out:
    """A VEX instruction: the same bytes unless its memory operand is on the stack or at an absolute address."""
    if raw[at + 1] >> 6 != 3:
        raise Fallback("les or lds")
    m = at + (3 if raw[at] == 0xC5 else 4)
    if raw[m - 1] == 0x77 and m == len(raw):
        return Out(pre + raw[at:])  # vzeroupper, vzeroall
    modrm, sib, disp, end = split_modrm(raw, m)
    if modrm >> 6 == 3:
        return Out(pre + raw[at:])
    rexb, a32, operand = memory((modrm >> 3) & 7, modrm, sib, disp, fs)
    if rexb:
        raise Fallback("VEX with esp")
    return Out(pre + (b"\x67" if a32 else b"") + raw[at:m] + operand + raw[end:])


def push_reg(r: int) -> Out:
    return Out((b"\x45\x89\x7f\xfc" if r == 4 else bytes((0x41, 0x89, 0x47 | r << 3, 0xFC))) + LEA_PUSH)


def pop_reg(r: int) -> Out:
    return Out(b"\x45\x8b\x3f" if r == 4 else bytes((0x41, 0x8B, 0x07 | r << 3)) + LEA_POP)


def group_ff(raw: bytes, addr: int, at: int, ext: int, fs: bool, op16: bool, keep_flags: bool) -> Out:
    """ff /2 call, /4 jmp, /6 push of an r/m operand."""
    if op16 or ext in (3, 5, 7):
        raise Fallback("far or 16-bit ff form")
    if raw[at] >> 6 == 3:
        r = raw[at] & 7
        if ext == 6:
            return push_reg(r)
        load = b"\x45\x8b\xc7" if r == 4 else bytes((0x44, 0x8B, 0xC0 | r))  # mov r8d, r32
    else:
        load = r8_with_memory(0x8B, raw, at, fs)
    if ext == 6:
        return Out(load + STORE_R8 + LEA_PUSH)
    if ext == 4:
        return Out(load + b"\x43\xff\x24\xc4", ends=True)  # jmp [r12+r8*8]
    nxt = addr + len(raw)
    head = load + MAP_R9 + push_return(nxt) + b"\x41\xff\xd1"  # call r9
    check, rel = return_check(nxt, keep_flags)
    return Out(head + check, ((len(head) + rel, EXIT),), ret_site=nxt)


def two_byte(raw: bytes, addr: int, at: int, pre: bytes, rep: int, fs: bool, op16: bool) -> Out:
    op = raw[at]
    if 0x80 <= op <= 0x8F:
        if op16:
            raise Fallback("16-bit form")
        target = (addr + len(raw) + s32(int.from_bytes(raw[at + 1:at + 5], "little"))) & 0xFFFFFFFF
        return Out(jump=(bytes((op - 0x10,)), bytes((0x0F, op)), target))
    if op in TWO_FALLBACK:
        raise Fallback(f"opcode 0f {op:02x}")
    if op in TWO_PLAIN:
        if op == 0xCC:  # bswap esp
            return Out(pre + b"\x41\x0f\xcf")
        return Out(pre + raw[at - 1:])
    if op in (0x38, 0x3A):
        return Out(with_modrm(pre, raw[at - 1:at + 2], raw, at + 2, three_classes(op, raw[at + 1]), fs))
    modrm = raw[at + 1]
    if op == 0xAE and modrm >> 6 != 3 and (modrm >> 3) & 7 not in (2, 3, 7):
        raise Fallback("fxsave, fxrstor or xsave")
    if op == 0xC7 and (modrm >> 6 == 3 or (modrm >> 3) & 7 != 1):
        raise Fallback("0f c7 form")
    out = with_modrm(pre, raw[at - 1:at + 1], raw, at + 1, two_classes(op, rep != 0), fs)
    if op in (0xA3, 0xAB, 0xB3, 0xBB) and modrm >> 6 != 3 and b"\x67" not in out[:len(pre) + 1]:
        out = pre + b"\x67" + out[len(pre):]  # a bit offset in a register moves the address: it may wrap
    return Out(out)
