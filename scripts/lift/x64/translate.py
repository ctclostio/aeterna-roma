"""Translates the game's x86 code to x64 machine code: every instruction of every function the live build has (the
inventory and port/lifted_live/extra_functions.tsv), each at its own address, in guest address order (encode.py).

    python scripts/lift/x64/translate.py [--jobs N] [--out FILE]

Writes generated/lifted/x64/game_x64.bin, which live.exe --x64 1 maps (port/lifted_live/x64_rt.h has its layout):

    header      magic, sizes and offsets
    code        the islands, then the translated instructions
    guest, host per translated instruction, ascending: its guest address and its code's offset
    probes      the addresses of the probes built in, which must be lifted.dll's (scripts/lift/live_probes.py)

build_live.py makes it again (ensure) when anything it is made from has changed.

A guest call is a host call, so a return is predicted as the original's is; after it the code checks that the guest
returned to that call and otherwise leaves translated code with the address it did return to. That check writes the
flags, which is allowed where nothing reads them after the return: reads_flags finds the returns where something does.

Control leaves translated code at the islands: EXIT (go on at r8d: no translated code there, or a return to another
place) and FALLBACK (run the instruction at r8d in its lifted function: encode.Fallback, or a fault).

Nothing generated here is committed: it is made from the user's own copy of the game's DLL.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import struct
import sys
import time
from collections import Counter
from multiprocessing import Pool
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE), str(HERE.parent)]

import encode  # noqa: E402
import live_extra  # noqa: E402
import live_probes  # noqa: E402
from image import GENERATED, IMAGE_BASE, load_functions, load_image  # noqa: E402

OUT = GENERATED / "x64" / "game_x64.bin"
MAGIC = 0x34365841  # "AX64"
VERSION = 2
# magic, version, code offset, code size, instructions, guest offset, host offset, functions, probes offset, probes
HEADER = struct.Struct("<10I")
PAGE = 4096
# The start of the code: jmp [r12+disp32] through live.exe's table below the map, 16 bytes each (x64_rt.h X64_SLOT_*).
SLOTS = {encode.EXIT: -0x1080, encode.FALLBACK: -0x1078, encode.PROBE: -0x1070}
ISLANDS = {t: 16 * k for k, t in enumerate(SLOTS)}
NOPS = [b"", b"\x90", b"\x66\x90", b"\x0f\x1f\x00", b"\x0f\x1f\x40\x00", b"\x0f\x1f\x44\x00\x00", b"\x66\x0f\x1f\x44\x00\x00",
        b"\x0f\x1f\x80\x00\x00\x00\x00", b"\x0f\x1f\x84\x00\x00\x00\x00\x00"]
FLAG_BITS = {"CF": 1, "PF": 2, "AF": 4, "ZF": 8, "SF": 16, "OF": 32}
ALL_FLAGS = 63
# The functions that read a flag they are called with: the x87 cores of the CRT's acos, asin and log10, each called from
# one place with the flags set for it (check_x64.py entries finds them again and that there is no other).
FLAG_ENTRIES = frozenset((0x116A0C88, 0x116A0D98, 0x116B8348))
# The functions whose callers read the flags they return: the CRT's tests of a double's exponent, which call nothing and
# write every flag. The other calls with a flag read behind them never return (_amsg_exit, _invoke_watson, the
# invalid-parameter ends): what follows them is data or another function.
FLAG_RESULTS = frozenset((0x116B3215, 0x116B3258))
NO_RETURN = frozenset((0x1168D37F, 0x11687A16, 0x116BEBF1, 0x116879F9))
SHIFTS = frozenset(("shl", "shr", "sar", "rol", "ror", "rcl", "rcr", "shld", "shrd"))


def all_functions() -> list:
    """The live build's functions: the inventory and the extra functions, ascending."""
    return sorted([*load_functions(), *live_extra.load_extra()], key=lambda f: f.addr)


def partitions(functions, parts: int) -> list[list[tuple[int, int]]]:
    """The distinct body ranges cut into about parts runs of equal size, only where no range spans the cut."""
    ranges = sorted({r for f in functions for r in f.ranges})
    want = sum(hi - lo for lo, hi in ranges) // parts + 1
    out, cur, size, top = [], [], 0, 0
    for lo, hi in ranges:
        if cur and size >= want and lo >= top:
            out.append(cur)
            cur, size = [], 0
        cur.append((lo, hi))
        size += hi - lo
        top = max(top, hi)
    return [*out, cur] if cur else out


_state: dict = {}


def _init(entries: frozenset, probes: dict) -> None:
    import capstone  # noqa: PLC0415
    _state.update(entries=entries, probes=probes, image=load_image(),
                  md=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32),
                  detail=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32))
    _state["detail"].detail = True


def flag_effect(addr: int) -> tuple[int, int, str, int, int]:
    """(flags read, flags surely written, kind, target, size) of the instruction at addr. kind: next, jump, branch,
    ret (or an indirect jump), end (a call, a trap)."""
    from capstone import x86_const as X  # noqa: PLC0415
    known = _state.setdefault("effects", {})
    if addr in known:
        return known[addr]
    off = addr - IMAGE_BASE
    ins = next(_state["detail"].disasm(_state["image"][off:off + 16], addr, 1), None)
    if ins is None:
        known[addr] = (0, 0, "end", 0, 1)
        return known[addr]
    m, reads, writes, kind, target = ins.mnemonic.split()[-1], 0, 0, "next", 0
    if m in ("fcomi", "fucomi", "fcompi", "fucompi", "test", "cmp"):  # capstone lacks the flags of some TEST forms
        writes = ALL_FLAGS
    elif m.startswith("fcmov") or m in ("lahf", "pushfd", "pushf"):
        reads = ALL_FLAGS
    elif not m.startswith("f") and m not in ("wait", "emms"):  # capstone's eflags field holds FPU flags for x87
        for name, bit in FLAG_BITS.items():
            if ins.eflags & getattr(X, f"X86_EFLAGS_TEST_{name}"):
                reads |= bit
            if any(ins.eflags & getattr(X, f"X86_EFLAGS_{how}_{name}", 0) for how in ("MODIFY", "RESET", "SET", "UNDEFINED")):
                writes |= bit
        if m in SHIFTS and (ins.operands[-1].type != X.X86_OP_IMM or ins.operands[-1].imm & 31 == 0):
            writes = 0  # a count of 0 writes nothing
    if m.startswith("ret"):
        kind = "ret"
    elif m in ("call", "int3", "int", "hlt", "ud2", "iretd"):
        kind = "end"
        if m == "call" and ins.operands[0].type == X.X86_OP_IMM and ins.operands[0].imm & 0xFFFFFFFF in FLAG_ENTRIES:
            reads = ALL_FLAGS
    elif m.startswith(("j", "loop")):
        if ins.operands[0].type == X.X86_OP_IMM:
            kind, target = "jump" if m == "jmp" else "branch", ins.operands[0].imm & 0xFFFFFFFF
        else:
            kind = "ret"
    known[addr] = (reads, writes, kind, target, ins.size)
    return known[addr]


def reads_flags(site: int) -> bool:
    """Whether the code at site may read a flag before it writes it. A call ends a path unless it is one of
    FLAG_ENTRIES, and so does a return: no other function reads a flag it is called with, and the flags a function returns
    are read only after calls of FLAG_RESULTS, which set them themselves (check_x64.py entries)."""
    todo, seen = [(site, ALL_FLAGS)], {}
    while todo:
        addr, live = todo.pop()
        while live and seen.get(addr, 0) & live != live:
            seen[addr] = seen.get(addr, 0) | live
            reads, writes, kind, target, size = flag_effect(addr)
            if reads & live or len(seen) > 4000:
                return True
            live &= ~writes
            if kind in ("ret", "end"):
                break
            if kind == "branch":
                todo.append((target, live))
            addr = target if kind == "jump" else addr + size
    return False


def _part(job) -> dict:
    """Translates one partition. Positions are offsets in this partition's code."""
    index, ranges = job
    image, md, entries, probes = _state["image"], _state["md"], _state["entries"], _state["probes"]
    sizes: dict[int, int] = {}
    for lo, hi in ranges:
        for addr, size, _, _ in md.disasm_lite(image[lo - IMAGE_BASE:hi - IMAGE_BASE], lo):
            sizes[addr] = size
    addrs = sorted(sizes)
    pieces, why, flagged = [], Counter(), []
    where = {a: k for k, a in enumerate(addrs)}
    for k, addr in enumerate(addrs):
        size = sizes[addr]
        raw = image[addr - IMAGE_BASE:addr - IMAGE_BASE + size]
        keep = False
        if encode.is_call(raw):
            keep = reads_flags(addr + size)
            if keep:
                flagged.append(addr + size)
        try:
            out = encode.translate(raw, addr, keep)
        except encode.Fallback as reason:
            why[str(reason)] += 1
            out = encode.fallback(addr)
        code, rels, jump = out.code, list(out.rels), out.jump
        lead = encode.POLL if addr in entries else b""
        if addr in probes:  # mov r8d, index; call PROBE
            lead += b"\x41\xb8" + encode.i32(probes[addr]) + b"\xe8\0\0\0\0"
            rels = [(-4, encode.PROBE), *rels]  # the last field of lead
        after = None
        if not out.ends and (k + 1 == len(addrs) or addrs[k + 1] != addr + size):
            after = addr + size
        pieces.append([lead, code, rels, jump, after])

    def layout(short: list[bool]) -> list[int]:
        pos, at = [], 0
        for k, addr in enumerate(addrs):
            if addr in entries:
                at = (at + 15) & ~15
            pos.append(at)
            lead, code, _, jump, after = pieces[k]
            at += len(lead) + (len(code) if jump is None else 2 if short[k] else len(jump[1]) + 4) + (5 if after is not None else 0)
        return [*pos, at]

    short = [False] * len(addrs)
    pos = layout(short)
    for k, piece in enumerate(pieces):
        jump = piece[3]
        if jump is not None and jump[2] in where:
            short[k] = abs(pos[where[jump[2]]] - pos[k]) < 100
    while True:
        pos, bad = layout(short), 0
        for k, piece in enumerate(pieces):
            if short[k]:
                d = pos[where[piece[3][2]]] - (pos[k] + len(piece[0]) + 2)
                if not -128 <= d <= 127:
                    short[k], bad = False, bad + 1
        if not bad:
            break

    code = bytearray(pos[-1])
    rel_at, rel_to = [], []
    for k, addr in enumerate(addrs):
        lead, body, rels, jump, after = pieces[k]
        at = pos[k]
        code[at:at + len(lead)] = lead
        at += len(lead)
        for p, target in rels:
            rel_at.append(at + p)
            rel_to.append(target)
        if jump is None:
            code[at:at + len(body)] = body
            at += len(body)
        elif short[k]:
            code[at] = jump[0][0]
            code[at + 1] = (pos[where[jump[2]]] - (at + 2)) & 0xFF
            at += 2
        else:
            code[at:at + len(jump[1])] = jump[1]
            at += len(jump[1])
            rel_at.append(at)
            rel_to.append(jump[2])
            at += 4
        if after is not None:
            code[at] = 0xE9
            rel_at.append(at + 1)
            rel_to.append(after)
            at += 5
        while at < pos[k + 1]:  # to the next function's alignment: control may fall through
            pad = min(pos[k + 1] - at, 8)
            code[at:at + pad] = NOPS[pad]
            at += pad
    return {"index": index, "code": bytes(code), "guest": np.array(addrs, np.uint32), "host": np.array(pos[:-1], np.uint32),
            "rel_at": np.array(rel_at, np.int64), "rel_to": np.array(rel_to, np.int64), "why": why, "flagged": flagged,
            "short": sum(short)}


def link(parts: list[dict]) -> tuple[bytearray, np.ndarray, np.ndarray, int]:
    """Puts the partitions after the islands and fills every rel32. Returns the code, the guest addresses, their code
    offsets and the number of guest addresses jumped to that have no translated code (each gets an exit of its own)."""
    code = bytearray(b"\xcc" * 64)
    for target, at in ISLANDS.items():
        code[at:at + 8] = b"\x41\xff\xa4\x24" + struct.pack("<i", SLOTS[target])  # jmp [r12+disp32]
    guest, host, rel_at, rel_to = [], [], [], []
    for p in parts:
        base = len(code)
        code += p["code"]
        code += b"\xcc" * (-len(code) % 64)
        guest.append(p["guest"])
        host.append(p["host"].astype(np.int64) + base)
        rel_at.append(p["rel_at"] + base)
        rel_to.append(p["rel_to"])
    guest, host, rel_at, rel_to = (np.concatenate(x) for x in (guest, host, rel_at, rel_to))
    if not (np.all(np.diff(guest.astype(np.int64)) > 0) and np.all(np.diff(host) > 0)):
        raise SystemExit("translate: addresses not ascending")
    lo, hi = int(guest[0]), int(guest[-1]) + 1
    table = np.zeros(hi - lo, np.int64)
    table[guest.astype(np.int64) - lo] = host
    dest = np.zeros(len(rel_to), np.int64)
    for target, at in ISLANDS.items():
        dest[rel_to == target] = at
    inside = (rel_to >= lo) & (rel_to < hi)
    dest[inside] = table[rel_to[inside] - lo]
    missing = (dest == 0) & (rel_to >= 0)
    lost = sorted({int(t) for t in rel_to[missing]})
    if lost:
        where = {}
        for t in lost:  # mov r8d, t; jmp EXIT
            where[t] = len(code)
            code += b"\x41\xb8" + encode.i32(t) + b"\xe9" + struct.pack("<i", ISLANDS[encode.EXIT] - (len(code) + 11))
            code += b"\xcc" * (-len(code) % 16)
        dest[missing] = [where[int(t)] for t in rel_to[missing]]
    disp = dest - (rel_at + 4)
    if np.any(np.abs(disp) >= 1 << 31):
        raise SystemExit("translate: a jump is out of reach")
    view = np.frombuffer(code, np.uint8)
    for k in range(4):
        view[rel_at + k] = (disp >> (8 * k)) & 0xFF
    return code, guest, host.astype(np.uint32), len(lost)


def stamp(functions, probes) -> str:
    """sha256 of what a translation is made from: this module and encode.py, capstone, the image, the functions, the probes."""
    import capstone  # noqa: PLC0415
    h = hashlib.sha256(load_image())
    for path in (HERE / "encode.py", HERE / "translate.py"):
        h.update(path.read_bytes().replace(b"\r\n", b"\n"))
    h.update(repr((VERSION, capstone.__version__, [(f.addr, f.ranges) for f in functions], list(probes))).encode())
    return h.hexdigest()


def ensure(probes, jobs: int = 12) -> str:
    """Makes the translation at OUT unless it is up to date; says which."""
    try:
        if json.loads(OUT.with_suffix(".json").read_text(encoding="utf-8"))["stamp"] == stamp(all_functions(), probes) and OUT.exists():
            return "up to date"
    except (OSError, KeyError, ValueError):
        pass
    make(probes, jobs, OUT)
    return "made"


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--jobs", type=int, default=12)
    ap.add_argument("--out", type=Path, default=OUT)
    args = ap.parse_args(argv)
    make(live_probes.load_defaults(), args.jobs, args.out)
    return 0


def make(probe_addrs, jobs: int, out: Path) -> None:
    t0 = time.perf_counter()
    functions = all_functions()
    probes = {a: i for i, a in enumerate(probe_addrs)}
    work = list(enumerate(partitions(functions, jobs * 6)))
    with Pool(jobs, _init, (frozenset(f.addr for f in functions), probes)) as pool:
        parts = sorted(pool.imap_unordered(_part, work), key=lambda p: p["index"])
    t1 = time.perf_counter()
    code, guest, host, lost = link(parts)
    code_at = PAGE
    guest_at = (code_at + len(code) + PAGE - 1) & ~(PAGE - 1)
    host_at = guest_at + 4 * len(guest)
    out.parent.mkdir(parents=True, exist_ok=True)
    tmp = out.with_suffix(".tmp")
    with open(tmp, "wb") as f:
        f.write(HEADER.pack(MAGIC, VERSION, code_at, len(code), len(guest), guest_at, host_at, len(functions),
                            host_at + 4 * len(guest), len(probes)).ljust(code_at, b"\0"))
        f.write(bytes(code).ljust(guest_at - code_at, b"\xcc"))
        f.write(guest.tobytes())
        f.write(host.tobytes())
        f.write(np.array(probe_addrs, np.uint32).tobytes())
    tmp.replace(out)
    why, flagged = Counter(), []
    for p in parts:
        why.update(p["why"])
        flagged += p["flagged"]
    stats = {"functions": len(functions), "instructions": len(guest), "code_bytes": len(code), "guest_bytes": int(
        sum(hi - lo for lo, hi in {r for f in functions for r in f.ranges})), "fallback": why.most_common(),
        "no_translated_target": lost, "short_jumps": sum(p["short"] for p in parts),
        "flags_read_after_return": [f"{a:08x}" for a in sorted(flagged)],
        "sha256": hashlib.sha256(code).hexdigest(), "stamp": stamp(functions, probe_addrs)}
    out.with_suffix(".json").write_text(json.dumps(stats, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(f"{len(functions)} functions, {len(guest)} instructions: {len(code) / 1e6:.1f} MB of x64 code from "
          f"{stats['guest_bytes'] / 1e6:.1f} MB; {sum(why.values())} instructions run lifted; {lost} targets without code; "
          f"flags kept after {len(flagged)} returns; translate {t1 - t0:.1f} s, link and write "
          f"{time.perf_counter() - t1:.1f} s -> {out}")
    for reason, n in why.most_common(40):
        print(f"  {n:6d} {reason}")


if __name__ == "__main__":
    sys.exit(main())
