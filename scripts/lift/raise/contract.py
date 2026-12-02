"""What the image's callers of a function read of the state it leaves: its observable contract, from the image's
bytes (docs/m5_method_proposal.md, M5's "flags and FPU state only where a caller reads them").

For each function: its direct call sites (E8 rel32 at an instruction of a known function) and tail jumps (E9 rel32),
and the places that hold its address as a 32-bit value (an immediate in code, or data such as a vtable): calls
through those cannot be followed here. At each direct call's return address, a forward walk over the caller's
instructions (capstone, implicit operands included) finds which of CF PF AF ZF SF OF, EAX, ECX and EDX an
instruction reads before one writes it, on any path. A write of a part of a register (CL, CX) is not taken as
writing the register. A later call in the caller may take ECX and EDX as arguments (counted apart, 'next_call') and
is taken as writing EAX, ECX, EDX and the flags. A return, an indirect jump or a jump out of the function ends the walk: at a
return EAX and EDX may be the caller's result (counted as 'ret'), the flags and ECX are not read under the
calling convention; an indirect jump is counted as 'escapes' (not followed).

    python scripts/lift/raise/contract.py <entry> [<entry> ...] [--json PATH]
"""
from __future__ import annotations

import argparse
import bisect
import json
import re
import struct
import sys
from functools import lru_cache
from pathlib import Path

LIFT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(LIFT))

from capstone import x86_const as X  # noqa: E402

from image import IMAGE_BASE, load_functions, load_image  # noqa: E402
from meta import decode  # noqa: E402

FLAG_BITS = {
    "cf": (X.X86_EFLAGS_TEST_CF, X.X86_EFLAGS_MODIFY_CF | X.X86_EFLAGS_RESET_CF | X.X86_EFLAGS_SET_CF | X.X86_EFLAGS_UNDEFINED_CF),
    "pf": (X.X86_EFLAGS_TEST_PF, X.X86_EFLAGS_MODIFY_PF | X.X86_EFLAGS_RESET_PF | X.X86_EFLAGS_SET_PF | X.X86_EFLAGS_UNDEFINED_PF),
    "af": (X.X86_EFLAGS_TEST_AF, X.X86_EFLAGS_MODIFY_AF | X.X86_EFLAGS_RESET_AF | X.X86_EFLAGS_SET_AF | X.X86_EFLAGS_UNDEFINED_AF),
    "zf": (X.X86_EFLAGS_TEST_ZF, X.X86_EFLAGS_MODIFY_ZF | X.X86_EFLAGS_RESET_ZF | X.X86_EFLAGS_SET_ZF | X.X86_EFLAGS_UNDEFINED_ZF),
    "sf": (X.X86_EFLAGS_TEST_SF, X.X86_EFLAGS_MODIFY_SF | X.X86_EFLAGS_RESET_SF | X.X86_EFLAGS_SET_SF | X.X86_EFLAGS_UNDEFINED_SF),
    "of": (X.X86_EFLAGS_TEST_OF, X.X86_EFLAGS_MODIFY_OF | X.X86_EFLAGS_RESET_OF | X.X86_EFLAGS_SET_OF | X.X86_EFLAGS_UNDEFINED_OF),
}
REG = {}
for _name, _parts in (("eax", ("EAX", "AX", "AL", "AH")), ("ecx", ("ECX", "CX", "CL", "CH")), ("edx", ("EDX", "DX", "DL", "DH"))):
    for _p in _parts:
        REG[getattr(X, "X86_REG_" + _p)] = (_name, _p.startswith("E"))
ITEMS = ("cf", "pf", "af", "zf", "sf", "of", "eax", "ecx", "edx")


@lru_cache(maxsize=1)
def spans():
    rows = sorted((lo, hi, f) for f in load_functions() for lo, hi in f.ranges)
    return [r[0] for r in rows], rows


def owner(addr: int):
    los, rows = spans()
    i = bisect.bisect_right(los, addr) - 1
    return rows[i][2] if i >= 0 and addr < rows[i][1] else None


@lru_cache(maxsize=4096)
def insns_of(fn) -> dict:
    return {i.address: i for i in decode(fn)[0]}


def effects(i) -> tuple[set, set]:
    """(items the instruction reads, items it writes whole)."""
    reads, writes = set(), set()
    rd, wr = i.regs_access()
    mnem = i.mnemonic.split()[-1]
    same = len(i.operands) == 2 and all(o.type == X.X86_OP_REG for o in i.operands) and \
        i.operands[0].reg == i.operands[1].reg
    for r in rd:
        if r in REG and not (same and mnem in ("xor", "sub", "sbb")):  # xor r, r: no use of r's value
            reads.add(REG[r][0])
    for r in wr:
        if r in REG and REG[r][1]:
            writes.add(REG[r][0])
    for name, (test, write) in FLAG_BITS.items():
        if i.eflags & test:
            reads.add(name)
        if i.eflags & write:
            writes.add(name)
    return reads, writes


def after_return(fn, ret: int) -> dict:
    """What the caller reads, at or after the return address, before writing it."""
    code = insns_of(fn)
    seen, read, ends = {}, set(), {"ret": set(), "escapes": set(), "next_call": set()}
    work = [(ret, frozenset(ITEMS))]
    while work:
        addr, pending = work.pop()
        if not pending:
            continue
        if addr not in code or not fn.contains(addr):
            ends["escapes"] |= pending
            continue
        if seen.get(addr, frozenset()) >= pending:
            continue
        seen[addr] = seen.get(addr, frozenset()) | pending
        i = code[addr]
        mnem = i.mnemonic.split()[-1]
        nxt = addr + i.size
        if mnem == "call":
            ends["next_call"] |= pending & {"ecx", "edx"}
            work.append((nxt, pending - {"eax", "ecx", "edx", *FLAG_BITS}))
            continue
        r, w = effects(i)
        read |= pending & r
        rest = pending - w
        if mnem in ("ret", "retn"):
            ends["ret"] |= rest & {"eax", "edx"}
            continue
        if mnem == "jmp" or mnem.startswith("j") or mnem.startswith("loop"):
            o = i.operands[0]
            if o.type != X.X86_OP_IMM:
                ends["escapes"] |= rest
                continue
            work.append((o.imm & 0xFFFFFFFF, rest))
            if mnem != "jmp":
                work.append((nxt, rest))
            continue
        if mnem in ("int3", "ud2", "hlt"):
            continue
        work.append((nxt, rest))
    return {"reads": sorted(read, key=ITEMS.index), "next_call": sorted(ends["next_call"], key=ITEMS.index),
            "ret": sorted(ends["ret"], key=ITEMS.index), "escapes": sorted(ends["escapes"], key=ITEMS.index)}


@lru_cache(maxsize=1)
def branch_sites() -> dict:
    """Target -> [(kind, site)] for every E8/E9 rel32 at an instruction start of a known function."""
    image = load_image()
    out = {}
    for m in re.finditer(rb"[\xe8\xe9]", image):
        pos = m.start()
        if pos + 5 > len(image):
            break
        site = IMAGE_BASE + pos
        target = (site + 5 + struct.unpack_from("<i", image, pos + 1)[0]) & 0xFFFFFFFF
        out.setdefault(target, []).append(("call" if image[pos] == 0xE8 else "jmp", site))
    return out


def contract(entry: int) -> dict:
    image = load_image()
    calls, jumps, per_site = [], [], []
    for kind, site in branch_sites().get(entry, []):
        fn = owner(site)
        if fn is None or site not in insns_of(fn) or insns_of(fn)[site].size != 5:
            continue
        (calls if kind == "call" else jumps).append(site)
        if kind == "call":
            per_site.append({"site": f"{site:08x}", "caller": f"{fn.addr:08x}", **after_return(fn, site + 5)})
    needle = struct.pack("<I", entry)
    refs_code, refs_data, k = [], [], image.find(needle)
    while k >= 0:
        a = IMAGE_BASE + k
        fn = owner(a)
        (refs_code if fn is not None else refs_data).append(f"{a:08x}")
        k = image.find(needle, k + 1)
    union = sorted({x for s in per_site for x in s["reads"]}, key=ITEMS.index)
    flags_read = sum(any(x in FLAG_BITS for x in s["reads"]) for s in per_site)
    return {"entry": f"{entry:08x}", "direct_calls": len(calls), "tail_jumps": len(jumps),
            "address_in_code": refs_code[:20], "address_in_data": refs_data[:20],
            "n_address_in_code": len(refs_code), "n_address_in_data": len(refs_data),
            "read_after_return_any_site": union, "sites_reading_a_flag": flags_read,
            "sites_reading_ecx_or_edx": sum(any(x in ("ecx", "edx") for x in s["reads"]) for s in per_site),
            "sites_passing_ecx_or_edx_to_a_call": sum(bool(s["next_call"]) and not any(x in ("ecx", "edx") for x in s["reads"])
                                                      for s in per_site),
            "sites_with_a_flag_escaping": sum(any(x in FLAG_BITS for x in s["escapes"]) for s in per_site),
            "sites": per_site}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("entries", nargs="+")
    ap.add_argument("--json", type=Path)
    args = ap.parse_args(argv)
    rows = [contract(int(e, 16)) for e in args.entries]
    for r in rows:
        print(f"{r['entry']}: {r['direct_calls']} calls, {r['tail_jumps']} tail jumps, address held in code "
              f"{r['n_address_in_code']} / data {r['n_address_in_data']}; read after a return: "
              f"{r['read_after_return_any_site'] or 'nothing'} ({r['sites_reading_a_flag']} sites read a flag, "
              f"{r['sites_reading_ecx_or_edx']} read ECX or EDX, {r['sites_passing_ecx_or_edx_to_a_call']} more may pass "
              f"them to a call; {r['sites_with_a_flag_escaping']} sites reach an indirect jump with a flag unwritten)")
    if args.json:
        args.json.write_text(json.dumps(rows, indent=1) + "\n", encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
