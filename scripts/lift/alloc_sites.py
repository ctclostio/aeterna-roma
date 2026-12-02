"""The guest's VirtualAlloc'd address space by allocation site, from a live.exe --alloc-sites file.

    python scripts/lift/alloc_sites.py <sites file> [--at MS] [--top N] [--json OUT]

live.exe --alloc-sites PATH (port/lifted_live/live_main.c, alloc_site_line) writes one line per successful guest call:
    A <ms> <thread> <result> <address> <bytes> <type> <protection> <return address candidates...>
    F <ms> <thread> <address> <bytes> <type>
An A line whose address argument is 0, or whose type has MEM_RESERVE (0x2000) and whose result lies in no allocation,
makes a new allocation: it takes the address space vm_alloc gives it, whole 64 KiB blocks (live_main.c,
vm_alloc_locked). An F line with
MEM_RELEASE (0x8000) gives an allocation back. Commits inside an allocation and decommits are counted as calls only:
this is address space, as the guest's 4 GiB ceiling counts it, not committed memory.

The candidates after the call's own return address are dwords of the guest stack that point into the image; one is
kept as a caller when the bytes before it decode (capstone) as a call instruction that ends at it, and is named by
the function of work/binary_contracts (function_contracts_part*.tsv, body_ranges) that holds the call. A site is the
call's own return address and the first SITE_DEPTH (--depth) callers kept, less those in the functions --skip names
(an allocator's own layers): a heuristic chain (a stale dword that follows a call is kept too), so a site names where
to look, not a proven call path.

Printed: the allocations, the address space they held at most and at the end (and at --at MS, ms from the DLL entry
call as the run's REACHED lines count it), and the sites with the most address space held at that time (--at, else at
the run's peak), with counts. --json writes the same as data.
"""
from __future__ import annotations

import argparse
import bisect
import csv
import json
import struct
import sys
from collections import defaultdict
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import image  # noqa: E402

SITE_DEPTH = 3
MEM_RESERVE, MEM_RELEASE = 0x2000, 0x8000


def load_functions() -> tuple[list[int], list[tuple[int, int, int]]]:
    """(starts, ranges): each body range of the binary contracts' functions as (lo, hi exclusive, entry), by lo."""
    ranges = []
    for part in sorted(image.CONTRACTS.glob("function_contracts_part*.tsv")):
        with part.open(newline="") as f:
            for row in csv.DictReader(f, delimiter="\t"):
                for span in row["body_ranges"].replace(";", ",").split(","):
                    if "-" in span:
                        lo, hi = span.strip().split("-")
                        ranges.append((int(lo, 16), int(hi, 16) + 1, int(row["address"], 16)))
    ranges.sort()
    return [r[0] for r in ranges], ranges


def function_of(addr: int, starts: list[int], ranges: list[tuple[int, int, int]]) -> int | None:
    i = bisect.bisect_right(starts, addr) - 1
    return ranges[i][2] if i >= 0 and ranges[i][0] <= addr < ranges[i][1] else None


class CallCheck:
    """Whether the bytes before a guest address decode as a call instruction that ends there."""

    def __init__(self) -> None:
        import capstone
        self.img = image.map_image(image.IMAGE_PATH.read_bytes())
        self.md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        self.cache: dict[int, bool] = {}

    def follows_call(self, ret: int) -> bool:
        if ret not in self.cache:
            off = ret - image.IMAGE_BASE
            ok = False
            for back in (5, 6, 2, 3, 4, 7):
                if off - back < 0:
                    continue
                insns = list(self.md.disasm(bytes(self.img[off - back:off]), ret - back, 1))
                if insns and insns[0].size == back and insns[0].mnemonic == "call":
                    ok = True
                    break
            self.cache[ret] = ok
        return self.cache[ret]


def parse(path: Path) -> list[tuple]:
    """The file's lines as ("A", ms, result, address, bytes, type, rets) and ("F", ms, address, bytes, type)."""
    out = []
    for line in path.read_text().splitlines():
        f = line.split()
        if not f:
            continue
        if f[0] == "A" and len(f) >= 8:
            out.append(("A", int(f[1]), int(f[3], 16), int(f[4], 16), int(f[5], 16), int(f[6], 16),
                        tuple(int(x, 16) for x in f[8:])))
        elif f[0] == "F" and len(f) == 6:
            out.append(("F", int(f[1]), int(f[3], 16), int(f[4], 16), int(f[5], 16)))
    return out


def blocks(address: int, size: int) -> int:
    """The bytes of whole 64 KiB blocks vm_alloc_locked reserves for a new allocation at address (0: anywhere)."""
    return ((size + (address & 0xFFFF) + 0xFFFF) >> 16) << 16


def profile(events: list[tuple], site_of, at: int | None = None) -> dict:
    """Address space by site over the run: the allocations, the most held at once and when, at the end, at `at`."""
    live: dict[int, tuple[int, tuple]] = {}
    starts: list[int] = []  # live's keys, sorted

    def inside(addr: int) -> bool:
        i = bisect.bisect_right(starts, addr) - 1
        return i >= 0 and addr < starts[i] + live[starts[i]][0]

    held = peak = 0
    peak_ms = 0
    by_site: dict[tuple, dict] = defaultdict(lambda: {"allocations": 0, "bytes_made": 0, "held": 0, "held_at_peak": 0,
                                                      "held_at": 0, "most": 0})
    snapshot_peak: dict[tuple, int] = {}
    snapshot_at: dict[tuple, int] | None = None
    calls = {"A": 0, "F": 0}
    for ev in events:
        calls[ev[0]] += 1
        if at is not None and snapshot_at is None and ev[1] > at:
            snapshot_at = {k: v["held"] for k, v in by_site.items()}
        if ev[0] == "A":
            _, ms, result, address, size, typ, rets = ev
            if address != 0 and (not typ & MEM_RESERVE or inside(result)):
                continue  # a commit inside an allocation (vm_alloc_locked: a new one has address 0 or MEM_RESERVE)
            site = site_of(rets)
            n = blocks(address if address else result, size)
            live[result] = (n, site)
            bisect.insort(starts, result)
            s = by_site[site]
            s["allocations"] += 1
            s["bytes_made"] += n
            s["held"] += n
            s["most"] = max(s["most"], s["held"])
            held += n
            if held > peak:
                peak, peak_ms = held, ms
                snapshot_peak = {k: v["held"] for k, v in by_site.items()}
        elif ev[4] & MEM_RELEASE and ev[2] in live:
            n, site = live.pop(ev[2])
            starts.remove(ev[2])
            by_site[site]["held"] -= n
            held -= n
    for site, s in by_site.items():
        s["held_at_peak"] = snapshot_peak.get(site, 0)
        s["held_at"] = (snapshot_at if snapshot_at is not None else {k: v["held"] for k, v in by_site.items()}).get(site, 0)
    return {"calls": calls, "allocations": sum(s["allocations"] for s in by_site.values()), "peak": peak, "peak_ms": peak_ms,
            "end": held, "at": at, "held_at": sum(s["held_at"] for s in by_site.values()) if at is not None else None,
            "sites": by_site}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("sites", type=Path)
    ap.add_argument("--at", type=int, help="ms from the DLL entry call: the sites' address space held then")
    ap.add_argument("--top", type=int, default=20)
    ap.add_argument("--depth", type=int, default=SITE_DEPTH, help="callers kept in a site (default %(default)s)")
    ap.add_argument("--skip", default="", help="function entries (hex, comma-separated) whose callers are dropped "
                    "from a site: an allocator's own layers, so that a site starts at the code that asked")
    ap.add_argument("--json", type=Path)
    args = ap.parse_args(argv)
    skip = {int(x, 16) for x in args.skip.split(",") if x.strip()}
    starts, ranges = load_functions()
    check = CallCheck()

    def site_of(rets: tuple) -> tuple:
        callers = [r for r in rets[1:] if check.follows_call(r) and function_of(r, starts, ranges) not in skip]
        return tuple([rets[0]] + callers[:args.depth]) if rets else ()

    events = parse(args.sites)
    p = profile(events, site_of, args.at)
    mib = 1 << 20
    print(f"{args.sites}: {p['calls']['A']} VirtualAlloc and {p['calls']['F']} VirtualFree calls; {p['allocations']} new "
          f"allocations; address space held at most {p['peak'] / mib:.1f} MiB (at {p['peak_ms']} ms), at the end "
          f"{p['end'] / mib:.1f} MiB" + (f", at {args.at} ms {p['held_at'] / mib:.1f} MiB" if args.at is not None else ""))
    key = "held_at" if args.at is not None else "held_at_peak"
    print(f"sites by address space held {'at ' + str(args.at) + ' ms' if args.at is not None else 'at the peak'} "
          f"(MiB; allocations; MiB made in all; most held at once); a site: the call's return address <- callers "
          f"(function entry)")
    rows = sorted(p["sites"].items(), key=lambda kv: -kv[1][key])
    for site, s in rows[:args.top]:
        names = " <- ".join(f"{r:08x} ({function_of(r, starts, ranges) or 0:08x})" for r in site)
        print(f"  {s[key] / mib:8.1f}  {s['allocations']:6d}  {s['bytes_made'] / mib:9.1f}  {s['most'] / mib:8.1f}  {names}")
    if args.json:
        args.json.write_text(json.dumps({**{k: v for k, v in p.items() if k != "sites"},
                                         "sites": [{"site": [f"{r:08x}" for r in site],
                                                    "functions": [f"{function_of(r, starts, ranges) or 0:08x}" for r in site],
                                                    **s} for site, s in rows]}, indent=1) + "\n", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
