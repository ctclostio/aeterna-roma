"""Compares two live.exe --lua-trace files (port/lifted_live/lua_bind.c): a lifted run's and a native run's.

    python scripts/lift/lua_trace.py compare A B [--context N]

Each line is a call at one of the adapted Lua API entries: the host thread (an id by first sight), the entry, the
caller's return address and the arguments by kind (docs/lua_binding_audit.md section 12, step 7.2). The compare
prints how many lines the two have the same from the start and, at the first difference, the lines of each side
around it. Exit 0 when the files are the same, 1 when they differ.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path


def read(path: Path) -> list[str]:
    with open(path, encoding="latin-1", newline="\n") as f:
        return [line.rstrip("\n") for line in f]


def first_difference(a: list[str], b: list[str]) -> int | None:
    """The index of the first line that differs (or that one side does not have); None when they are the same."""
    for i, (x, y) in enumerate(zip(a, b)):
        if x != y:
            return i
    return None if len(a) == len(b) else min(len(a), len(b))


def compare(args: argparse.Namespace) -> int:
    a, b = read(Path(args.a)), read(Path(args.b))
    i = first_difference(a, b)
    print(f"A: {len(a)} lines ({args.a})")
    print(f"B: {len(b)} lines ({args.b})")
    if i is None:
        print("the same")
        return 0
    print(f"the same for {i} lines; the first difference at line {i + 1}:")
    lo = max(0, i - args.context)
    for name, lines in (("A", a), ("B", b)):
        for k in range(lo, min(len(lines), i + args.context + 1)):
            print(f"  {name} {k + 1:>9}{' >' if k == i else '  '} {lines[k]}")
    return 1


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("compare")
    c.add_argument("a")
    c.add_argument("b")
    c.add_argument("--context", type=int, default=5)
    args = ap.parse_args(argv)
    return compare(args)


if __name__ == "__main__":
    sys.exit(main())
