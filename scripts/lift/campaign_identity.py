"""Whether two scripted campaign end turns of the lifted build agree on the engine's own observables.

    python scripts/lift/campaign_identity.py show <run>                  the run's observables
    python scripts/lift/campaign_identity.py compare <run A> <run B>     exit 0: they agree; 1: they differ; 2: unreadable

A run is a folder of scripts/lift/battle_ticks.py run (generated/lifted/battle_ticks/<label>), made by
scripts/lift/session.py's route campaign_end_turn: the Rome campaign (constant_random_seed true, show_cpu_moves_level 0),
Rome's first turn ended, every other faction's turn, Rome's second turn begun, live.exe --probe-trace on. A build whose
change is meant to leave the game's behaviour as it was is checked by such a run against two runs of the base build that
agree with each other: the same scripted input, the same switches, a fresh profile each (battle_ticks.py run).

The observables, each something the engine itself computes or writes (docs/gameplay_identity.md):

1. turn checksums: at every hit of the probe 0x10774150, the sync-logger call of 0x107740f0 labelled
   CAMPAIGN_MODEL::advance_turn_after_all_end_turn_phases_handled (LINE 0xc56), the value it logs, which is ebx there
   (pushed at 0x10774145): the mix (the logger's own mix, 0x10774121-0x10774138) of 0x107d1df0's checksum of the object
   at +0x1b98 (a walk of its list at +0x54/+0x50 and their lists at +0x7a4/+0x7a0, mixing positions read through
   0x107274c0, and 0x10799ee0 of each) and 0x10742760's of the object at +0x1ba4. It fires once per faction turn
   (b17af8d: 15 hits for 15 FactionTurnEnd in t2_end_turn), so it covers the world after each AI faction's turn.
2. campaign events: the hits of the campaign-model probes below, in the order they came (they all run on the main
   thread), with the faction of FactionTurnStart (ebp at 0x107c3faf, the event's +0x10, stored at 0x107c3fa2) and of
   FactionTurnEnd (ebx at 0x107b34ba, stored at 0x107b34ad). A faction is a guest heap address, and those differ between
   two runs of one build (t2_end_turn and t4_next_turn: "Assign trait 0f6de5c0" against "Assign trait 0fc51e28" for
   the same line of the game's log), so factions are compared by the order they first appear in, not by address.
3. the game's log: the lines the game logs (live.exe prints them on stderr as "guest: ..."; the run's line_times.tsv
   has them with stream err), from the run's start to the line holding rom_politics_rome_julia that comes after one
   holding rom_politics_carthage_council after one holding rom_politics_rome_council (the route's on: entries: Rome's
   second turn), each line with every 8-digit hexadecimal word (a guest address, as above) replaced by <addr>, and
   without the lines that report a time (TIMED, each named there).
4. the saves: every save_games\\*.save of the run's profile (the end turn's autosave, written as Rome's turn ends),
   unpacked by scripts/lift/save_compare.py and compared record by record and string by string, but for the values that
   differ between two runs of the same build for the wall clock (docs/gameplay_identity.md, "Saves"), each excused only
   when it fits its rule exactly (EXCUSES):
   - clock-seeded alternation: a value after a 0x08 byte whose two values, one in each save at the same offset, are the
     two values of one of the statics of campaign_historic_char_names 0x107c9f30 (PAIRS, read from the image), whose
     first value a process draws from the generator 0x104c9970 that 0x107ca0cd seeds with timeGetTime;
   - wall-clock date: a difference inside eight consecutive 0x03-prefixed 16-bit values, at the same offset in both,
     whose last is the year (UTC) of its model's own write time in each (gameplay_identity.md: 1, 2, 13, 0, 5, 12, 38,
     2026 in t2_end_turn, the run's date and time of day);
   - GUID and time string: a string of the model's table, at the same index in both, that is the same GUID in both
     followed by decimal digits beginning with the year of each model's write time (string 203:
     c49a42b0-4c4f-461d-9078-7165bcd5d21d20261213549 and ...202612134010).
   The times in the file's and the model's own headers (bytes 8-11) are not compared.

Not observed: the campaign tick's own sync sums ([record+0x38004], gameplay_identity.md: no file holds them and no probe
reads memory), the save after the AI's turns (the route makes none), and anything the scripted input does not reach.
"""
from __future__ import annotations

import argparse
import datetime
import re
import struct
import sys
from dataclasses import dataclass
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import save_compare  # noqa: E402

PROBE_TRACE = "probe_trace.tsv"  # session.PROBE_TRACE
REGS = ("eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi")  # live_main.c ptrace_write's columns
TURN = 0x10774150
# probe -> (event name, the register holding the faction or the value it reports, None for neither); port/lifted_live/
# probes.tsv says what each probe is
EVENTS = {
    0x106BC068: ("NewCampaignStarted", None),
    0x106BA23E: ("WorldCreated (0x106b9630)", None),
    0x106BC09B: ("WorldCreated", None),
    0x106C3A5E: ("FirstTickAfterNewCampaignStarted", None),
    0x106C3A92: ("FirstTickAfterWorldCreated", None),
    0x107C3FAF: ("FactionTurnStart", "ebp"),
    0x107B34BA: ("FactionTurnEnd", "ebx"),
    TURN: ("turn checksum", "ebx"),
    0x107E6DA0: ("SavingGame", None),
    0x107E4301: ("LoadingGame", None),
    0x10753E83: ("BattleCompleted", None),
    0x107897FB: ("PendingBattle", None),
}
FACTION_EVENTS = (0x107C3FAF, 0x107B34BA)
# The route's on: entries for the game's log, in order: the window of observable 3 ends at the line of the last one.
LOG_WINDOW = ("rom_politics_rome_council", "rom_politics_carthage_council", "rom_politics_rome_julia")
ADDRESS = re.compile(r"\b[0-9a-f]{8}\b")
# Lines of the game's log that report a time (each pattern names what it matches; t2_end_turn and t4_next_turn, two
# runs of one build, differ in these and in nothing else up to t2's end but guest addresses):
TIMED = {
    "a section's time (PRE_DB_APP_INIT, Opening database: ...ms delta, ...ms total)": re.compile(r"\d+ms delta"),
    "a duration (Verifying heaps...: duration 16ms)": re.compile(r"duration \d+ms"),
    "a load step's time (0: CAI_WORLD, 1365 ms (1.8%))": re.compile(r"\d+ ms \("),
    "the AI round's time (***ROUND TIME for AI was 263.2)": re.compile(r"ROUND TIME"),
    "the campaign's tick-time report (******  SPEEDY: total tick time ..., prior display time ...)": re.compile(r"SPEEDY:"),
}
# campaign_historic_char_names 0x107c9f30: each static and the two values it alternates between (the read of the
# static, the selection of the next value, and the first value's draw from the clock-seeded generator 0x104c9970)
PAIRS = (
    (0x11EEBC7C, 0x53F9721C, 0x026986A1, "0x107ca25f-0x107ca274; first 0x107ca3ea-0x107ca3f5; stored at 0x107ca413"),
    (0x11EEBC7C, 0x229CDE62, 0x98D560E5, "0x107ca27e-0x107ca293; first 0x107ca3fc-0x107ca407; stored at 0x107ca413"),
    (0x11EEBC84, 0x97DEE29F, 0x97DEE29C, "0x107ca2bb-0x107ca2d0; first 0x107ca44a-0x107ca45d"),
    (0x11EEBC8C, 0x97DEE299, 0x97DEE29E, "0x107ca2da-0x107ca2ef; first 0x107ca494-0x107ca4a7"),
    (0x11EEBC94, 0x210FE34D, 0x210FE34E, "0x107ca317-0x107ca32d; first 0x107ca4de-0x107ca4ee"),
    (0x11EEBC9C, 0x210FE34B, 0x210FE34C, "0x107ca337-0x107ca34d; first 0x107ca525-0x107ca535"),
    (0x11EEBCA4, 0xF6C806DD, 0xF6C806DE, "0x107ca375-0x107ca38b; first 0x107ca56c-0x107ca57c"),
    (0x11EEBCAC, 0xF6C806DB, 0xF6C806DC, "0x107ca395-0x107ca3ab; first 0x107ca5b3-0x107ca5c3"),
)
PAIR_SETS = {frozenset((a, b)) for _, a, b, _ in PAIRS}
GUID_TIME = re.compile(r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})(\d+)")
EXCUSES = ("clock-seeded alternation", "wall-clock date", "GUID and time string")


class Unreadable(ValueError):
    """A run lacks an observable or has one in a form this module does not read."""


@dataclass(frozen=True)
class Hit:
    us: int
    probe: int
    main: bool
    regs: dict


def read_trace(path: Path) -> list[Hit]:
    """live.exe --probe-trace's probe hits (P lines), in the order they came."""
    if not path.is_file():
        raise Unreadable(f"no probe trace {path} (the run was not made with live.exe --probe-trace)")
    hits = []
    for line in path.read_text(encoding="utf-8").splitlines():
        p = line.split("\t")
        if p[0] == "P":
            hits.append(Hit(int(p[1]), int(p[2], 16), p[4] == "1", dict(zip(REGS, (int(x, 16) for x in p[5:13])))))
    if not hits:
        raise Unreadable(f"{path} has no probe hits")
    return sorted(hits, key=lambda h: h.us)


def events(hits: list[Hit]) -> list[str]:
    """Observables 1 and 2: the campaign probes' hits as words, factions numbered by first appearance."""
    out, factions = [], {}
    for h in hits:
        if h.probe not in EVENTS:
            continue
        name, reg = EVENTS[h.probe]
        word = name
        if h.probe in FACTION_EVENTS:
            word += f" faction {factions.setdefault(h.regs[reg], len(factions))}"
        elif reg is not None:
            word += f" {h.regs[reg]:08x}"
        out.append(word if h.main else word + " (not the main thread)")
    return out


def game_log(run: Path) -> tuple[list[str], dict[str, int], bool]:
    """Observable 3: the game's lines up to Rome's second turn, addresses masked, timed lines left out; how many lines
    each TIMED pattern left out; whether the window's last line came."""
    times = run / "line_times.tsv"
    if not times.is_file():
        raise Unreadable(f"no {times}")
    lines, dropped, want = [], {name: 0 for name in TIMED}, 0
    for row in times.read_text(encoding="utf-8", errors="replace").splitlines():
        p = row.split("\t", 2)
        if len(p) < 3 or p[1] != "err" or not p[2].startswith("guest:"):
            continue
        text = p[2]
        if LOG_WINDOW[want] in text:
            want += 1
        timed = next((name for name, pattern in TIMED.items() if pattern.search(text)), None)
        if timed is not None:
            dropped[timed] += 1
        else:
            lines.append(ADDRESS.sub("<addr>", text))
        if want == len(LOG_WINDOW):
            return lines, dropped, True
    return lines, dropped, False


def saves(run: Path) -> dict[str, Path]:
    folder = run / "profile" / "The Creative Assembly" / "Rome2" / "save_games"
    return {p.name: p for p in sorted(folder.glob("*.save"))} if folder.is_dir() else {}


def _year(save: save_compare.Save) -> int:
    return datetime.datetime.fromtimestamp(save.model_written, datetime.UTC).year


def alternation(a: bytes, b: bytes, at: int, n: int) -> bool:
    """The differing bytes a[at:at+n] (and b's, same offset and length) lie in one u32 after a 0x08 byte in both whose
    two values are one of PAIRS."""
    for start in range(max(1, at + n - 4), at + 1):
        if a[start - 1] == b[start - 1] == 0x08 and start + 4 <= min(len(a), len(b)):
            va, vb = struct.unpack_from("<I", a, start)[0], struct.unpack_from("<I", b, start)[0]
            if frozenset((va, vb)) in PAIR_SETS and va != vb:
                return True
    return False


def wall_date(a: bytes, b: bytes, at: int, n: int, year_a: int, year_b: int) -> bool:
    """The differing bytes lie in eight consecutive (0x03, u16) items, at the same offset in both, whose eighth is the
    year of each model's write time."""
    for first in range(at - 3 * 7 - 2, at + 1):
        if first < 0 or first + 24 > min(len(a), len(b)) or not first <= at < at + n <= first + 24:
            continue
        if all(a[first + 3 * k] == b[first + 3 * k] == 0x03 for k in range(8)) and (
                struct.unpack_from("<H", a, first + 22)[0], struct.unpack_from("<H", b, first + 22)[0]) == (year_a, year_b):
            return True
    return False


def guid_time(va: str | None, vb: str | None, year_a: int, year_b: int) -> bool:
    ma, mb = GUID_TIME.fullmatch(va or ""), GUID_TIME.fullmatch(vb or "")
    return bool(ma and mb and ma.group(1) == mb.group(1) and ma.group(2).startswith(str(year_a))
                and mb.group(2).startswith(str(year_b)))


def compare_saves(a: save_compare.Save, b: save_compare.Save) -> tuple[list[str], dict[str, int]]:
    """The differences no excuse fits, and how many each excuse took."""
    taken = {name: 0 for name in EXCUSES}
    left = []
    ya, yb = _year(a), _year(b)
    stop_a, stop_b = struct.unpack_from("<I", a.model, 12)[0], struct.unpack_from("<I", b.model, 12)[0]
    for i, n, j, m in save_compare.runs(a.model, b.model, 16, stop_a, stop_b):
        if i == j and n == m and alternation(a.model, b.model, i, n):
            taken["clock-seeded alternation"] += 1
        elif i == j and n == m and wall_date(a.model, b.model, i, n, ya, yb):
            taken["wall-clock date"] += 1
        else:
            left.append(f"records: A {i:#x}+{n} {a.model[i:i + min(n, 16)].hex(' ')} B {j:#x}+{m} "
                        f"{b.model[j:j + min(m, 16)].hex(' ')}")
    if a.tables.names != b.tables.names:
        left.append(f"record names differ ({len(a.tables.names)} and {len(b.tables.names)})")
    for label, ta, tb in (("wide string", a.tables.wide, b.tables.wide), ("string", a.tables.strings, b.tables.strings)):
        for k, va, vb in save_compare.differ(ta, tb):
            if label == "string" and guid_time(va, vb, ya, yb):
                taken["GUID and time string"] += 1
            else:
                left.append(f"{label} {k}: A {va!r} B {vb!r}")
    return left, taken


@dataclass
class Observed:
    events: list[str]
    log: list[str]
    dropped: dict[str, int]
    log_whole: bool
    saves: dict[str, Path]


def observe(run: Path) -> Observed:
    log, dropped, whole = game_log(run)
    return Observed(events(read_trace(run / PROBE_TRACE)), log, dropped, whole, saves(run))


def first_difference(a: list[str], b: list[str]) -> str | None:
    for k, (x, y) in enumerate(zip(a, b)):
        if x != y:
            return f"item {k}: A {x!r} B {y!r}"
    if len(a) != len(b):
        k = min(len(a), len(b))
        return f"A has {len(a)} items, B {len(b)}; from item {k}: " + repr((a if len(a) > k else b)[k])
    return None


def compare(a: Observed, b: Observed) -> tuple[bool, list[str]]:
    lines, same = [], True
    turns = [[e for e in o.events if e.startswith("turn checksum")] for o in (a, b)]
    for label, xa, xb in (("turn checksums", *turns), ("campaign events", a.events, b.events), ("game log", a.log, b.log)):
        diff = first_difference(xa, xb)
        same &= diff is None
        lines.append(f"{label}: " + (f"the same ({len(xa)})" if diff is None else f"DIFFER at {diff}"))
    for label, o in (("A", a), ("B", b)):
        if not o.log_whole:
            same = False
            lines.append(f"game log of {label}: Rome's second turn (rom_politics_rome_julia after "
                         f"rom_politics_carthage_council) never came")
    lines.append("game log, timed lines left out: A " + ", ".join(f"{v}" for v in a.dropped.values())
                 + "; B " + ", ".join(f"{v}" for v in b.dropped.values()) + " (" + "; ".join(TIMED) + ")")
    if set(a.saves) != set(b.saves) or not a.saves:
        same = False
        lines.append(f"saves: DIFFER: A {sorted(a.saves)}, B {sorted(b.saves)}")
    for name in sorted(set(a.saves) & set(b.saves)):
        try:
            sa, sb = (save_compare.unpack(o.saves[name].read_bytes()) for o in (a, b))
        except save_compare.Refused as error:
            raise Unreadable(f"save {name}: {error}") from None
        left, taken = compare_saves(sa, sb)
        same &= not left
        excused = ", ".join(f"{k} {v}" for k, v in taken.items())
        lines.append(f"save {name}: " + ("the same" if not left else f"DIFFER in {len(left)} place(s)")
                     + f" (excused: {excused}; {len(sa.model)} and {len(sb.model)} bytes unpacked)")
        lines += [f"  {x}" for x in left[:20]]
    return same, lines


def show(o: Observed) -> list[str]:
    turns = [e for e in o.events if e.startswith("turn checksum")]
    factions = {e.split(" faction ")[1] for e in o.events if " faction " in e}
    out = [f"campaign events: {len(o.events)}; turn checksums {len(turns)}, {len(factions)} factions",
           *(f"  {e}" for e in o.events),
           f"game log: {len(o.log)} lines to Rome's second turn" + ("" if o.log_whole else " (it never came)"),
           *(f"  left out, {name}: {n}" for name, n in o.dropped.items())]
    for name, path in o.saves.items():
        out.append(save_compare.describe(name, save_compare.unpack(path.read_bytes())))
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="what", required=True)
    s = sub.add_parser("show")
    s.add_argument("run", type=Path)
    c = sub.add_parser("compare")
    c.add_argument("a", type=Path)
    c.add_argument("b", type=Path)
    args = ap.parse_args(argv)
    try:
        if args.what == "show":
            print("\n".join(show(observe(args.run))))
            return 0
        same, lines = compare(observe(args.a), observe(args.b))
    except (Unreadable, save_compare.Refused) as error:
        print(f"campaign_identity: {error}", file=sys.stderr)
        return 2
    print("\n".join(lines))
    print("campaign identity: " + ("the same" if same else "NOT the same"))
    return 0 if same else 1


if __name__ == "__main__":
    raise SystemExit(main())
