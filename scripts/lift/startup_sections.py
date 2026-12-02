"""The game's own start-up section timings, an original run's against a lifted run's, ranked by how much longer each
section took in the lifted run.

    python scripts/lift/startup_sections.py --original <log> [--original <log> ...] [--lifted <last_run.txt> ...]
                                            [--top N] [--write PATH] [--note TEXT ...]
    python scripts/lift/startup_sections.py --windows N [--lifted <last_run.txt>] [--samples <samples.tsv>]
                                            the N longest sections of a live run as profile_live.py --window-ms
                                            arguments, on its line_times.tsv clock or (--samples) on samples.tsv's

THE GAME'S SECTIONS. empire.retail.dll logs its start-up in timed sections, each as one line of its log (an original
run's OutputDebugString messages as scripts/lift/watch_rungs.py records them, <role>_log.txt; a live run's: the
"guest: " lines live.exe prints to stderr for the same messages, not the game's stdout copy before them):

    PRE_DB_APP_INIT: section timings initialised
    PRE_DB_APP_INIT: Done Finished VFS load_release (1609ms delta, 2536ms total, 0MB allocated total, ...)
    Opening database: Done marriage_types_table (5 records) 2ms delta, 877ms total, ...

The game writes a database table's line in three messages (the line's head, " (N records) ", the rest), so the
original's record has it on three lines and live.exe's on one with "guest: " before each piece; both are read back
into the game's text first. A group's "section timings initialised" line starts its clock; each "Done" line gives the
milliseconds since the group's previous "Done" line (delta) and since its start (total), so a group's deltas cut its
time into consecutive parts with no overlap (a table loaded while another loads ends its own part first). Each line is
checked against the one before it in its group (total = the previous total + delta): a line lost or out of order shows
up there, and is reported. A section is named by its group, its name and the how-manieth of that group and name it is.

THE TIME OUTSIDE THE SECTIONS. The game's "TIME TO FIRST FRAME: Ns" counts whole seconds. Its wall time is read from
the launcher's clock where there is one: a live run's line_times.tsv beside its log (build_live.py --run,
profile_live.py: the milliseconds of each line since just before live.exe was started, run_log.py), and for an
original run, the launch.txt of its run folder (run_original.py: runs/<stamp>/launch.txt beside the records folder,
the "started pid" line and the "the game's log: ***  TIME TO FIRST FRAME" line). The time outside the sections is
that wall time less every section's delta: the process start, the DLL's start-up, the step from the first group to the
second, and the last section to the first frame. For a live run with line_times.tsv each section also gets its end on
that clock (its line's millisecond), and its start (that less its delta).

RANKING. Every section both sides have is a row: each run's delta, the means, the excess (the lifted mean less the
original mean) and the ratio (the lifted mean over the original mean, only where the original mean is at least
RATIO_MIN_MS: below it the game's millisecond clock and run-to-run spread make a ratio say nothing). Rows are sorted
by excess; the relative rank orders the rows with a ratio by it. Also: each group's whole, the time outside the
sections, and the wall time to the first frame, and the sections only one side has. The records a table's line names
are compared too: the records column holds every count the runs gave ("5", or "5/6" when they differ: the runs did
not load the same data).

--write PATH writes every row as tab-separated values after "#" lines naming each log (path, sha256, kind, first frame
and how its wall time was read) and the columns. Exit 0; 1 when a log has no section line, 2 on a usage error.

A PROFILED RUN'S TWO CLOCKS. profile_live.py --report --window-ms reads its window on samples.tsv's clock (from just
after live_profile.exe started live.exe), and a profiled run's line_times.tsv counts from just before the launcher
started live_profile.exe. The two are apart by live_profile.exe's own start, which is not always small (2066 ms in
lane q-startup's run P of 2026-12-02): --windows --samples puts the windows on samples.tsv's clock. live.exe prints
"[thread] host thread N runs guest thread G" as it starts host thread N, and the sampler's first look at N comes
after that start; each such thread with a look gives its line's millisecond less its first look's, and the median of
those is the gap taken off (all of them are printed: a look that came late gives a smaller one).
"""
from __future__ import annotations

import argparse
import hashlib
import re
import statistics
import sys
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LIVE_OUT = ROOT / "generated" / "lifted" / "live"
RATIO_MIN_MS = 10.0

GUEST = "guest: "
DONE = re.compile(r"^(?P<group>[^\n:]+): Done (?P<name>[^\n]*?) ?(?:\((?P<records>\d+) records\) )?\(?"
                  r"(?P<delta>\d+)ms delta, (?P<total>\d+)ms total", re.M)
INIT = re.compile(r"^(?P<group>[^\n:]+): section timings initialised", re.M)
TTFF = re.compile(r"TIME TO FIRST FRAME: (\d+)seconds")
ESCAPE = re.compile(r"\\(\\|n|r)")
LAUNCH_START = re.compile(r"^\[\s*([\d.]+) s\] started pid \d+", re.M)
LAUNCH_TTFF = re.compile(r"^\[\s*([\d.]+) s\] the game's log: \*\*\*  TIME TO FIRST FRAME: \d+seconds", re.M)
THREAD = re.compile(r"^\[thread\] host thread (\d+) runs guest thread [0-9a-f]+$")


@dataclass
class Section:
    group: str
    name: str
    n: int  # the how-manieth line of this group and name, from 1
    records: int | None
    delta: int
    total: int
    end_ms: int | None = None  # a live run's: its line's millisecond in line_times.tsv

    @property
    def key(self) -> tuple[str, str, int]:
        return self.group, self.name, self.n


@dataclass
class Run:
    path: Path
    kind: str  # "original" or "lifted"
    sha256: str
    sections: list[Section]
    ttff_s: int | None  # the game's own TIME TO FIRST FRAME
    wall_ms: float | None  # from the start to the TIME TO FIRST FRAME line, on the launcher's clock
    wall_from: str  # where wall_ms comes from
    problems: list[str] = field(default_factory=list)


def unescape(line: str) -> str:
    """One message of a <role>_log.txt as the game wrote it (watch_rungs.py writes \\, LF and CR as \\\\, \\n, \\r)."""
    return ESCAPE.sub(lambda m: {"\\": "\\", "n": "\n", "r": "\r"}[m.group(1)], line)


def original_text(text: str) -> str:
    """The game's log text of an original run's <role>_log.txt: its messages, one a line, joined as written (a CR at a
    line's end is the file's line end: the game's own CR is written as \\r)."""
    return "".join(unescape(line.removesuffix("\r")) for line in text.split("\n"))


def guest_lines(lines: list[str]) -> list[tuple[int, str]]:
    """(index, text) of each line of a live run's output that begins with a guest message, the "guest: " markers of
    the messages that follow on that line taken out. A section line always begins a message after a line end."""
    return [(i, line[len(GUEST):].replace(GUEST, "")) for i, line in enumerate(lines) if line.startswith(GUEST)]


def parse_sections(text: str) -> tuple[list[Section], list[str]]:
    """The "Done" lines of the game's log text, in order, and the problems: each line whose total is not the previous
    total of its group (0 after its "section timings initialised" line) plus its delta."""
    events = [(m.start(), "init", m) for m in INIT.finditer(text)] + [(m.start(), "done", m) for m in DONE.finditer(text)]
    sections: list[Section] = []
    problems: list[str] = []
    last: dict[str, int] = {}
    seen: dict[tuple[str, str], int] = {}
    for at, what, m in sorted(events, key=lambda e: e[0]):
        group = m.group("group").strip()
        if what == "init":
            last[group] = 0
            continue
        name = " ".join(m.group("name").split())
        delta, total = int(m.group("delta")), int(m.group("total"))
        if group in last and last[group] + delta != total:
            problems.append(f"{group}: Done {name}: {delta}ms delta after {last[group]}ms total gives "
                            f"{last[group] + delta}, the line says {total}ms total")
        last[group] = total
        seen[(group, name)] = seen.get((group, name), 0) + 1
        records = m.group("records")
        sections.append(Section(group, name, seen[(group, name)], int(records) if records else None, delta, total))
    return sections, problems


def read_times(path: Path) -> list[tuple[int, str, str]]:
    rows = []
    for line in path.read_text(encoding="utf-8", errors="replace").split("\n"):
        parts = line.split("\t", 2)
        if len(parts) == 3 and parts[0].isdigit():
            rows.append((int(parts[0]), parts[1], parts[2]))
    return rows


def clock_gap(times: Path, samples: Path) -> tuple[int | None, list[int]]:
    """How far a profiled run's line_times.tsv clock is ahead of its samples.tsv's: (the median gap, every thread's
    gap, smallest first), from the threads live.exe started that the sampler looked at (None, [] when there is none)."""
    started: dict[int, int] = {}
    for ms, stream, line in read_times(times):
        m = THREAD.match(line) if stream == "out" else None
        if m:
            started.setdefault(int(m.group(1)), ms)
    first: dict[int, int] = {}
    for line in samples.read_text(encoding="utf-8", errors="replace").split("\n"):
        parts = line.split("\t", 2)
        if len(parts) >= 2 and parts[0].isdigit() and parts[1].isdigit():
            first.setdefault(int(parts[1]), int(parts[0]))
    gaps = sorted(ms - first[t] for t, ms in started.items() if t in first)
    return (round(statistics.median(gaps)) if gaps else None), gaps


def read_lifted(path: Path, times: Path | None = None) -> Run:
    """A live run's log (last_run.txt: stdout, then stderr, where the guest's messages are). The game's stdout copy
    in the stdout part is not read: only the "guest: " lines. times: its line_times.tsv (default: beside it)."""
    raw = path.read_bytes()
    text = raw.decode("utf-8", errors="replace")
    lines = text.split("\n")
    guest = guest_lines(lines)
    sections, problems = parse_sections("\n".join(t for _, t in guest))
    first = guest[0][0] if guest else len(lines)
    ttff = TTFF.search("\n".join(lines[first:]))
    run = Run(path, "lifted", hashlib.sha256(raw).hexdigest(), sections, int(ttff.group(1)) if ttff else None,
              None, "no line_times.tsv", problems)
    times = times if times is not None else path.with_name("line_times.tsv")
    if not times.is_file():
        return run
    rows = [(ms, line) for ms, stream, line in read_times(times) if stream == "err"]
    timed = []
    for ms, line in rows:
        if line.startswith(GUEST):
            for s in parse_sections(line[len(GUEST):].replace(GUEST, ""))[0]:
                timed.append((ms, s))
    if [(s.group, s.name, s.delta, s.total) for _, s in timed] != [(s.group, s.name, s.delta, s.total) for s in sections]:
        run.wall_from = f"{times.name} does not hold the log's section lines: not used"
        return run
    for (ms, _), s in zip(timed, sections):
        s.end_ms = ms
    ttff_rows = [ms for ms, line in rows if TTFF.search(line)]
    if ttff_rows:
        run.wall_ms = float(ttff_rows[0])
        run.wall_from = (f"{times.name}: the TIME TO FIRST FRAME line's millisecond since just before live.exe was "
                         "started")
    else:
        run.wall_from = f"{times.name} has no TIME TO FIRST FRAME line"
    return run


def read_original(path: Path, launch: Path | None = None) -> Run:
    """An original run's <role>_log.txt; launch: its run's launch.txt (default: runs/<stamp>/launch.txt when the log is
    in runs/<stamp>/records/)."""
    raw = path.read_bytes()
    text = original_text(raw.decode("utf-8", errors="replace"))
    sections, problems = parse_sections(text)
    ttff = TTFF.search(text)
    run = Run(path, "original", hashlib.sha256(raw).hexdigest(), sections, int(ttff.group(1)) if ttff else None,
              None, "no launch.txt", problems)
    launch = launch if launch is not None else path.parent.parent / "launch.txt"
    if launch.is_file():
        said = launch.read_text(encoding="utf-8", errors="replace")
        start, first = LAUNCH_START.search(said), LAUNCH_TTFF.search(said)
        if start and first:
            run.wall_ms = round((float(first.group(1)) - float(start.group(1))) * 1000.0, 1)
            run.wall_from = (f"{launch.parent.name}/{launch.name}: from its \"started pid\" line to its TIME TO FIRST "
                             "FRAME line (10 ms steps)")
        else:
            run.wall_from = f"{launch} has no \"started pid\" or TIME TO FIRST FRAME line"
    return run


def mean(values: list[float]) -> float:
    return statistics.fmean(values)


@dataclass
class Row:
    kind: str  # "section", "group", "outside", "wall"
    group: str
    name: str
    n: int
    original: list[float]
    lifted: list[float]
    records: str = ""
    window: tuple[int, int] | None = None  # the first lifted run's start and end on its line_times.tsv clock
    rank: int | None = None
    rank_rel: int | None = None

    @property
    def excess(self) -> float:
        return mean(self.lifted) - mean(self.original)

    @property
    def ratio(self) -> float | None:
        o = mean(self.original)
        return mean(self.lifted) / o if o >= RATIO_MIN_MS else None


def pair(originals: list[Run], lifteds: list[Run]) -> tuple[list[Row], list[Row], list[tuple[str, tuple]]]:
    """(ranked section rows, whole rows, unpaired (which logs lack it, key))."""
    runs = originals + lifteds
    maps = [{s.key: s for s in r.sections} for r in runs]
    order: list[tuple] = []
    for r in runs:
        for s in r.sections:
            if s.key not in order:
                order.append(s.key)
    rows, unpaired = [], []
    for key in order:
        have = [m.get(key) for m in maps]
        if None in have:
            missing = [f"{r.kind} {r.path}" for r, s in zip(runs, have) if s is None]
            unpaired.append(("; ".join(missing), key))
            continue
        recs = sorted({s.records for s in have if s.records is not None})
        first = have[len(originals)]
        window = (first.end_ms - first.delta, first.end_ms) if first.end_ms is not None else None
        rows.append(Row("section", key[0], key[1], key[2], [s.delta for s in have[:len(originals)]],
                        [s.delta for s in have[len(originals):]], "/".join(map(str, recs)), window))
    rows.sort(key=lambda r: (-r.excess, r.group, r.name, r.n))
    for i, r in enumerate(rows, 1):
        r.rank = i
    for i, r in enumerate(sorted((r for r in rows if r.ratio is not None), key=lambda r: (-r.ratio, -r.excess)), 1):
        r.rank_rel = i
    whole = []
    groups = []
    for r in runs:
        for s in r.sections:
            if s.group not in groups:
                groups.append(s.group)
    for g in groups:
        sums = [sum(s.delta for s in r.sections if s.group == g) for r in runs]
        whole.append(Row("group", g, "(the group's sections, all of them)", 1, sums[:len(originals)], sums[len(originals):]))
    if all(r.wall_ms is not None for r in runs):
        walls = [r.wall_ms for r in runs]
        outside = [r.wall_ms - sum(s.delta for s in r.sections) for r in runs]
        whole.append(Row("outside", "", "(the wall time to the first frame less every section)", 1,
                         outside[:len(originals)], outside[len(originals):]))
        whole.append(Row("wall", "", "(the wall time to the TIME TO FIRST FRAME line)", 1, walls[:len(originals)],
                         walls[len(originals):]))
    return rows, whole, unpaired


def fmt(v: float | None, digits: int = 0) -> str:
    return "-" if v is None else f"{v:.{digits}f}"


def label(r: Row) -> str:
    return f"{r.group}: {r.name}" + (f" #{r.n}" if r.n > 1 else "") if r.group else r.name


def describe(run: Run) -> str:
    return (f"{run.kind} {run.path} (sha256 {run.sha256[:16]}...): {len(run.sections)} section lines, TIME TO FIRST "
            f"FRAME {run.ttff_s if run.ttff_s is not None else '-'} s by the game, wall "
            f"{fmt(run.wall_ms / 1000.0 if run.wall_ms is not None else None, 2)} s ({run.wall_from})")


def lifted_gaps(run: Run) -> list[str]:
    """A live run with line_times.tsv: where its time outside the sections is, on that clock."""
    if run.wall_ms is None or not run.sections or run.sections[0].end_ms is None:
        return []
    out, groups = [], []
    for s in run.sections:
        if s.group not in groups:
            groups.append(s.group)
    prev_end, prev_name = 0, "live.exe's start"
    for g in groups:
        mine = [s for s in run.sections if s.group == g]
        start = mine[0].end_ms - mine[0].delta
        out.append(f"{prev_name} to the start of {g}'s first section: {start - prev_end} ms")
        clock = mine[-1].end_ms - start
        out.append(f"{g}: its sections {sum(s.delta for s in mine)} ms by the game's clock, {clock} ms from the first's "
                   f"start to the last's line on the launcher's")
        prev_end, prev_name = mine[-1].end_ms, f"the end of {g}'s last section"
    out.append(f"{prev_name} to the TIME TO FIRST FRAME line: {run.wall_ms - prev_end:.0f} ms")
    return out


def table(rows: list[Row], whole: list[Row], originals: list[Run], lifteds: list[Run], top: int) -> list[str]:
    head = ("rank", "rel", "section", "records", *[f"orig{i + 1}" for i in range(len(originals))],
            *[f"lifted{i + 1}" for i in range(len(lifteds))], "excess ms", "ratio")
    out = ["\t".join(head)]
    for r in rows[:top]:
        out.append("\t".join([str(r.rank), fmt(r.rank_rel), label(r), r.records or "-", *[fmt(v) for v in r.original],
                              *[fmt(v) for v in r.lifted], fmt(r.excess), fmt(r.ratio, 1)]))
    out.append("")
    for r in whole:
        out.append("\t".join(["", "", label(r), "-", *[fmt(v) for v in r.original], *[fmt(v) for v in r.lifted],
                              fmt(r.excess), fmt(r.ratio, 1)]))
    return out


def write(path: Path, rows: list[Row], whole: list[Row], unpaired: list, originals: list[Run], lifteds: list[Run],
          notes: list[str]) -> None:
    lines = ["# the game's own start-up sections, original runs against lifted runs: scripts/lift/startup_sections.py"]
    for run in originals + lifteds:
        lines.append(f"# log: {describe(run)}")
        lines += [f"# problem: {run.path.name}: {p}" for p in run.problems]
    for run in lifteds:
        lines += [f"# lifted outside the sections ({run.path.name}): {g}" for g in lifted_gaps(run)]
    lines += [f"# note: {n}" for n in notes]
    wall = next((r for r in whole if r.kind == "wall"), None)
    if wall is not None:
        lines.append(f"# share: a row's excess over the wall time's excess ({wall.excess:.0f} ms)")
    lines.append(f"# ratio: only where the original mean is at least {RATIO_MIN_MS:.0f} ms; rank_rel orders those rows "
                 "by it")
    lines.append("# window: the first lifted run's section on its line_times.tsv clock (its line's millisecond less its "
                 "delta, and its line's millisecond)")
    cols = ["row", "rank", "rank_rel", "group", "section", "n", "records",
            *[f"original{i + 1}_ms" for i in range(len(originals))], "original_mean_ms",
            *[f"lifted{i + 1}_ms" for i in range(len(lifteds))], "lifted_mean_ms", "excess_ms", "ratio", "share",
            "window_from_ms", "window_to_ms"]
    lines.append("# columns: " + ", ".join(cols))
    lines.append("\t".join(cols))
    for r in [*whole, *rows]:
        share = r.excess / wall.excess if wall is not None and wall.excess else None
        lines.append("\t".join([r.kind, fmt(r.rank), fmt(r.rank_rel), r.group, r.name, str(r.n), r.records,
                                *[fmt(v, 1) for v in r.original], fmt(mean(r.original), 1), *[fmt(v, 1) for v in r.lifted],
                                fmt(mean(r.lifted), 1), fmt(r.excess, 1), fmt(r.ratio, 2), fmt(share, 4),
                                fmt(r.window[0] if r.window else None), fmt(r.window[1] if r.window else None)]))
    for missing, key in unpaired:
        lines.append("\t".join(["unpaired", "-", "-", key[0], key[1], str(key[2]), "", f"not in: {missing}"]))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--original", type=Path, action="append", default=[], help="an original run's <role>_log.txt")
    ap.add_argument("--lifted", type=Path, action="append", default=[],
                    help="a live run's last_run.txt (default: generated/lifted/live/last_run.txt)")
    ap.add_argument("--top", type=int, default=30)
    ap.add_argument("--write", type=Path, help="write every row here, tab-separated")
    ap.add_argument("--note", action="append", default=[], help="a '# note:' line of --write's file")
    ap.add_argument("--windows", type=int, metavar="N",
                    help="print the N sections of the first lifted log with the longest deltas as --window-ms arguments")
    ap.add_argument("--samples", type=Path,
                    help="with --windows: the profiled run's samples.tsv, whose clock the windows are put on")
    args = ap.parse_args(argv)
    lifteds = [read_lifted(p) for p in (args.lifted or [LIVE_OUT / "last_run.txt"])]
    if args.samples and not args.windows:
        ap.error("--samples: only with --windows")
    if args.windows:
        run = lifteds[0]
        if not run.sections or run.sections[0].end_ms is None:
            print(f"{run.path}: no section with a time on line_times.tsv's clock")
            return 1
        gap = 0
        if args.samples:
            gap, gaps = clock_gap(run.path.with_name("line_times.tsv"), args.samples)
            if gap is None:
                print(f"{args.samples}: no thread with a [thread] line of {run.path.name} was looked at")
                return 1
            print(f"# samples.tsv's clock: line_times.tsv's less {gap} ms (the median of {len(gaps)} threads' gaps: "
                  + ", ".join(map(str, gaps)) + " ms)")
        for s in sorted(run.sections, key=lambda s: -s.delta)[:args.windows]:
            print(f"--window-ms {max(0, s.end_ms - s.delta - gap)} {s.end_ms - gap}    {s.group}: {s.name}"
                  + (f" #{s.n}" if s.n > 1 else "") + f" ({s.delta} ms)")
        return 0
    if not args.original:
        ap.error("--original: at least one original run's log")
    originals = [read_original(p) for p in args.original]
    empty = [r for r in originals + lifteds if not r.sections]
    for run in originals + lifteds:
        print(describe(run))
        for p in run.problems:
            print(f"  problem: {p}")
    if empty:
        print("no section line in: " + ", ".join(str(r.path) for r in empty))
        return 1
    for run in lifteds:
        for g in lifted_gaps(run):
            print(f"  lifted, outside the sections: {g}")
    rows, whole, unpaired = pair(originals, lifteds)
    print()
    print("\n".join(table(rows, whole, originals, lifteds, args.top)))
    if unpaired:
        print(f"\n{len(unpaired)} sections only some logs have, the first: " + "; ".join(
            f"{k[0]}: {k[1]} #{k[2]} (not in {m})" for m, k in unpaired[:5]))
    if args.write:
        write(args.write, rows, whole, unpaired, originals, lifteds, args.note)
        print(f"\nwritten {args.write}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
