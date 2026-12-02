"""Where the battle's model tick goes on the worker threads: a profiled, traced replay's samples cut to its model ticks.

    python scripts/lift/worker_profile.py table <run> [<run> ...] [--from-tick 280] [--to-tick 387] [--write PATH] [--top N]
    python scripts/lift/worker_profile.py calls <trace.tsv> [--from-tick 280] [--to-tick 387] [--write PATH]

<run> is a folder holding one run's profile_live.py outputs (samples.tsv, last_run.txt, ticks/, the lifted.map of
its copy and its --write-window window.tsv) and the --probe-trace file of the same run as trace.tsv: profile_live.py
--replay ... --window-ticks A B --write-window <run>/window.tsv -- --native 1 --probe-trace <run>/trace.tsv, with a
lifted.dll built with pace_trace.py's probes. Each lifted function's tier and source come from window.tsv (the build
as it was when the run ended); without it, from the checkout's generated/lifted/live/core, which must still be that
build. Several runs are summed: the tables are in ms a model tick over all their model ticks.

table: the model ticks are the worker's job spans (pace_trace.py's job_tick 0x1030fc29 to job_done 0x1030fc2e) that
start between the pops of ticks --from-tick and --to-tick. Each samples.tsv line (live_profile.c: one look at a
thread, its cycles used since that thread's look before) is put on the trace's clock through the two files' FILETIMEs
(samples.tsv's first "#" line, the trace header's now_filetime) and counted for the share of its interval that lies
inside a model tick: on the worker thread that ran that tick, and apart, on the other threads that run guest thread
1169b4e1 (the pool, as live.exe's "[thread]" lines name it). Lines are classified as profile_live.py classifies them
(lifted code /O2 or /Od, native stand-ins, helpers, transfers, the runner's dispatch: run, find_fn, guest_call), and
each lifted function gets its own instructions (G), its helpers (H) and the runner time found above it (R lines whose
lifted function below is it). The pool's lines get the same tables (pool_category, pool_function, pool_item).
Milliseconds are of processor time a model tick (the time-stamp counter's rate from samples.tsv's last "#" line), not
of wall time.

calls: the vfn call sites of 0x101b5d90's two walks of [ebx+0x288] (0x101b6240 call [eax+8], 0x101b63aa call
[eax+0xc]; eax is the object's vtable there, the target is read from the image) and their return addresses
(0x101b6243, 0x101b63ad), built in as probes (CALL_PROBES) and kept with live.exe --probe-trace-last: for each
concrete target, the calls a model tick and the thread's processor time from the call to its return (cycles of the
two hits; each includes about one probe hit's own cost). Also the thread pool's split of the two parallel paths
0x1012eac0 and 0x1012e5a0 (N, the pool's [edi+0x1c], at the lea of 2N+2 parts; the chunk count 0x101a16b0 gave) and which
threads ran the chunks of 0x1012eac0 (its job's run 0x10185a20 calls 0x1015e3f0 at 0x10185a2a, returns at
0x10185a2f).
"""
from __future__ import annotations

import argparse
import bisect
import collections
import itertools
import statistics
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pace_trace  # noqa: E402
import profile_live  # noqa: E402
from image import IMAGE_BASE, ROOT, load_image  # noqa: E402

POOL_THREAD = "guest thread 1169b4e1"
# address -> (name, what the registers hold as the instruction starts), from the image (see the docstring)
CALL_PROBES = {
    0x101B6240: ("vfn8_call", "0x101b5d90, first walk of [ebx+0x288]: call [eax+8]; eax = the vtable, ecx = the object"),
    0x101B6243: ("vfn8_ret", "0x101b5d90: the vfn 8 call returned"),
    0x101B63AA: ("vfnc_call", "0x101b5d90, second walk of [ebx+0x288]: call [eax+0xc]; eax = the vtable, ecx = the object"),
    0x101B63AD: ("vfnc_ret", "0x101b5d90: the vfn 0xc call returned"),
    0x1012EB11: ("par_a_n", "0x1012eac0: eax = N, the pool's [edi+0x1c]; 0x101a16b0 is asked for 2N+2 parts"),
    0x1012EB24: ("par_a_chunks", "0x1012eac0: ebx = the chunk count 0x101a16b0 gave"),
    0x1012E5F1: ("par_b_n", "0x1012e5a0: eax = N, the pool's [edi+0x1c]"),
    0x1012E604: ("par_b_chunks", "0x1012e5a0: ebx = the chunk count 0x101a16b0 gave"),
    0x10185A2A: ("chunk_a", "0x10185a20 (the run of 0x1012eac0's job, vtable 0x11750658): calls 0x1015e3f0 on its chunk"),
    0x10185A2F: ("chunk_a_done", "0x10185a20: 0x1015e3f0 returned"),
}
FILE_EPOCH = 116444736000000000


def read_samples(run: Path) -> tuple[list[tuple], int, float]:
    """samples.tsv's lines (profile_live.load_samples' tuples), its start as a FILETIME and the counter's rate."""
    profile_live.OUT = profile_live.RUN = run  # the module reads its files from these folders
    start, hz = profile_live.sample_clock()
    if start is None or hz is None:
        raise SystemExit(f"{run / 'samples.tsv'}: no start or end line: the profiler did not end the run")
    return profile_live.load_samples(), round(start * 1e7) + FILE_EPOCH, hz


def run_sources(run: Path, root: Path) -> tuple[dict[str, tuple[str, str]], dict[str, str]]:
    """Guest entry -> (source file, kind) of the form that ran, and -> module: from the run's own window.tsv
    (profile_live.py --write-window wrote its function rows from the build as it was when the run ended), else from
    root's build now (profile_live.sources), which a later build with other probes may have changed."""
    window = run / "window.tsv"
    if not window.exists():
        return profile_live.sources(root), {}
    src, mods = {f"{a:08x}": ("live_native.c", "native stand-ins (port/native/)") for a in profile_live.live_ops.NATIVE}, {}
    for line in window.read_text(encoding="utf-8").splitlines():
        f = line.split("\t")
        if f[0] == "function" and len(f) >= 10:
            src[f[1]] = (f[7], "native stand-ins (port/native/)" if f[7] == "live_native.c" else f[8])
            mods[f[1]] = f[9]
    return src, mods


def model_ticks(hits: list, lo: int, hi: int) -> list[tuple[int, int, int]]:
    """(start us, end us, worker thread) of each model tick the worker started between the pops of ticks lo and hi."""
    pops = [h for h in hits if h.name == "pop"]
    tick_of = {id(p): p.r["ecx"] // max(1, p.r["ecx"] - p.r["edx"]) for p in pops}  # as pace_trace.report
    win = [p.us for p in pops if lo <= tick_of[id(p)] <= hi]
    if len(win) < 2:
        raise SystemExit(f"ticks {lo}-{hi}: fewer than two popped in the trace")
    out, begun = [], {}
    for h in hits:
        if h.name == "job_tick":
            begun[h.tid] = h.us
        elif h.name == "job_done" and h.tid in begun:
            s = begun.pop(h.tid)
            if win[0] <= s <= win[-1]:
                out.append((s, h.us, h.tid))
    return out


def overlap(a0: float, a1: float, spans: list[tuple[float, float]], starts: list[float]) -> float:
    """The share of [a0, a1] inside the sorted, disjoint spans (a point interval: 1 or 0)."""
    k = max(0, bisect.bisect_right(starts, a0) - 1)  # the last span starting at or before a0, then every later one
    if a1 <= a0:
        return 1.0 if k < len(spans) and spans[k][0] <= a0 <= spans[k][1] else 0.0
    inside = 0.0
    for s, e in itertools.islice(spans, k, None):
        if s >= a1:
            break
        inside += max(0.0, min(a1, e) - max(a0, s))
    return inside / (a1 - a0)


def shares(a0: float, a1: float, tid: int, spans: list[tuple[float, float]], starts: list[float],
           ran: dict[int, list[tuple[float, float]]], ran_starts: dict[int, list[float]]) -> tuple[float, float]:
    """(worker, pool): the share of a thread's sample interval [a0, a1] inside the model ticks that thread ran, and
    inside the other model ticks (another pool thread's), which counts as the rest of the pool's."""
    share = overlap(a0, a1, spans, starts)
    mine = overlap(a0, a1, ran[tid], ran_starts[tid]) if tid in ran else 0.0
    return mine, max(0.0, share - mine)


class Sums:
    """The tables, summed over runs in milliseconds of processor time (each run's cycles at its own counter rate)."""

    def __init__(self):
        self.cats = {"worker": collections.Counter(), "pool": collections.Counter()}
        self.fn = {who: collections.defaultdict(collections.Counter) for who in self.cats}  # entry -> own/helpers/...
        self.items = {who: collections.Counter() for who in self.cats}
        self.threads = collections.Counter()  # (run, who, tid) -> ms
        self.names: dict[tuple[str, str], str] = {}
        self.fn_tier: dict[str, str] = {}
        self.src: dict[str, tuple[str, str]] = {}
        self.modules: dict[str, str] = {}
        self.ticks = 0
        self.walls: list[float] = []
        self.heads: list[str] = []


def add_run(run: Path, args, acc: Sums) -> None:
    rows, start_ft, hz = read_samples(run)
    hits, _, head = pace_trace.read_trace(run / "trace.tsv")
    if not head:
        raise SystemExit(f"{run / 'trace.tsv'}: the trace has no header line")
    now_us = (head["now"] - head["started"]) * 1_000_000 // head["freq"]
    to_ms = lambda us: (head["filetime"] + (us - now_us) * 10 - start_ft) / 1e4  # noqa: E731  trace us -> samples ms
    ticks = model_ticks(hits, args.from_tick, args.to_tick)
    walls = [(e - s) / 1000 for s, e, _ in ticks]
    workers = collections.Counter(t for _, _, t in ticks)
    spans = sorted((to_ms(s), to_ms(e)) for s, e, _ in ticks)  # one model tick at a time: disjoint
    starts = [s for s, _ in spans]
    ran: dict[int, list[tuple[float, float]]] = collections.defaultdict(list)  # the spans each worker thread ran
    for s, e, t in sorted(ticks):
        ran[t].append((to_ms(s), to_ms(e)))
    ran_starts = {t: [s for s, _ in v] for t, v in ran.items()}
    names = profile_live.thread_names()
    pool = {int(t) for t, n in names.items() if n == POOL_THREAD}
    src, modules = run_sources(run, Path(args.root))
    acc.src.update(src)
    acc.modules.update(modules)
    helpers = profile_live.helper_names()
    tiers = {path: tier for path, tier in src.values()}
    prev: dict[str, int] = {}
    ms_of = 1000 / hz
    for row in sorted(rows, key=lambda r: r[0]):
        ms, tid = row[0], row[1]
        a0 = prev.get(tid, ms - 4)
        prev[tid] = ms
        tid_i = int(tid)
        if tid_i not in workers and tid_i not in pool:
            continue
        mine, others = shares(a0, ms, tid_i, spans, starts, ran, ran_starts)
        if mine == 0.0 and others == 0.0:
            continue
        cat, item = profile_live.classify(row, src, helpers, tiers)
        for who, part_of in (("pool", others), ("worker", mine)):
            if part_of <= 0.0:
                continue
            c = row[4] * part_of * ms_of
            acc.threads[(run.name, who, tid)] += c
            acc.names[(run.name, tid)] = names.get(tid, "?")
            acc.cats[who][cat] += c
            acc.items[who][(cat, item)] += c
            if row[2] in "GH":
                own = cat.startswith("lifted code")  # a G line, or an H line whose "helper" is an atomic lifted body
                entry = item.split(" ")[1] if own else row[3]
                acc.fn[who][entry]["own" if own else "helpers"] += c
                if own:
                    acc.fn_tier[entry] = cat
            elif row[2] in "RW" and len(row) > 6 and row[6] not in ("0", "00000000"):
                acc.fn[who][f"{int(row[6], 16):08x}"]["dispatch" if row[2] == "R" else "wait"] += c
    acc.ticks += len(ticks)
    acc.walls += walls
    ident = []  # profile_live.py's own run and build lines, when the run folder kept its window.tsv
    if (run / "window.tsv").exists():
        with open(run / "window.tsv", encoding="utf-8") as f:
            ident = [line.strip()[2:] for line, _ in zip(f, range(4)) if line.startswith(("# run:", "# build:"))]
    acc.heads.append(f"# run {run.name}: {len(ticks)} model ticks on {len(workers)} pool threads in turn ({len(pool)} pool "
                     f"threads in all); W ms {pace_trace.spread(walls)}" + "".join(f"; {x}" for x in ident))


def table(args) -> int:
    acc = Sums()
    for run in args.run:
        add_run(Path(run), args, acc)
    n = acc.ticks
    per = lambda c: c / n  # noqa: E731  ms summed over the runs' windows -> ms a model tick
    total = sum(acc.cats["worker"].values())
    out = [f"# worker_profile.py table: ticks {args.from_tick}-{args.to_tick} of {len(args.run)} run(s), {n} model ticks; "
           f"wall time a model tick (W) ms: {pace_trace.spread(acc.walls)}", *acc.heads,
           f"# the worker's processor time in its model ticks: {per(total):.2f} ms a model tick (samples.tsv lines "
           f"weighted by the share of their interval inside a model tick the thread ran); the other pool threads in the "
           f"same spans: {per(sum(acc.cats['pool'].values())):.2f} ms",
           "# columns: table, key, ms a model tick (processor time), share of the worker's, then per table"]
    for who, label in (("worker", "category"), ("pool", "pool_category")):
        for cat, c in acc.cats[who].most_common():
            out.append(f"{label}\t{cat}\t{per(c):.3f}\t{100 * c / total:.2f}")
    out.append("# function (the worker in its own model ticks), pool_function (the other pool threads in the same spans): "
               "entry, ms, share of the worker's, cumulative share, own ms, helpers ms, runner ms (R lines whose lifted "
               "function below is it), before-a-wait ms (W lines likewise), the form that ran, its source file, module "
               "(work/module_map)")
    for who, label in (("worker", "function"), ("pool", "pool_function")):
        cum = 0.0
        for entry, parts in sorted(acc.fn[who].items(), key=lambda kv: -sum(kv[1].values()))[:args.top]:
            c = sum(parts.values())
            cum += c
            out.append(f"{label}\t{entry}\t{per(c):.3f}\t{100 * c / total:.2f}\t{100 * cum / total:.2f}\t"
                       f"{per(parts['own']):.3f}\t{per(parts['helpers']):.3f}\t{per(parts['dispatch']):.3f}\t"
                       f"{per(parts['wait']):.3f}\t"
                       f"{acc.fn_tier.get(entry, profile_live.tier_category(acc.src.get(entry, ('?', '?'))[1]))}\t"
                       f"{acc.src.get(entry, ('?', '?'))[0]}\t{acc.modules.get(entry, '?')}")
    for who, label in (("worker", "item"), ("pool", "pool_item")):
        for (cat, item), c in acc.items[who].most_common(args.top):
            out.append(f"{label}\t{item}\t{per(c):.3f}\t{100 * c / total:.2f}\t{cat}")
    for (run, who, tid), c in acc.threads.most_common():
        out.append(f"thread\t{run}:{tid}\t{per(c):.3f}\t{100 * c / total:.2f}\t{who}\t{acc.names[(run, tid)]}")
    text = "\n".join(out) + "\n"
    if args.write:
        Path(args.write).write_text(text, encoding="utf-8", newline="\n")
    print(text if args.print else "\n".join(out[:4 + len(args.run) + len(acc.cats['worker']) + len(acc.cats['pool']) + 25]))
    return 0


def vtable_slot(img: bytes, vt: int, off: int) -> int | None:
    at = vt + off - IMAGE_BASE
    return struct.unpack_from("<I", img, at)[0] if 0 <= at <= len(img) - 4 else None


def calls(args) -> int:
    pace_trace.PROBES.update(CALL_PROBES)
    pace_trace.NAME.update({a: n for a, (n, _) in CALL_PROBES.items()})
    hits, _, head = pace_trace.read_trace(Path(args.trace))
    hz = head.get("tsc_hz")
    ticks = model_ticks(hits, args.from_tick, args.to_tick)
    lo_us, hi_us = ticks[0][0], ticks[-1][1]
    img = load_image()
    span_of = [(s, e) for s, e, _ in ticks]
    starts = [s for s, _ in span_of]
    inside = lambda us: (k := bisect.bisect_right(starts, us) - 1) >= 0 and span_of[k][0] <= us <= span_of[k][1]  # noqa: E731
    stats = collections.defaultdict(lambda: [0, 0.0, 0.0, []])  # (site, target) -> calls, cycles, wall us, per-call cyc
    open_call: dict[tuple[int, str], tuple] = {}
    par = collections.defaultdict(list)
    chunk_threads = collections.Counter()
    chunk_cyc = collections.Counter()
    open_chunk: dict[int, tuple] = {}
    workers = {t for _, _, t in ticks}
    for h in hits:
        if not (lo_us <= h.us <= hi_us):
            continue
        if h.name in ("vfn8_call", "vfnc_call"):
            off = 8 if h.name == "vfn8_call" else 0xC
            open_call[(h.tid, h.name[:4])] = (h, vtable_slot(img, h.r["eax"], off), h.r["eax"])
        elif h.name in ("vfn8_ret", "vfnc_ret"):
            key = (h.tid, h.name[:4])
            if key in open_call and inside(open_call[key][0].us):
                a, target, vt = open_call.pop(key)
                s = stats[(h.name[:4], target, vt)]
                s[0] += 1
                if a.cycles is not None and h.cycles is not None:
                    s[1] += h.cycles - a.cycles
                    s[3].append(h.cycles - a.cycles)
                s[2] += h.us - a.us
        elif h.name in ("par_a_n", "par_b_n", "par_a_chunks", "par_b_chunks"):
            who = "worker" if h.tid in workers else "main" if h.main else "other"
            span = "in a model tick" if inside(h.us) else "between model ticks"
            par[(h.name, who, span)].append(h.r["eax" if h.name.endswith("_n") else "ebx"])
        elif h.name == "chunk_a":
            open_chunk[h.tid] = h
        elif h.name == "chunk_a_done" and h.tid in open_chunk:
            a = open_chunk.pop(h.tid)
            if not inside(a.us):
                continue
            role = "own" if ticks[bisect.bisect_right(starts, a.us) - 1][2] == h.tid else "other"
            chunk_threads[(h.tid, role)] += 1
            if a.cycles is not None and h.cycles is not None:
                chunk_cyc[(h.tid, role)] += h.cycles - a.cycles
    n = len(ticks)
    ms = lambda c: c * 1000 / hz if hz else float("nan")  # noqa: E731
    out = [f"# worker_profile.py calls {args.trace}: ticks {args.from_tick}-{args.to_tick}, {n} model ticks; W ms "
           f"{pace_trace.spread([(e - s) / 1000 for s, e, _ in ticks])}",
           "# calls: site, target, vtable, calls a model tick, processor ms a model tick (call to return, the "
           "thread's cycles), us a call (median of cycles), wall ms a model tick"]
    for (site, target, vt), (k, cyc, wall, per) in sorted(stats.items(), key=lambda kv: -kv[1][1]):
        out.append(f"calls\t{'vfn 8 at 0x101b6240' if site == 'vfn8' else 'vfn 0xc at 0x101b63aa'}\t"
                   f"{'?' if target is None else f'{target:08x}'}\t{vt:08x}\t{k / n:.1f}\t{ms(cyc) / n:.3f}\t"
                   f"{ms(statistics.median(per)) * 1000 if per else float('nan'):.2f}\t{wall / 1000 / n:.3f}")
    out.append("# pool: probe (par_*_n: N, eax at the lea of 2N+2; par_*_chunks: the chunk count 0x101a16b0 gave, ebx), the thread that hit "
               "it (worker: a thread while it ran a model tick or another; main; other), inside or between the model "
               "ticks, hits, values (value: hits)")
    for (name, who, span), v in sorted(par.items()):
        out.append(f"pool\t{name}\t{who}\t{span}\t{len(v)} hits\tvalues {dict(collections.Counter(v).most_common(8))}")
    out.append("# chunks: thread (all: summed), own (the thread running that model tick) or other, the chunks of "
               "0x1012eac0's body (0x10185a20 calling 0x1015e3f0) begun inside a model tick, a model tick, and their "
               "processor ms a model tick")
    for role in ("own", "other"):
        k = sum(c for (_, r), c in chunk_threads.items() if r == role)
        cyc = sum(c for (_, r), c in chunk_cyc.items() if r == role)
        out.append(f"chunks\tall\t{role}\t{k / n:.2f} chunks a model tick\t{ms(cyc) / n:.3f} processor ms a model tick")
    for (tid, role), k in chunk_threads.most_common():
        out.append(f"chunks\t{tid}\t{role}\t{k / n:.2f} chunks a model tick\t"
                   f"{ms(chunk_cyc[(tid, role)]) / n:.3f} processor ms a model tick")
    text = "\n".join(out) + "\n"
    if args.write:
        Path(args.write).write_text(text, encoding="utf-8", newline="\n")
    print(text)
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("table", help="the worker's model ticks by category and lifted function")
    t.add_argument("run", nargs="+", help="one or more run folders: their model ticks are summed")
    t.add_argument("--root", default=str(ROOT), help="the checkout whose build ran (its generated/lifted/live/core)")
    c = sub.add_parser("calls", help="the vfn call sites' targets and the pool's split, from a trace with CALL_PROBES")
    c.add_argument("trace")
    sub.add_parser("probes", help="the --log-at list: pace_trace.py's probes and CALL_PROBES")
    for p in (t, c):
        p.add_argument("--from-tick", type=int, default=280)
        p.add_argument("--to-tick", type=int, default=387)
        p.add_argument("--write", help="also write the rows there (tab-separated)")
    t.add_argument("--top", type=int, default=60)
    t.add_argument("--print", action="store_true", help="print every row")
    args = ap.parse_args(argv)
    if args.cmd == "probes":
        print(",".join(f"{a:08x}" for a in {**pace_trace.PROBES, **CALL_PROBES}))
        return 0
    return table(args) if args.cmd == "table" else calls(args)


if __name__ == "__main__":
    sys.exit(main())
