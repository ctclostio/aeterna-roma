"""The battle's pace: how a frame of the main loop decides whether the battle model ticks, read from a probe trace.

    python scripts/lift/pace_trace.py probes
    python scripts/lift/pace_trace.py report <trace.tsv> [--ticks DIR] [--from-tick N] [--to-tick M]
    python scripts/lift/pace_trace.py original <records/original_<stamp>.etl> --ticks <runs/<stamp>/ticks> [--from-tick N]
    python scripts/lift/pace_trace.py rule <trace.tsv> [--own] [--frame-ms F ...] [--presents <original .etl> --presents-ticks <ticks>]
                                           [--lead MS ...] [--r-scale S ...]

original reads a watched launch of the original game (run_original.py, watch_game.py): each IDXGISwapChain::Present's
start and return from the monitor's DXGI trace, and each tick log's write time from its file time; the same wall clock.

rule replays the rule below with a lifted trace's R (a pop to the end of the model tick the worker started after it)
over other frames: the trace's own (a check: it gives the traced ticks a second), fixed ones, or a watched original's
Presents. With the original's, it also sets each tick's lifted R against the original's time from that tick's log to
the next one's, which is the most the original's R of that tick can have been.

probes prints the --log-at list of PROBES (build_live.py --log-at "$(python scripts/lift/pace_trace.py probes)");
report reads the file live.exe --probe-trace wrote in a run of that build (battle_ticks.py run ... --live-args
"--probe-trace <path>") and, with --ticks, the run's tick logs (battle_ticks.py's ticks/ folder: their file times put
on the trace's clock through the trace header's QueryPerformanceCounter/FILETIME pair).

The scheduler, from the image (addresses are empire.retail.dll's):
  The main loop 0x100dbf80 measures each frame with timeGetTime (0x112e2bb0, inside timeBeginPeriod(1)/
  timeEndPeriod(1)), clamps it to 300 ms (0x100dc253-0x100dc25f; ebp at 0x100dc2de) and hands it to the mode on top of
  its stack: vfn 0x20 (battle 0x10215150) passes it with the game speed to the tick provider's vfn 8. The Pydna replay's
  provider (vtable 0x11753f70) adds it to its game clock T (+0x60) at 0x10215780, but lets T lead the next tick's time N
  (+0x68) by at most 300 ms times the speed (0x10215823 multiplies by 300.0 at 0x1174025c; clamp 0x10215863).
  Then the loop 0x100dc7af-0x100dc9a7 asks the mode for ticks, at most 1000 per frame: vfn 0 (battle 0x10206140) first
  calls vfn 0x90 (0x1020fa90), which answers "no tick" while the tick the battle started on another thread is still
  running (0x1020fa93: the async flag +0x64408 set and +0x640d8 still 1), and only then pops the provider (0x10205fe0:
  a tick is due when T >= N, 0x1021d600; popping adds 100 ms, [0x11b04ae0] = 0x64, to N at 0x102060d0-0x102060de).
  A popped tick goes to vfn 0x94 (0x1030f9e0): with the async flag it waits for that thread's job (0x1030fa00) and
  takes its result, else it runs the model tick 0x101b0ac0 on the main thread (0x1030fa99). Then vfn 0x74
  (0x10307220) decides (cl at 0x103072df) whether to start the next tick at once on a worker thread: the thread pool's
  job (0x103073a0, run by 0x1030fbd0: the model tick at 0x1030fc29-0x1030fc2e, then +0x640d8 cleared at 0x1030fc3b) or
  the battle's own tick thread (ReleaseSemaphore at 0x10307450); it spins at most 2 ms (0x7d0 us at 0x10307429) for
  the job to start, never for it to end. The loop goes on while the mode says more ticks are due, but the next vfn 0
  finds the job it has just started running: with the async tick, a frame takes at most one tick.

So a tick is taken at the first frame whose poll comes after the worker has finished it and after T has reached N.
report classifies each frame of the main loop by what its polls found (BUSY: the job still running; EARLY: the job
done or none, but no tick due, T < N; TICK: a tick popped) and each tick by the frames before it. When the trace has
the thread cycles column (QueryThreadCycleTime at each hit; the header's tsc_hz converts it to time) it also gives
the worker thread's processor time over each model tick: how much of the model tick's time the thread ran.
"""
from __future__ import annotations

import argparse
import os
import re
import statistics
import sys
from dataclasses import dataclass, field
from pathlib import Path

# address -> (name, what the registers hold as the instruction starts); each read from the image (see the docstring)
PROBES = {
    0x100DC2DE: ("frame", "main loop 0x100dbf80: add [edi+0xc0], ebp; ebp = the frame's milliseconds, clamped to 300"),
    0x100DC7BC: ("loop", "main loop: a pass of the tick loop starts; eax = passes before it this frame"),
    0x100DCC84: ("loop_end", "main loop: the tick loop is left"),
    0x1020FAA2: ("poll_async", "0x1020fa90: async flag set; eax = [scene+0x640d8], 1 while the started tick runs"),
    0x1020FAA9: ("poll_sync", "0x1020fa90: async flag clear: a tick may be popped"),
    0x102061A0: ("popped", "0x10206140 after the provider's vfn 0: esi = the tick's message, 0 when none is due"),
    0x10215810: ("clock_old", "provider 0x10215780: edx = T before this frame's time is added"),
    0x1021585D: ("clock_new", "provider 0x10215780: edx = T + this frame's time, ecx = that minus N"),
    0x10215863: ("clock_clamp", "provider 0x10215780: T led N by more than the cap: T = N + cap"),
    0x102060DE: ("pop", "provider pop 0x10205fe0: edx = N before, ecx = N + the tick's length; bh = forced"),
    0x1030F9F6: ("join_async", "0x1030f9e0: the tick was started on another thread: wait for it"),
    0x1030FA00: ("join_wait", "0x1030f9e0: job_task_wait_for_completion 0x11386310 is called"),
    0x1030FA05: ("join_done", "0x1030f9e0: the wait returned"),
    0x1030FA26: ("join_spin", "0x1030f9e0: spins on the battle's tick thread instead (no pool job)"),
    0x1030FA64: ("tick_sync", "0x1030f9e0: no tick was started on another thread"),
    0x1030FA99: ("inline_tick", "0x1030f9e0: the model tick 0x101b0ac0 runs on this thread"),
    0x1030FA9E: ("inline_done", "0x1030f9e0: the model tick returned"),
    0x103072DF: ("decide", "0x10307220: cl = 1 starts the next tick on another thread now"),
    0x103073A0: ("dispatch", "0x10307220: the job (esi) goes to the thread pool 0x113650d0"),
    0x10307442: ("release", "0x10307220: no pool: ReleaseSemaphore wakes the battle's tick thread"),
    0x10307456: ("dispatched", "0x10307220: the dispatch (and its spin of at most 2 ms) is over"),
    0x1030FC29: ("job_tick", "job 0x1030fbd0 on the worker: the model tick 0x101b0ac0 starts"),
    0x1030FC2E: ("job_done", "job 0x1030fbd0 on the worker: the model tick returned"),
}
# The model tick 0x101b0ac0's update pass (0x101b0b94-0x101b0d32): one call after another, each on a member of the
# model (ecx loaded from [edi+offset] just before). A probe at each call; the time to the next probe is that call's.
MODEL_CALLS = {
    0x101B0BA1: "0x100d6560 [edi+0xf8]", 0x101B0BAC: "0x105fb080 [edi+0xfc]", 0x101B0BB9: "vfn 4 of [edi+0xe8]",
    0x101B0BC4: "vfn 4 of [edi+0xec]", 0x101B0BCF: "vfn 4 of [edi+0xf0]", 0x101B0BD8: "0x105f9470 [edi+0xf4]",
    0x101B0BE3: "0x103191d0 [edi+0x11c]", 0x101B0BEE: "0x101b35f0 [edi+0xc0]", 0x101B0BF9: "0x10387480 [edi+0xe0]",
    0x101B0C04: "0x103895b0 [edi+0xc8]", 0x101B0C0F: "0x105f8ed0 [edi+0x108]", 0x101B0C1A: "0x106a4f30 [edi+0xc4]",
    0x101B0C25: "0x105f6280 [edi+0x10c]", 0x101B0C30: "0x105f6990 [edi+0x110]", 0x101B0C35: "the rest to 0x101b0d32",
}
MODEL_END = 0x101B0D32  # net_sync_log_context_release_thread: the update pass is over
PROBES.update({a: (f"mt_{a:08x}", f"model tick 0x101b0ac0: {what}") for a, what in MODEL_CALLS.items()})
PROBES[MODEL_END] = ("mt_end", "model tick 0x101b0ac0: 0x10c77bc0 releases the sync log: the update pass is over")
NAME = {a: n for a, (n, _) in PROBES.items()}
TICK_LOG = re.compile(r"^sync_logger_tick_(\d+)(_replay)?\.txt$")
HEADER = re.compile(r"qpc_frequency (\d+) started_qpc (-?\d+) now_qpc (-?\d+) now_filetime (\d+)")
TSC_HZ = re.compile(r"tsc_hz (\d+)")
CPU_CLASS = re.compile(r" (\d+):(\d+)=(\d+)")
REGS = ("eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi")


@dataclass
class Hit:
    us: int
    name: str
    tid: int
    main: bool
    r: dict
    cycles: int | None = None  # the thread's QueryThreadCycleTime (time-stamp counter ticks); older traces lack it
    cpu: int | None = None  # the processor it ran on (group << 8 | number); older traces lack it


@dataclass
class Frame:
    start: int  # us of its 'frame' probe
    ms: int  # the frame's milliseconds as the loop measured them
    polls: list = field(default_factory=list)  # 'busy', 'early', 'tick' in order
    pops: list = field(default_factory=list)  # us of each tick popped in the frame


def read_trace(path: Path) -> tuple[list[Hit], list[tuple[int, int]], dict]:
    hits, frames, head = [], [], {}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if line.startswith("#"):
                m = HEADER.search(line)
                if m:
                    head = dict(zip(("freq", "started", "now", "filetime"), map(int, m.groups())))
                m = TSC_HZ.search(line)
                if m:
                    head["tsc_hz"] = int(m.group(1))
                if line.startswith("# cpu efficiency classes"):
                    head["cpu_class"] = {(int(g) << 8) | int(n): int(k) for g, n, k in CPU_CLASS.findall(line)}
                if line.startswith("# cpu cores"):
                    head["cpu_core"] = {(int(g) << 8) | int(n): int(k) for g, n, k in CPU_CLASS.findall(line)}
                continue
            p = line.rstrip("\n").split("\t")
            if p[0] == "P":
                addr = int(p[2], 16)
                hits.append(Hit(int(p[1]), NAME.get(addr, f"{addr:08x}"), int(p[3]), p[4] == "1",
                                dict(zip(REGS, (int(x, 16) for x in p[5:13]))), int(p[13]) if len(p) > 13 else None,
                                int(p[14]) if len(p) > 14 else None))
            elif p[0] == "F":
                frames.append((int(p[1]), int(p[2])))
    hits.sort(key=lambda h: h.us)
    return hits, frames, head


def tick_times(ticks: Path, head: dict) -> dict[int, int]:
    """Each tick log's file time on the trace's clock (us from live.exe's first guest instruction)."""
    if not head:
        raise SystemExit("the trace has no header line: its tick logs cannot be put on its clock")
    now_us = (head["now"] - head["started"]) * 1_000_000 // head["freq"]
    out = {}
    for name in os.listdir(ticks):
        m = TICK_LOG.match(name)
        if m:
            ft = os.stat(ticks / name).st_mtime_ns // 100 + 116444736000000000  # FILETIME: 100 ns since 1601
            out[int(m.group(1))] = now_us + (ft - head["filetime"]) // 10
    return out


def frames_of(hits: list[Hit]) -> list[Frame]:
    """The main loop's frames (main thread), with what each poll of its tick loop found."""
    out: list[Frame] = []
    busy = False
    for h in hits:
        if not h.main:
            continue
        if h.name == "frame":
            out.append(Frame(h.us, h.r["ebp"]))
        elif not out:
            continue
        elif h.name == "poll_async":
            busy = h.r["eax"] == 1
            if busy:
                out[-1].polls.append("busy")
        elif h.name == "poll_sync":
            busy = False
        elif h.name == "popped" and not busy:
            out[-1].polls.append("tick" if h.r["esi"] else "early")
        elif h.name == "pop":
            out[-1].pops.append(h.us)
    return out


def tick_number(pop: Hit) -> int:
    """The tick a pop takes: it moves N from (k-1) to k tick lengths. (Tick 0 is logged at the battle's set-up, before
    any pop.)"""
    return pop.r["ecx"] // max(1, pop.r["ecx"] - pop.r["edx"])


def pct(values: list[float], q: float) -> float:
    s = sorted(values)
    return s[min(len(s) - 1, max(0, round(q * (len(s) - 1))))]


def spread(values: list[float]) -> str:
    if not values:
        return "none"
    return (f"n {len(values)}, median {statistics.median(values):.1f}, p10 {pct(values, 0.1):.1f}, "
            f"p90 {pct(values, 0.9):.1f}, min {min(values):.1f}, max {max(values):.1f}")


def report(args) -> int:
    hits, presents, head = read_trace(Path(args.trace))
    pops = [h for h in hits if h.name == "pop"]
    jobs: dict[int, list[tuple[int, int]]] = {}
    open_job: dict[int, Hit] = {}
    cpu: dict[int, float] = {}  # a job's start (us) -> its thread's processor time over the model tick (ms)
    where: dict[int, tuple] = {}  # a job's start (us) -> the processors of its job_tick and job_done hits
    for h in hits:
        if h.name == "job_tick":
            open_job[h.tid] = h
        elif h.name == "job_done" and h.tid in open_job:
            a = open_job.pop(h.tid)
            jobs.setdefault(h.tid, []).append((a.us, h.us))
            if head.get("tsc_hz") and a.cycles is not None and h.cycles is not None:
                cpu[a.us] = (h.cycles - a.cycles) * 1000 / head["tsc_hz"]
            if a.cpu is not None and h.cpu is not None:
                where[a.us] = (a.cpu, h.cpu)
    ends = sorted((e, s) for spans in jobs.values() for s, e in spans)
    print(f"trace {args.trace}: {len(hits)} probe hits, {len(presents)} Presents, {len(pops)} ticks popped "
          f"({sum(1 for p in pops if (p.r['ebx'] >> 8) & 0xFF)} forced), {len(ends)} model ticks on worker threads "
          f"({len(jobs)} threads), {sum(1 for h in hits if h.name == 'inline_tick')} on the main thread")
    for a, (n, what) in PROBES.items():
        k = sum(1 for h in hits if h.name == n)
        print(f"  {a:08x} {n:12s} {k:7d}  {what}")
    # with --ticks, check the pops' tick numbers against the tick logs' times (0x1030f9e0 writes the log after the pop)
    tick_of = {id(p): tick_number(p) for p in pops}
    lo, hi = args.from_tick, args.to_tick if args.to_tick is not None else max(tick_of.values(), default=0)
    if args.ticks:
        logged = tick_times(Path(args.ticks), head)
        lag = [(tick_of[id(p)], logged[tick_of[id(p)]] - p.us) for p in pops if tick_of[id(p)] in logged]
        if lag:
            print(f"tick logs: {len(logged)}; tick log k written after the pop of tick k by (ms): "
                  f"{spread([x / 1000 for _, x in lag])}; ticks {lo}-{hi}: "
                  f"{spread([x / 1000 for k, x in lag if lo <= k <= hi])}")
    win = [p for p in pops if lo <= tick_of[id(p)] <= hi]
    if len(win) < 2:
        print(f"ticks {lo}-{hi}: fewer than two popped in the trace")
        return 1
    t0, t1 = win[0].us, win[-1].us
    gaps = [(b.us - a.us) / 1000 for a, b in zip(win, win[1:])]
    print(f"\nticks {lo}-{hi}: {len(win)} popped in {(t1 - t0) / 1e6:.3f} s, {(len(win) - 1) / ((t1 - t0) / 1e6):.3f} ticks a second")
    print(f"  tick to tick (ms): {spread(gaps)}")
    pres = [t for t, _ in presents if t0 <= t <= t1]
    if len(pres) > 1:
        print(f"  Presents in the span: {len(pres)}, {(len(pres) - 1) / ((pres[-1] - pres[0]) / 1e6):.2f} a second; "
              f"Present to Present (ms): {spread([(b - a) / 1000 for a, b in zip(pres, pres[1:])])}")
    frames = [f for f in frames_of(hits) if t0 <= f.start <= t1]
    print(f"  main-loop frames in the span: {len(frames)}; their measured ms (clamped): {spread([f.ms for f in frames])}")
    kinds = {"busy": 0, "early": 0, "tick": 0}
    for f in frames:
        first = f.polls[0] if f.polls else "none"
        kinds[first] = kinds.get(first, 0) + 1
    print(f"  frames by their first poll: {kinds} (busy: the started tick still running; early: no tick due, T < N)")
    per_tick = []
    span = [(s, e) for e, s in ends]
    for a, b in zip(win, win[1:]):
        fr = [f for f in frames if a.us < f.start <= b.us]
        nb = sum(1 for f in fr if f.polls[:1] == ["busy"])
        ne = sum(1 for f in fr if f.polls[:1] == ["early"])
        job = [(s, e) for s, e in span if a.us <= s <= b.us]
        w = (job[-1][1] - job[-1][0]) / 1000 if job else None
        wait = (b.us - job[-1][1]) / 1000 if job else None
        per_tick.append((len(fr), nb, ne, w, wait, (job[-1][0] - a.us) / 1000 if job else None))
    print(f"  frames per tick: {spread([x[0] for x in per_tick])}")
    print(f"  ticks whose frames before them had a busy poll: {sum(1 for x in per_tick if x[1])} of {len(per_tick)}; "
          f"an early poll (T < N): {sum(1 for x in per_tick if x[2])}")
    ws = [x[3] for x in per_tick if x[3] is not None]
    print(f"  the worker's model tick (ms): {spread(ws)}")
    on_cpu = [(cpu[s], e - s) for s, e in span if t0 <= s <= t1 and s in cpu and e > s]
    if on_cpu:
        print(f"  of it, its thread's processor time (ms): {spread([c for c, _ in on_cpu])}; "
              f"as a share of the model tick's time (%): {spread([100 * c * 1000 / w for c, w in on_cpu])}")
    classes = head.get("cpu_class")
    if classes and where:
        # the processors the model tick started and ended on (a thread may move between them): by efficiency class
        names = {k: f"class {k}" + (" (the highest: performance cores)" if k == max(classes.values()) else "")
                 for k in set(classes.values())}
        groups: dict[str, list[tuple[float, float | None]]] = {}
        for s, e in span:
            if t0 <= s <= t1 and s in where:
                a, b = (classes.get(x, -1) for x in where[s])
                key = names.get(a, "?") if a == b else "moved between classes"
                groups.setdefault(key, []).append(((e - s) / 1000, cpu.get(s)))
        for key in sorted(groups):
            v = groups[key]
            print(f"  model ticks that started and ended on a {key} processor: {len(v)}; ms {spread([w for w, _ in v])}"
                  + (f"; processor time (ms) {spread([c for _, c in v if c is not None])}" if any(c for _, c in v) else ""))
        main_cls = [classes.get(h.cpu, -1) for h in hits if h.main and h.cpu is not None and t0 <= h.us <= t1]
        if main_cls:
            print("  the main thread's probe hits in the span by the class of their processor: "
                  + ", ".join(f"{names.get(k, '?')} {main_cls.count(k)}" for k in sorted(set(main_cls))))
        cores = head.get("cpu_core")
        disp_hits = [h for h in hits if h.name == "dispatch" and h.cpu is not None and t0 <= h.us <= t1]
        if cores and disp_hits:  # the main thread's processor as it hands the job over, against the worker's at its start
            starts_at = sorted((s, where[s][0]) for s, _ in span if s in where)
            same_core = same_cpu = n = 0
            for d in disp_hits:
                nxt_start = next(((s, c) for s, c in starts_at if s >= d.us), None)
                if nxt_start is None:
                    continue
                n += 1
                same_cpu += nxt_start[1] == d.cpu
                same_core += nxt_start[1] != d.cpu and cores.get(nxt_start[1]) == cores.get(d.cpu)
            print(f"  model ticks that started on the main thread's own processor at the dispatch: {same_cpu} of {n}; "
                  f"on the other processor of its core (SMT): {same_core}")
    print(f"  pop to the worker's start (ms): {spread([x[5] for x in per_tick if x[5] is not None])}")
    disp = [h.us for h in hits if h.name == "dispatch" and t0 <= h.us <= t1]
    starts = sorted(s for s, _ in span)
    lat = []
    for d in disp:
        later = [s for s in starts if s >= d]
        if later:
            lat.append((later[0] - d) / 1000)
    print(f"  of it, the dispatch to the worker's start (ms): {spread(lat)}")
    ready = [x[5] + x[3] for x in per_tick if x[3] is not None and x[5] is not None]
    print(f"  pop to the worker's end, the earliest the next tick can be taken (ms): {spread(ready)}")
    clamp = [h for h in hits if h.name == "clock_clamp" and t0 <= h.us <= t1]
    lead = [h.r["ecx"] for h in hits if h.name == "clock_new" and t0 <= h.us <= t1]
    print(f"  frames whose time the provider cut (T held at N + the cap): {len(clamp)} of {len(lead)}; "
          f"T - N after adding the frame (ms, signed): {spread([float(x - (1 << 32) if x >= 1 << 31 else x) for x in lead])}")
    print(f"  the worker's end to the pop that takes it (ms): {spread([x[4] for x in per_tick if x[4] is not None])}")
    waits = []
    open_wait = None
    for h in hits:
        if h.name == "join_wait" and t0 <= h.us <= t1:
            open_wait = h.us
        elif h.name == "join_done" and open_wait is not None:
            waits.append((h.us - open_wait) / 1000)
            open_wait = None
    print(f"  the main thread's wait for the job at the pop (ms): {spread(waits)}")
    # where a model tick's time goes: consecutive probes of its update pass on one thread, in the span
    order = [*MODEL_CALLS, MODEL_END]
    nxt = {a: b for a, b in zip(order, order[1:])}
    by_name = {f"mt_{a:08x}": a for a in MODEL_CALLS}
    parts: dict[int, list[float]] = {a: [] for a in MODEL_CALLS}
    last: dict[int, Hit] = {}
    for h in hits:
        if not (t0 <= h.us <= t1) or not h.name.startswith("mt_"):
            continue
        prev = last.get(h.tid)
        if prev is not None and prev.name in by_name:
            a = by_name[prev.name]
            if PROBES[nxt[a]][0] == h.name:
                parts[a].append((h.us - prev.us) / 1000)
        last[h.tid] = h
    total = sum(statistics.median(v) for v in parts.values() if v)
    if total:
        print(f"  the model tick's update pass, by call (median ms, share of the medians' sum {total:.1f} ms):")
        for a, v in parts.items():
            if v:
                print(f"    {a:08x} {MODEL_CALLS[a]:28s} {statistics.median(v):7.2f}  {100 * statistics.median(v) / total:5.1f}%  "
                      f"(p90 {pct(v, 0.9):.2f}, n {len(v)})")
    if args.list:
        print("\n  tick  pop_ms   gap   frames busy early  job_ms  end->pop")
        for p, x, g in zip(win[1:], per_tick, gaps):
            print(f"  {tick_of[id(p)]:4d} {p.us / 1000:9.1f} {g:6.1f} {x[0]:5d} {x[1]:4d} {x[2]:5d}  "
                  f"{'' if x[3] is None else f'{x[3]:6.1f}'}  {'' if x[4] is None else f'{x[4]:6.1f}'}")
    return 0


# ---- the original game's pace, from a watched run's records (run_original.py, watch_game.py) --------------------------
# The monitor's trace (records/original_<stamp>.etl) is of Microsoft-Windows-DXGI and Microsoft-Windows-Direct3D11 for
# the watched program, its events stamped from the performance counter (etw_scope.start_session); tracerpt gives each
# event's time as a local SystemTime with 9 decimals and its offset. IDXGISwapChain::Present is the DXGI task named
# below (events 178, its start, and 179, its return, in the traces of 2026-12-01/02). Its file opens (Kernel-File
# event 12) are a separate session whose raw trace the monitor deletes once it has kept the lines without times
# (watch_game.py), so the tick logs' write times come from their file times in runs/<stamp>/ticks (run_original.py
# copies them with shutil.copy2, which keeps them), the same wall clock as the trace's (UTC FILETIME).
PRESENT_TASK = "IDXGISwapChain_Present"
STAMP = re.compile(r'SystemTime="(\d+)-(\d+)-(\d+)T(\d+):(\d+):(\d+)(?:\.(\d+))?(Z|[+-]\d\d:\d\d)"')
FILE_EPOCH = 116444736000000000  # FILETIME of 1970-01-01 UTC


def filetime(stamp: str) -> int:
    """tracerpt's SystemTime ("2026-12-01T22:00:06.545350800-07:00") as a FILETIME: 100 ns since 1601, UTC."""
    import calendar
    m = STAMP.search(f'SystemTime="{stamp}"')
    if not m:
        raise ValueError(f"not a SystemTime: {stamp}")
    y, mo, d, h, mi, s, frac, zone = m.groups()
    secs = calendar.timegm((int(y), int(mo), int(d), int(h), int(mi), int(s)))
    if zone != "Z":
        secs -= (1 if zone[0] == "+" else -1) * (int(zone[1:3]) * 3600 + int(zone[4:6]) * 60)
    return FILE_EPOCH + secs * 10_000_000 + int(((frac or "") + "0000000")[:7])


def decoded_events(path: Path):
    """The events of a trace, one XML element at a time: a .xml tracerpt wrote, or an .etl decoded into a temporary
    folder (never beside the trace: the records folder is not written)."""
    import subprocess
    import tempfile
    if path.suffix.lower() == ".xml":
        yield from _xml_events(path)
        return
    with tempfile.TemporaryDirectory(prefix="pace_trace_") as tmp:
        xml = Path(tmp) / "trace.xml"
        proc = subprocess.run(["tracerpt", str(path), "-o", str(xml), "-of", "XML", "-lr", "-y"], capture_output=True, text=True,
                              errors="replace")
        if proc.returncode != 0 or not xml.exists():
            raise SystemExit(f"tracerpt {path}: {(proc.stdout + proc.stderr).strip()[-400:]}")
        yield from _xml_events(xml)


def _xml_events(xml: Path):
    part: list[str] = []
    with open(xml, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if "<Event " in line:
                part = [line]
            elif part:
                part.append(line)
            if part and "</Event>" in line:
                yield "".join(part)
                part = []


@dataclass
class Watched:
    presents: dict = field(default_factory=dict)  # pid -> [(start, return) FILETIMEs] in order
    sync: dict = field(default_factory=dict)  # pid -> SyncInterval values seen
    providers: dict = field(default_factory=dict)  # provider name -> events
    tick_opens: list = field(default_factory=list)  # (FILETIME, path) of Kernel-File events naming a tick log
    events: int = 0


def read_watched(path: Path) -> Watched:
    w = Watched()
    begun: dict[str, int] = {}
    for ev in decoded_events(path):
        w.events += 1
        prov = re.search(r'<Provider Name="([^"]+)"', ev)
        name = prov.group(1) if prov else "(trace header)"
        w.providers[name] = w.providers.get(name, 0) + 1
        stamp = STAMP.search(ev)
        where = re.search(r'ProcessID="(\d+)" ThreadID="(\d+)"', ev)
        if not stamp or not where:
            continue
        t = filetime(stamp.group(0)[len('SystemTime="'):-1])
        if name == "Microsoft-Windows-Kernel-File":
            fname = re.search(r'<Data Name="FileName">([^<]*)</Data>', ev)
            if fname and "sync_logger_tick_" in fname.group(1):
                w.tick_opens.append((t, fname.group(1)))
            continue
        if name != "Microsoft-Windows-DXGI" or f"<Task>{PRESENT_TASK}</Task>" not in ev:
            continue
        op = re.search(r"<Opcode>(\d+)</Opcode>", ev)
        pid, tid = where.groups()
        if op and op.group(1) == "1":
            begun[tid] = t
            si = re.search(r'<Data Name="SyncInterval">\s*(\d+)</Data>', ev)
            if si:
                w.sync.setdefault(int(pid), set()).add(int(si.group(1)))
        elif op and op.group(1) == "2" and tid in begun:
            w.presents.setdefault(int(pid), []).append((begun.pop(tid), t))
    return w


def tick_filetimes(ticks: Path) -> dict[int, int]:
    """Each tick log's file time as a FILETIME (UTC, 100 ns since 1601)."""
    out = {}
    for name in os.listdir(ticks):
        m = TICK_LOG.match(name)
        if m:
            out[int(m.group(1))] = os.stat(ticks / name).st_mtime_ns // 100 + FILE_EPOCH
    return out


def original(args) -> int:
    import bisect
    import collections
    w = read_watched(Path(args.trace))
    print(f"original pace: {args.trace}")
    print(f"  trace: {w.events} events; " + ", ".join(f"{k} {v}" for k, v in sorted(w.providers.items())))
    if not w.tick_opens:
        print("  no Microsoft-Windows-Kernel-File event names a tick log: the tick logs' write times are their file times")
    if not w.presents:
        print("  no IDXGISwapChain::Present in the trace")
        return 1
    pid = args.pid or max(w.presents, key=lambda p: len(w.presents[p]))
    pres = w.presents[pid]
    starts = [s for s, _ in pres]
    print(f"  process {pid}: {len(pres)} Presents, each with its own time (SyncInterval {sorted(w.sync.get(pid, ()))}), "
          f"over {(starts[-1] - starts[0]) / 1e7:.1f} s")
    if not args.ticks:
        return 0
    tk = tick_filetimes(Path(args.ticks))
    lo, hi = args.from_tick, args.to_tick if args.to_tick is not None else max(tk)
    if lo not in tk or hi not in tk or hi <= lo:
        raise SystemExit(f"ticks {lo}-{hi}: not both in {args.ticks}")
    span = (tk[hi] - tk[lo]) / 1e7
    gaps = [(tk[k] - tk[k - 1]) / 1e4 for k in range(lo + 1, hi + 1) if k in tk and k - 1 in tk]
    per = [bisect.bisect(starts, tk[k]) - bisect.bisect(starts, tk[k - 1]) for k in range(lo + 1, hi + 1) if k in tk and k - 1 in tk]
    print(f"  tick logs: {len(tk)} in {args.ticks} (ticks {min(tk)}-{max(tk)}), ticks {min(tk)}-{max(tk)} over "
          f"{(tk[max(tk)] - tk[min(tk)]) / 1e7:.2f} s")
    print(f"  ticks {lo}-{hi}: {hi - lo} ticks in {span:.3f} s: {(hi - lo) / span:.2f} ticks a second")
    print(f"    tick to tick, ms: {spread(gaps)}")
    print(f"    Presents from one tick log to the next: {', '.join(f'{k} x{v}' for k, v in sorted(collections.Counter(per).items()))}")
    i, j = bisect.bisect_left(starts, tk[lo]), bisect.bisect_right(starts, tk[hi])
    win = pres[i:j]
    if len(win) < 2:
        print("    the trace has no Presents over these ticks")
        return 0
    frame = [(win[k][0] - win[k - 1][0]) / 1e4 for k in range(1, len(win))]
    inside = [(e - s) / 1e4 for s, e in win]
    outside = [(win[k][0] - win[k - 1][1]) / 1e4 for k in range(1, len(win))]
    print(f"  Presents over the same span: {len(win)}, {len(win) / span:.2f} a second")
    print(f"    Present to Present, ms: {spread(frame)}")
    print(f"    inside Present (its start to its return), ms: {spread(inside)}")
    print(f"    from a Present's return to the next Present, ms: {spread(outside)}")
    holding, at = set(), []
    for k in (k for k in range(lo, hi + 1) if k in tk):
        n = bisect.bisect(starts, tk[k])
        if 0 < n < len(starts):
            holding.add(n)
            at.append((tk[k] - starts[n - 1]) / 1e4)
    with_tick = [(starts[n] - starts[n - 1]) / 1e4 for n in sorted(holding)]
    others = [(starts[n] - starts[n - 1]) / 1e4 for n in range(i + 1, j) if n not in holding]
    print(f"    the Present-to-Present interval holding a tick log's write, ms: {spread(with_tick)}")
    print(f"    the other intervals, ms: {spread(others)}")
    print(f"    a tick log's write after its interval's Present started, ms: {spread(at)}")
    if args.list:
        print("\n  tick  ms_from_first   gap  presents")
        for k in range(lo, hi + 1):
            if k in tk:
                g = "" if k == lo or k - 1 not in tk else f"{(tk[k] - tk[k - 1]) / 1e4:6.1f}"
                p = "" if k == lo or k - 1 not in tk else bisect.bisect(starts, tk[k]) - bisect.bisect(starts, tk[k - 1])
                print(f"  {k:4d} {(tk[k] - tk[lo]) / 1e4:13.1f} {g:>6} {p:>5}")
    return 0


# ---- the rule replayed: a lifted trace's R against other frames --------------------------------------------------------
CAP_MS = 300.0  # T may lead N by at most this (the float at 0x1174025c, times the speed: 1.0 in the Pydna replay)
TICK_MS = 100.0  # a pop adds this to N ([0x11b04ae0] = 0x64 at 0x1020607e)


def replay(polls: list[float], rs: list[float], lead: float, frame_ms: list[float] | None = None) -> list[float]:
    """The rule (the docstring) over the main loop's polls, ms. The first poll pops the first tick with T - N = lead
    after its frame was added; each later poll first adds its frame (frame_ms, or the time since the poll before:
    timeGetTime's differences add up to the elapsed time) to T, T - N at most CAP_MS, then pops a tick when the job
    started at the pop before is done (that pop + its R) and T >= N; at most one a poll. Returns the pops' times: one
    more than R values, fewer when the polls run out first."""
    pops = [polls[0]]
    lead = min(lead, CAP_MS) - TICK_MS
    end = polls[0] + rs[0]
    for j in range(1, len(polls)):
        lead = min(lead + (frame_ms[j] if frame_ms else polls[j] - polls[j - 1]), CAP_MS)
        if polls[j] >= end and lead >= 0:
            pops.append(polls[j])
            lead -= TICK_MS
            if len(pops) > len(rs):
                break
            end = polls[j] + rs[len(pops) - 1]
    return pops


def rate(pops: list[float]) -> float:
    return (len(pops) - 1) / ((pops[-1] - pops[0]) / 1000)


def traced_r(hits: list[Hit], lo: int, hi: int) -> tuple[list[Hit], list[float]]:
    """The pops of ticks lo-hi in a lifted trace, and for each but the last its R: the pop to the end of the model tick
    the worker started after it (the job whose start is the last before the next pop), ms."""
    pops = [h for h in hits if h.name == "pop" and lo <= tick_number(h) <= hi]
    open_job, span = {}, []
    for h in hits:
        if h.name == "job_tick":
            open_job[h.tid] = h.us
        elif h.name == "job_done" and h.tid in open_job:
            span.append((open_job.pop(h.tid), h.us))
    rs = []
    for a, b in zip(pops, pops[1:]):
        job = [e for s, e in span if a.us <= s <= b.us]
        if not job:
            raise SystemExit(f"no model tick on a worker thread after the pop at {a.us} us: R needs the async ticks")
        rs.append((job[-1] - a.us) / 1000)
    return pops, rs


def own_polls(hits: list[Hit], first_pop: Hit) -> tuple[list[float], list[float], float]:
    """A lifted trace's polls (the first tick-loop pass of each frame of the main loop) from the one that popped
    first_pop on, ms; each frame's ms as the loop measured them; T - N at that first poll (clock_new's ecx)."""
    polls, fms, leads = [], [], []
    cur, lead, want = 0, None, False
    for h in hits:
        if not h.main:
            continue
        if h.name == "frame":
            cur, lead, want = h.r["ebp"], None, True
        elif h.name == "clock_new":
            lead = h.r["ecx"] - (1 << 32) if h.r["ecx"] >= 1 << 31 else h.r["ecx"]
        elif h.name == "loop" and want:
            want = False
            polls.append(h.us / 1000)
            fms.append(float(cur))
            leads.append(lead)
    i = max(j for j, p in enumerate(polls) if p * 1000 <= first_pop.us)
    return polls[i:], fms[i:], float(leads[i] or 0)


def present_polls(trace: Path, ticks: Path, lo: int, pid: int | None) -> tuple[list[float], dict[int, float]]:
    """A watched original's polls, ms: each Present's return from the last one before tick lo's log on (its tick log
    is written just after a Present returns: 0.3 ms after, at the median, in records/runs/20261201_212129); and its
    ticks' log times from tick lo on, on the same clock."""
    import bisect
    w = read_watched(trace)
    pres = w.presents[pid or max(w.presents, key=lambda p: len(w.presents[p]))]
    tk = tick_filetimes(ticks)
    returns = [e for _, e in pres]
    i = bisect.bisect_right(returns, tk[lo]) - 1
    if i < 0:
        raise SystemExit(f"no Present returned before tick {lo}'s log")
    base = returns[i]
    return [(e - base) / 1e4 for e in returns[i:]], {k: (t - base) / 1e4 for k, t in tk.items() if k >= lo}


def bound(rs: list[float], logged: dict[int, float], lo: int) -> list[tuple[int, float, float]]:
    """(tick k, the lifted R of tick k, the original's log k to log k+1) for each tick with both. The original's R of
    tick k is at most that interval: its pop of tick k+1 waits for the job started after the pop of tick k; its tick
    log is written just after the pop (in the lifted build 1.0-1.1 ms after, at the median, over ticks 280-387)."""
    return [(lo + i, r, logged[lo + i + 1] - logged[lo + i]) for i, r in enumerate(rs)
            if lo + i in logged and lo + i + 1 in logged]


def rule(args) -> int:
    import collections
    hits, _, _ = read_trace(Path(args.trace))
    pops, rs = traced_r(hits, args.from_tick, args.to_tick)
    first = tick_number(pops[0])  # past --from-tick when the trace has no pop of it (tick 0, a trace that starts later)
    print(f"R (a pop to the end of the model tick started after it) from {args.trace}, ticks {args.from_tick}-"
          f"{args.to_tick}: {spread(rs)}; traced {rate([p.us / 1000 for p in pops]):.3f} ticks a second")
    sources = []
    if args.own:
        polls, fms, lead = own_polls(hits, pops[0])
        sources.append(("the trace's own frames", polls, fms, [lead], None))
    for f in args.frame_ms or ():
        n = int((sum(max(r, TICK_MS) for r in rs) + f * (len(rs) + 2)) / f) + 2
        sources.append((f"every frame {f} ms", [j * f for j in range(n)], None, args.lead, None))
    if args.presents:
        if not args.presents_ticks:
            raise SystemExit("--presents needs --presents-ticks (the watched run's ticks folder)")
        polls, logged = present_polls(Path(args.presents), Path(args.presents_ticks), first, args.pid)
        seen = [logged[k] for k in range(first, first + len(rs) + 1) if k in logged]
        sources.append((f"the Presents of {args.presents}", polls, None, args.lead, seen))
        b = bound(rs, logged, first)
        over = [(k, r, g) for k, r, g in b if r > g]
        print(f"the original's tick to tick (ms), the most its R can be at each tick: {spread([g for _, _, g in b])}")
        print(f"  the lifted R is longer than that at {len(over)} of {len(b)} ticks; lifted R / that: "
              f"{spread([r / g for _, r, g in b])}; the largest: "
              + ", ".join(f"tick {k} {r:.1f} against {g:.1f}" for k, r, g in sorted(b, key=lambda x: -x[1] / x[2])[:3]))
    for name, polls, fms, leads, seen in sources:
        gaps = [b - a for a, b in zip(polls, polls[1:])]
        print(f"frames: {name}: poll to poll (ms) {spread(gaps[:int(len(rs) * TICK_MS / max(1e-9, statistics.median(gaps)))])}"
              + (f"; its own ticks {first}-{first + len(seen) - 1}: {rate(seen):.3f} a second, tick to "
                 f"tick max {max(b - a for a, b in zip(seen, seen[1:])):.1f} ms" if seen else ""))
        for lead in leads:
            for s in args.r_scale:
                got = replay(polls, [r * s for r in rs], lead, fms)
                if len(got) <= len(rs):
                    print(f"  T - N {lead:g} ms at the first pop, R x {s:g}: the frames ran out after {len(got)} pops")
                    continue
                per = collections.Counter(sum(1 for p in polls if a < p <= b) for a, b in zip(got, got[1:]))
                print(f"  T - N {lead:g} ms at the first pop, R x {s:g}: {rate(got):.3f} ticks a second, tick to tick max "
                      f"{max(b - a for a, b in zip(got, got[1:])):.1f} ms; frames a tick "
                      + ", ".join(f"{k} x{v}" for k, v in sorted(per.items())))
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("probes", help="the --log-at list")
    r = sub.add_parser("report", help="read a --probe-trace file")
    r.add_argument("trace")
    r.add_argument("--ticks", help="the run's ticks/ folder (tick log file times)")
    r.add_argument("--from-tick", type=int, default=280)
    r.add_argument("--to-tick", type=int)
    r.add_argument("--list", action="store_true", help="one line per tick")
    o = sub.add_parser("original", help="the original game's pace, from a watched run's trace and its tick logs")
    o.add_argument("trace", help="records/original_<stamp>.etl (decoded by tracerpt) or the .xml tracerpt wrote of it")
    o.add_argument("--ticks", help="the run's runs/<stamp>/ticks folder (tick log file times)")
    o.add_argument("--pid", type=int, help="the watched process (default: the one with the most Presents)")
    o.add_argument("--from-tick", type=int, default=280)
    o.add_argument("--to-tick", type=int)
    o.add_argument("--list", action="store_true", help="one line per tick")
    w = sub.add_parser("rule", help="replay the rule with a lifted trace's R against other frames")
    w.add_argument("trace", help="a lifted --probe-trace with the pace probes (its R: a pop to the worker's end)")
    w.add_argument("--from-tick", type=int, default=280)
    w.add_argument("--to-tick", type=int, default=387)
    w.add_argument("--own", action="store_true", help="the trace's own frames and T - N (a check of the replay)")
    w.add_argument("--frame-ms", type=float, nargs="+", help="frames of these fixed lengths")
    w.add_argument("--presents", help="a watched original's trace (.etl or tracerpt's .xml): its Presents' returns")
    w.add_argument("--presents-ticks", help="that run's ticks folder: where its tick --from-tick was logged")
    w.add_argument("--pid", type=int, help="the watched process (default: the one with the most Presents)")
    w.add_argument("--lead", type=float, nargs="+", default=[0.0], help="T - N at the first pop, ms (not --own)")
    w.add_argument("--r-scale", type=float, nargs="+", default=[1.0], help="replay R times each of these")
    args = ap.parse_args(argv)
    if args.cmd == "probes":
        print(",".join(f"{a:08x}" for a in PROBES))
        return 0
    if args.cmd == "original":
        return original(args)
    if args.cmd == "rule":
        return rule(args)
    return report(args)


if __name__ == "__main__":
    sys.exit(main())
