"""Where the main thread's battle frame goes: a traced Pydna replay's main thread cut into its frames.

    python scripts/lift/frame_profile.py probes
    python scripts/lift/frame_profile.py table <run> [<run> ...] [--from-tick 280] [--to-tick 387] [--write PATH] [--top N]
                                               [--segments NAME ...]

probes prints the --log-at list: pace_trace.py's PROBES, the main loop's and its battle listener's (FRAME_PROBES), the
thread pool's (POOL_PROBES) and two call sites (SITE_PROBES); build_live.py --log-at "$(python
scripts/lift/frame_profile.py probes)". A run is then

    battle_ticks.py run <label> --exclusive --replay pydna_I.replay --ticks 388 --live-args "--probe-trace <run>/trace.tsv
        --probe-trace-last 4194304 --import-times-at 102060de:280 --import-sites 1"

or the same live.exe arguments after profile_live.py --replay ... --window-ticks 280 387 --write-window <run>/window.tsv --
(a profiled run: its samples.tsv, last_run.txt, ticks/ and lifted.map copied into <run>). 102060de:280 is the 280th
hit of pace_trace.py's 'pop' probe, the pop of tick 280 (the k-th pop is tick k), so live.exe's --import-times window
runs from tick 280 to the report, about a second after tick 387's log. <run> is a folder holding trace.tsv and the
run's output (run.txt, battle_ticks.py's, or last_run.txt, profile_live.py's).

table sums the runs and writes tab-separated rows (first field: the table), in ms a frame:

  frame     the main thread's frames between the pops of --from-tick and --to-tick (each from one 'frame' probe at
            0x100dc2de to the next): wall time, the thread's processor time (QueryThreadCycleTime at the probes), the
            rest (not running: blocked or ready but not scheduled), Presents and their flags, ticks a second.
  segment   the main thread's time between consecutive probe hits, by the probe that began it (the main loop's code
            between two probes; FRAME_PROBES says what lies there), with nested regions (a pool job the main thread
            runs, a wait for a pool task, the model tick's join, a call FRAME_PROBES or SITE_PROBES brackets) taken out
            and given apart: wall, processor, rest. --segments keeps these (and segfn, segcheck) from the runs it names
            only, when the runs' builds hold different probes.
  wait      live.exe's [import-site] lines (--import-sites): the main thread's import calls by call site, their wall
            time in the shim and of it the thread's processor time; blocked = wall - processor. The kind comes from
            the import (Present, a kernel object wait, a pool task's wait when the site is in 0x11386310, a critical
            section, sleep, file I/O, a Direct3D call) and the site's function from the inventory. These are a
            frame of the --import-times window (its own frame count), not of the trace's frames.
  bridge    the window's Direct3D and DXGI calls by method (the slot names of d3d11_bridge.c's generated table):
            calls and ms a frame on the main thread and the others, the main thread's processor ms (sites summed),
            and live.exe's copy, Unmap and guard lines of the bridge.
  pool      the global pool's jobs (0x101865d0, a thread draining the queue, and 0x1137f700, a pool thread) by the
            thread that ran them (main; worker: a pool thread inside the model tick it runs; pool: another pool
            thread) and the job's vtable (its vfn 4, read from the image, and the function that thunk calls): runs,
            wall and processor ms a frame. site: SITE_PROBES' calls by the same roles. submit: 0x113650d0's callers by
            thread. waited: the main thread's waits in 0x11386310 by caller, with where the task was when the wait
            began (done, running on main/worker/pool, or still queued).
  category, function, item   with a profiled run's samples.tsv: the main thread's processor time in the frames, as
            profile_live.py classifies it (lifted code /O2 and /Od by function, helpers, the runner's dispatch and
            transfers, the bridge, import shims, used before a wait).
  segfn     the same samples by the segment (as the segment table labels it) their look fell in.
  segcheck  each segment's processor time from the trace's cycle counts against the samples' (whose looks thin out in
            some segments and hand those cycles to the next look: lane q-frame's runs, docs/lifted_tier.md).
  thread    live.exe's "window thread:" lines: each guest thread's instructions in the window.
  rank      the frame's wall time ranked: the waits (blocked ms by kind and function), the rest of the time not
            running outside import calls, and the processor time, with the fix each implies where FIXES gives one.
            With segments and samples, each segment's processor time from the trace is split as the samples in it
            split; with samples only, the samples scaled to the trace's processor time; else the import calls' processor
            time and the rest.
"""
from __future__ import annotations

import argparse
import bisect
import collections
import re
import statistics
import struct
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pace_trace  # noqa: E402
import profile_live  # noqa: E402
import worker_profile  # noqa: E402
from image import IMAGE_BASE, ROOT, load_functions, load_image  # noqa: E402

try:
    import capstone  # only to name a job's body (Names.job)
except ImportError:
    capstone = None

# address -> (name, what lies there), each read from the image's disassembly. 0x100ec5c0 calls the main loop 0x100dbf80
# once (after its frame limiter: 0x100ec5e4-0x100ec687) and returns; 0x100dbf80's frame is measured at 'frame'
# (pace_trace.py, 0x100dc2de); the renderer is **[edi+0x70], the mode on top of the stack ebx (before the tick loop)
# and esi (after it).
FRAME_PROBES = {
    0x100EC5C0: ("o_entry", "0x100ec5c0 entry: 0x101061b0 is called first"),
    0x100EC5D1: ("o_pumped", "0x100ec5c0: 0x101061b0 returned; IsWindow, the frame limiter's test"),
    0x100EC6BB: ("o_pre", "0x100ec5c0: 0x1010eda0 is called"),
    0x100EC6C0: ("o_pre_done", "0x100ec5c0: 0x1010eda0 returned; 0x100e8240, then the main loop 0x100dbf80"),
    0x100EC6DC: ("o_frame_done", "0x100ec5c0: the main loop 0x100dbf80 returned; its frame counter, 0x112bff20"),
    0x100DBF80: ("ml_entry", "main loop 0x100dbf80 entry: QueryPerformanceCounter, the listeners at [ecx+0x24], "
                             "0x10cba590, the frame's time (0x112e2bb0, 0x112e2bf0) up to 'frame'"),
    0x100DC4EC: ("ml_dd7a0", "main loop: call 0x100dd7a0 (after 0x100d6560, 0x10cb8480, 0x10cb8420, 0x10cb8450)"),
    0x100DC4F1: ("ml_dd7a0_done", "main loop: 0x100dd7a0 returned; mode changes (vfn 0x40/0x44/0x48 of [edi+0x34])"),
    0x100DC753: ("ml_m30", "main loop: call [eax+0x30], the mode's vfn 0x30 (ebx = the mode, eax = its vtable)"),
    0x100DC756: ("ml_m30_done", "main loop: the mode's vfn 0x30 returned; 0x100dd280 next"),
    0x100DC762: ("ml_dd280_done", "main loop: 0x100dd280 returned; the listeners at [edi+0x64], vfn 0x2c"),
    0x100DC793: ("ml_m2c_done", "main loop: the listeners' vfn 0x2c done; 0x100ddcd0 next"),
    0x100DC79F: ("ml_ddcd0_done", "main loop: 0x100ddcd0 returned; the mode's vfn 0x20 (the battle's clock) next"),
    0x100DC7AA: ("ml_m20_done", "main loop: the mode's vfn 0x20 returned; the tick loop follows"),
    0x100DCE61: ("ml_r360_1", "main loop: call [eax+0x360] with 1, the renderer's (eax = its vtable); before it "
                              "0x101150a0(0)"),
    0x100DCE67: ("ml_r360_1_done", "main loop: the renderer's vfn 0x360(1) returned; the listeners at [edi+0xb8] "
                                   "(vfn 4), the mode's vfn 0x7c and 0x78 when flagged"),
    0x100DCE8B: ("ml_lis", "main loop: call [eax+4], a listener of the array at [edi+0xb8] (ecx = it, eax = its vtable)"),
    0x100DCE8E: ("ml_lis_done", "main loop: the listener's vfn 4 returned; the next listener, or [0x119ef0cf] tested"),
    # the one listener of the Pydna replay's battle frames (vtable 0x1173dbc0, ml_lis): its vfn 4, 0x100d6e30 (ebx =
    # the listener; esi = its first argument, the main loop's ebx; the battle mode's vtable 0x11754108 has 0x10207250
    # at 0x34, 0x100d6560 at 0x24)
    0x100D6E46: ("lis_scene", "0x100d6e30: call [eax+0x34] of its first argument (eax = that one's vtable)"),
    0x100D6E49: ("lis_scene_done", "0x100d6e30: vfn 0x34 returned"),
    0x100D6E4D: ("lis_views", "0x100d6e30: call 0x100d7090 (ecx = [ebx+8])"),
    0x100D6E52: ("lis_views_done", "0x100d6e30: 0x100d7090 returned"),
    0x100D6E56: ("lis_uis", "0x100d6e30: call 0x100d7040 (ecx = [ebx+8])"),
    0x100D6E5B: ("lis_uis_done", "0x100d6e30: 0x100d7040 returned"),
    0x100D6E5F: ("lis_m24", "0x100d6e30: call [eax+0x24] of its first argument"),
    0x100D6E62: ("lis_m24_done", "0x100d6e30: vfn 0x24 returned; vfn 0x10 of [esi+0x68] and [esi+0x6c] when "
                                 "set"),
    0x100D6E99: ("lis_r34c", "0x100d6e30: call [eax+0x34c] of [ebx+4] (eax = its vtable)"),
    0x100D6E9F: ("lis_r34c_done", "0x100d6e30: vfn 0x34c returned"),
    0x100D6EB0: ("lis_r70", "0x100d6e30: call [eax+0x10] of [[[ebx+8]+0x70]+0x70] (eax = its vtable)"),
    0x100D6EB3: ("lis_r70_done", "0x100d6e30: vfn 0x10 returned; 0x100d6e30 returns"),
    0x100DCEBB: ("ml_m7c", "main loop: call [eax+0x7c], the mode's (esi = the mode; when [0x119ef0cf] is set), then "
                           "0x100f6ea0(0x119f06ac)"),
    0x100DCEBE: ("ml_m7c_done", "main loop: the mode's vfn 0x7c returned"),
    0x100DCEFF: ("ml_m78", "main loop: call [eax+0x78], the mode's (when 0x101028f0(0x119f06ac) answered nonzero)"),
    0x100DCF02: ("ml_m78_done", "main loop: the mode's vfn 0x78 returned; 0x100f6ea0(0x119f06ac)"),
    0x100DCF1E: ("ml_m80", "main loop: call [eax+0x80], the mode's vfn 0x80 (esi = the mode, eax = its vtable)"),
    0x100DCF24: ("ml_m80_done", "main loop: the mode's vfn 0x80 returned; 0x101150a0(0)"),
    0x100DCF4A: ("ml_r354", "main loop: call [eax+0x354], the renderer's (eax = its vtable; when [edi+0xd4] is 0)"),
    0x100DCF50: ("ml_r354_done", "main loop: the renderer's vfn 0x354 returned; 0x100d6560 on the renderer"),
    0x100DCF66: ("ml_r360_0", "main loop: call [eax+0x360] with 0, the renderer's (eax = its vtable)"),
    0x100DCF6C: ("ml_r360_0_done", "main loop: the renderer's vfn 0x360(0) returned; 0x101150a0(1)"),
    0x100DCF83: ("ml_r3b0", "main loop: call eax, the renderer's vfn 0x3b0 (eax = its target)"),
    0x100DCF89: ("ml_sleep", "main loop: vfn 0x3b0 answered true: SleepEx(5, 1) is called"),
    0x100DCF93: ("ml_exit", "main loop: returns ([edi+0x30] == 0)"),
}
# The global thread pool (singleton [0x119f3ee0]): its queue is the intrusive list at +0xc under the critical section
# at +0x24. 0x113650d0 submits a task, 0x1137f700 is a pool thread's loop (it waits on its semaphore, takes the first
# task and runs its vfn 4), 0x101865d0 is called by a thread that drains the queue itself (each parallel for's caller:
# 0x1012eac0, 0x1012e5a0 and others), 0x11386310 waits for one task (WaitForSingleObject(task+0x1c, INFINITE)).
POOL_PROBES = {
    0x10186684: ("drain_run", "0x101865d0: call [eax+4], a job taken from the queue runs on this thread; eax = its "
                              "vtable, esi = the job"),
    0x10186687: ("drain_ran", "0x101865d0: the job returned"),
    0x1137F77E: ("pool_run", "0x1137f700: call [eax+4], a pool thread runs the task it took; eax = its vtable, "
                             "esi = the task"),
    0x1137F781: ("pool_ran", "0x1137f700: the task returned"),
    0x113650D0: ("submit", "0x113650d0 entry, a task goes to the global pool: s0 = the caller, s1 = the task"),
    0x11365112: ("submit_inline", "0x113650d0: the pool has no threads ([ebx+0x1c] 0): the task runs here"),
    0x11386310: ("jwait", "0x11386310 entry, a wait for one task: ecx = the task, s0 = the caller"),
    0x11386325: ("jwait_os", "0x11386310: WaitForSingleObject(task+0x1c, INFINITE) is called"),
    0x1138632B: ("jwait_end", "0x11386310: returns"),
}
# The call sites of the main thread's two largest functions in the profile (each the only call of its callee in the
# image): 0x1156d710 from 0x115c0940, and 0x1134ecc0 (0x11357e10 inline, or its rows queued as pool jobs of vtable
# 0x118a2238, a semaphore each, 0x100f12c0) from 0x1135aeb0.
SITE_PROBES = {
    0x115C0958: ("tile_acc", "0x115c0940: call 0x1156d710 (ecx = [edi+0x9c])"),
    0x115C095D: ("tile_acc_done", "0x115c0940: 0x1156d710 returned"),
    0x1135AF2F: ("blend_rows", "0x1135aeb0: call 0x1134ecc0 (0x11357e10 inline or its rows queued)"),
    0x1135AF34: ("blend_rows_done", "0x1135aeb0: 0x1134ecc0 returned"),
}
PROBES = {**pace_trace.PROBES, **FRAME_PROBES, **POOL_PROBES, **SITE_PROBES}
NAME = {a: n for a, (n, _) in PROBES.items()}
REGIONS = {"drain_run": "drain_ran", "pool_run": "pool_ran", "jwait": "jwait_end", "join_wait": "join_done",
           "inline_tick": "inline_done", "ml_lis": "ml_lis_done", "tile_acc": "tile_acc_done",
           "blend_rows": "blend_rows_done", **{f"lis_{k}": f"lis_{k}_done" for k in ("scene", "views", "uis", "m24", "r34c",
                                                                                     "r70")}}
SITE_BEGIN = {n for n, _ in SITE_PROBES.values() if not n.endswith("_done")}
SITE_END = {f"{n}_done": n for n in SITE_BEGIN}
POINTS = {"submit", "submit_inline", "jwait_os"}  # counted, not segment boundaries
# What a finding implies, by rank item (prefix match), from lane q-frame's runs of 2026-12-02 (docs/lifted_tier.md,
# "Where the main thread's battle frame goes"). Under the pace rule (pace_trace.py rule) a frame between about 48 ms
# and R (a pop to the end of the worker's model tick, 64 ms at the median there) takes two frames a tick and loses
# ticks, so a fix that shortens the frame keeps 10 ticks a second alone only when the frame stays above R or goes to
# about 48 ms or below.
FIXES: dict[str, str] = {
    "processor: lifted code, hot list (/O2): 1156d710": "native: the admitted stand-in port/native/tile_feedback.h, off by "
        "default (--native-on 1156d710); alone it puts the frame into the band that loses ticks (measured.json: 17.4-17.7 "
        "fps, 8.2-8.4 ticks/s), so together with 11357e10's",
    "processor: lifted code, hot list (/O2): 11357e10": "native: the admitted stand-in port/native/layer_blend.h, off by "
        "default (--native-on 11357e10); the main thread drains about 9 of its row jobs a frame from the pool's queue "
        "and the pool threads run the other ~107, so on it also shortens the work ahead of the main thread's joins",
    "processor: used before a wait": "none to act on: processor time between a look and the wait it was found in, "
        "which sampling cannot place",
    "processor: no sample's look": "none: a segment no look fell in",
    "processor: transfers: dispatch loop": "runner: transfers through run() (most in the render frame 0x1140b350): "
        "linked calls on the main thread's render paths, as lane q-worker's linked build gave the worker",
    "processor: transfers: linked calls": "runner: the linked calls' own cost (live_link_icall: calls through vtables)",
    "processor: Direct3D 11 bridge: b11_guard_list": "bridge: GetWriteWatch over the guarded mirrors' open regions at "
        "each WRITE_NO_OVERWRITE Unmap",
    "processor: Direct3D 11 bridge: m_ID3D11DeviceContext_Map": "bridge: about 770 Map/Unmap pairs a frame on the "
        "main thread (the shadows' fill and copy-back)",
    "processor: Direct3D 11 bridge: m_ID3D11DeviceContext_Unmap": "bridge: the copy-back of written pages at Unmap",
    "processor: lifted code, cold (/Od)": "hot list: the main thread's cold functions of this profile (hot_list.py)",
    "processor: runtime helpers": "hot form: the helper's callers onto the hot list, or the helper inline (fast_inc)",
    "processor: lifted code, hot list (/O2): 116bd8d0": "native library: the inventory's crt_memmove_generic, a "
        "candidate for the host's memmove through verify_native.py admission (linked, not reconstructed)",
    "processor: import shims": "engine design: CreateSemaphoreA and ReleaseSemaphore, a semaphore made for each queued "
        "job (0x100f12c0) and the pool's wake-up (0x11386330), about 790 and 680 a frame",
    "wait: kernel object wait at": "engine design: a parallel for's join, most of them under 0x100d7090 (the main "
        "thread drains its share of the jobs, then waits for the pool's); less work ahead in the pool's FIFO queue "
        "shortens it",
    "not running outside import calls": "runner and bridge: preemption, page faults and the bridge's write-fault "
        "guards; not split further",
    "wait: Direct3D/DXGI call": "mostly the measurement: a short call's wall time holds part of its two "
        "QueryThreadCycleTime calls (about 0.2 us a call), and the shim lock for shims without SH_FREE",
    "wait: other import": "mostly the measurement (as for the Direct3D calls), and the shim lock",
}
WAIT_SITE = (0x11386310, 0x1138632C)  # job_task_wait_for_completion's body
FILE_IO = ("ReadFile", "WriteFile", "CreateFile", "MapViewOfFile", "UnmapViewOfFile", "GetFileSize", "SetFilePointer",
           "FindFirstFile", "FindNextFile", "GetFileAttributes", "CloseHandle")
SLOT = re.compile(r"^\s*M\((\w+), (\w+), (\w+), (\d+), (\d+), '")


class Hit:
    __slots__ = ("us", "name", "tid", "main", "r", "cycles", "s")

    def __init__(self, us, name, tid, main, r, cycles, s):
        self.us, self.name, self.tid, self.main, self.r, self.cycles, self.s = us, name, tid, main, r, cycles, s


def read_trace(path: Path) -> tuple[list[Hit], list[tuple[int, int, int]], dict]:
    """The probe hits (with s0/s1 when live.exe wrote them), the Presents (us, frame, flags) and the header."""
    hits, frames, head = [], [], {}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            if line.startswith("#"):
                m = pace_trace.HEADER.search(line)
                if m:
                    head = dict(zip(("freq", "started", "now", "filetime"), map(int, m.groups())))
                m = pace_trace.TSC_HZ.search(line)
                if m:
                    head["tsc_hz"] = int(m.group(1))
                continue
            p = line.rstrip("\n").split("\t")
            if p[0] == "P":
                addr = int(p[2], 16)
                hits.append(Hit(int(p[1]), NAME.get(addr, f"{addr:08x}"), int(p[3]), p[4] == "1",
                                dict(zip(pace_trace.REGS, (int(x, 16) for x in p[5:13]))),
                                int(p[13]) if len(p) > 13 else None,
                                (int(p[15], 16), int(p[16], 16)) if len(p) > 16 else (0, 0)))
            elif p[0] == "F":
                frames.append((int(p[1]), int(p[2]), int(p[3]) if len(p) > 3 else -1))  # -1: no flags (older live.exe)
    hits.sort(key=lambda h: h.us)
    return hits, frames, head


class Names:
    """A guest address's function (the inventory's body ranges) and the inventory's name; a vtable's vfn 4."""

    def __init__(self):
        self.fns = load_functions()
        self.starts = [f.addr for f in self.fns]
        self.image = load_image()

    def fn(self, addr: int) -> str:
        k = bisect.bisect_right(self.starts, addr) - 1
        for f in self.fns[max(0, k - 8):k + 1][::-1]:  # a chunked function's later ranges lie past others' starts
            if any(lo <= addr < hi for lo, hi in f.ranges):
                return f"{f.addr:08x} {f.name}"
        return f"{addr:08x} (no inventory function)"

    def dword(self, addr: int) -> int | None:
        at = addr - IMAGE_BASE
        return struct.unpack_from("<I", self.image, at)[0] if 0 <= at <= len(self.image) - 4 else None

    def job(self, vtable: int) -> str:
        """The vtable's vfn 4 and, when capstone is installed, the function it calls in its first 16 bytes (a job's
        body: the pool's jobs are such thunks)."""
        run = self.dword(vtable + 4)
        if not run:
            return f"vtable {vtable:08x}: vfn 4 ?"
        body = ""
        if capstone is not None:
            at = run - IMAGE_BASE
            for ins in capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32).disasm(self.image[at:at + 16], run):
                if ins.mnemonic == "call" and ins.op_str.startswith("0x"):
                    body = f" calls {self.fn(int(ins.op_str, 16))}"
                    break
                if ins.mnemonic in ("ret", "jmp"):
                    break
        return f"vtable {vtable:08x}: vfn 4 {self.fn(run)}{body}"


def slot_names() -> dict[tuple[str, int], str]:
    """(interface, slot) -> method, from d3d11_bridge.c's generated table (the SDK's vtable order)."""
    out = {}
    for line in (ROOT / "port" / "lifted_live" / "d3d11_bridge.c").read_text(encoding="utf-8").splitlines():
        m = SLOT.match(line)
        if m:
            out[(m.group(1), int(m.group(4)))] = m.group(3)
    return out


def method(name: str, slots: dict) -> str:
    """com!ID3D11DeviceContext#14 -> ID3D11DeviceContext::Map (#14)."""
    iface, _, slot = name.partition("#")
    return f"{iface}::{slots.get((iface, int(slot)), '?')} (#{slot})" if slot.isdigit() else name


def wait_kind(imp: str, site: int, slots: dict) -> str:
    dll, _, name = imp.partition("!")
    if dll == "com":
        m = method(name, slots)
        return "Present" if "::Present " in m else f"Direct3D/DXGI call: {m}"
    if name.startswith(("WaitForSingleObject", "WaitForMultipleObjects", "MsgWaitForMultipleObjects", "SignalObjectAndWait")):
        return "pool task wait (0x11386310)" if WAIT_SITE[0] <= site < WAIT_SITE[1] else "kernel object wait"
    if name in ("EnterCriticalSection", "TryEnterCriticalSection", "AcquireSRWLockExclusive", "AcquireSRWLockShared"):
        return "critical section"
    if name in ("Sleep", "SleepEx", "SwitchToThread"):
        return "sleep"
    if name.startswith(FILE_IO):
        return "file I/O"
    if name in ("DispatchMessageW", "DispatchMessageA", "PeekMessageW", "PeekMessageA", "GetMessageW"):
        return "window messages (a shim's time includes the window procedure)"
    return f"other import: {imp}"


def run_output(run: Path) -> str:
    for name in ("run.txt", "last_run.txt"):
        if (run / name).exists():
            return (run / name).read_text(encoding="utf-8", errors="replace")
    raise SystemExit(f"{run}: no run.txt or last_run.txt")


class Acc:
    def __init__(self):
        self.frames = 0
        self.frame_wall: list[float] = []
        self.frame_cpu: list[float] = []
        self.span_s = 0.0
        self.ticks = 0
        self.presents = collections.Counter()  # flags -> Presents in the span
        self.seg = collections.defaultdict(lambda: [0, 0.0, 0.0])  # label -> [count, wall us, cpu us]
        self.pool = collections.defaultdict(lambda: [0, 0.0, 0.0])  # (role, vtable) -> runs, wall us, cpu us
        self.submit = collections.Counter()  # (role, caller) -> calls
        self.site = collections.defaultdict(lambda: [0, 0.0, 0.0])  # (SITE_PROBES region, role) -> calls, wall us, cpu us
        self.waited = collections.defaultdict(lambda: [0, 0.0, 0.0])  # (caller, state, runner, vtable) -> n, wall, cpu
        self.w_frames = 0  # --import-times window frames, summed
        self.w_seconds = 0.0
        self.sites = collections.defaultdict(lambda: [0, 0.0, 0.0])  # (import, site) -> calls, ms, cpu ms
        self.imports = collections.defaultdict(lambda: [0, 0.0, 0.0])  # import -> calls, main ms, others ms
        self.bridge_lines: list[str] = []
        self.threads: list[str] = []
        self.cats = collections.Counter()  # category -> cycles ms
        self.fns = collections.defaultdict(collections.Counter)  # entry -> own/helpers/dispatch/wait ms
        self.items = collections.Counter()
        self.fn_tier: dict[str, str] = {}
        self.src: dict[str, tuple[str, str]] = {}
        self.sampled_frames = 0
        self.heads: list[str] = []
        self.seg_items = collections.Counter()  # (segment at the look, category, item) -> cycles ms
        self.seg_frames = 0  # frames of the runs whose segments are kept (--segments)
        self.seg_sampled_frames = 0
        self.site_frames = 0  # frames of the runs whose build has SITE_PROBES


def frames_in(hits: list[Hit], lo_tick: int, hi_tick: int) -> tuple[list[Hit], int, int]:
    pops = [h for h in hits if h.name == "pop"]
    tick_of = {id(p): p.r["ecx"] // max(1, p.r["ecx"] - p.r["edx"]) for p in pops}
    lo = next((p.us for p in pops if tick_of[id(p)] == lo_tick), None)
    hi = next((p.us for p in pops if tick_of[id(p)] == hi_tick), None)
    if lo is None or hi is None:
        raise SystemExit(f"the trace has no pop of tick {lo_tick if lo is None else hi_tick}")
    marks = [h for h in hits if h.main and h.name == "frame" and lo <= h.us <= hi]
    return marks, lo, hi


def role_of(tid: int, us: int, ticks_by: dict[int, list[tuple[int, int]]], main_tid: int) -> str:
    if tid == main_tid:
        return "main"
    spans = ticks_by.get(tid, [])
    k = bisect.bisect_right(spans, (us, 1 << 62)) - 1
    return "worker" if k >= 0 and spans[k][0] <= us <= spans[k][1] else "pool"


def add_trace(run: Path, args, acc: Acc, names: Names) -> tuple[int, int, int, dict]:
    hits, presents, head = read_trace(run / "trace.tsv")
    marks, lo, hi = frames_in(hits, args.from_tick, args.to_tick)
    if len(marks) < 2:
        raise SystemExit(f"{run}: fewer than two frames between the pops of ticks {args.from_tick} and {args.to_tick}")
    hz = head.get("tsc_hz") or 0
    us_of = (lambda c: c * 1e6 / hz) if hz else (lambda c: float("nan"))  # noqa: E731
    t0, t1 = marks[0].us, marks[-1].us
    for a, b in zip(marks, marks[1:]):
        acc.frame_wall.append((b.us - a.us) / 1000)
        acc.frame_cpu.append(us_of(b.cycles - a.cycles) / 1000 if a.cycles is not None else float("nan"))
    n_frames = len(marks) - 1
    acc.frames += n_frames
    acc.span_s += (hi - lo) / 1e6
    acc.ticks += args.to_tick - args.from_tick
    for us, _, flags in presents:
        if lo <= us <= hi:
            acc.presents[flags] += 1
    main_tid = marks[0].tid
    # the model ticks each pool thread ran (job_tick .. job_done)
    ticks_by: dict[int, list[tuple[int, int]]] = collections.defaultdict(list)
    begun: dict[int, int] = {}
    for h in hits:
        if h.name == "job_tick":
            begun[h.tid] = h.us
        elif h.name == "job_done" and h.tid in begun:
            ticks_by[h.tid].append((begun.pop(h.tid), h.us))
    # segments of the main thread inside [t0, t1] (not kept for a run --segments leaves out)
    use_seg = not args.segments or run.name in args.segments
    seg_acc = acc.seg if use_seg else collections.defaultdict(lambda: [0, 0.0, 0.0])
    if use_seg:
        acc.seg_frames += n_frames
    stack: list[tuple[str, str]] = []  # open regions: (the probe that ends it, its label)
    label, prev = "before the first probe", None
    spans: list[tuple[int, int, str]] = []  # (from us, to us, the segment credited): add_samples places looks in them
    for h in (h for h in hits if h.tid == main_tid and t0 <= h.us <= t1 and h.name not in POINTS):
        if prev is not None:  # the time since the last hit goes to the innermost open region, else to the segment
            spans.append((prev.us, h.us, stack[-1][1] if stack else label))
            s = seg_acc[stack[-1][1] if stack else label]
            s[1] += h.us - prev.us
            s[2] += us_of(h.cycles - prev.cycles) if prev.cycles is not None and h.cycles is not None else 0.0
        if h.name in REGIONS:
            key = (names.job(h.r["eax"]) if h.name in ("drain_run", "ml_lis") else
                   f"from {names.fn(h.s[0])} (return {h.s[0]:08x})" if h.name == "jwait" else "")
            parent = stack[-1][1] if stack else label
            stack.append((REGIONS[h.name], f"{h.name}{': ' + key if key else ''} [in {parent}]"))
            seg_acc[stack[-1][1]][0] += 1
        elif stack and h.name == stack[-1][0]:
            stack.pop()
        elif h.name in REGIONS.values():
            stack.clear()  # an end whose begin came before t0
        else:
            label = f"after {h.name}"
            if not stack:
                seg_acc[label][0] += 1
        prev = h
    # pool jobs: every thread
    open_run: dict[int, list[Hit]] = collections.defaultdict(list)  # a job may drain the queue itself: a stack
    runs: list[tuple[int, int, int, str, int]] = []  # (start, end, task, role, vtable)
    open_site: dict[tuple[int, str], list[Hit]] = collections.defaultdict(list)
    for h in hits:
        if h.name in ("drain_run", "pool_run"):
            open_run[h.tid].append(h)
        elif h.name in ("drain_ran", "pool_ran") and open_run[h.tid]:
            a = open_run[h.tid].pop()
            role = role_of(a.tid, a.us, ticks_by, main_tid)
            runs.append((a.us, h.us, a.r["esi"], role, a.r["eax"]))
            if t0 <= a.us <= t1:
                p = acc.pool[(role, a.r["eax"])]
                p[0] += 1
                p[1] += h.us - a.us
                p[2] += us_of(h.cycles - a.cycles) if a.cycles is not None else 0.0
        elif h.name == "submit" and t0 <= h.us <= t1:
            acc.submit[(role_of(h.tid, h.us, ticks_by, main_tid), h.s[0])] += 1
        elif h.name in SITE_BEGIN:
            open_site[(h.tid, h.name)].append(h)
        elif h.name in SITE_END and open_site[(h.tid, SITE_END[h.name])]:
            a = open_site[(h.tid, SITE_END[h.name])].pop()
            if t0 <= a.us <= t1:
                s = acc.site[(a.name, role_of(a.tid, a.us, ticks_by, main_tid))]
                s[0] += 1
                s[1] += h.us - a.us
                s[2] += us_of(h.cycles - a.cycles) if a.cycles is not None else 0.0
    if any(h.name in SITE_BEGIN for h in hits):  # a build with SITE_PROBES
        acc.site_frames += n_frames
    by_task: dict[int, list[tuple[int, int, str, int]]] = collections.defaultdict(list)
    for s, e, task, role, vt in runs:
        by_task[task].append((s, e, role, vt))
    for v in by_task.values():
        v.sort()
    open_wait: list[Hit] = []
    for h in hits:
        if h.tid != main_tid or not (t0 <= h.us <= t1):
            continue
        if h.name == "jwait":
            open_wait.append(h)
        elif h.name == "jwait_end" and open_wait:
            a = open_wait.pop()
            task = a.r["ecx"]
            tried = [r for r in by_task.get(task, []) if r[0] <= h.us]  # its last run that began before the wait ended
            if not tried:
                state, runner, vt = "no run of it seen (ran before the trace, or not through the pool)", "-", 0
            else:
                s, e, runner, vt = tried[-1]
                state = ("done before the wait" if e <= a.us else f"running on {runner} at the wait" if s <= a.us
                         else "queued at the wait")
            w = acc.waited[(a.s[0], state, runner, vt)]
            w[0] += 1
            w[1] += h.us - a.us
            w[2] += us_of(h.cycles - a.cycles) if a.cycles is not None else 0.0
    return t0, t1, n_frames, head, spans if use_seg else []


def add_output(run: Path, acc: Acc) -> None:
    text = run_output(run)
    m = re.search(r"^window:\s+from frame (\d+), ([\d.]+) s, (\d+) frames", text, re.M)
    if m:
        acc.w_frames += int(m.group(3))
        acc.w_seconds += float(m.group(2))
    for m in re.finditer(r"^\[import-site\] (\S+) site=([0-9a-f]+) calls=(\d+) ms=([\d.]+) cpu_ms=([\d.]+)$", text, re.M):
        s = acc.sites[(m.group(1), int(m.group(2), 16))]
        s[0] += int(m.group(3))
        s[1] += float(m.group(4))
        s[2] += float(m.group(5))
    for m in re.finditer(r"^\[import-time\] (\S+) calls=(\d+) main_ms=([\d.]+) others_ms=([\d.]+)", text, re.M):
        s = acc.imports[m.group(1)]
        s[0] += int(m.group(2))
        s[1] += float(m.group(3))
        s[2] += float(m.group(4))
    acc.bridge_lines += [f"{run.name}: {line.strip()}" for line in text.splitlines()
                         if line.startswith(("window d3d11 bridge", "window instructions:", "window import sites:"))
                         or (line.startswith("window:") and "from frame" in line)]
    acc.threads += [f"{run.name}: {line[30:].strip()}" for line in text.splitlines() if line.startswith("window thread:")]


def add_samples(run: Path, acc: Acc, t0: int, t1: int, head: dict, n_frames: int,
                spans: list[tuple[int, int, str]]) -> bool:
    if not (run / "samples.tsv").exists():
        return False
    rows, start_ft, hz = worker_profile.read_samples(run)
    now_us = (head["now"] - head["started"]) * 1_000_000 // head["freq"]
    to_ms = lambda us: (head["filetime"] + (us - now_us) * 10 - start_ft) / 1e4  # noqa: E731
    a_ms, b_ms = to_ms(t0), to_ms(t1)
    to_us = lambda ms: (ms * 1e4 + start_ft - head["filetime"]) / 10 + now_us  # noqa: E731  (to_ms inverted)
    starts = [s[0] for s in spans]
    names = profile_live.thread_names()
    main = next((t for t, n in names.items() if n == "main thread"), None)
    src, _ = worker_profile.run_sources(run, ROOT)
    acc.src.update(src)
    helpers = profile_live.helper_names()
    tiers = {path: tier for path, tier in src.values()}
    prev = None
    for row in sorted((r for r in rows if r[1] == main), key=lambda r: r[0]):
        lo, hi = (prev if prev is not None else row[0] - 4), row[0]
        prev = row[0]
        share = worker_profile.overlap(lo, hi, [(a_ms, b_ms)], [a_ms])
        if share <= 0.0:
            continue
        c = row[4] * share * 1000 / hz  # ms
        cat, item = profile_live.classify(row, src, helpers, tiers)
        acc.cats[cat] += c
        acc.items[(cat, item)] += c
        if spans:
            k = bisect.bisect_right(starts, to_us(hi)) - 1  # the segment the look fell in
            seg = spans[k][2] if k >= 0 and spans[k][0] <= to_us(hi) <= spans[k][1] else "outside the traced segments"
            acc.seg_items[(seg, cat, item)] += c
        if row[2] in "GH":
            own = cat.startswith("lifted code")
            entry = item.split(" ")[1] if own else row[3]
            acc.fns[entry]["own" if own else "helpers"] += c
            if own:
                acc.fn_tier[entry] = cat
        elif row[2] in "RW" and len(row) > 6 and row[6] not in ("0", "00000000"):
            acc.fns[f"{int(row[6], 16):08x}"]["dispatch" if row[2] == "R" else "wait"] += c
    acc.sampled_frames += n_frames
    if spans:
        acc.seg_sampled_frames += n_frames
    return True


def rank_key(cat: str, item: str, names: Names) -> str:
    """A sample's rank item: a lifted function, a category's item (bridge, shims, transfers, helpers, waits), or the
    category."""
    if cat.startswith("lifted code"):
        entry = item.split(" ")[1]
        return f"processor: {cat}: {entry} {names.fn(int(entry, 16)).split(' ', 1)[1]}"
    if cat.startswith(("Direct3D 11 bridge", "import shims", "transfers", "runtime helpers", "used before")):
        return f"processor: {cat}: {item}"
    return f"processor: {cat}"


def fix_of(item: str) -> str:
    return next((v for k, v in FIXES.items() if item.startswith(k)), "")


def table(args) -> int:
    acc, names, slots = Acc(), Names(), slot_names()
    for r in args.run:
        run = Path(r)
        t0, t1, n, head, spans = add_trace(run, args, acc, names)
        add_output(run, acc)
        sampled = add_samples(run, acc, t0, t1, head, n, spans)
        acc.heads.append(f"# run {run.name}: {n} frames in ticks {args.from_tick}-{args.to_tick}"
                         + ("; profiled (samples.tsv)" if sampled else ""))
    F, WF = acc.frames, max(1, acc.w_frames)
    wall, cpu = sum(acc.frame_wall), sum(acc.frame_cpu)
    out = [f"# frame_profile.py table: {len(args.run)} run(s), ticks {args.from_tick}-{args.to_tick}", *acc.heads,
           "# ms a frame: of the trace's frames (frame, segment, pool, category, function) or of the --import-times "
           f"window's ({acc.w_frames} frames in {acc.w_seconds:.1f} s; wait, bridge)"]
    pres = sum(acc.presents.values())
    out.append(f"frame\tframes\t{F}")
    out.append(f"frame\twall ms a frame\tmean {wall / F:.2f}\t{pace_trace.spread(acc.frame_wall)}")
    out.append(f"frame\tprocessor ms a frame\tmean {cpu / F:.2f}\t{pace_trace.spread(acc.frame_cpu)}")
    out.append(f"frame\tnot running ms a frame\tmean {(wall - cpu) / F:.2f}")
    out.append(f"frame\tticks a second\t{acc.ticks / acc.span_s:.3f}")
    flagged = pres - acc.presents[-1]
    out.append(f"frame\tPresents a second\t{pres / acc.span_s:.2f}\t" + (
        f"of {flagged} with flags: in front {acc.presents[0]}, occluded "
        f"{sum(v for k, v in acc.presents.items() if k > 0 and k & 1)}, in the background "
        f"{sum(v for k, v in acc.presents.items() if k > 0 and k & 2)}" if flagged else
        "the trace has no flags (an older live.exe): in front or behind is not known from it"))
    out.append("# segment: label (after X: the main thread's time from probe X to the next probe; a region: its "
               f"own time without what is nested in it), count a frame, wall ms a frame, processor ms, not running ms "
               f"({acc.seg_frames} frames" + (f" of {' '.join(args.segments)})" if args.segments else ")"))
    SG = max(1, acc.seg_frames)
    for k, (c, w, p) in sorted(acc.seg.items(), key=lambda kv: -kv[1][1]):
        out.append(f"segment\t{k}\t{c / SG:.2f}\t{w / 1000 / SG:.3f}\t{p / 1000 / SG:.3f}\t{(w - p) / 1000 / SG:.3f}")
    # waits by kind and site
    rows = []
    for (imp, site), (calls, ms, cms) in acc.sites.items():
        rows.append((wait_kind(imp, site, slots), imp, site, calls, ms, cms))
    out.append("# wait: kind, import, call site, its function, calls a frame, wall ms a frame in the shim, processor ms, "
               "blocked ms (wall - processor)")
    for kind, imp, site, calls, ms, cms in sorted(rows, key=lambda r: -(r[4] - r[5])):
        if ms - cms < 0.005 * WF and calls < WF:
            continue
        out.append(f"wait\t{kind}\t{imp}\t{site:08x}\t{names.fn(site)}\t{calls / WF:.2f}\t{ms / WF:.3f}\t{cms / WF:.3f}\t"
                   f"{(ms - cms) / WF:.3f}")
    kinds = collections.defaultdict(lambda: [0.0, 0.0])
    for kind, _, _, _, ms, cms in rows:
        k = "Direct3D/DXGI calls" if kind.startswith("Direct3D/DXGI") else "other imports" if kind.startswith("other import") else kind
        kinds[k][0] += ms
        kinds[k][1] += cms
    out.append("# wait_kind: kind, wall ms a frame in the shims, processor ms, blocked ms")
    for k, (ms, cms) in sorted(kinds.items(), key=lambda kv: -(kv[1][0] - kv[1][1])):
        out.append(f"wait_kind\t{k}\t{ms / WF:.3f}\t{cms / WF:.3f}\t{(ms - cms) / WF:.3f}")
    # the bridge's call mix
    out.append("# bridge: method, calls a frame (all threads), main ms a frame, others ms a frame, main processor ms "
               "a frame (its sites summed)")
    cpu_by_imp = collections.Counter()
    for (imp, _), (_, _, cms) in acc.sites.items():
        cpu_by_imp[imp] += cms
    for imp, (calls, mms, oms) in sorted(acc.imports.items(), key=lambda kv: -(kv[1][1] + kv[1][2])):
        if imp.startswith(("com!ID3D", "com!IDXGI", "d3d11.dll", "dxgi.dll", "d3dx11", "D3DCOMPILER")):
            out.append(f"bridge\t{method(imp.partition('!')[2], slots) if imp.startswith('com!') else imp}\t"
                       f"{calls / WF:.2f}\t{mms / WF:.3f}\t{oms / WF:.3f}\t{cpu_by_imp[imp] / WF:.3f}")
    out += [f"bridge_line\t{x}" for x in acc.bridge_lines]
    # the pool
    out.append("# pool: role (main; worker: inside its model tick; pool: another pool thread), job, runs a frame, "
               "wall ms a frame, processor ms a frame")
    for (role, vt), (n, w, p) in sorted(acc.pool.items(), key=lambda kv: -kv[1][1]):
        out.append(f"pool\t{role}\t{names.job(vt)}\t{n / F:.2f}\t{w / 1000 / F:.3f}\t{p / 1000 / F:.3f}")
    out.append(f"# site: SITE_PROBES' call, role, calls a frame, wall ms a frame, processor ms a frame ({acc.site_frames} "
               "frames of the runs whose build has them)")
    for (name, role), (n, w, p) in sorted(acc.site.items(), key=lambda kv: -kv[1][1]):
        SF_ = max(1, acc.site_frames)
        out.append(f"site\t{name}\t{role}\t{n / SF_:.2f}\t{w / 1000 / SF_:.3f}\t{p / 1000 / SF_:.3f}")
    out.append("# submit: role, caller, its function, submits a frame")
    for (role, caller), n in acc.submit.most_common():
        out.append(f"submit\t{role}\t{caller:08x}\t{names.fn(caller)}\t{n / F:.2f}")
    out.append("# waited: the main thread's waits in 0x11386310: caller, its function, the task at the wait's start, "
               "the thread that ran it, its job, waits a frame, wall ms a frame, processor ms a frame")
    for (caller, state, runner, vt), (n, w, p) in sorted(acc.waited.items(), key=lambda kv: -kv[1][1]):
        out.append(f"waited\t{caller:08x}\t{names.fn(caller)}\t{state}\t{runner}\t{names.job(vt) if vt else '-'}\t"
                   f"{n / F:.2f}\t{w / 1000 / F:.3f}\t{p / 1000 / F:.3f}")
    # the profile
    SF = max(1, acc.sampled_frames)
    if acc.sampled_frames:
        out.append(f"# category, function: the main thread's processor time in {acc.sampled_frames} frames of the profiled "
                   "runs, ms a frame (category: ms, share of the main thread's sampled time)")
        total = sum(acc.cats.values())
        for cat, c in acc.cats.most_common():
            out.append(f"category\t{cat}\t{c / SF:.3f}\t{100 * c / total:.2f}")
        out.append("# function: entry, ms a frame, own, helpers, runner (R lines below it), before a wait, the form that "
                   "ran, its source, its inventory function")
        for entry, parts in sorted(acc.fns.items(), key=lambda kv: -sum(kv[1].values()))[:args.top]:
            c = sum(parts.values())
            src = acc.src.get(entry, ("?", "?"))
            out.append(f"function\t{entry}\t{c / SF:.3f}\t{parts['own'] / SF:.3f}\t{parts['helpers'] / SF:.3f}\t"
                       f"{parts['dispatch'] / SF:.3f}\t{parts['wait'] / SF:.3f}\t"
                       f"{acc.fn_tier.get(entry, profile_live.tier_category(src[1]))}\t{src[0]}\t{names.fn(int(entry, 16))}")
        out.append("# item: category, item, ms a frame")
        for (cat, item), c in acc.items.most_common(args.top):
            out.append(f"item\t{cat}\t{item}\t{c / SF:.3f}")
    SS = max(1, acc.seg_sampled_frames)
    seg_total = collections.Counter()  # samples' ms by the segment their look fell in
    for (seg, _, _), c in acc.seg_items.items():
        seg_total[seg] += c
    if acc.seg_items:
        out.append("# segfn: the samples by the segment their look fell in (segment table's labels): segment, category "
                   "or lifted function, ms a frame (at least 0.2)")
        shown = collections.Counter()
        for (seg, cat, item), c in acc.seg_items.items():
            shown[(seg, rank_key(cat, item, names) if cat.startswith("lifted code") else f"processor: {cat}")] += c
        for (seg, what), c in sorted(shown.items(), key=lambda kv: (-seg_total[kv[0][0]], -kv[1])):
            if c / SS >= 0.2:
                out.append(f"segfn\t{seg}\t{what.removeprefix('processor: ')}\t{c / SS:.3f}")
        out.append("# segcheck: a segment's processor ms a frame from the trace's cycle counts and from the samples whose "
                   "look fell in it (sampling's own placement; at least 0.5 either way)")
        SG = max(1, acc.seg_frames)
        for seg, (_, _, p) in sorted(acc.seg.items(), key=lambda kv: -kv[1][2]):
            if p / 1000 / SG >= 0.5 or seg_total[seg] / SS >= 0.5:
                out.append(f"segcheck\t{seg}\t{p / 1000 / SG:.3f}\t{seg_total[seg] / SS:.3f}")
    out += [f"thread\t{x}" for x in acc.threads]
    # the ranked table
    rank = []
    blocked_total = 0.0
    for (kind, imp, site, calls, ms, cms) in rows:
        blocked_total += ms - cms
    by = collections.defaultdict(lambda: [0.0, 0])
    for kind, imp, site, calls, ms, cms in rows:
        if kind.startswith(("Direct3D/DXGI", "other import")):
            key = f"wait: {kind}"
        else:
            key = f"wait: {kind} at {names.fn(site)}"
        by[key][0] += (ms - cms) / WF
        by[key][1] += calls / WF
    for k, (ms, calls) in by.items():
        rank.append((ms, k, calls, "import sites (blocked = wall - processor in the shim)"))
    rank.append(((wall - cpu) / F - blocked_total / WF, "not running outside import calls (preempted or ready, "
                 "page and guard faults' kernel waits; trace frames less the window's blocked time)", 0.0,
                 "trace and import sites"))
    if acc.seg_items:  # each segment's processor ms from the trace, split as the samples in it split
        grouped = collections.Counter()
        SG = max(1, acc.seg_frames)
        for (seg, cat, item), c in acc.seg_items.items():
            if seg in acc.seg and seg_total[seg] > 0:
                grouped[rank_key(cat, item, names)] += acc.seg[seg][2] / 1000 / SG * c / seg_total[seg]
        for seg, (_, _, p) in acc.seg.items():
            if seg_total[seg] <= 0:
                grouped[f"processor: no sample's look in segment {seg}"] += p / 1000 / SG
        for k, ms in grouped.items():
            rank.append((ms, k, 0.0, "the trace's processor ms of each segment, split as its samples split"))
    elif acc.sampled_frames:
        scale = (cpu / F) / (sum(acc.cats.values()) / SF) if acc.cats else 1.0  # samples' frames to the trace's
        grouped = collections.Counter()
        for (cat, item), c in acc.items.items():
            grouped[rank_key(cat, item, names)] += c / SF * scale
        for k, ms in grouped.items():
            rank.append((ms, k, 0.0, f"samples (scaled by {scale:.3f} to the trace's processor ms)"))
    else:
        imp_cpu = sum(cms for *_, cms in rows) / WF
        rank.append((imp_cpu, "processor: in import calls (shims and bridge)", 0.0, "import sites"))
        rank.append((cpu / F - imp_cpu, "processor: lifted code and the runner (no samples)", 0.0, "trace"))
    rank.sort(key=lambda r: -r[0])
    out.append(f"# rank: the frame's {wall / F:.2f} ms (mean) ranked: rank, ms a frame, share of the frame, item, calls a "
               "frame, source, the fix it implies (FIXES)")
    cum = 0.0
    for i, (ms, item, calls, source) in enumerate(rank[:args.top], 1):
        cum += ms
        out.append(f"rank\t{i}\t{ms:.3f}\t{100 * ms / (wall / F):.2f}\t{item}\t{calls:.2f}\t{source}\t{fix_of(item)}")
    text = "\n".join(out) + "\n"
    if args.write:
        Path(args.write).write_text(text, encoding="utf-8", newline="\n")
    print(text)
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("probes", help="the --log-at list: pace_trace.py's probes, FRAME_PROBES, POOL_PROBES and SITE_PROBES")
    t = sub.add_parser("table", help="the main thread's frames: segments, waits, the bridge, the pool, the profile")
    t.add_argument("run", nargs="+", help="run folders (trace.tsv and run.txt or last_run.txt; samples.tsv when profiled)")
    t.add_argument("--from-tick", type=int, default=280)
    t.add_argument("--to-tick", type=int, default=387)
    t.add_argument("--top", type=int, default=60)
    t.add_argument("--write", help="also write the rows there")
    t.add_argument("--segments", nargs="+", metavar="NAME", help="keep the segment and segfn rows of these runs only "
                   "(by folder name; runs of builds with fewer probes cut the frame more coarsely)")
    args = ap.parse_args(argv)
    if args.cmd == "probes":
        print(",".join(f"{a:08x}" for a in PROBES))
        return 0
    return table(args)


if __name__ == "__main__":
    sys.exit(main())
