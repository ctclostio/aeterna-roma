#!/usr/bin/env python3
"""The battle-pace probe trace (scripts/lift/pace_trace.py, live.exe --probe-trace).

The image tests, skipped without capstone or the game's DLL, disassemble each function that holds a probe of
pace_trace.PROBES from its start and check that the probe is an instruction start there and that the instruction is
the one the probe's description reads registers from. The text tests feed pace_trace's reader lines in the form
live.exe's ptrace_write prints (a test input, not a record of a run).
"""
from __future__ import annotations

import contextlib
import io
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "lift"))
import pace_trace  # noqa: E402

try:
    import capstone
    from image import IMAGE_BASE, IMAGE_PATH, load_functions, load_image, parse_ranges
except ImportError:  # capstone is not installed everywhere
    capstone = None

# probe -> (function entry, the instruction at the probe as capstone prints it)
EXPECT = {
    0x100DC2DE: (0x100DBF80, "add dword ptr [edi + 0xc0], ebp"),
    0x1020FAA2: (0x1020FA90, "cmp eax, 1"),
    0x1020FAA9: (0x1020FA90, "mov al, 1"),
    0x102061A0: (0x10206140, "mov dword ptr [esp + 0x20], esi"),
    0x10215810: (0x10215780, "add edx, dword ptr [esp + 0xc]"),
    0x1021585D: (0x10215780, "cmp ecx, dword ptr [esp + 4]"),
    0x102060DE: (0x10205FE0, "mov dword ptr [esi + 0x68], ecx"),
    0x1030FA00: (0x1030F9E0, "call 0x11386310"),
    0x1030FA99: (0x1030F9E0, "call 0x101b0ac0"),
    0x103072DF: (0x10307220, "mov eax, dword ptr [edi + 0x643e0]"),
    0x103073A0: (0x10307220, "call 0x113650d0"),
    0x1030FC29: (0x1030FBD0, "call 0x101b0ac0"),
    0x101B0D32: (0x101B0AC0, "call 0x10c77bc0"),
}


def holders() -> dict[int, tuple[tuple[int, int], ...]]:
    """Function entry -> body ranges, from the inventory and port/lifted_live/extra_functions.tsv."""
    out = {f.addr: f.ranges for f in load_functions()}
    rows = (ROOT / "port" / "lifted_live" / "extra_functions.tsv").read_text(encoding="utf-8").splitlines()[1:]
    for row in rows:
        addr, ranges = row.split("\t")[:2]
        out.setdefault(int(addr, 16), parse_ranges(ranges))
    return out


@unittest.skipIf(capstone is None or not IMAGE_PATH.exists(), "needs capstone and the game's DLL")
class ImageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.img = load_image()
        cls.funcs = holders()
        cls.cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)

    def insns(self, entry: int) -> dict[int, str]:
        out = {}
        for lo, hi in self.funcs[entry]:
            for a, _, mn, op in self.cs.disasm_lite(self.img[lo - IMAGE_BASE:hi - IMAGE_BASE], lo):
                out[a] = f"{mn} {op}".strip()
        return out

    def test_every_probe_is_an_instruction_start(self):
        by_entry: dict[int, dict[int, str]] = {}
        for addr in pace_trace.PROBES:
            entry = next((e for e, rs in self.funcs.items() if any(lo <= addr < hi for lo, hi in rs)), None)
            self.assertIsNotNone(entry, f"{addr:08x} is in no function")
            code = by_entry.setdefault(entry, self.insns(entry))
            self.assertIn(addr, code, f"{addr:08x} is not an instruction start of {entry:08x}")

    def test_the_instructions_the_descriptions_read(self):
        for addr, (entry, text) in EXPECT.items():
            self.assertEqual(self.insns(entry).get(addr), text, f"{addr:08x}")

    def test_constants_of_the_scheduler(self):
        import struct
        f32 = lambda a: struct.unpack_from("<f", self.img, a - IMAGE_BASE)[0]  # noqa: E731
        self.assertEqual(f32(0x1174025C), 300.0)  # the provider's lead cap, ms (0x10215823)
        self.assertEqual(self.insns(0x100DBF80)[0x100DC253], "mov eax, 0x12c")  # the frame clamp, 300 ms
        self.assertEqual(self.insns(0x10307220)[0x10307429], "cmp eax, 0x7d0")  # the dispatch spin, 2000 us
        self.assertEqual(self.insns(0x10205FE0)[0x1020607E], "mov dword ptr [eax + 0x11b04ae0], 0x64")  # tick, 100 ms


class TextTests(unittest.TestCase):
    def test_probes_line_lists_every_probe_once(self):
        listed = [int(a, 16) for a in ",".join(f"{a:08x}" for a in pace_trace.PROBES).split(",")]
        self.assertEqual(sorted(listed), sorted(set(listed)))
        self.assertEqual(len({n for n, _ in pace_trace.PROBES.values()}), len(pace_trace.PROBES))

    def test_frames_classified_by_their_polls(self):
        head = ("# live.exe --probe-trace: qpc_frequency 10000000 started_qpc 0 now_qpc 0 now_filetime 0 hits 0 kept 0 "
                "frames 0\nkind\tus\tprobe\ttid\tmain\teax\tecx\tedx\tebx\tesp\tebp\tesi\tedi\n")
        regs = lambda eax=0, esi=0, ebp=0: f"{eax:08x}\t0\t0\t0\t0\t{ebp:08x}\t{esi:08x}\t0"  # noqa: E731
        rows = [
            f"P\t1000\t100dc2de\t1\t1\t{regs(ebp=90)}",   # frame 1
            f"P\t1100\t1020faa2\t1\t1\t{regs(eax=1)}",    # the started tick still runs
            f"P\t91000\t100dc2de\t1\t1\t{regs(ebp=90)}",  # frame 2
            f"P\t91100\t1020faa2\t1\t1\t{regs(eax=0)}",   # done
            f"P\t91200\t102061a0\t1\t1\t{regs(esi=0x1234)}",  # a tick popped
            f"P\t91300\t102060de\t1\t1\t{regs()}",
            f"P\t181000\t100dc2de\t1\t1\t{regs(ebp=90)}",  # frame 3
            f"P\t181100\t1020faa2\t1\t1\t{regs(eax=0)}",
            f"P\t181200\t102061a0\t1\t1\t{regs(esi=0)}",  # nothing due
            "F\t95000\t1",
        ]
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "t.tsv"
            path.write_text(head + "\n".join(rows) + "\n", encoding="utf-8", newline="\n")
            hits, presents, header = pace_trace.read_trace(path)
        self.assertEqual(presents, [(95000, 1)])
        self.assertEqual(header["freq"], 10000000)
        frames = pace_trace.frames_of(hits)
        self.assertEqual([f.polls for f in frames], [["busy"], ["tick"], ["early"]])
        self.assertEqual([len(f.pops) for f in frames], [0, 1, 0])
        self.assertNotIn("tsc_hz", header)
        self.assertIsNone(hits[0].cycles)

    def test_thread_cycles_column(self):
        head = ("# live.exe --probe-trace: qpc_frequency 10000000 started_qpc 0 now_qpc 0 now_filetime 0 hits 2 kept 2 "
                "frames 0 tsc_hz 3000000000\nkind\tus\tprobe\ttid\tmain\teax\tecx\tedx\tebx\tesp\tebp\tesi\tedi\tcycles\n")
        rows = ["P\t1000\t1030fc29\t7\t0\t0\t0\t0\t0\t0\t0\t0\t0\t500", "P\t81000\t1030fc2e\t7\t0\t0\t0\t0\t0\t0\t0\t0\t0\t90500"]
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "t.tsv"
            path.write_text(head + "\n".join(rows) + "\n", encoding="utf-8", newline="\n")
            hits, _, header = pace_trace.read_trace(path)
        self.assertEqual(header["tsc_hz"], 3000000000)
        self.assertEqual([(h.name, h.tid, h.main, h.cycles) for h in hits],
                         [("job_tick", 7, False, 500), ("job_done", 7, False, 90500)])
        self.assertEqual([h.cpu for h in hits], [None, None])
        self.assertNotIn("cpu_class", header)

    def test_processor_column_and_classes(self):
        # live_main.c's ptrace_write: a line of each logical processor's efficiency class (group:number=class), then a
        # cpu column (group << 8 | number) after cycles
        head = ("# live.exe --probe-trace: qpc_frequency 10000000 started_qpc 0 now_qpc 0 now_filetime 0 hits 2 kept 2 "
                "frames 0 tsc_hz 3000000000\n# cpu efficiency classes (group:number=class): 0:0=1 0:1=1 0:16=0 1:2=0\n"
                "# cpu cores (group:number=core): 0:0=0 0:1=0 0:16=16 1:2=2\n"
                "kind\tus\tprobe\ttid\tmain\teax\tecx\tedx\tebx\tesp\tebp\tesi\tedi\tcycles\tcpu\n")
        rows = ["P\t1000\t1030fc29\t7\t0\t0\t0\t0\t0\t0\t0\t0\t0\t500\t1",
                "P\t81000\t1030fc2e\t7\t0\t0\t0\t0\t0\t0\t0\t0\t0\t90500\t16"]
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "t.tsv"
            path.write_text(head + "\n".join(rows) + "\n", encoding="utf-8", newline="\n")
            hits, _, header = pace_trace.read_trace(path)
        self.assertEqual(header["cpu_class"], {0: 1, 1: 1, 16: 0, 0x102: 0})
        self.assertEqual(header["cpu_core"], {0: 0, 1: 0, 16: 16, 0x102: 2})
        self.assertEqual([(h.name, h.cycles, h.cpu) for h in hits], [("job_tick", 500, 1), ("job_done", 90500, 16)])


# An excerpt in the form tracerpt writes a watched launch's trace (records/original_20261202_010315.etl, decoded): the
# events' System blocks as they were, their times replaced by test times, and one Direct3D 11 event to be passed over.
def present(pid: int, tid: int, opcode: int, stamp: str, data: str) -> str:
    return f"""<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
	<System>
		<Provider Name="Microsoft-Windows-DXGI" Guid="{{ca11c036-0102-4a2d-a6ad-f03cfed5d3c9}}" />
		<EventID>{177 + opcode}</EventID>
		<Version>0</Version>
		<Level>0</Level>
		<Task>80</Task>
		<Opcode>{opcode}</Opcode>
		<Keywords>0x4000000000000000</Keywords>
		<TimeCreated SystemTime="{stamp}" />
		<Correlation ActivityID="{{00000000-0000-0000-0000-000000000000}}" />
		<Execution ProcessID="{pid}" ThreadID="{tid}" ProcessorID="0" KernelTime="270" UserTime="1590" />
		<Channel>Microsoft-Windows-DXGI/Logging</Channel>
		<Computer />
	</System>
	<EventData>
{data}
	</EventData>
	<RenderingInfo Culture="en-US">
		<Level>Log Always </Level>
		<Opcode>{"Start" if opcode == 1 else "Stop"} </Opcode>
		<Task>IDXGISwapChain_Present</Task>
		<Channel>Microsoft-Windows-DXGI/Logging</Channel>
	</RenderingInfo>
</Event>
"""


OTHER = """<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
	<System>
		<Provider Name="Microsoft-Windows-Direct3D11" Guid="{db6f6ddb-ac77-4e88-8253-819df9bbf140}" />
		<EventID>22</EventID>
		<Version>0</Version>
		<Level>0</Level>
		<Task>9</Task>
		<Opcode>1</Opcode>
		<Keywords>0x2000000000000002</Keywords>
		<TimeCreated SystemTime="2026-12-02T01:03:19.000000000-07:00" />
		<Correlation ActivityID="{00000000-0000-0000-0000-000000000000}" />
		<Execution ProcessID="5836" ThreadID="3940" ProcessorID="0" KernelTime="210" UserTime="1590" />
		<Channel>Microsoft-Windows-Direct3D11/PerfTiming</Channel>
		<Computer />
	</System>
	<EventData>
	</EventData>
	<RenderingInfo Culture="en-US">
		<Level>Log Always </Level>
		<Opcode>Start </Opcode>
		<Task>KMDDeviceCreate</Task>
		<Channel>Microsoft-Windows-Direct3D11/PerfTiming</Channel>
	</RenderingInfo>
</Event>
"""


class RuleTests(unittest.TestCase):
    """The rule replayed with constant R and frames, against the period F * ceil(R / F) worked out by hand."""

    def rate(self, frame: float, r: float, lead: float = 0.0, ticks: int = 300) -> float:
        polls = [j * frame for j in range(int(ticks * (max(r, 100) + frame) / frame) + 2)]
        pops = pace_trace.replay(polls, [r] * ticks, lead)
        self.assertEqual(len(pops), ticks + 1)
        return pace_trace.rate(pops)

    def test_clock_bound(self):
        # F 40, R 74: two frames (80 ms) a tick when the clock allows; the clock holds it to 100 ms on average
        self.assertAlmostEqual(self.rate(40, 74), 10.0, places=2)
        self.assertAlmostEqual(self.rate(4.7, 74), 10.0, places=1)

    def test_lost_ticks_in_each_band(self):
        # R 74: F in (50, 74) takes two frames, F in (33.3, 37) three; both periods pass 100 ms
        self.assertAlmostEqual(self.rate(60, 74), 1000 / 120, places=3)
        self.assertAlmostEqual(self.rate(35, 74), 1000 / 105, places=3)
        # past 74 ms one frame a tick: lost only past 100 ms
        self.assertAlmostEqual(self.rate(80, 74), 10.0, places=2)

    def test_lead_cap(self):
        # a lead above the cap counts as the cap: T - N at most 300 ms, so 3 ticks ahead at most
        polls = [j * 5.0 for j in range(400)]
        a = pace_trace.replay(polls, [1.0] * 10, 300.0)
        b = pace_trace.replay(polls, [1.0] * 10, 5000.0)
        self.assertEqual(a, b)
        # due at once while the lead lasts (one a poll, each poll adding its 5 ms), then every 100 ms
        self.assertEqual(a[:6], [0.0, 5.0, 10.0, 15.0, 100.0, 200.0])

    def test_slow_tick_made_up_only_by_short_ones(self):
        # every 11th R 140 ms: at F 16.7 the others (R 74: 5 frames, 83.5 ms) make it up; at F 33.3 they take
        # three frames (99.9 ms) and cannot, so with the lead at the cap every period is the worker's: 3 or 5 frames
        rs = ([74.0] * 10 + [140.0]) * 20
        polls = lambda f: [j * f for j in range(int(len(rs) * 160 / f))]  # noqa: E731
        self.assertAlmostEqual(pace_trace.rate(pace_trace.replay(polls(16.7), rs, 0.0)), 10.0, places=1)
        slow = pace_trace.rate(pace_trace.replay(polls(33.3), rs, 300.0))
        self.assertAlmostEqual(slow, 1000 / ((10 * 99.9 + 5 * 33.3) / 11), places=6)

    def test_own_frames_give_the_traced_pops(self):
        # frames every 80 ms: T - N 50 at the first; ticks 280-283 popped at frames 0, 1, 3, 4 (frame 2 finds the job
        # still running); the worker's jobs after each pop
        head = ("# live.exe --probe-trace: qpc_frequency 10000000 started_qpc 0 now_qpc 0 now_filetime 0 hits 0 kept 0 "
                "frames 0\nkind\tus\tprobe\ttid\tmain\teax\tecx\tedx\tebx\tesp\tebp\tesi\tedi\n")
        row = lambda us, probe, tid=1, ecx=0, edx=0, ebp=0: (  # noqa: E731
            f"P\t{us}\t{probe}\t{tid}\t{int(tid == 1)}\t0\t{ecx & 0xFFFFFFFF:08x}\t{edx:08x}\t0\t0\t{ebp:08x}\t0\t0")
        rows, lead, tick = [], 50, 280
        jobs = {0: (1_009_000, 1_070_000), 1: (1_089_000, 1_175_000), 3: (1_249_000, 1_300_000)}
        for f in range(5):
            t = 1_000_000 + 80_000 * f
            rows += [row(t, "100dc2de", ebp=80), row(t + 100, "1021585d", ecx=lead), row(t + 200, "100dc7bc")]
            if f != 2:
                rows.append(row(t + 300, "102060de", ecx=tick * 100, edx=(tick - 1) * 100))
                tick, lead = tick + 1, lead - 100
            if f in jobs:
                rows += [row(jobs[f][0], "1030fc29", tid=7), row(jobs[f][1], "1030fc2e", tid=7)]
            lead += 80
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "t.tsv"
            path.write_text(head + "\n".join(rows) + "\n", encoding="utf-8", newline="\n")
            hits, _, _ = pace_trace.read_trace(path)
        pops, rs = pace_trace.traced_r(hits, 280, 283)
        self.assertEqual([p.us for p in pops], [1_000_300, 1_080_300, 1_240_300, 1_320_300])
        self.assertEqual([round(r, 1) for r in rs], [69.7, 94.7, 59.7])
        polls, fms, first = pace_trace.own_polls(hits, pops[0])
        self.assertEqual((polls[0], fms[:2], first), (1000.2, [80.0, 80.0], 50.0))
        got = pace_trace.replay(polls, rs, first, fms)
        self.assertEqual([round(p - 0.2, 1) for p in got], [1000.0, 1080.0, 1240.0, 1320.0])

    def test_a_trace_that_starts_after_from_tick(self):
        # live.exe --probe-trace-last keeps the end of a run: the first pop is tick 283, not --from-tick's 280
        head = ("# live.exe --probe-trace: qpc_frequency 10000000 started_qpc 0 now_qpc 0 now_filetime 0 hits 0 kept 0 "
                "frames 0\nkind\tus\tprobe\ttid\tmain\teax\tecx\tedx\tebx\tesp\tebp\tesi\tedi\n")
        rows = []
        for k in range(283, 287):
            t = (k - 280) * 100_000
            rows += [f"P\t{t}\t100dc2de\t1\t1\t0\t0\t0\t0\t0\t{100:08x}\t0\t0",
                     f"P\t{t + 100}\t102060de\t1\t1\t0\t{k * 100:08x}\t{(k - 1) * 100:08x}\t0\t0\t0\t0\t0",
                     f"P\t{t + 1000}\t1030fc29\t7\t0\t0\t0\t0\t0\t0\t0\t0\t0",
                     f"P\t{t + 60_100}\t1030fc2e\t7\t0\t0\t0\t0\t0\t0\t0\t0\t0"]
        # the watched run: a tick log every 40 ms up to tick 283, then every 100 ms; a Present every 10 ms
        logs = {k: (k - 280) * 400_000 if k <= 283 else 1_200_000 + (k - 283) * 1_000_000 for k in range(280, 290)}
        watched = mock.Mock(presents={5: [(t, t + 1000) for t in range(-100_000, 9_000_000, 100_000)]})
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "t.tsv"
            path.write_text(head + "\n".join(rows) + "\n", encoding="utf-8", newline="\n")
            with mock.patch.object(pace_trace, "read_watched", return_value=watched), \
                    mock.patch.object(pace_trace, "tick_filetimes", return_value=logs), \
                    contextlib.redirect_stdout(io.StringIO()) as text:
                pace_trace.main(["rule", str(path), "--presents", "w.xml", "--presents-ticks", "ticks"])
            with contextlib.redirect_stdout(io.StringIO()) as listed:
                pace_trace.main(["report", str(path), "--list"])
        # R is 60 ms; the original's ticks 283-286 are 100 ms apart, its ticks 280-283 40 ms
        self.assertIn("the lifted R is longer than that at 0 of 3 ticks", text.getvalue())
        self.assertIn("its own ticks 283-286:", text.getvalue())
        table = listed.getvalue().split("end->pop\n")[1].splitlines()
        self.assertEqual([line.split()[0] for line in table], ["284", "285", "286"])

    def test_bound_from_the_logs(self):
        logged = {280: 0.0, 281: 33.5, 282: 67.0, 283: 134.1}
        self.assertEqual(pace_trace.bound([83.6, 80.9, 70.0, 75.0], logged, 280),
                         [(280, 83.6, 33.5), (281, 80.9, 33.5), (282, 70.0, 134.1 - 67.0)])


class OriginalTests(unittest.TestCase):
    def test_system_time_to_filetime(self):
        # 2026-12-02 08:03:19.5 UTC; FILETIME of 1970-01-01 is 116444736000000000
        utc = 116444736000000000 + 1796198599 * 10_000_000 + 5_000_000
        self.assertEqual(pace_trace.filetime("2026-12-02T01:03:19.500000000-07:00"), utc)
        self.assertEqual(pace_trace.filetime("2026-12-02T08:03:19.5Z"), utc)
        self.assertEqual(pace_trace.filetime("2026-12-02T10:03:19.500000000+02:00"), utc)
        self.assertEqual(pace_trace.filetime("2026-12-02T01:03:19.0000001-07:00") - pace_trace.filetime("2026-12-02T01:03:19-07:00"), 1)

    def test_presents_and_ticks(self):
        # four Presents 5 ms apart, each 0.1 ms long; tick logs written 3 ms into the first and the third interval
        xml = ['<Events>\n', OTHER]
        for k in range(4):
            ms = 500 + 5 * k
            xml.append(present(5836, 3940, 1, f"2026-12-02T01:03:19.{ms:03d}000000-07:00",
                               '\t\t<Data Name="pThis">0x17AFCED0</Data>\n\t\t<Data Name="SyncInterval">       0</Data>\n'
                               '\t\t<Data Name="dwFlags">       0</Data>'))
            xml.append(present(5836, 3940, 2, f"2026-12-02T01:03:19.{ms:03d}100000-07:00", '\t\t<Data Name="m_Ret">       0</Data>'))
        xml.append('</Events>\n')
        with tempfile.TemporaryDirectory() as d:
            trace = Path(d) / "trace.xml"
            trace.write_text("".join(xml), encoding="utf-8", newline="\n")
            w = pace_trace.read_watched(trace)
            ticks = Path(d) / "ticks"
            ticks.mkdir()
            base = pace_trace.filetime("2026-12-02T01:03:19.500000000-07:00")
            for tick, at in ((7, 30_000), (8, 130_000)):  # 100 ns after the first Present's start
                f = ticks / f"sync_logger_tick_{tick}_replay.txt"
                f.write_bytes(b"")
                ns = (base + at - 116444736000000000) * 100
                os.utime(f, ns=(ns, ns))
            got = pace_trace.tick_filetimes(ticks)
        self.assertEqual(w.providers, {"Microsoft-Windows-Direct3D11": 1, "Microsoft-Windows-DXGI": 8})
        self.assertEqual(w.sync, {5836: {0}})
        self.assertEqual([(s - base, e - s) for s, e in w.presents[5836]],
                         [(0, 1000), (50_000, 1000), (100_000, 1000), (150_000, 1000)])
        self.assertEqual(got, {7: base + 30_000, 8: base + 130_000})
        self.assertEqual(w.tick_opens, [])

    def test_a_tick_log_missing_between_the_ends(self):
        watched = mock.Mock(events=8, providers={}, tick_opens=[], sync={}, presents={5: [(t, t + 1000) for t in range(0, 5_000_000, 100_000)]})
        with mock.patch.object(pace_trace, "read_watched", return_value=watched), \
                mock.patch.object(pace_trace, "tick_filetimes", return_value={7: 1_030_000, 8: 2_030_000, 10: 4_030_000}), \
                contextlib.redirect_stdout(io.StringIO()) as text:
            self.assertEqual(pace_trace.main(["original", "t.xml", "--ticks", "ticks", "--from-tick", "7"]), 0)
        self.assertIn("a tick log's write after its interval's Present started, ms:", text.getvalue())


if __name__ == "__main__":
    unittest.main()
