#!/usr/bin/env python3
"""The battle-pace probe trace (scripts/lift/pace_trace.py, live.exe --probe-trace).

The image tests, skipped without capstone or the game's DLL, disassemble each function that holds a probe of
pace_trace.PROBES from its start and check that the probe is an instruction start there and that the instruction is
the one the probe's description reads registers from. The text tests feed pace_trace's reader lines in the form
live.exe's ptrace_write prints (a test input, not a record of a run).
"""
from __future__ import annotations

import os
import sys
import tempfile
import unittest
from pathlib import Path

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


if __name__ == "__main__":
    unittest.main()
