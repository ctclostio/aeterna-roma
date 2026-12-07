#!/usr/bin/env python3
"""scripts/lift/worker_profile.py: the model ticks of a probe trace, the share of a samples line inside them, the call
sites' targets.

The image tests, skipped without capstone or the game's DLL, check each CALL_PROBES address against the instruction
its description reads registers from. The text tests feed the readers lines in the forms live.exe --probe-trace and
live_profile.c write (test inputs, not records of a run).
"""
from __future__ import annotations

import io
import struct
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "lift"))
import pace_trace  # noqa: E402

try:
    import worker_profile  # noqa: E402
except ImportError as error:  # it imports profile_live, which needs capstone (the CI Python jobs install no packages)
    worker_profile = None
    IMPORT_ERROR = str(error)
else:
    IMPORT_ERROR = ""
NEEDS_WORKER_PROFILE = unittest.skipIf(worker_profile is None, f"worker_profile needs capstone: {IMPORT_ERROR}")

try:
    import capstone
    from image import IMAGE_BASE, IMAGE_PATH, load_functions, load_image
except ImportError:  # capstone is not installed everywhere
    capstone = None

EXPECT = {
    0x101B6240: (0x101B5D90, "call dword ptr [eax + 8]"),
    0x101B6243: (0x101B5D90, "mov ecx, dword ptr [ebx + 0x284]"),
    0x101B63AA: (0x101B5D90, "call dword ptr [eax + 0xc]"),
    0x101B63AD: (0x101B5D90, "mov ecx, dword ptr [ebx + 0x284]"),
    0x1012EB11: (0x1012EAC0, "lea eax, [eax*2 + 2]"),
    0x1012EB24: (0x1012EAC0, "mov dword ptr [esp + 0x18], ebx"),
    0x1012E5F1: (0x1012E5A0, "lea eax, [eax*2 + 2]"),
    0x1012E604: (0x1012E5A0, "mov dword ptr [esp + 0x18], ebx"),
    0x10185A2A: (0x10185A20, "call 0x1015e3f0"),
    0x10185A2F: (0x10185A20, "mov eax, esi"),
}
HEAD = ("# live.exe --probe-trace: qpc_frequency 10000000 started_qpc 0 now_qpc 0 now_filetime 0 hits 0 kept 0 frames 0 "
        "tsc_hz 1000000000\nkind\tus\tprobe\ttid\tmain\teax\tecx\tedx\tebx\tesp\tebp\tesi\tedi\tcycles\tcpu\n")


def hit(us: int, probe: int, tid: int, main: int = 0, eax: int = 0, ecx: int = 0, edx: int = 0, ebx: int = 0,
        cycles: int = 0) -> str:
    return f"P\t{us}\t{probe:08x}\t{tid}\t{main}\t{eax:08x}\t{ecx:08x}\t{edx:08x}\t{ebx:08x}\t0\t0\t0\t0\t{cycles}\t0"


@unittest.skipIf(capstone is None or not IMAGE_PATH.exists(), "needs capstone and the game's DLL")
class ImageTests(unittest.TestCase):
    def test_call_probes_are_the_instructions_described(self):
        img = load_image()
        funcs = {f.addr: f.ranges for f in load_functions()}
        cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        for addr, (entry, text) in EXPECT.items():
            code = {a: f"{mn} {op}".strip() for lo, hi in funcs[entry]
                    for a, _, mn, op in cs.disasm_lite(img[lo - IMAGE_BASE:hi - IMAGE_BASE], lo)}
            self.assertEqual(code.get(addr), text, f"{addr:08x}")
        self.assertEqual(set(EXPECT), set(worker_profile.CALL_PROBES))


@NEEDS_WORKER_PROFILE
class TextTests(unittest.TestCase):
    def test_overlap(self):
        spans = [(10.0, 20.0), (30.0, 40.0)]
        starts = [10.0, 30.0]
        self.assertAlmostEqual(worker_profile.overlap(5, 15, spans, starts), 0.5)
        self.assertAlmostEqual(worker_profile.overlap(15, 35, spans, starts), 0.5)
        self.assertEqual(worker_profile.overlap(12, 12, spans, starts), 1.0)
        self.assertEqual(worker_profile.overlap(25, 25, spans, starts), 0.0)
        self.assertEqual(worker_profile.overlap(41, 50, spans, starts), 0.0)
        many = [(10.0 + 20 * k, 20.0 + 20 * k) for k in range(6)]  # an interval over more spans than its neighbours
        self.assertAlmostEqual(worker_profile.overlap(0, 120, many, [s for s, _ in many]), 0.5)

    def test_shares_split_a_thread_by_whose_model_tick(self):
        spans = [(10.0, 20.0), (30.0, 40.0)]  # thread 7 ran the first model tick, thread 8 the second
        ran = {7: [(10.0, 20.0)], 8: [(30.0, 40.0)]}
        ran_starts = {t: [s for s, _ in v] for t, v in ran.items()}
        args = (spans, [10.0, 30.0], ran, ran_starts)
        self.assertEqual(worker_profile.shares(10, 20, 7, *args), (1.0, 0.0))  # its own
        self.assertEqual(worker_profile.shares(30, 40, 7, *args), (0.0, 1.0))  # another thread's: the pool's
        self.assertEqual(worker_profile.shares(15, 35, 9, *args), (0.0, 0.5))  # a pool thread that ran none
        self.assertEqual(worker_profile.shares(20, 30, 8, *args), (0.0, 0.0))  # between model ticks

    def write(self, d: str, rows: list[str]) -> Path:
        path = Path(d) / "trace.tsv"
        path.write_text(HEAD + "\n".join(rows) + "\n", encoding="utf-8", newline="\n")
        return path

    def test_model_ticks_between_the_window_pops(self):
        pop = 0x102060DE
        rows = [hit(1000 * k, pop, 1, main=1, edx=100 * (k - 1), ecx=100 * k) for k in (279, 280, 281, 282)]
        rows += [hit(280_500, 0x1030FC29, 7), hit(280_900, 0x1030FC2E, 7),   # started after tick 280's pop
                 hit(279_500, 0x1030FC29, 7), hit(279_900, 0x1030FC2E, 7)]   # before it: not in the window
        with tempfile.TemporaryDirectory() as d:
            hits, _, _ = pace_trace.read_trace(self.write(d, rows))
        self.assertEqual(worker_profile.model_ticks(hits, 280, 282), [(280_500, 280_900, 7)])

    def test_calls_by_target(self):
        pop = 0x102060DE
        vt = 0x10000100
        rows = [hit(100_000, pop, 1, main=1, edx=27900, ecx=28000), hit(200_000, pop, 1, main=1, edx=28000, ecx=28100),
                hit(100_100, 0x1030FC29, 7),
                hit(100_200, 0x101B6240, 7, eax=vt, cycles=1000), hit(100_210, 0x101B6243, 7, cycles=4000),
                hit(100_220, 0x101B6240, 7, eax=vt, cycles=5000), hit(100_230, 0x101B6243, 7, cycles=6000),
                hit(100_300, 0x1012EB11, 7, eax=24), hit(100_301, 0x1012EB24, 7, ebx=50),
                hit(100_310, 0x10185A2A, 9, cycles=0), hit(100_320, 0x10185A2F, 9, cycles=2000),
                hit(100_900, 0x1030FC2E, 7)]
        img = bytearray(0x200)
        struct.pack_into("<I", img, 0x108, 0x101B6300)  # [vt + 8]
        saved = worker_profile.load_image, worker_profile.IMAGE_BASE
        worker_profile.load_image, worker_profile.IMAGE_BASE = (lambda: bytes(img)), 0x10000000
        try:
            with tempfile.TemporaryDirectory() as d:
                out = io.StringIO()
                with redirect_stdout(out):
                    worker_profile.calls(type("A", (), {"trace": str(self.write(d, rows)), "from_tick": 279, "to_tick": 281,
                                                        "write": None})())
        finally:
            worker_profile.load_image, worker_profile.IMAGE_BASE = saved
        lines = [x.split("\t") for x in out.getvalue().splitlines() if not x.startswith("#")]
        call = next(x for x in lines if x[0] == "calls")
        self.assertEqual(call[1:5], ["vfn 8 at 0x101b6240", "101b6300", f"{vt:08x}", "2.0"])
        self.assertEqual(call[5], "0.004")  # 3000 + 1000 cycles at 1 GHz, one model tick
        self.assertIn(["pool", "par_a_n", "worker", "in a model tick", "1 hits", "values {24: 1}"], lines)
        self.assertEqual(next(x for x in lines if x[0] == "chunks" and x[1] != "all")[1:3], ["9", "other"])


if __name__ == "__main__":
    unittest.main()
