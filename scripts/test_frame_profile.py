#!/usr/bin/env python3
"""The main thread's frame profile (scripts/lift/frame_profile.py, live.exe --probe-trace, --import-sites).

The image tests, skipped without capstone or the game's DLL, check each probe of FRAME_PROBES, POOL_PROBES and
SITE_PROBES against the disassembly of the function that holds it: an instruction start; at a probe whose description
names a call, that call; and at the probe ending a call region, the call's return address. The text tests feed the
reader lines in the form live.exe's ptrace_write prints (a test input, not a record of a run).
"""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT / "scripts" / "lift"))
try:
    import frame_profile  # noqa: E402
    import test_pace_trace  # noqa: E402
except ImportError as error:  # frame_profile imports profile_live, which needs capstone (the CI Python jobs install no packages)
    frame_profile = None
    test_pace_trace = None
    IMPORT_ERROR = str(error)
else:
    IMPORT_ERROR = ""
NEEDS_FRAME_PROFILE = unittest.skipIf(frame_profile is None, f"frame_profile needs capstone: {IMPORT_ERROR}")

try:
    import capstone
    from image import IMAGE_BASE, IMAGE_PATH, load_image
except ImportError:  # capstone is not installed everywhere
    capstone = None
    IMAGE_PATH = Path("")

OWN = {**frame_profile.FRAME_PROBES, **frame_profile.POOL_PROBES, **frame_profile.SITE_PROBES} if frame_profile else {}
# probe -> the instruction there as capstone prints it (the calls the descriptions name)
CALLS = {
    0x100DCE61: "call dword ptr [eax + 0x360]",
    0x100DCE8B: "call dword ptr [eax + 4]",
    0x100DCEBB: "call dword ptr [eax + 0x7c]",
    0x100DCEFF: "call dword ptr [eax + 0x78]",
    0x100DCF1E: "call dword ptr [eax + 0x80]",
    0x100DCF4A: "call dword ptr [eax + 0x354]",
    0x100DCF66: "call dword ptr [eax + 0x360]",
    0x100DC753: "call dword ptr [eax + 0x30]",
    0x100DC4EC: "call 0x100dd7a0",
    0x100EC6BB: "call 0x1010eda0",
    0x10186684: "call dword ptr [eax + 4]",
    0x1137F77E: "call dword ptr [eax + 4]",
    0x11386325: "call dword ptr [0x1172f20c]",
    0x115C0958: "call 0x1156d710",
    0x1135AF2F: "call 0x1134ecc0",
    0x100D6E46: "call dword ptr [eax + 0x34]",
    0x100D6E4D: "call 0x100d7090",
    0x100D6E56: "call 0x100d7040",
    0x100D6E5F: "call dword ptr [eax + 0x24]",
    0x100D6E99: "call dword ptr [eax + 0x34c]",
    0x100D6EB0: "call dword ptr [eax + 0x10]",
}
# a call's probe -> the probe at its return address
RETURNS = {0x100DCE61: 0x100DCE67, 0x100DCE8B: 0x100DCE8E, 0x100DCEBB: 0x100DCEBE, 0x100DCEFF: 0x100DCF02,
           0x100DCF1E: 0x100DCF24, 0x100DCF4A: 0x100DCF50, 0x100DCF66: 0x100DCF6C, 0x100DC753: 0x100DC756,
           0x100DC4EC: 0x100DC4F1, 0x100EC6BB: 0x100EC6C0, 0x10186684: 0x10186687, 0x1137F77E: 0x1137F781,
           0x115C0958: 0x115C095D, 0x1135AF2F: 0x1135AF34, 0x100D6E46: 0x100D6E49, 0x100D6E4D: 0x100D6E52,
           0x100D6E56: 0x100D6E5B, 0x100D6E5F: 0x100D6E62, 0x100D6E99: 0x100D6E9F, 0x100D6EB0: 0x100D6EB3}


@unittest.skipIf(capstone is None or not IMAGE_PATH.exists(), "needs capstone and the game's DLL")
class ImageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.img = load_image()
        cls.funcs = test_pace_trace.holders()
        cls.cs = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        cls.code: dict[int, dict[int, tuple[int, str]]] = {}

    def insns(self, addr: int) -> dict[int, tuple[int, str]]:
        entry = next((e for e, rs in self.funcs.items() if any(lo <= addr < hi for lo, hi in rs)), None)
        self.assertIsNotNone(entry, f"{addr:08x} is in no function")
        if entry not in self.code:
            out = {}
            for lo, hi in self.funcs[entry]:
                for a, size, mn, op in self.cs.disasm_lite(self.img[lo - IMAGE_BASE:hi - IMAGE_BASE], lo):
                    out[a] = (size, f"{mn} {op}".strip())
            self.code[entry] = out
        return self.code[entry]

    def test_every_probe_is_an_instruction_start(self):
        for addr in OWN:
            self.assertIn(addr, self.insns(addr), f"{addr:08x} is not an instruction start")

    def test_the_calls_the_descriptions_name(self):
        for addr, text in CALLS.items():
            self.assertEqual(self.insns(addr)[addr][1], text, f"{addr:08x}")

    def test_a_region_ends_at_its_calls_return(self):
        for addr, end in RETURNS.items():
            self.assertEqual(addr + self.insns(addr)[addr][0], end, f"{addr:08x}")
            self.assertIn(end, OWN)
        self.assertEqual(self.insns(0x11386310)[0x1138632B][1], "ret")  # jwait_end: 0x11386310's only exit


@NEEDS_FRAME_PROFILE
class TextTests(unittest.TestCase):
    def test_probes_line_lists_every_probe_once(self):
        listed = [int(a, 16) for a in ",".join(f"{a:08x}" for a in frame_profile.PROBES).split(",")]
        self.assertEqual(sorted(listed), sorted(set(listed)))
        self.assertEqual(len(frame_profile.NAME), len(set(frame_profile.NAME.values())))
        for begin, end in frame_profile.REGIONS.items():
            self.assertIn(begin, frame_profile.NAME.values())
            self.assertIn(end, frame_profile.NAME.values())

    def test_reader_takes_the_stack_words_and_the_present_flags(self):
        head = ("# live.exe --probe-trace: qpc_frequency 10000000 started_qpc 0 now_qpc 0 now_filetime 0 hits 2 kept 2 "
                "frames 2 tsc_hz 3000000000\nkind\tus\tprobe\ttid\tmain\teax\tecx\tedx\tebx\tesp\tebp\tesi\tedi\t"
                "cycles\tcpu\ts0\ts1\n")
        rows = [
            "P\t2000\t11386310\t7\t1\t0\t00abc000\t0\t0\t0019f000\t0\t0\t0\t900\t3\t11583816\t00000001",
            "P\t1000\t10186684\t7\t1\t118a2238\t0\t0\t0\t0019f000\t0\t00def000\t0\t600\t3",  # no stack words
            "F\t1500\t1\t2",  # behind
            "F\t2500\t2",  # an older live.exe: no flags
        ]
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "t.tsv"
            path.write_text(head + "\n".join(rows) + "\n", encoding="utf-8", newline="\n")
            hits, presents, header = frame_profile.read_trace(path)
        self.assertEqual(header["tsc_hz"], 3000000000)
        self.assertEqual([h.name for h in hits], ["drain_run", "jwait"])
        self.assertEqual((hits[0].r["eax"], hits[0].r["esi"], hits[0].cycles, hits[0].s), (0x118A2238, 0xDEF000, 600, (0, 0)))
        self.assertEqual((hits[1].r["ecx"], hits[1].s), (0xABC000, (0x11583816, 1)))
        self.assertEqual(presents, [(1500, 1, 2), (2500, 2, -1)])


if __name__ == "__main__":
    unittest.main()
