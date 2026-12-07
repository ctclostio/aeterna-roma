#!/usr/bin/env python3
"""scripts/lift/campaign_identity.py: the image's code behind its excuses and observables (skipped without capstone or
the game's DLL), each excuse's rule on the values docs/gameplay_identity.md read from t2_end_turn's and t4_next_turn's
autosaves, the probe trace's campaign events, the game log's window, and the kept runs of the lane (generated/lifted/
battle_ticks/ce_id1 and ce_id2, skipped without them). The trace and log lines are in live.exe's forms (live_main.c
ptrace_write, scripts/lift/run_log.py's line_times.tsv); their times, threads and addresses are made up."""
from __future__ import annotations

import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "lift"))
import campaign_identity as ci  # noqa: E402

try:
    import capstone  # noqa: F401
    import meta
    from image import IMAGE_BASE, IMAGE_PATH, load_functions, load_image
except ImportError:  # capstone is not installed everywhere
    capstone = None
    IMAGE_PATH = Path("")

RUNS = ROOT / "generated" / "lifted" / "battle_ticks"
T2_DATE = (1, 2, 13, 0, 5, 12, 38, 2026)   # gameplay_identity.md: the eight values at 0x1b8c54 in t2_end_turn's model
T4_DATE = (1, 2, 13, 0, 39, 12, 59, 2026)  # and in t4_next_turn's
T2_GUID = "c49a42b0-4c4f-461d-9078-7165bcd5d21d20261213549"  # string 203
T4_GUID = "c49a42b0-4c4f-461d-9078-7165bcd5d21d202612134010"


def items(values: tuple[int, ...]) -> bytes:
    return b"".join(b"\x03" + struct.pack("<H", v) for v in values)


@unittest.skipIf(capstone is None or not IMAGE_PATH.exists(), "needs capstone and the game's DLL")
class ImageTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.image = load_image()
        cls.functions = {f.addr: f for f in load_functions()}

    def code(self, lo: int, hi: int) -> list[tuple[str, str]]:
        return [(i.mnemonic, i.op_str) for i in meta._decoder().disasm(self.image[lo - IMAGE_BASE:hi - IMAGE_BASE + 16], lo)
                if i.address <= hi]

    def test_each_pair_is_selected_and_drawn_as_cited(self) -> None:
        self.assertEqual(self.functions[0x107C9F30].name, "campaign_historic_char_names")
        for static, a, b, where in ci.PAIRS:
            with self.subTest(f"{static:08x} {a:08x} {b:08x}"):
                parts = where.split("; ")
                select, first = (tuple(int(x, 16) for x in part.replace("first ", "").split("-")) for part in parts[:2])
                code = self.code(*select)
                self.assertIn(("mov", f"dword ptr [0x{static:08x}], eax"), code)
                imms = [int(op.split(", ")[1], 16) for m, op in code if m == "mov" and op[:4] in ("eax,", "ecx,")]
                if imms:  # mov eax, X; mov ecx, Y; cmp [S], eax; cmove eax, ecx: X and Y alternate
                    self.assertEqual(set(imms), {a, b})
                    self.assertIn(("cmp", f"dword ptr [0x{static:08x}], eax"), code)
                    self.assertIn(("cmove", "eax, ecx"), code)
                else:  # xor eax, eax; cmp [S], X; sete al; add eax, X: X and X + 1 alternate
                    self.assertIn(("cmp", f"dword ptr [0x{static:08x}], 0x{min(a, b):x}"), code)
                    self.assertIn(("sete", "al"), code)
                    self.assertIn(("add", f"eax, 0x{min(a, b):x}"), code)
                    self.assertEqual(max(a, b), min(a, b) + 1)
                # the first value: sbb eax, eax after the draw's cmp ax, 0x32, then [and eax, K;] add eax, C
                draw = self.code(*first)
                self.assertEqual(draw[0], ("cmp", "ax, 0x32"))
                self.assertIn(("sbb", "eax, eax"), draw)
                stored = int(parts[2].split()[-1], 16) if len(parts) > 2 else None  # a store both draws jump to
                self.assertIn(("mov", f"dword ptr [0x{static:08x}], eax"), self.code(stored, stored) if stored else draw)
                add = next(int(op.split(", ")[1], 16) for m, op in draw if m == "add" and op.startswith("eax,"))
                mask = next((int(op.split(", ")[1], 16) for m, op in draw if m == "and" and op.startswith("eax,")),
                            0xFFFFFFFF)
                self.assertEqual({add, (add + mask) & 0xFFFFFFFF}, {a, b})

    def test_the_draws_generator_is_seeded_from_the_clock(self) -> None:
        self.assertEqual(self.code(0x107CA0CD, 0x107CA0CD)[0], ("call", "dword ptr [0x1172f7c0]"))
        calls = [(m, op) for m, op in self.code(0x107CA43F, 0x107CA445)]
        self.assertEqual(calls[-1], ("call", "0x104c9970"))

    def test_the_turn_checksum_is_ebx_at_the_probe(self) -> None:
        code = {i.address: (i.mnemonic, i.op_str) for i in meta.build_meta(self.functions[0x107740F0]).insns}
        self.assertEqual(code[0x1077410E], ("mov", "ebx, eax"))  # 0x107d1df0's checksum
        self.assertEqual(code[0x10774109], ("call", "0x107d1df0"))
        self.assertEqual(code[0x1077411A], ("call", "0x10742760"))
        self.assertEqual(code[0x10774138], ("xor", "ebx, eax"))
        self.assertEqual(code[0x10774145], ("push", "ebx"))
        self.assertEqual(code[0x10774146], ("push", "0x1179e118"))
        self.assertEqual(code[ci.TURN], ("call", "0x10c87f30"))

    def test_the_factions_registers(self) -> None:
        start = {i.address: (i.mnemonic, i.op_str) for i in meta.build_meta(self.functions[0x107C3670]).insns}
        self.assertEqual(start[0x107C3FA2], ("mov", "dword ptr [esp + 0x44], ebp"))
        self.assertEqual(start[0x107C3FA7], ("mov", "dword ptr [esp + 0x38], 0x1179fea0"))
        end = {i.address: (i.mnemonic, i.op_str) for i in meta.build_meta(self.functions[0x107B3090]).insns}
        self.assertEqual(end[0x107B34AD], ("mov", "dword ptr [esp + 0x50], ebx"))
        self.assertEqual(end[0x107B34B2], ("mov", "dword ptr [esp + 0x44], 0x1179fde0"))
        self.assertEqual(ci.EVENTS[0x107C3FAF][1], "ebp")
        self.assertEqual(ci.EVENTS[0x107B34BA][1], "ebx")


class ExcuseTests(unittest.TestCase):
    def test_the_alternation(self) -> None:
        a, b = b"\x00\x08" + struct.pack("<I", 0xF6C806DD) + b"\x00", b"\x00\x08" + struct.pack("<I", 0xF6C806DE) + b"\x00"
        self.assertTrue(ci.alternation(a, b, 2, 1))  # save_compare finds only the low byte differing
        other = b"\x00\x08" + struct.pack("<I", 0xF6C806DF) + b"\x00"
        self.assertFalse(ci.alternation(a, other, 2, 1), "not a pair")
        self.assertFalse(ci.alternation(a.replace(b"\x08", b"\x09"), b.replace(b"\x08", b"\x09"), 2, 1), "no 0x08")
        self.assertFalse(ci.alternation(a, a, 2, 1), "the same value is no alternation")
        mixed = b"\x00\x08" + struct.pack("<I", 0x210FE34D) + b"\x00"
        self.assertFalse(ci.alternation(a, mixed, 2, 4), "two values of different pairs")

    def test_the_wall_clock_date(self) -> None:
        a, b = b"\x80\x01" + items(T2_DATE) + b"\x00", b"\x80\x01" + items(T4_DATE) + b"\x00"
        at = 2 + 3 * 4 + 1  # the fifth value (minutes), as save_compare reports it: A 0x1b8c54+7
        self.assertTrue(ci.wall_date(a, b, at, 7, 2026, 2026))
        self.assertFalse(ci.wall_date(a, b, at, 7, 2025, 2026), "the year is not the model's")
        cut = b"\x80\x01" + items(T2_DATE)[:21] + b"\x08\x00\x00" + b"\x00"
        self.assertFalse(ci.wall_date(cut, b, at, 7, 2026, 2026), "seven items, not eight")

    def test_the_guid_and_time_string(self) -> None:
        self.assertTrue(ci.guid_time(T2_GUID, T4_GUID, 2026, 2026))
        self.assertFalse(ci.guid_time(T2_GUID, T4_GUID.replace("c49a", "c49b"), 2026, 2026), "another GUID")
        self.assertFalse(ci.guid_time(T2_GUID, T4_GUID, 2025, 2026))
        self.assertFalse(ci.guid_time(T2_GUID, None, 2026, 2026))


def trace_line(us: int, probe: int, main: int, eax=0, ebx=0, ebp=0) -> str:
    regs = (eax, 0, 0, ebx, 0x0019F000, ebp, 0, 0)
    return "\t".join(["P", str(us), f"{probe:08x}", "4242", str(main), *(f"{r:08x}" for r in regs), "1000", "3"])


class TraceAndLogTests(unittest.TestCase):
    def test_events_number_factions_by_first_appearance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / ci.PROBE_TRACE
            path.write_text("\n".join([
                "# live.exe --probe-trace: qpc_frequency 10000000 started_qpc 1 now_qpc 2 now_filetime 3 hits 7 kept 7",
                "kind\tus\tprobe\ttid\tmain\teax\tecx\tedx\tebx\tesp\tebp\tesi\tedi\tcycles\tcpu",
                trace_line(30, 0x10774150, 1, ebx=0x1234ABCD),
                trace_line(10, 0x107C3FAF, 1, ebp=0x0F000100),
                trace_line(20, 0x107E6DA0, 1),
                trace_line(40, 0x107B34BA, 1, ebx=0x0F000100),
                trace_line(50, 0x107C3FAF, 1, ebp=0x0F000900),
                trace_line(60, 0x1105AE1E, 1),  # UICreated: not a campaign event
                trace_line(70, 0x107B34BA, 0, ebx=0x0F000900),
                "F\t80\t1",
            ]) + "\n", encoding="utf-8")
            self.assertEqual(ci.events(ci.read_trace(path)), [
                "FactionTurnStart faction 0", "SavingGame", "turn checksum 1234abcd", "FactionTurnEnd faction 0",
                "FactionTurnStart faction 1", "FactionTurnEnd faction 1 (not the main thread)"])

    def test_a_run_without_a_trace_is_unreadable(self) -> None:
        with tempfile.TemporaryDirectory() as tmp, self.assertRaises(ci.Unreadable):
            ci.read_trace(Path(tmp) / ci.PROBE_TRACE)

    def test_the_game_log_window(self) -> None:
        rows = [
            "10\tout\tREACHED: guest address 107c3faf, first at 449.206 s, thread 24212 (main)",
            "11\terr\tguest: PRE_DB_APP_INIT: Done VFS started (33ms delta, 34ms total, 0MB allocated total)",
            "12\terr\tguest: Assign trait 0fc51e28 : <polit_trait_populist>",
            "13\terr\tguest: Current Polit party loyalty modifier: Rome - rom_politics_rome_julia(11.0)",
            "14\terr\tguest: Current Polit party loyalty modifier: Rome - rom_politics_rome_council(20.0)",
            "15\terr\tguest: ******  SPEEDY:  total tick time 15.6, total time 0.0  (tick is 55771.4%), in 20 frames",
            "16\terr\tguest: Current Polit party loyalty modifier: Carthage - rom_politics_carthage_council(9.0)",
            "17\terr\tguest: ***ROUND TIME for AI was 263.2",
            "18\terr\tguest: Current Polit party loyalty modifier: Rome - rom_politics_rome_julia(12.0)",
            "19\terr\tguest: after the window",
        ]
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "line_times.tsv").write_text("\n".join(rows) + "\n", encoding="utf-8")
            lines, dropped, whole = ci.game_log(Path(tmp))
        self.assertTrue(whole)
        self.assertEqual(lines, [
            "guest: Assign trait <addr> : <polit_trait_populist>",
            "guest: Current Polit party loyalty modifier: Rome - rom_politics_rome_julia(11.0)",
            "guest: Current Polit party loyalty modifier: Rome - rom_politics_rome_council(20.0)",
            "guest: Current Polit party loyalty modifier: Carthage - rom_politics_carthage_council(9.0)",
            "guest: Current Polit party loyalty modifier: Rome - rom_politics_rome_julia(12.0)"])
        self.assertEqual(sum(dropped.values()), 3)

    def test_first_difference(self) -> None:
        self.assertIsNone(ci.first_difference(["a", "b"], ["a", "b"]))
        self.assertEqual(ci.first_difference(["a", "b"], ["a", "c"]), "item 1: A 'b' B 'c'")
        self.assertEqual(ci.first_difference(["a"], ["a", "c"]), "A has 1 items, B 2; from item 1: 'c'")


@unittest.skipIf(not all((RUNS / r / ci.PROBE_TRACE).is_file() for r in ("ce_id1", "ce_id2")), "needs the lane's runs")
class KeptRunTests(unittest.TestCase):
    def test_two_runs_of_one_build_agree(self) -> None:
        same, lines = ci.compare(ci.observe(RUNS / "ce_id1"), ci.observe(RUNS / "ce_id2"))
        self.assertTrue(same, "\n".join(lines))
        a = ci.observe(RUNS / "ce_id1")
        self.assertGreater(sum(e.startswith("turn checksum") for e in a.events), 1)
        self.assertIn("auto_save.save", a.saves)


if __name__ == "__main__":
    unittest.main()
