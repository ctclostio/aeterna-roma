#!/usr/bin/env python3
"""scripts/lift/startup_sections.py: the game's start-up sections read from an original run's log and a live run's,
paired and ranked.

The logs are excerpts of real records, byte for byte: the original's windowed menu run 20261201_195137
(run_original.py: its OutputDebugString record and launch.txt) and a live run of lane p-native (battle_ticks.py run
m4_on_2, 2026-12-01 22:47: run.txt and line_times.tsv, the game's stdout copy among them), and for the two clocks of a
profiled run, lane q-startup's profile_live.py run P (2026-12-02 00:54: line_times.tsv and samples.tsv). Only the cuts
and the arrangements (a line left out, two excerpts side by side) are made here. Needs neither the game nor a run.
"""
from __future__ import annotations

import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "lift"))
import startup_sections  # noqa: E402

# X:\Sandbox\aeterna-k\records\runs\20261201_195137\records\original_log.txt, lines 1-27 and 2789
ORIGINAL_LOG = 'Verifying heaps...\n : duration 0ms\\n\nPRE_DB_APP_INIT: section timings initialised\\n\nPRE_DB_APP_INIT: Done Finished run_vars (0ms delta, 0ms total, 0MB allocated total, 0 bytes delta allocated, total UniStrings:0)\\n\n[S_API FAIL] SteamAPI_Init() failed; no appID found.\\nEither launch the game from Steam, or put the file steam_appid.txt containing the correct appID in your game folder.\\n\nPRE_DB_APP_INIT: Done VFS started (1255ms delta, 1255ms total, 0MB allocated total, 0 bytes delta allocated, total UniStrings:0)\\n\nPRE_DB_APP_INIT: Done Finished VFS load_release (1517ms delta, 2772ms total, 0MB allocated total, 0 bytes delta allocated, total UniStrings:0)\\n\nPRE_DB_APP_INIT: Done Finished ws_create (223ms delta, 2995ms total, 0MB allocated total, 0 bytes delta allocated, total UniStrings:0)\\n\nPRE_DB_APP_INIT: Done Finished run_window (80ms delta, 3075ms total, 0MB allocated total, 0 bytes delta allocated, total UniStrings:0)\\n\nWS_SPRITE_IMP::pf_on_create() create_vertex_buffer() called, size:464000\\n\nWS_SPRITE_IMP::pf_on_create CreateIndexBuffer() called, size:48000\\n\nWS_LOADING_SCREEN_IMP::pf_on_create()\\n\nPRE_DB_APP_INIT: Done Steam and legals (1228ms delta, 4303ms total, 0MB allocated total, 0 bytes delta allocated, total UniStrings:0)\\n\nPRE_DB_APP_INIT: Done Finished sound init part 1 (45ms delta, 4348ms total, 0MB allocated total, 0 bytes delta allocated, total UniStrings:0)\\n\nPOST_DB_APP_INIT: section timings initialised\\n\nOpening database: section timings initialised\\n\nOpening database: Done Done m_vfs.load_mods (758ms delta, 758ms total, 0MB allocated total, 0 bytes delta allocated, total UniStrings:0)\\n\nOpening database: Done Opened stringtable (74ms delta, 832ms total, 0MB allocated total, 0 bytes delta allocated, total UniStrings:0)\\n\nOpening database: Done Database directory mapping (0ms delta, 832ms total, 0MB allocated total, 0 bytes delta allocated, total UniStrings:0)\\n\nLoading database: marriage_types_table\\n\nOpening database: Done marriage_types_table\n (5 records) \n2ms delta, 834ms total, 0MB allocated total, 0 bytes delta allocated, total UniStrings:0)\\n\nLoading database: ancillaries_categories_table\\n\nOpening database: Done ancillaries_categories_table\n (4 records) \n1ms delta, 835ms total, 0MB allocated total, 0 bytes delta allocated, total UniStrings:0)\\n\n\\n\\n*******************************************\\n***  TIME TO FIRST FRAME: 9seconds\\n*******************************************\\n\\n\\n\n'
# X:\Sandbox\aeterna-k\records\runs\20261201_195137\launch.txt: its "started pid" and TIME TO FIRST FRAME lines
ORIGINAL_LAUNCH = '[    0.11 s] started pid 31708: "X:\\decompilation\\Total War Rome II\\Rome2.exe" -sptest in X:\\decompilation\\Total War Rome II\n[    9.52 s] the game\'s log: ***  TIME TO FIRST FRAME: 9seconds\n'
# X:\Sandbox\aeterna-q-startup\generated\lifted\battle_ticks\m4_on_2\run.txt, lines 65-69 (the game's stdout copy), 1503-1523 and 2953-2959
LIFTED_LOG = 'PRE_DB_APP_INIT: section timings initialised\nPRE_DB_APP_INIT: Done Finished run_vars (1ms delta, 1ms total, 0MB allocated total, 0 bytes delta allocated, total UniStrings:0)\nPRE_DB_APP_INIT: Done VFS started (34ms delta, 35ms total, 0MB allocated total, 0 bytes delta allocated, total UniStrings:0)\nPRE_DB_APP_INIT: Done Finished VFS load_release (24820ms delta, 24855ms total, 0MB allocated total, 0 bytes delta allocated, total UniStrings:0)\nPRE_DB_APP_INIT: Done Finished ws_create (1784ms delta, 26639ms total, 0MB allocated total, 0 bytes delta allocated, total UniStrings:0)\nguest: Verifying heaps...guest:  : duration 0ms\nguest: PRE_DB_APP_INIT: section timings initialised\nguest: PRE_DB_APP_INIT: Done Finished run_vars (1ms delta, 1ms total, 0MB allocated total, 0 bytes delta allocated, total UniStrings:0)\nguest: PRE_DB_APP_INIT: Done VFS started (34ms delta, 35ms total, 0MB allocated total, 0 bytes delta allocated, total UniStrings:0)\nguest: PRE_DB_APP_INIT: Done Finished VFS load_release (24820ms delta, 24855ms total, 0MB allocated total, 0 bytes delta allocated, total UniStrings:0)\nguest: PRE_DB_APP_INIT: Done Finished ws_create (1784ms delta, 26639ms total, 0MB allocated total, 0 bytes delta allocated, total UniStrings:0)\nguest: PRE_DB_APP_INIT: Done Finished run_window (77ms delta, 26716ms total, 0MB allocated total, 0 bytes delta allocated, total UniStrings:0)\nguest: WS_SPRITE_IMP::pf_on_create() create_vertex_buffer() called, size:464000\nguest: WS_SPRITE_IMP::pf_on_create CreateIndexBuffer() called, size:48000\nguest: WS_LOADING_SCREEN_IMP::pf_on_create()\nguest: PRE_DB_APP_INIT: Done Steam and legals (2123ms delta, 28839ms total, 0MB allocated total, 0 bytes delta allocated, total UniStrings:0)\nguest: PRE_DB_APP_INIT: Done Finished sound init part 1 (86ms delta, 28925ms total, 0MB allocated total, 0 bytes delta allocated, total UniStrings:0)\nguest: POST_DB_APP_INIT: section timings initialised\nguest: Opening database: section timings initialised\nguest: Opening database: Done Done m_vfs.load_mods (9025ms delta, 9025ms total, 0MB allocated total, 0 bytes delta allocated, total UniStrings:0)\nguest: Opening database: Done Opened stringtable (1018ms delta, 10043ms total, 0MB allocated total, 0 bytes delta allocated, total UniStrings:0)\nguest: Opening database: Done Database directory mapping (0ms delta, 10043ms total, 0MB allocated total, 0 bytes delta allocated, total UniStrings:0)\nguest: Loading database: marriage_types_table\nguest: Opening database: Done marriage_types_tableguest:  (5 records) guest: 20ms delta, 10063ms total, 0MB allocated total, 0 bytes delta allocated, total UniStrings:0)\nguest: Loading database: ancillaries_categories_table\nguest: Opening database: Done ancillaries_categories_tableguest:  (4 records) guest: 17ms delta, 10080ms total, 0MB allocated total, 0 bytes delta allocated, total UniStrings:0)\nguest: \n\n*******************************************\n***  TIME TO FIRST FRAME: 177seconds\n*******************************************\n\n\n'
# X:\Sandbox\aeterna-q-startup\generated\lifted\battle_ticks\m4_on_2\line_times.tsv: the rows of those lines
LIFTED_TIMES = '236\terr\tguest: Verifying heaps...guest:  : duration 0ms\n236\terr\tguest: PRE_DB_APP_INIT: section timings initialised\n237\terr\tguest: PRE_DB_APP_INIT: Done Finished run_vars (1ms delta, 1ms total, 0MB allocated total, 0 bytes delta allocated, total UniStrings:0)\n271\terr\tguest: PRE_DB_APP_INIT: Done VFS started (34ms delta, 35ms total, 0MB allocated total, 0 bytes delta allocated, total UniStrings:0)\n25092\terr\tguest: PRE_DB_APP_INIT: Done Finished VFS load_release (24820ms delta, 24855ms total, 0MB allocated total, 0 bytes delta allocated, total UniStrings:0)\n26876\terr\tguest: PRE_DB_APP_INIT: Done Finished ws_create (1784ms delta, 26639ms total, 0MB allocated total, 0 bytes delta allocated, total UniStrings:0)\n26953\terr\tguest: PRE_DB_APP_INIT: Done Finished run_window (77ms delta, 26716ms total, 0MB allocated total, 0 bytes delta allocated, total UniStrings:0)\n27064\terr\tguest: WS_SPRITE_IMP::pf_on_create() create_vertex_buffer() called, size:464000\n27065\terr\tguest: WS_SPRITE_IMP::pf_on_create CreateIndexBuffer() called, size:48000\n27065\terr\tguest: WS_LOADING_SCREEN_IMP::pf_on_create()\n29075\terr\tguest: PRE_DB_APP_INIT: Done Steam and legals (2123ms delta, 28839ms total, 0MB allocated total, 0 bytes delta allocated, total UniStrings:0)\n29162\terr\tguest: PRE_DB_APP_INIT: Done Finished sound init part 1 (86ms delta, 28925ms total, 0MB allocated total, 0 bytes delta allocated, total UniStrings:0)\n29162\terr\tguest: POST_DB_APP_INIT: section timings initialised\n29162\terr\tguest: Opening database: section timings initialised\n38188\terr\tguest: Opening database: Done Done m_vfs.load_mods (9025ms delta, 9025ms total, 0MB allocated total, 0 bytes delta allocated, total UniStrings:0)\n39204\terr\tguest: Opening database: Done Opened stringtable (1018ms delta, 10043ms total, 0MB allocated total, 0 bytes delta allocated, total UniStrings:0)\n39205\terr\tguest: Opening database: Done Database directory mapping (0ms delta, 10043ms total, 0MB allocated total, 0 bytes delta allocated, total UniStrings:0)\n39205\terr\tguest: Loading database: marriage_types_table\n39224\terr\tguest: Opening database: Done marriage_types_tableguest:  (5 records) guest: 20ms delta, 10063ms total, 0MB allocated total, 0 bytes delta allocated, total UniStrings:0)\n39224\terr\tguest: Loading database: ancillaries_categories_table\n39242\terr\tguest: Opening database: Done ancillaries_categories_tableguest:  (4 records) guest: 17ms delta, 10080ms total, 0MB allocated total, 0 bytes delta allocated, total UniStrings:0)\n39615\tout\tPRE_DB_APP_INIT: section timings initialised\n39615\tout\tPRE_DB_APP_INIT: Done Finished run_vars (1ms delta, 1ms total, 0MB allocated total, 0 bytes delta allocated, total UniStrings:0)\n39615\tout\tPRE_DB_APP_INIT: Done VFS started (34ms delta, 35ms total, 0MB allocated total, 0 bytes delta allocated, total UniStrings:0)\n39615\tout\tPRE_DB_APP_INIT: Done Finished VFS load_release (24820ms delta, 24855ms total, 0MB allocated total, 0 bytes delta allocated, total UniStrings:0)\n39615\tout\tPRE_DB_APP_INIT: Done Finished ws_create (1784ms delta, 26639ms total, 0MB allocated total, 0 bytes delta allocated, total UniStrings:0)\n178028\terr\tguest: \n178028\terr\t\n178028\terr\t*******************************************\n178028\terr\t***  TIME TO FIRST FRAME: 177seconds\n178028\terr\t*******************************************\n178028\terr\t\n178028\terr\t\n'

ORIGINAL_SECTIONS = [  # (group, name, n, records, delta, total) as the excerpt's lines give them
    ("PRE_DB_APP_INIT", "Finished run_vars", 1, None, 0, 0),
    ("PRE_DB_APP_INIT", "VFS started", 1, None, 1255, 1255),
    ("PRE_DB_APP_INIT", "Finished VFS load_release", 1, None, 1517, 2772),
    ("PRE_DB_APP_INIT", "Finished ws_create", 1, None, 223, 2995),
    ("PRE_DB_APP_INIT", "Finished run_window", 1, None, 80, 3075),
    ("PRE_DB_APP_INIT", "Steam and legals", 1, None, 1228, 4303),
    ("PRE_DB_APP_INIT", "Finished sound init part 1", 1, None, 45, 4348),
    ("Opening database", "Done m_vfs.load_mods", 1, None, 758, 758),
    ("Opening database", "Opened stringtable", 1, None, 74, 832),
    ("Opening database", "Database directory mapping", 1, None, 0, 832),
    ("Opening database", "marriage_types_table", 1, 5, 2, 834),
    ("Opening database", "ancillaries_categories_table", 1, 4, 1, 835),
]
LIFTED_SECTIONS = [
    ("PRE_DB_APP_INIT", "Finished run_vars", 1, None, 1, 1),
    ("PRE_DB_APP_INIT", "VFS started", 1, None, 34, 35),
    ("PRE_DB_APP_INIT", "Finished VFS load_release", 1, None, 24820, 24855),
    ("PRE_DB_APP_INIT", "Finished ws_create", 1, None, 1784, 26639),
    ("PRE_DB_APP_INIT", "Finished run_window", 1, None, 77, 26716),
    ("PRE_DB_APP_INIT", "Steam and legals", 1, None, 2123, 28839),
    ("PRE_DB_APP_INIT", "Finished sound init part 1", 1, None, 86, 28925),
    ("Opening database", "Done m_vfs.load_mods", 1, None, 9025, 9025),
    ("Opening database", "Opened stringtable", 1, None, 1018, 10043),
    ("Opening database", "Database directory mapping", 1, None, 0, 10043),
    ("Opening database", "marriage_types_table", 1, 5, 20, 10063),
    ("Opening database", "ancillaries_categories_table", 1, 4, 17, 10080),
]


def rows(sections) -> list[tuple]:
    return [(s.group, s.name, s.n, s.records, s.delta, s.total) for s in sections]


class Folder:
    """A temporary folder holding an original run as run_original.py keeps it (runs/<stamp>/launch.txt and
    runs/<stamp>/records/original_log.txt) and a live run (run.txt and line_times.tsv side by side)."""

    def __enter__(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        records = root / "runs" / "20261201_195137" / "records"
        records.mkdir(parents=True)
        self.original = records / "original_log.txt"
        self.original.write_text(ORIGINAL_LOG, encoding="utf-8", newline="\n")
        (records.parent / "launch.txt").write_text(ORIGINAL_LAUNCH, encoding="utf-8", newline="\n")
        live = root / "live"
        live.mkdir()
        self.lifted = live / "run.txt"
        self.lifted.write_text(LIFTED_LOG, encoding="utf-8", newline="\n")
        (live / "line_times.tsv").write_text(LIFTED_TIMES, encoding="utf-8", newline="\n")
        return self

    def __exit__(self, *exc):
        self.tmp.cleanup()


class ParseTests(unittest.TestCase):
    def test_unescape(self) -> None:
        self.assertEqual(startup_sections.unescape(r"a\nb\\n\rc"), "a\nb\\n\rc")

    def test_original(self) -> None:
        sections, problems = startup_sections.parse_sections(startup_sections.original_text(ORIGINAL_LOG))
        self.assertEqual(rows(sections), ORIGINAL_SECTIONS)
        self.assertEqual(problems, [])

    def test_lifted_guest_lines_only(self) -> None:
        """The game's stdout copy (5 section lines in the excerpt) is not read; a table's three messages are one."""
        guest = startup_sections.guest_lines(LIFTED_LOG.split("\n"))
        sections, problems = startup_sections.parse_sections("\n".join(t for _, t in guest))
        self.assertEqual(rows(sections), LIFTED_SECTIONS)
        self.assertEqual(problems, [])

    def test_lost_line_is_a_problem(self) -> None:
        cut = "\n".join(line for line in ORIGINAL_LOG.split("\n") if "Done VFS started" not in line)
        sections, problems = startup_sections.parse_sections(startup_sections.original_text(cut))
        self.assertEqual(len(sections), len(ORIGINAL_SECTIONS) - 1)
        self.assertEqual(problems, ["PRE_DB_APP_INIT: Done Finished VFS load_release: 1517ms delta after 0ms total "
                                    "gives 1517, the line says 2772ms total"])

    def test_repeated_name_is_numbered(self) -> None:
        twice = ORIGINAL_LOG + "\n".join(ORIGINAL_LOG.split("\n")[2:4]) + "\n"  # its group's start and run_vars again
        sections, problems = startup_sections.parse_sections(startup_sections.original_text(twice))
        self.assertEqual([(s.name, s.n) for s in sections if s.name == "Finished run_vars"],
                         [("Finished run_vars", 1), ("Finished run_vars", 2)])
        self.assertEqual(problems, [])


class RunTests(unittest.TestCase):
    def test_read_original_with_launch(self) -> None:
        with Folder() as f:
            run = startup_sections.read_original(f.original)
        self.assertEqual((run.kind, run.ttff_s, run.wall_ms), ("original", 9, 9410.0))
        self.assertIn("launch.txt", run.wall_from)
        self.assertEqual(rows(run.sections), ORIGINAL_SECTIONS)

    def test_read_lifted_with_times(self) -> None:
        with Folder() as f:
            run = startup_sections.read_lifted(f.lifted)
        self.assertEqual((run.kind, run.ttff_s, run.wall_ms), ("lifted", 177, 178028.0))
        self.assertEqual([s.end_ms for s in run.sections],
                         [237, 271, 25092, 26876, 26953, 29075, 29162, 38188, 39204, 39205, 39224, 39242])
        gaps = startup_sections.lifted_gaps(run)
        self.assertEqual(gaps[0], "live.exe's start to the start of PRE_DB_APP_INIT's first section: 236 ms")
        self.assertEqual(gaps[-1], "the end of Opening database's last section to the TIME TO FIRST FRAME line: "
                                   "138786 ms")

    def test_times_that_do_not_match_are_not_used(self) -> None:
        with Folder() as f:
            times = f.lifted.with_name("line_times.tsv")
            times.write_text("\n".join(line for line in LIFTED_TIMES.split("\n") if "ws_create" not in line),
                             encoding="utf-8", newline="\n")
            run = startup_sections.read_lifted(f.lifted)
        self.assertIsNone(run.wall_ms)
        self.assertTrue(run.wall_from.endswith("does not hold the log's section lines: not used"))
        self.assertEqual({s.end_ms for s in run.sections}, {None})


class PairTests(unittest.TestCase):
    def test_ranking(self) -> None:
        with Folder() as f:
            original, lifted = startup_sections.read_original(f.original), startup_sections.read_lifted(f.lifted)
        ranked, whole, unpaired = startup_sections.pair([original], [lifted])
        self.assertEqual(unpaired, [])
        self.assertEqual([(r.name, r.rank, r.excess) for r in ranked[:3]],
                         [("Finished VFS load_release", 1, 24820 - 1517), ("Done m_vfs.load_mods", 2, 9025 - 758),
                          ("Finished ws_create", 3, 1784 - 223)])
        by_name = {r.name: r for r in ranked}
        self.assertIsNone(by_name["marriage_types_table"].ratio)  # the original's 2 ms is below RATIO_MIN_MS
        self.assertEqual(by_name["marriage_types_table"].records, "5")
        self.assertAlmostEqual(by_name["Opened stringtable"].ratio, 1018 / 74)
        self.assertEqual(by_name["Finished VFS load_release"].rank_rel, 1)  # 16.4x, the largest ratio here
        self.assertEqual(by_name["Opened stringtable"].rank_rel, 2)  # 13.8x
        self.assertEqual(by_name["Finished VFS load_release"].window, (25092 - 24820, 25092))
        self.assertEqual([(r.kind, r.group, r.original, r.lifted) for r in whole],
                         [("group", "PRE_DB_APP_INIT", [4348], [28925]),
                          ("group", "Opening database", [835], [10080]),
                          ("outside", "", [9410.0 - 4348 - 835], [178028.0 - 28925 - 10080]),
                          ("wall", "", [9410.0], [178028.0])])

    def test_unpaired(self) -> None:
        with Folder() as f:
            original, lifted = startup_sections.read_original(f.original), startup_sections.read_lifted(f.lifted)
        lifted.sections = [s for s in lifted.sections if s.name != "Opened stringtable"]
        ranked, _, unpaired = startup_sections.pair([original], [lifted])
        self.assertEqual(len(ranked), len(ORIGINAL_SECTIONS) - 1)
        self.assertEqual([key for _, key in unpaired], [("Opening database", "Opened stringtable", 1)])

    def test_cli_write_and_windows(self) -> None:
        with Folder() as f:
            out = Path(f.tmp.name) / "sections.tsv"
            said = io.StringIO()
            with contextlib.redirect_stdout(said):
                code = startup_sections.main(["--original", str(f.original), "--lifted", str(f.lifted),
                                              "--write", str(out), "--note", "a note"])
            self.assertEqual(code, 0)
            text = out.read_text(encoding="utf-8")
            body = [line for line in text.split("\n") if line and not line.startswith("#")]
            self.assertTrue(body[0].startswith("row\trank\trank_rel\tgroup\tsection\tn\trecords\toriginal1_ms"))
            self.assertEqual(len(body), 1 + 4 + len(ORIGINAL_SECTIONS))
            self.assertIn("# note: a note", text)
            first = next(line.split("\t") for line in body if line.startswith("section\t1\t"))
            self.assertEqual(first[4], "Finished VFS load_release")
            said = io.StringIO()
            with contextlib.redirect_stdout(said):
                code = startup_sections.main(["--windows", "2", "--lifted", str(f.lifted)])
            self.assertEqual(code, 0)
            self.assertEqual(said.getvalue().split("\n")[:2],
                             ["--window-ms 272 25092    PRE_DB_APP_INIT: Finished VFS load_release (24820 ms)",
                              "--window-ms 29163 38188    Opening database: Done m_vfs.load_mods (9025 ms)"])


# X:\Sandbox\aeterna-q-startup\generated\lifted\startup_map\P\line_times.tsv: the main thread's [thread] line, the first
# worker's and the three of the threads started at 30 s
P_TIMES = ("2167\tout\t[thread] host thread 292 is the main thread\n"
           "2404\tout\t[thread] host thread 23812 runs guest thread 1169b4e1\n"
           "30092\tout\t[thread] host thread 17560 runs guest thread 1167c9e0\n"
           "30092\tout\t[thread] host thread 28884 runs guest thread 11637800\n"
           "30105\tout\t[thread] host thread 4760 runs guest thread 11649160\n")
# its samples.tsv: the first line, and the first look at the main thread and at each of those three threads (the
# sampler never looked at 23812)
P_SAMPLES = ("#\t134406716876281414\n"
             "4\t292\tR\t_read_nolock\t1502989\t_fread_nolock_s:fread.cpp:179\t00000000\n"
             "28026\t17560\tW\tNtWaitForMultipleObjects\t679788\tsh_WaitForMultipleObjectsEx\t00000000\n"
             "28026\t28884\tG\t11611d50\t12224694\n"
             "28069\t4760\tW\tNtWaitForMultipleObjects\t1399730\tsh_WaitForSingleObject\t00000000\n")


class ClockTests(unittest.TestCase):
    def test_clock_gap(self) -> None:
        """The main thread's line is not a start (it comes after the image is loaded); 23812 has no look."""
        with tempfile.TemporaryDirectory() as tmp:
            times, samples = Path(tmp) / "line_times.tsv", Path(tmp) / "samples.tsv"
            times.write_text(P_TIMES, encoding="utf-8", newline="\n")
            samples.write_text(P_SAMPLES, encoding="utf-8", newline="\n")
            self.assertEqual(startup_sections.clock_gap(times, samples), (2066, [2036, 2066, 2066]))
            samples.write_text("".join(P_SAMPLES.splitlines(keepends=True)[:2]), encoding="utf-8", newline="\n")
            self.assertEqual(startup_sections.clock_gap(times, samples), (None, []))

    def test_windows_need_a_thread_looked_at(self) -> None:
        """The live run's excerpt has no [thread] line: no gap, no windows."""
        with Folder() as f:
            samples = Path(f.tmp.name) / "samples.tsv"
            samples.write_text(P_SAMPLES, encoding="utf-8", newline="\n")
            said = io.StringIO()
            with contextlib.redirect_stdout(said):
                code = startup_sections.main(["--windows", "2", "--lifted", str(f.lifted), "--samples", str(samples)])
        self.assertEqual(code, 1)
        self.assertIn("no thread with a [thread] line of run.txt was looked at", said.getvalue())


if __name__ == "__main__":
    unittest.main()
