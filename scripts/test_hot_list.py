#!/usr/bin/env python3
"""scripts/lift/hot_list.py on made-up profile rows (the cycles here are not a run's) and on the committed hot list."""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "lift"))
import hot_list  # noqa: E402


def row(entry: int, main: int, all_: int, tier: str = hot_list.COLD) -> dict:
    return {"entry": entry, "main": main, "all": all_, "source": "batch_f000.c", "tier": tier}


class ChooseTests(unittest.TestCase):
    ROWS = [row(0x10, 600, 600), row(0x20, 0, 300), row(0x30, 50, 50), row(0x40, 340, 40, hot_list.COLD_EXTRA),
            row(0x50, 5, 5), row(0x60, 5, 5, "hot, /O2")]  # main 1000 in all, all threads 1000

    def test_share_of_either_thread_set(self) -> None:
        status = {e: "verified" for e in (0x10, 0x20, 0x30, 0x40, 0x50)}
        chosen, unverified = hot_list.choose(self.ROWS, set(), status, 0.05)
        self.assertEqual([r["entry"] for r in chosen], [0x10, 0x30, 0x20], "main thread's busiest first; 0x20 by all threads")
        self.assertEqual(unverified, [])
        chosen, _ = hot_list.choose(self.ROWS, {0x10}, status, 0.05, (hot_list.COLD, hot_list.COLD_EXTRA))
        self.assertEqual([r["entry"] for r in chosen], [0x40, 0x30, 0x20], "listed rows are left out; --extra takes 0x40")

    def test_unverified_rows_are_not_chosen(self) -> None:
        chosen, unverified = hot_list.choose(self.ROWS, set(), {0x10: "verified", 0x30: "mismatch"}, 0.05)
        self.assertEqual(([r["entry"] for r in chosen], [r["entry"] for r in unverified]), ([0x10], [0x30, 0x20]))


class SectionTests(unittest.TestCase):
    LINES = ["entry\tn_insn\tsteps\tentries", "0x00000001\t1\t2\t3", "# battle-load profile additions", "0x00000002\t1\t2\t0",
             hot_list.SECTION, "# from x by y", "0x00000003\t1\t2\t3", "# later additions", "0x00000004\t1\t2\t3"]

    def test_replaces_only_its_section(self) -> None:
        kept, at = hot_list.without_section(self.LINES, hot_list.SECTION)
        self.assertEqual(kept, self.LINES[:4] + self.LINES[7:])
        self.assertEqual(at, 4)
        self.assertEqual(hot_list.listed(kept), {1, 2, 4})
        self.assertEqual(hot_list.without_section(self.LINES, "# other additions"), (self.LINES, len(self.LINES)))

    def test_rows_and_note(self) -> None:
        lines = hot_list.section([row(0x1156d710, 7, 9)], {0x1156d710: "207"}, ROOT / "p.tsv", 0.001, extra=True)
        self.assertEqual(lines, [hot_list.SECTION, "# from p.tsv by scripts/lift/hot_list.py --share 0.001 --extra: entry, "
                                 "n_insn, the main thread's cycles, all threads' cycles in its window", "0x1156d710\t207\t7\t9"])

    def test_worker_table_rows(self) -> None:
        # Lines in worker_profile.py's table layout (made-up numbers): function rows give own + helpers ms a model tick;
        # a cold row's tier comes from its source file; the other tables are not function rows.
        text = "\n".join([
            "# worker_profile.py table: made up",
            "function\t101b5d90\t1.000\t1.7\t1.7\t0.700\t0.200\t0.100\t0.000\tlifted code, hot list (/O2)\tlive_hot_12.c\tm",
            "function\t100d6560\t0.500\t0.8\t2.5\t0.300\t0.150\t0.050\t0.000\tlifted code, cold (/Od)\tbatch_f004.c\tm",
            "function\t101b1340\t0.010\t0.0\t2.5\t0.004\t0.002\t0.004\t0.000\tlifted code, cold (/Od)\tlive_extra_05.c\tm",
            "pool_function\t11357e10\t9.000\t1.0\t1.0\t9.000\t0.000\t0.000\t0.000\tlifted code, cold (/Od)\tbatch_f180.c\tm",
            "item\tlifted 100d6560 (batch_f004.c)\t0.300\t0.5\tlifted code, cold (/Od)",
        ])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "worker_profile.tsv"
            path.write_text(text + "\n", encoding="utf-8", newline="\n")
            rows = hot_list.worker_rows(path)
        self.assertEqual([(r["entry"], r["main"], r["all"], r["tier"]) for r in rows],
                         [(0x101b5d90, 900, 900, "lifted code, hot list (/O2)"), (0x100d6560, 450, 450, hot_list.COLD),
                          (0x101b1340, 6, 6, hot_list.COLD_EXTRA)])
        lines = hot_list.section(rows[1:2], {0x100d6560: "59"}, ROOT / "w.tsv", 0.0, "# worker additions", worker=True)
        self.assertEqual(lines[1], "# from w.tsv by scripts/lift/hot_list.py --worker --share 0: entry, n_insn, the worker's "
                                   "processor microseconds a model tick in it (own and helpers), twice")

    def test_windows_summed(self) -> None:
        # Two made-up window profiles' function rows (entry, all, helpers, share, main, helpers, source, tier, module):
        # summed by entry; the note names both files; a function in two forms is an error.
        def window(*rows: str) -> str:
            return "\n".join(["# made up", *(f"function\t{r}" for r in rows)]) + "\n"
        with tempfile.TemporaryDirectory() as tmp:
            a, b, c = (Path(tmp) / f"{n}.tsv" for n in "abc")
            a.write_text(window("10\t100\t0\t0.1\t60\t0\tbatch_f000.c\tinventory, /Od\tm",
                                "20\t50\t0\t0.1\t0\t0\tlive_hot_1.c\thot, /O2\tm"), encoding="utf-8", newline="\n")
            b.write_text(window("10\t30\t0\t0.1\t20\t0\tbatch_f000.c\tinventory, /Od\tm",
                                "30\t7\t0\t0.1\t7\t0\tbatch_f001.c\tinventory, /Od\tm"), encoding="utf-8", newline="\n")
            c.write_text(window("10\t1\t0\t0.1\t1\t0\tlive_hot_2.c\thot, /O2\tm"), encoding="utf-8", newline="\n")
            rows = hot_list.summed_rows([a, b])
            self.assertEqual(sorted((r["entry"], r["all"], r["main"]) for r in rows),
                             [(0x10, 130, 80), (0x20, 50, 0), (0x30, 7, 7)])
            with self.assertRaises(ValueError):
                hot_list.summed_rows([a, c])
        lines = hot_list.section(rows[:1], {0x10: "5"}, [ROOT / "a.tsv", ROOT / "b.tsv"], 0.0002, extra=True)
        self.assertEqual(lines[1], "# from a.tsv b.tsv by scripts/lift/hot_list.py --share 0.0002 --extra: entry, n_insn, "
                                   "the main thread's cycles, all threads' cycles in the windows, summed")

    def test_committed_list_parses_as_build_live_reads_it(self) -> None:
        lines = hot_list.HOT.read_text(encoding="ascii").splitlines()
        self.assertEqual(hot_list.listed(lines), {int(line.split()[0], 16) for line in lines
                                                  if line.strip() and not line.startswith(("#", "entry"))})
        for line in lines:
            if line.startswith("# ") and not line.startswith("# from "):
                self.assertTrue(hot_list.is_heading(line), line)


if __name__ == "__main__":
    unittest.main()
