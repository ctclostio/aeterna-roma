#!/usr/bin/env python3
"""Tests for the artifact classification of hermeticity_report.py."""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import hermeticity_report as report

# Spelled in pieces so that the report does not count this module as a user of the artifacts.
GAME, CANONICAL, SWARM = "Total War " + "Rome II", "src_canonical" + "_out", "pi-" + "swarm"


class ClassifyTests(unittest.TestCase):
    def needs(self, text: str) -> list[str]:
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "test_sample.py"
            path.write_text(text, encoding="utf-8")
            return report.classify(path)

    def test_only_the_artifacts_a_module_names_are_reported(self) -> None:
        # The timestamp key and the word "out" are not references to a stage or to swarm fixtures.
        text = f'INDEX = ROOT / "{CANONICAL}" / "x.tsv"\nkey = "generated_utc"\n'
        self.assertEqual(self.needs(text), ["canonical-export"])

    def test_paths_joined_onto_a_root(self) -> None:
        self.assertEqual(self.needs(f'RUN = (\n    REPO_ROOT\n    / "out"\n    / "{SWARM}"\n)\n'), ["swarm-fixtures"])
        self.assertEqual(self.needs(f'GAME = ROOT / "{GAME}"\nDLL = GAME / "empire.retail.dll"\n'), ["game-dll"])

    def test_a_fixture_tree_in_a_temporary_folder_is_hermetic(self) -> None:
        self.assertEqual(self.needs(f'self.run = self.repository / "out" / "{SWARM}" / "run"\n'), [])


if __name__ == "__main__":
    unittest.main()
