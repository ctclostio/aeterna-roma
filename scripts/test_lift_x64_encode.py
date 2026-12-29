#!/usr/bin/env python3
"""The register rewriting of the x64 translator's encoder (scripts/lift/x64/encode.py): ESP is host R15D, in every
register field that names a general register."""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "lift" / "x64"))
import encode  # noqa: E402


class GeneralRegisterFields(unittest.TestCase):
    def test_esp_operands_become_r15d(self) -> None:
        for guest, host, what in (("0fbde0", "440fbdf8", "bsr esp, eax"), ("f30fb8e0", "f3440fb8f8", "popcnt esp, eax"),
                                  ("f30fb8c4", "f3410fb8c7", "popcnt eax, esp")):
            self.assertEqual(encode.translate(bytes.fromhex(guest), 0x10001000, False).code.hex(), host, what)


if __name__ == "__main__":
    unittest.main()
