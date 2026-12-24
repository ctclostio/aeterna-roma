#!/usr/bin/env python3
"""Tests for pe_info.py on small synthetic images."""
from __future__ import annotations

import contextlib
import io
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parent
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import pe_info

RVA, RAW = 0x1000, 0x200


def image(*, plus: bool, exports: int = 0, imports: int = 0, body: bytes) -> bytes:
    """A PE with one section at RVA holding `body`; `exports`/`imports` are directory RVAs."""
    directories = 112 if plus else 96
    optional = bytearray(directories + 16 * 8)
    struct.pack_into("<H", optional, 0, 0x20B if plus else 0x10B)
    if plus:
        struct.pack_into("<Q", optional, 24, 0x10000000)
    else:
        struct.pack_into("<I", optional, 28, 0x10000000)
    struct.pack_into("<I", optional, directories - 4, 16)
    struct.pack_into("<I", optional, directories, exports)
    struct.pack_into("<I", optional, directories + 8, imports)
    head = bytearray(b"MZ" + bytes(0x3A) + struct.pack("<I", 0x40) + b"PE\0\0")
    head += struct.pack("<HHIIIHH", 0x8664 if plus else 0x14C, 1, 0, 0, 0, len(optional), 0) + optional
    head += b".rdata\0\0" + struct.pack("<IIII", len(body), RVA, len(body), RAW) + bytes(16)
    return bytes(head.ljust(RAW, b"\0")) + body


class PeInfoTests(unittest.TestCase):
    def run_on(self, data: bytes) -> Path:
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        binary = Path(folder.name) / "sample.dll"
        binary.write_bytes(data)
        with mock.patch.object(sys, "argv", ["pe_info.py", str(binary), "--out", folder.name]):
            with contextlib.redirect_stdout(io.StringIO()):
                pe_info.main()
        return Path(folder.name)

    def test_every_name_of_a_shared_export_address_is_written(self) -> None:
        strings = b"a.dll\0one\0two\0"
        at = RVA + 0x80
        body = struct.pack("<IIHHIIIIIII", 0, 0, 0, 0, at, 1, 2, 2, RVA + 40, RVA + 48, RVA + 56)
        body += struct.pack("<II", 0x5000, 0x5000) + struct.pack("<II", at + 6, at + 10) + struct.pack("<HH", 0, 1)
        out = self.run_on(image(plus=False, exports=RVA, body=body.ljust(0x80, b"\0") + strings))
        self.assertEqual((out / "sample_exports.txt").read_text().splitlines(), ["0x10005000\tone", "0x10005000\ttwo"])

    def test_imports_of_pe32_and_pe32_plus(self) -> None:
        for plus in (False, True):
            with self.subTest(plus=plus):
                entry, by_ordinal = ("<Q", 1 << 63) if plus else ("<I", 1 << 31)
                names = b"k.dll\0" + b"\0\0First\0" + b"\0\0Second\0"
                at = RVA + 0x80
                body = struct.pack("<IIIII", RVA + 40, 0, 0, at, RVA + 40).ljust(40, b"\0")
                for thunk in (at + 6, at + 14, by_ordinal | 7, 0):
                    body += struct.pack(entry, thunk)
                out = self.run_on(image(plus=plus, imports=RVA, body=body.ljust(0x80, b"\0") + names))
                self.assertEqual(json.loads((out / "sample_imports.json").read_text()),
                                 {"k.dll": ["First", "Second", "ord_7"]})


if __name__ == "__main__":
    unittest.main()
