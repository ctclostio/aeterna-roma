#!/usr/bin/env python3
"""scripts/lift/live_ops.py's linked(): the call sites of a hot form carry LIVE_CALL, LIVE_ICALL or LIVE_JMP
(port/lifted_live/live_only.h), and with those empty (port/lifted_live/fast_inc/lift_rt.h) the text is the trial
form's, so live_verify.py hot checks what the trial tier lifts. On a made-up function decoded from bytes written here
(not the image's) and, when the game image is present, on functions of the committed hot list.
"""
from __future__ import annotations

import re
import struct
import sys
import types
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "lift"))

MACRO = re.compile(r"LIVE_(?:CALL|ICALL|JMP)\([^)]*\) ")
BASE = 0x10000000


def rel(at: int, size: int, target: int) -> bytes:
    return struct.pack("<i", target - (at + size))


def made_up() -> bytes:
    """call outside; call [eax+8]; call inside; call an inline leaf; jmp outside; ret; call outside; call ecx last."""
    leaf = 0x1011FE30  # live_ops.INLINE_LEAFS
    code = b""
    code += b"\xe8" + rel(BASE + len(code), 5, 0x10001000)   # 10000000 call 10001000
    code += b"\xff\x50\x08"                                  # 10000005 call [eax+8]
    code += b"\xe8" + rel(BASE + len(code), 5, BASE + 0x17)  # 10000008 call 10000017 (the ret below)
    code += b"\xe8" + rel(BASE + len(code), 5, leaf)         # 1000000d call 1011fe30
    code += b"\xe9" + rel(BASE + len(code), 5, 0x10002000)   # 10000012 jmp 10002000
    code += b"\xc3"                                          # 10000017 ret
    code += b"\xe8" + rel(BASE + len(code), 5, 0x10003000)   # 10000018 call 10003000
    code += b"\xff\xd1"                                      # 1000001d call ecx (its return address is not here)
    return code


class LinkedTextTests(unittest.TestCase):
    def setUp(self):
        try:
            import capstone
            import lifter
            import live_ops
            import ops
        except ImportError as error:  # the lifter's packages (capstone) are not installed
            self.skipTest(f"the lifter does not import: {error}")
        self.lifter, self.live_ops, self.ops = lifter, live_ops, ops
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
        md.detail = True
        self.md = md
        self.meta = self.made_meta(made_up())

    def made_meta(self, code: bytes):
        return types.SimpleNamespace(insns=list(self.md.disasm(code, BASE)), fn=types.SimpleNamespace(addr=BASE),
                                     features=0, stubs={}, undecoded=0)

    def lift(self, *contexts, meta=None) -> str:
        import contextlib
        with contextlib.ExitStack() as stack:
            for ctx in contexts:
                stack.enter_context(ctx)
            return self.lifter.lift_function(meta or self.meta).code

    def line(self, code: str, addr: int) -> str:
        return next(line for line in code.splitlines() if line.startswith(f"L_{addr:08x}:"))

    def test_sites(self) -> None:
        code = self.lift(self.live_ops.linked(BASE))
        self.assertIn("lift_push32(c, 0x10000005u); { c->eip = 0x10001000u; "
                      "LIVE_CALL(0x10001000u, 0x10000005u, L_10000005) goto leave; }", self.line(code, 0x10000000))
        self.assertIn("lift_push32(c, 0x10000008u); c->eip = t; LIVE_ICALL(0x10000008u, L_10000008) goto dispatch;",
                      self.line(code, 0x10000005))
        self.assertNotIn("LIVE_", self.line(code, 0x10000008), "a call inside the function stays a goto")
        self.assertIn("goto L_10000017;", self.line(code, 0x10000008))
        self.assertNotIn("LIVE_", self.line(code, 0x1000000d), "a call to an inline leaf is left to atomic()")
        self.assertIn("{ c->eip = 0x10002000u; LIVE_JMP(0x10002000u) goto leave; }", self.line(code, 0x10000012))
        self.assertIn("LIVE_CALL(0x10003000u, 0x1000001du, L_1000001d) goto leave; }", self.line(code, 0x10000018))
        self.assertNotIn("LIVE_", self.line(code, 0x1000001d), "an indirect call whose return address is not here")
        last = self.lift(self.live_ops.linked(BASE), meta=self.made_meta(b"\xe8" + rel(BASE, 5, 0x10003000)))
        self.assertIn("lift_push32(c, 0x10000005u); { c->eip = 0x10003000u; LIVE_JMP(0x10003000u) goto leave; }",
                      self.line(last, BASE), "a call whose return address is not an instruction here cannot go on there")

    def test_empty_macros_give_the_trial_form(self) -> None:
        plain = self.lift()
        linked = self.lift(self.live_ops.linked(BASE))
        self.assertNotEqual(plain, linked)
        self.assertEqual(MACRO.sub("", linked), plain)
        with_atomic = self.lift(self.live_ops.atomic(), self.live_ops.linked(BASE))
        self.assertEqual(MACRO.sub("", with_atomic), self.lift(self.live_ops.atomic()))
        self.assertNotIn("LIVE_", self.line(with_atomic, 0x1000000d), "the leaf is inlined, not linked")
        self.assertNotIn("0x1011fe30u", self.line(with_atomic, 0x1000000d), "the leaf is inlined, not linked")

    def test_native_fallbacks_and_the_registry(self) -> None:
        before = dict(self.ops.REGISTRY)
        self.assertEqual(self.lift(self.live_ops.linked(min(self.live_ops.NATIVE))), self.lift(), "a stand-in's fallback")
        self.assertTrue(self.live_ops.NATIVE_LINKED <= self.live_ops.NATIVE_RETURNS)
        for entry in sorted(self.live_ops.NATIVE_LINKED):
            self.assertEqual(self.lift(self.live_ops.linked(entry)), self.lift(self.live_ops.linked(BASE)),
                             f"{entry:08x}: a fallback of NATIVE_LINKED is linked as a hot form is")
        self.lift(self.live_ops.linked(BASE))
        self.assertEqual(self.ops.REGISTRY, before, "linked() puts the handlers back")

    def test_native_fallback_calls_the_inline_leaves(self) -> None:
        """atomic(entry): a stand-in's fallback calls each inline leaf as the trial form does, so that its live form
        (atomic, linked) is the checked form (linked) when it holds no LOCK-prefixed instruction or XCHG with memory."""
        from unittest import mock
        before = dict(self.ops.REGISTRY)
        inlined = self.lift(self.live_ops.atomic(BASE))
        self.assertNotIn("0x1011fe30u", self.line(inlined, 0x1000000d), "not a stand-in: the leaf is inlined")
        with mock.patch.object(self.live_ops, "NATIVE", frozenset({BASE})):
            live = self.lift(self.live_ops.atomic(BASE), self.live_ops.linked(BASE))
            checked = self.lift(self.live_ops.linked(BASE))
        self.assertEqual(live, checked, "a stand-in's fallback: the live form is the checked form")
        self.assertEqual(live, self.lift(), "and the trial form")
        self.assertIn("lift_push32(c, 0x10000012u);", self.line(live, 0x1000000d), "the leaf is called")
        self.assertEqual(self.lift(self.live_ops.atomic(BASE)), inlined, "NATIVE as written again")
        self.assertEqual(self.ops.REGISTRY, before, "atomic() puts the handlers back")

    def test_hot_list_functions(self) -> None:
        from image import IMAGE_PATH, function_index
        if not IMAGE_PATH.exists():
            self.skipTest(f"no game image at {IMAGE_PATH}")
        import build_live
        from meta import build_meta
        index = function_index()
        hot = sorted(a for a in build_live.load_hot() if a in index and a not in self.live_ops.NATIVE)[::25]
        sites = 0
        for addr in hot:
            meta = build_meta(index[addr])
            plain = self.lifter.lift_function(meta).code
            with self.live_ops.linked(addr):
                linked = self.lifter.lift_function(meta).code
            sites += len(MACRO.findall(linked))
            self.assertEqual(MACRO.sub("", linked), plain, f"{addr:08x}")
        self.assertGreater(sites, 0)


if __name__ == "__main__":
    unittest.main()
