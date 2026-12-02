"""Tests of the M5 raising prototype (scripts/lift/raise/): the raiser's reading of lifted statements, its flag
liveness, the contract scan's reading of instructions, and the mutations check_raised.py puts in. The tests that lift
a real function need the game image and are skipped without it."""
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "lift"))
sys.path.insert(0, str(ROOT / "scripts" / "lift" / "raise"))

import capstone  # noqa: E402

import raiser  # noqa: E402
from image import IMAGE_PATH  # noqa: E402

ALL = raiser.ALL


def decode(code: bytes, addr: int = 0x10001000):
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = True
    return next(md.disasm(code, addr))


class FlagEffects(unittest.TestCase):
    def test_conditions_read_their_flags(self):
        self.assertEqual(raiser.flag_effects("if (LIFT_CC_BE) goto L_10001000;")[0], {"cf", "zf"})
        self.assertEqual(raiser.flag_effects("if (LIFT_CC_L) goto L_10001000;")[0], {"sf", "of"})

    def test_writers(self):
        self.assertEqual(raiser.flag_effects("(void)lift_sub32(c, c->r[0], 0x1u);")[1], ALL)
        self.assertEqual(raiser.flag_effects("c->r[0] = lift_inc32(c, c->r[0]);")[1], ALL - {"cf"})
        self.assertEqual(raiser.flag_effects("c->r[0] = lift_adc32(c, c->r[0], 0x1u);")[0], {"cf"})

    def test_shift_by_a_register_may_leave_the_flags(self):
        self.assertEqual(raiser.flag_effects("c->r[0] = lift_shl32(c, c->r[0], 0x4u);")[1], ALL)
        self.assertEqual(raiser.flag_effects("c->r[0] = lift_shl32(c, c->r[0], 0x20u);")[1], frozenset())
        self.assertEqual(raiser.flag_effects("c->r[0] = lift_shl32(c, c->r[0], LIFT_R8L(1));")[1], frozenset())

    def test_direct_flag_stores_and_reads(self):
        reads, kills = raiser.flag_effects("c->cf = 0u; c->r[0] = c->zf;")
        self.assertEqual(kills, {"cf"})
        self.assertEqual(reads, {"zf"})


class Liveness(unittest.TestCase):
    def insn(self, addr, reads, kills, succ):
        x = raiser.Insn(addr, 0, "")
        x.reads, x.kills, x.succ = frozenset(reads), frozenset(kills), succ
        return x

    def test_a_flag_killed_before_every_exit_is_dead(self):
        # 1: cmp (kills all) -> 2: jcc reads zf -> 3: sub (kills all) -> leaves
        a = self.insn(1, (), ALL, [2])
        b = self.insn(2, {"zf"}, (), [3, None])
        c = self.insn(3, (), ALL, [None])
        raiser.liveness([a, b, c])
        self.assertEqual(c.live_in, frozenset())
        self.assertEqual(b.live_in, ALL)  # the jcc's other way leaves the function: every flag counts
        self.assertEqual(a.live_in, frozenset())

    def test_a_loop_reaches_a_fixed_point(self):
        a = self.insn(1, {"cf"}, ALL - {"cf"}, [2])
        b = self.insn(2, (), (), [1, 3])
        c = self.insn(3, (), ALL, [None])
        raiser.liveness([a, b, c])
        self.assertEqual(a.live_in, {"cf"})
        self.assertEqual(b.live_in, {"cf"})


class Successors(unittest.TestCase):
    def test_branches_calls_and_returns(self):
        import ops  # noqa: PLC0415
        jne = decode(bytes.fromhex("7502"), 0x10001000)  # jne 0x10001004
        starts = {0x10001000, 0x10001002, 0x10001004}
        self.assertEqual(raiser.successors(jne, ops.Ins(jne), starts), [0x10001004, 0x10001002])
        call = decode(bytes.fromhex("e8fb0f0000"), 0x10001000)
        self.assertEqual(raiser.successors(call, ops.Ins(call), starts), [None])
        ret = decode(bytes.fromhex("c3"))
        self.assertEqual(raiser.successors(ret, ops.Ins(ret), starts), [None])


class FloatingPoint(unittest.TestCase):
    def test_what_counts_as_floating_point(self):
        self.assertTrue(raiser.is_fp(decode(bytes.fromhex("d9442404"))))  # fld dword [esp+4]
        self.assertTrue(raiser.is_fp(decode(bytes.fromhex("f30f58c1"))))  # addss xmm0, xmm1
        self.assertTrue(raiser.is_fp(decode(bytes.fromhex("0fae542404"))))  # ldmxcsr [esp+4]
        self.assertFalse(raiser.is_fp(decode(bytes.fromhex("8b442404"))))  # mov eax, [esp+4]
        self.assertFalse(raiser.is_fp(decode(bytes.fromhex("85c0"))))  # test eax, eax


class Contract(unittest.TestCase):
    def test_instruction_effects(self):
        import contract  # noqa: PLC0415
        reads, writes = contract.effects(decode(bytes.fromhex("33c9")))  # xor ecx, ecx
        self.assertNotIn("ecx", reads)
        self.assertIn("ecx", writes)
        self.assertTrue({"cf", "zf", "sf", "of", "pf"} <= writes)
        reads, writes = contract.effects(decode(bytes.fromhex("b101")))  # mov cl, 1: a part of ECX
        self.assertNotIn("ecx", writes)
        reads, _ = contract.effects(decode(bytes.fromhex("7502")))  # jne
        self.assertEqual(reads, {"zf"})
        reads, _ = contract.effects(decode(bytes.fromhex("8b01")))  # mov eax, [ecx]
        self.assertEqual(reads, {"ecx"})


class Mutations(unittest.TestCase):
    CODE = ("void raised_10001000(lift_ctx *c) {\n"
            "    if (!(RZ_OK(eax + 0x8u, 4u))) { RZ_SPILL_R(); c->eip = 0x10001000u; RZ_FALLBACK(); }\n"
            "    ecx = rz_ld32(eax + 0x8u);\n"
            "    (void)rz_sub32(&fl, ecx, 0x1u);\n"
            "    if (RZ_CC_BE) goto L_10001010;\n"
            "    rz_st32(esp, ecx);\n"
            "}\n")

    def test_each_kind_changes_one_place(self):
        import check_raised  # noqa: PLC0415
        expect = {"cond": "if (RZ_CC_A) goto", "flags": "(void)rz_add32(&fl, ", "disp": "rz_ld32(eax + 0xcu)",
                  "store": "(void)(esp, ecx);"}
        for kind, text in expect.items():
            out = check_raised.mutate(self.CODE, kind)
            self.assertIn(text, out, kind)
            self.assertEqual(len(out.splitlines()), len(self.CODE.splitlines()), kind)
        out = check_raised.mutate(self.CODE, "nocheck")
        self.assertNotIn("RZ_OK", out)
        self.assertIsNone(check_raised.mutate("void raised_1(lift_ctx *c) {\n}\n", "cond"))


@unittest.skipUnless(IMAGE_PATH.exists(), "no game image in this checkout")
class RaiseARealFunction(unittest.TestCase):
    def test_start_up_leaf(self):
        r = raiser.raise_function(0x100f28a0)
        self.assertEqual(r.stats["handed_back"], 0)
        self.assertNotIn("LIFT_I(", r.code)
        self.assertIsNone(re.search(r"c->r\[\d\]", r.code.split("RZ_LOAD();", 1)[1]))
        # every instruction that touches memory is checked first
        self.assertEqual(r.stats["checked_instructions"], sum(bool(x.accesses) for x in r.insns))
        for x in r.insns:
            if re.search(r"\brz_(ld|st)|rz_(push|pop)32", x.raised or ""):
                self.assertTrue(x.accesses, f"{x.addr:08x} {x.text}")
        self.assertFalse(r.stats["fp_guard"])

    def test_float_function_is_guarded(self):
        r = raiser.raise_function(0x1018ce70)
        self.assertTrue(r.stats["fp_guard"])
        self.assertIn("if (!rz_fp_masked()) RZ_FALLBACK();", r.code)
        self.assertEqual(r.stats["resume_points"], 3)  # its three calls


if __name__ == "__main__":
    unittest.main()
