"""Tests of the M5 raising prototype (scripts/lift/raise/): the raiser's reading of lifted statements, its flag
liveness, the contract scan's reading of instructions, and the mutations check_raised.py puts in. The tests that lift
a real function need the game image and are skipped without it."""
import contextlib
import io
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "lift"))
sys.path.insert(0, str(ROOT / "scripts" / "lift" / "raise"))

try:
    import capstone  # noqa: E402
except ImportError:  # the CI Python jobs install no packages; the decoding tests need capstone
    capstone = None
NEEDS_CAPSTONE = unittest.skipIf(capstone is None, "capstone is not installed")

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


@NEEDS_CAPSTONE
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


@NEEDS_CAPSTONE
class FloatingPoint(unittest.TestCase):
    def test_what_counts_as_floating_point(self):
        self.assertTrue(raiser.is_fp(decode(bytes.fromhex("d9442404"))))  # fld dword [esp+4]
        self.assertTrue(raiser.is_fp(decode(bytes.fromhex("f30f58c1"))))  # addss xmm0, xmm1
        self.assertTrue(raiser.is_fp(decode(bytes.fromhex("0fae542404"))))  # ldmxcsr [esp+4]
        self.assertFalse(raiser.is_fp(decode(bytes.fromhex("8b442404"))))  # mov eax, [esp+4]
        self.assertFalse(raiser.is_fp(decode(bytes.fromhex("85c0"))))  # test eax, eax

    def test_conversions_from_memory_name_no_xmm_register(self):
        # cvt*2si r32, m32/m64: no XMM operand, but the host conversion traps when invalid-operation is unmasked
        for code in ("f30f2c442404", "f30f2d442404", "f20f2c442404", "f20f2d442404"):
            cs = decode(bytes.fromhex(code))
            self.assertNotRegex(cs.op_str, r"xmm", code)
            self.assertTrue(raiser.is_fp(cs), f"{cs.mnemonic} {cs.op_str}")

    def test_a_lifted_statement_on_the_host_fp_unit_counts(self):
        mov = decode(bytes.fromhex("8b442404"))
        self.assertTrue(raiser.is_fp(mov, "LIFT_TX(lx_d9e8c3)(0);"))
        self.assertTrue(raiser.is_fp(mov, "c->r[0] = live_sse_cvttss2si_rm(c, c->r[4] + 0x4u);"))
        self.assertFalse(raiser.is_fp(mov, "c->r[0] = lift_r32(c, c->r[4] + 0x4u);"))


@NEEDS_CAPSTONE
class Alignment(unittest.TestCase):
    """16-byte operands follow the lifter's rule (ops/thunks.py UNALIGNED_OK): live_sse.h's packed forms check
    the alignment inside the helper, so the raised check has to come first."""

    def accesses(self, code: str):
        import ops  # noqa: PLC0415
        return raiser.stack_accesses(ops.Ins(decode(bytes.fromhex(code))), lambda o: "a")

    def test_packed_operands_must_be_aligned(self):
        self.assertEqual(self.accesses("0f5800"), [("a", 16, True)])  # addps xmm0, [eax]: live_sse_addps_rm
        self.assertEqual(self.accesses("0f2800"), [("a", 16, True)])  # movaps xmm0, [eax]

    def test_unaligned_forms_and_size_fixes(self):
        self.assertEqual(self.accesses("0f1000"), [("a", 16, False)])  # movups xmm0, [eax]
        self.assertEqual(self.accesses("660f2f00"), [("a", 8, False)])  # comisd xmm0, [eax]: 8 bytes (MEM_SIZE_FIX)


@NEEDS_CAPSTONE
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


@NEEDS_CAPSTONE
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
        guarded = self.CODE.replace("{\n", "{\n    if (!rz_fp_masked()) RZ_FALLBACK(); /* lifted */\n", 1)
        out = check_raised.mutate(guarded, "fpguard")
        self.assertEqual(out, self.CODE)
        self.assertIsNone(check_raised.mutate(self.CODE, "fpguard"))
        self.assertIsNone(check_raised.mutate("void raised_1(lift_ctx *c) {\n}\n", "cond"))


@NEEDS_CAPSTONE
class HarnessResults(unittest.TestCase):
    """What check_raised.py makes of harness.c's output and exit code."""
    RANDOM = "RESULT random {e} compared=5 mismatches=0\n"

    def setUp(self):
        import check_raised  # noqa: PLC0415
        self.cr = check_raised
        self.entry = min(check_raised.NATIVE)
        self.random = self.RANDOM.format(e=f"{self.entry:08x}")
        self.assertIsNotNone(check_raised.RESULT.match(self.random))

    def functional(self, code: int, text: str) -> tuple[dict, list]:
        r = SimpleNamespace(entry=self.entry, stats={"instructions": 1, "handed_back": 0}, lifted_lines=1)
        out = lambda exe, mode, *rest: (0, self.random, 1.0) if mode == "random" else (code, text, 1.0)  # noqa: E731
        with mock.patch.multiple(self.cr, run=out, case_files=lambda: [Path("a.bin")]), contextlib.redirect_stdout(io.StringIO()):
            report, failed = self.cr.functional(Path("x.exe"), [r], SimpleNamespace(cases=5, seed="1"))
        return report[f"{self.entry:08x}"], failed

    def test_recorded_calls_that_end_before_their_result_fail(self):
        for code, text in ((5, "HANG 12\n"), (0xC0000005, ""), (124, "TIMEOUT after 900 s")):
            row, failed = self.functional(code, text)
            self.assertEqual(failed, [f"{self.entry:08x}"], text)
            self.assertEqual([(x["file"], x["exit"], x["output"]) for x in row["recorded"]], [("a.bin", code, text.splitlines())])

    def test_recorded_calls_of_other_functions_do_not(self):
        for code, text in ((2, "not a cases file\n"), (0, f"RESULT recorded {self.entry:08x} cases=0 mismatches=0\n")):
            row, failed = self.functional(code, text)
            self.assertEqual((failed, row["recorded"]), ([], "no cases file holds a call of this function"))

    def test_a_harness_that_could_not_run_finds_no_mutation(self):
        r = SimpleNamespace(entry=self.entry)
        for code, found in ((2, False), (0, False), (1, True), (5, True), (0xC0000005, True)):
            with tempfile.TemporaryDirectory() as d, contextlib.redirect_stdout(io.StringIO()), \
                    mock.patch.multiple(self.cr, build=lambda *a: (Path("x.exe"), [r], {self.entry: True}), run=lambda *a: (code, "", 1.0)):
                got = self.cr.main([f"{self.entry:08x}", "--mutate", "cond", "--json", f"{d}/r.json"])
                report = json.loads(Path(d, "r.json").read_text(encoding="utf-8"))
            self.assertEqual((got, report["functions"][f"{self.entry:08x}"]["found"]), (int(not found), found), code)

    def test_a_result_that_is_no_number(self):
        for nan in ("-nan(ind)", "nan", "inf"):
            self.assertEqual(self.cr.parse(f"RESULT bench {self.entry:08x} used=0 cycles={nan} ns=1.5\n"),
                             {"bench": {"used": 0, "cycles": None, "ns": 1.5}})


@NEEDS_CAPSTONE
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

    def test_a_conversion_from_memory_alone_is_guarded(self):
        # 0x10540bf0: mov eax, [ecx+4]; cvttss2si eax, [eax+0x4c]; ret (one of 35 functions whose only FP
        # instruction is such a conversion)
        r = raiser.raise_function(0x10540bf0)
        self.assertIn("cvttss2si", " ".join(x.text for x in r.insns))
        self.assertTrue(r.stats["fp_guard"])
        self.assertIn("if (!rz_fp_masked()) RZ_FALLBACK();", r.code)


if __name__ == "__main__":
    unittest.main()
