"""Counts, over every function of the image, the instructions two raiser rules turn on (docs/m5_method_proposal.md):

  conversions   SSE conversions to an integer register from memory (cvttss2si / cvtss2si / cvttsd2si / cvtsd2si
                r32, m32/m64): they name no XMM register, and the host conversion traps when invalid-operation is
                unmasked, so raiser.is_fp has to count them for the FP guard (raised_rt.h rz_fp_masked). Also the
                functions where they are the only instructions is_fp counts.
  packed        16-byte memory operands the lifter requires aligned (ops/thunks.py: all but UNALIGNED_OK) of the
                packed forms whose live_sse.h helper checks the alignment inside (live_ops.FAST_SSE_OPS: the packed
                arithmetic and bitwise forms, shufps, pshufd), where a misaligned operand is lift_fault_gp; the raiser
                has to check alignment before them (raiser.stack_accesses).

    python scripts/lift/raise/scan_image.py [--json PATH]
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))

from capstone import x86_const as X  # noqa: E402

import raiser  # noqa: E402
from image import load_functions  # noqa: E402
from meta import decode  # noqa: E402
from ops.thunks import MEM_SIZE_FIX, UNALIGNED_OK  # noqa: E402

CONVERSIONS = frozenset(("cvttss2si", "cvtss2si", "cvttsd2si", "cvtsd2si"))
# live_ops.FAST_SSE_OPS entries lowered to a live_sse.h helper that reads its 16-byte operand with
# live_sse_r128_ps_a16 (LIVE_SSE_PS_OP, LIVE_SSE_PD_BIT, LIVE_SSE_SI_BIT, sqrtps, LIVE_SSE_SHUFPS_RM, LIVE_SSE_PSHUFD_RM)
PACKED = frozenset(("addps", "subps", "mulps", "divps", "minps", "maxps", "sqrtps", "xorps", "andps", "orps", "andnps",
                    "xorpd", "andpd", "orpd", "andnpd", "pxor", "pand", "por", "pandn", "shufps", "pshufd"))


def mem_ops(cs):
    return [o for o in cs.operands if o.type == X.X86_OP_MEM]


def scan() -> dict:
    fns = load_functions()
    conv, conv_only, packed, mnems = [], [], [], {}
    for f in fns:
        insns, _ = decode(f)
        fp = [cs for cs in insns if raiser.is_fp(cs)]
        cv = [cs for cs in fp if cs.mnemonic.split()[-1] in CONVERSIONS and mem_ops(cs)]
        if cv:
            conv.append(f"{f.addr:08x}")
            if len(cv) == len(fp):
                conv_only.append(f"{f.addr:08x}")
        pk = False
        for cs in insns:
            mnem = cs.mnemonic.split()[-1]
            if mnem in PACKED and mnem not in UNALIGNED_OK and any(MEM_SIZE_FIX.get(mnem, o.size) == 16
                                                                   for o in mem_ops(cs)):
                pk = True
                mnems[mnem] = mnems.get(mnem, 0) + 1
        if pk:
            packed.append(f"{f.addr:08x}")
    return {"functions": len(fns),
            "conversions_from_memory": {"functions": len(conv), "only_fp_instructions": len(conv_only),
                                        "only_fp_functions": conv_only},
            "packed_aligned_operands": {"functions": len(packed), "instructions": dict(sorted(mnems.items())),
                                        "first_functions": packed[:20]}}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--json", type=Path, default=None)
    args = ap.parse_args(argv)
    out = scan()
    text = json.dumps(out, indent=1) + "\n"
    if args.json:
        args.json.write_text(text, encoding="utf-8", newline="\n")
    print(text, end="")
    return 0


if __name__ == "__main__":
    sys.exit(main())
