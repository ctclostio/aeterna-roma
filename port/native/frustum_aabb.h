/*
 * frustum_aabb.h - native C for 0x11456d10 (frustum_classify_aabb in the image's function index): an axis-aligned box
 * classified against six planes. Creative Assembly engine code (work/module_map: render, engine, rule R18). thiscall,
 * one stack argument (work/binary_contracts row 25551: ECX the receiver, 4 bytes popped, an int result, the four
 * `ret 4` at 0x11456df0, 0x11456dff, 0x11456f08 and 0x11456f15); a leaf (no call). Its one direct caller is
 * 0x1138fce0 (render_cull_aabb_vs_view_frustums_1138fce0, the call at 0x1138fda3), which branches on 0, 1 and 2.
 *
 * What the bytes show (each line of the core below cites the instruction it follows):
 *   ECX     six planes {a, b, c, d} (floats), plane j at ECX + 0x10 * j (0x11456d6b add ecx, 8; then [r-8], [r-4],
 *           [r], [r+4] with r = ECX + 8 + 0x10 * j)
 *   arg     the box: its low corner {x, y, z} at +0, its high corner at +0xc (floats); EDX = arg + 0xc from 0x11456d1c
 *   sphere  (0x11456d17..0x11456d97) centre c = (low + high) * [0x1173e2c4] per axis (addss, mulss); e = high - low
 *           (subss); radius = sqrtss(((ey*ey + ex*ex) + ez*ez) * [0x1173e2c0]). The image holds 0.5f and 0.25f there.
 *   pass 1  (0x11456da0..0x11456de2) for j = 0..5: s = ((a*cx + b*cy) + c*cz) + d (mulss, addss in that order);
 *           radius > s (comiss xmm2, xmm1; jbe) and -radius >= s (xorps with [0x117453c0], the image's sign bit;
 *           comiss; jae 0x11456df3) returns 1 at once; radius > s alone sets EDI = 2. EDI is 0 after six planes:
 *           returns 0 (0x11456de9 mov eax, edi). EDI is 2: pass 2.
 *   pass 2  (0x11456e02..0x11456eef) for j = 0..5: per axis the plane's component k >= 0 (comiss with 0; jb, and
 *           0x11456e40 cmovb on the flags of the first) takes p = high and n = low, else (k < 0 or unordered) p = low
 *           and n = high; P = ((p.x*a + b*p.y) + c*p.z) + d and 0 > P (comiss xmm3, xmm2; ja 0x11456f0b) returns 1
 *           at once; N = ((a*n.x + b*n.y) + n.z*c) + d and 0 > N sets the byte [esp+0x14] to 1 (cmova from the 1 at
 *           [esp+8]; the dword the byte is read from goes through movzx, so the stack's other bytes play no part).
 *           After six planes EAX = 2 when the byte is set, else 0 (0x11456efc cmp; cmovne), and ECX = 2.
 *   leaves  EDX = arg + 0xc on every path; ECX = ECX + 8 after pass 1, ECX + 8 + 0x10 * j at pass 2's return 1 at
 *           plane j, 2 at its end; EBX and EBP untouched, ESI and EDI popped; the flags of `add esp, 0x10` (ESP
 *           = E - 0x10, E = ESP at entry). XMM0-4, XMM6 and XMM7 are written on every path, XMM5 only in pass 2. Every
 *           register written is loaded by movss or xorps-zeroed before the scalar operations, so lanes 1-3 of each are
 *           zero; the core runs the same instructions on the same lanes, so they are zero there too.
 *
 * The frame, E = ESP at entry: E-0x18 and E-0x14 the saved EDI and ESI; E-0x10 the 1 cmova reads; E-0xc n.x, E-8
 * p.z and E-4 the flag byte (pass 2); E the return address; E+4 the argument, which pass 2 overwrites with p.y
 * (0x11456e52 / 0x11456e64 movss [esp+0x1c]) after it has loaded ESI from it. ESP after `ret 4` is E + 8, so all of
 * the frame is below the final ESP and the stand-in does not write it (live_native.c); the function writes no other
 * guest byte.
 *
 * The core runs every SSE operation of the original as the same instruction on the same operands in the same order
 * and paths (comiss included: it raises IE and DE), so EAX, the XMM registers and the MXCSR's sticky flags are the
 * original's. Before any of them it declines (0) a state whose MXCSR is not 0x1f80 (sticky flags aside), whose frame
 * [E - 0x18, E + 8), box, planes (all six, though pass 1 can return before it reads the last) or the image's three
 * constants are not mapped or cross 4 GiB, or whose box, planes or constants lie over the frame (the original writes
 * the frame between its reads of them). Then each value it reads is the one the original reads, and nothing
 * guest-visible has happened when it declines.
 */
#ifndef ROME2_NATIVE_FRUSTUM_AABB_H
#define ROME2_NATIVE_FRUSTUM_AABB_H

#include <emmintrin.h>

#include "native_guest.h"

#define NATIVE_AABB_ENTRY 0x11456d10u
#define NATIVE_AABB_SIGN 0x117453c0u    /* 0x11456d51 movss xmm4, [0x117453c0]: 0x80000000 in the image */
#define NATIVE_AABB_QUARTER 0x1173e2c0u /* 0x11456d8b mulss xmm1, [0x1173e2c0]: 0.25f in the image */
#define NATIVE_AABB_HALF 0x1173e2c4u    /* 0x11456d7b movss xmm0, [0x1173e2c4]: 0.5f in the image */
#define NATIVE_AABB_BELOW 0x18u         /* the frame starts at E - 0x18 (sub esp, 0x10; push esi; push edi) */
#define NATIVE_AABB_FRAME 0x20u         /* [E - 0x18, E + 8): the frame, the return address and the argument */
#define NATIVE_AABB_BOX 0x18u           /* the box: two corners of three floats */
#define NATIVE_AABB_PLANES 0x60u        /* six planes of 0x10 bytes from ECX */

typedef struct native_aabb_out {
    uint32_t eax, ecx, edx; /* at the ret; EBX and EBP are the entry's, ESI and EDI the entry's (popped) */
    uint32_t xmm_set;       /* bit k: XMMk holds xmm[k] at the ret; the others keep the entry's (XMM5 after pass 1) */
    uint8_t xmm[8][16];
    uint32_t exit; /* which ret (for the harnesses' counts): 0 pass 1's end, EAX 0 (0x11456df0); 1 pass 1's return 1
                      (0x11456dff); 2 pass 2's return 1 (0x11456f15); 3 pass 2's end, EAX 0 or 2 (0x11456f08) */
    uint32_t planes; /* planes tested, both passes */
} native_aabb_out;

static __inline __m128 native_aabb_ld(uint32_t addr) { /* movss xmm, dword [addr] */
    return _mm_load_ss((const float *)NATIVE_GP(addr));
}

/* [addr, addr + len) may be read: mapped, not past 4 GiB, and not over the frame [lo, lo + NATIVE_AABB_FRAME). */
static __inline int native_aabb_ok(uint8_t *const *pt, uint32_t addr, uint32_t len, uint32_t lo) {
    return native_mapped(pt, addr, len) && !native_overlap(addr, len, lo, NATIVE_AABB_FRAME);
}

static __inline void native_aabb_xmm(native_aabb_out *o, __m128 x0, __m128 x1, __m128 x2, __m128 x3, __m128 x4,
                                     __m128 x5, __m128 x6, __m128 x7) {
    _mm_storeu_ps((float *)o->xmm[0], x0);
    _mm_storeu_ps((float *)o->xmm[1], x1);
    _mm_storeu_ps((float *)o->xmm[2], x2);
    _mm_storeu_ps((float *)o->xmm[3], x3);
    _mm_storeu_ps((float *)o->xmm[4], x4);
    _mm_storeu_ps((float *)o->xmm[5], x5);
    _mm_storeu_ps((float *)o->xmm[6], x6);
    _mm_storeu_ps((float *)o->xmm[7], x7);
}

/* self = ECX, esp0 = ESP at entry. 1: done, *o holds what the function leaves (the includer sets the flags of
 * `add esp, 0x10` with ESP = esp0 - 0x10 and returns to [esp0] with ESP = esp0 + 8). 0: declined before any
 * operation; the lifted function has to run from the entry. pt as native_mapped. */
static int native_aabb_run(uint8_t *const *pt, uint32_t self, uint32_t esp0, native_aabb_out *o) {
    const uint32_t lo = esp0 - NATIVE_AABB_BELOW;
    uint32_t box, high, q, j, cross = 0u, flag = 0u;
    __m128 x0, x1, x2, x3, x4, x5, x6, x7, nx, py, pz;
    int ge;

    if ((_mm_getcsr() & ~0x3fu) != 0x1f80u || !native_mapped(pt, lo, NATIVE_AABB_FRAME)) {
        return 0;
    }
    box = native_rd32(esp0 + 4u); /* 0x11456d10 mov eax, [esp+4] */
    if (!native_aabb_ok(pt, box, NATIVE_AABB_BOX, lo) || !native_aabb_ok(pt, self, NATIVE_AABB_PLANES, lo) ||
        !native_aabb_ok(pt, NATIVE_AABB_SIGN, 4u, lo) || !native_aabb_ok(pt, NATIVE_AABB_QUARTER, 4u, lo) ||
        !native_aabb_ok(pt, NATIVE_AABB_HALF, 4u, lo)) {
        return 0;
    }
    high = box + 0xcu;                                         /* 0x11456d1c lea edx, [eax+0xc] */
    o->edx = high;
    o->planes = 0u;

    /* the sphere */
    x2 = native_aabb_ld(box + 0xcu);                           /* 0x11456d17 movss xmm2, [eax+0xc] */
    x1 = native_aabb_ld(high + 4u);                            /* 0x11456d1f movss xmm1, [edx+4] */
    x0 = native_aabb_ld(high + 8u);                            /* 0x11456d24 movss xmm0, [edx+8] */
    x7 = native_aabb_ld(box + 4u);                             /* 0x11456d29 movss xmm7, [eax+4] */
    x2 = _mm_sub_ss(x2, native_aabb_ld(box));                  /* 0x11456d2e subss xmm2, [eax] */
    x6 = native_aabb_ld(box + 8u);                             /* 0x11456d32 movss xmm6, [eax+8] */
    x1 = _mm_sub_ss(x1, x7);                                   /* 0x11456d37 subss xmm1, xmm7 */
    x3 = native_aabb_ld(box);                                  /* 0x11456d3b movss xmm3, [eax] */
    x0 = _mm_sub_ss(x0, x6);                                   /* 0x11456d3f subss xmm0, xmm6 */
    x7 = _mm_add_ss(x7, native_aabb_ld(high + 4u));            /* 0x11456d43 addss xmm7, [edx+4] */
    x3 = _mm_add_ss(x3, native_aabb_ld(high));                 /* 0x11456d48 addss xmm3, [edx] */
    x6 = _mm_add_ss(x6, native_aabb_ld(high + 8u));            /* 0x11456d4c addss xmm6, [edx+8] */
    x4 = native_aabb_ld(NATIVE_AABB_SIGN);                     /* 0x11456d51 movss xmm4, [0x117453c0] */
    x1 = _mm_mul_ss(x1, x1);                                   /* 0x11456d59 mulss xmm1, xmm1 */
    x2 = _mm_mul_ss(x2, x2);                                   /* 0x11456d5e mulss xmm2, xmm2 */
    x0 = _mm_mul_ss(x0, x0);                                   /* 0x11456d65 mulss xmm0, xmm0 */
    x1 = _mm_add_ss(x1, x2);                                   /* 0x11456d6e addss xmm1, xmm2 */
    x2 = _mm_setzero_ps();                                     /* 0x11456d74 xorps xmm2, xmm2 */
    x1 = _mm_add_ss(x1, x0);                                   /* 0x11456d77 addss xmm1, xmm0 */
    x0 = native_aabb_ld(NATIVE_AABB_HALF);                     /* 0x11456d7b movss xmm0, [0x1173e2c4] */
    x7 = _mm_mul_ss(x7, x0);                                   /* 0x11456d83 mulss xmm7, xmm0 */
    x3 = _mm_mul_ss(x3, x0);                                   /* 0x11456d87 mulss xmm3, xmm0 */
    x1 = _mm_mul_ss(x1, native_aabb_ld(NATIVE_AABB_QUARTER)); /* 0x11456d8b mulss xmm1, [0x1173e2c0] */
    x6 = _mm_mul_ss(x6, x0);                                   /* 0x11456d93 mulss xmm6, xmm0 */
    x2 = _mm_move_ss(x2, _mm_sqrt_ss(x1));                     /* 0x11456d97 sqrtss xmm2, xmm1 (xmm2's lanes 1-3 kept) */

    /* pass 1: the sphere against each plane */
    for (j = 0u; j < 6u; ++j) {
        q = self + 0x10u * j;                                  /* eax - 8 (0x11456d72 mov eax, ecx; 0x11456ddc add eax, 0x10) */
        ++o->planes;
        x0 = native_aabb_ld(q + 4u);                           /* 0x11456da0 movss xmm0, [eax-4] */
        x1 = native_aabb_ld(q);                                /* 0x11456da5 movss xmm1, [eax-8] */
        x1 = _mm_mul_ss(x1, x3);                               /* 0x11456daa mulss xmm1, xmm3 */
        x0 = _mm_mul_ss(x0, x7);                               /* 0x11456dae mulss xmm0, xmm7 */
        x1 = _mm_add_ss(x1, x0);                               /* 0x11456db2 addss xmm1, xmm0 */
        x0 = _mm_mul_ss(x6, native_aabb_ld(q + 8u));           /* 0x11456db6 movaps xmm0, xmm6; mulss xmm0, [eax] */
        x1 = _mm_add_ss(x1, x0);                               /* 0x11456dbd addss xmm1, xmm0 */
        x1 = _mm_add_ss(x1, native_aabb_ld(q + 0xcu));         /* 0x11456dc1 addss xmm1, [eax+4] */
        if (_mm_comigt_ss(x2, x1)) {                           /* 0x11456dc6 comiss xmm2, xmm1; jbe */
            x0 = _mm_xor_ps(x2, x4);                           /* 0x11456dcb movaps xmm0, xmm2; xorps xmm0, xmm4 */
            if (_mm_comige_ss(x0, x1)) {                       /* 0x11456dd1 comiss xmm0, xmm1; jae 0x11456df3 */
                o->eax = 1u;                                   /* 0x11456df3 mov edi, 1; mov eax, edi */
                o->ecx = self + 8u;
                o->exit = 1u;
                o->xmm_set = 0xdfu;
                native_aabb_xmm(o, x0, x1, x2, x3, x4, x2, x6, x7); /* XMM5 is not written */
                return 1;
            }
            cross = 2u;                                        /* 0x11456dd6 mov edi, 2 */
        }
    }
    if (cross != 2u) {                                         /* 0x11456de4 cmp edi, 2; je */
        o->eax = cross;                                        /* 0x11456de9 mov eax, edi */
        o->ecx = self + 8u;
        o->exit = 0u;
        o->xmm_set = 0xdfu;
        native_aabb_xmm(o, x0, x1, x2, x3, x4, x2, x6, x7);
        return 1;
    }

    /* pass 2: the box's far and near corners against each plane */
    x3 = _mm_setzero_ps();                                     /* 0x11456e0d xorps xmm3, xmm3 */
    x5 = x3;                                                   /* (written below before any use) */
    for (j = 0u; j < 6u; ++j) {
        q = self + 0x10u * j;                                  /* ecx - 8 */
        ++o->planes;
        x1 = native_aabb_ld(q);                                /* 0x11456e20 movss xmm1, [ecx-8] */
        ge = _mm_comige_ss(x1, x3);                            /* 0x11456e25 comiss xmm1, xmm3; jb (CF: a < 0 or unordered) */
        x0 = native_aabb_ld(ge ? box : high);                  /* 0x11456e2a movss xmm0, [esi] / 0x11456e30 movss xmm0, [edx] */
        x4 = native_aabb_ld(q + 4u);                           /* 0x11456e34 movss xmm4, [ecx-4] */
        x7 = native_aabb_ld(high + 4u);                        /* 0x11456e3b movss xmm7, [edx+4] */
        x2 = native_aabb_ld(ge ? high : box);                  /* 0x11456e39 mov eax, edx; 0x11456e40 cmovb eax, esi; 0x11456e46 movss xmm2, [eax] */
        nx = x0;                                               /* 0x11456e4a movss [esp+0xc], xmm0 */
        if (_mm_comige_ss(x4, x3)) {                           /* 0x11456e43 comiss xmm4, xmm3; jb */
            py = x7;                                           /* 0x11456e52 movss [esp+0x1c], xmm7 */
            x7 = native_aabb_ld(box + 4u);                     /* 0x11456e58 movss xmm7, [esi+4] */
        } else {
            x0 = native_aabb_ld(box + 4u);                     /* 0x11456e5f movss xmm0, [esi+4] */
            py = x0;                                           /* 0x11456e64 movss [esp+0x1c], xmm0 */
        }
        x6 = native_aabb_ld(q + 8u);                           /* 0x11456e6a movss xmm6, [ecx] */
        if (_mm_comige_ss(x6, x3)) {                           /* 0x11456e6e comiss xmm6, xmm3; jb */
            x0 = native_aabb_ld(high + 8u);                    /* 0x11456e73 movss xmm0, [edx+8] */
            x5 = native_aabb_ld(box + 8u);                     /* 0x11456e78 movss xmm5, [esi+8] */
        } else {
            x0 = native_aabb_ld(box + 8u);                     /* 0x11456e7f movss xmm0, [esi+8] */
            x5 = native_aabb_ld(high + 8u);                    /* 0x11456e84 movss xmm5, [edx+8] */
        }
        pz = x0;                                               /* 0x11456e89 movss [esp+0x10], xmm0 */
        x0 = _mm_mul_ss(x4, py);                               /* 0x11456e8f movaps xmm0, xmm4; mulss xmm0, [esp+0x1c] */
        x2 = _mm_mul_ss(x2, x1);                               /* 0x11456e98 mulss xmm2, xmm1 */
        x2 = _mm_add_ss(x2, x0);                               /* 0x11456e9c addss xmm2, xmm0 */
        x0 = _mm_mul_ss(x6, pz);                               /* 0x11456ea0 movaps xmm0, xmm6; mulss xmm0, [esp+0x10] */
        x2 = _mm_add_ss(x2, x0);                               /* 0x11456ea9 addss xmm2, xmm0 */
        x0 = native_aabb_ld(q + 0xcu);                         /* 0x11456ead movss xmm0, [ecx+4] */
        x2 = _mm_add_ss(x2, x0);                               /* 0x11456eb2 addss xmm2, xmm0 */
        if (_mm_comigt_ss(x3, x2)) {                           /* 0x11456eb6 comiss xmm3, xmm2; ja 0x11456f0b */
            o->eax = 1u;                                       /* 0x11456f0c mov eax, 1 */
            o->ecx = q + 8u;
            o->exit = 2u;
            o->xmm_set = 0xffu;
            native_aabb_xmm(o, x0, x1, x2, x3, x4, x5, x6, x7);
            return 1;
        }
        x1 = _mm_mul_ss(x1, nx);                               /* 0x11456ebb mulss xmm1, [esp+0xc] */
        x4 = _mm_mul_ss(x4, x7);                               /* 0x11456ec5 mulss xmm4, xmm7 */
        x5 = _mm_mul_ss(x5, x6);                               /* 0x11456ecc mulss xmm5, xmm6 */
        x1 = _mm_add_ss(x1, x4);                               /* 0x11456ed0 addss xmm1, xmm4 */
        x1 = _mm_add_ss(x1, x5);                               /* 0x11456ed4 addss xmm1, xmm5 */
        x1 = _mm_add_ss(x1, x0);                               /* 0x11456ed8 addss xmm1, xmm0 */
        if (_mm_comigt_ss(x3, x1)) {                           /* 0x11456edc comiss xmm3, xmm1; cmova eax, [esp+8] */
            flag = 1u;
        }
    }
    o->eax = flag != 0u ? 2u : 0u;                             /* 0x11456ef5 xor eax, eax; mov ecx, 2; cmp byte [esp+0x14], al; cmovne */
    o->ecx = 2u;
    o->exit = 3u;
    o->xmm_set = 0xffu;
    native_aabb_xmm(o, x0, x1, x2, x3, x4, x5, x6, x7);
    return 1;
}

#endif /* ROME2_NATIVE_FRUSTUM_AABB_H */
