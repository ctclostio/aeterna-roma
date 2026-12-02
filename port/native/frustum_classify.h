/*
 * frustum_classify.h - native C for the frustum loop of 0x11448aa0 (render_multi_frustum_classify_swept_bounds in the
 * image's function index): a sphere swept along a vector, classified against the six planes of each of an object's
 * frustums. Creative Assembly engine code (work/module_map: render, engine). thiscall, five stack arguments (`ret 0x14`).
 *
 * What the bytes show (each line of the loop below cites the instruction it follows):
 *   this    +0x38 frustum 0's bit, +0x88 the frustums (unsigned; read again after each), +0x270 an object whose
 *           virtual function +0x58 is called with a pointer to three floats of the frame, +0x780 + 0x60 * i
 *           frustum i's six planes {a, b, c, d} of 0x10 bytes
 *   arg1    {x, y, z, r} (floats), copied to the frame;   arg2 a float, the vector's scale;   arg3 the result:
 *           +0 the largest class (signed), +8 + 4 * i frustum i's class, +0x20 two dwords of bits;   arg4 flags
 *           (its bit 2);   arg5 0 or a result of the same layout
 *   bit     bit(i) = [this+0x38] + i: a dword pair's bit is 1 << bit in the first dword below 32, 1 << (bit - 32) in
 *           the second below 64, none from 64 (bts; cmp 0x20 / 0x40; cmovae)
 *   class   1 when arg5 is not 0 and neither of its dwords at +0x20 has bit(i); else arg5's class of i when arg5 is
 *           not 0 (3 when that is 2 and arg4 has bit 2), else 3; a 3 is replaced by the planes' verdict, which
 *           starts at 2: for j = 0..5, d0 = ((a*x + b*y) + c*z) + d and d1 = ((a*x1 + b*y1) + c*z1) + d (mulss,
 *           addss) with (x1, y1, z1) = vector * arg2 + (x, y, z); -r > d0 and -r > d1 (comiss) make it 1 and end
 *           the planes; -r > d0 alone makes it 3; otherwise d0 > r and d1 > r keep it, else it is 3
 *   result  a class other than 1 sets bit(i) in arg3's dwords at +0x20 (or, +0x20 then +0x24); then arg3+0 becomes
 *           the larger (signed) of itself and the class, and the class is stored at arg3 + 8 + 4 * i
 * The entry (lifted) raises arg3+0 to at least 1, clears each frustum's bit in arg3+0x20 and stores class 1 for it,
 * copies arg1 to the frame and calls the virtual function; the stand-in goes on at RESUME, after that call.
 *
 * The frame, at F = ESP at RESUME (0x11448b61; the callee popped its argument; ESP at entry is F + 0x3c):
 *   F+0 saved EDI;   F+4 saved ESI;   F+8, +0xc, +0x10 the vector the virtual function wrote;   F+0x18 y1 and
 *   F+0x1c x1 (written at RESUME);   F+0x20 r;   F+0x24 the frustum's index;   F+0x28 z;   F+0x2c y;   F+0x30 x;
 *   F+0x34 this;   F+0x38 arg5 + 8 + 4 * i;   F+0x3c the return address;   F+0x40 arg1, then bit(i);   F+0x44
 *   arg2, then frustum i's planes + 8;   F+0x48 arg3;   F+0x4c arg4;   F+0x50 arg5. EDI holds arg3 from the entry.
 *
 * The stand-in (live_native.c) takes over at RESUME and runs to the `ret 0x14`: every frustum, and the registers,
 * flags and XMM registers as the original leaves them; the frame lies below the final ESP (F + 0x54) and is not
 * written. Every SSE operation runs as the same instruction on the same values in the same paths, so the classes and
 * the MXCSR flags are the original's. Before writing anything it declines (0) a state whose MXCSR is not 0x1f80
 * (sticky flags aside), whose EDI is not the frame's arg3, whose frame, object fields, results, arg5 fields, planes or
 * the xorps operand at SIGN are unmapped or cross 4 GiB, that has more than FRUSTUM_MAX frustums, or whose result
 * dwords (arg3 +0..4, +0x20..0x28, +8..8 + 4 * n) touch anything else the loop reads: then each value the original
 * reads again is the one read here once, and arg3's own dwords (class 6 and 7 are its +0x20 and +0x24) are read and
 * written in the original's order.
 */
#ifndef ROME2_NATIVE_FRUSTUM_CLASSIFY_H
#define ROME2_NATIVE_FRUSTUM_CLASSIFY_H

#include <emmintrin.h>

#include "native_guest.h"

#define NATIVE_FRUSTUM_ENTRY 0x11448aa0u
#define NATIVE_FRUSTUM_RESUME 0x11448b61u /* return from 0x11448b5e call [eax+0x58] */
#define NATIVE_FRUSTUM_SIGN 0x117453c0u   /* 0x11448c4f xorps xmm6, [0x117453c0]: 16 bytes of the image */
#define NATIVE_FRUSTUM_MAX 0x10000u       /* frustums above this: declined */

typedef struct native_frustum_out {
    uint32_t r[8];        /* EAX ECX EDX EBX ESP EBP ESI EDI after `ret 0x14` */
    uint32_t eip;         /* the return address */
    uint32_t fl_a;        /* the flags at ret are those of add fl_a, 0x34 (0x11448d20 add esp, 0x34) */
    uint32_t xmm_set;     /* bit k: XMMk holds xmm[k]; the others are unchanged */
    uint8_t xmm[8][16];
    uint32_t frustums, tested, planes; /* frustums walked, of them tested against planes, planes tested */
} native_frustum_out;

/* The two dwords' bits of bit (0x11448be2..0x11448bf8, 0x11448ccd..0x11448ce3). */
static __inline uint32_t native_frustum_lo(uint32_t bit) {
    return bit < 32u ? 1u << bit : 0u;
}
static __inline uint32_t native_frustum_hi(uint32_t bit) {
    return bit - 32u < 32u ? 1u << (bit & 31u) : 0u;
}

/* Frustum i's class before the planes (0x11448bd0..0x11448c39); 3: the planes decide. */
static __inline uint32_t native_frustum_pre(uint32_t bit, uint32_t arg4, uint32_t arg5, uint32_t i) {
    uint32_t cls;
    if (arg5 != 0u && ((native_frustum_lo(bit) & native_rd32(arg5 + 0x20u)) | (native_frustum_hi(bit) & native_rd32(arg5 + 0x24u))) == 0u) {
        return 1u; /* 0x11448c03 jne; mov edx, esi (1) */
    }
    cls = 3u; /* 0x11448c10 mov esi, 3 */
    if (arg5 != 0u) {
        cls = native_rd32(arg5 + 8u + 4u * i); /* 0x11448c1b mov esi, [esp+0x38]; mov esi, [esi] */
        if (cls == 2u && (arg4 & 4u) != 0u) {   /* 0x11448c23 cmp edx, 2; test byte [esp+0x4c], 4 */
            cls = 3u;
        }
    }
    return cls;
}

static __inline __m128 native_frustum_ld(uint32_t addr) {
    return _mm_load_ss((const float *)NATIVE_GP(addr));
}

/* Runs from RESUME with the registers r (EAX ECX EDX EBX ESP EBP ESI EDI) to the ret; pt as native_mapped.
 * Returns 0 when it declines: nothing is written then. */
static int native_frustum_run(uint8_t *const *pt, const uint32_t r[8], native_frustum_out *o) {
    const uint32_t F = r[4];
    uint32_t self, n, base, arg3, arg4, arg5, planes, i, first = 0u, last = 0u, any = 0u;
    __m128 t, x1, y1, z1, x0, x2 = _mm_setzero_ps(), x3 = _mm_setzero_ps(), x4 = _mm_setzero_ps(), x5 = _mm_setzero_ps();
    __m128 x6 = _mm_setzero_ps(), x7 = _mm_setzero_ps();

    if ((_mm_getcsr() & ~0x3fu) != 0x1f80u) {
        return 0;
    }
    if (!native_mapped(pt, F, 0x54u)) {
        return 0;
    }
    self = native_rd32(F + 0x34u);
    arg3 = native_rd32(F + 0x48u);
    arg4 = native_rd32(F + 0x4cu);
    arg5 = native_rd32(F + 0x50u);
    if (r[7] != arg3 || !native_mapped(pt, self + 0x38u, 4u) || !native_mapped(pt, self + 0x88u, 4u)) {
        return 0;
    }
    n = native_rd32(self + 0x88u); /* 0x11448bad cmp [eax+0x88], ecx */
    base = native_rd32(self + 0x38u);
    planes = self + 0x780u; /* 0x11448bb9 lea edx, [eax+0x788]: plane j of frustum i at planes + 0x60 * i + 0x10 * j */
    if (n > NATIVE_FRUSTUM_MAX) {
        return 0;
    }
    if (n != 0u) {
        if (!native_mapped(pt, arg3, 4u) || !native_mapped(pt, arg3 + 0x20u, 8u) || !native_mapped(pt, arg3 + 8u, 4ull * n)) {
            return 0;
        }
        if (arg5 != 0u && (!native_mapped(pt, arg5 + 0x20u, 8u) || !native_mapped(pt, arg5 + 8u, 4ull * n))) {
            return 0;
        }
        /* the frustums tested against planes (arg5's dwords are read again in the loop: checked below) */
        for (i = 0u; i < n; ++i) {
            if (native_frustum_pre(base + i, arg4, arg5, i) == 3u) {
                if (!any) first = i;
                last = i;
                any = 1u;
            }
        }
        if (any && (!native_mapped(pt, planes + 0x60u * first, 0x60ull * (last - first + 1u)) ||
                    !native_mapped(pt, NATIVE_FRUSTUM_SIGN, 16u))) {
            return 0;
        }
        /* What the loop reads: none of it may lie under a result dword. */
        {
            const uint32_t wa[3] = {arg3, arg3 + 0x20u, arg3 + 8u};
            const uint64_t wl[3] = {4u, 8u, 4ull * n};
            uint32_t ra[7];
            uint64_t rl[7];
            unsigned nr = 0u, a, b;
            ra[nr] = F, rl[nr++] = 0x54u;
            ra[nr] = self + 0x38u, rl[nr++] = 4u;
            ra[nr] = self + 0x88u, rl[nr++] = 4u;
            if (arg5 != 0u) {
                ra[nr] = arg5 + 0x20u, rl[nr++] = 8u;
                ra[nr] = arg5 + 8u, rl[nr++] = 4ull * n;
            }
            if (any) {
                ra[nr] = planes + 0x60u * first, rl[nr++] = 0x60ull * (last - first + 1u);
                ra[nr] = NATIVE_FRUSTUM_SIGN, rl[nr++] = 16u;
            }
            for (a = 0u; a < 3u; ++a) {
                for (b = 0u; b < nr; ++b) {
                    if (native_overlap(wa[a], wl[a], ra[b], rl[b])) {
                        return 0;
                    }
                }
            }
        }
    }

    /* 0x11448b61 movss xmm0, [esp+0x44]; movss xmm1, [esp+8]; mulss xmm1, xmm0; addss xmm1, [esp+0x30] (x1, and y1, z1) */
    t = native_frustum_ld(F + 0x44u);
    x1 = _mm_add_ss(_mm_mul_ss(native_frustum_ld(F + 8u), t), native_frustum_ld(F + 0x30u));
    y1 = _mm_add_ss(_mm_mul_ss(native_frustum_ld(F + 0xcu), t), native_frustum_ld(F + 0x2cu));
    z1 = _mm_add_ss(_mm_mul_ss(native_frustum_ld(F + 0x10u), t), native_frustum_ld(F + 0x28u));
    x0 = t;
    o->eip = native_rd32(F + 0x3cu); /* ret 0x14 */
    o->fl_a = F + 8u;                 /* ESP at 0x11448d20, after pop edi; pop esi */
    o->r[0] = self;                   /* 0x11448b73 / 0x11448cf6 mov eax, [esp+0x34] */
    o->r[1] = n;                      /* 0x11448b67 xor ecx, ecx; the last 0x11448cf5 inc ecx */
    o->r[2] = n != 0u ? arg5 : r[2];  /* 0x11448bc3 / 0x11448d06 mov edx, [esp+0x50] */
    o->r[3] = r[3];
    o->r[4] = F + 0x54u;
    o->r[5] = r[5];
    o->r[6] = native_rd32(F + 4u); /* pop esi */
    o->r[7] = native_rd32(F);      /* pop edi */
    o->frustums = n;
    o->tested = 0u;
    o->planes = 0u;
    for (i = 0u; i < n; ++i) {
        uint32_t bit = base + i, cls = native_frustum_pre(bit, arg4, arg5, i), top;
        if (cls == 3u) {
            const __m128 x = native_frustum_ld(F + 0x30u), y = native_frustum_ld(F + 0x2cu), z = native_frustum_ld(F + 0x28u);
            uint32_t j;
            x7 = native_frustum_ld(F + 0x20u);                                                     /* 0x11448c3f movss xmm7, [esp+0x20] */
            x6 = _mm_xor_ps(x7, _mm_loadu_ps((const float *)NATIVE_GP(NATIVE_FRUSTUM_SIGN))); /* movaps xmm6, xmm7; xorps */
            cls = 2u;                                                                              /* lea esi, [edx-1] */
            ++o->tested;
            for (j = 0u; j < 6u; ++j) {
                const uint32_t q = planes + 0x60u * i + 0x10u * j; /* ecx - 8 */
                const __m128 d = native_frustum_ld(q + 0xcu);
                ++o->planes;
                x3 = native_frustum_ld(q + 4u);   /* movss xmm3, [ecx-4] */
                x4 = native_frustum_ld(q);        /* movss xmm4, [ecx-8] */
                x0 = _mm_mul_ss(x3, y);           /* movaps xmm0, xmm3; mulss xmm0, [esp+0x2c] */
                x5 = _mm_mul_ss(x4, x);           /* movaps xmm5, xmm4; mulss xmm5, [esp+0x30] */
                x2 = native_frustum_ld(q + 8u);   /* movss xmm2, [ecx] */
                x4 = _mm_mul_ss(x4, x1);          /* mulss xmm4, [esp+0x1c] */
                x3 = _mm_mul_ss(x3, y1);          /* mulss xmm3, [esp+0x18] */
                x5 = _mm_add_ss(x5, x0);          /* addss xmm5, xmm0 */
                x0 = _mm_mul_ss(x2, z);           /* movaps xmm0, xmm2; mulss xmm0, [esp+0x28] */
                x2 = _mm_mul_ss(x2, z1);          /* mulss xmm2, xmm1 */
                x4 = _mm_add_ss(x4, x3);          /* addss xmm4, xmm3 */
                x5 = _mm_add_ss(x5, x0);          /* addss xmm5, xmm0 */
                x4 = _mm_add_ss(x4, x2);          /* addss xmm4, xmm2 */
                x5 = _mm_add_ss(x5, d);           /* addss xmm5, [ecx+4] */
                x4 = _mm_add_ss(x4, d);           /* addss xmm4, [ecx+4] */
                if (_mm_comigt_ss(x6, x5)) {      /* 0x11448cb3 comiss xmm6, xmm5; jbe */
                    if (_mm_comigt_ss(x6, x4)) {  /* 0x11448cb8 comiss xmm6, xmm4; jbe */
                        cls = 1u;                 /* mov esi, 1; mov edx, esi */
                        break;
                    }
                    cls = 3u;                       /* 0x11448d30 mov esi, 3 */
                } else if (_mm_comigt_ss(x5, x7)) { /* 0x11448d26 comiss xmm5, xmm7; jbe */
                    if (!_mm_comigt_ss(x4, x7)) {   /* 0x11448d2b comiss xmm4, xmm7; ja */
                        cls = 3u;
                    }
                } else {
                    cls = 3u;
                }
            }
        }
        if (cls != 1u) { /* 0x11448cc4 cmp edx, 1; je; or [edi+0x20], eax; or [edi+0x24], ecx */
            native_wr32(arg3 + 0x20u, native_rd32(arg3 + 0x20u) | native_frustum_lo(bit));
            native_wr32(arg3 + 0x24u, native_rd32(arg3 + 0x24u) | native_frustum_hi(bit));
        }
        top = native_rd32(arg3); /* 0x11448cec cmp [edi], edx; cmovge edx, [edi] */
        native_wr32(arg3, (int32_t)top >= (int32_t)cls ? top : cls);
        native_wr32(arg3 + 8u + 4u * i, cls); /* 0x11448d0a mov [edi+ecx*4+4], esi */
    }
    o->xmm_set = 0x03u;
    _mm_storeu_ps((float *)o->xmm[0], x0);
    _mm_storeu_ps((float *)o->xmm[1], z1);
    if (o->tested != 0u) {
        o->xmm_set = 0xffu;
        _mm_storeu_ps((float *)o->xmm[2], x2);
        _mm_storeu_ps((float *)o->xmm[3], x3);
        _mm_storeu_ps((float *)o->xmm[4], x4);
        _mm_storeu_ps((float *)o->xmm[5], x5);
        _mm_storeu_ps((float *)o->xmm[6], x6);
        _mm_storeu_ps((float *)o->xmm[7], x7);
    }
    return 1;
}

#endif /* ROME2_NATIVE_FRUSTUM_CLASSIFY_H */
