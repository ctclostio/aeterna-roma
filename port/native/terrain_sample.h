/*
 * terrain_sample.h - native C for 0x103c0230 (terrain_grid_sample_bilinear_f0 in the image's function index): a float
 * grid sampled at a point with bilinear weights. Creative Assembly engine code (work/module_map: terrain). The worker's
 * model tick calls it from its per-unit updates (lane q-worker's worker_profile.tsv ranks it second among the lifted
 * functions the worker runs: 2.51 ms of 58.84 a model tick). thiscall, one stack argument (`ret 4`); a leaf (no call).
 *
 * What the bytes show (each line of the core below cites the instruction it follows):
 *   ECX     the grid (ESI from 0x103c023f): +0 the cells (8 bytes each; the float sampled is the first dword), +8 the
 *           row shift (shl by cl), +0x10 an index bias, +0x14 the largest index (unsigned, both axes), +0x1c an offset,
 *           +0x20 the cell size, +0x24 the scale (floats). The fields +0x10..+0x24 are 0x1018ce70's (grid_cells.h).
 *   arg     a point {x, y} (floats)
 *   index   for y, then x: v * scale (mulss) goes through `fld; fadd st0, st0; fadd -0.5f; fistp` (the x87 unit under
 *           the caller's control word) and `sar 1`, then the bias is added and the result is clamped to the largest
 *           index (cmp; cmovae: unsigned): row r, column q
 *   weights fx = scale * (x - ((double)q + table[q >> 31] -> float) * size - offset)) and fy likewise with y and r (the
 *           table at 0x1173e300 is {0.0, 2^32}, the unsigned-to-double fix-up), each clamped to [0, 1] by comiss
 *           (1.0f at 0x1173e2d0); q1 = min(q + 1, largest), r1 = min(r + 1, largest) (unsigned)
 *   result  (1-fx)*fy*cell(r1, q) + fx*fy*cell(r1, q1) + (1-fx)*(1-fy)*cell(r, q) + fx*(1-fy)*cell(r, q1), the cell
 *           (r, q) at [+0] + 8 * ((r << shift) + q) (32-bit address arithmetic), mulss and addss in that order; it is
 *           stored to [esp+0x10] and loaded onto the x87 stack (fld), the function's float result.
 *
 * The frame, E = ESP at entry: E-0x1c..E-0x10 the saved EDI, ESI, EBP, EBX; E-0xc and E-8 the float stores the flds
 * read (and -0.5f); E the return address; E+4 the argument, which both fistps overwrite with the rounded index (the
 * sar shifts it there) and the last movss with the result. ESP after `ret 4` is E + 8, so all of it is below the final
 * ESP and the stand-in does not write it (live_native.c); the function writes no other guest byte.
 *
 * The core runs every SSE operation of the original as the same instruction on the same values in the same paths
 * (comiss included: it raises IE and DE), and the four x87 instructions of each rounding as the original's
 * (native_x87_round2, defined by the includer), so the indices, the result, XMM0-5 and the MXCSR and x87 flags are the
 * original's; the includer runs the last fld. Before any of that it declines (0) a state whose frame [E-0x1c, E+8),
 * point, grid fields or image constants are unmapped, or whose point or grid fields lie over the frame (the original
 * writes the frame before it reads them). After the roundings it declines a state whose four cells are not all
 * mapped or one of them lies over the frame: nothing guest-visible has been written then but the MXCSR's and the x87
 * unit's sticky flags and the x87 register the roundings used, and the lifted function, run from the entry, does the
 * same operations on the same values first (the same flags, the same register, the same C1) before it reads a cell.
 */
#ifndef ROME2_NATIVE_TERRAIN_SAMPLE_H
#define ROME2_NATIVE_TERRAIN_SAMPLE_H

#include <emmintrin.h>

#include "native_guest.h"

#define NATIVE_BILIN_ENTRY 0x103c0230u
#define NATIVE_BILIN_ONE 0x1173e2d0u /* 0x103c02bc movss xmm3, [0x1173e2d0]: 1.0f in the image */
#define NATIVE_BILIN_U2D 0x1173e300u /* 0x103c02d1 addsd xmm0, [eax*8 + 0x1173e300]: {0.0, 2^32} in the image */
#define NATIVE_BILIN_BELOW 0x1cu     /* the frame starts at E - 0x1c (four pushes after sub esp, 0xc) */
#define NATIVE_BILIN_FRAME 0x24u     /* [E - 0x1c, E + 8): the frame, the return address and the argument */

/* fld dword [v]; fadd st0, st0; fadd dword [m]; fistp: the result, as the includer runs those instructions. */
static int32_t native_x87_round2(const uint32_t *v, const uint32_t *m);

typedef struct native_bilin_out {
    uint32_t eax, ecx, edx; /* at the ret; EBX, EBP, ESI and EDI are the entry's (popped) */
    uint32_t result;        /* the float 0x103c03ba loads onto the x87 stack */
    uint32_t cell[4];       /* the addresses of the cells read: (r1, q), (r1, q1), (r, q), (r, q1) */
    uint8_t xmm[6][16];     /* XMM0-5 at the ret; XMM6 and XMM7 are not written */
} native_bilin_out;

static __inline __m128 native_bilin_ld(uint32_t addr) { /* movss xmm, dword [addr] */
    return _mm_castsi128_ps(_mm_cvtsi32_si128((int)native_rd32(addr)));
}

static __inline __m128 native_bilin_u2f(uint32_t v) { /* movd xmm0, v; cvtdq2pd; addsd [table + 8 * (v >> 31)]; cvtpd2ps */
    __m128d d = _mm_cvtepi32_pd(_mm_cvtsi32_si128((int)v));
    d = _mm_add_sd(d, _mm_castsi128_pd(_mm_loadl_epi64((const __m128i *)NATIVE_GP(NATIVE_BILIN_U2D + 8u * (v >> 31)))));
    return _mm_cvtpd_ps(d);
}

static __inline uint32_t native_bilin_index(uint32_t grid, __m128 v) { /* movss [t], v; fld/fadd/fadd/fistp; sar [t], 1 */
    uint32_t bits = (uint32_t)_mm_cvtsi128_si32(_mm_castps_si128(v)), half = 0xbf000000u; /* -0.5f */
    uint32_t r = (uint32_t)native_x87_round2(&bits, &half);
    r = (r >> 1) | (r & 0x80000000u);
    return r + native_rd32(grid + 0x10u); /* add eax, [esi+0x10] */
}

static __inline uint32_t native_bilin_umin(uint32_t raw, uint32_t lim) { /* cmp lim, raw; cmovae lim, raw */
    return lim >= raw ? raw : lim;
}

/* The cell at addr may be read: mapped, and not over the frame [lo, lo + NATIVE_BILIN_FRAME). */
static __inline int native_bilin_cell_ok(uint8_t *const *pt, uint32_t addr, uint32_t lo) {
    return native_mapped(pt, addr, 4u) && !native_overlap(addr, 4u, lo, NATIVE_BILIN_FRAME);
}

/* esp0 = ESP at entry, grid = ECX. 1: done, *o holds what the function leaves (the includer loads o->result onto the
 * x87 stack, sets the flags of 0x103c03be add esp, 0xc and returns to [esp0] with ESP = esp0 + 8). 0: the lifted
 * function has to run from the entry (see above for what may have happened before). */
static int native_bilin(uint8_t *const *pt, uint32_t grid, uint32_t esp0, native_bilin_out *o) {
    const uint32_t lo = esp0 - NATIVE_BILIN_BELOW;
    uint32_t point, largest, row, col, col1, row1, shift, data, rows, rows1;
    __m128 x0, x1, x2, x3, x4, x5;
    int gt;

    if (!native_mapped(pt, lo, NATIVE_BILIN_FRAME)) {
        return 0;
    }
    point = native_rd32(esp0 + 4u); /* 0x103c0233 mov edx, [esp+0x10] */
    if (!native_mapped(pt, point, 8u) || !native_mapped(pt, grid, 0x28u) || !native_mapped(pt, NATIVE_BILIN_ONE, 4u) ||
        !native_mapped(pt, NATIVE_BILIN_U2D, 16u) || native_overlap(point, 8u, lo, NATIVE_BILIN_FRAME) ||
        native_overlap(grid, 0x28u, lo, NATIVE_BILIN_FRAME) || native_overlap(NATIVE_BILIN_ONE, 4u, lo, NATIVE_BILIN_FRAME) ||
        native_overlap(NATIVE_BILIN_U2D, 16u, lo, NATIVE_BILIN_FRAME)) {
        return 0;
    }

    x0 = native_bilin_ld(point + 4u);                         /* 0x103c023a movss xmm0, [edx+4] */
    x0 = _mm_mul_ss(x0, native_bilin_ld(grid + 0x24u));        /* 024a mulss xmm0, [esi+0x24] */
    row = native_bilin_index(grid, x0);                         /* 024f..026f */
    largest = native_rd32(grid + 0x14u);                        /* 0272 mov ebx, [esi+0x14] */
    x0 = native_bilin_ld(point);                                /* 026b movss xmm0, [edx] */
    x0 = _mm_mul_ss(x0, native_bilin_ld(grid + 0x24u));        /* 0277 */
    row = native_bilin_umin(row, largest);                      /* 0275 cmp ebx, eax; 027c cmovae ebx, eax */
    col = native_bilin_index(grid, x0);                         /* 027f..02a6 */
    x5 = _mm_setzero_ps();                                      /* 02a3 xorps xmm5, xmm5 */
    largest = native_rd32(grid + 0x14u);                        /* 02a9 mov edi, [esi+0x14]; 02ac mov ebp, edi */
    col = native_bilin_umin(col, largest);                      /* 02ae cmp edi, eax; 02b9 cmovae ebp, eax */
    x2 = native_bilin_ld(point);                                /* 02b0 movss xmm2, [edx] */
    x1 = native_bilin_ld(point + 4u);                           /* 02b4 movss xmm1, [edx+4] */
    x3 = native_bilin_ld(NATIVE_BILIN_ONE);                     /* 02bc movss xmm3, [0x1173e2d0] */
    x0 = native_bilin_u2f(col);                                 /* 02c4..02df */
    x0 = _mm_mul_ss(x0, native_bilin_ld(grid + 0x20u));        /* 02e3 */
    x0 = _mm_sub_ss(x0, native_bilin_ld(grid + 0x1cu));        /* 02e8 */
    x2 = _mm_sub_ss(x2, x0);                                    /* 02ed subss xmm2, xmm0 */
    x0 = native_bilin_u2f(row);                                 /* 02f1..0302 */
    x0 = _mm_mul_ss(x0, native_bilin_ld(grid + 0x20u));        /* 0306 */
    x0 = _mm_sub_ss(x0, native_bilin_ld(grid + 0x1cu));        /* 030b */
    x1 = _mm_sub_ss(x1, x0);                                    /* 0310 subss xmm1, xmm0 */
    x0 = native_bilin_ld(grid + 0x24u);                         /* 0314 movss xmm0, [esi+0x24] */
    x4 = x0;                                                    /* 0319 movaps xmm4, xmm0 */
    x4 = _mm_mul_ss(x4, x2);                                    /* 031c */
    x0 = _mm_mul_ss(x0, x1);                                    /* 0320 */
    if (_mm_comigt_ss(x5, x4)) {                                /* 0324 comiss xmm5, xmm4; 0327 jbe */
        x4 = _mm_setzero_ps();                                  /* 0329 xorps xmm4, xmm4 */
    } else if (_mm_comigt_ss(x4, x3)) {                         /* 032e comiss xmm4, xmm3; 0331 jbe */
        x4 = x3;                                                /* 0333 movaps xmm4, xmm3 */
    }
    if (!_mm_comigt_ss(x5, x0)) {                               /* 0336 comiss xmm5, xmm0; 0339 ja */
        gt = _mm_comigt_ss(x0, x3);                             /* 033b comiss xmm0, xmm3 */
        x5 = x0;                                                /* 033e movaps xmm5, xmm0 */
        if (gt) {                                               /* 0341 jbe */
            x5 = x3;                                            /* 0343 movaps xmm5, xmm3 */
        }
    }
    col1 = native_bilin_umin(col + 1u, largest);                /* 0346 lea eax, [ebp+1]; 0349..0356 cmovae esi, eax */
    x2 = x3;                                                    /* 034d movaps xmm2, xmm3 */
    x3 = _mm_sub_ss(x3, x4);                                    /* 0350 */
    x2 = _mm_sub_ss(x2, x5);                                    /* 0359 */
    row1 = native_bilin_umin(row + 1u, largest);                /* 035d lea eax, [ebx+1]; 0363 cmp; 036e cmovae edi, eax */
    x0 = x4;                                                    /* 0360 movaps xmm0, xmm4 */
    x0 = _mm_mul_ss(x0, x5);                                    /* 0365 */
    shift = native_rd32(grid + 8u);                             /* 0369 mov ecx, [edx+8] */
    data = native_rd32(grid);                                   /* 036c mov edx, [edx] */
    rows1 = row1 << (shift & 31u);                              /* 0371 shl edi, cl */
    x1 = x3;                                                    /* 0373 movaps xmm1, xmm3 */
    x1 = _mm_mul_ss(x1, x5);                                    /* 0376 */
    rows = row << (shift & 31u);                                /* 037a shl ebx, cl */
    x3 = _mm_mul_ss(x3, x2);                                    /* 037c */
    x4 = _mm_mul_ss(x4, x2);                                    /* 0383 */
    o->cell[0] = data + 8u * (rows1 + col);                     /* 0380 lea eax, [edi+ebp] */
    o->cell[1] = data + 8u * (rows1 + col1);                    /* 038c lea eax, [edi+esi] */
    o->cell[2] = data + 8u * (rows + col);                      /* 0395 lea eax, [ebx+ebp] */
    o->cell[3] = data + 8u * (rows + col1);                     /* 039d lea eax, [ebx+esi] */
    if (!native_bilin_cell_ok(pt, o->cell[0], lo) || !native_bilin_cell_ok(pt, o->cell[1], lo) ||
        !native_bilin_cell_ok(pt, o->cell[2], lo) || !native_bilin_cell_ok(pt, o->cell[3], lo)) {
        return 0;
    }
    x1 = _mm_mul_ss(x1, native_bilin_ld(o->cell[0]));           /* 0387 mulss xmm1, [edx+eax*8] */
    x0 = _mm_mul_ss(x0, native_bilin_ld(o->cell[1]));           /* 0390 */
    x3 = _mm_mul_ss(x3, native_bilin_ld(o->cell[2]));           /* 0398 */
    x4 = _mm_mul_ss(x4, native_bilin_ld(o->cell[3]));           /* 03a1 */
    x1 = _mm_add_ss(x1, x0);                                    /* 03a6 */
    x1 = _mm_add_ss(x1, x3);                                    /* 03ac */
    x1 = _mm_add_ss(x1, x4);                                    /* 03b0 */
    o->result = (uint32_t)_mm_cvtsi128_si32(_mm_castps_si128(x1)); /* 03b4 movss [esp+0x10], xmm1 */
    o->eax = rows + col1;                                       /* 039d lea eax, [ebx+esi] */
    o->ecx = shift;
    o->edx = data;
    _mm_storeu_ps((float *)o->xmm[0], x0);
    _mm_storeu_ps((float *)o->xmm[1], x1);
    _mm_storeu_ps((float *)o->xmm[2], x2);
    _mm_storeu_ps((float *)o->xmm[3], x3);
    _mm_storeu_ps((float *)o->xmm[4], x4);
    _mm_storeu_ps((float *)o->xmm[5], x5);
    return 1;
}

#endif /* ROME2_NATIVE_TERRAIN_SAMPLE_H */
