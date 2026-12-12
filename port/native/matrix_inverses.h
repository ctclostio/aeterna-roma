/*
 * matrix_inverses.h - native C for the matrix part of 0x11450ea0 (no name in the image's function index; its
 * callees are render code, work/module_map: render_shader_constants_set_matrix_at_60 0x113e0990 and
 * render_shader_constant_mark_dirty 0x115b4c90): the product of two 4x4 matrices, three determinants by cofactor
 * expansion and up to three inverses, stored to shader constants of the object arg2. thiscall, 12 bytes of stack
 * arguments (work/binary_contracts: 0x11450ea0-0x11452ff2).
 *
 * What the bytes show. The prologue (0x11450ea0 push ebp; mov ebp, esp; and esp, -16; sub esp, 0x1a8) makes the
 * frame; arg1 is [ebp+8], arg2 [ebp+0xc]. Before the resume point the lifted function calls arg1's virtual
 * functions +0xf0 (0x114510d1, with E+0x38) and +0xec (0x114510e3, with E+0x100), which fill two 4x4 matrices of
 * floats in the frame. E is ESP at RESUME (0x114510e9; each callee popped its argument). Matrices are 16 bytes a row:
 *   V = E+0x38 (from +0xf0), P = E+0x100 (from +0xec), M = E+0x140, the result rows R = E+0x78, the 3x3 minor N =
 *   E+0xbc (3 dwords a row), 2x2 scratch at E+0x28 (first loop pair) or E+0x18 (the others), 1/det broadcast at
 *   E+0x180; counters and pointers in E+8, E+0xc, E+0x10, E+0x14 and E+0x28.
 *   P block  0x114510e9-0x11451595: M[r][c] = ((V[r][1]*P[1][c] + V[r][0]*P[0][c]) + V[r][2]*P[2][c]) + V[r][3]*P[3][c],
 *            each mulss with the V element as destination and each addss with the sum as destination (64 mulss, 48
 *            addss); E+0xc is a spill slot, 0 at the end (0x11451576); E+0x10 = &M[0].
 *   det4     0x114515a0 (M), 0x11451730 (P), 0x11451c25 (V), 0x11452110 (M): for j = 0..3, m = M[j][0] with its sign
 *            flipped (xorps with SIGN) for odd j; N = the identity, then rows i != j of columns 1..3 copied (mov);
 *            det3 = sum over k = 0..2 of (2x2 det) * (N[k][0], sign flipped for odd k), each 2x2 det being
 *            [s+0xc]*[s+0] - [s+4]*[s+8] of the scratch s (identity, then N's rows other than k, columns 1..2);
 *            then det3 * m (mulss) added to the sum. The loops differ in their counters' slots, which register holds
 *            m (xmm5, or xmm3 in the fourth) and whether xmm0 is cleared after each j.
 *   tests    0x1145170f andps |det M| (ABS), comiss THR: jbe (not above, or unordered) to the identity path
 *            (0x11452615); the others 0x114518aa, 0x11451d9d, 0x1145228d comiss EPS, |det|: jbe to the inverse,
 *            above to "tiny" (the matrix itself is used).
 *   inverse  0x114518d4 (P), 0x11451dbb (V), 0x114522e1 (M): xmm7 = ONE / det (divss), R = the identity, the
 *            broadcast stored at E+0x180; for i, j = 0..3 the cofactor of row j, column i (sign ONE or MONE as i + j is
 *            even or odd) stored at R + 16 * i + 4 * j, the minor's rows built column by column (skipping column i),
 *            its det3 as above; then each row of R times the broadcast (mulps; R's row is the destination for P,
 *            the broadcast for V and M).
 *   stores   0x11451be3 (P's inverse or P) and 0x114520c6 (V's): c = arg2 + 0x274 / 0x2d8; when [c+0x14] is not 0
 *            the four rows are stored to [c+0x60] (movups) and 0x115b4c90 is called, a leaf: mov eax, [ecx+0xc];
 *            inc dword [ecx+0x10]; inc dword [eax+0x24]; ret. Then xmm4 = SIGN again (always after the second).
 *   ends     the identity path stores the identity at R and calls 0x113e0990 three times with it (c = arg2 + 0x274,
 *            0x2d8, 0x33c); otherwise M's inverse (or M) is copied to E+0xbc and 0x113e0990 is called with it
 *            (c = arg2 + 0x33c). 0x113e0990 stores the 64 bytes as the block above does when [c+0x14] is not 0.
 *
 * The stand-in (live_native.c) takes over at RESUME and runs to the first call of 0x113e0990 (AT_A 0x114526d0 on
 * the identity path, AT_B 0x114526f0 otherwise), which the lifted function then makes. Every instruction from RESUME
 * is followed in order, with each memory operand read and written as the original does it, so the frame, the
 * constants, the counts and the registers are the original's: EAX..EDI, XMM0-7 (all lanes), the flags of the last
 * instruction that set them (the comiss at 0x1145170f or 0x1145228d, or `sub ecx, 1` at 0x114525c4) and the MXCSR
 * flags (the same SSE instructions on the same values in the same order). The leaf 0x115b4c90 is followed inline;
 * its return address is written at E-4, as its call does.
 *
 * Before writing anything it declines (0) a state whose MXCSR is not 0x1f80 (sticky flags aside); whose frame
 * [E-4, E+0x190), arg2's slot [ebp+0xc] or one of the image constants is unmapped or crosses 4 GiB; whose arg2
 * fields (+0x14 of each c, and +0xc, +0x10, +0x60 when [c+0x14] is not 0), destination rows [[c+0x60], +0x40) or
 * [[c+0xc]+0x24] are unmapped or cross 4 GiB; or where a range the original writes (the frame, each destination,
 * [c+0x10], [[c+0xc]+0x24]) overlaps a dword whose value decides an address or a branch ([ebp+0xc], [c+0x14] and,
 * when that is not 0, [c+0xc] and [c+0x60]). Then the dwords read here before running are those the original reads.
 * The identity path reads none of arg2's fields, but they are checked all the same (a decline costs nothing).
 */
#ifndef ROME2_NATIVE_MATRIX_INVERSES_H
#define ROME2_NATIVE_MATRIX_INVERSES_H

#include <emmintrin.h>

#include "native_guest.h"

#define NATIVE_MINV_ENTRY 0x11450ea0u
#define NATIVE_MINV_RESUME 0x114510e9u /* return from 0x114510e3 call [eax+0xec] */
#define NATIVE_MINV_AT_A 0x114526d0u   /* call 0x113e0990: the identity path's first */
#define NATIVE_MINV_AT_B 0x114526f0u   /* call 0x113e0990 with M's inverse or M */
#define NATIVE_MINV_EXIT 0x113e0990u
#define NATIVE_MINV_LEAF 0x115b4c90u   /* render_shader_constant_mark_dirty */
#define NATIVE_MINV_RET1 0x11451c09u   /* 0x11451c04 call 0x115b4c90: its return address */
#define NATIVE_MINV_RET2 0x114520ecu   /* 0x114520e7 call 0x115b4c90 */
#define NATIVE_MINV_SIGN 0x117453c0u   /* movss: 00 00 00 80 */
#define NATIVE_MINV_ABS 0x1173e310u    /* andps: 16 bytes, ff ff ff 7f each dword */
#define NATIVE_MINV_THR 0x1173e2b8u    /* 0x1145170f comiss: 6f 12 83 3a (0.001f) */
#define NATIVE_MINV_EPS 0x1175804cu    /* movss xmm1: 00 00 80 00 (FLT_MIN) */
#define NATIVE_MINV_ONE 0x1173e2d0u    /* 00 00 80 3f */
#define NATIVE_MINV_MONE 0x11740264u   /* 00 00 80 bf */
#define NATIVE_MINV_C1 0x274u          /* arg2 + 0x274: P's inverse */
#define NATIVE_MINV_C2 0x2d8u          /* arg2 + 0x2d8: V's inverse */
#define NATIVE_MINV_C3 0x33cu          /* arg2 + 0x33c: M's inverse (the call at AT_B) */
#define NATIVE_MINV_LO 4u              /* the frame the region writes: [E - LO, E + HI) */
#define NATIVE_MINV_HI 0x190u
#define NATIVE_MINV_ONE_BITS 0x3f800000u /* the identity stores' immediate (mov dword [..], 0x3f800000) */

typedef struct native_minv_out {
    uint32_t r[8];   /* EAX ECX EDX EBX ESP EBP ESI EDI at eip */
    uint32_t eip;    /* AT_A or AT_B */
    uint8_t fl[6];   /* CF PF AF ZF SF OF at eip */
    uint8_t xmm[8][16];
    uint32_t path;     /* 0 identity, 1 M's inverse, 2 M tiny (both at AT_B) */
    uint32_t inverses; /* bit 0 P's, bit 1 V's, bit 2 M's computed */
    uint32_t stored;   /* bit 0 the first store block wrote the rows, bit 1 the second */
} native_minv_out;

/* The registers from RESUME on. */
#pragma warning(push)
#pragma warning(disable : 4324) /* __m128 is 16-byte aligned; the padding before it is intended */
typedef struct native_minv_st {
    uint32_t E, eax, ecx, edx, esi, edi;
    __m128 x0, x1, x2, x3, x4, x5, x6, x7;
} native_minv_st;
#pragma warning(pop)

#define NATIVE_MINV_F(s, o) ((s)->E + (uint32_t)(o))

static __forceinline __m128 native_minv_ld(uint32_t a) {
    return _mm_load_ss((const float *)NATIVE_GP(a));
}
static __forceinline void native_minv_stf(uint32_t a, __m128 v) {
    _mm_store_ss((float *)NATIVE_GP(a), v);
}
static __forceinline __m128 native_minv_ldu(uint32_t a) {
    return _mm_loadu_ps((const float *)NATIVE_GP(a));
}
static __forceinline void native_minv_stu(uint32_t a, __m128 v) {
    _mm_storeu_ps((float *)NATIVE_GP(a), v);
}

/* N = the 3x3 identity (0x114515ab..0x11451613 and the same stores in each det4 loop). */
static __forceinline void native_minv_ident3(const native_minv_st *s) {
    native_wr32(NATIVE_MINV_F(s, 0xbc), NATIVE_MINV_ONE_BITS);
    native_wr32(NATIVE_MINV_F(s, 0xc8), 0u);
    native_wr32(NATIVE_MINV_F(s, 0xd4), 0u);
    native_wr32(NATIVE_MINV_F(s, 0xc0), 0u);
    native_wr32(NATIVE_MINV_F(s, 0xcc), NATIVE_MINV_ONE_BITS);
    native_wr32(NATIVE_MINV_F(s, 0xd8), 0u);
    native_wr32(NATIVE_MINV_F(s, 0xc4), 0u);
    native_wr32(NATIVE_MINV_F(s, 0xd0), 0u);
    native_wr32(NATIVE_MINV_F(s, 0xdc), NATIVE_MINV_ONE_BITS);
}

/* R = the 4x4 identity at E+0x78 (0x114518e6..0x11451985; the same stores at 0x11451dcd and 0x114522f3). */
static __forceinline void native_minv_ident4(const native_minv_st *s) {
    static const uint8_t diag[4] = {0x78u, 0x8cu, 0xa0u, 0xb4u};
    uint32_t a, k;
    for (a = 0x78u; a < 0xb8u; a += 4u) {
        native_wr32(NATIVE_MINV_F(s, a), 0u);
    }
    for (k = 0u; k < 4u; ++k) {
        native_wr32(NATIVE_MINV_F(s, diag[k]), NATIVE_MINV_ONE_BITS);
    }
}

/* det3 of N (0x11451644..0x114516dd and its copies): k = 0..2 in [kctr], the 2x2 scratch at E + two; the sum in
 * xmm3, or xmm5 (acc5) in the fourth det4 loop. On entry the sum register holds its start (cleared). */
static __forceinline void native_minv_det3(native_minv_st *s, uint32_t kctr, uint32_t two, int acc5) {
    s->eax = 0u;
    s->edi = NATIVE_MINV_F(s, 0xbc);
    native_wr32(NATIVE_MINV_F(s, kctr), s->eax);
    do {
        s->x2 = native_minv_ld(s->edi); /* movss xmm2, [edi] */
        if (s->eax & 1u) {
            s->x2 = _mm_xor_ps(s->x2, s->x4); /* test al, 1; xorps xmm2, xmm4 */
        }
        native_wr32(NATIVE_MINV_F(s, two), NATIVE_MINV_ONE_BITS);
        s->edx = NATIVE_MINV_F(s, 0xc4);
        native_wr32(NATIVE_MINV_F(s, two + 8u), 0u);
        s->esi = NATIVE_MINV_F(s, two);
        native_wr32(NATIVE_MINV_F(s, two + 4u), 0u);
        s->ecx = 0u;
        native_wr32(NATIVE_MINV_F(s, two + 0xcu), NATIVE_MINV_ONE_BITS);
        do {
            if (s->ecx != s->eax) { /* cmp ecx, eax; je */
                native_wr32(s->esi, native_rd32(s->edx - 4u));
                native_wr32(s->esi + 4u, native_rd32(s->edx));
                s->esi += 8u;
                s->eax = native_rd32(NATIVE_MINV_F(s, kctr));
            }
            ++s->ecx;
            s->edx += 0xcu;
        } while (s->ecx < 3u);
        s->x1 = native_minv_ld(NATIVE_MINV_F(s, two + 0xcu));
        ++s->eax;
        s->x0 = native_minv_ld(NATIVE_MINV_F(s, two + 4u));
        s->edi += 0xcu;
        s->x1 = _mm_mul_ss(s->x1, native_minv_ld(NATIVE_MINV_F(s, two))); /* mulss xmm1, [two] */
        native_wr32(NATIVE_MINV_F(s, kctr), s->eax);
        s->x0 = _mm_mul_ss(s->x0, native_minv_ld(NATIVE_MINV_F(s, two + 8u))); /* mulss xmm0, [two+8] */
        s->x1 = _mm_sub_ss(s->x1, s->x0);
        s->x1 = _mm_mul_ss(s->x1, s->x2);
        if (acc5) {
            s->x5 = _mm_add_ss(s->x5, s->x1); /* 0x11452246 addss xmm5, xmm1 */
        } else {
            s->x3 = _mm_add_ss(s->x3, s->x1); /* addss xmm3, xmm1 */
        }
    } while (s->eax < 3u);
}

/* A det4 loop from its first `movss [ecx]` (0x114515a0, 0x11451730, 0x11451c25, 0x11452110): base the matrix
 * (E + base), j in [jctr], the row pointer in [jptr] (ECX holds it on entry), k in [kctr], the 2x2 scratch at E + two.
 * form 0: m in xmm5, the det3 in xmm3 started from xmm7 (0x114515a0, 0x11451730); 1: as 0 but started from xmm0 and
 * xmm0 cleared after each j (0x11451c25); 2: m in xmm3, the det3 in xmm5 started from xmm0, xmm0 cleared (0x11452110).
 * The sum is xmm6. */
static __forceinline void native_minv_det4(native_minv_st *s, uint32_t base, uint32_t jctr, uint32_t jptr, uint32_t kctr,
                                           uint32_t two, int form) {
    do {
        __m128 m = native_minv_ld(s->ecx);
        if (s->eax & 1u) {
            m = _mm_xor_ps(m, s->x4);
        }
        if (form == 2) {
            s->x3 = m;
        } else {
            s->x5 = m;
        }
        native_minv_ident3(s);
        s->ecx = NATIVE_MINV_F(s, base + 8u);
        s->edx = NATIVE_MINV_F(s, 0xc4);
        s->esi = 0u;
        do {
            if (s->esi != s->eax) { /* cmp esi, eax; je */
                native_wr32(s->edx - 8u, native_rd32(s->ecx - 4u));
                native_wr32(s->edx - 4u, native_rd32(s->ecx));
                native_wr32(s->edx, native_rd32(s->ecx + 4u));
                s->edx += 0xcu;
                s->eax = native_rd32(NATIVE_MINV_F(s, jctr));
            }
            ++s->esi;
            s->ecx += 0x10u;
        } while (s->esi < 4u);
        if (form == 0) {
            s->x3 = s->x7; /* movaps xmm3, xmm7 */
        } else if (form == 1) {
            s->x3 = s->x0; /* movaps xmm3, xmm0 */
        } else {
            s->x5 = s->x0; /* movaps xmm5, xmm0 */
        }
        native_minv_det3(s, kctr, two, form == 2);
        s->eax = native_rd32(NATIVE_MINV_F(s, jctr));
        if (form != 0) {
            s->x0 = _mm_setzero_ps(); /* xorps xmm0, xmm0 */
        }
        s->ecx = native_rd32(NATIVE_MINV_F(s, jptr));
        ++s->eax;
        s->x3 = _mm_mul_ss(s->x3, s->x5); /* mulss xmm3, xmm5 */
        s->ecx += 0x10u;
        native_wr32(NATIVE_MINV_F(s, jctr), s->eax);
        native_wr32(NATIVE_MINV_F(s, jptr), s->ecx);
        s->x6 = _mm_add_ss(s->x6, s->x3); /* addss xmm6, xmm3 */
    } while (s->eax < 4u);
}

/* comiss a, b as the CPU sets CF PF AF ZF SF OF (as port/lifted_live/live_sse.h live_sse_comiss_v). */
static __forceinline void native_minv_comiss(__m128 a, __m128 b, uint8_t fl[6]) {
    const uint8_t un = (uint8_t)(_mm_movemask_ps(_mm_cmpunord_ss(a, b)) & 1);
    fl[0] = (uint8_t)(un | (uint8_t)_mm_comilt_ss(a, b));
    fl[1] = un;
    fl[2] = 0u;
    fl[3] = (uint8_t)(un | (uint8_t)_mm_comieq_ss(a, b));
    fl[4] = 0u;
    fl[5] = 0u;
}

/* An inverse (0x114518d4, 0x11451dbb, 0x114522e1) from `movss xmm7, [ONE]` to the rows loaded or copied: src the
 * matrix's column 1 of row 0 (E + src), the output pointer in [outp], the row and k counter in [rowc]. form 0 (P):
 * xmm6 cleared, cofactor = det3 * sign, rows times the broadcast with the row as destination; 1 (V): xmm6 cleared,
 * cofactor = sign * det3, the broadcast as destination; 2 (M): xmm6 kept, det3 started from a cleared xmm3, as 0 for
 * the cofactor and as 1 for the rows. */
static __forceinline void native_minv_inverse(native_minv_st *s, uint32_t src, uint32_t outp, uint32_t rowc, int form) {
    s->x7 = native_minv_ld(NATIVE_MINV_ONE);
    s->edx = NATIVE_MINV_F(s, 0x78);
    s->x7 = _mm_div_ss(s->x7, s->x6); /* divss xmm7, xmm6 */
    s->ecx = 0u;
    native_minv_ident4(s);
    native_wr32(NATIVE_MINV_F(s, 0x10), s->ecx);
    if (form != 2) {
        s->x6 = _mm_setzero_ps(); /* xorps xmm6, xmm6 */
    }
    s->x7 = _mm_shuffle_ps(s->x7, s->x7, 0); /* shufps xmm7, xmm7, 0 */
    native_minv_stu(NATIVE_MINV_F(s, 0x180), s->x7);
    s->x7 = native_minv_ld(NATIVE_MINV_ONE);
    do { /* i in ECX and [E+0x10] */
        s->eax = 0u;
        native_wr32(NATIVE_MINV_F(s, outp), s->edx);
        native_wr32(NATIVE_MINV_F(s, 0xc), s->eax);
        do {                       /* j in [E+0xc] */
            s->eax += s->ecx;      /* add eax, ecx */
            if (s->eax & 1u) {     /* test al, 1 */
                s->x5 = native_minv_ld(NATIVE_MINV_MONE);
            } else {
                s->x5 = s->x7;
            }
            s->edx = NATIVE_MINV_F(s, 0xbc);
            native_wr32(NATIVE_MINV_F(s, 0xbc), NATIVE_MINV_ONE_BITS);
            s->eax = 0u;
            native_wr32(NATIVE_MINV_F(s, 8), s->edx);
            s->edx = native_rd32(NATIVE_MINV_F(s, 0xc));
            s->esi = NATIVE_MINV_F(s, src);
            native_wr32(NATIVE_MINV_F(s, 0xc8), 0u);
            s->edi = 0u;
            native_wr32(NATIVE_MINV_F(s, 0xd4), 0u);
            native_wr32(NATIVE_MINV_F(s, 0xc0), 0u);
            native_wr32(NATIVE_MINV_F(s, 0xcc), NATIVE_MINV_ONE_BITS);
            native_wr32(NATIVE_MINV_F(s, 0xd8), 0u);
            native_wr32(NATIVE_MINV_F(s, 0xc4), 0u);
            native_wr32(NATIVE_MINV_F(s, 0xd0), 0u);
            native_wr32(NATIVE_MINV_F(s, 0xdc), NATIVE_MINV_ONE_BITS);
            native_wr32(NATIVE_MINV_F(s, rowc), s->eax);
            do { /* the matrix's row in EAX and [rowc] */
                if (s->eax != s->edx) { /* cmp eax, edx; je */
                    s->edx = 0u;
                    if (s->ecx != 0u) {
                        s->edx = native_rd32(NATIVE_MINV_F(s, 8));
                        s->eax = native_rd32(s->esi - 4u);
                        native_wr32(s->edx, s->eax);
                        s->edx = 1u;
                    }
                    if (s->ecx != 1u) {
                        s->eax = native_rd32(s->esi);
                        s->ecx = s->edx + s->edi;
                        native_wr32(s->E + s->ecx * 4u + 0xbcu, s->eax);
                        ++s->edx;
                        s->ecx = native_rd32(NATIVE_MINV_F(s, 0x10));
                    }
                    if (s->ecx != 2u) {
                        s->eax = native_rd32(s->esi + 4u);
                        s->ecx = s->edx + s->edi;
                        native_wr32(s->E + s->ecx * 4u + 0xbcu, s->eax);
                        ++s->edx;
                        s->ecx = native_rd32(NATIVE_MINV_F(s, 0x10));
                    }
                    if (s->ecx != 3u) {
                        s->eax = native_rd32(s->esi + 8u);
                        s->ecx = s->edx + s->edi;
                        native_wr32(s->E + s->ecx * 4u + 0xbcu, s->eax);
                        s->ecx = native_rd32(NATIVE_MINV_F(s, 0x10));
                    }
                    native_wr32(NATIVE_MINV_F(s, 8), native_rd32(NATIVE_MINV_F(s, 8)) + 0xcu); /* add dword [esp+8], 0xc */
                    s->edi += 3u;
                    s->eax = native_rd32(NATIVE_MINV_F(s, rowc));
                    s->edx = native_rd32(NATIVE_MINV_F(s, 0xc));
                }
                ++s->eax;
                s->esi += 0x10u;
                native_wr32(NATIVE_MINV_F(s, rowc), s->eax);
            } while (s->eax < 4u);
            if (form == 2) {
                s->x3 = _mm_setzero_ps(); /* 0x114524d5 xorps xmm3, xmm3 */
            } else {
                s->x3 = s->x6; /* movaps xmm3, xmm6 */
            }
            native_minv_det3(s, rowc, 0x18u, 0);
            s->edx = native_rd32(NATIVE_MINV_F(s, outp));
            s->eax = native_rd32(NATIVE_MINV_F(s, 0xc));
            s->ecx = native_rd32(NATIVE_MINV_F(s, 0x10));
            ++s->eax;
            if (form == 1) {
                s->x5 = _mm_mul_ss(s->x5, s->x3); /* 0x11452058 mulss xmm5, xmm3 */
                native_wr32(NATIVE_MINV_F(s, 0xc), s->eax);
                native_minv_stf(s->edx, s->x5);
            } else {
                s->x3 = _mm_mul_ss(s->x3, s->x5); /* mulss xmm3, xmm5 */
                native_wr32(NATIVE_MINV_F(s, 0xc), s->eax);
                native_minv_stf(s->edx, s->x3);
            }
            s->edx += 4u;
            native_wr32(NATIVE_MINV_F(s, outp), s->edx);
        } while (s->eax < 4u);
        ++s->ecx;
        native_wr32(NATIVE_MINV_F(s, 0x10), s->ecx);
    } while (s->ecx < 4u);
    s->x7 = native_minv_ldu(NATIVE_MINV_F(s, 0x180));
    s->eax = NATIVE_MINV_F(s, 0x78);
    s->ecx = 4u;
    do {
        s->eax += 0x10u;
        if (form == 0) {
            s->x0 = native_minv_ldu(s->eax - 0x10u);
            s->x0 = _mm_mul_ps(s->x0, s->x7); /* 0x11451bba mulps xmm0, xmm7 */
            native_minv_stu(s->eax - 0x10u, s->x0);
        } else {
            s->x1 = s->x7;
            s->x0 = native_minv_ldu(s->eax - 0x10u);
            s->x1 = _mm_mul_ps(s->x1, s->x0); /* mulps xmm1, xmm0 */
            native_minv_stu(s->eax - 0x10u, s->x1);
        }
        --s->ecx; /* sub ecx, 1; jne */
    } while (s->ecx != 0u);
}

/* The store blocks at 0x11451be3 (c = arg2 + 0x274, ret RET1) and 0x114520c6 (arg2 + 0x2d8, RET2): rows xmm0..3 to
 * [c+0x60] and the leaf 0x115b4c90 when [c+0x14] is not 0; xmm4 = SIGN after the call, or always (sign_always). */
static __forceinline int native_minv_store(native_minv_st *s, uint32_t ebp, uint32_t off, uint32_t ret, int sign_always) {
    int wrote = 0;
    s->ecx = native_rd32(ebp + 0xcu) + off;
    if (native_rd32(s->ecx + 0x14u) != 0u) {
        s->eax = native_rd32(s->ecx + 0x60u);
        native_minv_stu(s->eax, s->x0);
        native_minv_stu(s->eax + 0x10u, s->x1);
        native_minv_stu(s->eax + 0x20u, s->x2);
        native_minv_stu(s->eax + 0x30u, s->x3);
        native_wr32(s->E - 4u, ret); /* call 0x115b4c90 */
        s->eax = native_rd32(s->ecx + 0xcu);
        native_wr32(s->ecx + 0x10u, native_rd32(s->ecx + 0x10u) + 1u);
        native_wr32(s->eax + 0x24u, native_rd32(s->eax + 0x24u) + 1u);
        wrote = 1;
        s->x4 = native_minv_ld(NATIVE_MINV_SIGN);
    } else if (sign_always) {
        s->x4 = native_minv_ld(NATIVE_MINV_SIGN);
    }
    return wrote;
}

/* One shader constant c = arg2 + off as the stores read it: [c+0x14] (*flag); when not 0, [c+0xc], [c+0x60] and the
 * ranges written, [dst, +0x40), [c+0x10] and [[c+0xc]+0x24]. 0 when one is unmapped or crosses 4 GiB. */
static __inline int native_minv_slot(uint8_t *const *pt, uint32_t c, uint32_t *flag, uint32_t *dst, uint32_t *cnt) {
    if ((uint64_t)c + 0x64u > 0x100000000ull || !native_mapped(pt, c + 0x14u, 4u)) {
        return 0;
    }
    *flag = native_rd32(c + 0x14u);
    if (*flag == 0u) {
        return 1;
    }
    if (!native_mapped(pt, c + 0xcu, 8u) || !native_mapped(pt, c + 0x60u, 4u)) {
        return 0;
    }
    *dst = native_rd32(c + 0x60u);
    *cnt = native_rd32(c + 0xcu);
    return native_mapped(pt, *dst, 0x40u) && (uint64_t)*cnt + 0x28u <= 0x100000000ull && native_mapped(pt, *cnt + 0x24u, 4u);
}

/* Runs from RESUME with the registers r (EAX ECX EDX EBX ESP EBP ESI EDI) to AT_A or AT_B; pt as native_mapped.
 * Returns 0 when it declines: nothing is written then. */
static int native_minv_run(uint8_t *const *pt, const uint32_t r[8], native_minv_out *o) {
    static const uint32_t consts[6][2] = {{NATIVE_MINV_SIGN, 4u}, {NATIVE_MINV_ABS, 16u}, {NATIVE_MINV_THR, 4u},
                                          {NATIVE_MINV_EPS, 4u},  {NATIVE_MINV_ONE, 4u},  {NATIVE_MINV_MONE, 4u}};
    const uint32_t E = r[4], ebp = r[5];
    native_minv_st st, *s = &st;
    uint32_t arg2, f[2] = {0u, 0u}, dst[2] = {0u, 0u}, cnt[2] = {0u, 0u}, wr_a[7], wr_l[7], rd_a[7], nw = 0u, nr = 0u;
    uint32_t i, j, rr, c, t;
    uint8_t fl[6];

    if ((_mm_getcsr() & ~0x3fu) != 0x1f80u) {
        return 0;
    }
    if (E < NATIVE_MINV_LO || !native_mapped(pt, E - NATIVE_MINV_LO, NATIVE_MINV_LO + NATIVE_MINV_HI) ||
        (uint64_t)ebp + 0x10u > 0x100000000ull || !native_mapped(pt, ebp + 0xcu, 4u)) {
        return 0;
    }
    for (i = 0u; i < 6u; ++i) {
        if (!native_mapped(pt, consts[i][0], consts[i][1])) {
            return 0;
        }
    }
    arg2 = native_rd32(ebp + 0xcu);
    wr_a[nw] = E - NATIVE_MINV_LO, wr_l[nw++] = NATIVE_MINV_LO + NATIVE_MINV_HI;
    rd_a[nr++] = ebp + 0xcu;
    for (i = 0u; i < 2u; ++i) {
        c = arg2 + (i == 0u ? NATIVE_MINV_C1 : NATIVE_MINV_C2);
        if (!native_minv_slot(pt, c, &f[i], &dst[i], &cnt[i])) {
            return 0;
        }
        rd_a[nr++] = c + 0x14u;
        if (f[i] != 0u) {
            rd_a[nr++] = c + 0xcu;
            rd_a[nr++] = c + 0x60u;
            wr_a[nw] = dst[i], wr_l[nw++] = 0x40u;
            wr_a[nw] = c + 0x10u, wr_l[nw++] = 4u;
            wr_a[nw] = cnt[i] + 0x24u, wr_l[nw++] = 4u;
        }
    }
    for (i = 0u; i < nw; ++i) {
        for (j = 0u; j < nr; ++j) {
            if (native_overlap(wr_a[i], wr_l[i], rd_a[j], 4u)) {
                return 0;
            }
        }
    }

    s->E = E;
    /* 0x114510e9..0x11451595: M = V * P, column by column (the order of the stores does not matter: nothing of the
     * frame is read back in this block but V and P, which it does not write). */
    for (c = 0u; c < 4u; ++c) {
        for (rr = 0u; rr < 4u; ++rr) {
            const uint32_t v = NATIVE_MINV_F(s, 0x38u + 0x10u * rr), p = NATIVE_MINV_F(s, 0x100u + 4u * c);
            __m128 acc = _mm_mul_ss(native_minv_ld(v + 4u), native_minv_ld(p + 0x10u));
            acc = _mm_add_ss(acc, _mm_mul_ss(native_minv_ld(v), native_minv_ld(p)));
            acc = _mm_add_ss(acc, _mm_mul_ss(native_minv_ld(v + 8u), native_minv_ld(p + 0x20u)));
            acc = _mm_add_ss(acc, _mm_mul_ss(native_minv_ld(v + 0xcu), native_minv_ld(p + 0x30u)));
            native_minv_stf(NATIVE_MINV_F(s, 0x140u + 0x10u * rr + 4u * c), acc);
        }
    }
    s->ecx = NATIVE_MINV_F(s, 0x140);
    native_wr32(NATIVE_MINV_F(s, 0x10), s->ecx);
    s->eax = 0u;
    native_wr32(NATIVE_MINV_F(s, 0xc), s->eax); /* 0x11451576: the spill slot's last value */
    s->x7 = _mm_setzero_ps();
    s->x6 = _mm_setzero_ps();
    s->x4 = native_minv_ld(NATIVE_MINV_SIGN);
    s->x0 = s->x1 = s->x2 = s->x3 = s->x5 = _mm_setzero_ps(); /* each written before it is read */
    s->edx = s->esi = s->edi = 0u;

    /* det M (0x114515a0) and its test */
    native_minv_det4(s, 0x140u, 0xcu, 0x10u, 8u, 0x28u, 0);
    s->x6 = _mm_and_ps(s->x6, native_minv_ldu(NATIVE_MINV_ABS));
    native_minv_comiss(s->x6, native_minv_ld(NATIVE_MINV_THR), fl); /* 0x1145170f comiss xmm6, [THR] */
    o->stored = 0u;
    o->inverses = 0u;
    if (fl[0] | fl[3]) { /* jbe 0x11452615 */
        s->esi = native_rd32(ebp + 0xcu);
        s->eax = NATIVE_MINV_F(s, 0x78);
        native_wr32(E - 4u, s->eax); /* push eax */
        s->ecx = s->esi + NATIVE_MINV_C1;
        native_minv_ident4(s);
        o->eip = NATIVE_MINV_AT_A;
        o->path = 0u;
    } else {
        /* det P (0x1145171c) */
        s->eax = 0u;
        s->ecx = NATIVE_MINV_F(s, 0x100);
        s->x6 = s->x7;
        native_wr32(NATIVE_MINV_F(s, 0xc), s->eax);
        native_wr32(NATIVE_MINV_F(s, 0x10), s->ecx);
        native_minv_det4(s, 0x100u, 0xcu, 0x10u, 8u, 0x28u, 0);
        s->x1 = native_minv_ld(NATIVE_MINV_EPS);
        s->x0 = _mm_and_ps(s->x6, native_minv_ldu(NATIVE_MINV_ABS));
        native_minv_comiss(s->x1, s->x0, fl); /* 0x114518aa comiss xmm1, xmm0 */
        if (fl[0] | fl[3]) {                  /* jbe 0x114518d4 */
            native_minv_inverse(s, 0x104u, 0x28u, 0x14u, 0);
            o->inverses |= 1u;
            s->x0 = native_minv_ldu(NATIVE_MINV_F(s, 0x78));
            s->x1 = native_minv_ldu(NATIVE_MINV_F(s, 0x88));
            s->x2 = native_minv_ldu(NATIVE_MINV_F(s, 0x98));
            s->x3 = native_minv_ldu(NATIVE_MINV_F(s, 0xa8));
        } else {
            s->x0 = native_minv_ldu(NATIVE_MINV_F(s, 0x100));
            s->x1 = native_minv_ldu(NATIVE_MINV_F(s, 0x110));
            s->x2 = native_minv_ldu(NATIVE_MINV_F(s, 0x120));
            s->x3 = native_minv_ldu(NATIVE_MINV_F(s, 0x130));
        }
        o->stored |= (uint32_t)native_minv_store(s, ebp, NATIVE_MINV_C1, NATIVE_MINV_RET1, 0);

        /* det V (0x11451c11) */
        s->eax = 0u;
        s->ecx = NATIVE_MINV_F(s, 0x38);
        s->x0 = _mm_setzero_ps();
        native_wr32(NATIVE_MINV_F(s, 8), s->eax);
        s->x6 = _mm_setzero_ps();
        native_wr32(NATIVE_MINV_F(s, 0x14), s->ecx);
        native_minv_det4(s, 0x38u, 8u, 0x14u, 0x28u, 0x18u, 1);
        s->x1 = native_minv_ld(NATIVE_MINV_EPS);
        s->x0 = _mm_and_ps(s->x6, native_minv_ldu(NATIVE_MINV_ABS));
        native_minv_comiss(s->x1, s->x0, fl); /* 0x11451d9d */
        if (fl[0] | fl[3]) {                  /* jbe 0x11451dbb */
            native_minv_inverse(s, 0x3cu, 0x14u, 0x28u, 1);
            o->inverses |= 2u;
            s->x0 = native_minv_ldu(NATIVE_MINV_F(s, 0x78));
            s->x1 = native_minv_ldu(NATIVE_MINV_F(s, 0x88));
            s->x2 = native_minv_ldu(NATIVE_MINV_F(s, 0x98));
            s->x3 = native_minv_ldu(NATIVE_MINV_F(s, 0xa8));
        } else {
            s->x0 = native_minv_ldu(NATIVE_MINV_F(s, 0x38));
            s->x1 = native_minv_ldu(NATIVE_MINV_F(s, 0x48));
            s->x2 = native_minv_ldu(NATIVE_MINV_F(s, 0x58));
            s->x3 = native_minv_ldu(NATIVE_MINV_F(s, 0x68));
        }
        o->stored |= (uint32_t)native_minv_store(s, ebp, NATIVE_MINV_C2, NATIVE_MINV_RET2, 1) << 1;

        /* det M again (0x114520f4) */
        s->ecx = NATIVE_MINV_F(s, 0x140);
        s->eax = 0u;
        native_wr32(NATIVE_MINV_F(s, 0x14), s->ecx);
        s->x0 = _mm_setzero_ps();
        native_wr32(NATIVE_MINV_F(s, 8), s->eax);
        s->x6 = _mm_setzero_ps();
        native_minv_det4(s, 0x140u, 8u, 0x14u, 0x28u, 0x18u, 2);
        s->x1 = native_minv_ld(NATIVE_MINV_EPS);
        s->x0 = _mm_and_ps(s->x6, native_minv_ldu(NATIVE_MINV_ABS));
        native_minv_comiss(s->x1, s->x0, fl); /* 0x1145228d */
        if (fl[0] | fl[3]) {                  /* jbe 0x114522e1 */
            native_minv_inverse(s, 0x144u, 0x14u, 0x28u, 2);
            o->inverses |= 4u;
            for (t = 0u; t < 4u; ++t) { /* 0x114525c9..0x11452608, then `sub ecx, 1` (1 - 1) set the flags */
                s->x0 = native_minv_ldu(NATIVE_MINV_F(s, 0x78u + 0x10u * t));
                native_minv_stu(NATIVE_MINV_F(s, 0xbcu + 0x10u * t), s->x0);
            }
            fl[0] = 0u, fl[1] = 1u, fl[2] = 0u, fl[3] = 1u, fl[4] = 0u, fl[5] = 0u;
            o->path = 1u;
        } else {
            for (t = 0u; t < 4u; ++t) { /* 0x11452292..0x114522d4 */
                s->x0 = native_minv_ldu(NATIVE_MINV_F(s, 0x140u + 0x10u * t));
                native_minv_stu(NATIVE_MINV_F(s, 0xbcu + 0x10u * t), s->x0);
            }
            o->path = 2u;
        }
        s->esi = native_rd32(ebp + 0xcu);
        s->eax = NATIVE_MINV_F(s, 0xbc);
        native_wr32(E - 4u, s->eax); /* 0x114526e9 push eax */
        s->ecx = s->esi + NATIVE_MINV_C3;
        o->eip = NATIVE_MINV_AT_B;
    }
    o->r[0] = s->eax;
    o->r[1] = s->ecx;
    o->r[2] = s->edx;
    o->r[3] = r[3];
    o->r[4] = E - 4u;
    o->r[5] = ebp;
    o->r[6] = s->esi;
    o->r[7] = s->edi;
    memcpy(o->fl, fl, 6u);
    _mm_storeu_ps((float *)o->xmm[0], s->x0);
    _mm_storeu_ps((float *)o->xmm[1], s->x1);
    _mm_storeu_ps((float *)o->xmm[2], s->x2);
    _mm_storeu_ps((float *)o->xmm[3], s->x3);
    _mm_storeu_ps((float *)o->xmm[4], s->x4);
    _mm_storeu_ps((float *)o->xmm[5], s->x5);
    _mm_storeu_ps((float *)o->xmm[6], s->x6);
    _mm_storeu_ps((float *)o->xmm[7], s->x7);
    return 1;
}

#endif /* ROME2_NATIVE_MATRIX_INVERSES_H */
