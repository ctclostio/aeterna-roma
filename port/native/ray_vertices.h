/*
 * ray_vertices.h - native C for 0x113e1550 (unknown_calls_concat44 in the image's function index): for each index i of
 * a range, m points along the float pair i of an array, each stored as a 28-byte record; a point at or past a bound
 * gets its second float from 0x11368fd0 (heightfield_sample_blended_height_11368fd0 in the index) and, when a weight
 * is above 0, its first three floats from 0x11359a80 (water_wave_grid_displace_point_xz_11359a80). thiscall, one stack
 * argument (`ret 4`). Its callers: 0x11395830 (job_pool_parallel_for_range_dispatch_wait) at 0x1139585b, with a copy of
 * its range in its frame, and 0x11414540 at 0x1141454a (ECX = [esi+0x2c], the argument esi + 0x20).
 *
 * What the bytes show (each step of the code below cites the instruction it follows):
 *   this    ECX at the entry (EBX from 0x113e155d): +0 an object whose +8 is the records' base (0: no record is
 *           stored; read again for each point), +4 n, +8 a pointer to the pair array's base, +0xc a byte array,
 *           +0x10 a float bound, +0x14 m (read again after each point), +0x18 and +0x1c two floats added to each
 *           point, +0x20 and +0x24 two float bounds, +0x28 and +0x2c dwords pushed to the calls, +0x30 a pointer Q:
 *           P = [Q+0xc] is stored at S+0x30 (P+0x10 a float and P+0x70 the ECX of 0x11359a80's call)
 *   arg     {first, end}: i runs from first while i != end ([arg+4] read again after each i)
 *   per i   px, py = the floats at arr + 8 * i (32-bit address arithmetic), arr = [[this+8]]; t = 0.0f, the step
 *           s = [0x1173e2c4] (0.5f), the limit [0x1175810c] (2048.0f), k = 0x40; when n != 0, a loop of j = 0, j += k
 *           while j < n - 1 adds ((double)k + {0.0, 2^32}[k >> 31] -> float) * s to t (cvtdq2pd, addsd with the
 *           table at 0x1173e300, cvtpd2ps, mulss, addss) and, when the limit > s (comiss), doubles s and halves k
 *           down to 4 (shr; cmp 4; cmovbe). Then, when the byte [0x120fb808] is 0 and either [0x120fb7b8] is 0 or
 *           the byte [[this+0xc] + i] is not 0, the full points below; else the simple points.
 *   point j (j = 0..m-1; c counts points from n and is compared with k): x = t * px + [this+0x18], y = t * py +
 *           [this+0x1c] (mulss, addss).
 *           simple  the record {x, 0, y, x, 0, y, 1.0f};
 *           full    when [this+0x10] > t (comiss) the same record; else x and y are added the other way round
 *                   (addss xmm5, xmm4), d2 = (t*py)^2 + (t*px)^2, the weight w is [0x1173e2d0] (1.0f) when
 *                   [this+0x20] > d2, 0 when d2 >= [this+0x24], else 1.0f - (q - [0x117580f4]) * [0x1176b2dc] with q
 *                   the float whose bits are ((bits(d2) - 0x3f800000) sar 1) + 0x3f800000 (200.0f and 0.0025f in the
 *                   image); 0x11368fd0 is called (thiscall: ECX = P, [this+0x28], [this+0x2c], the address S+0x50 of
 *                   {x, y}, w; `ret 0x10`; a float in ST0), h = its result (fstp), and the record is {x, h, y, x, h,
 *                   y, w}, or, when w > 0, its first three floats are the three that 0x11359a80 writes (thiscall:
 *                   ECX = [P+0x70], the address S+0xa4, [this+0x28], the address S+0x8c of {x, h, y}, [P+0x10] * w;
 *                   `ret 0x10`; EAX = the address it wrote).
 *           After each point t += s; when c == k (cmp edx, esi), s doubles and k halves down to 4 if the limit > s
 *           (comiss), and c becomes 0 either way; then c += 1. c is n at the first point of each i.
 *   record  28 bytes at base + 4 * (7 * (m * i + j)) (imul, lea, sub: 32-bit arithmetic): movups, movq, mov from the
 *           frame copy of it.
 *
 * The frame, at S = ESP after the prologue: S = ((E - 4) & ~15) - 0xb0 with E = ESP at the entry, EBP = E - 4:
 *   S+0 saved EDI;  S+4 saved ESI;  S+8 saved EBX;  S+0x10 w, then m (simple points);  S+0x14 i;  S+0x18 n, then c
 *   (the base, at a full point below the bound);  S+0x1c s;  S+0x20 t;  S+0x24 j (full points);  S+0x28 px;  S+0x2c
 *   py, then the base (simple points);  S+0x30 P;  S+0x34..0x4c and S+0x60..0x78 the record before it is copied;
 *   S+0x50 x, S+0x54 y;  S+0x58 q;  S+0x5c h;  S+0x8c..0x94 {x, h, y};  S+0xa0 y;  S+0xa4..0xac what 0x11359a80
 *   writes;  EBP+0 saved EBP;  EBP+4 the return address;  EBP+8 arg. Below S: the pushes of the two calls (S-16..S-4;
 *   S-4 first EAX at 0x113e178b).
 *
 * The stand-in (live_native.c) runs from the entry and from the returns of the two calls (RESUME_H, RESUME_W):
 * every write and read in the original's order at the original's addresses (the frame included), the registers,
 * flags and XMM registers as the original has them, every SSE operation as the same instruction on the same values
 * (comiss included), the fstp at 0x113e17ff as the includer runs it (native_rays_fstp). It ends at the `ret 4`, or
 * hands the function back to its lifted form at:
 *   0x113e17ef  the call of 0x11368fd0 (the lifted function makes it; its return comes back here at RESUME_H)
 *   0x113e184f  a weight above 0, before 0x11359a80's call (the lifted function reads P and calls; RESUME_W)
 *   0x113e1580  an i whose pair, pointer to the pairs or byte [[this+0xc] + i] (when it is read) is unmapped, and
 *               when the budget of steps is spent
 *   0x113e15d4  the loop on k when the budget is spent
 *   0x113e1660, 0x113e1960  a point whose object +8 is unmapped, and when the budget is spent
 *   0x113e16cb, 0x113e19b9, 0x113e18c7  a record that is unmapped, crosses 4 GiB or lies over the frame
 * with the state the original has there (the lifted function faults where the original does). Before writing
 * anything it declines (0) a state whose MXCSR is not 0x1f80 (sticky flags aside), whose ESP and EBP do not make
 * the frame above (at RESUME_H and RESUME_W), whose frame [S-16, EBP+12), this's 0x34 bytes, arg's 8 bytes, the
 * image constants or the bytes 0x120fb808 and 0x120fb7b8 are unmapped, whose this lies over the frame, whose
 * frame lies over either byte, whose [Q+0xc] (at the entry), object +8 (at the resumes) or [EAX, EAX+12) (at
 * RESUME_W) is unmapped. The frame and this do not meet, so every value read from them is the one written here;
 * a record never meets the frame, so the base read back from S+0x18 or S+0x2c is the one stored there. Anything
 * else is read where and when the original reads it: a record over this, the object, the range, the pairs or the
 * byte array changes what the next read gives, as in the original. The includer checks that the x87 control word
 * masks every exception at RESUME_H.
 */
#ifndef ROME2_NATIVE_RAY_VERTICES_H
#define ROME2_NATIVE_RAY_VERTICES_H

#include <emmintrin.h>

#include "native_guest.h"

#define NATIVE_RAYS_ENTRY 0x113e1550u
#define NATIVE_RAYS_RESUME_H 0x113e17f4u /* return from 0x113e17ef call 0x11368fd0 */
#define NATIVE_RAYS_RESUME_W 0x113e187du /* return from 0x113e1878 call 0x11359a80 */
#define NATIVE_RAYS_AT_OUTER 0x113e1580u
#define NATIVE_RAYS_AT_STEP 0x113e15d4u
#define NATIVE_RAYS_AT_FULL 0x113e1660u
#define NATIVE_RAYS_AT_NEAR_REC 0x113e16cbu
#define NATIVE_RAYS_AT_HEIGHT 0x113e17efu
#define NATIVE_RAYS_AT_DISPLACE 0x113e184fu
#define NATIVE_RAYS_AT_FAR_REC 0x113e18c7u
#define NATIVE_RAYS_AT_SIMPLE 0x113e1960u
#define NATIVE_RAYS_AT_SIMPLE_REC 0x113e19b9u
#define NATIVE_RAYS_HEIGHT_FN 0x11368fd0u
#define NATIVE_RAYS_DISPLACE_FN 0x11359a80u
#define NATIVE_RAYS_STEP0 0x1173e2c4u  /* 0x113e158e movss xmm2, [0x1173e2c4]: 0.5f in the image */
#define NATIVE_RAYS_ONE 0x1173e2d0u    /* 0x113e1770 movss xmm1, [0x1173e2d0]: 1.0f */
#define NATIVE_RAYS_U2D 0x1173e300u    /* 0x113e15e4 addsd xmm0, [eax*8 + 0x1173e300]: {0.0, 2^32} */
#define NATIVE_RAYS_LIMIT 0x1175810cu  /* 0x113e1596 movss xmm7, [0x1175810c]: 2048.0f */
#define NATIVE_RAYS_BIAS 0x117580f4u   /* 0x113e17a7 subss xmm0, [0x117580f4]: 200.0f */
#define NATIVE_RAYS_SCALE 0x1176b2dcu  /* 0x113e17b7 mulss xmm0, [0x1176b2dc]: 0.0025f */
#define NATIVE_RAYS_FLAG_A 0x120fb808u /* 0x113e162a cmp byte [0x120fb808], 0 (.data) */
#define NATIVE_RAYS_FLAG_B 0x120fb7b8u /* 0x113e1637 cmp byte [0x120fb7b8], 0 (.data) */
#define NATIVE_RAYS_MAX 0x400000u      /* live_native.c's budget: steps (an i, a turn of the loop on k, a point) in one run */

/* The flags at the stand-in's end: those of `cmp a, b` (sub), `test a, a` (logic), `add a, b`, or the packed form
 * lift_flags_unpack takes of a comiss (bits 15..8 SF:ZF:0:AF:0:PF:1:CF, bit 0 OF): a > b 0x0200, a == b 0x4200 (the
 * hand-backs after a comiss follow a branch on "above" or on "below" not taken). */
enum { NATIVE_RAYS_FL_SUB, NATIVE_RAYS_FL_LOGIC, NATIVE_RAYS_FL_ADD, NATIVE_RAYS_FL_PACK };
#define NATIVE_RAYS_PACK_GT 0x0200u
#define NATIVE_RAYS_PACK_EQ 0x4200u

typedef struct native_rays_out {
    uint32_t r[8]; /* EAX ECX EDX EBX ESP EBP ESI EDI */
    uint32_t eip;  /* the return address (done), or where the lifted function goes on */
    uint32_t done; /* 1: the function returned (`ret 4`); 0: handed back at eip */
    uint32_t fl_kind, fl_a, fl_b;
    uint8_t xmm[8][16];
    uint32_t rows, near_pts, far_pts, simple_pts; /* i walked; full points below the bound, full points at or past it, simple points */
} native_rays_out;

/* fstp dword [addr], as the includer runs that instruction (the x87 unit holds the guest's x87 state). */
static void native_rays_fstp(uint32_t addr);

static __inline __m128 native_rays_ld(uint32_t addr) {
    return _mm_load_ss((const float *)NATIVE_GP(addr));
}

static __inline void native_rays_st(uint32_t addr, __m128 v) {
    _mm_store_ss((float *)NATIVE_GP(addr), v);
}

static __inline __m128 native_rays_ldq(uint32_t addr) { /* movq xmm, qword [addr] */
    return _mm_castsi128_ps(_mm_loadl_epi64((const __m128i *)NATIVE_GP(addr)));
}

static __inline void native_rays_stq(uint32_t addr, __m128 v) { /* movq qword [addr], xmm */
    _mm_storel_epi64((__m128i *)NATIVE_GP(addr), _mm_castps_si128(v));
}

/* Runs from eip (the entry or a resume point) with the registers r and XMM registers xmm, at most budget steps (an i,
 * a turn of the loop on k, a point) before it hands back. 0: declined (nothing written). 1: o holds the state at
 * o->eip. */
static int native_rays_run(uint8_t *const *pt, uint32_t eip, const uint32_t r[8], const uint8_t xmm[8][16], uint32_t budget,
                           native_rays_out *o) {
    uint32_t eax = r[0], ecx = r[1], edx = r[2], ebx = r[3], ebp = r[5], esi = r[6], edi = r[7], S, F, v, a;
    uint32_t fl_kind = NATIVE_RAYS_FL_SUB, fl_a = 0u, fl_b = 0u, esp_h;
    __m128 x0, x1, x2, x3, x4, x5, x6, x7, t;
    __m128d d0;
#define NR_MAPPED(p, n) native_mapped(pt, (p), (n))
#define NR_FRAME(p, n) native_overlap((p), (n), S - 0x10u, F) /* [p, p + n) meets the frame [S - 16, EBP + 12) */
#define NR_REC_BAD(p) (!NR_MAPPED((p), 0x1cu) || NR_FRAME((p), 0x1cu))
#define NR_FL(k, x, y) (fl_kind = (k), fl_a = (x), fl_b = (y))
#define NR_HAND(at)                                                                                                    \
    do {                                                                                                               \
        o->eip = (at);                                                                                                 \
        goto handed;                                                                                                   \
    } while (0)

    x0 = _mm_loadu_ps((const float *)xmm[0]);
    x1 = _mm_loadu_ps((const float *)xmm[1]);
    x2 = _mm_loadu_ps((const float *)xmm[2]);
    x3 = _mm_loadu_ps((const float *)xmm[3]);
    x4 = _mm_loadu_ps((const float *)xmm[4]);
    x5 = _mm_loadu_ps((const float *)xmm[5]);
    x6 = _mm_loadu_ps((const float *)xmm[6]);
    x7 = _mm_loadu_ps((const float *)xmm[7]);
    o->rows = o->near_pts = o->far_pts = o->simple_pts = 0u;
    o->done = 0u;

    /* The frame, from where the state is. */
    if (eip == NATIVE_RAYS_ENTRY) {
        ebp = r[4] - 4u;
        ebx = ecx;
    } else if (eip != NATIVE_RAYS_RESUME_H && eip != NATIVE_RAYS_RESUME_W) {
        return 0;
    }
    if (ebp < 0x100u || ebp > 0xfffffff0u) {
        return 0;
    }
    S = (ebp & ~0xfu) - 0xb0u;
    F = ebp + 0xcu - (S - 0x10u);
    if (eip != NATIVE_RAYS_ENTRY && r[4] != S) {
        return 0;
    }
    if ((_mm_getcsr() & ~0x3fu) != 0x1f80u) { /* an exception unmasked, or another rounding: the lifted function */
        return 0;
    }
    if (!NR_MAPPED(S - 0x10u, F) || !NR_MAPPED(ebx, 0x34u) || NR_FRAME(ebx, 0x34u) || !NR_MAPPED(NATIVE_RAYS_STEP0, 4u) ||
        !NR_MAPPED(NATIVE_RAYS_ONE, 4u) || !NR_MAPPED(NATIVE_RAYS_U2D, 0x10u) || !NR_MAPPED(NATIVE_RAYS_LIMIT, 4u) ||
        !NR_MAPPED(NATIVE_RAYS_BIAS, 4u) || !NR_MAPPED(NATIVE_RAYS_SCALE, 4u) || !NR_MAPPED(NATIVE_RAYS_FLAG_A, 1u) ||
        !NR_MAPPED(NATIVE_RAYS_FLAG_B, 1u) || NR_FRAME(NATIVE_RAYS_FLAG_A, 1u) || NR_FRAME(NATIVE_RAYS_FLAG_B, 1u) ||
        !NR_MAPPED(native_rd32(ebp + 8u), 8u)) {
        return 0;
    }
    if (eip == NATIVE_RAYS_ENTRY) {
        if (!NR_MAPPED(native_rd32(ebx + 0x30u) + 0xcu, 4u)) {
            return 0;
        }
    } else if (!NR_MAPPED(native_rd32(ebx) + 8u, 4u) || (eip == NATIVE_RAYS_RESUME_W && !NR_MAPPED(eax, 0xcu))) {
        return 0;
    }
    if (eip == NATIVE_RAYS_RESUME_H) {
        goto at_17f4;
    }
    if (eip == NATIVE_RAYS_RESUME_W) {
        goto at_187d;
    }

    /* 0x113e1550 push ebp; mov ebp, esp; and esp, -16; sub esp, 0xa4; push ebx; mov ebx, ecx; push esi; push edi */
    native_wr32(ebp, r[5]);
    native_wr32(S + 8u, r[3]);
    native_wr32(S + 4u, esi);
    native_wr32(S, edi);
    eax = native_rd32(ebx + 0x30u); /* mov eax, [ebx+0x30]; mov eax, [eax+0xc]; mov [esp+0x30], eax */
    eax = native_rd32(eax + 0xcu);
    native_wr32(S + 0x30u, eax);
    eax = native_rd32(ebp + 8u); /* mov eax, [ebp+8]; mov ecx, [eax]; mov [esp+0x14], ecx; cmp ecx, [eax+4]; je 1a48 */
    ecx = native_rd32(eax);
    native_wr32(S + 0x14u, ecx);
    v = native_rd32(eax + 4u);
    NR_FL(NATIVE_RAYS_FL_SUB, ecx, v);
    if (ecx == v) {
        goto at_1a48;
    }

at_1580: /* ecx = i; the flags of the cmp that led here are in fl_* */
    if (budget == 0u) {
        NR_HAND(NATIVE_RAYS_AT_OUTER);
    }
    v = native_rd32(ebx + 8u);
    if (!NR_MAPPED(v, 4u)) {
        NR_HAND(NATIVE_RAYS_AT_OUTER);
    }
    a = native_rd32(v) + 8u * ecx;
    if (!NR_MAPPED(a, 4u) || !NR_MAPPED(a + 4u, 4u)) {
        NR_HAND(NATIVE_RAYS_AT_OUTER);
    }
    if (*NATIVE_GP(NATIVE_RAYS_FLAG_A) == 0u && *NATIVE_GP(NATIVE_RAYS_FLAG_B) != 0u &&
        !NR_MAPPED(ecx + native_rd32(ebx + 0xcu), 1u)) {
        NR_HAND(NATIVE_RAYS_AT_OUTER);
    }
    --budget;
    ++o->rows;
    eax = native_rd32(ebx + 8u); /* mov eax, [ebx+8]; xorps xmm3, xmm3; mov edx, [ebx+4]; mov esi, 0x40 */
    x3 = _mm_setzero_ps();
    edx = native_rd32(ebx + 4u);
    esi = 0x40u;
    x2 = native_rays_ld(NATIVE_RAYS_STEP0); /* movss xmm2, [0x1173e2c4]; movss xmm7, [0x1175810c]; mov eax, [eax] */
    x7 = native_rays_ld(NATIVE_RAYS_LIMIT);
    eax = native_rd32(eax);
    native_rays_st(S + 0x20u, x3); /* movss [esp+0x20], xmm3; movss [esp+0x1c], xmm2; mov [esp+0x18], edx */
    native_rays_st(S + 0x1cu, x2);
    native_wr32(S + 0x18u, edx);
    x0 = native_rays_ld(eax + 8u * ecx); /* movss xmm0, [eax+ecx*8]; movss xmm5, [eax+ecx*8+4] */
    x5 = native_rays_ld(eax + 8u * ecx + 4u);
    native_rays_st(S + 0x28u, x0); /* movss [esp+0x28], xmm0; movss [esp+0x2c], xmm5 */
    native_rays_st(S + 0x2cu, x5);
    if (edx == 0u) { /* test edx, edx; je 162a */
        goto at_162a;
    }
    edi = edx - 1u; /* lea edi, [edx-1]; xor ecx, ecx; test edi, edi; je 1626 */
    ecx = 0u;
    if (edi == 0u) {
        goto at_1626;
    }
    NR_FL(NATIVE_RAYS_FL_LOGIC, edi, 0u);

at_15d4: /* the loop on k (esi): ecx = j, edi = n - 1 */
    if (budget == 0u) {
        NR_HAND(NATIVE_RAYS_AT_STEP);
    }
    --budget;
    {
        int above;
        x0 = _mm_castsi128_ps(_mm_cvtsi32_si128((int)esi)); /* movd xmm0, esi; mov eax, esi; cvtdq2pd xmm0, xmm0 */
        eax = esi;
        d0 = _mm_cvtepi32_pd(_mm_castps_si128(x0));
        eax >>= 31;                    /* shr eax, 0x1f */
        above = _mm_comigt_ss(x7, x2); /* comiss xmm7, xmm2 */
        d0 = _mm_add_sd(d0, _mm_load_sd((const double *)NATIVE_GP(NATIVE_RAYS_U2D + 8u * eax))); /* addsd */
        x0 = _mm_cvtpd_ps(d0);   /* cvtpd2ps xmm0, xmm0 */
        x0 = _mm_mul_ss(x0, x2); /* mulss xmm0, xmm2; addss xmm3, xmm0; jbe 160e */
        x3 = _mm_add_ss(x3, x0);
        if (above) {
            eax = esi; /* mov eax, esi; movaps xmm0, xmm2; shr eax, 1; addss xmm2, xmm0; cmp esi, 4; cmovbe eax, esi */
            x0 = x2;
            eax >>= 1;
            x2 = _mm_add_ss(x2, x0);
            if (esi <= 4u) {
                eax = esi;
            }
            esi = eax; /* mov esi, eax */
        }
    }
    ecx += esi; /* add ecx, esi; cmp ecx, edi; jb 15d4 */
    NR_FL(NATIVE_RAYS_FL_SUB, ecx, edi);
    if (ecx < edi) {
        goto at_15d4;
    }
    x0 = native_rays_ld(S + 0x28u); /* movss xmm0, [esp+0x28]; movss [esp+0x20], xmm3; movss [esp+0x1c], xmm2 */
    native_rays_st(S + 0x20u, x3);
    native_rays_st(S + 0x1cu, x2);

at_1626:
    ecx = native_rd32(S + 0x14u); /* mov ecx, [esp+0x14] */

at_162a:
    if (*NATIVE_GP(NATIVE_RAYS_FLAG_A) != 0u) { /* cmp byte [0x120fb808], 0; jne 194d */
        goto at_194d;
    }
    if (*NATIVE_GP(NATIVE_RAYS_FLAG_B) != 0u) { /* cmp byte [0x120fb7b8], 0; je 164d */
        eax = native_rd32(ebx + 0xcu);          /* mov eax, [ebx+0xc]; cmp byte [ecx+eax], 0; je 194d */
        if (*NATIVE_GP(ecx + eax) == 0u) {
            goto at_194d;
        }
    }
    edi = native_rd32(ebx + 0x14u); /* mov edi, [ebx+0x14]; xor ecx, ecx; mov [esp+0x24], ecx; test edi, edi; je 1a33 */
    ecx = 0u;
    native_wr32(S + 0x24u, ecx);
    NR_FL(NATIVE_RAYS_FL_LOGIC, edi, 0u);
    if (edi == 0u) {
        goto at_1a33;
    }

at_1660: /* a full point: ecx = j, edx = c, edi = m; xmm0 = px, xmm5 = py, xmm2 = s, xmm3 = t, xmm7 the limit */
    if (budget == 0u || !NR_MAPPED(native_rd32(ebx) + 8u, 4u)) {
        NR_HAND(NATIVE_RAYS_AT_FULL);
    }
    --budget;
    x6 = native_rays_ld(ebx + 0x1cu); /* movss xmm6, [ebx+0x1c]; movaps xmm4, xmm3; mulss xmm4, xmm0; movaps xmm1, xmm3 */
    x4 = x3;
    x4 = _mm_mul_ss(x4, x0);
    x1 = x3;
    x0 = native_rays_ld(ebx + 0x10u); /* movss xmm0, [ebx+0x10]; comiss xmm0, xmm3; mulss xmm1, xmm5 */
    {
        const int above = _mm_comigt_ss(x0, x3);
        x1 = _mm_mul_ss(x1, x5);
        x5 = native_rays_ld(ebx + 0x18u); /* movss xmm5, [ebx+0x18]; jbe 173a */
        if (!above) {
            goto at_173a;
        }
    }
    ++o->near_pts;
    eax = native_rd32(ebx); /* mov eax, [ebx]; addss xmm4, xmm5; addss xmm1, xmm6 */
    x4 = _mm_add_ss(x4, x5);
    x1 = _mm_add_ss(x1, x6);
    native_wr32(S + 0x70u, 0u); /* mov dword [esp+0x70], 0; [esp+0x64], 0; [esp+0x78], 0x3f800000 */
    native_wr32(S + 0x64u, 0u);
    native_wr32(S + 0x78u, 0x3f800000u);
    eax = native_rd32(eax + 8u); /* mov eax, [eax+8] */
    native_rays_st(S + 0x6cu, x4); /* movss [esp+0x6c], xmm4; [esp+0x74], xmm1; [esp+0x60], xmm4; [esp+0x68], xmm1 */
    native_rays_st(S + 0x74u, x1);
    native_rays_st(S + 0x60u, x4);
    native_rays_st(S + 0x68u, x1);
    native_wr32(S + 0x18u, eax); /* mov [esp+0x18], eax; test eax, eax; je 1700 */
    if (eax != 0u) {
        v = edi * native_rd32(S + 0x14u) + ecx;
        if (NR_REC_BAD(eax + 4u * (8u * v - v))) {
            NR_FL(NATIVE_RAYS_FL_LOGIC, eax, 0u);
            NR_HAND(NATIVE_RAYS_AT_NEAR_REC);
        }
        edi *= native_rd32(S + 0x14u); /* imul edi, [esp+0x14]; movups xmm0, [esp+0x60]; add edi, ecx */
        x0 = _mm_loadu_ps((const float *)NATIVE_GP(S + 0x60u));
        edi += ecx;
        ecx = 8u * edi - edi; /* lea ecx, [edi*8]; sub ecx, edi; mov edi, [esp+0x18] */
        edi = native_rd32(S + 0x18u);
        _mm_storeu_ps((float *)NATIVE_GP(eax + 4u * ecx), x0); /* movups [eax+ecx*4], xmm0 */
        x0 = native_rays_ldq(S + 0x70u);                       /* movq xmm0, [esp+0x70]; movq [eax+ecx*4+0x10], xmm0 */
        native_rays_stq(eax + 4u * ecx + 0x10u, x0);
        eax = native_rd32(S + 0x78u); /* mov eax, [esp+0x78]; mov [edi+ecx*4+0x18], eax; mov ecx, [esp+0x24] */
        native_wr32(edi + 4u * ecx + 0x18u, eax);
        ecx = native_rd32(S + 0x24u);
    }
    x0 = x2; /* 0x113e1700 movaps xmm0, xmm2; addss xmm3, xmm0; movss [esp+0x20], xmm3 */
    x3 = _mm_add_ss(x3, x0);
    native_rays_st(S + 0x20u, x3);
    if (edx != esi) { /* cmp edx, esi; jne 1921 */
        goto at_1921;
    }
    if (_mm_comigt_ss(x7, x2)) { /* comiss xmm7, xmm2; jbe 1733 */
        eax = esi;               /* mov eax, esi; movaps xmm1, xmm2; shr eax, 1; addss xmm1, xmm2; cmp esi, 4 */
        x1 = x2;
        eax >>= 1;
        x1 = _mm_add_ss(x1, x2);
        if (esi <= 4u) { /* cmovbe eax, esi; mov esi, eax; movss [esp+0x1c], xmm1 */
            eax = esi;
        }
        esi = eax;
        native_rays_st(S + 0x1cu, x1);
    }
    edx = 0u; /* xor edx, edx; jmp 1921 */
    goto at_1921;

at_173a: /* a full point at or past the bound */
    ++o->far_pts;
    edi *= native_rd32(S + 0x14u); /* imul edi, [esp+0x14]; addss xmm5, xmm4; movss xmm0, [ebx+0x20]; addss xmm6, xmm1 */
    x5 = _mm_add_ss(x5, x4);
    x0 = native_rays_ld(ebx + 0x20u);
    x6 = _mm_add_ss(x6, x1);
    x1 = _mm_mul_ss(x1, x1); /* mulss xmm1, xmm1; mulss xmm4, xmm4; add edi, ecx */
    x4 = _mm_mul_ss(x4, x4);
    edi += ecx;
    _mm_storeu_ps((float *)NATIVE_GP(S + 0x60u), x5); /* movaps [esp+0x60], xmm5; movss [esp+0x50], xmm5 */
    native_rays_st(S + 0x50u, x5);
    x1 = _mm_add_ss(x1, x4);       /* addss xmm1, xmm4; movss [esp+0x54], xmm6 */
    native_rays_st(S + 0x54u, x6);
    if (_mm_comigt_ss(x0, x1)) { /* comiss xmm0, xmm1; jbe 177a */
        x1 = native_rays_ld(NATIVE_RAYS_ONE); /* movss xmm1, [0x1173e2d0]; jmp 17ce */
        NR_FL(NATIVE_RAYS_FL_PACK, NATIVE_RAYS_PACK_GT, 0u);
        goto at_17ce;
    }
    t = native_rays_ld(ebx + 0x24u);
    if (_mm_comige_ss(x1, t)) { /* comiss xmm1, [ebx+0x24]; jb 1785 */
        NR_FL(NATIVE_RAYS_FL_PACK, _mm_comigt_ss(x1, t) ? NATIVE_RAYS_PACK_GT : NATIVE_RAYS_PACK_EQ, 0u);
        x1 = _mm_setzero_ps(); /* xorps xmm1, xmm1; jmp 17ce */
        goto at_17ce;
    }
    native_rays_st(S + 0x10u, x1); /* movss [esp+0x10], xmm1; push eax; mov eax, [esp+0x14] */
    native_wr32(S - 4u, eax);
    eax = native_rd32(S + 0x10u);
    eax -= 0x3f800000u;                     /* sub eax, 0x3f800000 */
    eax = (uint32_t)((int32_t)eax >> 1);    /* sar eax, 1 */
    NR_FL(NATIVE_RAYS_FL_ADD, eax, 0x3f800000u);
    eax += 0x3f800000u;                     /* add eax, 0x3f800000 */
    native_wr32(S + 0x58u, eax);            /* mov [esp+0x5c], eax (ESP = S - 4); pop eax */
    eax = native_rd32(S - 4u);
    x0 = native_rays_ld(S + 0x58u); /* movss xmm0, [esp+0x58]; subss xmm0, [0x117580f4]; movss xmm1, [0x1173e2d0] */
    x0 = _mm_sub_ss(x0, native_rays_ld(NATIVE_RAYS_BIAS));
    x1 = native_rays_ld(NATIVE_RAYS_ONE);
    x0 = _mm_mul_ss(x0, native_rays_ld(NATIVE_RAYS_SCALE)); /* mulss xmm0, [0x1176b2dc]; subss xmm1, xmm0 */
    x1 = _mm_sub_ss(x1, x0);
    x0 = native_rays_ld(S + 0x50u); /* movss xmm0, [esp+0x50]; movaps [esp+0x60], xmm0 */
    _mm_storeu_ps((float *)NATIVE_GP(S + 0x60u), x0);

at_17ce: /* xmm1 = w; push ecx; mov ecx, [esp+0x34]; lea eax, [esp+0x54]; movss [esp], xmm1 */
    native_wr32(S - 4u, ecx);
    ecx = native_rd32(S + 0x30u);
    eax = S + 0x50u;
    native_rays_st(S - 4u, x1);
    native_wr32(S - 8u, eax);                         /* push eax */
    native_wr32(S - 0xcu, native_rd32(ebx + 0x2cu)); /* push dword [ebx+0x2c]; movss [esp+0x1c], xmm1 */
    native_rays_st(S + 0x10u, x1);
    native_wr32(S - 0x10u, native_rd32(ebx + 0x28u)); /* push dword [ebx+0x28]; movss [esp+0x5c], xmm1 */
    native_rays_st(S + 0x4cu, x1);
    esp_h = S - 0x10u; /* call 0x11368fd0: the lifted function makes it */
    o->eip = NATIVE_RAYS_AT_HEIGHT;
    goto handed_esp;

at_17f4: /* RESUME_H: ESP = S, ST0 the result */
    x2 = _mm_loadu_ps((const float *)NATIVE_GP(S + 0x60u)); /* movaps xmm2, [esp+0x60]; movss xmm0, [esp+0x54] */
    x0 = native_rays_ld(S + 0x54u);
    native_rays_fstp(S + 0x5cu);    /* fstp dword [esp+0x5c]; movss xmm1, [esp+0x5c] */
    x1 = native_rays_ld(S + 0x5cu);
    native_rays_st(S + 0x8cu, x2);  /* movss [esp+0x8c], xmm2; movss [esp+0xa0], xmm0; mov eax, [esp+0xa0] */
    native_rays_st(S + 0xa0u, x0);
    eax = native_rd32(S + 0xa0u);
    x2 = _mm_unpacklo_ps(x2, x1);   /* unpcklps xmm2, xmm1; movss [esp+0x90], xmm1; movss xmm1, [esp+0x10] */
    native_rays_st(S + 0x90u, x1);
    x1 = native_rays_ld(S + 0x10u);
    native_rays_st(S + 0x94u, x0);  /* movss [esp+0x94], xmm0; xorps xmm0, xmm0; comiss xmm1, xmm0 */
    x0 = _mm_setzero_ps();
    {
        const int above = _mm_comigt_ss(x1, x0);
        native_wr32(S + 0x48u, eax); /* mov [esp+0x48], eax; movq [esp+0x40], xmm2; jbe 189f */
        native_rays_stq(S + 0x40u, x2);
        if (above) {
            NR_FL(NATIVE_RAYS_FL_PACK, NATIVE_RAYS_PACK_GT, 0u);
            NR_HAND(NATIVE_RAYS_AT_DISPLACE);
        }
    }
    native_rays_stq(S + 0x34u, x2); /* 0x113e189f movq [esp+0x34], xmm2; mov [esp+0x3c], eax */
    native_wr32(S + 0x3cu, eax);
    goto at_18a9;

at_187d: /* RESUME_W: ESP = S, EAX = what 0x11359a80 wrote */
    x0 = native_rays_ld(eax); /* movss xmm0, [eax]; movss [esp+0x34], xmm0; and +4, +8 likewise */
    native_rays_st(S + 0x34u, x0);
    x0 = native_rays_ld(eax + 4u);
    native_rays_st(S + 0x38u, x0);
    x0 = native_rays_ld(eax + 8u);
    native_rays_st(S + 0x3cu, x0);

at_18a9: /* edi = m * i + j */
    x1 = native_rays_ld(S + 0x1cu); /* movss xmm1, [esp+0x1c]; mov eax, [ebx]; movaps xmm3, xmm1 */
    eax = native_rd32(ebx);
    x3 = x1;
    x3 = _mm_add_ss(x3, native_rays_ld(S + 0x20u)); /* addss xmm3, [esp+0x20]; mov edx, [eax+8]; movss [esp+0x20], xmm3 */
    edx = native_rd32(eax + 8u);
    native_rays_st(S + 0x20u, x3);
    if (edx != 0u) { /* test edx, edx; je 18ed */
        if (NR_REC_BAD(edx + 4u * (8u * edi - edi))) {
            NR_FL(NATIVE_RAYS_FL_LOGIC, edx, 0u);
            NR_HAND(NATIVE_RAYS_AT_FAR_REC);
        }
        x0 = _mm_loadu_ps((const float *)NATIVE_GP(S + 0x34u)); /* movups xmm0, [esp+0x34]; mov eax, [esp+0x4c] */
        eax = native_rd32(S + 0x4cu);
        ecx = 8u * edi - edi; /* lea ecx, [edi*8]; sub ecx, edi; movups [edx+ecx*4], xmm0 */
        _mm_storeu_ps((float *)NATIVE_GP(edx + 4u * ecx), x0);
        x0 = native_rays_ldq(S + 0x44u); /* movq xmm0, [esp+0x44]; movq [edx+ecx*4+0x10], xmm0 */
        native_rays_stq(edx + 4u * ecx + 0x10u, x0);
        native_wr32(edx + 4u * ecx + 0x18u, eax); /* mov [edx+ecx*4+0x18], eax */
    }
    edx = native_rd32(S + 0x18u); /* 0x113e18ed mov edx, [esp+0x18]; movss xmm7, [0x1175810c]; cmp edx, esi; jne 191d */
    x7 = native_rays_ld(NATIVE_RAYS_LIMIT);
    if (edx == esi) {
        if (_mm_comigt_ss(x7, x1)) { /* comiss xmm7, xmm1; jbe 191b */
            eax = esi;               /* mov eax, esi; movaps xmm0, xmm1; shr eax, 1; addss xmm1, xmm0; cmp esi, 4 */
            x0 = x1;
            eax >>= 1;
            x1 = _mm_add_ss(x1, x0);
            if (esi <= 4u) { /* cmovbe eax, esi; mov esi, eax; movss [esp+0x1c], xmm1 */
                eax = esi;
            }
            esi = eax;
            native_rays_st(S + 0x1cu, x1);
        }
        edx = 0u; /* xor edx, edx */
    }
    ecx = native_rd32(S + 0x24u); /* 0x113e191d mov ecx, [esp+0x24] */

at_1921:
    edi = native_rd32(ebx + 0x14u); /* mov edi, [ebx+0x14]; inc ecx; movss xmm2, [esp+0x1c]; inc edx */
    ++ecx;
    x2 = native_rays_ld(S + 0x1cu);
    ++edx;
    x0 = native_rays_ld(S + 0x28u); /* movss xmm0, [esp+0x28]; movss xmm5, [esp+0x2c] */
    x5 = native_rays_ld(S + 0x2cu);
    native_wr32(S + 0x24u, ecx); /* mov [esp+0x24], ecx; mov [esp+0x18], edx; cmp ecx, edi; jb 1660; jmp 1a33 */
    native_wr32(S + 0x18u, edx);
    NR_FL(NATIVE_RAYS_FL_SUB, ecx, edi);
    if (ecx < edi) {
        goto at_1660;
    }
    goto at_1a33;

at_194d: /* the simple points */
    edi = native_rd32(ebx + 0x14u); /* mov edi, [ebx+0x14]; xor ecx, ecx; mov [esp+0x18], ecx; test edi, edi; je 1a33 */
    ecx = 0u;
    native_wr32(S + 0x18u, ecx);
    NR_FL(NATIVE_RAYS_FL_LOGIC, edi, 0u);
    if (edi == 0u) {
        goto at_1a33;
    }

at_1960: /* a simple point: ecx = j, edx = c, edi = m */
    if (budget == 0u || !NR_MAPPED(native_rd32(ebx) + 8u, 4u)) {
        NR_HAND(NATIVE_RAYS_AT_SIMPLE);
    }
    --budget;
    ++o->simple_pts;
    eax = native_rd32(ebx); /* mov eax, [ebx]; movaps xmm1, xmm3; mulss xmm1, xmm0; movaps xmm0, xmm3 */
    x1 = x3;
    x1 = _mm_mul_ss(x1, x0);
    x0 = x3;
    native_wr32(S + 0x44u, 0u); /* mov dword [esp+0x44], 0; mulss xmm0, xmm5; mov eax, [eax+8] */
    x0 = _mm_mul_ss(x0, x5);
    eax = native_rd32(eax + 8u);
    native_wr32(S + 0x38u, 0u); /* mov dword [esp+0x38], 0; [esp+0x4c], 0x3f800000; mov [esp+0x2c], eax */
    native_wr32(S + 0x4cu, 0x3f800000u);
    native_wr32(S + 0x2cu, eax);
    native_wr32(S + 0x10u, edi); /* mov [esp+0x10], edi; addss xmm1, [ebx+0x18]; addss xmm0, [ebx+0x1c] */
    x1 = _mm_add_ss(x1, native_rays_ld(ebx + 0x18u));
    x0 = _mm_add_ss(x0, native_rays_ld(ebx + 0x1cu));
    native_rays_st(S + 0x40u, x1); /* movss [esp+0x40], xmm1; [esp+0x48], xmm0; [esp+0x34], xmm1; [esp+0x3c], xmm0 */
    native_rays_st(S + 0x48u, x0);
    native_rays_st(S + 0x34u, x1);
    native_rays_st(S + 0x3cu, x0);
    if (eax != 0u) { /* test eax, eax; je 19f7 */
        v = edi * native_rd32(S + 0x14u) + ecx;
        if (NR_REC_BAD(eax + 4u * (8u * v - v))) {
            NR_FL(NATIVE_RAYS_FL_LOGIC, eax, 0u);
            NR_HAND(NATIVE_RAYS_AT_SIMPLE_REC);
        }
        edi *= native_rd32(S + 0x14u); /* imul edi, [esp+0x14]; movups xmm0, [esp+0x34]; add edi, ecx */
        x0 = _mm_loadu_ps((const float *)NATIVE_GP(S + 0x34u));
        edi += ecx;
        ecx = 8u * edi - edi; /* lea ecx, [edi*8]; sub ecx, edi; mov edi, [esp+0x2c]; movups [eax+ecx*4], xmm0 */
        edi = native_rd32(S + 0x2cu);
        _mm_storeu_ps((float *)NATIVE_GP(eax + 4u * ecx), x0);
        x0 = native_rays_ldq(S + 0x44u); /* movq xmm0, [esp+0x44]; movq [eax+ecx*4+0x10], xmm0 */
        native_rays_stq(eax + 4u * ecx + 0x10u, x0);
        eax = native_rd32(S + 0x4cu); /* mov eax, [esp+0x4c]; mov [edi+ecx*4+0x18], eax */
        native_wr32(edi + 4u * ecx + 0x18u, eax);
        edi = native_rd32(ebx + 0x14u); /* mov edi, [ebx+0x14]; mov ecx, [esp+0x18]; mov [esp+0x10], edi */
        ecx = native_rd32(S + 0x18u);
        native_wr32(S + 0x10u, edi);
    } else {
        edi = native_rd32(S + 0x10u); /* 0x113e19f7 mov edi, [esp+0x10] */
    }
    x0 = x2; /* 0x113e19fb movaps xmm0, xmm2; addss xmm3, xmm0; cmp edx, esi; jne 1a1d */
    x3 = _mm_add_ss(x3, x0);
    if (edx == esi) {
        if (_mm_comigt_ss(x7, x2)) { /* comiss xmm7, xmm2; jbe 1a1b */
            eax = esi;               /* mov eax, esi; addss xmm2, xmm0; shr eax, 1; cmp esi, 4; cmovbe eax, esi */
            x2 = _mm_add_ss(x2, x0);
            eax >>= 1;
            if (esi <= 4u) {
                eax = esi;
            }
            esi = eax; /* mov esi, eax */
        }
        edx = 0u; /* xor edx, edx */
    }
    x0 = native_rays_ld(S + 0x28u); /* 0x113e1a1d movss xmm0, [esp+0x28]; inc ecx; inc edx; mov [esp+0x18], ecx */
    ++ecx;
    ++edx;
    native_wr32(S + 0x18u, ecx);
    v = native_rd32(S + 0x10u); /* cmp ecx, [esp+0x10]; jb 1960 */
    NR_FL(NATIVE_RAYS_FL_SUB, ecx, v);
    if (ecx < v) {
        goto at_1960;
    }

at_1a33:
    ecx = native_rd32(S + 0x14u); /* mov ecx, [esp+0x14]; mov eax, [ebp+8]; inc ecx; mov [esp+0x14], ecx */
    eax = native_rd32(ebp + 8u);
    ++ecx;
    native_wr32(S + 0x14u, ecx);
    v = native_rd32(eax + 4u); /* cmp ecx, [eax+4]; jne 1580 */
    NR_FL(NATIVE_RAYS_FL_SUB, ecx, v);
    if (ecx != v) {
        goto at_1580;
    }

at_1a48:
    /* pop edi; pop esi; pop ebx; mov esp, ebp; pop ebp; ret 4 */
    o->r[0] = eax;
    o->r[1] = ecx;
    o->r[2] = edx;
    o->r[3] = native_rd32(S + 8u);
    o->r[4] = ebp + 0xcu;
    o->r[5] = native_rd32(ebp);
    o->r[6] = native_rd32(S + 4u);
    o->r[7] = native_rd32(S);
    o->eip = native_rd32(ebp + 4u);
    o->done = 1u;
    o->fl_kind = fl_kind;
    o->fl_a = fl_a;
    o->fl_b = fl_b;
    goto out;

handed:
    esp_h = S;
handed_esp:
    o->r[0] = eax;
    o->r[1] = ecx;
    o->r[2] = edx;
    o->r[3] = ebx;
    o->r[4] = esp_h;
    o->r[5] = ebp;
    o->r[6] = esi;
    o->r[7] = edi;
    o->done = 0u;
    o->fl_kind = fl_kind;
    o->fl_a = fl_a;
    o->fl_b = fl_b;
out:
    _mm_storeu_ps((float *)o->xmm[0], x0);
    _mm_storeu_ps((float *)o->xmm[1], x1);
    _mm_storeu_ps((float *)o->xmm[2], x2);
    _mm_storeu_ps((float *)o->xmm[3], x3);
    _mm_storeu_ps((float *)o->xmm[4], x4);
    _mm_storeu_ps((float *)o->xmm[5], x5);
    _mm_storeu_ps((float *)o->xmm[6], x6);
    _mm_storeu_ps((float *)o->xmm[7], x7);
    return 1;
#undef NR_MAPPED
#undef NR_FRAME
#undef NR_REC_BAD
#undef NR_FL
#undef NR_HAND
}

#endif /* ROME2_NATIVE_RAY_VERTICES_H */
