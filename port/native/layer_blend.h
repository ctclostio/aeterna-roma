/*
 * layer_blend.h - native C for the row loop of 0x11357e10: rows of two layers of byte pairs, each byte scaled by a
 * float, offset by a u16 and truncated, are blended by a factor into one dword of two u16 per element. Creative
 * Assembly engine code (work/module_map: core, engine); its callers are 0x1134ecc0 (with a copy of its rows argument
 * on its stack) and 0x11364fa0 (this + 0x20). thiscall, `ret 4`.
 *
 * What the bytes show (each line of the loop below cites the instruction it follows):
 *   ECX     this: +0 the target {+4 its row stride in dwords, +0x10 its dword data}, +4 the elements a row
 *           (unsigned; read again after each element), +8 the parameters, +0xc the blend {+0 layer a, +4 layer b,
 *           +0xc the factor (imul: signed)}
 *   params  +8 u16 offset of byte 0, +0xa u16 offset of byte 1, +0x30 float scale of byte 0, +0x34 float scale of
 *           byte 1, +0x48 the layer table: entry i at table + 0x48 * i, {+0x10 its byte pairs, +0x18 its shift}
 *   [esp+4] the rows {+0 first, +4 end}: `inc ebx; cmp ebx, [eax+4]; jne`, so an end below the first wraps
 *   element (row, col) of a layer: its byte pair at pairs + 2 * ((row << (shift & 31)) + col); each byte b gives
 *           u = cvttss2si(cvtdq2ps(b) * scale + offset) (mulss, addss); each half of the result is
 *           low16(ua + (((low16(ub) - low16(ua)) * factor) >> 8)), byte 1's in the high half, stored at
 *           data + 4 * (stride * row) + 4 * col of the target
 * The entry calls 0x101150a0 (the CRT's _controlfp_s: x87 control word and MXCSR) and goes on at RESUME.
 *
 * The frame, at S = ESP at RESUME (0x11357e22, after `push 1; call 0x101150a0`; ESP at entry is S + 0x28):
 *   S+0 the pushed 1;   S+4 saved ESI;   S+8 saved EBX;   S+0xc the column;   S+0x10 the row;   S+0x14 the
 *   parameters;   S+0x18 the target address;   S+0x1c, S+0x20 word stores of layer a's byte 1 and byte 0 (the
 *   dword loads of these slots keep the upper halves the frame had);   S+0x24 this;   S+0x28 the return address;
 *   S+0x2c the rows.   `push ebp; push edi` write S and S - 4.
 *
 * The stand-in (live_native.c) takes over at RESUME and runs to the `ret 4`: every element, and the registers, flags
 * and XMM registers as the original leaves them; the frame below the final ESP (S + 0x30) is not written. Every SSE
 * operation runs as the same instruction on the same values, so the elements and the MXCSR flags are the
 * original's. Before writing anything it declines (0) a state whose MXCSR is not 0x1f80 (sticky flags aside), whose
 * frame, object, rows, parameters, blend, layer entries, layer bytes or target rows are unmapped, implausibly large
 * or cross 4 GiB, whose ESI is not the frame's this, or whose target rows touch anything the loop reads: then each
 * value the original reads again in the loop is the one read here once.
 */
#ifndef ROME2_NATIVE_LAYER_BLEND_H
#define ROME2_NATIVE_LAYER_BLEND_H

#include <emmintrin.h>

#include "native_guest.h"

#define NATIVE_BLEND_ENTRY 0x11357e10u
#define NATIVE_BLEND_RESUME 0x11357e22u   /* return from 0x101150a0 */
#define NATIVE_BLEND_ROWS_MAX 0x100000u   /* rows, and elements a row, above these: declined */
#define NATIVE_BLEND_SPAN_MAX 0x10000000u /* target or layer bytes from the lowest to the highest: 256 MiB */

typedef struct native_blend_out {
    uint32_t r[8];    /* EAX ECX EDX EBX ESP EBP ESI EDI after `ret 4` */
    uint32_t eip;     /* the return address */
    uint32_t fl_a;    /* the flags at ret are those of add fl_a, 0x1c (0x11357faa add esp, 0x1c) */
    uint32_t xmm_set; /* 1: XMM0-4 hold xmm[0..4] in their low lane and 0 above (an element was made); 0: unchanged */
    uint32_t xmm[5];
    uint32_t rows, elements;
} native_blend_out;

/* A span [lo, hi) of guest bytes; empty while hi <= lo. */
typedef struct native_blend_span {
    uint64_t lo, hi;
} native_blend_span;

static __inline void native_blend_grow(native_blend_span *s, uint64_t lo, uint64_t hi) {
    if (s->hi <= s->lo) {
        s->lo = lo;
        s->hi = hi;
        return;
    }
    if (lo < s->lo) s->lo = lo;
    if (hi > s->hi) s->hi = hi;
}

/* The span and [lo, lo + len) are both non-empty and share a byte. */
static __inline int native_blend_meet(const native_blend_span *s, uint32_t lo, uint64_t len) {
    return s->hi > s->lo && len != 0u && s->lo < (uint64_t)lo + len && (uint64_t)lo < s->hi;
}

static __inline uint32_t native_blend_rd16(uint32_t addr) {
    uint16_t v;
    memcpy(&v, NATIVE_GP(addr), 2u);
    return v;
}

/* cvtdq2ps of a zero-extended dword (movd xmm, eax; cvtdq2ps xmm, xmm): the low lane, 0.0 above. */
static __inline __m128 native_blend_cvt(uint32_t v) {
    return _mm_cvtepi32_ps(_mm_cvtsi32_si128((int)v));
}

/* The blend of one half: 0x11357f25..0x11357f44 (byte 1) and 0x11357f56..0x11357f66 (byte 0). ub and ua are the
 * cvttss2si results; the original adds the dword of ua's frame slot, whose upper half does not reach the low 16. */
static __inline uint32_t native_blend_mix(uint32_t ub, uint32_t ua, uint32_t factor) {
    uint32_t d = (ub & 0xffffu) - (ua & 0xffffu); /* movzx edx, ax; movzx eax, cx; sub edx, eax */
    int32_t p = (int32_t)(d * factor);            /* imul edx, ebp */
    return ((uint32_t)(p >> 8) + ua) & 0xffffu;   /* sar edx, 8; add edx, ecx; movzx */
}

/* Runs from RESUME with the registers r (EAX ECX EDX EBX ESP EBP ESI EDI) to the ret; pt as native_mapped.
 * Returns 0 when it declines: nothing is written then. */
static int native_blend_run(uint8_t *const *pt, const uint32_t r[8], native_blend_out *o) {
    const uint32_t S = r[4], self = r[6];
    uint32_t rows_at, first, end, n, width, target, stride, data, params, blend, w8, wa, f30, f34, table, factor;
    uint32_t la, lb, da, db, sa, sb, k, ua0 = 0u;
    native_blend_span dst = {0u, 0u}, src_a = {0u, 0u}, src_b = {0u, 0u};
    __m128 x1, x2, x3, x4, last = _mm_setzero_ps();

    if ((_mm_getcsr() & ~0x3fu) != 0x1f80u) {
        return 0;
    }
    /* the frame [S - 4, S + 0x30): push edi writes S - 4; the rows argument is at S + 0x2c */
    if (S < 4u || !native_mapped(pt, S - 4u, 0x34u) || !native_mapped(pt, self, 0x10u) || native_rd32(S + 0x24u) != self) {
        return 0;
    }
    rows_at = native_rd32(S + 0x2cu);
    if (!native_mapped(pt, rows_at, 8u)) {
        return 0;
    }
    first = native_rd32(rows_at);    /* 0x11357e30 mov ebx, [eax] */
    end = native_rd32(rows_at + 4u); /* 0x11357e36 cmp ebx, [eax+4] */
    n = end - first;
    o->eip = native_rd32(S + 0x28u); /* ret 4 */
    o->fl_a = S + 0xcu;              /* ESP at 0x11357faa, after pop esi; pop ebx */
    o->r[0] = rows_at;               /* 0x11357e2c / 0x11357f94 mov eax, [esp+0x28 / 0x30] */
    o->r[3] = native_rd32(S + 8u);   /* pop ebx */
    o->r[4] = S + 0x30u;
    o->r[5] = r[5];                  /* push ebp ... pop ebp */
    o->r[6] = native_rd32(S + 4u);   /* pop esi */
    o->r[7] = r[7];                  /* push edi ... pop edi */
    o->xmm_set = 0u;
    o->rows = 0u;
    o->elements = 0u;
    if (n == 0u) { /* 0x11357e39 je 0x11357fa8 */
        o->r[1] = r[1];
        o->r[2] = r[2];
        return 1;
    }
    width = native_rd32(self + 4u); /* 0x11357e3f mov edx, [esi+4] */
    target = native_rd32(self);     /* 0x11357e50 mov eax, [esi] */
    if (n > NATIVE_BLEND_ROWS_MAX || width > NATIVE_BLEND_ROWS_MAX || !native_mapped(pt, target, 0x14u)) {
        return 0;
    }
    stride = native_rd32(target + 4u);  /* 0x11357e5a mov ecx, [eax+4] */
    data = native_rd32(target + 0x10u); /* 0x11357e5d mov eax, [eax+0x10] */
    if (width == 0u) { /* 0x11357e6a test edx, edx; je: each row only computes its target address */
        o->r[1] = stride * (end - 1u); /* the last row's imul ecx, ebx */
        o->r[2] = 0u;
        o->rows = n;
        return 1;
    }
    params = native_rd32(self + 8u); /* 0x11357e22 mov eax, [esi+8] (and 0x11357e77 for the table) */
    blend = native_rd32(self + 0xcu); /* 0x11357e72 mov ebp, [esi+0xc] */
    if (!native_mapped(pt, params + 8u, 4u) || !native_mapped(pt, params + 0x30u, 8u) || !native_mapped(pt, params + 0x48u, 4u) ||
        !native_mapped(pt, blend, 0x10u)) {
        return 0;
    }
    w8 = native_blend_rd16(params + 8u);      /* 0x11357e9a movzx eax, word [eax+8] */
    wa = native_blend_rd16(params + 0xau);    /* 0x11357eca movzx eax, word [eax+0xa] */
    f30 = native_rd32(params + 0x30u);        /* 0x11357e95 movss xmm4, [eax+0x30] */
    f34 = native_rd32(params + 0x34u);        /* 0x11357ec5 movss xmm2, [eax+0x34] */
    table = native_rd32(params + 0x48u);      /* 0x11357e7a mov edi, [eax+0x48] */
    la = table + native_rd32(blend) * 0x48u;  /* 0x11357e7d mov eax, [ebp]; lea eax, [eax+eax*8]; [edi+eax*8+...] */
    lb = table + native_rd32(blend + 4u) * 0x48u; /* 0x11357ef2 mov eax, [ebp+4]; lea; [edi+eax*8+...] */
    factor = native_rd32(blend + 0xcu);       /* 0x11357ef5 mov ebp, [ebp+0xc] */
    if (!native_mapped(pt, la + 0x10u, 0xcu) || !native_mapped(pt, lb + 0x10u, 0xcu)) {
        return 0;
    }
    da = native_rd32(la + 0x10u);         /* 0x11357e89 mov ecx, [edi+eax*8+0x10] */
    sa = native_rd32(la + 0x18u) & 31u;   /* 0x11357e83 mov ecx, [edi+eax*8+0x18]; shl edx, cl */
    db = native_rd32(lb + 0x10u);         /* 0x11357eff mov edi, [edi+eax*8+0x10] */
    sb = native_rd32(lb + 0x18u) & 31u;   /* 0x11357efb mov ecx, [edi+eax*8+0x18]; shl ebx, cl */
    for (k = 0u; k < n; ++k) {
        const uint32_t row = first + k;
        const uint32_t d = data + 4u * (stride * row), a = da + 2u * (row << sa), b = db + 2u * (row << sb);
        if (!native_mapped(pt, d, 4ull * width) || !native_mapped(pt, a, 2ull * width) || !native_mapped(pt, b, 2ull * width)) {
            return 0;
        }
        native_blend_grow(&dst, d, (uint64_t)d + 4ull * width);
        native_blend_grow(&src_a, a, (uint64_t)a + 2ull * width);
        native_blend_grow(&src_b, b, (uint64_t)b + 2ull * width);
    }
    if (dst.hi - dst.lo > NATIVE_BLEND_SPAN_MAX || src_a.hi - src_a.lo > NATIVE_BLEND_SPAN_MAX ||
        src_b.hi - src_b.lo > NATIVE_BLEND_SPAN_MAX) {
        return 0;
    }
    /* What the loop reads: none of it may lie under a target row. */
    if (native_blend_meet(&dst, S - 4u, 0x34u) || native_blend_meet(&dst, self, 0x10u) || native_blend_meet(&dst, rows_at, 8u) ||
        native_blend_meet(&dst, target, 0x14u) || native_blend_meet(&dst, params + 8u, 4u) ||
        native_blend_meet(&dst, params + 0x30u, 8u) || native_blend_meet(&dst, params + 0x48u, 4u) ||
        native_blend_meet(&dst, blend, 0x10u) || native_blend_meet(&dst, la + 0x10u, 0xcu) ||
        native_blend_meet(&dst, lb + 0x10u, 0xcu) || native_blend_meet(&dst, (uint32_t)src_a.lo, src_a.hi - src_a.lo) ||
        native_blend_meet(&dst, (uint32_t)src_b.lo, src_b.hi - src_b.lo)) {
        return 0;
    }

    x4 = _mm_castsi128_ps(_mm_cvtsi32_si128((int)f30)); /* movss xmm4, [eax+0x30] */
    x3 = native_blend_cvt(w8);                           /* movd xmm3, eax; cvtdq2ps xmm3, xmm3 */
    x2 = _mm_castsi128_ps(_mm_cvtsi32_si128((int)f34)); /* movss xmm2, [eax+0x34] */
    x1 = native_blend_cvt(wa);                           /* movd xmm1, eax; cvtdq2ps xmm1, xmm1 */
    for (k = 0u; k < n; ++k) {
        const uint32_t row = first + k;
        const uint32_t d = data + 4u * (stride * row), a = da + 2u * (row << sa), b = db + 2u * (row << sb);
        uint32_t col;
        for (col = 0u; col < width; ++col) {
            const uint8_t *pa = NATIVE_GP(a + 2u * col), *pb = NATIVE_GP(b + 2u * col);
            uint32_t ua1, ub1, ub0, hi, lo;
            __m128 v;
            /* 0x11357ea2 movzx eax, byte [ecx+edx*2]; movd; cvtdq2ps; mulss xmm0, xmm4; addss xmm0, xmm3; cvttss2si */
            ua0 = (uint32_t)_mm_cvttss_si32(_mm_add_ss(_mm_mul_ss(native_blend_cvt(pa[0]), x4), x3));
            /* 0x11357ed2 movzx eax, byte [ecx+edx*2+1]; ... mulss xmm0, xmm2; addss xmm0, xmm1; cvttss2si */
            ua1 = (uint32_t)_mm_cvttss_si32(_mm_add_ss(_mm_mul_ss(native_blend_cvt(pa[1]), x2), x1));
            /* 0x11357f0d movzx eax, byte [edi+ebx*2+1]; ... mulss xmm0, xmm2; addss xmm0, xmm1; cvttss2si */
            ub1 = (uint32_t)_mm_cvttss_si32(_mm_add_ss(_mm_mul_ss(native_blend_cvt(pb[1]), x2), x1));
            /* 0x11357f2d movzx eax, byte [edi+ebx*2]; ... mulss xmm0, xmm4; addss xmm0, xmm3; cvttss2si */
            v = _mm_add_ss(_mm_mul_ss(native_blend_cvt(pb[0]), x4), x3);
            ub0 = (uint32_t)_mm_cvttss_si32(v);
            last = v;
            hi = native_blend_mix(ub1, ua1, factor);
            lo = native_blend_mix(ub0, ua0, factor);
            native_wr32(d + 4u * col, hi << 16 | lo); /* 0x11357f47 shl esi, 0x10; or esi, eax; mov [eax], esi */
        }
    }
    o->r[1] = (native_rd32(S + 0x20u) & 0xffff0000u) | (ua0 & 0xffffu); /* 0x11357f40 mov ecx, [esp+0x24] */
    o->r[2] = width;                                                     /* 0x11357f81 mov edx, [esi+4] */
    o->xmm_set = 1u;
    o->xmm[0] = (uint32_t)_mm_cvtsi128_si32(_mm_castps_si128(last));
    o->xmm[1] = (uint32_t)_mm_cvtsi128_si32(_mm_castps_si128(x1));
    o->xmm[2] = f34;
    o->xmm[3] = (uint32_t)_mm_cvtsi128_si32(_mm_castps_si128(x3));
    o->xmm[4] = f30;
    o->rows = n;
    o->elements = n * width;
    return 1;
}

#endif /* ROME2_NATIVE_LAYER_BLEND_H */
