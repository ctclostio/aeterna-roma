/*
 * spatial_insert.h - native C for 0x1033fd90 (battle_spatial_hash_insert_entity_cell_range_1033fd90 in
 * work/binary_contracts/function_contracts_part1.tsv:15645): an object pushed onto the list of each grid cell that the
 * box of its radius around its position covers. Creative Assembly engine code (work/module_map: battle, engine). The
 * battle worker's model tick runs it (port/lifted_live/worker_profile_on.tsv:24: 2.273 ms of self time a model tick).
 * The image has ten direct calls to it (E8 rel32) and no absolute reference: 0x10342a6c, 0x10342ac0, 0x10342b58,
 * 0x10342ba1 and 0x10342c0a in 0x10341c30, 0x1036eeec in 0x1036ed70, 0x10373b48 in 0x10373510, 0x10373cc9 in
 * 0x10373c60, 0x10374673 in 0x103745b0 and 0x103746f1 in 0x10374690. The contracts row says fastcall ECX, EDX; the
 * bytes read ECX only (EDX is first written at 0x1033fe17), and its `ret` pops no argument. A leaf (no call).
 *
 * What the bytes show (each line of the core below cites the instruction it follows):
 *   ECX     the object (EBX from 0x1033fd94): +0x3b a byte (1: the radius grows by the float at 0x11bd17f8, a variable
 *           of the image's .data: 0x1033fd99..fda4), +0x60 the radius, +0x50 x and +0x58 y (floats), +0xc1 a byte whose
 *           bit 0x20 picks the grid, +0x30 a pointer whose +0x68 points to the grids' owner (its +0xbc the grid when the
 *           bit is set, +0xb0 when not: 0x1033fdac..fdc3), +0xc8 the object's cell records (0x1c bytes each) and +0xcc
 *           how many of them are in use (read again for each cell; cell_pairs.h walks the same two fields)
 *   grid    +0 the cells (a dword each: the first record of the cell's list, 0 for none), +8 the row shift (shl by cl),
 *           +0x10 an index bias, +0x14 the largest index (unsigned, both axes), +0x24 the scale (the fields grid_cells.h
 *           and terrain_sample.h read)
 *   range   for y - r, x - r, y + r and x + r in that order: v * scale (mulss) goes through `fld; fadd st0, st0; fadd
 *           -0.5f; fistp` (the x87 unit under the caller's control word) and `sar 1`, and the bias is added; y0 is the
 *           first clamped to the largest index (cmp; cmovae: unsigned), x0 the second, y_end the third clamped plus 1,
 *           x_end the fourth clamped plus 1 (inc: 0xffffffff + 1 is 0): 0x1033fdf6..fed6
 *   cells   for y from y0 while y < y_end and x from x0 while x < x_end (unsigned): the cell C = [grid] + 4 * ((y <<
 *           [grid+8]) + x) and the record N = [this+0xc8] + 0x1c * [this+0xcc] (32-bit), [this+0xcc] + 1 stored, then
 *           N+0x14 = [C] (the list's first record), that record's +0x10 = N when it is not 0, N+0x18 = C and [C] = N, in
 *           that order: N pushed onto the front of C's list (0x1033fef0..ff3c)
 *
 * The frame, E = ESP at entry: E-0x24, E-0x20, E-0x1c, E-0x18 the saved EDI, ESI, EBP, EBX; E-0x14 the fistps' slot;
 * E-0x10 y (the -0.5f of the first two roundings before it); E-0xc x0 (the float the first two flds read before it);
 * E-8 y_end and E-4 x_end (the floats and the -0.5f of the last two roundings before them); E the return address. ESP
 * after the `ret` is E + 4, so all of the frame is below the final ESP.
 *
 * The core runs every SSE operation of the original as the same instruction on the same values (the addss of the .data
 * float only when the byte is 1) and the four roundings as the original's x87 instructions in the original's order
 * (native_x87_round2, defined by the includer), so XMM0-5, the MXCSR and the x87 state are the original's. In the loop
 * it makes every write of the original in the original's order, and reads [grid], [grid+8], [this+0xc8] and
 * [this+0xcc] again for each cell, as the original does, so a write into those fields acts as it does there. It
 * declines (0, nothing done) a state whose frame [E-0x24, E+4), object fields this+0x30..this+0xd0, pointers to the grid
 * ([this+0x30]+0x68, then its +0xb0 or +0xbc), grid fields grid..grid+0x28 or .data float (when used) are unmapped or
 * lie over the frame: the reads before the loop then see no write of the frame. Before a cell's first write it hands
 * the function back to its lifted form at the loop's head 0x1033fef0, with the state the original has there and the
 * frame written as the original writes it (NATIVE_SINS_LOOP, o->done 0), when C or N+0x14..N+0x1c, or the list's first
 * record's +0x10 when that record is not 0, is unmapped or lies over the frame (the original reads the frame's y and
 * x_end again for each cell), when C lies over [this+0xcc] (the original reads [C] after it stores the count, and the
 * core reads it before). Else it runs to the `ret` and writes no byte of the frame.
 */
#ifndef ROME2_NATIVE_SPATIAL_INSERT_H
#define ROME2_NATIVE_SPATIAL_INSERT_H

#include <emmintrin.h>

#include "native_guest.h"

#define NATIVE_SINS_ENTRY 0x1033fd90u
#define NATIVE_SINS_LOOP 0x1033fef0u     /* the inner loop's head (0x1033ff3c jb), where a hand-back goes on */
#define NATIVE_SINS_PAD 0x11bd17f8u      /* 0x1033fda4 addss xmm5, [0x11bd17f8]: a float of the image's .data */
#define NATIVE_SINS_BELOW 0x24u          /* the frame starts at E - 0x24 (sub esp, 0x14; four pushes) */
#define NATIVE_SINS_FRAME 0x28u          /* [E - 0x24, E + 4): the frame and the return address */
#define NATIVE_SINS_FIELDS 0x30u         /* the object's fields read: this + 0x30 .. */
#define NATIVE_SINS_FIELDS_LEN 0xa0u     /* .. this + 0xd0 (+0x30, +0x3b, +0x50, +0x58, +0x60, +0xc1, +0xc8, +0xcc) */

/* fld dword [v]; fadd st0, st0; fadd dword [m]; fistp: the result, as the includer runs those instructions. */
static int32_t native_x87_round2(const uint32_t *v, const uint32_t *m);

typedef struct native_sins_range {
    uint32_t grid;          /* EBP from 0x1033fdbb / fdc3 */
    uint32_t y0, y_end, x0, x_end;
    uint32_t x_hi;          /* 0x1033fec1: EAX, the fourth rounding plus the bias (the ret's EAX when there is no row) */
    uint32_t last;          /* [E-0x14] after 0x1033feb9 sar: the fourth rounding */
    uint8_t xmm[6][16];     /* XMM0-5 from 0x1033fe99 on; XMM6 and XMM7 are not written */
} native_sins_range;

typedef struct native_sins_out {
    uint32_t r[8];          /* EAX ECX EDX EBX ESP EBP ESI EDI: at the ret (ESP: the entry's), or at NATIVE_SINS_LOOP */
    uint32_t done;          /* 1: ran to the ret; 0: handed back at NATIVE_SINS_LOOP, the frame written */
    uint32_t fl_a, fl_b;    /* the flags: done, those of add fl_a, fl_b (0x1033ff53 add esp, 0x14); else of sub fl_a, fl_b */
    uint32_t cells;         /* cells done here */
    uint8_t xmm[6][16];     /* XMM0-5 */
} native_sins_out;

static __inline __m128 native_sins_ld(uint32_t addr) { /* movss xmm, dword [addr] */
    return _mm_castsi128_ps(_mm_cvtsi32_si128((int)native_rd32(addr)));
}

/* movss [t], v; fld dword [t]; fadd st0, st0; fadd dword [-0.5f]; fistp dword [E-0x14]; sar dword [E-0x14], 1 */
static __inline uint32_t native_sins_round(__m128 v) {
    uint32_t bits = (uint32_t)_mm_cvtsi128_si32(_mm_castps_si128(v)), half = 0xbf000000u; /* -0.5f */
    uint32_t r = (uint32_t)native_x87_round2(&bits, &half);
    return (r >> 1) | (r & 0x80000000u);
}

static __inline uint32_t native_sins_umin(uint32_t raw, uint32_t lim) { /* cmp lim, raw; cmovae lim, raw */
    return lim >= raw ? raw : lim;
}

/* [a, a + n) is mapped and not over the frame [lo, lo + NATIVE_SINS_FRAME). */
static __inline int native_sins_ok(uint8_t *const *pt, uint32_t a, uint32_t n, uint32_t lo) {
    return native_mapped(pt, a, n) && !native_overlap(a, n, lo, NATIVE_SINS_FRAME);
}

/* The checks before anything is done, then the range: 0x1033fd90..fed6. self = ECX, esp0 = ESP at entry. 0: declined,
 * nothing done (no SSE or x87 instruction run). 1: *p holds the range, the grid and XMM0-5; the x87 unit and the
 * MXCSR are as the original leaves them at 0x1033fed6. */
static int native_sins_plan(uint8_t *const *pt, uint32_t self, uint32_t esp0, native_sins_range *p) {
    const uint32_t lo = esp0 - NATIVE_SINS_BELOW;
    uint32_t a, gp, bias, largest, y_lo, x_lo, y_hi;
    int pad;
    __m128 x0, x1, x2, x3, x4, x5;

    if (!native_mapped(pt, lo, NATIVE_SINS_FRAME) || !native_sins_ok(pt, self + NATIVE_SINS_FIELDS, NATIVE_SINS_FIELDS_LEN, lo)) {
        return 0;
    }
    a = native_rd32(self + 0x30u); /* 0x1033fdb3 mov eax, [ebx+0x30] */
    if (!native_sins_ok(pt, a + 0x68u, 4u, lo)) {
        return 0;
    }
    /* 0x1033fdac test byte [ebx+0xc1], 0x20; fdb6 mov ebp, [eax+0x68]; fdb9 je; fdbb mov ebp, [ebp+0xbc] / fdc3 [ebp+0xb0] */
    gp = native_rd32(a + 0x68u) + ((NATIVE_GP(self + 0xc1u)[0] & 0x20u) != 0u ? 0xbcu : 0xb0u);
    if (!native_sins_ok(pt, gp, 4u, lo)) {
        return 0;
    }
    p->grid = native_rd32(gp);
    if (!native_sins_ok(pt, p->grid, 0x28u, lo)) {
        return 0;
    }
    pad = NATIVE_GP(self + 0x3bu)[0] == 1u; /* 0x1033fd99 cmp byte [ebx+0x3b], 1; fda2 jne */
    if (pad && !native_sins_ok(pt, NATIVE_SINS_PAD, 4u, lo)) {
        return 0;
    }

    x5 = native_sins_ld(self + 0x60u);                      /* 0x1033fd9d movss xmm5, [ebx+0x60] */
    if (pad) {
        x5 = _mm_add_ss(x5, native_sins_ld(NATIVE_SINS_PAD)); /* fda4 addss xmm5, [0x11bd17f8] */
    }
    x3 = native_sins_ld(self + 0x58u);                      /* fdc9 movss xmm3, [ebx+0x58] */
    x0 = native_sins_ld(p->grid + 0x24u);                   /* fdce movss xmm0, [ebp+0x24] */
    x1 = x3;                                                /* fdd3 movaps xmm1, xmm3 */
    x4 = native_sins_ld(self + 0x50u);                      /* fdd6 movss xmm4, [ebx+0x50] */
    x1 = _mm_sub_ss(x1, x5);                                /* fddb subss xmm1, xmm5 */
    x2 = x4;                                                /* fddf movaps xmm2, xmm4 */
    x2 = _mm_sub_ss(x2, x5);                                /* fdea subss xmm2, xmm5 */
    x4 = _mm_add_ss(x4, x5);                                /* fdee addss xmm4, xmm5 */
    x3 = _mm_add_ss(x3, x5);                                /* fdf2 addss xmm3, xmm5 */
    x0 = _mm_mul_ss(x0, x1);                                /* fdf6 mulss xmm0, xmm1 */
    bias = native_rd32(p->grid + 0x10u);
    largest = native_rd32(p->grid + 0x14u);
    y_lo = bias + native_sins_round(x0);                    /* fdfa..fe0e; fe17 mov edx, [ebp+0x10]; fe1a add edx, [esp+0x10] */
    x0 = native_sins_ld(p->grid + 0x24u);                   /* fe12 movss xmm0, [ebp+0x24] */
    x0 = _mm_mul_ss(x0, x2);                                /* fe21 mulss xmm0, xmm2 */
    x_lo = native_sins_round(x0) + bias;                    /* fe25..fe41; fe45 mov eax, [esp+0x10]; fe49 add eax, [ebp+0x10] */
    p->x0 = native_sins_umin(x_lo, largest);                /* fe4c mov ecx, [ebp+0x14]; fe4f cmp ecx, eax; fe56 cmovae ecx, eax */
    x0 = native_sins_ld(p->grid + 0x24u);                   /* fe51 movss xmm0, [ebp+0x24] */
    x0 = _mm_mul_ss(x0, x3);                                /* fe59 mulss xmm0, xmm3 */
    p->y0 = native_sins_umin(y_lo, largest);                /* fe1e mov edi, [ebp+0x14]; fe5d cmp edi, edx; fe6b cmovae edi, edx */
    y_hi = bias + native_sins_round(x0);                    /* fe63..fe86; fe8f mov esi, [ebp+0x10]; fe92 add esi, [esp+0x10] */
    x0 = native_sins_ld(p->grid + 0x24u);                   /* fe8a movss xmm0, [ebp+0x24] */
    x0 = _mm_mul_ss(x0, x4);                                /* fe99 mulss xmm0, xmm4 */
    p->last = native_sins_round(x0);                        /* fe9d..feb9 */
    p->x_hi = p->last + bias;                               /* febd mov eax, [esp+0x10]; fec1 add eax, [ebp+0x10] */
    p->y_end = native_sins_umin(y_hi, largest) + 1u;        /* fe96 mov edx, [ebp+0x14]; fec4 cmp edx, esi; fec9 cmovae; fecc inc edx */
    p->x_end = native_sins_umin(p->x_hi, largest) + 1u;     /* fec6 mov ecx, [ebp+0x14]; fecd cmp ecx, eax; fed3 cmovae; fed6 inc ecx */
    _mm_storeu_ps((float *)p->xmm[0], x0);
    _mm_storeu_ps((float *)p->xmm[1], x1);
    _mm_storeu_ps((float *)p->xmm[2], x2);
    _mm_storeu_ps((float *)p->xmm[3], x3);
    _mm_storeu_ps((float *)p->xmm[4], x4);
    _mm_storeu_ps((float *)p->xmm[5], x5);
    return 1;
}

/* r: EAX..EDI at entry (ECX the object, ESP = E). 0: declined, nothing done. 1: o->done 1, the function ran to its
 * `ret` (the includer sets the flags of add o->fl_a, o->fl_b and returns to [E] with ESP = E + 4; EBX, EBP, ESI and
 * EDI are the entry's, popped); o->done 0, handed back: the frame is written, o->r and the flags of sub o->fl_a,
 * o->fl_b are the state at NATIVE_SINS_LOOP, where the lifted function goes on. XMM0-5 are o->xmm either way. */
static int native_sins_run(uint8_t *const *pt, const uint32_t r[8], native_sins_out *o) {
    const uint32_t self = r[1], esp0 = r[4], lo = esp0 - NATIVE_SINS_BELOW;
    native_sins_range p;
    uint32_t y, x, eax, edx;

    if (!native_sins_plan(pt, self, esp0, &p)) {
        return 0;
    }
    memcpy(o->xmm, p.xmm, sizeof o->xmm);
    memcpy(o->r, r, sizeof o->r);
    o->done = 1u;
    o->cells = 0u;
    o->fl_a = esp0 - 0x14u; /* 0x1033ff53 add esp, 0x14 */
    o->fl_b = 0x14u;
    o->r[1] = p.x_end; /* ECX: 0x1033fed6, or 0x1033ff32 mov ecx, [esp+0x20] */
    o->r[2] = p.y_end; /* EDX: 0x1033fecc, or 0x1033ff42 mov edx, [esp+0x1c] */
    if (p.y0 >= p.y_end) { /* 0x1033fedb cmp edi, edx; fedd jae ff4f */
        o->r[0] = p.x_hi;
        return 1;
    }
    o->r[0] = p.x0; /* 0x1033fedf / ff3e mov eax, [esp+0x18] */
    if (p.x0 >= p.x_end) { /* 0x1033fee5 cmp eax, ecx; fee7 jae ff46: no row has a cell (0x1033ff46..ff4d) */
        return 1;
    }
    y = p.y0;
    eax = p.x0; /* EAX and EDX at 0x1033fef0 for a row's first cell: fedf / ff3e, fecc / ff42 */
    edx = p.y_end;
    for (;;) {
        x = p.x0; /* 0x1033fee3 mov esi, eax */
        do {
            const uint32_t cells = native_rd32(p.grid), shift = native_rd32(p.grid + 8u); /* fef5 mov eax, [ebp]; fef0 mov ecx, [ebp+8] */
            const uint32_t cell = cells + 4u * ((y << (shift & 31u)) + x); /* fef3 mov edx, edi; fef8 shl edx, cl; fefa add edx, esi; fefc lea edi, [eax+edx*4] */
            const uint32_t count = native_rd32(self + 0xccu);           /* feff mov edx, [ebx+0xcc] */
            const uint32_t node = native_rd32(self + 0xc8u) + 0x1cu * count; /* ff05 mov eax, [ebx+0xc8]; ff0b..ff14 */
            uint32_t head;
            if (!native_sins_ok(pt, cell, 4u, lo) || !native_sins_ok(pt, node + 0x14u, 8u, lo) ||
                native_overlap(cell, 4u, self + 0xccu, 4u)) {
                goto hand;
            }
            head = native_rd32(cell); /* ff20 mov eax, [edi] (C does not lie over [ebx+0xcc], stored at ff1a) */
            if (head != 0u && !native_sins_ok(pt, head + 0x10u, 4u, lo)) {
                goto hand;
            }
            native_wr32(self + 0xccu, count + 1u); /* ff17 lea eax, [edx+1]; ff1a mov [ebx+0xcc], eax */
            native_wr32(node + 0x14u, head);       /* ff22 mov [ecx+0x14], eax */
            if (head != 0u) {                      /* ff25 test eax, eax; ff27 je ff2c */
                native_wr32(head + 0x10u, node);   /* ff29 mov [eax+0x10], ecx */
            }
            native_wr32(node + 0x18u, cell);       /* ff2c mov [ecx+0x18], edi */
            native_wr32(cell, node);               /* ff30 mov [edi], ecx */
            ++o->cells;
            eax = head; /* EAX and EDX at 0x1033fef0 for the row's next cell */
            edx = count;
            ++x; /* ff2f inc esi; ff32 mov ecx, [esp+0x20]; ff36 mov edi, [esp+0x14]; ff3a cmp esi, ecx; ff3c jb fef0 */
        } while (x < p.x_end);
        ++y; /* ff3e..ff42; ff46 inc edi; ff47 mov [esp+0x14], edi; ff4b cmp edi, edx; ff4d jb fee3 */
        if (y >= p.y_end) {
            return 1;
        }
        eax = p.x0;
        edx = p.y_end;
    }

hand: /* the state at 0x1033fef0 for the cell (y, x); the flags are those of fee5 cmp eax, ecx or ff3a cmp esi, ecx */
    native_wr32(lo, r[7]);              /* 0x1033fd98 push edi */
    native_wr32(lo + 4u, r[6]);         /* fd97 push esi */
    native_wr32(lo + 8u, r[5]);         /* fd96 push ebp */
    native_wr32(lo + 0xcu, r[3]);       /* fd93 push ebx */
    native_wr32(lo + 0x10u, p.last);    /* feb5 fistp; feb9 sar */
    native_wr32(lo + 0x14u, y);         /* fe6e / ff47 */
    native_wr32(lo + 0x18u, p.x0);      /* fe5f */
    native_wr32(lo + 0x1cu, p.y_end);   /* fecf */
    native_wr32(lo + 0x20u, p.x_end);   /* fed7 */
    o->done = 0u;
    o->r[0] = eax;
    o->r[1] = p.x_end;
    o->r[2] = edx;
    o->r[3] = self;   /* EBX */
    o->r[4] = lo;     /* ESP */
    o->r[5] = p.grid; /* EBP */
    o->r[6] = x;      /* ESI */
    o->r[7] = y;      /* EDI */
    o->fl_a = x;
    o->fl_b = p.x_end;
    return 1;
}

#endif /* ROME2_NATIVE_SPATIAL_INSERT_H */
