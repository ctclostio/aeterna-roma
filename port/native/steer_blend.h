/*
 * steer_blend.h - native C for 0x10340da0 (unit_steering_blend_caller2 in the image's function index; work/module_map:
 * battle, engine). Creative Assembly engine code. The worker's model tick runs it (lane q-worker's
 * port/lifted_live/worker_profile_on.tsv: 1.301 ms a model tick). thiscall, no stack argument (`ret`); it calls ten
 * times, so it is the pilot of a stand-in that calls lifted functions (docs/m5_hand_order.md, decision B): the core
 * runs one segment, from the entry or the return of one of its calls to the next call, the ret or an instruction it
 * hands back at, and live_native.c makes each call a linked call (live_link_call / live_link_icall).
 *
 * What the bytes show (each line of the core below cites the instruction it follows). E = ESP at the entry, S = E -
 * 0x28 (sub esp, 0x24; push esi): ESP at every call but for the call's own pushes, and at every return the core runs
 * from. ESI = ECX, the object; the function reads and writes it in [ESI, ESI + 0x1c8) (+0 its vtable).
 *   entry   [+0x1b0] &= 0xb8; [+0x1b8] = [+0x1bc]; [+0x1c4] = 1.0f; with bit 0x10 of [+0x1b0] set and [+0x18] zero (A)
 *           [S+0x24] = 0, [+0xf8..+0x104) = 0 (movq of unpcklps of two zeroed registers, then the dword), [+0x10c] =
 *           word [0x11bd16dc], [S+0x14] = 0.0f and call 0x10341c30 (ECX = ESI); else (B) the virtual call +0x50 with
 *           the argument S+4
 *   A       after 0x10341c30: [+0x98..+0xa4) = [+0x1a0..+0x1ac), [+0x1a0..+0x1ac) = [0x11bd193c..0x11bd1948); then the
 *           end (below)
 *   B       after +0x50: call 0x10341c30; after it the virtual call +0x50 with S+8; after it, with EAX its result: ax =
 *           word [EAX] - word [S+4], 0x8000 stays 0x8000 (cmp; cwde; jne; mov eax, ecx), else sign-extended; [+0x16c] =
 *           (float)ax * [0x1176b2d8]; [S+0x10] = [+0x98], [S+0xc] = [+0xa0] (XMM2, XMM3). Then with [+0x18] nonzero
 *           (C) the virtual call +0x2c of [[+0x18]+0x44] with the float [+0x20]; with bit 8 of [+0x139] set, [+0x1bc] =
 *           [+0x168] = [+0x14c] and the end; with bit 8 of [+0x1b0] set, or bit 0x2000 of [+0x130] clear and a bit of 6
 *           of [+0x1b0] set (D) [+0x1bc] = sqrt of the sum of XMM2 and XMM3 squared, then the virtual call +0x50 with
 *           S+8; with byte [0x11bd1b20], bit 0x40 of [+0x130] and bit 4 of [+0x138] all clear (F) the virtual call +0x50
 *           with S+8; else (G) [S+8] = [+0x50], [S+0x18] = [+0x58], call 0x103751a0 with ECX = ESI+0x17c and the
 *           argument S+0x1c
 *   C       after +0x2c, EAX its result: the differences d = (EAX[+0x30] - [+0x24], [+0x34] - [+0x28], [+0x38] - [+0x2c]);
 *           [S+0x14] = 0.0f; with d.d > 0 (comiss) the sum of d/|d| (1.0f at 0x1173e2d0 divided by sqrtss) times
 *           [+0x98], [+0x9c], [+0xa0], else the length of ([+0x98], [+0x9c], [+0xa0]); stored to [+0x1bc] and [+0x168];
 *           the end
 *   G       after 0x103751a0, EAX its result: [S+8] = EAX[0] - [S+8], [S+0x18] = EAX[8] - [S+0x18]; with their squares'
 *           sum > [S+0x14] (comiss) the x87 fpatan of [S+8] and [S+0x18] times [0x1175076c] rounded by fistp to [S+8],
 *           whose low word w picks the pair at 0x120351f0 + 8w: [+0x1bc] = [S+0xc] * pair[1] + [S+0x10] * pair[0];
 *           else [+0x1bc] = sqrt([S+0x10]^2 + [S+0xc]^2). Then the virtual call +0x50 with S+8, after which (E) with w =
 *           word [EAX]: [+0x168] = [S+0xc] * pair[1] + [S+0x10] * pair[0] and the end
 *   D       after +0x50, w = word [EAX]: [+0x168] as in E (mulss operands in D's order); the end
 *   F       after +0x50, w = word [EAX]: [+0x1bc] = [+0x168] = [S+0xc] * pair[1] + [S+0x10] * pair[0]; the end
 *   end     the virtual call +0x10 (ECX = ESI); after it, with bit 13 of EAX[+0x1d4] set, [+0x1bc] and [+0x168] each
 *           become [S+0x14] unless greater (comiss x, [S+0x14]; ja), clear, unless [S+0x14] is greater (comiss
 *           [S+0x14], x; ja); [+0x1b0] &= 0xe7; pop esi; add esp, 0x24; ret.
 * Each virtual call reads its target from the object's vtable ([+0] then +0x50 or +0x10; C's from [[[+0x18]+0x44]]
 * +0x2c), and pushes its argument at S-4 and the return address at S-8 (S-4 for 0x10341c30, +0x10: no argument).
 * The image's constants: [0x1176b2d8] = 0x3a7b53d2, [0x1175076c] = 0x4622f983, [0x1173e2d0] = 0x3f800000 (1.0f); the
 * words and dwords at 0x11bd16dc, 0x11bd193c..0x11bd1948, 0x11bd1b20 and the pairs at 0x120351f0 are .data.
 *
 * The core runs every instruction of a segment in its order, the SSE ones as the same instruction on the same values
 * (comiss included: it raises IE and DE) and the x87 ones of G as the original's (native_steer_x87_atan and
 * native_steer_x87_fistp, defined by the includer), reading guest memory afresh where the original does, so overlaps
 * of the object, the frame and the pointers the callees return come out as the original's. It declines (0, nothing
 * written) to start anywhere but the entry or a return of its calls, or when the frame [S-8, S+0x2c), the object or
 * the static addresses the segment reads are unmapped. Each other address (a vtable slot, a callee's result, a pair)
 * is checked where the original reads it: unmapped, the core stops and hands back at that instruction with the state
 * the original has there (NATIVE_STEER_END_HAND), and the lifted function, run from there, does what the original
 * does (a fault). The arithmetic flags at the stop are those of the last instruction that set them (fl_kind), or the
 * segment's start's when none did.
 */
#ifndef ROME2_NATIVE_STEER_BLEND_H
#define ROME2_NATIVE_STEER_BLEND_H

#include <emmintrin.h>

#include "native_guest.h"

#define NATIVE_STEER_ENTRY 0x10340da0u
#define NATIVE_STEER_OBJ 0x1c8u    /* [ESI, ESI + 0x1c8): the object's bytes the function reads or writes (+0x1c4 last) */
#define NATIVE_STEER_ONE 0x1173e2d0u   /* 0x10341125 movss xmm3, [0x1173e2d0]: 1.0f */
#define NATIVE_STEER_ANGLE 0x1176b2d8u /* 0x10340e87 mulss xmm0, [0x1176b2d8] */
#define NATIVE_STEER_SCALE 0x1175076cu /* 0x10340fd9 mulss xmm0, [0x1175076c] */
#define NATIVE_STEER_PAIRS 0x120351f0u /* 0x10340f43 mulss xmm2, [eax*8 + 0x120351f0] */
#define NATIVE_STEER_N_SITES 10u

/* The ten calls, in the order of NATIVE_STEER_SITE_*: their return addresses, where the core can start. */
static const uint32_t native_steer_resume[NATIVE_STEER_N_SITES] = {
    0x10340e0du, /* 0 0x10340e08 call 0x10341c30 (A) */
    0x10340e55u, /* 1 0x10340e52 call [eax+0x50] (B) */
    0x10340e5cu, /* 2 0x10340e57 call 0x10341c30 */
    0x10340e68u, /* 3 0x10340e65 call [eax+0x50] */
    0x103410d9u, /* 4 0x103410d6 call [eax+0x2c] (C) */
    0x10340f91u, /* 5 0x10340f8c call 0x103751a0 (G) */
    0x10340f31u, /* 6 0x10340f2e call [eax+0x50] (F) */
    0x10341094u, /* 7 0x10341091 call [eax+0x50] (D) */
    0x10341053u, /* 8 0x10341050 call [eax+0x50] (G, then E) */
    0x103411b4u, /* 9 0x103411b1 call [eax+0x10] (the end) */
};

enum { NATIVE_STEER_END_CALL = 1, NATIVE_STEER_END_RET, NATIVE_STEER_END_HAND };
enum {
    NATIVE_STEER_FL_KEEP,    /* no instruction of the segment set them */
    NATIVE_STEER_FL_LOGIC8,  /* test/and of a byte: fl_a the result */
    NATIVE_STEER_FL_LOGIC32, /* test of a dword: fl_a the result */
    NATIVE_STEER_FL_SUB8,    /* cmp of bytes: fl_a - fl_b */
    NATIVE_STEER_FL_SUB16,   /* sub, cmp of words */
    NATIVE_STEER_FL_SUB32,   /* sub, cmp of dwords */
    NATIVE_STEER_FL_ADD32,   /* add esp, 0x24 */
    NATIVE_STEER_FL_COMISS   /* fl_a: bits 15..8 SF:ZF:0:AF:0:PF:1:CF, bit 0 OF (lift_flags_unpack's packing) */
};

/* Blocks a segment ran (the tests' account of the paths): */
enum {
    NATIVE_STEER_P_A = 1u << 0,          /* 0x10340dd2 */
    NATIVE_STEER_P_B = 1u << 1,          /* 0x10340e49 */
    NATIVE_STEER_P_8000 = 1u << 2,       /* 0x10340e7b mov eax, ecx */
    NATIVE_STEER_P_C = 1u << 3,          /* 0x103410c6 */
    NATIVE_STEER_P_139 = 1u << 4,        /* 0x10340ecd */
    NATIVE_STEER_P_D = 1u << 5,          /* 0x10341067 */
    NATIVE_STEER_P_F = 1u << 6,          /* 0x10340f25 */
    NATIVE_STEER_P_G = 1u << 7,          /* 0x10340f6b */
    NATIVE_STEER_P_C_UNIT = 1u << 8,     /* 0x10341122 */
    NATIVE_STEER_P_C_LEN = 1u << 9,      /* 0x1034116d */
    NATIVE_STEER_P_G_ATAN = 1u << 10,    /* 0x10340fc5 */
    NATIVE_STEER_P_G_SQRT = 1u << 11,    /* 0x10341020 */
    NATIVE_STEER_P_END_SET = 1u << 12,   /* 0x103411cf */
    NATIVE_STEER_P_END_CLEAR = 1u << 13, /* 0x103411ec */
    NATIVE_STEER_P_CLAMP1 = 1u << 14,    /* 0x103411d4 or 0x103411f1 movaps xmm1, xmm0 */
    NATIVE_STEER_P_CLAMP2 = 1u << 15     /* 0x10341209 movaps xmm1, xmm0 */
};

typedef struct native_steer_out {
    uint32_t end;  /* NATIVE_STEER_END_* */
    uint32_t eip;  /* CALL: the target; RET: the return address; HAND: the instruction the lifted function runs from */
    uint32_t site; /* CALL: 0-9, the call (native_steer_resume[site] is its return address, pushed at the new ESP) */
    uint32_t direct; /* CALL: 1 for 0x10341c30 and 0x103751a0 (the target is the instruction's), 0 for a virtual call */
    uint32_t r[8];   /* EAX..EDI at the stop */
    uint8_t xmm[8][16];
    uint32_t fl_kind, fl_a, fl_b;
    uint32_t path; /* NATIVE_STEER_P_* */
} native_steer_out;

/* fld dword [y]; fld dword [x]; fpatan; fstp dword [out] (0x10340fc5..0x10340fcf), and fld dword [src]; fistp dword
 * [dst] (0x10340fe7, 0x10340feb): as the includer runs those instructions, on the unit that holds the guest's x87
 * state. */
static void native_steer_x87_atan(uint32_t y, uint32_t x, uint32_t out);
static void native_steer_x87_fistp(uint32_t src, uint32_t dst);

static __inline __m128 native_steer_ld(uint32_t addr) { /* movss xmm, dword [addr] */
    return _mm_load_ss((const float *)NATIVE_GP(addr));
}

static __inline void native_steer_st(uint32_t addr, __m128 v) { /* movss dword [addr], xmm */
    _mm_store_ss((float *)NATIVE_GP(addr), v);
}

static __inline uint32_t native_steer_rd8(uint32_t addr) {
    return *NATIVE_GP(addr);
}

static __inline void native_steer_wr8(uint32_t addr, uint32_t v) {
    *NATIVE_GP(addr) = (uint8_t)v;
}

static __inline uint32_t native_steer_rd16(uint32_t addr) {
    uint16_t v;
    memcpy(&v, NATIVE_GP(addr), 2u);
    return v;
}

static __inline void native_steer_wr16(uint32_t addr, uint32_t v) {
    uint16_t w = (uint16_t)v;
    memcpy(NATIVE_GP(addr), &w, 2u);
}

/* comiss a, b: the packed flags of the comparison (ZF PF CF 111 unordered, 100 equal, 001 less, 000 greater; SF AF
 * OF clear). Each test is a comiss of the same two values (in either order: the same MXCSR flags) read through ja or
 * jae, which are false when unordered, so the MXCSR flags are those of one comiss. */
static __inline uint32_t native_steer_comiss(__m128 a, __m128 b) {
    if (_mm_comigt_ss(a, b)) return 0x0200u; /* a > b */
    if (_mm_comigt_ss(b, a)) return 0x0300u; /* a < b */
    if (_mm_comige_ss(a, b)) return 0x4200u; /* a == b */
    return 0x4700u;
}

#define NATIVE_STEER_GT(p) ((p) == 0x0200u) /* ja taken (CF and ZF clear) */

/* Runs one segment from eip (the entry or native_steer_resume[k]) with the registers r and XMM registers xmm, the
 * flags as the caller holds them. 0: declined, nothing written. 1: o holds the state at the stop. */
static int native_steer_run(uint8_t *const *pt, uint32_t eip, const uint32_t r[8], const uint8_t xmm[8][16],
                            native_steer_out *o) {
    uint32_t eax = r[0], ecx = r[1], edx = r[2], ebx = r[3], esp = r[4], ebp = r[5], esi = r[6], edi = r[7];
    uint32_t S, fl_kind = NATIVE_STEER_FL_KEEP, fl_a = 0u, fl_b = 0u, path = 0u, v, k;
    __m128 x0 = _mm_loadu_ps((const float *)xmm[0]), x1 = _mm_loadu_ps((const float *)xmm[1]),
           x2 = _mm_loadu_ps((const float *)xmm[2]), x3 = _mm_loadu_ps((const float *)xmm[3]),
           x4 = _mm_loadu_ps((const float *)xmm[4]), x5 = _mm_loadu_ps((const float *)xmm[5]),
           x6 = _mm_loadu_ps((const float *)xmm[6]), x7 = _mm_loadu_ps((const float *)xmm[7]);
#define NS_FLAGS(kind, a, b) (fl_kind = (kind), fl_a = (a), fl_b = (b))
#define NS_HAND(at)                     \
    do {                                \
        o->end = NATIVE_STEER_END_HAND; \
        o->eip = (at);                  \
        goto stop;                      \
    } while (0)
#define NS_NEED(addr, len, at)                       \
    do {                                             \
        if (!native_mapped(pt, (addr), (len))) NS_HAND(at); \
    } while (0)
#define NS_CALL(k_, target, direct_) /* the target is read before the return address is pushed */ \
    do {                                                                                     \
        o->eip = (target);                                                                   \
        esp -= 4u;                                                                           \
        native_wr32(esp, native_steer_resume[k_]);                                           \
        o->end = NATIVE_STEER_END_CALL;                                                      \
        o->site = (k_);                                                                      \
        o->direct = (direct_);                                                               \
        goto stop;                                                                           \
    } while (0)

    /* the start: the entry or a return; the frame, the object and the static addresses */
    if (eip == NATIVE_STEER_ENTRY) {
        S = esp - 0x28u;
        esi = ecx; /* the object (0x10340da4 mov esi, ecx) */
    } else {
        for (k = 0u; k < NATIVE_STEER_N_SITES && native_steer_resume[k] != eip; ++k) {
        }
        if (k == NATIVE_STEER_N_SITES) return 0;
        S = esp;
    }
    if (!native_mapped(pt, S - 8u, 0x34u) || !native_mapped(pt, esi, NATIVE_STEER_OBJ) ||
        !native_mapped(pt, 0x11bd16dcu, 2u) || !native_mapped(pt, 0x11bd193cu, 0xcu) || !native_mapped(pt, 0x11bd1b20u, 1u) ||
        !native_mapped(pt, NATIVE_STEER_ONE, 4u) || !native_mapped(pt, NATIVE_STEER_ANGLE, 4u) ||
        !native_mapped(pt, NATIVE_STEER_SCALE, 4u)) {
        return 0;
    }
    memset(o, 0, sizeof *o);
    switch (eip) {
    case 0x10340e0du: goto r_a;
    case 0x10340e55u: goto r_b1;
    case 0x10340e5cu: goto r_b2;
    case 0x10340e68u: goto r_b3;
    case 0x103410d9u: goto r_c;
    case 0x10340f91u: goto r_g;
    case 0x10340f31u: goto r_f;
    case 0x10341094u: goto r_d;
    case 0x10341053u: goto r_e;
    case 0x103411b4u: goto r_end;
    default: break;
    }

    /* ---- the entry ---- */
    esp -= 0x24u; /* 0x10340da0 sub esp, 0x24 */
    NS_FLAGS(NATIVE_STEER_FL_SUB32, esp + 0x24u, 0x24u);
    esp -= 4u; /* 0x10340da3 push esi */
    native_wr32(esp, r[6]);
    /* 0x10340da4 mov esi, ecx (above) */
    v = native_steer_rd8(esi + 0x1b0u) & 0xb8u; /* 0x10340da6 and byte [esi+0x1b0], 0xb8 */
    native_steer_wr8(esi + 0x1b0u, v);
    NS_FLAGS(NATIVE_STEER_FL_LOGIC8, v, 0u);
    v = native_steer_rd8(esi + 0x1b0u) & 0x10u; /* 0x10340dad test byte [esi+0x1b0], 0x10 */
    NS_FLAGS(NATIVE_STEER_FL_LOGIC8, v, 0u);
    eax = native_rd32(esi + 0x1bcu);        /* 0x10340db4 mov eax, [esi+0x1bc] */
    native_wr32(esi + 0x1b8u, eax);         /* 0x10340dba mov [esi+0x1b8], eax */
    native_wr32(esi + 0x1c4u, 0x3f800000u); /* 0x10340dc0 mov dword [esi+0x1c4], 0x3f800000 */
    if (v == 0u) goto b;                    /* 0x10340dca je 0x10340e49 */
    v = native_rd32(esi + 0x18u);           /* 0x10340dcc cmp dword [esi+0x18], 0 */
    NS_FLAGS(NATIVE_STEER_FL_SUB32, v, 0u);
    if (v != 0u) goto b; /* 0x10340dd0 jne 0x10340e49 */
    path |= NATIVE_STEER_P_A;
    x1 = _mm_setzero_ps();              /* 0x10340dd2 xorps xmm1, xmm1 */
    native_wr32(esp + 0x24u, 0u);       /* 0x10340dd5 mov dword [esp+0x24], 0 */
    eax = native_rd32(esp + 0x24u);     /* 0x10340ddd mov eax, [esp+0x24] */
    x0 = _mm_setzero_ps();              /* 0x10340de1 xorps xmm0, xmm0 */
    x0 = _mm_unpacklo_ps(x0, x1);       /* 0x10340de4 unpcklps xmm0, xmm1 */
    _mm_storel_epi64((__m128i *)NATIVE_GP(esi + 0xf8u), _mm_castps_si128(x0)); /* 0x10340de7 movq [esi+0xf8], xmm0 */
    native_wr32(esi + 0x100u, eax);     /* 0x10340def mov [esi+0x100], eax */
    eax = (eax & 0xffff0000u) | native_steer_rd16(0x11bd16dcu); /* 0x10340df5 mov ax, [0x11bd16dc] */
    native_steer_st(esp + 0x14u, x1);   /* 0x10340dfb movss [esp+0x14], xmm1 */
    native_steer_wr16(esi + 0x10cu, eax); /* 0x10340e01 mov [esi+0x10c], ax */
    NS_CALL(0u, 0x10341c30u, 1u);         /* 0x10340e08 call 0x10341c30 (ECX: the entry's, = ESI) */

r_a: /* 0x10340e0d, after 0x10341c30 (A) */
    x0 = _mm_castsi128_ps(_mm_loadl_epi64((const __m128i *)NATIVE_GP(esi + 0x1a0u))); /* movq xmm0, [esi+0x1a0] */
    eax = native_rd32(esi + 0x1a8u);                                                 /* 0x10340e15 */
    _mm_storel_epi64((__m128i *)NATIVE_GP(esi + 0x98u), _mm_castps_si128(x0));       /* 0x10340e1b movq [esi+0x98] */
    native_wr32(esi + 0xa0u, eax);                                                   /* 0x10340e23 */
    x0 = _mm_castsi128_ps(_mm_loadl_epi64((const __m128i *)NATIVE_GP(0x11bd193cu))); /* 0x10340e29 movq xmm0, [0x11bd193c] */
    _mm_storel_epi64((__m128i *)NATIVE_GP(esi + 0x1a0u), _mm_castps_si128(x0));      /* 0x10340e31 movq [esi+0x1a0] */
    eax = native_rd32(0x11bd1944u);                                                  /* 0x10340e39 */
    native_wr32(esi + 0x1a8u, eax);                                                  /* 0x10340e3e */
    goto end; /* 0x10340e44 jmp 0x103411ad */

b: /* 0x10340e49 (B) */
    path |= NATIVE_STEER_P_B;
    eax = native_rd32(esi); /* mov eax, [esi] */
    ecx = esp + 4u;         /* 0x10340e4b lea ecx, [esp+4] */
    esp -= 4u;              /* 0x10340e4f push ecx */
    native_wr32(esp, ecx);
    ecx = esi;                              /* 0x10340e50 mov ecx, esi */
    NS_NEED(eax + 0x50u, 4u, 0x10340e52u); /* 0x10340e52 call [eax+0x50] */
    NS_CALL(1u, native_rd32(eax + 0x50u), 0u);

r_b1: /* 0x10340e55 */
    ecx = esi; /* mov ecx, esi */
    NS_CALL(2u, 0x10341c30u, 1u); /* 0x10340e57 call 0x10341c30 */

r_b2: /* 0x10340e5c */
    eax = native_rd32(esi); /* mov eax, [esi] */
    ecx = esp + 8u;         /* 0x10340e5e lea ecx, [esp+8] */
    esp -= 4u;              /* 0x10340e62 push ecx */
    native_wr32(esp, ecx);
    ecx = esi;                              /* 0x10340e63 mov ecx, esi */
    NS_NEED(eax + 0x50u, 4u, 0x10340e65u); /* 0x10340e65 call [eax+0x50] */
    NS_CALL(3u, native_rd32(eax + 0x50u), 0u);

r_b3: /* 0x10340e68 */
    ecx = 0x8000u;                    /* mov ecx, 0x8000 */
    NS_NEED(eax, 2u, 0x10340e6du);   /* 0x10340e6d mov ax, [eax] */
    eax = (eax & 0xffff0000u) | native_steer_rd16(eax);
    v = native_steer_rd16(esp + 4u); /* 0x10340e70 sub ax, [esp+4] */
    NS_FLAGS(NATIVE_STEER_FL_SUB16, eax & 0xffffu, v);
    eax = (eax & 0xffff0000u) | ((eax - v) & 0xffffu);
    NS_FLAGS(NATIVE_STEER_FL_SUB16, eax & 0xffffu, ecx & 0xffffu); /* 0x10340e75 cmp ax, cx */
    v = (eax & 0xffffu) != (ecx & 0xffffu);
    eax = (uint32_t)(int32_t)(int16_t)(uint16_t)eax; /* 0x10340e78 cwde */
    if (!v) {                                        /* 0x10340e79 jne 0x10340e7d */
        path |= NATIVE_STEER_P_8000;
        eax = ecx; /* 0x10340e7b mov eax, ecx */
    }
    ecx = native_rd32(esi + 0x18u);                          /* 0x10340e7d mov ecx, [esi+0x18] */
    x0 = _mm_castsi128_ps(_mm_cvtsi32_si128((int)eax));      /* 0x10340e80 movd xmm0, eax */
    x0 = _mm_cvtepi32_ps(_mm_castps_si128(x0));              /* 0x10340e84 cvtdq2ps xmm0, xmm0 */
    x0 = _mm_mul_ss(x0, native_steer_ld(NATIVE_STEER_ANGLE)); /* 0x10340e87 mulss xmm0, [0x1176b2d8] */
    native_steer_st(esi + 0x16cu, x0);                       /* 0x10340e8f movss [esi+0x16c], xmm0 */
    x2 = native_steer_ld(esi + 0x98u);                       /* 0x10340e97 movss xmm2, [esi+0x98] */
    x3 = native_steer_ld(esi + 0xa0u);                       /* 0x10340e9f movss xmm3, [esi+0xa0] */
    native_steer_st(esp + 0x10u, x2);                        /* 0x10340ea7 movss [esp+0x10], xmm2 */
    native_steer_st(esp + 0xcu, x3);                         /* 0x10340ead movss [esp+0xc], xmm3 */
    NS_FLAGS(NATIVE_STEER_FL_LOGIC32, ecx, 0u);              /* 0x10340eb3 test ecx, ecx */
    if (ecx != 0u) goto c;                                   /* 0x10340eb5 jne 0x103410c6 */
    v = native_steer_rd8(esi + 0x139u) & 8u;                 /* 0x10340ebb test byte [esi+0x139], 8 */
    NS_FLAGS(NATIVE_STEER_FL_LOGIC8, v, 0u);
    x0 = _mm_setzero_ps();            /* 0x10340ec2 xorps xmm0, xmm0 */
    native_steer_st(esp + 0x14u, x0); /* 0x10340ec5 movss [esp+0x14], xmm0 */
    if (v != 0u) {                    /* 0x10340ecb je 0x10340eea */
        path |= NATIVE_STEER_P_139;
        x1 = native_steer_ld(esi + 0x14cu); /* 0x10340ecd movss xmm1, [esi+0x14c] */
        native_steer_st(esi + 0x1bcu, x1);  /* 0x10340ed5 movss [esi+0x1bc], xmm1 */
        native_steer_st(esi + 0x168u, x1);  /* 0x10340edd movss [esi+0x168], xmm1 */
        goto end;                           /* 0x10340ee5 jmp 0x103411ad */
    }
    ecx = (ecx & 0xffffff00u) | native_steer_rd8(esi + 0x1b0u); /* 0x10340eea mov cl, [esi+0x1b0] */
    NS_FLAGS(NATIVE_STEER_FL_LOGIC8, ecx & 8u, 0u);              /* 0x10340ef0 test cl, 8 */
    if ((ecx & 8u) != 0u) goto d;                                /* 0x10340ef3 jne 0x10341067 */
    eax = native_rd32(esi + 0x130u);                             /* 0x10340ef9 mov eax, [esi+0x130] */
    NS_FLAGS(NATIVE_STEER_FL_LOGIC32, eax & 0x2000u, 0u);        /* 0x10340eff test eax, 0x2000 */
    if ((eax & 0x2000u) == 0u) {                                 /* 0x10340f04 jne 0x10340f0f */
        NS_FLAGS(NATIVE_STEER_FL_LOGIC8, ecx & 6u, 0u);          /* 0x10340f06 test cl, 6 */
        if ((ecx & 6u) != 0u) goto d;                            /* 0x10340f09 jne 0x10341067 */
    }
    v = native_steer_rd8(0x11bd1b20u); /* 0x10340f0f cmp byte [0x11bd1b20], 0 */
    NS_FLAGS(NATIVE_STEER_FL_SUB8, v, 0u);
    if (v != 0u) goto g;                            /* 0x10340f16 jne 0x10340f6b */
    NS_FLAGS(NATIVE_STEER_FL_LOGIC8, eax & 0x40u, 0u); /* 0x10340f18 test al, 0x40 */
    if ((eax & 0x40u) != 0u) goto g;                /* 0x10340f1a jne 0x10340f6b */
    v = native_steer_rd8(esi + 0x138u) & 4u;        /* 0x10340f1c test byte [esi+0x138], 4 */
    NS_FLAGS(NATIVE_STEER_FL_LOGIC8, v, 0u);
    if (v != 0u) goto g; /* 0x10340f23 jne 0x10340f6b */
    path |= NATIVE_STEER_P_F;
    eax = native_rd32(esi); /* 0x10340f25 mov eax, [esi] */
    ecx = esp + 8u;         /* 0x10340f27 lea ecx, [esp+8] */
    esp -= 4u;              /* 0x10340f2b push ecx */
    native_wr32(esp, ecx);
    ecx = esi;                              /* 0x10340f2c mov ecx, esi */
    NS_NEED(eax + 0x50u, 4u, 0x10340f2eu); /* 0x10340f2e call [eax+0x50] */
    NS_CALL(6u, native_rd32(eax + 0x50u), 0u);

r_f: /* 0x10340f31 (F) */
    x2 = native_steer_ld(esp + 0x10u); /* movss xmm2, [esp+0x10] */
    NS_NEED(eax, 2u, 0x10340f37u);     /* 0x10340f37 movzx eax, word [eax] */
    eax = native_steer_rd16(eax);
    NS_NEED(eax * 8u + 0x120351f4u, 4u, 0x10340f3au); /* 0x10340f3a movss xmm1, [eax*8+0x120351f4] */
    x1 = native_steer_ld(eax * 8u + 0x120351f4u);
    NS_NEED(eax * 8u + NATIVE_STEER_PAIRS, 4u, 0x10340f43u); /* 0x10340f43 mulss xmm2, [eax*8+0x120351f0] */
    x2 = _mm_mul_ss(x2, native_steer_ld(eax * 8u + NATIVE_STEER_PAIRS));
    x1 = _mm_mul_ss(x1, native_steer_ld(esp + 0xcu)); /* 0x10340f4c mulss xmm1, [esp+0xc] */
    x1 = _mm_add_ss(x1, x2);                          /* 0x10340f52 addss xmm1, xmm2 */
    native_steer_st(esi + 0x1bcu, x1);                /* 0x10340f56 movss [esi+0x1bc], xmm1 */
    native_steer_st(esi + 0x168u, x1);                /* 0x10340f5e movss [esi+0x168], xmm1 */
    goto end;                                         /* 0x10340f66 jmp 0x103411ad */

g: /* 0x10340f6b (G) */
    path |= NATIVE_STEER_P_G;
    x0 = native_steer_ld(esi + 0x50u); /* movss xmm0, [esi+0x50] */
    eax = esp + 0x1cu;                 /* 0x10340f70 lea eax, [esp+0x1c] */
    native_steer_st(esp + 8u, x0);     /* 0x10340f74 movss [esp+8], xmm0 */
    ecx = esi + 0x17cu;                /* 0x10340f7a lea ecx, [esi+0x17c] */
    x0 = native_steer_ld(esi + 0x58u); /* 0x10340f80 movss xmm0, [esi+0x58] */
    esp -= 4u;                         /* 0x10340f85 push eax */
    native_wr32(esp, eax);
    native_steer_st(esp + 0x1cu, x0); /* 0x10340f86 movss [esp+0x1c], xmm0 */
    NS_CALL(5u, 0x103751a0u, 1u);     /* 0x10340f8c call 0x103751a0 */

r_g: /* 0x10340f91, after 0x103751a0 (G) */
    NS_NEED(eax, 4u, 0x10340f91u);                    /* movss xmm1, [eax] */
    x1 = native_steer_ld(eax);
    x1 = _mm_sub_ss(x1, native_steer_ld(esp + 8u));  /* 0x10340f95 subss xmm1, [esp+8] */
    NS_NEED(eax + 8u, 4u, 0x10340f9bu);               /* 0x10340f9b movss xmm0, [eax+8] */
    x0 = native_steer_ld(eax + 8u);
    x0 = _mm_sub_ss(x0, native_steer_ld(esp + 0x18u)); /* 0x10340fa0 subss xmm0, [esp+0x18] */
    native_steer_st(esp + 8u, x1);                      /* 0x10340fa6 movss [esp+8], xmm1 */
    x1 = _mm_mul_ss(x1, x1);                            /* 0x10340fac mulss xmm1, xmm1 */
    native_steer_st(esp + 0x18u, x0);                   /* 0x10340fb0 movss [esp+0x18], xmm0 */
    x0 = _mm_mul_ss(x0, x0);                            /* 0x10340fb6 mulss xmm0, xmm0 */
    x1 = _mm_add_ss(x1, x0);                            /* 0x10340fba addss xmm1, xmm0 */
    v = native_steer_comiss(x1, native_steer_ld(esp + 0x14u)); /* 0x10340fbe comiss xmm1, [esp+0x14] */
    NS_FLAGS(NATIVE_STEER_FL_COMISS, v, 0u);
    if (NATIVE_STEER_GT(v)) { /* 0x10340fc3 jbe 0x10341020 */
        path |= NATIVE_STEER_P_G_ATAN;
        native_steer_x87_atan(esp + 8u, esp + 0x18u, esp + 0x18u); /* 0x10340fc5 fld; fld; fpatan; fstp [esp+0x18] */
        x0 = native_steer_ld(esp + 0x18u);                          /* 0x10340fd3 movss xmm0, [esp+0x18] */
        x0 = _mm_mul_ss(x0, native_steer_ld(NATIVE_STEER_SCALE));   /* 0x10340fd9 mulss xmm0, [0x1175076c] */
        native_steer_st(esp + 0x18u, x0);                           /* 0x10340fe1 movss [esp+0x18], xmm0 */
        native_steer_x87_fistp(esp + 0x18u, esp + 8u);              /* 0x10340fe7 fld [esp+0x18]; fistp [esp+8] */
        eax = native_steer_rd16(esp + 8u);                          /* 0x10340fef movzx eax, word [esp+8] */
        NS_NEED(eax * 8u + 0x120351f4u, 4u, 0x10340ff4u);           /* 0x10340ff4 movss xmm1, [eax*8+0x120351f4] */
        x1 = native_steer_ld(eax * 8u + 0x120351f4u);
        NS_NEED(eax * 8u + NATIVE_STEER_PAIRS, 4u, 0x10340ffdu); /* 0x10340ffd movss xmm0, [eax*8+0x120351f0] */
        x0 = native_steer_ld(eax * 8u + NATIVE_STEER_PAIRS);
        x1 = _mm_mul_ss(x1, native_steer_ld(esp + 0xcu));  /* 0x10341006 mulss xmm1, [esp+0xc] */
        x0 = _mm_mul_ss(x0, native_steer_ld(esp + 0x10u)); /* 0x1034100c mulss xmm0, [esp+0x10] */
        x1 = _mm_add_ss(x1, x0);                           /* 0x10341012 addss xmm1, xmm0 */
        native_steer_st(esi + 0x1bcu, x1);                 /* 0x10341016 movss [esi+0x1bc], xmm1 */
    } else {                                               /* 0x1034101e jmp 0x10341047 */
        path |= NATIVE_STEER_P_G_SQRT;
        x0 = native_steer_ld(esp + 0x10u);                      /* 0x10341020 movss xmm0, [esp+0x10] */
        x1 = native_steer_ld(esp + 0xcu);                       /* 0x10341026 movss xmm1, [esp+0xc] */
        x0 = _mm_mul_ss(x0, x0);                                /* 0x1034102c mulss xmm0, xmm0 */
        x1 = _mm_mul_ss(x1, x1);                                /* 0x10341030 mulss xmm1, xmm1 */
        x1 = _mm_add_ss(x1, x0);                                /* 0x10341034 addss xmm1, xmm0 */
        x0 = _mm_move_ss(_mm_setzero_ps(), _mm_sqrt_ss(x1));    /* 0x10341038 xorps xmm0, xmm0; sqrtss xmm0, xmm1 */
        native_steer_st(esi + 0x1bcu, x0);                      /* 0x1034103f movss [esi+0x1bc], xmm0 */
    }
    eax = native_rd32(esi); /* 0x10341047 mov eax, [esi] */
    ecx = esp + 8u;         /* 0x10341049 lea ecx, [esp+8] */
    esp -= 4u;              /* 0x1034104d push ecx */
    native_wr32(esp, ecx);
    ecx = esi;                              /* 0x1034104e mov ecx, esi */
    NS_NEED(eax + 0x50u, 4u, 0x10341050u); /* 0x10341050 call [eax+0x50] */
    NS_CALL(8u, native_rd32(eax + 0x50u), 0u);

r_e: /* 0x10341053 (E) */
    x0 = native_steer_ld(esp + 0x10u); /* movss xmm0, [esp+0x10] */
    NS_NEED(eax, 2u, 0x10341059u);     /* 0x10341059 movzx eax, word [eax] */
    eax = native_steer_rd16(eax);
    NS_NEED(eax * 8u + NATIVE_STEER_PAIRS, 4u, 0x1034105cu); /* 0x1034105c mulss xmm0, [eax*8+0x120351f0] */
    x0 = _mm_mul_ss(x0, native_steer_ld(eax * 8u + NATIVE_STEER_PAIRS));
    goto pair1; /* 0x10341065 jmp 0x103410a6 */

d: /* 0x10341067 (D) */
    path |= NATIVE_STEER_P_D;
    x0 = x2;                 /* movaps xmm0, xmm2 */
    eax = native_rd32(esi);  /* 0x1034106a mov eax, [esi] */
    x1 = x3;                 /* 0x1034106c movaps xmm1, xmm3 */
    x0 = _mm_mul_ss(x0, x2); /* 0x1034106f mulss xmm0, xmm2 */
    ecx = esp + 8u;          /* 0x10341073 lea ecx, [esp+8] */
    x1 = _mm_mul_ss(x1, x3); /* 0x10341077 mulss xmm1, xmm3 */
    esp -= 4u;               /* 0x1034107b push ecx */
    native_wr32(esp, ecx);
    ecx = esi;                                           /* 0x1034107c mov ecx, esi */
    x1 = _mm_add_ss(x1, x0);                             /* 0x1034107e addss xmm1, xmm0 */
    x0 = _mm_move_ss(_mm_setzero_ps(), _mm_sqrt_ss(x1)); /* 0x10341082 xorps xmm0, xmm0; sqrtss xmm0, xmm1 */
    native_steer_st(esi + 0x1bcu, x0);                   /* 0x10341089 movss [esi+0x1bc], xmm0 */
    NS_NEED(eax + 0x50u, 4u, 0x10341091u);              /* 0x10341091 call [eax+0x50] */
    NS_CALL(7u, native_rd32(eax + 0x50u), 0u);

r_d: /* 0x10341094 (D) */
    NS_NEED(eax, 2u, 0x10341094u); /* movzx eax, word [eax] */
    eax = native_steer_rd16(eax);
    NS_NEED(eax * 8u + NATIVE_STEER_PAIRS, 4u, 0x10341097u); /* 0x10341097 movss xmm0, [eax*8+0x120351f0] */
    x0 = native_steer_ld(eax * 8u + NATIVE_STEER_PAIRS);
    x0 = _mm_mul_ss(x0, native_steer_ld(esp + 0x10u)); /* 0x103410a0 mulss xmm0, [esp+0x10] */
pair1:
    NS_NEED(eax * 8u + 0x120351f4u, 4u, 0x103410a6u); /* 0x103410a6 movss xmm1, [eax*8+0x120351f4] */
    x1 = native_steer_ld(eax * 8u + 0x120351f4u);
    x1 = _mm_mul_ss(x1, native_steer_ld(esp + 0xcu)); /* 0x103410af mulss xmm1, [esp+0xc] */
    x1 = _mm_add_ss(x1, x0);                          /* 0x103410b5 addss xmm1, xmm0 */
    native_steer_st(esi + 0x168u, x1);                /* 0x103410b9 movss [esi+0x168], xmm1 */
    goto end;                                         /* 0x103410c1 jmp 0x103411ad */

c: /* 0x103410c6 (C) */
    path |= NATIVE_STEER_P_C;
    NS_NEED(ecx + 0x44u, 4u, 0x103410c6u); /* mov ecx, [ecx+0x44] */
    ecx = native_rd32(ecx + 0x44u);
    x0 = native_steer_ld(esi + 0x20u); /* 0x103410c9 movss xmm0, [esi+0x20] */
    esp -= 4u;                         /* 0x103410ce push ecx */
    native_wr32(esp, ecx);
    native_steer_st(esp, x0);      /* 0x103410cf movss [esp], xmm0 */
    NS_NEED(ecx, 4u, 0x103410d4u); /* 0x103410d4 mov eax, [ecx] */
    eax = native_rd32(ecx);
    NS_NEED(eax + 0x2cu, 4u, 0x103410d6u); /* 0x103410d6 call [eax+0x2c] */
    NS_CALL(4u, native_rd32(eax + 0x2cu), 0u);

r_c: /* 0x103410d9, after +0x2c (C) */
    NS_NEED(eax + 0x30u, 4u, 0x103410d9u); /* movss xmm2, [eax+0x30] */
    x2 = native_steer_ld(eax + 0x30u);
    NS_NEED(eax + 0x34u, 4u, 0x103410deu); /* 0x103410de movss xmm4, [eax+0x34] */
    x4 = native_steer_ld(eax + 0x34u);
    NS_NEED(eax + 0x24u, 4u, 0x103410e3u); /* 0x103410e3 subss xmm2, [eax+0x24] */
    x2 = _mm_sub_ss(x2, native_steer_ld(eax + 0x24u));
    NS_NEED(eax + 0x28u, 4u, 0x103410e8u); /* 0x103410e8 subss xmm4, [eax+0x28] */
    x4 = _mm_sub_ss(x4, native_steer_ld(eax + 0x28u));
    NS_NEED(eax + 0x38u, 4u, 0x103410edu); /* 0x103410ed movss xmm5, [eax+0x38] */
    x5 = native_steer_ld(eax + 0x38u);
    NS_NEED(eax + 0x2cu, 4u, 0x103410f2u); /* 0x103410f2 subss xmm5, [eax+0x2c] */
    x5 = _mm_sub_ss(x5, native_steer_ld(eax + 0x2cu));
    x0 = x2;                          /* 0x103410f7 movaps xmm0, xmm2 */
    x0 = _mm_mul_ss(x0, x2);          /* 0x103410fa mulss xmm0, xmm2 */
    x1 = x4;                          /* 0x103410fe movaps xmm1, xmm4 */
    x1 = _mm_mul_ss(x1, x4);          /* 0x10341101 mulss xmm1, xmm4 */
    x1 = _mm_add_ss(x1, x0);          /* 0x10341105 addss xmm1, xmm0 */
    x0 = x5;                          /* 0x10341109 movaps xmm0, xmm5 */
    x0 = _mm_mul_ss(x0, x5);          /* 0x1034110c mulss xmm0, xmm5 */
    x1 = _mm_add_ss(x1, x0);          /* 0x10341110 addss xmm1, xmm0 */
    x0 = _mm_setzero_ps();            /* 0x10341114 xorps xmm0, xmm0 */
    native_steer_st(esp + 0x14u, x0); /* 0x10341117 movss [esp+0x14], xmm0 */
    v = native_steer_comiss(x1, x0);  /* 0x1034111d comiss xmm1, xmm0 */
    NS_FLAGS(NATIVE_STEER_FL_COMISS, v, 0u);
    if (NATIVE_STEER_GT(v)) { /* 0x10341120 jbe 0x1034116d */
        path |= NATIVE_STEER_P_C_UNIT;
        x3 = native_steer_ld(NATIVE_STEER_ONE);               /* 0x10341125 movss xmm3, [0x1173e2d0] */
        x0 = _mm_move_ss(_mm_setzero_ps(), _mm_sqrt_ss(x1)); /* 0x10341122 xorps xmm0, xmm0; 0x1034112d sqrtss xmm0, xmm1 */
        x3 = _mm_div_ss(x3, x0);                             /* 0x10341131 divss xmm3, xmm0 */
        x1 = x3;                                             /* 0x10341135 movaps xmm1, xmm3 */
        x0 = x3;                                             /* 0x10341138 movaps xmm0, xmm3 */
        x1 = _mm_mul_ss(x1, x2);                             /* 0x1034113b mulss xmm1, xmm2 */
        x2 = native_steer_ld(esi + 0x9cu);                   /* 0x1034113f movss xmm2, [esi+0x9c] */
        x0 = _mm_mul_ss(x0, x4);                             /* 0x10341147 mulss xmm0, xmm4 */
        x1 = _mm_mul_ss(x1, native_steer_ld(esi + 0x98u));   /* 0x1034114b mulss xmm1, [esi+0x98] */
        x2 = _mm_mul_ss(x2, x0);                             /* 0x10341153 mulss xmm2, xmm0 */
        x3 = _mm_mul_ss(x3, x5);                             /* 0x10341157 mulss xmm3, xmm5 */
        x2 = _mm_add_ss(x2, x1);                             /* 0x1034115b addss xmm2, xmm1 */
        x3 = _mm_mul_ss(x3, native_steer_ld(esi + 0xa0u));   /* 0x1034115f mulss xmm3, [esi+0xa0] */
        x2 = _mm_add_ss(x2, x3);                             /* 0x10341167 addss xmm2, xmm3 */
    } else {                                                 /* 0x1034116b jmp 0x1034119d */
        path |= NATIVE_STEER_P_C_LEN;
        x1 = native_steer_ld(esi + 0x9cu); /* 0x1034116d movss xmm1, [esi+0x9c] */
        x2 = native_steer_ld(esi + 0x98u); /* 0x10341175 movss xmm2, [esi+0x98] */
        x0 = native_steer_ld(esi + 0xa0u); /* 0x1034117d movss xmm0, [esi+0xa0] */
        x2 = _mm_mul_ss(x2, x2);           /* 0x10341185 mulss xmm2, xmm2 */
        x1 = _mm_mul_ss(x1, x1);           /* 0x10341189 mulss xmm1, xmm1 */
        x0 = _mm_mul_ss(x0, x0);           /* 0x1034118d mulss xmm0, xmm0 */
        x2 = _mm_add_ss(x2, x1);           /* 0x10341191 addss xmm2, xmm1 */
        x2 = _mm_add_ss(x2, x0);           /* 0x10341195 addss xmm2, xmm0 */
        x2 = _mm_sqrt_ss(x2);              /* 0x10341199 sqrtss xmm2, xmm2 */
    }
    native_steer_st(esi + 0x1bcu, x2); /* 0x1034119d movss [esi+0x1bc], xmm2 */
    native_steer_st(esi + 0x168u, x2); /* 0x103411a5 movss [esi+0x168], xmm2 */

end: /* 0x103411ad */
    eax = native_rd32(esi);                 /* mov eax, [esi] */
    ecx = esi;                              /* 0x103411af mov ecx, esi */
    NS_NEED(eax + 0x10u, 4u, 0x103411b1u); /* 0x103411b1 call [eax+0x10] */
    NS_CALL(9u, native_rd32(eax + 0x10u), 0u);

r_end: /* 0x103411b4, after +0x10 */
    x1 = native_steer_ld(esi + 0x1bcu);     /* movss xmm1, [esi+0x1bc] */
    x0 = native_steer_ld(esp + 0x14u);      /* 0x103411bc movss xmm0, [esp+0x14] */
    NS_NEED(eax + 0x1d4u, 4u, 0x103411c2u); /* 0x103411c2 mov eax, [eax+0x1d4] */
    eax = native_rd32(eax + 0x1d4u);
    eax >>= 13;                                   /* 0x103411c8 shr eax, 0xd (its flags: the test below sets them all) */
    NS_FLAGS(NATIVE_STEER_FL_LOGIC8, eax & 1u, 0u); /* 0x103411cb test al, 1 */
    if ((eax & 1u) != 0u) {                       /* 0x103411cd je 0x103411ec */
        path |= NATIVE_STEER_P_END_SET;
        v = native_steer_comiss(x1, x0); /* 0x103411cf comiss xmm1, xmm0 */
        if (!NATIVE_STEER_GT(v)) {       /* 0x103411d2 ja 0x103411d7 */
            path |= NATIVE_STEER_P_CLAMP1;
            x1 = x0; /* 0x103411d4 movaps xmm1, xmm0 */
        }
        native_steer_st(esi + 0x1bcu, x1); /* 0x103411d7 movss [esi+0x1bc], xmm1 */
        x1 = native_steer_ld(esi + 0x168u); /* 0x103411df movss xmm1, [esi+0x168] */
        v = native_steer_comiss(x1, x0);    /* 0x103411e7 comiss xmm1, xmm0; 0x103411ea jmp 0x10341207 */
    } else {
        path |= NATIVE_STEER_P_END_CLEAR;
        v = native_steer_comiss(x0, x1); /* 0x103411ec comiss xmm0, xmm1 */
        if (!NATIVE_STEER_GT(v)) {       /* 0x103411ef ja 0x103411f4 */
            path |= NATIVE_STEER_P_CLAMP1;
            x1 = x0; /* 0x103411f1 movaps xmm1, xmm0 */
        }
        native_steer_st(esi + 0x1bcu, x1); /* 0x103411f4 movss [esi+0x1bc], xmm1 */
        x1 = native_steer_ld(esi + 0x168u); /* 0x103411fc movss xmm1, [esi+0x168] */
        v = native_steer_comiss(x0, x1);    /* 0x10341204 comiss xmm0, xmm1 */
    }
    if (!NATIVE_STEER_GT(v)) { /* 0x10341207 ja 0x1034120c */
        path |= NATIVE_STEER_P_CLAMP2;
        x1 = x0; /* 0x10341209 movaps xmm1, xmm0 */
    }
    native_steer_st(esi + 0x168u, x1); /* 0x1034120c movss [esi+0x168], xmm1 */
    v = native_steer_rd8(esi + 0x1b0u) & 0xe7u; /* 0x10341214 and byte [esi+0x1b0], 0xe7 */
    native_steer_wr8(esi + 0x1b0u, v);
    NS_FLAGS(NATIVE_STEER_FL_LOGIC8, v, 0u);
    esi = native_rd32(esp); /* 0x1034121b pop esi */
    esp += 4u;
    NS_FLAGS(NATIVE_STEER_FL_ADD32, esp, 0x24u); /* 0x1034121c add esp, 0x24 */
    esp += 0x24u;
    o->end = NATIVE_STEER_END_RET; /* 0x1034121f ret */
    o->eip = native_rd32(esp);
    esp += 4u;

stop:
    o->r[0] = eax;
    o->r[1] = ecx;
    o->r[2] = edx;
    o->r[3] = ebx;
    o->r[4] = esp;
    o->r[5] = ebp;
    o->r[6] = esi;
    o->r[7] = edi;
    _mm_storeu_ps((float *)o->xmm[0], x0);
    _mm_storeu_ps((float *)o->xmm[1], x1);
    _mm_storeu_ps((float *)o->xmm[2], x2);
    _mm_storeu_ps((float *)o->xmm[3], x3);
    _mm_storeu_ps((float *)o->xmm[4], x4);
    _mm_storeu_ps((float *)o->xmm[5], x5);
    _mm_storeu_ps((float *)o->xmm[6], x6);
    _mm_storeu_ps((float *)o->xmm[7], x7);
    o->fl_kind = fl_kind;
    o->fl_a = fl_a;
    o->fl_b = fl_b;
    o->path = path;
    return 1;
#undef NS_FLAGS
#undef NS_HAND
#undef NS_NEED
#undef NS_CALL
}

#endif /* ROME2_NATIVE_STEER_BLEND_H */
