/*
 * cell_pairs.h - native C for 0x1038a6a0 (core_builder_38a6a0 in the image's function index): an object walks the entry
 * lists of its grid cells and meets each other object of them once. Creative Assembly engine code (work/module_map:
 * core, engine); its caller 0x101b0810 (battle_rebuild_shuffled_list_every_100_ticks_101b0810 in the index) runs it
 * for each object of [edi+0x288] on the battle's model tick (0x101b0887, 0x101b0949, 0x101b099e), with the bit set at
 * 0x11afc200 as its argument. thiscall, `ret 4`.
 *
 * What the bytes show (each step of the code below cites the instruction it follows):
 *   ECX     this (EDI from 0x1038a6a5): +0x38 a byte (0: nothing done), +0x40 flags (0x287: something to do), +0x34
 *           a key, +0xc8 the cells (0x1c bytes each; +0x18 a pointer to the first entry's pointer), +0xcc how many
 *           (unsigned; read again after each cell), and the fields the pair code below reads and writes
 *   arg     a bit set (one dword per 32 ids: [arg + 4 * (id >> 5)], bit id & 31) and, at arg + 0x2004, a vector of
 *           u16 that 0x101a2d50 (vector_u16_push_back) appends to: {+0 capacity, +4 count, +8 data}
 *   entry   +0 a kind (8: the virtual function +0x48 of [+0xc] is called with this), +4 the other object's key (its
 *           low 16 bits its id), +8 the other object, +0x14 the next entry (0 ends the list); an entry equal to its
 *           cell's address is skipped
 *   pair    an id not yet in the set is added and appended; then a chain of tests (bytes, keys, flags, comiss of
 *           distances) either ends the pair, or calls 0x1038a450 (a pair whose squared distance is below its
 *           squared reach) and, on what it returns and more tests, adds pushes to the fields of both objects
 *           (mulss, addss, subss, divss, minss, maxss, andps with 0x1173e310, xorps with 0x117453c0, the table of
 *           float pairs at 0x120351f0 indexed by u16 ids)
 * At the end (all cells walked) it sets this+0x39 to 1; `pop edi; pop esi; add esp, 0x34; ret 4`.
 *
 * The frame, at S = ESP after the prologue (ESP at entry is S + 0x3c):
 *   S+0 saved EDI;   S+4 saved ESI;   S+8, S+0xc, S+0x10, S+0x14 float stores read back as dwords;   S+0x18 this's
 *   key;   S+0x1c the cell's index;   S+0x20 the set's dword, then the id, then dx;   S+0x24 the id, then the squared
 *   distance;   S+0x28 the set's index, then the squared reach;   S+0x2c the other's key, then dz;   S+0x30 the
 *   cell;   S+0x34 the entry;   S+0x38, S+0x39, S+0x3a, S+0x3b bytes;   S+0x3c the return address;   S+0x40 arg.
 *
 * The stand-in (live_native.c) runs from the entry, and from the returns of the function's three calls (RESUME_PUSH,
 * RESUME_PAIR, RESUME_KIND8): everything but the calls, every write and read in the original's order at the
 * original's addresses (the frame included), the registers, flags and XMM registers as the original has them, every
 * SSE operation as the same instruction on the same values. It hands the function back to its lifted form at:
 *   0x1038a8e4  a pair that calls 0x1038a450 (the lifted function makes the call; its return comes back here)
 *   0x1038a774  an append the vector has no room for (0x101a2d50 grows it), or whose vector is unmapped
 *   0x1038ad81  an entry of kind 8 (the virtual call)
 *   0x1038a6e0, 0x1038a710, 0x1038a9a7, 0x1038aa15  before a read of an unmapped byte (the lifted function faults
 *           where the original does), and 0x1038a710 after NATIVE_PAIRS_MAX entries
 * with the state the original has there. The frame's entry pointer (S+0x34) is read again at 0x1038ad78 and
 * 0x1038ad8a and its +0x14 at 0x1038ad92, where the flags are those of the branch that led there: so that no read
 * there can fault, the stand-in hands back at 0x1038a710 (or 0x1038a774 for the append) an entry whose stores (the
 * set's dword, the other object's fields, the vector's slot and count) could write [S+0x34, S+0x38), declines a
 * call whose object lies over it and a resume whose entry pointer is not mapped or whose other object lies over it.
 * The hand-backs at 0x1038ad78 and 0x1038ad92 that remain are not reached. 0x101a2d50's own path for an append with room is run here: the u16 stored
 * at data + 2 * count and the count incremented (read again), EAX and ECX as it leaves them, and its frame
 * [S - 0x10, S) written as the call writes it (the argument S + 0x20, the return address 0x1038a784, ESI, EDI); an
 * append whose vector lies over that frame is handed back at 0x1038a774. The MXCSR at the last such call is kept
 * (mx_call), for the runtime, which keeps the MXCSR at every call for the end of a trial at a fault (lift_leave).
 * Before anything it declines (0) a state whose frame (and the 16 bytes below it), object or the image's constants
 * are unmapped, or whose MXCSR (its flags aside) is not 0x1f80 (then nothing has been written). The frame below the final ESP (S + 0x44) is written, as
 * the original writes it, because the lifted function reads it after a hand-back.
 */
#ifndef ROME2_NATIVE_CELL_PAIRS_H
#define ROME2_NATIVE_CELL_PAIRS_H

#include <emmintrin.h>

#include "native_guest.h"

#define NATIVE_PAIRS_ENTRY 0x1038a6a0u
#define NATIVE_PAIRS_RESUME_PUSH 0x1038a784u  /* return from 0x1038a77f call 0x101a2d50 */
#define NATIVE_PAIRS_RESUME_PAIR 0x1038a91bu  /* return from 0x1038a916 call 0x1038a450 */
#define NATIVE_PAIRS_RESUME_KIND8 0x1038ad8au /* return from 0x1038ad87 call [eax+0x48] */
#define NATIVE_PAIRS_AT_CELL 0x1038a6e0u
#define NATIVE_PAIRS_AT_ENTRY 0x1038a710u
#define NATIVE_PAIRS_AT_PUSH 0x1038a774u
#define NATIVE_PAIRS_AT_PAIR 0x1038a8e4u
#define NATIVE_PAIRS_AT_TABLE_A 0x1038a9a7u
#define NATIVE_PAIRS_AT_TABLE_B 0x1038aa15u
#define NATIVE_PAIRS_AT_TEST8 0x1038ad78u
#define NATIVE_PAIRS_AT_KIND8 0x1038ad81u
#define NATIVE_PAIRS_AT_NEXT 0x1038ad92u
#define NATIVE_PAIRS_ABS 0x1173e310u   /* andps operand: 16 bytes */
#define NATIVE_PAIRS_SIGN 0x117453c0u  /* xorps operand: 16 bytes */
#define NATIVE_PAIRS_TABLE 0x120351f0u /* float pairs, 8 bytes per u16 id */
#define NATIVE_PAIRS_MAX 0x400000u     /* entries walked in one run before it hands back */

/* The flags at the stand-in's end: those of `add a, b` (the ret), `sub a, b`, `test a, a` (logic), `and a, ...` then
 * `bts` of a clear bit (logic of a, then the bt flags of bit 0), or the packed form lift_flags_unpack takes. */
enum { NATIVE_PAIRS_FL_ADD, NATIVE_PAIRS_FL_SUB, NATIVE_PAIRS_FL_LOGIC, NATIVE_PAIRS_FL_BTS, NATIVE_PAIRS_FL_PACK };

typedef struct native_pairs_out {
    uint32_t r[8];   /* EAX ECX EDX EBX ESP EBP ESI EDI */
    uint32_t eip;    /* the return address (done), or where the lifted function goes on */
    uint32_t done;   /* 1: the function returned (`ret 4`); 0: handed back at eip */
    uint32_t fl_kind, fl_a, fl_b;
    uint8_t xmm[8][16];
    uint32_t cells, entries, appended, pairs; /* cells and entries walked, ids appended here, pair code run here */
    uint32_t called, mx_call; /* an append made here (0x101a2d50's path with room), and the MXCSR at the last one */
} native_pairs_out;

static __inline __m128 native_pairs_ld(uint32_t addr) {
    return _mm_load_ss((const float *)NATIVE_GP(addr));
}

static __inline __m128 native_pairs_ld128(uint32_t addr) {
    return _mm_loadu_ps((const float *)NATIVE_GP(addr));
}

static __inline void native_pairs_st(uint32_t addr, __m128 v) {
    _mm_store_ss((float *)NATIVE_GP(addr), v);
}

static __inline uint32_t native_pairs_rd8(uint32_t addr) {
    return *NATIVE_GP(addr);
}

static __inline void native_pairs_wr8(uint32_t addr, uint32_t v) {
    *NATIVE_GP(addr) = (uint8_t)v;
}

static __inline uint32_t native_pairs_rd16(uint32_t addr) {
    uint16_t v;
    memcpy(&v, NATIVE_GP(addr), 2u);
    return v;
}

/* comiss a, b: the packed flags (lift_flags_unpack: bits 15..8 SF:ZF:0:AF:0:PF:1:CF, bit 0 OF) of a > b, a < b,
 * a == b or unordered. Only the greater case is handed back with (every hand-back after a comiss follows a branch
 * taken or not taken on "above"). */
#define NATIVE_PAIRS_PACK_GT 0x0200u

/* Runs from eip (the entry or a resume point) with the registers r and XMM registers xmm. 0: declined (nothing
 * written). 1: o holds the state at o->eip. The sink keeps every SSE result the original computes from being dropped
 * as dead by the compiler, so that the MXCSR flags it raises are raised here too. */
static int native_pairs_run(uint8_t *const *pt, uint32_t eip, const uint32_t r[8], const uint8_t xmm[8][16],
                            native_pairs_out *o) {
    uint32_t eax = r[0], ecx = r[1], edx = r[2], esi = r[6], edi = r[7], S, v, bit = 0u, fl_kind = 0u, fl_a = 0u, fl_b = 0u;
    uint32_t budget = NATIVE_PAIRS_MAX;
    __m128 x0, x1, x2, x3, x4, x5, x6, x7, sink = _mm_setzero_ps();
    volatile float sunk;
#define NP_USE(x) (sink = _mm_or_ps(sink, (x)))
#define NP_MAPPED(a, n) native_mapped(pt, (a), (n))
#define NP_OVER(a, n) ((a) < S + 0x38u && S + 0x34u < (a) + (n)) /* [a, a + n) meets the entry pointer; a + n mapped */
#define NP_SPILL(a, n) ((a) < S && S - 0x10u < (a) + (n))           /* [a, a + n) meets 0x101a2d50's frame */
#define NP_HAND(at, k, a, b)                                                                                           \
    do {                                                                                                               \
        o->eip = (at);                                                                                                 \
        fl_kind = (k);                                                                                                 \
        fl_a = (a);                                                                                                    \
        fl_b = (b);                                                                                                    \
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
    o->cells = o->entries = o->appended = o->pairs = 0u;
    o->called = o->mx_call = 0u;
    o->done = 0u;

    /* S, from where the state is: the frame [S, S + 0x44) and this's fields must be mapped, and the constants. */
    if (eip == NATIVE_PAIRS_ENTRY) {
        S = r[4] - 0x3cu;
        edi = ecx;
    } else if (eip == NATIVE_PAIRS_RESUME_PAIR) {
        S = r[4] + 0x28u;
    } else if (eip == NATIVE_PAIRS_RESUME_PUSH || eip == NATIVE_PAIRS_RESUME_KIND8) {
        S = r[4];
    } else {
        return 0;
    }
    if ((_mm_getcsr() & ~0x3fu) != 0x1f80u) { /* an exception unmasked, or another rounding: the lifted function */
        return 0;
    }
    if (r[4] < 0x100u || S > 0xffffff00u || !NP_MAPPED(S - 0x10u, 0x54u) || !NP_MAPPED(edi, 0xd0u) ||
        !NP_MAPPED(NATIVE_PAIRS_ABS, 0x10u) || !NP_MAPPED(NATIVE_PAIRS_SIGN, 0x10u) || !NP_MAPPED(0x1173e2b4u, 0x20u) ||
        !NP_MAPPED(0x11bd17f8u, 4u) || !NP_MAPPED(0x1176b2e8u, 4u) || !NP_MAPPED(0x1176b35cu, 4u) ||
        !NP_MAPPED(0x117506a0u, 4u)) {
        return 0;
    }
    if (NP_OVER(edi, 0xd0u)) { /* this over the frame's entry pointer */
        return 0;
    }
    if (eip != NATIVE_PAIRS_ENTRY) { /* the entry pointer read at 0x1038ad78 / 0x1038ad8a, and the other's stores */
        v = native_rd32(S + 0x34u);
        if (!NP_MAPPED(v, 0x18u) ||
            (eip != NATIVE_PAIRS_RESUME_KIND8 && NP_MAPPED(esi, 0x80u) && NP_OVER(esi, 0x80u))) {
            return 0;
        }
    }
    if (eip == NATIVE_PAIRS_RESUME_PUSH) {
        goto at_a784;
    }
    if (eip == NATIVE_PAIRS_RESUME_PAIR) {
        goto at_a91b;
    }
    if (eip == NATIVE_PAIRS_RESUME_KIND8) {
        goto at_ad8a;
    }

    /* 0x1038a6a0 sub esp, 0x34; push esi; push edi; mov edi, ecx */
    native_wr32(S + 4u, esi);
    native_wr32(S, r[7]);
    if (native_pairs_rd8(edi + 0x38u) == 0u) { /* cmp byte [edi+0x38], 0; je adba */
        goto at_adba;
    }
    if ((native_rd32(edi + 0x40u) & 0x287u) == 0u) { /* test dword [edi+0x40], 0x287; je adba */
        goto at_adba;
    }
    eax = native_rd32(edi + 0x34u); /* mov eax, [edi+0x34]; mov [esp+0x18], eax */
    native_wr32(S + 0x18u, eax);
    eax = 0u; /* xor eax, eax; mov [esp+0x1c], eax */
    native_wr32(S + 0x1cu, eax);
    v = native_rd32(edi + 0xccu); /* cmp [edi+0xcc], eax; jbe adb6 */
    fl_kind = NATIVE_PAIRS_FL_SUB, fl_a = v, fl_b = 0u;
    if (v == 0u) {
        goto at_adb6;
    }

at_a6e0: /* eax = the cell's index; the flags of the cmp that led here are in fl_* */
    v = native_rd32(edi + 0xc8u) + 0x1cu * eax; /* lea ecx, [eax*8]; sub ecx, eax; mov eax, [edi+0xc8]; lea ecx, [eax+ecx*4] */
    if (!NP_MAPPED(v + 0x18u, 4u) || !NP_MAPPED(native_rd32(v + 0x18u), 4u)) {
        NP_HAND(NATIVE_PAIRS_AT_CELL, fl_kind, fl_a, fl_b);
    }
    ecx = v;
    ++o->cells;
    eax = native_rd32(ecx + 0x18u); /* mov eax, [ecx+0x18]; mov [esp+0x30], ecx; mov eax, [eax]; mov [esp+0x34], eax */
    native_wr32(S + 0x30u, ecx);
    eax = native_rd32(eax);
    native_wr32(S + 0x34u, eax);
    if (eax == 0u) { /* test eax, eax; je ada1 */
        goto at_ada1;
    }

at_a710: /* eax = the entry, ecx = the cell; the flags are those of test eax, eax */
    if (budget == 0u || !NP_MAPPED(eax, 0x18u) || !NP_MAPPED(native_rd32(eax + 8u), 0x80u)) {
        NP_HAND(NATIVE_PAIRS_AT_ENTRY, NATIVE_PAIRS_FL_LOGIC, eax, 0u);
    }
    {
        const uint32_t key = native_rd32(eax + 4u), set = native_rd32(S + 0x40u), w = set + 4u * ((key & 0xffffu) >> 5);
        const uint32_t other = native_rd32(eax + 8u);
        if (eax != ecx && (!NP_MAPPED(w, 4u) || NP_OVER(w, 4u) || NP_OVER(other, 0x80u))) {
            NP_HAND(NATIVE_PAIRS_AT_ENTRY, NATIVE_PAIRS_FL_LOGIC, eax, 0u);
        }
    }
    --budget;
    ++o->entries;
    esi = native_rd32(eax + 8u); /* mov esi, [eax+8]; cmp eax, ecx; je ad92 */
    if (eax == ecx) {
        goto at_ad92;
    }
    eax = native_rd32(eax + 4u); /* mov eax, [eax+4]; mov ecx, [esp+0x40]; mov [esp+0x2c], eax */
    ecx = native_rd32(S + 0x40u);
    native_wr32(S + 0x2cu, eax);
    eax &= 0xffffu; /* movzx eax, ax; movzx edx, ax; mov [esp+0x24], eax */
    edx = eax;
    native_wr32(S + 0x24u, eax);
    eax = edx >> 5; /* mov eax, edx; shr eax, 5; mov [esp+0x28], eax */
    native_wr32(S + 0x28u, eax);
    eax = native_rd32(ecx + 4u * eax); /* mov eax, [ecx+eax*4]; mov ecx, edx; mov [esp+0x20], eax */
    ecx = edx;
    native_wr32(S + 0x20u, eax);
    ecx &= 0x1fu;       /* and ecx, 0x1f */
    eax = 1u << ecx;    /* mov eax, 1; shl eax, cl */
    ecx = native_rd32(S + 0x20u); /* mov ecx, [esp+0x20]; test ecx, eax; jne ad8a */
    if ((ecx & eax) != 0u) {
        goto at_ad8a;
    }
    eax = native_rd32(S + 0x24u) & 0xffffu; /* mov eax, [esp+0x24]; and edx, 0x1f; movzx eax, ax */
    edx &= 0x1fu;
    bit = edx; /* the flags from here on: those of the and, then bts's CF (the bit was clear) */
    ecx |= 1u << edx; /* bts ecx, edx */
    edx = native_rd32(S + 0x40u); /* mov edx, [esp+0x40]; mov [esp+0x20], eax; mov eax, [esp+0x28] */
    native_wr32(S + 0x20u, eax);
    eax = native_rd32(S + 0x28u);
    native_wr32(edx + 4u * eax, ecx); /* mov [edx+eax*4], ecx */
    {
        /* 0x1038a774 lea eax, [esp+0x20]; push eax; lea ecx, [edx+0x2004]; call 0x101a2d50: its path for a vector
         * with room (0x101a2d54 mov edi, [esi+4]; mov eax, [esi]; cmp edi, eax; jae: 0x101a2d5d mov eax, [esp+0xc];
         * mov ecx, [esi+8]; mov ax, [eax]; mov [ecx+edi*2], ax; inc dword [esi+4]; ret 4) */
        const uint32_t V = edx + 0x2004u;
        uint32_t count, data, word;
        if (!NP_MAPPED(V, 0xcu) || NP_SPILL(V, 0xcu)) {
            NP_HAND(NATIVE_PAIRS_AT_PUSH, NATIVE_PAIRS_FL_BTS, bit, 0u);
        }
        count = native_rd32(V + 4u);
        if (count >= native_rd32(V)) {
            NP_HAND(NATIVE_PAIRS_AT_PUSH, NATIVE_PAIRS_FL_BTS, bit, 0u);
        }
        data = native_rd32(V + 8u);
        if (!NP_MAPPED(data + 2u * count, 2u) || NP_OVER(data + 2u * count, 2u) || NP_OVER(V + 4u, 4u)) {
            NP_HAND(NATIVE_PAIRS_AT_PUSH, NATIVE_PAIRS_FL_BTS, bit, 0u);
        }
        sunk = _mm_cvtss_f32(sink); /* every SSE operation so far done, for the MXCSR read */
        o->mx_call = _mm_getcsr();
        o->called = 1u;
        native_wr32(S - 4u, S + 0x20u); /* push eax (lea eax, [esp+0x20]); call 0x101a2d50 */
        native_wr32(S - 8u, NATIVE_PAIRS_RESUME_PUSH);
        native_wr32(S - 0xcu, esi); /* 0x101a2d50 push esi; mov esi, ecx; push edi */
        native_wr32(S - 0x10u, edi);
        word = native_pairs_rd16(S + 0x20u); /* mov eax, [esp+0xc]; mov ecx, [esi+8]; mov ax, [eax] */
        memcpy(NATIVE_GP(data + 2u * count), &word, 2u);
        native_wr32(V + 4u, native_rd32(V + 4u) + 1u);
        eax = ((S + 0x20u) & 0xffff0000u) | word;
        ecx = data;
        ++o->appended;
    }

at_a784: /* after the append: ESI the other object, EDI this */
    if (!NP_MAPPED(esi, 0x80u)) {
        return 0; /* only a resume can get here with it unmapped: nothing written yet */
    }
    if (native_pairs_rd8(esi) != 1u) { /* cmp byte [esi], 1; jne ad8a */
        goto at_ad8a;
    }
    eax = native_rd32(S + 0x2cu); /* mov eax, [esp+0x2c]; cmp [edi+0x48], eax; je ad8a */
    if (native_rd32(edi + 0x48u) == eax) {
        goto at_ad8a;
    }
    eax = native_rd32(S + 0x18u); /* mov eax, [esp+0x18]; cmp [esi+0x10], eax; je ad8a */
    if (native_rd32(esi + 0x10u) == eax) {
        goto at_ad8a;
    }
    if (native_pairs_rd8(esi + 1u) != 0u) { /* cmp byte [esi+1], 0; jne ad8a */
        goto at_ad8a;
    }
    ecx = native_rd32(esi + 8u); /* mov ecx, [esi+8]; mov eax, ecx; mov edx, [edi+0x40]; and eax, edx */
    eax = ecx;
    edx = native_rd32(edi + 0x40u);
    eax &= edx;
    native_pairs_wr8(S + 0x3au, 0u); /* mov byte [esp+0x3a], 0; test al, al; js a828 */
    if ((eax & 0x80u) == 0u) {
        uint32_t zf;
        if (native_rd32(edi + 0x4cu) == 0u) { /* cmp dword [edi+0x4c], 0; je a816 */
            goto at_a816;
        }
        eax = native_rd32(esi + 0x14u); /* mov eax, [esi+0x14]; test eax, eax; je a816 */
        if (eax == 0u) {
            goto at_a816;
        }
        v = native_rd32(edi + 0x4cu) != eax; /* cmp [edi+0x4c], eax; setne byte [esp+0x3a]; jne a808 */
        native_pairs_wr8(S + 0x3au, v);
        if (v != 0u) {
            if ((edx & 2u) == 0u) { /* test dl, 2; je ad8a; test cl, 2; jmp a822 */
                goto at_ad8a;
            }
            zf = (ecx & 2u) == 0u;
        } else {
            if ((edx & 1u) == 0u) { /* test dl, 1; je ad8a */
                goto at_ad8a;
            }
            if ((ecx & 1u) == 0u) { /* test cl, 1; je ad8a */
                goto at_ad8a;
            }
            if ((edx & 0x200u) == 0u || (ecx & 0x200u) == 0u) { /* test edx, 0x200; je a828; test ecx, 0x200; je a828 */
                goto at_a828;
            }
            eax = native_rd32(edi + 0xb4u); /* mov eax, [edi+0xb4]; cmp eax, [esi+0x7c]; jmp a822 */
            zf = eax == native_rd32(esi + 0x7cu);
        }
        if (zf) { /* 0x1038a822 je ad8a */
            goto at_ad8a;
        }
        goto at_a828;
    at_a816:
        if ((edx & 4u) == 0u || (ecx & 4u) == 0u) { /* test dl, 4; je ad8a; test cl, 4; je ad8a */
            goto at_ad8a;
        }
    }
at_a828:
    if ((native_rd32(edi + 0x44u) & ecx) != 0u) { /* test [edi+0x44], ecx; jne ad8a */
        goto at_ad8a;
    }
    if ((native_rd32(esi + 0xcu) & edx) != 0u) { /* test [esi+0xc], edx; jne ad8a */
        goto at_ad8a;
    }
    x0 = native_pairs_ld(edi + 0x54u); /* movss xmm0, [edi+0x54]; xorps xmm3, xmm3; subss xmm0, [esi+0x1c] */
    x3 = _mm_setzero_ps();
    x0 = _mm_sub_ss(x0, native_pairs_ld(esi + 0x1cu));
    NP_USE(x0);
    if (_mm_comigt_ss(x3, x0)) { /* comiss xmm3, xmm0; jbe a853 */
        x1 = native_pairs_ld(edi + 0x5cu);
    } else {
        x1 = native_pairs_ld(esi + 0x24u);
    }
    x0 = _mm_and_ps(x0, native_pairs_ld128(NATIVE_PAIRS_ABS)); /* andps xmm0, [0x1173e310] */
    if (!_mm_comigt_ss(x1, x0)) {                              /* comiss xmm1, xmm0; jbe ad8a */
        goto at_ad8a;
    }
    v = native_pairs_rd8(S + 0x3au); /* cmp byte [esp+0x3a], 1 */
    x3 = native_pairs_ld(edi + 0x60u); /* movss xmm3, [edi+0x60]; movss xmm4, [esi+0x28]; jne a898 */
    x4 = native_pairs_ld(esi + 0x28u);
    if (v == 1u) {
        v = native_pairs_rd8(edi + 0x3bu); /* cmp byte [edi+0x3b], 1; movss xmm1, [0x11bd17f8]; jne a88e */
        x1 = native_pairs_ld(0x11bd17f8u);
        if (v == 1u) {
            x0 = x1; /* movaps xmm0, xmm1; addss xmm3, xmm0 */
            x3 = _mm_add_ss(x3, x0);
            NP_USE(x3);
        }
        if (native_pairs_rd8(esi + 3u) == 1u) { /* cmp byte [esi+3], 1; jne a898; addss xmm4, xmm1 */
            x4 = _mm_add_ss(x4, x1);
            NP_USE(x4);
        }
    }
    x0 = native_pairs_ld(esi + 0x18u); /* movss xmm0, [esi+0x18]; movaps xmm2, xmm4; movss xmm1, [esi+0x20] */
    x2 = x4;
    x1 = native_pairs_ld(esi + 0x20u);
    x2 = _mm_add_ss(x2, x3);                           /* addss xmm2, xmm3 */
    x1 = _mm_sub_ss(x1, native_pairs_ld(edi + 0x58u)); /* subss xmm1, [edi+0x58] */
    x0 = _mm_sub_ss(x0, native_pairs_ld(edi + 0x50u)); /* subss xmm0, [edi+0x50] */
    x2 = _mm_mul_ss(x2, x2);                           /* mulss xmm2, xmm2 */
    native_pairs_st(S + 0x2cu, x1);                    /* movss [esp+0x2c], xmm1 */
    native_pairs_st(S + 0x20u, x0);                    /* movss [esp+0x20], xmm0 */
    x1 = _mm_mul_ss(x1, x1);                           /* mulss xmm1, xmm1 */
    x0 = _mm_mul_ss(x0, x0);                           /* mulss xmm0, xmm0 */
    native_pairs_st(S + 0x28u, x2);                    /* movss [esp+0x28], xmm2 */
    x1 = _mm_add_ss(x1, x0);                           /* addss xmm1, xmm0 */
    NP_USE(x2);
    NP_USE(x1);
    NP_USE(x0);
    v = _mm_comigt_ss(x2, x1);      /* comiss xmm2, xmm1 */
    native_pairs_st(S + 0x24u, x1); /* movss [esp+0x24], xmm1; jbe ad8a */
    if (!v) {
        goto at_ad8a;
    }
    NP_HAND(NATIVE_PAIRS_AT_PAIR, NATIVE_PAIRS_FL_PACK, NATIVE_PAIRS_PACK_GT, 0u); /* the call of 0x1038a450 */

at_a91b: /* after 0x1038a450: AL its answer; ESP = S - 0x28 */
    if (!NP_MAPPED(esi, 0x80u)) {
        return 0; /* only a resume gets here: nothing written yet */
    }
    ++o->pairs;
    x3 = native_pairs_ld(S + 0x28u); /* movss xmm3, [esp+0x50]; add esp, 0x28; movss xmm5, [esp+0x24] */
    x5 = native_pairs_ld(S + 0x24u);
    if ((eax & 0xffu) != 0u) { /* test al, al; je a937; comiss xmm3, xmm5; jbe ad8a */
        if (!_mm_comigt_ss(x3, x5)) {
            goto at_ad8a;
        }
    }
    v = native_pairs_rd8(esi + 2u);                            /* cmp byte [esi+2], 1 */
    x2 = native_pairs_ld(edi + 0x70u);                         /* movss xmm2, [edi+0x70] */
    x2 = _mm_mul_ss(x2, native_pairs_ld(esi + 0x34u));         /* mulss xmm2, [esi+0x34] */
    NP_USE(x2);
    native_pairs_wr8(S + 0x39u, 0u);   /* mov byte [esp+0x39], 0 */
    x6 = native_pairs_ld(S + 0x20u);   /* movss xmm6, [esp+0x20] */
    x7 = native_pairs_ld(S + 0x2cu);   /* movss xmm7, [esp+0x2c] */
    native_pairs_wr8(S + 0x38u, 0u);   /* mov byte [esp+0x38], 0; jne a96d */
    if (v == 1u) {
        x0 = native_pairs_ld(0x1173e2d0u); /* movss xmm0, [0x1173e2d0]; movaps xmm2, xmm0; jmp aa6e */
        x2 = x0;
        goto at_aa6e;
    }
    if (native_pairs_rd8(S + 0x3au) != 1u) { /* cmp byte [esp+0x3a], 1; jne aa66 */
        goto at_aa66;
    }
    v = native_pairs_rd8(edi + 0x3bu);         /* cmp byte [edi+0x3b], 1 */
    x4 = x2;                                   /* movaps xmm4, xmm2 */
    x1 = native_pairs_ld(NATIVE_PAIRS_ABS);    /* movss xmm1, [0x1173e310]; jne a9ee */
    if (v == 1u) {
        x0 = _mm_and_ps(x6, x1); /* movaps xmm0, xmm6; andps xmm0, xmm1; comiss xmm0, [0x1173e2b8]; ja a9a7 */
        if (!_mm_comigt_ss(x0, native_pairs_ld(0x1173e2b8u))) {
            x0 = _mm_and_ps(x7, x1); /* movaps xmm0, xmm7; andps xmm0, xmm1; comiss xmm0, [0x1173e2b8]; jbe a9ee */
            if (!_mm_comigt_ss(x0, native_pairs_ld(0x1173e2b8u))) {
                goto at_a9ee;
            }
        }
        /* 0x1038a9a7 movzx eax, word [edi+0x68] */
        v = native_pairs_rd16(edi + 0x68u);
        if (!NP_MAPPED(NATIVE_PAIRS_TABLE + 8u * v, 8u)) {
            NP_HAND(NATIVE_PAIRS_AT_TABLE_A, NATIVE_PAIRS_FL_PACK, NATIVE_PAIRS_PACK_GT, 0u);
        }
        eax = v;
        x0 = x6; /* movaps xmm0, xmm6; movaps xmm4, xmm2; movss xmm1, [eax*8+0x120351f4] */
        x4 = x2;
        x1 = native_pairs_ld(NATIVE_PAIRS_TABLE + 4u + 8u * eax);
        x0 = _mm_mul_ss(x0, native_pairs_ld(NATIVE_PAIRS_TABLE + 8u * eax)); /* mulss xmm0, [eax*8+0x120351f0] */
        x1 = _mm_mul_ss(x1, x7);                                             /* mulss xmm1, xmm7 */
        x1 = _mm_add_ss(x1, x0);                                             /* addss xmm1, xmm0 */
        NP_USE(x0);
        NP_USE(x1);
        v = _mm_comige_ss(x1, native_pairs_ld(0x1173e2b4u)); /* comiss xmm1, [0x1173e2b4] */
        x1 = native_pairs_ld(NATIVE_PAIRS_ABS);                /* movss xmm1, [0x1173e310]; setae al; cmp al, 1; jne a9ee */
        eax = (eax & 0xffffff00u) | v;
        if (v == 1u) {
            x4 = native_pairs_ld(edi + 0x78u); /* movss xmm4, [edi+0x78]; mov [esp+0x39], al; mulss xmm4, xmm2 */
            native_pairs_wr8(S + 0x39u, 1u);
            x4 = _mm_mul_ss(x4, x2);
            NP_USE(x4);
        }
    }
at_a9ee:
    v = native_pairs_rd8(esi + 3u); /* cmp byte [esi+3], 1; movaps xmm2, xmm4; jne aa66 */
    x2 = x4;
    if (v != 1u) {
        goto at_aa66;
    }
    x0 = _mm_and_ps(x6, x1); /* movaps xmm0, xmm6; andps xmm0, xmm1; comiss xmm0, [0x1173e2b8]; ja aa15 */
    if (!_mm_comigt_ss(x0, native_pairs_ld(0x1173e2b8u))) {
        x0 = _mm_and_ps(x7, x1); /* movaps xmm0, xmm7; andps xmm0, xmm1; comiss xmm0, [0x1173e2b8]; jbe aa66 */
        if (!_mm_comigt_ss(x0, native_pairs_ld(0x1173e2b8u))) {
            goto at_aa66;
        }
    }
    /* 0x1038aa15 movzx eax, word [esi+0x30] */
    v = native_pairs_rd16(esi + 0x30u);
    if (!NP_MAPPED(NATIVE_PAIRS_TABLE + 8u * v, 8u)) {
        NP_HAND(NATIVE_PAIRS_AT_TABLE_B, NATIVE_PAIRS_FL_PACK, NATIVE_PAIRS_PACK_GT, 0u);
    }
    eax = v;
    x2 = x4; /* movaps xmm2, xmm4; movss xmm0, [eax*8+0x120351f0]; movss xmm1, [eax*8+0x120351f4] */
    x0 = native_pairs_ld(NATIVE_PAIRS_TABLE + 8u * eax);
    x1 = native_pairs_ld(NATIVE_PAIRS_TABLE + 4u + 8u * eax);
    x1 = _mm_mul_ss(x1, x7); /* mulss xmm1, xmm7 */
    x0 = _mm_mul_ss(x0, x6); /* mulss xmm0, xmm6 */
    x1 = _mm_add_ss(x1, x0); /* addss xmm1, xmm0 */
    NP_USE(x0);
    NP_USE(x1);
    x0 = native_pairs_ld(0x1173e2d0u);                                 /* movss xmm0, [0x1173e2d0] */
    x1 = _mm_xor_ps(x1, native_pairs_ld128(NATIVE_PAIRS_SIGN));        /* xorps xmm1, [0x117453c0] */
    v = _mm_comige_ss(x1, native_pairs_ld(0x1173e2b4u));               /* comiss xmm1, [0x1173e2b4]; setae al */
    eax = (eax & 0xffffff00u) | v;                                     /* cmp al, 1; jne aa6e */
    if (v == 1u) {
        x2 = native_pairs_ld(esi + 0x3cu); /* movss xmm2, [esi+0x3c]; mov [esp+0x38], al; mulss xmm2, xmm4 */
        native_pairs_wr8(S + 0x38u, 1u);
        x2 = _mm_mul_ss(x2, x4);
        NP_USE(x2);
    }
    goto at_aa6e;
at_aa66:
    x0 = native_pairs_ld(0x1173e2d0u); /* movss xmm0, [0x1173e2d0] */
at_aa6e:
    if (_mm_comigt_ss(x5, native_pairs_ld(0x1176b2e8u))) { /* comiss xmm5, [0x1176b2e8]; jbe aa7d; divss xmm3, xmm5 */
        x3 = _mm_div_ss(x3, x5);
    } else {
        x3 = _mm_mul_ss(x3, native_pairs_ld(0x1176b35cu)); /* mulss xmm3, [0x1176b35c] */
    }
    NP_USE(x3);
    x1 = x2;                           /* movaps xmm1, xmm2 */
    eax = native_rd32(edi + 0x40u);    /* mov eax, [edi+0x40]; mov edx, [esi+0xc] */
    edx = native_rd32(esi + 0xcu);
    x3 = _mm_sub_ss(x3, x0);           /* subss xmm3, xmm0 */
    ecx = native_rd32(edi + 0x44u);    /* mov ecx, [edi+0x44] */
    x1 = _mm_min_ss(x1, x0);           /* minss xmm1, xmm0 */
    x2 = _mm_max_ss(x2, x0);           /* maxss xmm2, xmm0 */
    x1 = _mm_mul_ss(x1, x3);           /* mulss xmm1, xmm3 */
    x3 = _mm_div_ss(x3, x2);           /* divss xmm3, xmm2 */
    x4 = x1;                           /* movaps xmm4, xmm1 */
    x1 = _mm_mul_ss(x1, x7);           /* mulss xmm1, xmm7 */
    x4 = _mm_mul_ss(x4, x6);           /* mulss xmm4, xmm6 */
    x2 = x3;                           /* movaps xmm2, xmm3 */
    x2 = _mm_mul_ss(x2, x6);           /* mulss xmm2, xmm6 */
    x3 = _mm_mul_ss(x3, x7);           /* mulss xmm3, xmm7 */
    NP_USE(x1);
    NP_USE(x2);
    NP_USE(x3);
    NP_USE(x4);
    if ((eax & 0x8000u) != 0u) { /* test eax, 0x8000; je aac9; mov byte [esp+0x3b], 0; jmp ab01 */
        native_pairs_wr8(S + 0x3bu, 0u);
    } else if ((int32_t)ecx >= 0x2000 && (int32_t)edx < (int32_t)ecx) { /* cmp ecx, 0x2000; jl aadc; cmp edx, ecx; jge aadc */
        native_pairs_wr8(S + 0x3bu, 0u);
    } else if ((eax & 0x10000u) != 0u && (eax = native_rd32(edi + 0x4cu), eax != native_rd32(esi + 0x14u)) &&
               (int32_t)edx <= 0x800) { /* test eax, 0x10000; je aafc; mov eax, [edi+0x4c]; cmp eax, [esi+0x14]; je aafc;
                                           cmp edx, 0x800; jg aafc; mov byte [esp+0x3b], 0; cmp edx, ecx; jle ab01 */
        native_pairs_wr8(S + 0x3bu, 0u);
        if ((int32_t)edx > (int32_t)ecx) {
            native_pairs_wr8(S + 0x3bu, 1u); /* 0x1038aafc mov byte [esp+0x3b], 1 */
        }
    } else {
        native_pairs_wr8(S + 0x3bu, 1u);
    }
    eax = native_rd32(esi + 8u); /* 0x1038ab01 mov eax, [esi+8] */
    if ((eax & 0x8000u) != 0u) { /* test eax, 0x8000; je ab0f; xor dl, dl; jmp ab40 */
        edx &= 0xffffff00u;
    } else if ((int32_t)edx >= 0x2000 && (int32_t)ecx < (int32_t)edx) { /* cmp edx, 0x2000; jl ab1f; cmp ecx, edx; jge */
        edx &= 0xffffff00u;
    } else if ((eax & 0x10000u) != 0u && (eax = native_rd32(esi + 0x14u), eax != native_rd32(edi + 0x4cu)) &&
               (int32_t)ecx <= 0x800 && (int32_t)ecx <= (int32_t)edx) { /* test eax, 0x10000; je ab3e; mov eax, [esi+0x14];
                                    cmp eax, [edi+0x4c]; je ab3e; cmp ecx, 0x800; jg ab3e; cmp ecx, edx; jg ab3e; xor dl, dl */
        edx &= 0xffffff00u;
    } else {
        edx = (edx & 0xffffff00u) | 1u; /* 0x1038ab3e mov dl, 1 */
    }
    edx = (edx & 0xffff00ffu) | (native_pairs_rd8(S + 0x3bu) << 8); /* 0x1038ab40 mov dh, [esp+0x3b] */
    x5 = native_pairs_ld(NATIVE_PAIRS_ABS);                          /* movss xmm5, [0x1173e310]; cmp dh, 1; jne ab99 */
    if (((edx >> 8) & 0xffu) == 1u) {
        x0 = native_pairs_ld(edi + 0x7cu);                         /* movss xmm0, [edi+0x7c] */
        x0 = _mm_sub_ss(x0, x4);                                   /* subss xmm0, xmm4 */
        x4 = _mm_and_ps(x4, x5);                                   /* andps xmm4, xmm5 */
        x4 = _mm_add_ss(x4, native_pairs_ld(edi + 0x84u));         /* addss xmm4, [edi+0x84] */
        native_pairs_st(edi + 0x7cu, x0);                          /* movss [edi+0x7c], xmm0 */
        x0 = native_pairs_ld(edi + 0x80u);                         /* movss xmm0, [edi+0x80] */
        x0 = _mm_sub_ss(x0, x1);                                   /* subss xmm0, xmm1 */
        native_pairs_st(edi + 0x84u, x4);                          /* movss [edi+0x84], xmm4 */
        x1 = _mm_and_ps(x1, x5);                                   /* andps xmm1, xmm5 */
        x1 = _mm_add_ss(x1, native_pairs_ld(edi + 0x88u));         /* addss xmm1, [edi+0x88] */
        native_pairs_st(edi + 0x80u, x0);                          /* movss [edi+0x80], xmm0 */
        native_pairs_st(edi + 0x88u, x1);                          /* movss [edi+0x88], xmm1 */
        NP_USE(x0);
        NP_USE(x1);
        NP_USE(x4);
    }
    if ((edx & 0xffu) == 1u) { /* 0x1038ab99 cmp dl, 1; jne abd4 */
        x0 = native_pairs_ld(esi + 0x44u);                 /* movss xmm0, [esi+0x44] */
        x0 = _mm_add_ss(x0, x2);                           /* addss xmm0, xmm2 */
        x2 = _mm_and_ps(x2, x5);                           /* andps xmm2, xmm5 */
        x2 = _mm_add_ss(x2, native_pairs_ld(esi + 0x4cu)); /* addss xmm2, [esi+0x4c] */
        native_pairs_st(esi + 0x44u, x0);                  /* movss [esi+0x44], xmm0 */
        x0 = native_pairs_ld(esi + 0x48u);                 /* movss xmm0, [esi+0x48] */
        x0 = _mm_add_ss(x0, x3);                           /* addss xmm0, xmm3 */
        native_pairs_st(esi + 0x4cu, x2);                  /* movss [esi+0x4c], xmm2 */
        x3 = _mm_and_ps(x3, x5);                           /* andps xmm3, xmm5 */
        x3 = _mm_add_ss(x3, native_pairs_ld(esi + 0x50u)); /* addss xmm3, [esi+0x50] */
        native_pairs_st(esi + 0x48u, x0);                  /* movss [esi+0x48], xmm0 */
        native_pairs_st(esi + 0x50u, x3);                  /* movss [esi+0x50], xmm3 */
        NP_USE(x0);
        NP_USE(x2);
        NP_USE(x3);
    }
    ecx = native_rd32(edi + 0x94u); /* 0x1038abd4 mov ecx, [edi+0x94]; cmp [esi+0x5c], ecx; cmovae ecx, [esi+0x5c] */
    v = native_rd32(esi + 0x5cu);
    if (v >= ecx) {
        ecx = native_rd32(esi + 0x5cu);
    }
    if (native_pairs_rd8(esi + 2u) != 0u || ecx == 0u) { /* cmp byte [esi+2], 0; jne ad78; test ecx, ecx; je ad78 */
        goto at_ad78;
    }
    if (native_pairs_rd8(S + 0x3au) != 1u && (native_pairs_rd8(edi + 0x40u) & 0x20u) == 0u) {
        goto at_ad78; /* cmp byte [esp+0x3a], 1; je ac04; test byte [edi+0x40], 0x20; je ad78 */
    }
    x7 = native_pairs_ld(edi + 0x8cu); /* 0x1038ac04 movss xmm7, [edi+0x8c]; xorps xmm3, xmm3; movss xmm0, [edi+0x90] */
    x3 = _mm_setzero_ps();
    x0 = native_pairs_ld(edi + 0x90u);
    x1 = x7;                            /* movaps xmm1, xmm7 */
    x2 = native_pairs_ld(S + 0x2cu);    /* movss xmm2, [esp+0x2c] */
    x1 = _mm_mul_ss(x1, x6);            /* mulss xmm1, xmm6 */
    x0 = _mm_mul_ss(x0, x2);            /* mulss xmm0, xmm2 */
    x1 = _mm_add_ss(x1, x0);            /* addss xmm1, xmm0 */
    NP_USE(x0);
    NP_USE(x1);
    if (!_mm_comigt_ss(x1, x3)) { /* comiss xmm1, xmm3; ja ac4c */
        x0 = native_pairs_ld(esi + 0x58u);                 /* movss xmm0, [esi+0x58] */
        x6 = _mm_mul_ss(x6, native_pairs_ld(esi + 0x54u)); /* mulss xmm6, [esi+0x54] */
        x0 = _mm_mul_ss(x0, x2);                           /* mulss xmm0, xmm2 */
        x0 = _mm_add_ss(x0, x6);                           /* addss xmm0, xmm6 */
        NP_USE(x0);
        NP_USE(x6);
        if (!_mm_comigt_ss(x3, x0)) { /* comiss xmm3, xmm0; jbe ad78 */
            goto at_ad78;
        }
    }
    v = native_pairs_rd8(S + 0x39u);   /* 0x1038ac4c cmp byte [esp+0x39], 0; movss xmm5, [edi+0x6c]; je ac63 */
    x5 = native_pairs_ld(edi + 0x6cu);
    if (v != 0u) {
        x3 = native_pairs_ld(edi + 0x74u); /* movss xmm3, [edi+0x74]; mulss xmm3, xmm5 */
        x3 = _mm_mul_ss(x3, x5);
        NP_USE(x3);
    } else {
        x3 = x5; /* movaps xmm3, xmm5 */
    }
    v = native_pairs_rd8(S + 0x38u);   /* 0x1038ac66 cmp byte [esp+0x38], 0; movss xmm0, [esi+0x34]; je ac7d */
    x0 = native_pairs_ld(esi + 0x34u);
    if (v != 0u) {
        x2 = native_pairs_ld(esi + 0x3cu); /* movss xmm2, [esi+0x3c]; mulss xmm2, xmm0 */
        x2 = _mm_mul_ss(x2, x0);
        NP_USE(x2);
    } else {
        x2 = x0; /* movaps xmm2, xmm0 */
    }
    x4 = native_pairs_ld(0x1173e2d0u);                   /* 0x1038ac80 movss xmm4, [0x1173e2d0]; movaps xmm0, xmm2 */
    x0 = x2;
    x6 = native_pairs_ld(esi + 0x58u);                   /* movss xmm6, [esi+0x58] */
    x0 = _mm_add_ss(x0, x3);                             /* addss xmm0, xmm3 */
    x7 = _mm_add_ss(x7, native_pairs_ld(esi + 0x54u));   /* addss xmm7, [esi+0x54] */
    x6 = _mm_add_ss(x6, native_pairs_ld(edi + 0x90u));   /* addss xmm6, [edi+0x90] */
    x4 = _mm_div_ss(x4, x0);                             /* divss xmm4, xmm0 */
    NP_USE(x0);
    NP_USE(x4);
    NP_USE(x6);
    NP_USE(x7);
    if (((edx >> 8) & 0xffu) == 1u) { /* cmp dh, 1; jne ad12 */
        x1 = native_pairs_ld(esi + 0x60u);                    /* movss xmm1, [esi+0x60] */
        x1 = _mm_sub_ss(x1, native_pairs_ld(edi + 0x98u));    /* subss xmm1, [edi+0x98] */
        x0 = native_pairs_ld(esi + 0x68u);                    /* movss xmm0, [esi+0x68] */
        x0 = _mm_sub_ss(x0, native_pairs_ld(edi + 0xa0u));    /* subss xmm0, [edi+0xa0] */
        x2 = _mm_mul_ss(x2, native_pairs_ld(0x117506a0u));    /* mulss xmm2, [0x117506a0] */
        native_wr32(edi + 0x94u, ecx);                        /* mov [edi+0x94], ecx */
        x1 = _mm_mul_ss(x1, x2);                              /* mulss xmm1, xmm2 */
        x0 = _mm_mul_ss(x0, x2);                              /* mulss xmm0, xmm2 */
        x1 = _mm_add_ss(x1, x7);                              /* addss xmm1, xmm7 */
        x0 = _mm_add_ss(x0, x6);                              /* addss xmm0, xmm6 */
        x1 = _mm_mul_ss(x1, x4);                              /* mulss xmm1, xmm4 */
        x0 = _mm_mul_ss(x0, x4);                              /* mulss xmm0, xmm4 */
        x1 = _mm_mul_ss(x1, x5);                              /* mulss xmm1, xmm5 */
        x0 = _mm_mul_ss(x0, x5);                              /* mulss xmm0, xmm5 */
        NP_USE(x0);
        NP_USE(x1);
        NP_USE(x2);
        native_pairs_st(S + 0x10u, x1);                       /* movss [esp+0x10], xmm1; mov eax, [esp+0x10] */
        eax = native_rd32(S + 0x10u);
        native_pairs_st(S + 0x14u, x0);                       /* movss [esp+0x14], xmm0 */
        native_wr32(edi + 0x8cu, eax);                        /* mov [edi+0x8c], eax; mov eax, [esp+0x14] */
        eax = native_rd32(S + 0x14u);
        native_wr32(edi + 0x90u, eax);                        /* mov [edi+0x90], eax */
    }
    if ((edx & 0xffu) == 1u) { /* 0x1038ad12 cmp dl, 1; jne ad78 */
        x2 = native_pairs_ld(edi + 0x98u);                    /* movss xmm2, [edi+0x98] */
        x2 = _mm_sub_ss(x2, native_pairs_ld(esi + 0x60u));    /* subss xmm2, [esi+0x60] */
        x0 = native_pairs_ld(edi + 0xa0u);                    /* movss xmm0, [edi+0xa0] */
        x0 = _mm_sub_ss(x0, native_pairs_ld(esi + 0x68u));    /* subss xmm0, [esi+0x68] */
        x3 = _mm_mul_ss(x3, native_pairs_ld(0x117506a0u));    /* mulss xmm3, [0x117506a0] */
        x2 = _mm_mul_ss(x2, x3);                              /* mulss xmm2, xmm3 */
        x0 = _mm_mul_ss(x0, x3);                              /* mulss xmm0, xmm3 */
        x2 = _mm_add_ss(x2, x7);                              /* addss xmm2, xmm7 */
        x0 = _mm_add_ss(x0, x6);                              /* addss xmm0, xmm6 */
        x2 = _mm_mul_ss(x2, x4);                              /* mulss xmm2, xmm4 */
        x0 = _mm_mul_ss(x0, x4);                              /* mulss xmm0, xmm4 */
        x2 = _mm_mul_ss(x2, native_pairs_ld(esi + 0x34u));    /* mulss xmm2, [esi+0x34] */
        x0 = _mm_mul_ss(x0, native_pairs_ld(esi + 0x34u));    /* mulss xmm0, [esi+0x34] */
        NP_USE(x0);
        NP_USE(x2);
        NP_USE(x3);
        native_wr32(esi + 0x5cu, ecx);                        /* mov [esi+0x5c], ecx */
        native_pairs_st(S + 8u, x2);                          /* movss [esp+8], xmm2; mov eax, [esp+8] */
        eax = native_rd32(S + 8u);
        native_pairs_st(S + 0xcu, x0);                        /* movss [esp+0xc], xmm0 */
        native_wr32(esi + 0x54u, eax);                        /* mov [esi+0x54], eax; mov eax, [esp+0xc] */
        eax = native_rd32(S + 0xcu);
        native_wr32(esi + 0x58u, eax);                        /* mov [esi+0x58], eax */
    }
at_ad78:
    eax = native_rd32(S + 0x34u); /* mov eax, [esp+0x34]; cmp dword [eax], 8; jne ad8e */
    if (!NP_MAPPED(eax, 0x18u)) { /* not reached: no store can rewrite the frame's entry pointer (the header) */
        NP_HAND(NATIVE_PAIRS_AT_TEST8, NATIVE_PAIRS_FL_LOGIC, eax, 0u);
    }
    if (native_rd32(eax) == 8u) {
        NP_HAND(NATIVE_PAIRS_AT_KIND8, NATIVE_PAIRS_FL_SUB, 8u, 8u); /* mov ecx, [eax+0xc]; push edi; ...; call [eax+0x48] */
    }
    goto at_ad8e;

at_ad8a:
    eax = native_rd32(S + 0x34u); /* mov eax, [esp+0x34] */
at_ad8e:
    ecx = native_rd32(S + 0x30u); /* mov ecx, [esp+0x30] */
at_ad92:
    if (!NP_MAPPED(eax + 0x14u, 4u)) { /* not reached: the entry was checked at 0x1038a710 or at the resume */
        NP_HAND(NATIVE_PAIRS_AT_NEXT, NATIVE_PAIRS_FL_LOGIC, eax, 0u);
    }
    eax = native_rd32(eax + 0x14u); /* mov eax, [eax+0x14]; mov [esp+0x34], eax; test eax, eax; jne a710 */
    native_wr32(S + 0x34u, eax);
    if (eax != 0u) {
        goto at_a710;
    }
at_ada1:
    eax = native_rd32(S + 0x1cu) + 1u; /* mov eax, [esp+0x1c]; inc eax; mov [esp+0x1c], eax */
    native_wr32(S + 0x1cu, eax);
    v = native_rd32(edi + 0xccu); /* cmp eax, [edi+0xcc]; jb a6e0 */
    fl_kind = NATIVE_PAIRS_FL_SUB, fl_a = eax, fl_b = v;
    if (eax < v) {
        goto at_a6e0;
    }
at_adb6:
    native_pairs_wr8(edi + 0x39u, 1u); /* mov byte [edi+0x39], 1 */
at_adba:
    /* pop edi; pop esi; add esp, 0x34; ret 4 */
    o->r[0] = eax;
    o->r[1] = ecx;
    o->r[2] = edx;
    o->r[3] = r[3];
    o->r[4] = S + 0x44u;
    o->r[5] = r[5];
    o->r[6] = native_rd32(S + 4u);
    o->r[7] = native_rd32(S);
    o->eip = native_rd32(S + 0x3cu);
    o->done = 1u;
    o->fl_kind = NATIVE_PAIRS_FL_ADD;
    o->fl_a = S + 8u;
    o->fl_b = 0x34u;
    goto out;

handed:
    o->r[0] = eax;
    o->r[1] = ecx;
    o->r[2] = edx;
    o->r[3] = r[3];
    o->r[4] = S;
    o->r[5] = r[5];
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
    sunk = _mm_cvtss_f32(sink);
    (void)sunk;
    return 1;
#undef NP_USE
#undef NP_MAPPED
#undef NP_HAND
#undef NP_OVER
#undef NP_SPILL
}

#endif /* ROME2_NATIVE_CELL_PAIRS_H */
