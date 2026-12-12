/*
 * unit_attribute.h - native C for 0x10d99350 (land_unit_has_attribute in the image's function index): whether a
 * land unit has a given attribute bit set in either of two 64-bit bitsets indexed by (attr_id >> 6). Creative Assembly
 * engine code (work/module_map/function_modules.tsv: module battle, group engine). The battle worker's model tick
 * spends 0.607 ms in it, 1.03% of W (port/lifted_live/worker_profile.tsv line 33; 0.857 ms in worker_profile_on.tsv
 * line 29). thiscall, one stack argument (`ret 4`); a leaf (no call), writes no guest byte above the final ESP.
 *
 * What the bytes show (0x10d99350..0x10d993bd, 43 instructions):
 *   entry   EDX = [esp+4] (attr_id); push esi; ESI = ECX (this); cmp edx, 0x22; jge early (signed)  (0x10d99350..0x10d9935a)
 *   early   xor al, al; pop esi; ret 4 (EAX keeps its upper 24 bits, ECX = this, EDX = attr_id)        (0x10d993b7..0x10d993ba)
 *   masks   push ebx, edi; bit = attr_id & 0x3f; EDI = 1 << (bit & 31) (bts); EBX = bit >= 32 ? EDI : 0; (0x10d9935c..0x10d99375)
 *           EDI ^= EBX; so lo_mask (EDI) = bit < 32 ? 1 << bit : 0, hi_mask (EBX) = bit >= 32 ? 1 << (bit - 32) : 0.
 *           The second `cmp eax, 0x40; cmovae ebx, edi` (0x10d99372) never moves: bit < 0x40.
 *   slot    word_idx = attr_id >> 6 (shr: logical, so a negative attr_id, which passes the signed test, gives  (0x10d99378..0x10d993a5)
 *           word_idx 0x3ffffff and an address that wraps); the qwords at [this + word_idx*8 + 0xe8] and then
 *           [this + word_idx*8 + 0xf0]: ECX = lo & lo_mask, EAX = hi & hi_mask, or ecx, eax; non-zero jumps to hit
 *   hit     pop edi, ebx; mov al, 1; pop esi; ret 4 (EAX = (a & ~0xff) | 1, ECX = c | a, EDX = word_idx,  (0x10d993af..0x10d993b4)
 *           flags from `or ecx, eax`)
 *   miss    pop edi, ebx; xor al, al; pop esi; ret 4 (EAX = 0, ECX = 0, EDX = word_idx, flags from          (0x10d993a7..0x10d993ac)
 *           `xor al, al`: those of a 32-bit logic result 0, as at the early return)
 *
 * Frame, E = ESP at entry:
 *   early: [E - 4, E + 8) (saved ESI, return address, attr_id)
 *   main:  [E - 12, E + 8) (saved EDI, EBX, ESI, return address, attr_id).
 * The core declines (0) if the frame or a qword it reads is unmapped, or if a qword it reads overlaps the pushed-register
 * slots [E - 12, E), which the original writes before it reads the unit.
 */
#ifndef ROME2_NATIVE_UNIT_ATTRIBUTE_H
#define ROME2_NATIVE_UNIT_ATTRIBUTE_H

#include "native_guest.h"

#define NATIVE_ATTR_ENTRY 0x10d99350u

typedef struct native_attr_out {
    uint32_t eax, ecx, edx; /* at the ret; EBX, EBP, ESI and EDI are unchanged */
    uint32_t fl_val;        /* the 32-bit logic result whose flags stand at the ret: 0 on a miss and at the early
                               return (xor al, al gives the same arithmetic flags), ECX on a hit (or ecx, eax) */
} native_attr_out;

/* 1 with *o set when the call runs here; 0 (nothing written) when declined. */
static __inline int native_attr_run(uint8_t *const *pt, uint32_t this_ptr, uint32_t eax0, uint32_t esp0,
                                    native_attr_out *o) {
    uint32_t attr_id, bit, lo_mask, hi_mask, word_idx, base, k, c, a;
    const uint32_t stk_lo = esp0 - 12u;
    if (!native_mapped(pt, esp0 - 4u, 12u)) {
        return 0;
    }
    attr_id = native_rd32(esp0 + 4u);
    if ((int32_t)attr_id >= 0x22) { /* 0x10d99357 cmp edx, 0x22; jge */
        o->eax = eax0 & 0xffffff00u;
        o->ecx = this_ptr;
        o->edx = attr_id;
        o->fl_val = 0u;
        return 1;
    }
    if (!native_mapped(pt, stk_lo, 20u)) {
        return 0;
    }
    bit = attr_id & 63u;
    lo_mask = bit < 32u ? (1u << bit) : 0u;
    hi_mask = bit >= 32u ? (1u << (bit - 32u)) : 0u;
    word_idx = attr_id >> 6;
    for (k = 0u; k < 2u; ++k) { /* +0xe8 (0x10d9937b), then +0xf0 (0x10d99391) */
        base = (uint32_t)(this_ptr + (word_idx << 3) + 0xe8u + 8u * k);
        if (!native_mapped(pt, base, 8u) || native_overlap(base, 8u, stk_lo, 12u)) {
            return 0;
        }
        c = native_rd32(base) & lo_mask;
        a = native_rd32(base + 4u) & hi_mask;
        if ((c | a) != 0u) {
            o->eax = (a & 0xffffff00u) | 1u;
            o->ecx = c | a;
            o->edx = word_idx;
            o->fl_val = c | a;
            return 1;
        }
    }
    o->eax = 0u;
    o->ecx = 0u;
    o->edx = word_idx;
    o->fl_val = 0u;
    return 1;
}

#endif /* ROME2_NATIVE_UNIT_ATTRIBUTE_H */
