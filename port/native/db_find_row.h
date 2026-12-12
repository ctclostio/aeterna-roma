/*
 * db_find_row.h - native C for 0x10d9a080 (db_table_find_row_where_0xc_and_0x4_eq_10d9a080 in the image's function
 * index): a linear search over the pointer array [this+0x14] of [this+0x10] entries for the first row with
 * row[+0xc] == key_c && row[+4] == key_4. Creative Assembly engine code (work/module_map/function_modules.tsv: module
 * core, group engine). The battle worker's model tick spends 0.338 ms in it, 0.57% of W
 * (port/lifted_live/worker_profile.tsv line 45; 0.403 ms in worker_profile_on.tsv line 43). thiscall, two stack
 * arguments (`ret 8`); a leaf (no call), writes no guest byte above the final ESP.
 *
 * What the bytes show (0x10d9a080..0x10d9a0b8, 25 instructions):
 *   head    EAX = arr = [ecx+0x14], ECX = count = [ecx+0x10]; push esi, edi; EDX = end = arr + count*4    (0x10d9a080..0x10d9a088)
 *           (mod 2^32); cmp eax, edx; je miss
 *   loop    ESI = key_4 = [E+8], EDI = key_c = [E+4]; for p = arr; p != end; p += 4: ECX = row = [p];       (0x10d9a08f..0x10d9a0a8)
 *           cmp [row+0xc], key_c; jne next; cmp [row+4], key_4; je found. The loop runs (count*4 mod 2^32)/4
 *           times, not count times, when count >= 0x40000000.
 *   found   pop edi; mov eax, ecx; pop esi; ret 8 (EAX = ECX = row, EDX = end, the flags of the equal cmp)    (0x10d9a0b1..0x10d9a0b5)
 *   miss    pop edi; xor eax, eax; pop esi; ret 8 (EAX = 0, ECX = count when the array is empty, else the     (0x10d9a0aa..0x10d9a0ae)
 *           last row read; EDX = end; the flags of xor)
 * On all three exits CF = OF = AF = SF = 0 and ZF = PF = 1: an equal cmp and `xor eax, eax` both leave them so
 * (live_native.c sets them with lift_logic32(c, 0)).
 *
 * Frame, E = ESP at entry: [E - 8, E + 12) (saved EDI, ESI, return address, key_c, key_4).
 * The core declines (0) if the frame, [this+0x10..0x18), the array, or a row field it reads is unmapped; if count >=
 * 0x40000000 with arr != end; or if the array or a row field it reads overlaps [E - 8, E), the pushed registers the
 * original writes before it reads them. [this+0x10..0x18) is read before the pushes.
 */
#ifndef ROME2_NATIVE_DB_FIND_ROW_H
#define ROME2_NATIVE_DB_FIND_ROW_H

#include "native_guest.h"

#define NATIVE_DBFIND_ENTRY 0x10d9a080u

typedef struct native_dbfind_out {
    uint32_t eax, ecx, edx; /* at the ret; EBX, EBP, ESI and EDI are unchanged */
} native_dbfind_out;

/* 1 with *o set when the call runs here; 0 (nothing written) when declined. */
static __inline int native_dbfind_run(uint8_t *const *pt, uint32_t this_ptr, uint32_t esp0, native_dbfind_out *o) {
    const uint32_t stk_lo = esp0 - 8u;
    uint32_t arr, count, end, key_c, key_4, i, row = 0u, pc, p4;
    if (!native_mapped(pt, stk_lo, 20u) || !native_mapped(pt, (uint32_t)(this_ptr + 0x10u), 8u)) {
        return 0;
    }
    arr = native_rd32((uint32_t)(this_ptr + 0x14u));   /* 0x10d9a080 */
    count = native_rd32((uint32_t)(this_ptr + 0x10u)); /* 0x10d9a083 */
    end = (uint32_t)(arr + (count << 2));               /* 0x10d9a088 lea edx, [eax+ecx*4] */
    if (arr == end) {
        o->eax = 0u;
        o->ecx = count;
        o->edx = end;
        return 1;
    }
    if (count >= 0x40000000u || !native_mapped(pt, arr, (uint64_t)count * 4u) ||
        native_overlap(arr, (uint64_t)count * 4u, stk_lo, 8u)) {
        return 0;
    }
    key_c = native_rd32(esp0 + 4u);
    key_4 = native_rd32(esp0 + 8u);
    for (i = 0u; i < count; ++i) {
        row = native_rd32(arr + i * 4u);
        pc = (uint32_t)(row + 0xcu);
        if (!native_mapped(pt, pc, 4u) || native_overlap(pc, 4u, stk_lo, 8u)) {
            return 0;
        }
        if (native_rd32(pc) == key_c) {
            p4 = (uint32_t)(row + 4u);
            if (!native_mapped(pt, p4, 4u) || native_overlap(p4, 4u, stk_lo, 8u)) {
                return 0;
            }
            if (native_rd32(p4) == key_4) {
                o->eax = row;
                o->ecx = row;
                o->edx = end;
                return 1;
            }
        }
    }
    o->eax = 0u;
    o->ecx = row;
    o->edx = end;
    return 1;
}

#endif /* ROME2_NATIVE_DB_FIND_ROW_H */
