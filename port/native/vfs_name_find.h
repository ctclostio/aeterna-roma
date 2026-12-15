/*
 * vfs_name_find.h - native C for 0x112c1130 (vfs_name_table_find_value_slot in work/binary_contracts/function_contracts_part2.tsv:20255):
 * open-addressed hash table lookup on a VFS name table, hashing the C-string behind a name handle and probing stride-8
 * {name, value} buckets for a 32-bit key match before an empty-key marker. Creative Assembly engine code
 * (work/module_map/function_modules.tsv: module fs, group engine). Start-up spends 4.614 s of self time in it
 * (docs/m5_hand_order.md; port/lifted_live/startup_profile.tsv:14). thiscall, one stack argument (`ret 4`); calls five
 * fixed leaf helpers (`0x1011fe30`, `0x101028f0`, `0x10101a40`, `0x100f3040`, `0x101206e0`), writes no guest byte at
 * or above the entry ESP.
 *
 * What the bytes show (0x112c1130..0x112c120d, 89 instructions):
 *   frame   sub esp, 8; push ebx, ebp, esi, edi; E = ESP at entry                                      (0x112c1130..0x112c1136)
 *   key     push [esp+0x1c] (arg1 at E+4); EBX = ECX (this); lea ecx, [esp+0x18] (E-4);               (0x112c1137..0x112c115b)
 *           call 0x1011fe30 ([E-4] = [arg1]); lea ecx, [esp+0x14] (E-4); call 0x101028f0 (EAX = [E-4]);
 *           mov ecx, eax; call 0x10101a40 (EAX = [name_ptr+8], the C-string); push eax;
 *           lea ecx, [esp+0x17] (E-5, unused by callee); call 0x100f3040 (cstr_hash_alternating_sum).
 *   hash    0x100f3040 (0x100f3040..0x100f308f, ret 4): accumulates alternating signed bytes            (0x100f3040..0x100f308d)
 *           (`movsx ax, byte [ecx]`) into 16-bit wrapping sums: even indices into low 16 bits (DI),
 *           odd indices into high 16 bits (SI); returns ((uint32_t)SI << 16) | DI in EAX (0 for "").
 *   start   ECX = [ebx+4] (bucket_count); xor edx, edx; div ecx (EDX = hash % bucket_count);          (0x112c1160..0x112c116d)
 *           EBP = start = EDX; EDI = i = start; cmp ebp, ecx; jae 0x112c11b0.
 *   probe   Loop 1 (0x112c1170..0x112c11ae): i = start .. bucket_count - 1;                           (0x112c1170..0x112c11f3)
 *           Loop 2 (0x112c11b6..0x112c11f3): if start != 0, i = 0 .. start - 1.
 *           Each iteration:
 *             EAX = [ebx] + i*8 (slot, 32-bit add); copy [slot] to [E-28] via 0x1011fe30;
 *             ECX = [E+4] (arg1); call 0x101206e0 (AL = ([arg1] == [slot]));
 *             EDX = [ebx] + i*8 (slot); test al, al; jne found (0x112c1201).
 *             Copy [slot] to [E-28] via 0x1011fe30; ECX = this+8; call 0x101206e0
 *             (AL = ([this+8] == [slot])); test al, al; jne miss (0x112c11f5).
 *           Match precedes empty-key testing, including when [arg1] == [this+8].
 *   found   pop edi, esi, ebp; lea eax, [edx+4]; pop ebx; add esp, 8; ret 4:                          (0x112c1201..0x112c120b)
 *           EAX = slot + 4, ECX = arg1, EDX = slot, EBX/EBP/ESI/EDI unchanged, ESP = E + 8,
 *           flags of `add (E - 8), 8`.
 *   miss    xor eax, eax; pop edi, esi, ebp, ebx; add esp, 8; ret 4:                                  (0x112c11f5..0x112c11fe)
 *           EAX = 0, ECX = this + 8, EDX = last slot probed (since bucket_count >= 1, at least one
 *           probe always runs), EBX/EBP/ESI/EDI unchanged, ESP = E + 8, flags of `add (E - 8), 8`.
 *
 * Callees (all fixed internal leaves in empire.retail.dll, inlined here):
 *   0x1011fe30: mov eax, [esp+4]; mov eax, [eax]; mov [ecx], eax; mov eax, ecx; ret 4
 *   0x101028f0: mov eax, [ecx]; ret
 *   0x10101a40: mov eax, [ecx+8]; ret
 *   0x100f3040: cstr_hash_alternating_sum (pushes ecx, esi, edi; ret 4)
 *   0x101206e0: mov eax, [ecx]; cmp eax, [esp+4]; sete al; ret 4
 *
 * Frame, E = ESP at entry: [E - 44, E + 8) (the deepest stack write is inside 0x100f3040 at E - 44; [E, E + 8) holds
 * the return address and arg1, which are read only). All writes stay in [E - 44, E), below the final ESP (E + 8), so
 * the stand-in writes no guest byte.
 *
 * The core declines (0, nothing written) if ESP < 44 or the frame [E - 44, E + 8) is unmapped; if arg1, [arg1]+8,
 * [this, this+12), the C-string up to its NUL byte, or any probed slot [slot, slot+4) is unmapped, crosses 4 GiB, or
 * overlaps the written stack [E - 44, E); or if bucket_count == 0 (divide by zero) or bucket_count >= 0x20000000.
 */
#ifndef ROME2_NATIVE_VFS_NAME_FIND_H
#define ROME2_NATIVE_VFS_NAME_FIND_H

#include "native_guest.h"

#define NATIVE_VFS_FIND_ENTRY 0x112c1130u
#define NATIVE_VFS_FIND_BELOW 44u
#define NATIVE_VFS_FIND_FRAME 52u

typedef struct native_vfs_find_out {
    uint32_t eax, ecx, edx; /* at the ret; EBX, EBP, ESI and EDI are unchanged */
} native_vfs_find_out;

/* Returns 1 if matched or hit empty_name (*o set), 0 if range exhausted, -1 to decline. */
static __inline int native_vfs_find_probe(uint8_t *const *pt, uint32_t this_ptr, uint32_t stk_lo,
                                          uint32_t arg1, uint32_t key, uint32_t items, uint32_t empty_name,
                                          uint32_t lo_i, uint32_t hi_i, uint32_t *last_slot,
                                          native_vfs_find_out *o) {
    uint32_t i;
    for (i = lo_i; i < hi_i; ++i) {
        uint32_t slot = (uint32_t)(items + (i << 3));
        uint32_t slot_name;
        if (!native_mapped(pt, slot, 4u) || native_overlap(slot, 4u, stk_lo, NATIVE_VFS_FIND_BELOW)) {
            return -1;
        }
        *last_slot = slot;
        slot_name = native_rd32(slot);
        if (slot_name == key) {
            o->eax = (uint32_t)(slot + 4u);
            o->ecx = arg1;
            o->edx = slot;
            return 1;
        }
        if (slot_name == empty_name) {
            o->eax = 0u;
            o->ecx = (uint32_t)(this_ptr + 8u);
            o->edx = slot;
            return 1;
        }
    }
    return 0;
}

/* 1 with *o set when the call runs here; 0 (nothing written) when declined. */
static __inline int native_vfs_find_run(uint8_t *const *pt, uint32_t this_ptr, uint32_t esp0, native_vfs_find_out *o) {
    uint32_t stk_lo, arg1, key, str_slot, str, p, hash;
    uint32_t items, bucket_count, empty_name, start, last_slot = 0u;
    uint16_t lo16 = 0u, hi16 = 0u;
    uint32_t idx = 0u;
    int r;

    if (esp0 < NATIVE_VFS_FIND_BELOW) {
        return 0;
    }
    stk_lo = esp0 - NATIVE_VFS_FIND_BELOW;
    if (!native_mapped(pt, stk_lo, NATIVE_VFS_FIND_FRAME)) {
        return 0;
    }
    arg1 = native_rd32(esp0 + 4u);
    if (!native_mapped(pt, arg1, 4u) || native_overlap(arg1, 4u, stk_lo, NATIVE_VFS_FIND_BELOW)) {
        return 0;
    }
    key = native_rd32(arg1);
    str_slot = (uint32_t)(key + 8u);
    if (!native_mapped(pt, str_slot, 4u) || native_overlap(str_slot, 4u, stk_lo, NATIVE_VFS_FIND_BELOW)) {
        return 0;
    }
    str = native_rd32(str_slot);
    p = str;
    for (;;) {
        uint32_t chunk_end, n;
        const uint8_t *gp;
        if (pt != NULL && pt[p >> 12] == NULL) {
            return 0;
        }
        if (p >= stk_lo && p < esp0) {
            return 0;
        }
        chunk_end = (p & ~0xfffu) + 0xfffu;
        if (p < stk_lo && chunk_end >= stk_lo) {
            chunk_end = stk_lo - 1u;
        }
        n = chunk_end - p + 1u;
        gp = NATIVE_GP(p);
        while (n > 0u) {
            uint8_t b = *gp++;
            if (b == 0u) {
                goto hash_done;
            }
            {
                uint16_t ext = (uint16_t)((b & 0x80u) ? (b | 0xff00u) : b);
                if ((idx & 1u) == 0u) {
                    lo16 = (uint16_t)(lo16 + ext);
                } else {
                    hi16 = (uint16_t)(hi16 + ext);
                }
            }
            ++idx;
            --n;
        }
        if (chunk_end == 0xffffffffu) {
            return 0;
        }
        p = chunk_end + 1u;
    }
hash_done:
    hash = ((uint32_t)hi16 << 16) | (uint32_t)lo16;

    if (!native_mapped(pt, this_ptr, 12u) || native_overlap(this_ptr, 12u, stk_lo, NATIVE_VFS_FIND_BELOW)) {
        return 0;
    }
    items = native_rd32(this_ptr);
    bucket_count = native_rd32(this_ptr + 4u);
    empty_name = native_rd32(this_ptr + 8u);
    if (bucket_count == 0u || bucket_count >= 0x20000000u) {
        return 0;
    }
    start = hash % bucket_count;

    r = native_vfs_find_probe(pt, this_ptr, stk_lo, arg1, key, items, empty_name, start, bucket_count, &last_slot, o);
    if (r != 0) {
        return r > 0;
    }
    r = native_vfs_find_probe(pt, this_ptr, stk_lo, arg1, key, items, empty_name, 0u, start, &last_slot, o);
    if (r != 0) {
        return r > 0;
    }
    o->eax = 0u;
    o->ecx = (uint32_t)(this_ptr + 8u);
    o->edx = last_slot;
    return 1;
}

#endif /* ROME2_NATIVE_VFS_NAME_FIND_H */
