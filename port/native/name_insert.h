/*
 * name_insert.h - native C for 0x112ddee0 (vfs_name_table_insert_or_assign in work/binary_contracts/function_contracts_part2.tsv:20821):
 * inserts or overwrites a (key, value) pair in an open-addressed 8-byte-slot hash table keyed by a 32-bit pointer to a
 * name object whose +8 field is a NUL-terminated C string. Creative Assembly engine code (work/module_map: core / vfs).
 * Start-up spends 3.882 s of self time in it (docs/m5_hand_order.md:399, port/lifted_live/startup_sections.tsv:15).
 * thiscall, two stack arguments (`ret 8`); returns the address of the slot's +4 value dword in EAX.
 * Reserved Stage 4 native index: 20 (wired at contiguous index 18 on lane/u-w2c standalone).
 *
 * What the bytes show (0x112ddee0..0x112de0b8, 164 instructions, and leaf callee 0x100f3040..0x100f308d, 31 instructions):
 *   ECX     table descriptor `this` (ESI from 0x112ddee7): +0 buckets pointer (8 bytes/slot: +0 key, +4 value),
 *           +4 bucket count, +8 empty_key sentinel.
 *   args    [E+4] arg1 = pointer to 32-bit key word (E = ESP at entry); [E+8] arg2 = pointer to 32-bit value word.
 *   frame   sub esp, 0x10; push ebx, ebp, esi, edi (S = E - 0x20). Callee 0x100f3040 pushes up to 20 bytes below S
 *           (arg, return address, ecx, esi, edi), so the fast path touches [E - 0x34, E + 0x0c) (64 bytes).
 *   hash    0x112ddef0..0x112ddf12: copies *arg1 via 0x1011fe30 into [S+0x18], reads it via 0x101028f0, reads
 *           *(key + 8) via 0x10101a40, and calls 0x100f3040(s).
 *           0x100f3040..0x100f308d: if *s == '\0' returns 0 (`xor eax, eax; ret 4`); else accumulates even bytes into
 *           DI (low 16 bits) and odd bytes into SI (high 16 bits) with signed byte extension (`movsx ax, dl; add`),
 *           returning ((uint32_t)SI << 16) | (uint32_t)DI in EAX.
 *   probe   0x112ddf17..0x112ddf28: count = [esi+4]; start_idx = hash % count (`xor edx, edx; div ecx`; #DE if 0);
 *           first loop 0x112ddf30..0x112ddf78 probes idx = start_idx .. count - 1; wrap loop 0x112ddf90..0x112ddfd6
 *           probes idx = 0 .. start_idx - 1 (skipped if start_idx == 0). At each slot:
 *           1) 0x112ddf3f..0x112ddf53 / 0x112ddf9f..0x112ddfb3: copies slot.key via 0x1011fe30 and compares *arg1 ==
 *              slot.key via 0x101206e0 (with ECX = arg1). Equal -> 0x112de0a0.
 *           2) 0x112ddf60..0x112ddf6e / 0x112ddfbd..0x112ddfcb: copies slot.key via 0x1011fe30 and compares empty_key
 *              == slot.key via 0x101206e0. Equal -> 0x112de073.
 *   match   0x112de0a0..0x112de0b8: reads *arg2, writes slot.val = *arg2, reloads [esi] (buckets), returns EAX =
 *           buckets + idx * 8 + 4, ECX = arg1, EDX = buckets + idx * 8, EBX/EBP/ESI/EDI restored, ESP = E + 12 (`ret 8`),
 *           flags of `add esp, 0x10` at 0x112de0b5 (ESP = E - 0x10).
 *   empty   0x112de073..0x112de09d: writes slot.key = *arg1 via 0x1011fe30, reloads [esi] (buckets), reads *arg2,
 *           writes slot.val = *arg2, returns EAX = buckets + idx * 8 + 4, ECX = *arg2, EDX = buckets + idx * 8,
 *           EBX/EBP/ESI/EDI restored, ESP = E + 12 (`ret 8`), flags of `add esp, 0x10` at 0x112de09a (ESP = E - 0x10).
 *   grow    0x112ddfd8..0x112de06e: when the entire table is full, sets count = 2 * old_count + 1, allocates new
 *           buckets via 0x10102f50(count * 8, 4, 0), initializes all keys to empty_key, recursively calls 0x112ddee0
 *           for each non-empty old slot, frees old_buckets via 0x100fcc50([old_buckets - 4]) if non-null, and jumps
 *           back to 0x112ddef0 to retry the insertion.
 *
 * The core handles the fast path (match or empty slot, >99.9% of calls) inline, writing nothing outside the matched/empty
 * slot and leaving the frame below the final ESP untouched. Before writing anything it declines (0, handing the call to
 * atomic_112ddee0) when: the frame [E - 0x34, E + 0x0c), arg1, key+8, this, arg2, the string s (or > 65536 bytes), or
 * a visited bucket is unmapped or crosses 4 GiB; any of them overlaps [E - 0x34, E + 0x0c); count is 0 or >= 0x20000000;
 * the selected slot overlaps [this, this + 12) or (on empty insert) arg2; or the table is full (so atomic_112ddee0 runs
 * the grow/rehash path with its allocator/free calls and recursion).
 */
#ifndef ROME2_NATIVE_NAME_INSERT_H
#define ROME2_NATIVE_NAME_INSERT_H

#include "native_guest.h"

#define NATIVE_NINS_ENTRY 0x112ddee0u
#define NATIVE_NINS_BELOW 0x34u
#define NATIVE_NINS_FRAME 0x40u /* [E - 0x34, E + 0x0c) */
#define NATIVE_NINS_MAX_STR 65536u

typedef struct native_nins_out {
    uint32_t eax, ecx, edx; /* at the ret 8; EBX, EBP, ESI and EDI are unchanged */
    uint32_t hit;           /* 1: matched existing key (0x112de0a0); 0: inserted into empty slot (0x112de073) */
    uint32_t probes;        /* slots inspected */
} native_nins_out;

static __inline int native_nins_ok(uint8_t *const *pt, uint32_t addr, uint64_t len, uint32_t lo) {
    return native_mapped(pt, addr, len) && !native_overlap(addr, len, lo, NATIVE_NINS_FRAME);
}

/* 0x100f3040: signed-byte alternating 16-bit lane sum; 1 on success, 0 if unmapped, > 4 GiB, overlapping frame, or too long. */
static __inline int native_nins_hash(uint8_t *const *pt, uint32_t s, uint32_t lo, uint32_t *out_hash) {
    uint16_t di = 0u, si = 0u;
    uint32_t len = 0u;
    for (;;) {
        uint8_t ch;
        uint32_t a;
        if (len >= NATIVE_NINS_MAX_STR || (uint64_t)s + len >= 0x100000000ull) {
            return 0;
        }
        a = s + len;
        if (!native_nins_ok(pt, a, 1u, lo)) {
            return 0;
        }
        ch = NATIVE_GP(a)[0];
        if (ch == 0u) {
            *out_hash = ((uint32_t)si << 16) | (uint32_t)di;
            return 1;
        }
        if ((len & 1u) == 0u) {
            di = (uint16_t)(di + (uint16_t)(int16_t)(int8_t)ch);
        } else {
            si = (uint16_t)(si + (uint16_t)(int16_t)(int8_t)ch);
        }
        ++len;
    }
}

/* 1 with *o set when the fast path runs here; 0 (nothing written) when declined. */
static int native_nins_run(uint8_t *const *pt, uint32_t this_ptr, uint32_t esp0, native_nins_out *o) {
    uint32_t lo, arg1, arg2, key_val, s, hash, count, buckets, empty_key, start_idx, step;
    if (esp0 < NATIVE_NINS_BELOW) {
        return 0;
    }
    lo = esp0 - NATIVE_NINS_BELOW;
    if (!native_mapped(pt, lo, NATIVE_NINS_FRAME)) {
        return 0;
    }
    arg1 = native_rd32(esp0 + 4u);
    arg2 = native_rd32(esp0 + 8u);
    if (!native_nins_ok(pt, arg1, 4u, lo)) {
        return 0;
    }
    key_val = native_rd32(arg1);
    if (key_val > 0xfffffff4u || !native_nins_ok(pt, key_val + 8u, 4u, lo)) {
        return 0;
    }
    s = native_rd32(key_val + 8u);
    if (!native_nins_hash(pt, s, lo, &hash)) {
        return 0;
    }
    if (!native_nins_ok(pt, this_ptr, 12u, lo)) {
        return 0;
    }
    count = native_rd32(this_ptr + 4u);
    if (count == 0u || count >= 0x20000000u) {
        return 0;
    }
    buckets = native_rd32(this_ptr);
    empty_key = native_rd32(this_ptr + 8u);
    start_idx = hash % count;
    for (step = 0u; step < count; ++step) {
        uint32_t idx = start_idx + step;
        uint64_t slot64;
        uint32_t slot, bkey, val;
        if (idx >= count) {
            idx -= count;
        }
        slot64 = (uint64_t)buckets + (uint64_t)idx * 8u;
        if (slot64 + 4ull > 0x100000000ull) {
            return 0;
        }
        slot = (uint32_t)slot64;
        if (!native_nins_ok(pt, slot, 4u, lo)) {
            return 0;
        }
        bkey = native_rd32(slot);
        if (bkey == key_val) {
            if (slot64 + 8ull > 0x100000000ull || !native_nins_ok(pt, slot + 4u, 4u, lo) ||
                native_overlap(slot + 4u, 4u, this_ptr, 12u) || !native_nins_ok(pt, arg2, 4u, lo)) {
                return 0;
            }
            val = native_rd32(arg2);
            native_wr32(slot + 4u, val);
            o->eax = slot + 4u;
            o->ecx = arg1;
            o->edx = slot;
            o->hit = 1u;
            o->probes = step + 1u;
            return 1;
        }
        if (bkey == empty_key) {
            if (slot64 + 8ull > 0x100000000ull || !native_nins_ok(pt, slot, 8u, lo) ||
                native_overlap(slot, 8u, this_ptr, 12u) || !native_nins_ok(pt, arg2, 4u, lo) ||
                native_overlap(slot, 4u, arg2, 4u)) {
                return 0;
            }
            val = native_rd32(arg2);
            native_wr32(slot, key_val);
            native_wr32(slot + 4u, val);
            o->eax = slot + 4u;
            o->ecx = val;
            o->edx = slot;
            o->hit = 0u;
            o->probes = step + 1u;
            return 1;
        }
    }
    return 0; /* table full: hand off to atomic_112ddee0 for grow/rehash */
}

#endif /* ROME2_NATIVE_NAME_INSERT_H */
