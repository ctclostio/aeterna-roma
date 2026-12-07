/*
 * string_find.h - native C for 0x100ff8f0 (ca_string_find in work/binary_contracts/function_contracts_part1.tsv):
 * the first place at or after a position where one counted byte string holds another. Creative Assembly engine code
 * (work/module_map: core, engine). thiscall, two stack arguments (`ret 8`).
 *
 * What the bytes show:
 *   ECX     the string searched: +0 its length (hay_len), +8 its bytes (hay)            (0x100ff8ff, 0x100ff902)
 *   arg1    the string looked for: +0 its length (len), +8 its bytes (needle)           (0x100ff8f3, 0x100ff8fa, 0x100ff8fc)
 *   arg2    the position the search starts from (pos)                                   (0x100ff904)
 *   start   hay + min(pos, hay_len) (cmp ecx, eax; cmovb eax, ecx: unsigned)            (0x100ff908..0x100ff918)
 *   end     hay + hay_len                                                               (0x100ff915)
 *   early   (int32)(end - start) < (int32)len (cmp eax, ebp; jl): no search; ECX = end  (0x100ff920..0x100ff92a)
 *   search  each place p from start to end - len, in order (inc edi; cmp edi, ebx), compares len bytes of p with the
 *           needle, a dword at a time while 4 or more are left, then the 1 to 3 left a byte at a time (a dword that
 *           differs is compared a byte at a time too); the first p where all len are equal ends it with ECX = p
 *           (0x100ff9e9); none: ECX = end (0x100ff9ed, [esp+0x20] = end, stored at 0x100ff924). len 0 is equal at
 *           start (sub esi, 4; jb; cmp esi, -4; je)
 *   result  EAX = ECX - hay, or -1 when ECX = end (cmp ecx, ebx; cmove eax, edx), EDX = -1 (or edx, -1)
 *           (0x100ff9f4..0x100ffa01); EBX, EBP, ESI and EDI are popped back; the flags at the `ret 8` are those of
 *           0x100ffa05 add esp, 8
 * Every byte the search reads lies in [start, end) and [needle, needle + len). The frame (two locals, three or four
 * saved registers, and the two argument slots the function overwrites with end at 0x100ff91c and 0x100ff924) lies
 * below the final ESP (ESP at entry + 12) and is not written.
 *
 * The stand-in (live_native.c) runs the whole function from its entry. Before anything it declines (0) a state whose
 * stack [ESP - 20, ESP + 12), string fields [ECX, ECX + 12) or [arg1, arg1 + 12) are unmapped, whose hay_len or len is
 * 0x80000000 or more (the signed compare then differs from the unsigned one this code makes), or whose searched range
 * [start, end) or needle [needle, needle + len) is unmapped or crosses 4 GiB (where the original could fault part of
 * the way). The place found is the first in order, so how it is found (memchr, then memcmp) does not change it.
 */
#ifndef ROME2_NATIVE_STRING_FIND_H
#define ROME2_NATIVE_STRING_FIND_H

#include "native_guest.h"

#define NATIVE_FIND_ENTRY 0x100ff8f0u

typedef struct native_find_out {
    uint32_t eax, ecx; /* EDX is 0xffffffff after the call; EBX, ESP + 12, EBP, ESI, EDI as at the entry */
} native_find_out;

/* 1 with *o set when the call runs here; 0 (nothing read past the checks, nothing written) when declined. */
static __inline int native_find_run(uint8_t *const *pt, uint32_t ecx, uint32_t esp0, native_find_out *o) {
    uint32_t arg1, len, needle, hay_len, hay, pos, start, end, n, i;
    const uint8_t *h, *nd, *q;
    if (!native_mapped(pt, esp0 - 20u, 32u) || !native_mapped(pt, ecx, 12u)) {
        return 0;
    }
    arg1 = native_rd32(esp0 + 4u);
    if (!native_mapped(pt, arg1, 12u)) {
        return 0;
    }
    len = native_rd32(arg1);
    needle = native_rd32(arg1 + 8u);
    hay = native_rd32(ecx + 8u);
    hay_len = native_rd32(ecx);
    pos = native_rd32(esp0 + 8u);
    if (hay_len >= 0x80000000u || len >= 0x80000000u) {
        return 0;
    }
    start = hay + (pos < hay_len ? pos : hay_len);
    end = hay + hay_len;
    if (!native_mapped(pt, hay, hay_len)) { /* also: hay + hay_len does not pass 4 GiB */
        return 0;
    }
    if (end - start < len) { /* both below 2^31: the signed compare at 0x100ff928 */
        o->ecx = end;
        o->eax = 0xffffffffu;
        return 1;
    }
    if (!native_mapped(pt, needle, len)) {
        return 0;
    }
    o->ecx = end;
    if (len == 0u) {
        o->ecx = start;
    } else {
        h = NATIVE_GP(start);
        nd = NATIVE_GP(needle);
        n = end - start - len + 1u; /* the places start .. end - len */
        i = 0u;
        while (i < n) {
            q = (const uint8_t *)memchr(h + i, nd[0], n - i);
            if (q == NULL) {
                break;
            }
            i = (uint32_t)(q - h);
            if (memcmp(q + 1, nd + 1, len - 1u) == 0) {
                o->ecx = start + i;
                break;
            }
            ++i;
        }
    }
    o->eax = o->ecx == end ? 0xffffffffu : o->ecx - hay;
    return 1;
}

#endif /* ROME2_NATIVE_STRING_FIND_H */
