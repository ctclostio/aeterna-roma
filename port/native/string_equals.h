/*
 * string_equals.h - native C for 0x100f28a0 (ca_string_equals in work/binary_contracts/function_contracts_part1.tsv):
 * whether two counted byte strings hold the same bytes. Creative Assembly engine code (work/module_map: core).
 * cdecl, two stack arguments, a plain `ret`.
 *
 * What the bytes show (0x100f28a0..0x100f28d4):
 *   a, b    [esp+4], [esp+8]: each +0 its length, +8 its bytes                      (0x100f28a0, 0x100f28a4)
 *   lengths ECX = [a]; cmp ecx, [b]; jne: xor al, al; ret: EAX = a with AL 0         (0x100f28a8..0x100f28b0)
 *   equal   EAX = [a+8] (pa); push esi; ESI = pa + len; len 0 (cmp eax, esi; je): mov al, 1  (0x100f28b1..0x100f28ba)
 *   loop    EDX = [b+8] - pa; each i from 0: CL = [pa+i]; cmp cl, [pa+i+EDX]; jne; inc eax; cmp eax, esi; jne
 *           (0x100f28bc..0x100f28cb)
 *   ends    all equal: mov al, 1 (EAX = pa + len with AL 1); a byte differs: xor al, al (EAX = pa + i with AL 0);
 *           pop esi; ret                                                            (0x100f28cd..0x100f28d4)
 * So at the ret: AL 1 when the strings are equal, else 0; ECX = len (different lengths: a's), with CL the last byte of
 * a the loop read; EDX = b (different lengths, or len 0) or [b+8] - [a+8]; the flags of `xor al, al` (AL 0) or of the
 * last `cmp eax, esi`, which found them equal (AL 1); EBX, EBP, ESI and EDI as at the entry; ESP + 4. The one write is
 * the push of ESI at ESP - 4, below the final ESP: not written here.
 *
 * The stand-in (live_native.c) runs the whole function from its entry. It declines (0) a state whose stack
 * [ESP - 4, ESP + 12) or string fields [a, a + 12), [b, b + 12) are unmapped, and, when the lengths are equal and not
 * 0, a length of 0x80000000 or more or bytes [pa, pa + len) or [pb, pb + len) unmapped or crossing 4 GiB (the
 * original could fault part of the way, or stop at a difference before them). The first differing byte is the first
 * in order, so how it is found (eight bytes at a time) does not change it.
 */
#ifndef ROME2_NATIVE_STRING_EQUALS_H
#define ROME2_NATIVE_STRING_EQUALS_H

#include "native_guest.h"

#define NATIVE_EQ_ENTRY 0x100f28a0u

typedef struct native_eq_out {
    uint32_t eax, ecx, edx;
    uint32_t equal; /* AL: 1 the flags of `cmp eax, esi` that found them equal, 0 those of `xor al, al` */
} native_eq_out;

/* 1 with *o set when the call runs here; 0 (nothing read past the checks, nothing written) when declined. */
static __inline int native_eq_run(uint8_t *const *pt, uint32_t esp0, native_eq_out *o) {
    uint32_t a, b, len, pa, pb, i;
    const uint8_t *x, *y;
    if (!native_mapped(pt, esp0 - 4u, 16u)) {
        return 0;
    }
    a = native_rd32(esp0 + 4u);
    b = native_rd32(esp0 + 8u);
    if (!native_mapped(pt, a, 12u) || !native_mapped(pt, b, 12u)) {
        return 0;
    }
    len = native_rd32(a);
    if (len != native_rd32(b)) { /* 0x100f28ae xor al, al */
        o->eax = a & 0xffffff00u;
        o->ecx = len;
        o->edx = b;
        o->equal = 0u;
        return 1;
    }
    pa = native_rd32(a + 8u);
    if (len == 0u) { /* 0x100f28ba je; 0x100f28cd mov al, 1 */
        o->eax = (pa & 0xffffff00u) | 1u;
        o->ecx = 0u;
        o->edx = b;
        o->equal = 1u;
        return 1;
    }
    pb = native_rd32(b + 8u);
    if (len >= 0x80000000u || !native_mapped(pt, pa, len) || !native_mapped(pt, pb, len)) {
        return 0;
    }
    x = NATIVE_GP(pa);
    y = NATIVE_GP(pb);
    i = 0u;
    while (len - i >= 8u) {
        uint64_t u, v;
        memcpy(&u, x + i, 8u);
        memcpy(&v, y + i, 8u);
        if (u != v) {
            break;
        }
        i += 8u;
    }
    while (i < len && x[i] == y[i]) {
        ++i;
    }
    o->edx = pb - pa;
    if (i == len) { /* 0x100f28cd mov al, 1 after the last cmp eax, esi */
        o->eax = ((pa + len) & 0xffffff00u) | 1u;
        o->ecx = (len & 0xffffff00u) | x[len - 1u];
        o->equal = 1u;
    } else { /* 0x100f28d1 xor al, al */
        o->eax = (pa + i) & 0xffffff00u;
        o->ecx = (len & 0xffffff00u) | x[i];
        o->equal = 0u;
    }
    return 1;
}

#endif /* ROME2_NATIVE_STRING_EQUALS_H */
