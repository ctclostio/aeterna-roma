/*
 * resource_binds.h - native C for 0x11464310 (render_d3d11_build_shader_resource_bind_list in
 * work/binary_contracts/function_contracts_part2.tsv:25787): a list of bindings compared with an array of the ones bound
 * before, and the values of those that changed appended to a list. Creative Assembly engine code (work/module_map:
 * render, engine). The battle's main frame spends 0.310 ms a frame in it (port/lifted_live/frame_profile.tsv:495, own time,
 * no helpers). thiscall, three stack arguments (`ret 0xc`); a leaf (no call).
 *
 * What the bytes show (each line of the core cites the instruction it follows):
 *   ECX     this: +0x38 the bindings' count (read again after each one, 0x114643e7), +0x3c the bindings (12 bytes each:
 *           +0 an object p, +8 an object q), +0x4c a list whose +8 (this+0x54) is its data, read at every append
 *   arg1    the appended count: 0 at 0x11464331, read and stored + 1 at every append (EDI)
 *   arg2    the leading bindings that did not change: 0 at 0x11464337, i + 1 at 0x11464376
 *   arg3    the array of the bindings before, one dword a slot (EBP); 0x80 slots are walked at the end (0x114643f0)
 *   main    for i from 0 while i < count (0x11464350..0x114643ea): p = binding i's +0; p = 0 ends the walk (0x11464359).
 *           r = p+8. While every slot so far matched (a byte flag at [E+4], set at 0x1146432c), r = arg3[i] counts it in
 *           arg2 and nothing more (0x11464369..0x11464378). Otherwise the flag is cleared, arg3[i] = r (0x1146437f), and
 *           r's value is appended: r+0x30 when r is not 0 (0x114643b4..0x114643c1), else 0 (0x114643c6..0x114643d0).
 *           Before a non-zero r's append the code reads r+4 and, through the jump table 0x1146442c (types 1..0x38) or
 *           not, binding i's +8 (q) and, when q is not 0, the byte q+0x3c; every path goes on at 0x114643b4, so those
 *           reads change no register or byte that outlives them: the core checks them for a fault and nothing else.
 *   tail    for i from where the walk ended while i < 0x80 and arg3[i] is not 0: 0 appended, arg3[i] = 0
 *           (0x114643f8..0x1146441f)
 *   result  EAX = this + 0x4c (0x11464424), ECX = this (popped from [E-4], 0x11464328), EDX the last value loaded into it
 *           (r, r+0x30 or the entry's), EBX EBP ESI EDI the entry's; the flags at the `ret 0xc` are those of the last
 *           cmp: arg3[i] with 0 (0x114643f8) or i with 0x80 (0x114643f0 / 0x11464419)
 *
 * The frame, E = ESP at entry: [E-0x14, E) the pushed ECX (then this, 0x11464328), EBX, EBP, ESI, EDI; E the return
 * address; the flag in the low byte of [E+4] (arg1's slot); arg2 at [E+8]; the walk's offset 12 * i in [E+0xc] (arg3's
 * slot, from 0x11464348). ESP after the `ret 0xc` is E + 0x10, so all of it is below the final ESP and the stand-in does
 * not write it when it runs to the ret (live_native.c).
 *
 * The core runs from the entry (live_native.c). Before anything it declines (0) a state whose frame [E-0x14, E+0x10),
 * arg1, arg2 or this+0x38 is unmapped or (the last three) lies over the frame. Then it reads and writes guest memory in
 * the original's order, each binding (and each tail slot) only after it has checked every address that binding reads
 * or writes: mapped, not over the frame, and no write of the binding over a later read of the same binding (the core
 * reads a binding's values before it writes them). A binding that fails a check is handed back at the top of its loop
 * (0x11464350 or 0x114643f8) with the original's registers there and the frame written as the original has it, so
 * the lifted function runs it (and the rest) from there and faults or reads the frame where the original does. Bytes
 * written by an earlier binding are read back from memory, as the original reads them.
 */
#ifndef ROME2_NATIVE_RESOURCE_BINDS_H
#define ROME2_NATIVE_RESOURCE_BINDS_H

#include "native_guest.h"

#define NATIVE_RBIND_ENTRY 0x11464310u
#define NATIVE_RBIND_TOP 0x11464350u   /* mov eax, [eax+0x3c]: the first instruction of a binding */
#define NATIVE_RBIND_TAIL 0x114643f8u  /* cmp dword [ebp+esi*4], 0: the first instruction of a tail slot */
#define NATIVE_RBIND_TABLE 0x1146442cu /* jmp [eax*4 + 0x1146442c]: 0x38 dwords of the image, read by the lifted code */
#define NATIVE_RBIND_BELOW 0x14u       /* the frame starts at E - 0x14 (five pushes) */
#define NATIVE_RBIND_FRAME 0x24u       /* [E - 0x14, E + 0x10): the frame, the return address and the three arguments */
#define NATIVE_RBIND_FL_SUB 0u         /* the flags of cmp a, b */
#define NATIVE_RBIND_FL_LOGIC 1u       /* the flags of xor ecx, ecx (a = 0) */

typedef struct native_rbind_out {
    uint32_t r[8];           /* EAX..EDI (ESP included) at the ret or at the hand-back */
    uint32_t eip;            /* the return address, or NATIVE_RBIND_TOP / NATIVE_RBIND_TAIL */
    uint32_t fl_kind, fl_a, fl_b;
    uint32_t done;           /* 1: ran to the ret; 0: handed back at eip */
    uint32_t bindings, appends; /* the bindings walked here and the values appended here (main and tail) */
} native_rbind_out;

/* A dword (len 4) or byte (len 1) the walk reads or writes: mapped, and not over the frame [lo, lo + 0x24). */
static __inline int native_rbind_ok(uint8_t *const *pt, uint32_t a, uint32_t len, uint32_t lo) {
    return native_mapped(pt, a, len) && !native_overlap(a, len, lo, NATIVE_RBIND_FRAME);
}

static __inline int native_rbind_ovl4(uint32_t a, uint32_t b) { /* two dwords share a byte (neither past 4 GiB) */
    return (uint32_t)(a - b + 3u) < 7u;
}

/* in: EAX..EDI at the entry (ESP = E). Returns 0 (nothing read past the checks, nothing written) when declined, else 1
 * with *o set: o->done when it ran to the ret, else handed back at o->eip with the frame written. */
static int native_rbind_run(uint8_t *const *pt, const uint32_t in[8], native_rbind_out *o) {
    const uint32_t E = in[4], lo = E - NATIVE_RBIND_BELOW, self = in[1], list_at = self + 0x54u;
    uint32_t a1, a2, a3, count, i = 0u, off = 0u, off_set = 0u, flag = 1u, eax, ecx, edx = in[2], fk, fa, fb, k;
    if (!native_mapped(pt, lo, NATIVE_RBIND_FRAME)) {
        return 0;
    }
    a1 = native_rd32(E + 4u);  /* 1146431f mov edi, [esp+0x18] */
    a2 = native_rd32(E + 8u);  /* 11464319 mov ecx, [esp+0x14] */
    a3 = native_rd32(E + 0xcu); /* 11464313 mov ebp, [esp+0x18] */
    if (!native_rbind_ok(pt, a1, 4u, lo) || !native_rbind_ok(pt, a2, 4u, lo) || !native_rbind_ok(pt, self + 0x38u, 4u, lo)) {
        return 0;
    }
    o->bindings = o->appends = 0u;
    native_wr32(a1, 0u);               /* 11464331 mov dword [edi], 0 */
    native_wr32(a2, 0u);               /* 11464337 mov dword [ecx], 0 */
    count = native_rd32(self + 0x38u); /* 1146433d cmp [eax+0x38], esi */
    eax = self;                        /* 11464317 mov eax, ecx */
    ecx = a2;
    if (count == 0u) {                 /* 11464340 jbe 0x114643f8 */
        fk = NATIVE_RBIND_FL_SUB;
        fa = count;
        fb = 0u;
        goto tail;
    }
    ecx = 0u; /* 11464346 xor ecx, ecx; 11464348 mov [esp+0x20], ecx */
    off_set = 1u;
    fk = NATIVE_RBIND_FL_LOGIC;
    fa = fb = 0u;
    for (;;) { /* 11464350: EAX = this, ECX = off = 12 * i, ESI = i */
        uint32_t arr, e, p, r, slot = a3 + 4u * i, cnt, val = 0u, list, w3;
        if (!native_rbind_ok(pt, self + 0x3cu, 4u, lo)) goto top;
        arr = native_rd32(self + 0x3cu);   /* 11464350 mov eax, [eax+0x3c] */
        e = off + arr;                     /* 11464353 add ecx, eax */
        if (!native_rbind_ok(pt, e, 4u, lo)) goto top;
        p = native_rd32(e);                /* 11464355 mov eax, [ecx] */
        if (p == 0u) {                     /* 11464359 je 0x114643f0 */
            eax = 0u;
            ecx = e;
            break;
        }
        if (!native_rbind_ok(pt, p + 8u, 4u, lo)) goto top;
        r = native_rd32(p + 8u);           /* 11464364 mov edx, [eax+8] */
        if (!native_rbind_ok(pt, slot, 4u, lo)) goto top;
        if (flag && native_rd32(slot) == r) { /* 1146435f cmp byte [esp+0x18], 0; 11464369 cmp edx, [ebp+esi*4] */
            native_wr32(a2, i + 1u);       /* 1146436f mov ecx, [esp+0x1c]; 11464373 lea eax, [esi+1]; 11464376 mov [ecx], eax */
            eax = i + 1u;
            ecx = a2;
            edx = r;
            goto next;
        }
        /* After 0x1146437f mov [ebp+esi*4], edx (the slot) the binding reads arg1 and this+0x54, and for r not 0 r+4,
         * its +8 (q), q+0x3c and r+0x30; arg1 is written before this+0x54 is read. */
        if (native_rbind_ovl4(slot, a1) || !native_rbind_ok(pt, list_at, 4u, lo) || native_rbind_ovl4(slot, list_at) ||
            native_rbind_ovl4(a1, list_at)) goto top;
        if (r != 0u) {
            uint32_t q;
            if (!native_mapped(pt, r + 4u, 4u)) goto top;       /* 11464387 mov eax, [edx+4]: the type, for the jump */
            if (!native_rbind_ok(pt, e + 8u, 4u, lo) || native_rbind_ovl4(slot, e + 8u)) goto top;
            q = native_rd32(e + 8u);                            /* 11464397 / 114643a6 mov eax, [ecx+8] */
            if (q != 0u && !native_mapped(pt, q + 0x3cu, 1u)) goto top; /* 1146439e / 114643ad cmp byte [eax+0x3c], 0 */
            if (!native_rbind_ok(pt, r + 0x30u, 4u, lo) || native_rbind_ovl4(slot, r + 0x30u)) goto top;
            val = native_rd32(r + 0x30u);                       /* 114643b6 mov edx, [edx+0x30] */
        }
        cnt = native_rd32(a1);             /* 114643b4 / 114643c6 mov ecx, [edi] */
        list = native_rd32(list_at);       /* 114643be / 114643cd mov eax, [ebx+8] */
        w3 = list + 4u * cnt;
        if (!native_rbind_ok(pt, w3, 4u, lo)) goto top;
        flag = 0u;                         /* 1146437a mov byte [esp+0x18], 0 (when it was set) */
        native_wr32(slot, r);              /* 1146437f mov [ebp+esi*4], edx */
        native_wr32(a1, cnt + 1u);         /* 114643bc / 114643cb mov [edi], eax */
        native_wr32(w3, val);              /* 114643c1 mov [eax+ecx*4], edx / 114643d0 mov dword [eax+ecx*4], 0 */
        eax = list;
        ecx = cnt;
        edx = r != 0u ? val : r;
        ++o->appends;
    next:                                  /* 114643d7 */
        ++o->bindings;
        eax = self;                        /* 114643d7 mov eax, [esp+0x10] */
        ++i;                               /* 114643db inc esi */
        off += 0xcu;                       /* 114643dc..114643e3 the offset + 12, stored at [esp+0x20] */
        ecx = off;
        count = native_rd32(self + 0x38u); /* 114643e7 cmp esi, [eax+0x38]: checked at the entry */
        fk = NATIVE_RBIND_FL_SUB;
        fa = i;
        fb = count;
        if (i >= count) {                  /* 114643ea jb 0x11464350 */
            break;
        }
        continue;
    top: /* hand back at 0x11464350 with binding i not begun */
        o->eip = NATIVE_RBIND_TOP;
        goto back;
    }
    fk = NATIVE_RBIND_FL_SUB; /* 114643f0 cmp esi, 0x80 */
    fa = i;
    fb = 0x80u;
    if (i >= 0x80u) {         /* 114643f6 jae 0x11464421 */
        goto done;
    }
tail:
    for (;;) { /* 114643f8: i < 0x80 */
        uint32_t slot = a3 + 4u * i, v, cnt, list, w3;
        if (!native_rbind_ok(pt, slot, 4u, lo)) goto tail_back;
        v = native_rd32(slot);             /* 114643f8 cmp dword [ebp+esi*4], 0 */
        fk = NATIVE_RBIND_FL_SUB;
        fa = v;
        fb = 0u;
        if (v == 0u) {                     /* 114643fd je 0x11464421 */
            goto done;
        }
        if (!native_rbind_ok(pt, list_at, 4u, lo) || native_rbind_ovl4(a1, list_at)) goto tail_back;
        cnt = native_rd32(a1);             /* 114643ff mov ecx, [edi] */
        list = native_rd32(list_at);       /* 11464406 mov eax, [ebx+8] */
        w3 = list + 4u * cnt;
        if (!native_rbind_ok(pt, w3, 4u, lo)) goto tail_back;
        native_wr32(a1, cnt + 1u);         /* 11464404 mov [edi], eax */
        native_wr32(w3, 0u);               /* 11464409 mov dword [eax+ecx*4], 0 */
        native_wr32(slot, 0u);             /* 11464410 mov dword [ebp+esi*4], 0 */
        eax = list;
        ecx = cnt;
        ++o->appends;
        ++i;                               /* 11464418 inc esi */
        fa = i;                            /* 11464419 cmp esi, 0x80 */
        fb = 0x80u;
        if (i >= 0x80u) {                  /* 1146441f jb 0x114643f8 */
            goto done;
        }
    }
tail_back:
    o->eip = NATIVE_RBIND_TAIL;
back: /* the frame as the original has it at o->eip; EBX = this + 0x4c (0x11464323), EBP = arg3, ESI = i, EDI = arg1 */
    native_wr32(E - 4u, self);     /* 11464310 push ecx; 11464328 mov [esp+0x10], eax */
    native_wr32(E - 8u, in[3]);    /* 11464311 push ebx */
    native_wr32(E - 0xcu, in[5]);  /* 11464312 push ebp */
    native_wr32(E - 0x10u, in[6]); /* 1146431d push esi */
    native_wr32(E - 0x14u, in[7]); /* 1146431e push edi */
    NATIVE_GP(E + 4u)[0] = (uint8_t)flag; /* 1146432c mov byte [esp+0x18], 1; 1146437a mov byte [esp+0x18], 0 */
    if (off_set) {
        native_wr32(E + 0xcu, off); /* 11464348 / 114643e3 mov [esp+0x20], ecx */
    }
    o->r[0] = eax;
    o->r[1] = ecx;
    o->r[2] = edx;
    o->r[3] = self + 0x4cu;
    o->r[4] = lo;
    o->r[5] = a3;
    o->r[6] = i;
    o->r[7] = a1;
    o->done = 0u;
    o->fl_kind = fk;
    o->fl_a = fa;
    o->fl_b = fb;
    return 1;
done: /* 11464421 pop edi; pop esi; pop ebp; mov eax, ebx; pop ebx; pop ecx; ret 0xc */
    for (k = 0u; k < 8u; ++k) {
        o->r[k] = in[k];
    }
    o->r[0] = self + 0x4cu;
    o->r[2] = edx;
    o->r[4] = E + 0x10u;
    o->eip = native_rd32(E);
    o->done = 1u;
    o->fl_kind = fk;
    o->fl_a = fa;
    o->fl_b = fb;
    return 1;
}

#endif /* ROME2_NATIVE_RESOURCE_BINDS_H */
