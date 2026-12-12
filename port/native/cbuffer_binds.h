/*
 * cbuffer_binds.h - native C for 0x11464040 (render_d3d11_shader_update_and_collect_cbuffers in
 * work/binary_contracts/function_contracts_part2.tsv:25784): a shader's constant buffers walked, each one whose
 * contents changed updated through its own methods, and the buffers that differ from the ones bound before appended to
 * a list. Creative Assembly engine code (work/module_map: render, engine). The battle's main frame spends 0.269 ms a
 * frame in it (port/lifted_live/frame_profile.tsv:497, own time). thiscall, five stack arguments (`ret 0x14`).
 *
 * What the bytes show (each line of the core cites the instruction it follows):
 *   ECX     this: +4 the slots' count (read again after each slot, 0x1146417c), +8 the slots (8 bytes each: +0 a key,
 *           +4 an index); this + 0xc is kept in EDI and at [E-0xc] (0x1146405c, 0x11464065), and the list's data is
 *           [EDI+8] (this+0x14 from the entry), read at every append
 *   arg1    [E+4]: not read
 *   arg2    the appended count: 0 at 0x11464056, read and stored + 1 at every append (EBX)
 *   arg3    the leading slots that did not change: 0 at 0x1146405f, i + 1 at 0x11464152 (EDX)
 *   arg4    an array of objects, indexed by the slot's index (0x11464095): the object's +0x20 is the buffer b, +0x24 a
 *           version
 *   arg5    the array of the buffers bound before, one dword a slot
 *   slot    for i from 0 while i < count (0x11464080..0x1146417f): a key of 0 ends the walk (0x11464087). b = 0: arg5[i]
 *           = 0 and 0 appended (0x1146409f..0x114640b3). Else, unless arg5[i] = b, the object's version = b+0x24 and the
 *           byte at 0x120ffa30 is 0 (0x114640bf..0x114640d0), b+0x24 = the version (0x114640d2) and, when the byte
 *           [[b+0x14]+0x10] is 0 (0x114640d8), the update (0x114640de..0x11464131): the device getter
 *           [[0x120f5ccc]]+0x9c and b's method +0xc; when the method's AL is 0, `je 0x11464133` (0x11464107) skips the
 *           rest, else memmove 0x116bd8d0 of [b+0x2c] bytes from [b+0x28], the device getter again and b's method +0x10
 *           (0x11464131 call edi). Both ways meet at 0x11464133. Then (0x11464143), while every slot so far matched (the
 *           byte flag [E-0xd], set at 0x11464069) b = arg5[i] counts it in arg3; otherwise the flag is cleared, arg5[i]
 *           = b and b+0x1c appended (0x1146415c..0x11464170).
 *   result  EAX = EDI (this + 0xc, 0x11464186 / 0x11464191), ECX the last value loaded into it (the entry's, arg5, the
 *           count read at an append or the list's data), EDX = arg3, EBX EBP ESI EDI the entry's; the flags of
 *           `add esp, 0x10` (0x1146418b / 0x11464196) with ESP = E - 0x10
 *
 * The frame, E = ESP at entry: [E-0x20, E) the pushed ESI, EDI, EBP and EBX (0x11464077, 0x1146404f, 0x1146404e,
 * 0x11464049), the byte flag at [E-0xd], this + 0xc at [E-0xc], [E-8] whose address the update passes to b's method
 * +0xc (0x114640f6) and whose dword is memmove's destination (0x1146410f), this at [E-4]; E the return address; the
 * five arguments in [E+4, E+0x18). ESP after the `ret 0x14` is E + 0x18, so all of it is below the final ESP: the
 * stand-in does not write it when it runs to the ret.
 *
 * The core runs from the entry, and from the return of b's method +0x10 (0x11464131 call edi, NATIVE_CBIND_RESUME,
 * ESP = E - 0x20), where the walk goes on with b in ESI and i in EBP, and this, EDI, the flag and the arguments in the
 * frame. It never runs an update: it does the slot up to the update's first instruction (b+0x24 written) and hands back
 * there (NATIVE_CBIND_UPDATE), so that the lifted function makes the calls: two, or five when method +0xc's AL is not
 * 0. Its call sites there are linked, as in a build without the stand-in (scripts/lift/live_ops.py NATIVE_LINKED), so
 * a call that comes back to its site linked goes on in the lifted function, which walks on to the ret by itself. Only
 * the return of method +0x10 comes back to the stand-in at 0x11464133, and only when run() dispatches it there (that
 * call's link declined, or its callee left through run()); the walk then goes on here, to the ret or to the next
 * update. When the AL is 0, the lifted function reaches 0x11464133 by its own jump (0x11464107) and walks on itself.
 * Before anything it declines (0) a state whose frame [E-0x20, E+0x18), arg2, arg3 or this+4 is unmapped or
 * (the last three) lies over the frame; at the resume point also a first slot whose rest it would hand back. Then it
 * reads and writes guest memory in the original's order, each slot only after it has checked every address that slot
 * reads or writes: mapped, not over the frame, and no write of the slot over a later read of the same slot whose value
 * it took before the write. A slot that fails a check is handed back at the top of the loop (NATIVE_CBIND_TOP) with
 * the original's registers there and the frame written as the original has it.
 */
#ifndef ROME2_NATIVE_CBUFFER_BINDS_H
#define ROME2_NATIVE_CBUFFER_BINDS_H

#include "native_guest.h"

#define NATIVE_CBIND_ENTRY 0x11464040u
#define NATIVE_CBIND_TOP 0x11464080u    /* mov eax, [eax+8]: the first instruction of a slot */
#define NATIVE_CBIND_UPDATE 0x114640deu /* mov eax, [esi]: the update's first instruction, before its calls */
#define NATIVE_CBIND_RESUME 0x11464133u /* mov ecx, [esp+0x34]: the return of b's method +0x10 (0x11464131 call edi) */
#define NATIVE_CBIND_FORCE 0x120ffa30u  /* cmp byte [0x120ffa30], 0 (0x114640c9): a byte of the image's .data */
#define NATIVE_CBIND_BELOW 0x20u        /* the frame starts at E - 0x20 (sub esp, 0x10 and four pushes) */
#define NATIVE_CBIND_FRAME 0x38u        /* [E - 0x20, E + 0x18): the frame, the return address and the five arguments */
#define NATIVE_CBIND_FL_ADD 0u          /* the flags of add a, b */
#define NATIVE_CBIND_FL_SUB 1u          /* the flags of cmp a, b */

typedef struct native_cbind_out {
    uint32_t r[8];   /* EAX..EDI (ESP included) at the ret or at the hand-back */
    uint32_t eip;    /* the return address, or NATIVE_CBIND_TOP / NATIVE_CBIND_UPDATE */
    uint32_t fl_kind, fl_a, fl_b;
    uint32_t done;   /* 1: ran to the ret; 0: handed back at eip */
    uint32_t slots;  /* slots finished here */
} native_cbind_out;

/* A dword (len 4) or byte (len 1) the walk reads or writes: mapped, and not over the frame [lo, lo + 0x38). */
static __inline int native_cbind_ok(uint8_t *const *pt, uint32_t a, uint32_t len, uint32_t lo) {
    return native_mapped(pt, a, len) && !native_overlap(a, len, lo, NATIVE_CBIND_FRAME);
}

static __inline int native_cbind_ovl4(uint32_t a, uint32_t b) { /* two dwords share a byte (neither past 4 GiB) */
    return (uint32_t)(a - b + 3u) < 7u;
}

/* in: EAX..EDI at eip (NATIVE_CBIND_ENTRY or NATIVE_CBIND_RESUME). Returns 0 (nothing written) when declined, else 1
 * with *o set: o->done when it ran to the ret, else handed back at o->eip with the frame written. */
static int native_cbind_run(uint8_t *const *pt, uint32_t eip, const uint32_t in[8], native_cbind_out *o) {
    const int from_entry = eip == NATIVE_CBIND_ENTRY;
    uint32_t E, lo, self, edi, a2, a3, a4, a5, count, i, cb, ecx, esi, eax = 0u, saved[4], fk = 0u, fa = 0u, fb = 0u, k;
    uint8_t flag;
    if (eip != NATIVE_CBIND_ENTRY && eip != NATIVE_CBIND_RESUME) {
        return 0;
    }
    E = from_entry ? in[4] : in[4] + NATIVE_CBIND_BELOW;
    lo = E - NATIVE_CBIND_BELOW;
    if (!native_mapped(pt, lo, NATIVE_CBIND_FRAME)) {
        return 0;
    }
    a2 = native_rd32(E + 8u);    /* 1146404a mov ebx, [esp+0x1c] / 1146413f mov ebx, [esp+0x28] */
    a3 = native_rd32(E + 0xcu);  /* 11464043 mov edx, [esp+0x1c] / 11464137 mov edx, [esp+0x2c] */
    a4 = native_rd32(E + 0x10u); /* 11464091 mov ecx, [esp+0x30] */
    a5 = native_rd32(E + 0x14u); /* 1146409f / 114640b8 / 11464133 / 1146415c [esp+0x34] */
    if (!native_cbind_ok(pt, a2, 4u, lo) || !native_cbind_ok(pt, a3, 4u, lo)) {
        return 0;
    }
    o->slots = 0u;
    if (from_entry) {
        self = in[1];
        if (!native_cbind_ok(pt, self + 4u, 4u, lo)) {
            return 0;
        }
        edi = self + 0xcu;         /* 1146405c lea edi, [eax+0xc] */
        saved[0] = in[3];          /* 11464049 push ebx */
        saved[1] = in[5];          /* 1146404e push ebp */
        saved[2] = in[7];          /* 1146404f push edi */
        saved[3] = in[6];          /* 11464077 push esi */
        flag = 1u;                 /* 11464069 mov byte [esp+0xf], 1 */
        native_wr32(a2, 0u);       /* 11464056 mov dword [ebx], 0 */
        native_wr32(a3, 0u);       /* 1146405f mov dword [edx], 0 */
        count = native_rd32(self + 4u); /* 1146406e cmp [eax+4], ebp */
        fk = NATIVE_CBIND_FL_SUB;
        fa = count;
        fb = 0u;
        if (count == 0u) {         /* 11464071 jbe 0x11464191: no push esi */
            for (k = 0u; k < 8u; ++k) {
                o->r[k] = in[k];
            }
            o->r[0] = edi;         /* 11464191 mov eax, edi */
            o->r[2] = a3;
            goto ret;
        }
        i = 0u;                    /* 11464050 xor ebp, ebp */
        ecx = in[1];
        esi = in[6];
    } else {
        uint32_t A5, a5v, cnt, v, list, lst_at;
        self = native_rd32(E - 4u);     /* 11464177 mov eax, [esp+0x1c] */
        edi = native_rd32(E - 0xcu);    /* 1146413b mov edi, [esp+0x14] */
        flag = NATIVE_GP(E - 0xdu)[0];  /* 11464143 cmp byte [esp+0x13], 0 */
        saved[0] = native_rd32(E - 0x14u);
        saved[1] = native_rd32(E - 0x18u);
        saved[2] = native_rd32(E - 0x1cu);
        saved[3] = native_rd32(E - 0x20u);
        i = in[5];
        cb = in[6];
        A5 = a5 + 4u * i;
        lst_at = edi + 8u;
        if (!native_cbind_ok(pt, self + 4u, 4u, lo) || !native_cbind_ok(pt, A5, 4u, lo)) {
            return 0;
        }
        ecx = a5;                       /* 11464133 mov ecx, [esp+0x34] */
        a5v = native_rd32(A5);
        if (flag != 0u && a5v == cb) {  /* 1146414a cmp esi, [ecx+ebp*4] */
            native_wr32(a3, i + 1u);    /* 11464152 mov [edx], eax */
            esi = cb;
            goto next;
        }
        if (native_cbind_ovl4(a2, A5) || !native_cbind_ok(pt, cb + 0x1cu, 4u, lo) || native_cbind_ovl4(cb + 0x1cu, A5) ||
            !native_cbind_ok(pt, lst_at, 4u, lo) || native_cbind_ovl4(lst_at, A5) || native_cbind_ovl4(lst_at, a2)) {
            return 0;
        }
        cnt = native_rd32(a2);
        v = native_rd32(cb + 0x1cu);
        list = native_rd32(lst_at);
        if (!native_cbind_ok(pt, list + 4u * cnt, 4u, lo)) {
            return 0;
        }
        if (flag != 0u) {
            ecx &= 0xffffff00u;         /* 11464156 xor cl, cl */
            flag = 0u;                  /* 11464158 mov [esp+0x13], cl */
        }
        native_wr32(A5, cb);            /* 11464160 mov [eax+ebp*4], esi */
        native_wr32(a2, cnt + 1u);      /* 1146416b mov [ebx], ecx */
        native_wr32(list + 4u * cnt, v); /* 11464170 mov [ecx+edx*4], esi */
        ecx = list;                     /* 1146416d mov ecx, [edi+8] */
        esi = v;                        /* 11464165 mov esi, [esi+0x1c] */
        goto next;
    }
    for (;;) { /* 11464080: EAX = this, EBP = i < count, ESP = E - 0x20 */
        uint32_t arr, key, idx, obj, A5 = a5 + 4u * i, lst_at = edi + 8u, cnt, list, v, ver, a5v, t, W1 = 0u;
        int skip, w1;
        if (!native_cbind_ok(pt, self + 8u, 4u, lo)) goto top;
        arr = native_rd32(self + 8u);         /* 11464080 mov eax, [eax+8] */
        if (!native_cbind_ok(pt, arr + 8u * i, 4u, lo)) goto top;
        key = native_rd32(arr + 8u * i);      /* 11464083 cmp dword [eax+ebp*8], 0 */
        if (key == 0u) {                      /* 11464087 je 0x11464185 */
            goto walked;
        }
        if (!native_cbind_ok(pt, arr + 8u * i + 4u, 4u, lo)) goto top;
        idx = native_rd32(arr + 8u * i + 4u); /* 1146408d mov eax, [eax+ebp*8+4] */
        if (!native_cbind_ok(pt, a4 + 4u * idx, 4u, lo)) goto top;
        obj = native_rd32(a4 + 4u * idx);     /* 11464095 mov eax, [ecx+eax*4] */
        if (!native_cbind_ok(pt, obj + 0x20u, 4u, lo)) goto top;
        cb = native_rd32(obj + 0x20u);        /* 11464098 mov esi, [eax+0x20] */
        if (!native_cbind_ok(pt, A5, 4u, lo)) goto top;
        if (cb == 0u) {                       /* 1146409d jne 0x114640b8 */
            if (native_cbind_ovl4(a2, A5) || !native_cbind_ok(pt, lst_at, 4u, lo) || native_cbind_ovl4(lst_at, A5) ||
                native_cbind_ovl4(lst_at, a2)) goto top;
            cnt = native_rd32(a2);            /* 114640a6 mov ecx, [ebx] */
            list = native_rd32(lst_at);       /* 114640ad mov eax, [edi+8] */
            if (!native_cbind_ok(pt, list + 4u * cnt, 4u, lo)) goto top;
            native_wr32(A5, 0u);              /* 114640a3 mov [eax+ebp*4], esi */
            native_wr32(a2, cnt + 1u);        /* 114640ab mov [ebx], eax */
            native_wr32(list + 4u * cnt, 0u); /* 114640b0 mov [eax+ecx*4], esi */
            ecx = cnt;
            esi = 0u;
            goto next;
        }
        if (!native_cbind_ok(pt, obj + 0x24u, 4u, lo)) goto top; /* ECX = arg5 from 114640b8 mov ecx, [esp+0x34] */
        ver = native_rd32(obj + 0x24u);       /* 114640bc mov eax, [eax+0x24] */
        a5v = native_rd32(A5);                /* 114640bf cmp [ecx+ebp*4], esi */
        skip = 0;
        if (a5v == cb) {
            if (!native_cbind_ok(pt, cb + 0x24u, 4u, lo)) goto top;
            if (ver == native_rd32(cb + 0x24u)) { /* 114640c4 cmp eax, [esi+0x24] */
                if (!native_cbind_ok(pt, NATIVE_CBIND_FORCE, 1u, lo)) goto top;
                skip = NATIVE_GP(NATIVE_CBIND_FORCE)[0] == 0u; /* 114640c9 cmp byte [0x120ffa30], 0; je 0x11464143 */
            }
        }
        w1 = !skip;
        if (w1) { /* 114640d2 mov [esi+0x24], eax; the reads after it are of other bytes (checked below) */
            uint8_t u;
            W1 = cb + 0x24u;
            if (!native_cbind_ok(pt, W1, 4u, lo) || !native_cbind_ok(pt, cb + 0x14u, 4u, lo)) goto top;
            t = native_rd32(cb + 0x14u);      /* 114640d5 mov eax, [esi+0x14] */
            if (!native_cbind_ok(pt, t + 0x10u, 1u, lo) || native_overlap(t + 0x10u, 1u, W1, 4u)) goto top;
            u = NATIVE_GP(t + 0x10u)[0];      /* 114640d8 cmp byte [eax+0x10], 0 */
            if (u == 0u) {                    /* 114640dc jne 0x11464143: else the update */
                native_wr32(W1, ver);
                eax = t;
                ecx = a5;
                esi = cb;
                fk = NATIVE_CBIND_FL_SUB;
                fa = fb = 0u;
                o->eip = NATIVE_CBIND_UPDATE;
                goto back;
            }
            if (native_cbind_ovl4(A5, W1)) goto top; /* 1146414a reads arg5[i] after the write */
        }
        if (flag != 0u && a5v == cb) {        /* 11464143 cmp byte [esp+0x13], 0; 1146414a cmp esi, [ecx+ebp*4] */
            if (w1) native_wr32(W1, ver);
            native_wr32(a3, i + 1u);          /* 1146414f lea eax, [ebp+1]; 11464152 mov [edx], eax */
            ecx = a5;
            esi = cb;
            goto next;
        }
        if (native_cbind_ovl4(a2, A5) || !native_cbind_ok(pt, cb + 0x1cu, 4u, lo) || native_cbind_ovl4(cb + 0x1cu, A5) ||
            !native_cbind_ok(pt, lst_at, 4u, lo) || native_cbind_ovl4(lst_at, A5) || native_cbind_ovl4(lst_at, a2) ||
            (w1 && (native_cbind_ovl4(a2, W1) || native_cbind_ovl4(lst_at, W1)))) goto top;
        cnt = native_rd32(a2);                /* 11464163 mov edx, [ebx] */
        v = native_rd32(cb + 0x1cu);          /* 11464165 mov esi, [esi+0x1c] */
        list = native_rd32(lst_at);           /* 1146416d mov ecx, [edi+8] */
        if (!native_cbind_ok(pt, list + 4u * cnt, 4u, lo)) goto top;
        if (w1) native_wr32(W1, ver);
        if (flag != 0u) {
            flag = 0u;                        /* 11464156 xor cl, cl; 11464158 mov [esp+0x13], cl */
        }
        native_wr32(A5, cb);                  /* 11464160 mov [eax+ebp*4], esi */
        native_wr32(a2, cnt + 1u);            /* 1146416b mov [ebx], ecx */
        native_wr32(list + 4u * cnt, v);      /* 11464170 mov [ecx+edx*4], esi */
        ecx = list;
        esi = v;
    next:                                     /* 11464177 mov eax, [esp+0x1c]; 1146417b inc ebp */
        ++o->slots;
        ++i;
        count = native_rd32(self + 4u);       /* 1146417c cmp ebp, [eax+4]: checked at the start */
        fk = NATIVE_CBIND_FL_SUB;
        fa = i;
        fb = count;
        if (i >= count) {                     /* 1146417f jb 0x11464080 */
            goto walked;
        }
    }
top: /* hand back at 0x11464080 with slot i not begun */
    eax = self;
    o->eip = NATIVE_CBIND_TOP;
back: /* the frame as the original has it at o->eip; EBX = arg2, EDX = arg3, EBP = i, EDI */
    if (from_entry) {
        native_wr32(E - 4u, self);     /* 11464052 mov [esp+0x18], eax */
        native_wr32(E - 0xcu, edi);    /* 11464065 mov [esp+0x10], edi */
        native_wr32(E - 0x14u, saved[0]);
        native_wr32(E - 0x18u, saved[1]);
        native_wr32(E - 0x1cu, saved[2]);
        native_wr32(E - 0x20u, saved[3]);
    }
    NATIVE_GP(E - 0xdu)[0] = flag;     /* 11464069 mov byte [esp+0xf], 1; 11464158 mov [esp+0x13], cl */
    o->r[0] = eax;
    o->r[1] = ecx;
    o->r[2] = a3;
    o->r[3] = a2;
    o->r[4] = lo;
    o->r[5] = i;
    o->r[6] = esi;
    o->r[7] = edi;
    o->done = 0u;
    o->fl_kind = fk;
    o->fl_a = fa;
    o->fl_b = fb;
    return 1;
walked: /* 11464185 pop esi; mov eax, edi; pop edi; pop ebp; pop ebx */
    o->r[0] = edi;
    o->r[1] = ecx;
    o->r[2] = a3;
    o->r[3] = saved[0];
    o->r[5] = saved[1];
    o->r[6] = saved[3];
    o->r[7] = saved[2];
ret: /* 1146418b / 11464196 add esp, 0x10; ret 0x14 */
    o->r[4] = E + 0x18u;
    o->eip = native_rd32(E);
    o->done = 1u;
    o->fl_kind = NATIVE_CBIND_FL_ADD;
    o->fl_a = E - 0x10u;
    o->fl_b = 0x10u;
    return 1;
}

#endif /* ROME2_NATIVE_CBUFFER_BINDS_H */
