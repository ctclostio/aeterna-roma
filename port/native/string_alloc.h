/*
 * string_alloc.h - native C for 0x100ef2c0 (ca_string_construct_from_range in the image's function index;
 * work/module_map: core): constructs a counted byte string from [begin, end), allocating [this]+9 bytes via
 * 0x100fcc80 when [this] != 0 or pointing [this+8] at 0x11af408e when [this] == 0. Creative Assembly engine
 * code. Start-up self time 3.803 s (with 0x100ef330, run P) and battle main frame 0.236 ms (frame_profile.tsv:499).
 * thiscall, two stack arguments (`ret 8`), Decision-B stand-in (live_link_call for 0x100fcc80); reserved index 21
 * at Stage 4 integration (contiguous index 18 in isolated lane/u-w3a).
 *
 * What the bytes show (0x100ef2c0..0x100ef32e, 45 instructions):
 *   E = ESP at entry; S = E - 0x18 (after push esi; push ebx; push ebp; push edi; push 0; push eax) at the return
 *   0x100ef2e5 of 0x100fcc80. ESI = ECX = this; [this, this + 12): +0 count, +4 size, +8 buffer pointer.
 *   entry   push esi; ESI = ECX; EAX = [ESI]; [ESI+4] = EAX; test eax, eax;                            (0x100ef2c0..0x100ef2ca)
 *           if EAX == 0: [ESI+8] = 0x11af408e; pop esi; ret 8 (flags of test 0, 0).                    (0x100ef2cc..0x100ef2d4)
 *   alloc   else: push ebx, ebp, edi; EAX += 9 (flags of add32(cap, 9)); push 0; push eax;             (0x100ef2d7..0x100ef2e0)
 *           call 0x100fcc80 (cdecl; return address 0x100ef2e5 pushed at E - 0x1c).
 *   resume  at 0x100ef2e5 (ESP = S = E - 0x18, EAX = raw pointer returned by 0x100fcc80):
 *           EDI = [S+0x20] (end); EBP = 0; EBX = [S+0x1c] (begin); add esp, 8 (ESP = S + 8 = E - 0x10); (0x100ef2e5..0x100ef2f2)
 *           EDI -= EBX (end - begin).
 *           EDX = (EAX + 8) & ~3u; [EDX - 4] = EAX (stores raw allocation pointer before aligned buf);  (0x100ef2f4..0x100ef2fa)
 *           EAX = 0; cmp EBX, [ESP+0x18] (begin vs end); [ESI+8] = EDX;                                 (0x100ef2fd..0x100ef306)
 *           if (begin > end, unsigned cmova) EDI = 0 (EBP); test EDI, EDI; je tail.                     (0x100ef309..0x100ef30b)
 *   copy    for (EAX = 0; EAX != EDI; ++EAX) { CL = [EAX + EBX]; [EAX + EDX] = CL; }                    (0x100ef310..0x100ef319)
 *           EDX = [ESI+8] (reloaded after the loop in case of aliasing).                                (0x100ef31b)
 *   tail    ECX = [ESI]; AL = byte [0x11af4088]; pop edi, ebp, ebx;                                     (0x100ef31e..0x100ef327)
 *           [EDX + ECX] = AL (writes terminator byte); pop esi; ret 8.                                  (0x100ef328..0x100ef32c)
 *
 * Flags at stops:
 *   - early ret 8: logic32(0);
 *   - call 0x100fcc80: add32(cap, 9);
 *   - hand-back at 0x100ef2fa ([edx-4] unmapped): logic32(edx);
 *   - hand-back in copy loop: logic32(edi) on iteration 0, else sub32(eax, edi);
 *   - hand-back at 0x100ef320 or 0x100ef328, and final ret 8: logic32(0) when edi == 0, else sub32(edi, edi).
 *
 * Declines (0, nothing written) when:
 *   - eip is neither 0x100ef2c0 nor 0x100ef2e5;
 *   - entry: frame [E - 0x1c, E + 0xc) or object [ECX, ECX + 12) is unmapped;
 *   - resume: frame [S + 8, S + 0x24) or object [ESI, ESI + 12) is unmapped.
 * Hands back (NATIVE_STR8_END_HAND) at the exact instruction with exact guest state if [edx - 4], a copy byte,
 * [0x11af4088], or [edx + ecx] is unmapped.
 */
#ifndef ROME2_NATIVE_STRING_ALLOC_H
#define ROME2_NATIVE_STRING_ALLOC_H

#include "native_guest.h"

#define NATIVE_STR8_ENTRY 0x100ef2c0u
#define NATIVE_STR8_RESUME 0x100ef2e5u
#define NATIVE_STR8_ALLOC 0x100fcc80u
#define NATIVE_STR8_EMPTY 0x11af408eu /* sentinel buffer pointer when count == 0 */
#define NATIVE_STR8_TERM 0x11af4088u  /* .data byte holding the terminator written at [buf + count] */

enum { NATIVE_STR8_END_CALL = 1, NATIVE_STR8_END_RET, NATIVE_STR8_END_HAND };
enum { NATIVE_STR8_FL_KEEP, NATIVE_STR8_FL_LOGIC32, NATIVE_STR8_FL_ADD32, NATIVE_STR8_FL_SUB32 };

/* Paths taken (for test coverage reporting): */
enum {
    NATIVE_STR8_P_EMPTY = 1u << 0, /* [esi] == 0: early ret 8 */
    NATIVE_STR8_P_ALLOC = 1u << 1, /* [esi] != 0: call 0x100fcc80 */
    NATIVE_STR8_P_CMOVA = 1u << 2, /* begin > end (unsigned): edi = 0 */
    NATIVE_STR8_P_ZERO = 1u << 3,  /* edi == 0: copy loop skipped */
    NATIVE_STR8_P_COPY = 1u << 4,  /* edi != 0: copy loop ran */
    NATIVE_STR8_P_SLOW = 1u << 5   /* edi != 0: byte-by-byte loop (overlap or partial map) */
};

typedef struct native_str8_out {
    uint32_t end; /* NATIVE_STR8_END_* */
    uint32_t eip; /* CALL: 0x100fcc80; RET: return address; HAND: exact instruction address */
    uint32_t r[8];
    uint32_t fl_kind, fl_a, fl_b;
    uint32_t path;
} native_str8_out;

/* Runs one segment from eip (0x100ef2c0 or 0x100ef2e5). 0: declined, nothing written. 1: *o holds stop state. */
static int native_str8_run(uint8_t *const *pt, uint32_t eip, const uint32_t r[8], native_str8_out *o) {
    uint32_t eax = r[0], ecx = r[1], edx = r[2], ebx = r[3], esp = r[4], ebp = r[5], esi = r[6], edi = r[7];
    uint32_t fl_kind = NATIVE_STR8_FL_KEEP, fl_a = 0u, fl_b = 0u, path = 0u, endp;
    int above;
#define S8_FLAGS(kind, a, b) (fl_kind = (kind), fl_a = (a), fl_b = (b))
#define S8_HAND(at)                     \
    do {                                \
        o->end = NATIVE_STR8_END_HAND;  \
        o->eip = (at);                  \
        goto stop;                      \
    } while (0)
#define S8_NEED(addr, len, at)                       \
    do {                                             \
        if (!native_mapped(pt, (addr), (len))) S8_HAND(at); \
    } while (0)

    if (eip == NATIVE_STR8_ENTRY) {
        if (!native_mapped(pt, (uint32_t)(esp - 0x1cu), 0x28u) || !native_mapped(pt, ecx, 12u)) {
            return 0;
        }
        memset(o, 0, sizeof *o);
        esp -= 4u; /* 0x100ef2c0 push esi */
        native_wr32(esp, r[6]);
        esi = ecx;                      /* 0x100ef2c1 mov esi, ecx */
        eax = native_rd32(esi);         /* 0x100ef2c3 mov eax, [esi] */
        native_wr32(esi + 4u, eax);     /* 0x100ef2c5 mov [esi+4], eax */
        S8_FLAGS(NATIVE_STR8_FL_LOGIC32, eax, 0u); /* 0x100ef2c8 test eax, eax */
        if (eax == 0u) {                /* 0x100ef2ca jne 0x100ef2d7 */
            path |= NATIVE_STR8_P_EMPTY;
            native_wr32(esi + 8u, NATIVE_STR8_EMPTY); /* 0x100ef2cc mov dword [esi+8], 0x11af408e */
            esi = native_rd32(esp);     /* 0x100ef2d3 pop esi */
            esp += 4u;
            o->end = NATIVE_STR8_END_RET;
            o->eip = native_rd32(esp);  /* 0x100ef2d4 ret 8 */
            esp += 12u;
            goto stop;
        }
        path |= NATIVE_STR8_P_ALLOC;
        esp -= 4u;
        native_wr32(esp, ebx); /* 0x100ef2d7 push ebx */
        esp -= 4u;
        native_wr32(esp, ebp); /* 0x100ef2d8 push ebp */
        esp -= 4u;
        native_wr32(esp, edi); /* 0x100ef2d9 push edi */
        S8_FLAGS(NATIVE_STR8_FL_ADD32, eax, 9u);
        eax += 9u;             /* 0x100ef2da add eax, 9 */
        esp -= 4u;
        native_wr32(esp, 0u);  /* 0x100ef2dd push 0 */
        esp -= 4u;
        native_wr32(esp, eax); /* 0x100ef2df push eax */
        esp -= 4u;
        native_wr32(esp, NATIVE_STR8_RESUME); /* 0x100ef2e0 call 0x100fcc80 */
        o->end = NATIVE_STR8_END_CALL;
        o->eip = NATIVE_STR8_ALLOC;
        goto stop;
    }

    if (eip != NATIVE_STR8_RESUME) {
        return 0;
    }
    if (!native_mapped(pt, (uint32_t)(esp + 8u), 0x1cu) || !native_mapped(pt, esi, 12u)) {
        return 0;
    }
    memset(o, 0, sizeof *o);
    edi = native_rd32(esp + 0x20u); /* 0x100ef2e5 mov edi, [esp+0x20] */
    ebp = 0u;                       /* 0x100ef2e9 xor ebp, ebp */
    ebx = native_rd32(esp + 0x1cu); /* 0x100ef2eb mov ebx, [esp+0x1c] */
    esp += 8u;                      /* 0x100ef2ef add esp, 8 */
    edi -= ebx;                     /* 0x100ef2f2 sub edi, ebx */
    edx = eax + 8u;                 /* 0x100ef2f4 lea edx, [eax+8] */
    edx &= 0xfffffffcu;             /* 0x100ef2f7 and edx, 0xfffffffc */
    S8_FLAGS(NATIVE_STR8_FL_LOGIC32, edx, 0u);
    S8_NEED((uint32_t)(edx - 4u), 4u, 0x100ef2fau);
    native_wr32((uint32_t)(edx - 4u), eax); /* 0x100ef2fa mov [edx-4], eax */
    eax = 0u;                       /* 0x100ef2fd xor eax, eax */
    endp = native_rd32(esp + 0x18u);
    above = ebx > endp;             /* 0x100ef2ff cmp ebx, [esp+0x18] */
    native_wr32(esi + 8u, edx);     /* 0x100ef303 mov [esi+8], edx */
    if (above) {                    /* 0x100ef306 cmova edi, ebp */
        path |= NATIVE_STR8_P_CMOVA;
        edi = ebp;
    }
    S8_FLAGS(NATIVE_STR8_FL_LOGIC32, edi, 0u); /* 0x100ef309 test edi, edi */
    if (edi != 0u) {                /* 0x100ef30b je 0x100ef31e */
        path |= NATIVE_STR8_P_COPY;
        if (native_mapped(pt, ebx, edi) && native_mapped(pt, edx, edi) &&
            !native_overlap(ebx, edi, edx, edi) && !native_overlap(edx, edi, esi, 12u) &&
            !native_overlap(edx, edi, esp, 0x1cu)) {
            memcpy(NATIVE_GP(edx), NATIVE_GP(ebx), edi);
            eax = edi;
            S8_FLAGS(NATIVE_STR8_FL_SUB32, edi, edi);
        } else {
            path |= NATIVE_STR8_P_SLOW;
            do {
                uint32_t sa = (uint32_t)(eax + ebx);
                uint32_t da = (uint32_t)(eax + edx);
                S8_NEED(sa, 1u, 0x100ef310u); /* 0x100ef310 mov cl, [eax+ebx] */
                ecx = (ecx & 0xffffff00u) | *NATIVE_GP(sa);
                S8_NEED(da, 1u, 0x100ef313u); /* 0x100ef313 mov [eax+edx], cl */
                *NATIVE_GP(da) = (uint8_t)ecx;
                ++eax;                        /* 0x100ef316 inc eax */
                S8_FLAGS(NATIVE_STR8_FL_SUB32, eax, edi); /* 0x100ef317 cmp eax, edi */
            } while (eax != edi);             /* 0x100ef319 jne 0x100ef310 */
        }
        edx = native_rd32(esi + 8u); /* 0x100ef31b mov edx, [esi+8] */
    } else {
        path |= NATIVE_STR8_P_ZERO;
    }
    ecx = native_rd32(esi);                   /* 0x100ef31e mov ecx, [esi] */
    S8_NEED(NATIVE_STR8_TERM, 1u, 0x100ef320u); /* 0x100ef320 mov al, [0x11af4088] */
    eax = (eax & 0xffffff00u) | *NATIVE_GP(NATIVE_STR8_TERM);
    edi = native_rd32(esp);
    esp += 4u; /* 0x100ef325 pop edi */
    ebp = native_rd32(esp);
    esp += 4u; /* 0x100ef326 pop ebp */
    ebx = native_rd32(esp);
    esp += 4u; /* 0x100ef327 pop ebx */
    S8_NEED((uint32_t)(edx + ecx), 1u, 0x100ef328u); /* 0x100ef328 mov [edx+ecx], al */
    *NATIVE_GP((uint32_t)(edx + ecx)) = (uint8_t)eax;
    esi = native_rd32(esp);
    esp += 4u; /* 0x100ef32b pop esi */
    o->end = NATIVE_STR8_END_RET;
    o->eip = native_rd32(esp); /* 0x100ef32c ret 8 */
    esp += 12u;

stop:
    o->r[0] = eax;
    o->r[1] = ecx;
    o->r[2] = edx;
    o->r[3] = ebx;
    o->r[4] = esp;
    o->r[5] = ebp;
    o->r[6] = esi;
    o->r[7] = edi;
    o->fl_kind = fl_kind;
    o->fl_a = fl_a;
    o->fl_b = fl_b;
    o->path = path;
    return 1;
#undef S8_FLAGS
#undef S8_HAND
#undef S8_NEED
}

#endif /* ROME2_NATIVE_STRING_ALLOC_H */
