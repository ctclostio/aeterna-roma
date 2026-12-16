/*
 * wstring_alloc.h - native C for 0x100ef330 (ca_wstring_construct_from_range in the image's function index;
 * work/module_map: core): constructs a counted wide (UTF-16) string from [begin, end), allocating [this]*2 + 10 bytes
 * via 0x100fcc80 when [this] != 0 or pointing [this+8] at 0x11af4090 when [this] == 0. Creative Assembly engine code.
 * Start-up self time 3.803 s (with 0x100ef2c0, run P) and battle main frame 0.236 ms (frame_profile.tsv:499).
 * thiscall, two stack arguments (`ret 8`), Decision-B stand-in (live_link_call for 0x100fcc80); reserved index 22
 * at Stage 4 integration (contiguous index 19 in isolated lane/u-w3a).
 *
 * What the bytes show (0x100ef330..0x100ef3ac, 48 instructions):
 *   E = ESP at entry; S = E - 0x18 (after push edi; push ebx; push ebp; push esi; push 0; push eax) at the return
 *   0x100ef359 of 0x100fcc80. EDI = ECX = this; [this, this + 12): +0 count, +4 size, +8 buffer pointer.
 *   entry   push edi; EDI = ECX; EAX = [EDI]; [EDI+4] = EAX; test eax, eax;                            (0x100ef330..0x100ef33a)
 *           if EAX == 0: [EDI+8] = 0x11af4090; pop edi; ret 8 (flags of test 0, 0).                    (0x100ef33c..0x100ef344)
 *   alloc   else: push ebx, ebp, esi; EAX = EAX * 2 + 10 (lea, flags stay test eax, eax);              (0x100ef347..0x100ef354)
 *           push 0; push eax; call 0x100fcc80 (cdecl; return address 0x100ef359 pushed at E - 0x1c).
 *   resume  at 0x100ef359 (ESP = S = E - 0x18, EAX = raw pointer returned by 0x100fcc80):
 *           EBX = [S+0x20] (end); EBP = 0; add esp, 8 (ESP = S + 8 = E - 0x10); EDX = 0;               (0x100ef359..0x100ef362)
 *           ESI = (EAX + 8) & ~3u; [ESI - 4] = EAX (stores raw allocation pointer before aligned buf); (0x100ef364..0x100ef36a)
 *           EAX = [ESP+0x14] (begin); EBX -= EAX; inc EBX; [EDI+8] = ESI; EBX >>= 1;                   (0x100ef36d..0x100ef377)
 *           cmp EAX, [ESP+0x18] (begin vs end); if (begin > end, unsigned cmova) EBX = 0 (EBP);        (0x100ef379..0x100ef37d)
 *           test EBX, EBX; je tail.                                                                    (0x100ef380..0x100ef382)
 *   copy    ESI -= EAX (dst - begin);                                                                  (0x100ef384)
 *           for (EDX = 0; EDX != EBX; ++EDX) { CX = word [EAX]; EAX += 2; [ESI + EAX - 2] = CX; }      (0x100ef386..0x100ef394)
 *           ESI = [EDI+8] (reloaded after the loop in case of aliasing).                               (0x100ef396)
 *   tail    ECX = [EDI]; AX = word [0x11af408c] (keeps upper 16 bits of EAX);                          (0x100ef399..0x100ef39b)
 *           [ESI + ECX*2] = AX (writes terminator word); pop esi, ebp, ebx, edi; ret 8.                (0x100ef3a1..0x100ef3a9)
 *
 * Flags at stops:
 *   - early ret 8: logic32(0);
 *   - call 0x100fcc80: logic32(cap) (lea leaves flags untouched);
 *   - hand-back at 0x100ef36a ([esi-4] unmapped): logic32(esi);
 *   - hand-back at 0x100ef386 (read [eax]): sub32(dst, begin) on iter 0, else sub32(edx, ebx);
 *   - hand-back at 0x100ef38d (write [esi+eax-2]): inc32(edx_before) with CF preserved from sub32;
 *   - hand-back at 0x100ef39b or 0x100ef3a1, and final ret 8: logic32(0) when ebx == 0, else sub32(ebx, ebx).
 *
 * Declines (0, nothing written) when:
 *   - eip is neither 0x100ef330 nor 0x100ef359;
 *   - entry: frame [E - 0x1c, E + 0xc) or object [ECX, ECX + 12) is unmapped;
 *   - resume: frame [S + 8, S + 0x24) or object [EDI, EDI + 12) is unmapped.
 * Hands back (NATIVE_WSTR_END_HAND) at the exact instruction with exact guest state if [esi - 4], a copy word,
 * [0x11af408c], or [esi + ecx*2] is unmapped.
 */
#ifndef ROME2_NATIVE_WSTRING_ALLOC_H
#define ROME2_NATIVE_WSTRING_ALLOC_H

#include "native_guest.h"

#define NATIVE_WSTR_ENTRY 0x100ef330u
#define NATIVE_WSTR_RESUME 0x100ef359u
#define NATIVE_WSTR_ALLOC 0x100fcc80u
#define NATIVE_WSTR_EMPTY 0x11af4090u /* sentinel buffer pointer when count == 0 */
#define NATIVE_WSTR_TERM 0x11af408cu  /* .data word holding the terminator written at [buf + count*2] */

enum { NATIVE_WSTR_END_CALL = 1, NATIVE_WSTR_END_RET, NATIVE_WSTR_END_HAND };
enum { NATIVE_WSTR_FL_KEEP, NATIVE_WSTR_FL_LOGIC32, NATIVE_WSTR_FL_ADD32, NATIVE_WSTR_FL_SUB32, NATIVE_WSTR_FL_INC32 };

/* Paths taken (for test coverage reporting): */
enum {
    NATIVE_WSTR_P_EMPTY = 1u << 0, /* [edi] == 0: early ret 8 */
    NATIVE_WSTR_P_ALLOC = 1u << 1, /* [edi] != 0: call 0x100fcc80 */
    NATIVE_WSTR_P_CMOVA = 1u << 2, /* begin > end (unsigned): ebx = 0 */
    NATIVE_WSTR_P_ZERO = 1u << 3,  /* ebx == 0: copy loop skipped */
    NATIVE_WSTR_P_COPY = 1u << 4,  /* ebx != 0: copy loop ran */
    NATIVE_WSTR_P_SLOW = 1u << 5   /* ebx != 0: word-by-word loop (overlap or partial map) */
};

typedef struct native_wstr_out {
    uint32_t end; /* NATIVE_WSTR_END_* */
    uint32_t eip; /* CALL: 0x100fcc80; RET: return address; HAND: exact instruction address */
    uint32_t r[8];
    uint32_t fl_kind, fl_a, fl_b; /* INC32: fl_a = value before inc, fl_b = preserved CF (0 or 1) */
    uint32_t path;
} native_wstr_out;

static __inline uint16_t native_wstr_rd16(uint32_t addr) {
    uint16_t v;
    memcpy(&v, NATIVE_GP(addr), 2u);
    return v;
}

static __inline void native_wstr_wr16(uint32_t addr, uint16_t v) {
    memcpy(NATIVE_GP(addr), &v, 2u);
}

/* Runs one segment from eip (0x100ef330 or 0x100ef359). 0: declined, nothing written. 1: *o holds stop state. */
static int native_wstr_run(uint8_t *const *pt, uint32_t eip, const uint32_t r[8], native_wstr_out *o) {
    uint32_t eax = r[0], ecx = r[1], edx = r[2], ebx = r[3], esp = r[4], ebp = r[5], esi = r[6], edi = r[7];
    uint32_t fl_kind = NATIVE_WSTR_FL_KEEP, fl_a = 0u, fl_b = 0u, fl_cf = 0u, path = 0u, endp;
    int above;
#define WS_FLAGS(kind, a, b, cf_) (fl_kind = (kind), fl_a = (a), fl_b = (b), fl_cf = (cf_))
#define WS_HAND(at)                     \
    do {                                \
        o->end = NATIVE_WSTR_END_HAND;  \
        o->eip = (at);                  \
        goto stop;                      \
    } while (0)
#define WS_NEED(addr, len, at)                       \
    do {                                             \
        if (!native_mapped(pt, (addr), (len))) WS_HAND(at); \
    } while (0)

    if (eip == NATIVE_WSTR_ENTRY) {
        if (!native_mapped(pt, (uint32_t)(esp - 0x1cu), 0x28u) || !native_mapped(pt, ecx, 12u)) {
            return 0;
        }
        memset(o, 0, sizeof *o);
        esp -= 4u; /* 0x100ef330 push edi */
        native_wr32(esp, r[7]);
        edi = ecx;                  /* 0x100ef331 mov edi, ecx */
        eax = native_rd32(edi);     /* 0x100ef333 mov eax, [edi] */
        native_wr32(edi + 4u, eax); /* 0x100ef335 mov [edi+4], eax */
        WS_FLAGS(NATIVE_WSTR_FL_LOGIC32, eax, 0u, 0u); /* 0x100ef338 test eax, eax */
        if (eax == 0u) {            /* 0x100ef33a jne 0x100ef347 */
            path |= NATIVE_WSTR_P_EMPTY;
            native_wr32(edi + 8u, NATIVE_WSTR_EMPTY); /* 0x100ef33c mov dword [edi+8], 0x11af4090 */
            edi = native_rd32(esp); /* 0x100ef343 pop edi */
            esp += 4u;
            o->end = NATIVE_WSTR_END_RET;
            o->eip = native_rd32(esp); /* 0x100ef344 ret 8 */
            esp += 12u;
            goto stop;
        }
        path |= NATIVE_WSTR_P_ALLOC;
        esp -= 4u;
        native_wr32(esp, ebx); /* 0x100ef347 push ebx */
        esp -= 4u;
        native_wr32(esp, ebp); /* 0x100ef348 push ebp */
        esp -= 4u;
        native_wr32(esp, esi); /* 0x100ef349 push esi */
        eax = (uint32_t)(eax * 2u + 0xau); /* 0x100ef34a lea eax, [eax*2+0xa] (no flags) */
        esp -= 4u;
        native_wr32(esp, 0u);  /* 0x100ef351 push 0 */
        esp -= 4u;
        native_wr32(esp, eax); /* 0x100ef353 push eax */
        esp -= 4u;
        native_wr32(esp, NATIVE_WSTR_RESUME); /* 0x100ef354 call 0x100fcc80 */
        o->end = NATIVE_WSTR_END_CALL;
        o->eip = NATIVE_WSTR_ALLOC;
        goto stop;
    }

    if (eip != NATIVE_WSTR_RESUME) {
        return 0;
    }
    if (!native_mapped(pt, (uint32_t)(esp + 8u), 0x1cu) || !native_mapped(pt, edi, 12u)) {
        return 0;
    }
    memset(o, 0, sizeof *o);
    ebx = native_rd32(esp + 0x20u); /* 0x100ef359 mov ebx, [esp+0x20] */
    ebp = 0u;                       /* 0x100ef35d xor ebp, ebp */
    esp += 8u;                      /* 0x100ef35f add esp, 8 */
    edx = 0u;                       /* 0x100ef362 xor edx, edx */
    esi = (eax + 8u) & 0xfffffffcu; /* 0x100ef364 lea esi, [eax+8]; 0x100ef367 and esi, 0xfffffffc */
    WS_FLAGS(NATIVE_WSTR_FL_LOGIC32, esi, 0u, 0u);
    WS_NEED((uint32_t)(esi - 4u), 4u, 0x100ef36au);
    native_wr32((uint32_t)(esi - 4u), eax); /* 0x100ef36a mov [esi-4], eax */
    eax = native_rd32(esp + 0x14u);         /* 0x100ef36d mov eax, [esp+0x14] */
    ebx -= eax;                             /* 0x100ef371 sub ebx, eax */
    ++ebx;                                  /* 0x100ef373 inc ebx */
    native_wr32(edi + 8u, esi);             /* 0x100ef374 mov [edi+8], esi */
    ebx >>= 1;                              /* 0x100ef377 shr ebx, 1 */
    endp = native_rd32(esp + 0x18u);
    above = eax > endp;                     /* 0x100ef379 cmp eax, [esp+0x18] */
    if (above) {                            /* 0x100ef37d cmova ebx, ebp */
        path |= NATIVE_WSTR_P_CMOVA;
        ebx = ebp;
    }
    WS_FLAGS(NATIVE_WSTR_FL_LOGIC32, ebx, 0u, 0u); /* 0x100ef380 test ebx, ebx */
    if (ebx != 0u) {                        /* 0x100ef382 je 0x100ef399 */
        uint64_t nbytes = (uint64_t)ebx * 2u;
        path |= NATIVE_WSTR_P_COPY;
        if (ebx < 0x80000000u && native_mapped(pt, eax, nbytes) && native_mapped(pt, esi, nbytes) &&
            !native_overlap(eax, nbytes, esi, nbytes) && !native_overlap(esi, nbytes, edi, 12u) &&
            !native_overlap(esi, nbytes, esp, 0x1cu)) {
            memcpy(NATIVE_GP(esi), NATIVE_GP(eax), (size_t)nbytes);
            eax = (uint32_t)(eax + (uint32_t)nbytes);
            edx = ebx;
            WS_FLAGS(NATIVE_WSTR_FL_SUB32, ebx, ebx, 0u);
        } else {
            path |= NATIVE_WSTR_P_SLOW;
            WS_FLAGS(NATIVE_WSTR_FL_SUB32, esi, eax, (uint32_t)(esi < eax));
            esi -= eax; /* 0x100ef384 sub esi, eax */
            do {
                uint16_t w;
                uint32_t da;
                WS_NEED(eax, 2u, 0x100ef386u); /* 0x100ef386 mov cx, word [eax] */
                w = native_wstr_rd16(eax);
                ecx = (ecx & 0xffff0000u) | w;
                eax += 2u;                     /* 0x100ef389 lea eax, [eax+2] */
                WS_FLAGS(NATIVE_WSTR_FL_INC32, edx, fl_cf, fl_cf); /* 0x100ef38c inc edx */
                ++edx;
                da = (uint32_t)(esi + eax - 2u);
                WS_NEED(da, 2u, 0x100ef38du);  /* 0x100ef38d mov word [esi+eax-2], cx */
                native_wstr_wr16(da, w);
                WS_FLAGS(NATIVE_WSTR_FL_SUB32, edx, ebx, (uint32_t)(edx < ebx)); /* 0x100ef392 cmp edx, ebx */
            } while (edx != ebx);              /* 0x100ef394 jne 0x100ef386 */
        }
        esi = native_rd32(edi + 8u); /* 0x100ef396 mov esi, [edi+8] */
    } else {
        path |= NATIVE_WSTR_P_ZERO;
    }
    ecx = native_rd32(edi);                   /* 0x100ef399 mov ecx, [edi] */
    WS_NEED(NATIVE_WSTR_TERM, 2u, 0x100ef39bu); /* 0x100ef39b mov ax, word [0x11af408c] */
    eax = (eax & 0xffff0000u) | native_wstr_rd16(NATIVE_WSTR_TERM);
    WS_NEED((uint32_t)(esi + ecx * 2u), 2u, 0x100ef3a1u); /* 0x100ef3a1 mov word [esi+ecx*2], ax */
    native_wstr_wr16((uint32_t)(esi + ecx * 2u), (uint16_t)eax);
    esi = native_rd32(esp);
    esp += 4u; /* 0x100ef3a5 pop esi */
    ebp = native_rd32(esp);
    esp += 4u; /* 0x100ef3a6 pop ebp */
    ebx = native_rd32(esp);
    esp += 4u; /* 0x100ef3a7 pop ebx */
    edi = native_rd32(esp);
    esp += 4u; /* 0x100ef3a8 pop edi */
    o->end = NATIVE_WSTR_END_RET;
    o->eip = native_rd32(esp); /* 0x100ef3a9 ret 8 */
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
#undef WS_FLAGS
#undef WS_HAND
#undef WS_NEED
}

#endif /* ROME2_NATIVE_WSTRING_ALLOC_H */
