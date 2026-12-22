/*
 * vfs_refresh.h - native C for 0x112da500 (crt_static_init_or_dtor_chain in work/binary_contracts/function_contracts_part2.tsv:20760;
 * Creative Assembly VFS mount-table refresh / rebuild, called by 0x112b3230 and 0x112cf920).
 * Start-up spends 4.329 s own time in it (docs/m5_hand_order.md Wave 2, rank 11; port/lifted_live/startup_sections.tsv:17,
 * ~50% of m_vfs.load_mods). cdecl, no stack argument (`ret`). It makes 53 calls (50 direct, 3 virtual) and uses no x87 or SSE,
 * so it follows steer_blend.h's segmented model (NATIVE_RETURNS). Fifteen of the calls go to two leaves, which the core runs
 * itself (NV_COPY, NV_EQ: their registers, flags, stores and the return address each call leaves in the dead stack):
 *   0x1011fe30  mov eax, [esp+4]; mov eax, [eax]; mov [ecx], eax; mov eax, ecx; ret 4    (sites 4 9 12 16 18 20 22 33 34 36 41)
 *   0x101206e0  mov eax, [ecx]; cmp eax, [esp+4]; sete al; ret 4                         (sites 17 19 21 23)
 * So a segment runs from the entry or the return of any of the 53 calls to the next of the other 38, the `ret`, or an
 * instruction the core hands back at, and live_native.c makes each of the 38 a linked call (live_link_call / live_link_icall).
 * The returns of the 15 stay starts: the lifted form, which goes on after a hand-back, calls the leaves.
 *
 * What the bytes show (0x112da500..0x112da9eb, 339 instructions, 1260 bytes; each line below cites the instruction it follows).
 * E = ESP at entry; S = E - 0x8c (sub esp, 0x80; push ebx; push esi; push edi). Frame + scratch pushes + return address lie
 * in [S - 0x14, S + 0x90) (0xa4 bytes). EBP is untouched; XMM0-7 and x87 are untouched.
 *   entry   0x112da500..0x112da509: sub esp, 0x80; push ebx/esi/edi; call 0x112d2910 (site 0, ret 0x112da50e).
 *   0..2    0x112da50e..0x112da521: [EAX+4] = 0; EBX = call 0x112d2910() (site 1); EAX = call 0x112c01f0() (site 2).
 *   2..8    0x112da521..0x112da5cd: EAX = [EAX+4]; if EAX > [EBX] (ja, unsigned), resize array at [EBX+8]:
 *           [S+0x24] = old = [EBX+8], [EBX] = EAX; if EAX != 0 allocs (cmovs clamps <0 to 0; shl 4) via 0x100fcc80(EAX<<4, 0)
 *           (site 3); stores new buf to [EBX+8], copies [EBX+4] 16-byte entries via 0x1011fe30 + 3 dwords (site 4 in loop);
 *           if old != 0 frees old via 0x100fcc50 (site 5). Then calls 0x112e3c60() (site 6), passes result in ECX to 0x112b5450()
 *           (site 7), zeroes [S+0x14], calls 0x112c01f0() (site 8).
 *   8       0x112da5d2..0x112da5f0: ESI = [[EAX]] (first tree node), EAX = [0x12125644] (_tls_index), ECX = EAX * 4,
 *           [S+0x28] = ESI, [S+0x1c] = ECX.
 *   loop    0x112da5f0..0x112da8be:
 *           TLS check on [0x12032a3c] > [fs:[0x2c] + ECX + 4] (jg -> cold init 0x112da8fd..0x112da938, sites 42..45:
 *           _Init_thread_header 0x11683a32, ctor 0x112a7550(0x12032a34), atexit 0x116838ea(0x11724b00), _Init_thread_footer 0x116839e8).
 *           If ESI == [0x12032a34] -> epilogue 0x112da8f3 (pop edi/esi/ebx; add esp, 0x80; ret).
 *           9..15   0x112da616..0x112da66d: copy key [ESI+0x10] to [S+0x10] (site 9: 0x1011fe30); EAX = [[[ESI+0x14]+4]+0]+0x10,
 *                   [S+0x18] = EAX; [S+0x24] = 0x112c1130(ECX=EAX+4, &[S+0x10]) (site 10); ESI = 0x112e3c60() (site 11);
 *                   copy [S+0x10] to [S+0x2c] (site 12: 0x1011fe30); 0x101028f0([S+0x2c]) (site 13); 0x10101a40() (site 14);
 *                   0x100f3040(ECX=S+0xf, EAX) (site 15).
 *           15..25  0x112da672..0x112da747: hash %= [ESI+4] (div ecx); [S+0x20] = EBX = hash; linear probe in [ESI] (8-byte
 *                   slots) from EBX to [ESI+4]-1 (sites 16..19) then from 0 to [S+0x20]-1 (sites 20..23): each slot checks
 *                   key == [S+0x10] (0x101206e0 -> match updates [slot+4] = [S+0x14] at 0x112da8e7) then key == [ESI+8]
 *                   (0x101206e0 -> empty writes key & [S+0x14] via site 41 at 0x112da8c3..0x112da8e2). If table full,
 *                   rehash 0x112dc030(2*cap+1) (site 24) and insert 0x112ddd70(&[S+0x10], &[S+0x14]) (site 25).
 *                   An iteration that finds neither key leaves nothing the next one does not set again but EBX, EDX (its
 *                   slot) and, in the second loop, ECX (ESI+8): the next one's first call writes its return address over
 *                   the one left at [S-0xc]. So at the head of each loop native_vfs_skip looks for the first slot that
 *                   holds either key, or the last slot, and the core sets those three and runs the loop's own code from
 *                   there.
 *           25..28  0x112da74c..0x112da7ad: TLS check on [0x12032b00] (jg -> cold init 0x112da93d..0x112da993, sites 46..49:
 *                   0x119e1224 vec alloc 0x124f80 via 0x100fcc80). Then 0x100ff8c0(ECX=[[S+0x18]]+8, &[S+0x38]) (site 26);
 *                   ESI = [[S+0x24]]; vcall [ESI]->+4(&[S+0x4c]) (site 27, ret 4); push_back 0x112d7dc0(ECX=0x119e1224,
 *                   &[S+0x4c]) (site 28) with [S+0x50]=ESI, [S+0x58]=EDI, [S+0x5c]=EBX (at S+0x50..0x58).
 *           28..40  0x112da7b2..0x112da8be: if byte [0x12031f14] != 0: TLS check on [0x12032940] (jg -> cold init
 *                   0x112da998..0x112da9e7, sites 50..52: zero 0x12032934..0x1203293c); [S+0x20]=[[[S+0x18]]+0x1c];
 *                   vcall [ESI]->+0x10() (site 29); EDI=[ESI+0x10], EBX=[ESI+0x14], [S+0x24]=EAX, 0x100f1bb0(&S+0x40, 0x1173b5f8)
 *                   (site 30); vcall [ESI]->+0xc() (site 31); 0x1011fdd0(&S+0x34, [S+0x18]+0x14) (site 32);
 *                   0x1011fe30(&S+0x30, &S+0x10) (site 33); 0x1011fe30(&S+0x5c, &S+0x30) (site 34);
 *                   0x100f1aa0(&S+0x64, &S+0x40) with [S+0x60]=ESI (site 35);
 *                   0x1011fe30(&S+0x80, &S+0x34) with [S+0x70]=0 (byte), [S+0x74]=EDI, [S+0x78]=EBX, [S+0x7c]=[S+0x24] (site 36);
 *                   0x112d7f50(0x12032934, &S+0x5c) with [S+0x84]=[S+0x20] (site 37);
 *                   dtors 0x100f1cc0(&S+0x64) (site 38), 0x100f1cc0(&S+0x40) (site 39).
 *                   At 0x112da8a9: 0x112ac2d0(&S+0x28) (site 40); inc [S+0x14]; ESI=[S+0x28]; ECX=[S+0x1c]; jmp 0x112da5f0.
 *
 * The core declines (0, nothing written) unless eip is the entry or one of the 53 resume addresses and the frame
 * [S - 0x14, S + 0x90) is mapped. Every other memory read/write (including fs_base+0x2c, TLS slots, .bss globals, objects,
 * vtables) is checked at the instruction that uses it; if unmapped (or ecx == 0 at `div ecx`), the core hands back at
 * that instruction (NATIVE_VFS_END_HAND) with exact registers, memory, and flags. For an operand of one of the two leaves, and
 * for a copy over its own return address, that instruction is the leaf's call, with nothing of the call done.
 */
#ifndef ROME2_NATIVE_VFS_REFRESH_H
#define ROME2_NATIVE_VFS_REFRESH_H

#include "native_guest.h"

#define NATIVE_VFS_ENTRY 0x112da500u
#define NATIVE_VFS_N_SITES 53u

static const uint32_t native_vfs_resume[NATIVE_VFS_N_SITES] = {
    0x112da50eu, /*  0: call 0x112d2910 */
    0x112da51au, /*  1: call 0x112d2910 */
    0x112da521u, /*  2: call 0x112c01f0 */
    0x112da54au, /*  3: call 0x100fcc80 */
    0x112da581u, /*  4: call 0x1011fe30 */
    0x112da5b6u, /*  5: call 0x100fcc50 */
    0x112da5beu, /*  6: call 0x112e3c60 */
    0x112da5c5u, /*  7: call 0x112b5450 */
    0x112da5d2u, /*  8: call 0x112c01f0 */
    0x112da623u, /*  9: call 0x1011fe30 */
    0x112da63fu, /* 10: call 0x112c1130 */
    0x112da648u, /* 11: call 0x112e3c60 */
    0x112da658u, /* 12: call 0x1011fe30 */
    0x112da661u, /* 13: call 0x101028f0 */
    0x112da668u, /* 14: call 0x10101a40 */
    0x112da672u, /* 15: call 0x100f3040 */
    0x112da699u, /* 16: call 0x1011fe30 */
    0x112da6a2u, /* 17: call 0x101206e0 */
    0x112da6b7u, /* 18: call 0x1011fe30 */
    0x112da6bfu, /* 19: call 0x101206e0 */
    0x112da6f4u, /* 20: call 0x1011fe30 */
    0x112da6fdu, /* 21: call 0x101206e0 */
    0x112da712u, /* 22: call 0x1011fe30 */
    0x112da71au, /* 23: call 0x101206e0 */
    0x112da73bu, /* 24: call 0x112dc030 */
    0x112da74cu, /* 25: call 0x112ddd70 */
    0x112da77du, /* 26: call 0x100ff8c0 */
    0x112da797u, /* 27: call [eax+4] (ret 4) */
    0x112da7b2u, /* 28: call 0x112d7dc0 */
    0x112da7f7u, /* 29: call [eax+0x10] */
    0x112da80fu, /* 30: call 0x100f1bb0 */
    0x112da816u, /* 31: call [edx+0xc] */
    0x112da829u, /* 32: call 0x1011fdd0 */
    0x112da837u, /* 33: call 0x1011fe30 */
    0x112da845u, /* 34: call 0x1011fe30 */
    0x112da857u, /* 35: call 0x100f1aa0 */
    0x112da87du, /* 36: call 0x1011fe30 */
    0x112da897u, /* 37: call 0x112d7f50 */
    0x112da8a0u, /* 38: call 0x100f1cc0 */
    0x112da8a9u, /* 39: call 0x100f1cc0 */
    0x112da8b2u, /* 40: call 0x112ac2d0 */
    0x112da8d8u, /* 41: call 0x1011fe30 */
    0x112da907u, /* 42: call 0x11683a32 */
    0x112da921u, /* 43: call 0x112a7550 */
    0x112da92bu, /* 44: call 0x116838ea */
    0x112da935u, /* 45: call 0x116839e8 */
    0x112da947u, /* 46: call 0x11683a32 */
    0x112da977u, /* 47: call 0x100fcc80 */
    0x112da986u, /* 48: call 0x116838ea */
    0x112da990u, /* 49: call 0x116839e8 */
    0x112da9a2u, /* 50: call 0x11683a32 */
    0x112da9dau, /* 51: call 0x116838ea */
    0x112da9e4u, /* 52: call 0x116839e8 */
};

/* Signed byte offset esp - S at each resume address (S = entry ESP - 0x8c). */
static const int32_t native_vfs_s_off[NATIVE_VFS_N_SITES] = {
    0,   0,   0,  -8,   0,  -4,   0,   0,   0,   0,
    0,   0,   0,   0,   0,   0,  -4,   0,  -4,   0,
   -4,   0,  -4,   0,   0,   0,   0,   0,   0,   0,
    0,   0,   0,   0,   0,   0,   0,   0,   0,   0,
    0,   0,  -4,   0,  -4,  -8,  -4,  -8, -12, -16,
   -4,  -4,  -8,
};

enum { NATIVE_VFS_END_CALL = 1, NATIVE_VFS_END_RET, NATIVE_VFS_END_HAND };
enum {
    NATIVE_VFS_FL_KEEP,    /* no instruction of the segment set them */
    NATIVE_VFS_FL_LOGIC8,  /* test of a byte: fl_a & 0xff */
    NATIVE_VFS_FL_LOGIC32, /* test/xor of a dword: fl_a */
    NATIVE_VFS_FL_SUB8,    /* cmp of bytes: fl_a - fl_b */
    NATIVE_VFS_FL_SUB32,   /* sub/cmp of dwords: fl_a - fl_b */
    NATIVE_VFS_FL_ADD32,   /* add of dwords: fl_a + fl_b */
    NATIVE_VFS_FL_SHL32,   /* shl of dword: fl_a << fl_b */
    NATIVE_VFS_FL_INC32    /* inc of dword (preserves CF): fl_a + 1 */
};

typedef struct native_vfs_out {
    uint32_t end;    /* NATIVE_VFS_END_* */
    uint32_t eip;    /* CALL: target; RET: return address; HAND: faulting/unmapped instruction */
    uint32_t site;   /* CALL: 0..52, never one of the 15 leaf calls */
    uint32_t direct; /* CALL: 1 direct, 0 indirect */
    uint32_t r[8];   /* EAX..EDI at the stop */
    uint32_t fl_kind, fl_a, fl_b;
} native_vfs_out;

static __inline int native_vfs_start(uint32_t eip) {
    uint32_t k;
    if (eip == NATIVE_VFS_ENTRY) {
        return 1;
    }
    for (k = 0u; k < NATIVE_VFS_N_SITES; ++k) {
        if (native_vfs_resume[k] == eip) {
            return 1;
        }
    }
    return 0;
}

/* The 15 sites whose leaf the core runs itself: no segment ends there. */
static __inline int native_vfs_leaf_site(uint32_t k) {
    return k == 4u || k == 9u || k == 12u || (k >= 16u && k <= 23u) || k == 33u || k == 34u || k == 36u || k == 41u;
}

static __inline uint32_t native_vfs_rd8(uint32_t addr) {
    return *NATIVE_GP(addr);
}

static __inline void native_vfs_wr8(uint32_t addr, uint32_t v) {
    *NATIVE_GP(addr) = (uint8_t)v;
}

/* The probe loops, at slot i <= last of the table at tbl: the first slot of [i, last) whose key is the key [S + 0x10] or the
 * table's empty key [tbl + 8], else last; a slot before that one when its page is unmapped (the loop's own code then hands back
 * there). i, no skip, when the table's header is unmapped, its slots are not dword-aligned or run past 4 GiB, or either shares a
 * byte with the frame, where the loop stores. */
static uint32_t native_vfs_skip(uint8_t *const *pt, uint32_t tbl, uint32_t S, uint32_t i, uint32_t last) {
    uint32_t slots, key, empty;
    if (i >= last || !native_mapped(pt, tbl, 12u) || native_overlap(tbl, 12u, S - 0x14u, 0xa4u)) {
        return i;
    }
    slots = native_rd32(tbl);
    empty = native_rd32(tbl + 8u);
    key = native_rd32(S + 0x10u);
    if ((slots & 3u) != 0u || (uint64_t)slots + 8ull * last + 8u > 0x100000000ull ||
        native_overlap(slots + 8u * i, 8ull * (last - i + 1ull), S - 0x14u, 0xa4u)) {
        return i;
    }
    while (i < last) {
        const uint32_t a = slots + 8u * i;
        const uint32_t *p = (const uint32_t *)NATIVE_GP(a);
        uint32_t n = (0x1000u - (a & 0xfffu) + 7u) / 8u, j; /* the slots whose key is in a's page */
        if (pt != NULL && pt[a >> 12] == NULL) {
            return i;
        }
        if (n > last - i) {
            n = last - i;
        }
        for (j = 0u; j < n; ++j) {
            if (p[2u * j] == key || p[2u * j] == empty) {
                return i + j;
            }
        }
        i += n;
    }
    return last;
}

static int native_vfs_run(uint8_t *const *pt, uint32_t fs_base, uint32_t eip, const uint32_t r[8], native_vfs_out *o) {
    uint32_t eax = r[0], ecx = r[1], edx = r[2], ebx = r[3], esp = r[4], ebp = r[5], esi = r[6], edi = r[7];
    uint32_t S, fl_kind = NATIVE_VFS_FL_KEEP, fl_a = 0u, fl_b = 0u, v, k;
#define NV_FLAGS(kind, a, b) (fl_kind = (kind), fl_a = (a), fl_b = (b))
#define NV_HAND(at)                     \
    do {                                \
        o->end = NATIVE_VFS_END_HAND;   \
        o->eip = (at);                  \
        goto stop;                      \
    } while (0)
#define NV_NEED(addr, len, at)                                \
    do {                                                      \
        if (!native_mapped(pt, (addr), (len))) NV_HAND(at);   \
    } while (0)
#define NV_NEED_FS(off, at)                                                                         \
    do {                                                                                            \
        if (fs_base > 0xffffffffu - (off) || !native_mapped(pt, fs_base + (off), 4u)) NV_HAND(at); \
    } while (0)
#define NV_CALL(k_, target, direct_)         \
    do {                                     \
        o->eip = (target);                   \
        esp -= 4u;                           \
        native_wr32(esp, native_vfs_resume[k_]); \
        o->end = NATIVE_VFS_END_CALL;        \
        o->site = (k_);                      \
        o->direct = (direct_);               \
        goto stop;                           \
    } while (0)
/* The call of 0x1011fe30 at `at` (site k_): the leaf's five instructions; it sets no flag. */
#define NV_COPY(k_, at)                                         \
    do {                                                        \
        v = native_rd32(esp);                                   \
        NV_NEED(v, 4u, at);                                     \
        NV_NEED(ecx, 4u, at);                                   \
        if (native_overlap(ecx, 4u, esp - 4u, 4u)) NV_HAND(at); \
        native_wr32(esp - 4u, native_vfs_resume[k_]);           \
        native_wr32(ecx, native_rd32(v));                       \
        eax = ecx;                                              \
        esp += 4u;                                              \
    } while (0)
/* The call of 0x101206e0 at `at` (site k_): the leaf's four instructions; the flags are its cmp's. */
#define NV_EQ(k_, at)                                 \
    do {                                              \
        NV_NEED(ecx, 4u, at);                         \
        native_wr32(esp - 4u, native_vfs_resume[k_]); \
        eax = native_rd32(ecx);                       \
        v = native_rd32(esp);                         \
        NV_FLAGS(NATIVE_VFS_FL_SUB32, eax, v);        \
        eax = (eax & ~0xffu) | (uint32_t)(eax == v);  \
        esp += 4u;                                    \
    } while (0)

    if (eip == NATIVE_VFS_ENTRY) {
        S = esp - 0x8cu;
    } else {
        for (k = 0u; k < NATIVE_VFS_N_SITES && native_vfs_resume[k] != eip; ++k) {
        }
        if (k == NATIVE_VFS_N_SITES) {
            return 0;
        }
        S = esp - (uint32_t)native_vfs_s_off[k];
    }
    if (S < 0x14u || !native_mapped(pt, S - 0x14u, 0xa4u)) {
        return 0;
    }
    memset(o, 0, sizeof *o);
    switch (eip) {
    case 0x112da50eu: goto r_0;
    case 0x112da51au: goto r_1;
    case 0x112da521u: goto r_2;
    case 0x112da54au: goto r_3;
    case 0x112da581u: goto r_4;
    case 0x112da5b6u: goto r_5;
    case 0x112da5beu: goto r_6;
    case 0x112da5c5u: goto r_7;
    case 0x112da5d2u: goto r_8;
    case 0x112da623u: goto r_9;
    case 0x112da63fu: goto r_10;
    case 0x112da648u: goto r_11;
    case 0x112da658u: goto r_12;
    case 0x112da661u: goto r_13;
    case 0x112da668u: goto r_14;
    case 0x112da672u: goto r_15;
    case 0x112da699u: goto r_16;
    case 0x112da6a2u: goto r_17;
    case 0x112da6b7u: goto r_18;
    case 0x112da6bfu: goto r_19;
    case 0x112da6f4u: goto r_20;
    case 0x112da6fdu: goto r_21;
    case 0x112da712u: goto r_22;
    case 0x112da71au: goto r_23;
    case 0x112da73bu: goto r_24;
    case 0x112da74cu: goto r_25;
    case 0x112da77du: goto r_26;
    case 0x112da797u: goto r_27;
    case 0x112da7b2u: goto r_28;
    case 0x112da7f7u: goto r_29;
    case 0x112da80fu: goto r_30;
    case 0x112da816u: goto r_31;
    case 0x112da829u: goto r_32;
    case 0x112da837u: goto r_33;
    case 0x112da845u: goto r_34;
    case 0x112da857u: goto r_35;
    case 0x112da87du: goto r_36;
    case 0x112da897u: goto r_37;
    case 0x112da8a0u: goto r_38;
    case 0x112da8a9u: goto r_39;
    case 0x112da8b2u: goto r_40;
    case 0x112da8d8u: goto r_41;
    case 0x112da907u: goto r_42;
    case 0x112da921u: goto r_43;
    case 0x112da92bu: goto r_44;
    case 0x112da935u: goto r_45;
    case 0x112da947u: goto r_46;
    case 0x112da977u: goto r_47;
    case 0x112da986u: goto r_48;
    case 0x112da990u: goto r_49;
    case 0x112da9a2u: goto r_50;
    case 0x112da9dau: goto r_51;
    case 0x112da9e4u: goto r_52;
    default: break;
    }

    /* ---- entry ---- */
    NV_FLAGS(NATIVE_VFS_FL_SUB32, esp, 0x80u); /* 0x112da500 sub esp, 0x80 */
    esp -= 0x80u;
    esp -= 4u; native_wr32(esp, r[3]); /* 0x112da506 push ebx */
    esp -= 4u; native_wr32(esp, r[6]); /* 0x112da507 push esi */
    esp -= 4u; native_wr32(esp, r[7]); /* 0x112da508 push edi */
    NV_CALL(0u, 0x112d2910u, 1u);     /* 0x112da509 call 0x112d2910 */

r_0: /* 0x112da50e */
    NV_NEED(eax + 4u, 4u, 0x112da50eu);
    native_wr32(eax + 4u, 0u);         /* 0x112da50e mov dword [eax+4], 0 */
    NV_CALL(1u, 0x112d2910u, 1u);      /* 0x112da515 call 0x112d2910 */

r_1: /* 0x112da51a */
    ebx = eax;                         /* 0x112da51a mov ebx, eax */
    NV_CALL(2u, 0x112c01f0u, 1u);      /* 0x112da51c call 0x112c01f0 */

r_2: /* 0x112da521 */
    NV_NEED(eax + 4u, 4u, 0x112da521u);
    eax = native_rd32(eax + 4u);       /* 0x112da521 mov eax, [eax+4] */
    NV_NEED(ebx, 4u, 0x112da524u);
    v = native_rd32(ebx);              /* 0x112da524 cmp eax, [ebx] */
    NV_FLAGS(NATIVE_VFS_FL_SUB32, eax, v);
    if (eax <= v) goto l_5b9;          /* 0x112da526 jbe 0x112da5b9 */
    NV_NEED(ebx + 8u, 4u, 0x112da52cu);
    esi = native_rd32(ebx + 8u);       /* 0x112da52c mov esi, [ebx+8] */
    native_wr32(esp + 0x24u, esi);     /* 0x112da52f mov [esp+0x24], esi */
    native_wr32(ebx, eax);             /* 0x112da533 mov [ebx], eax */
    NV_FLAGS(NATIVE_VFS_FL_LOGIC32, eax, 0u); /* 0x112da535 test eax, eax */
    if (eax == 0u) goto l_54f;         /* 0x112da537 je 0x112da54f */
    ecx = 0u;                          /* 0x112da539 xor ecx, ecx */
    NV_FLAGS(NATIVE_VFS_FL_LOGIC32, eax, 0u); /* 0x112da53b test eax, eax */
    esp -= 4u; native_wr32(esp, ecx);  /* 0x112da53d push ecx */
    if ((int32_t)eax < 0) eax = ecx;   /* 0x112da53e cmovs eax, ecx */
    NV_FLAGS(NATIVE_VFS_FL_SHL32, eax, 4u); /* 0x112da541 shl eax, 4 */
    eax <<= 4;
    esp -= 4u; native_wr32(esp, eax);  /* 0x112da544 push eax */
    NV_CALL(3u, 0x100fcc80u, 1u);      /* 0x112da545 call 0x100fcc80 */

r_3: /* 0x112da54a */
    NV_FLAGS(NATIVE_VFS_FL_ADD32, esp, 8u); /* 0x112da54a add esp, 8 */
    esp += 8u;
    goto l_551;                        /* 0x112da54d jmp 0x112da551 */

l_54f: /* 0x112da54f */
    eax = 0u;                          /* 0x112da54f xor eax, eax */
    NV_FLAGS(NATIVE_VFS_FL_LOGIC32, 0u, 0u);

l_551: /* 0x112da551 */
    NV_NEED(ebx + 4u, 4u, 0x112da551u);
    v = native_rd32(ebx + 4u);         /* 0x112da551 cmp dword [ebx+4], 0 */
    NV_FLAGS(NATIVE_VFS_FL_SUB32, v, 0u);
    NV_NEED(ebx + 8u, 4u, 0x112da555u);
    native_wr32(ebx + 8u, eax);        /* 0x112da555 mov [ebx+8], eax */
    native_wr32(esp + 0x1cu, 0u);      /* 0x112da558 mov dword [esp+0x1c], 0 */
    if (v == 0u) goto l_5ac;           /* 0x112da560 jbe 0x112da5ac */
    eax = 0xfffffff8u;                 /* 0x112da562 mov eax, 0xfffffff8 */
    edi = esi + 8u;                    /* 0x112da567 lea edi, [esi+8] */
    NV_FLAGS(NATIVE_VFS_FL_SUB32, eax, esi); /* 0x112da56a sub eax, esi */
    eax -= esi;
    native_wr32(esp + 0x28u, eax);     /* 0x112da56c mov [esp+0x28], eax */

l_570: /* 0x112da570 */
    esi = eax + edi;                   /* 0x112da570 lea esi, [eax+edi] */
    NV_NEED(ebx + 8u, 4u, 0x112da573u);
    v = native_rd32(ebx + 8u);         /* 0x112da573 add esi, [ebx+8] */
    NV_FLAGS(NATIVE_VFS_FL_ADD32, esi, v);
    esi += v;
    eax = edi - 8u;                    /* 0x112da576 lea eax, [edi-8] */
    esp -= 4u; native_wr32(esp, eax);  /* 0x112da579 push eax */
    ecx = esi;                         /* 0x112da57a mov ecx, esi */
    NV_COPY(4u, 0x112da57cu);          /* 0x112da57c call 0x1011fe30 */

r_4: /* 0x112da581 */
    NV_NEED(edi - 4u, 4u, 0x112da581u);
    eax = native_rd32(edi - 4u);       /* 0x112da581 mov eax, [edi-4] */
    edi += 0x10u;                      /* 0x112da584 lea edi, [edi+0x10] */
    NV_NEED(esi + 4u, 4u, 0x112da587u);
    native_wr32(esi + 4u, eax);        /* 0x112da587 mov [esi+4], eax */
    NV_NEED(edi - 0x10u, 4u, 0x112da58au);
    eax = native_rd32(edi - 0x10u);    /* 0x112da58a mov eax, [edi-0x10] */
    NV_NEED(esi + 8u, 4u, 0x112da58du);
    native_wr32(esi + 8u, eax);        /* 0x112da58d mov [esi+8], eax */
    NV_NEED(edi - 0xcu, 4u, 0x112da590u);
    eax = native_rd32(edi - 0xcu);     /* 0x112da590 mov eax, [edi-0xc] */
    NV_NEED(esi + 0xcu, 4u, 0x112da593u);
    native_wr32(esi + 0xcu, eax);      /* 0x112da593 mov [esi+0xc], eax */
    eax = native_rd32(esp + 0x1cu);    /* 0x112da596 mov eax, [esp+0x1c] */
    NV_FLAGS(NATIVE_VFS_FL_INC32, eax, 0u); /* 0x112da59a inc eax */
    ++eax;
    NV_NEED(ebx + 4u, 4u, 0x112da59bu);
    v = native_rd32(ebx + 4u);         /* 0x112da59b cmp eax, [ebx+4] */
    NV_FLAGS(NATIVE_VFS_FL_SUB32, eax, v);
    native_wr32(esp + 0x1cu, eax);     /* 0x112da59e mov [esp+0x1c], eax */
    eax = native_rd32(esp + 0x28u);    /* 0x112da5a2 mov eax, [esp+0x28] */
    if (native_rd32(esp + 0x1cu) < v) goto l_570; /* 0x112da5a6 jb 0x112da570 */
    esi = native_rd32(esp + 0x24u);    /* 0x112da5a8 mov esi, [esp+0x24] */

l_5ac: /* 0x112da5ac */
    NV_FLAGS(NATIVE_VFS_FL_LOGIC32, esi, 0u); /* 0x112da5ac test esi, esi */
    if (esi == 0u) goto l_5b9;         /* 0x112da5ae je 0x112da5b9 */
    esp -= 4u; native_wr32(esp, esi);  /* 0x112da5b0 push esi */
    NV_CALL(5u, 0x100fcc50u, 1u);      /* 0x112da5b1 call 0x100fcc50 */

r_5: /* 0x112da5b6 */
    NV_FLAGS(NATIVE_VFS_FL_ADD32, esp, 4u); /* 0x112da5b6 add esp, 4 */
    esp += 4u;

l_5b9: /* 0x112da5b9 */
    NV_CALL(6u, 0x112e3c60u, 1u);      /* 0x112da5b9 call 0x112e3c60 */

r_6: /* 0x112da5be */
    ecx = eax;                         /* 0x112da5be mov ecx, eax */
    NV_CALL(7u, 0x112b5450u, 1u);      /* 0x112da5c0 call 0x112b5450 */

r_7: /* 0x112da5c5 */
    native_wr32(esp + 0x14u, 0u);      /* 0x112da5c5 mov dword [esp+0x14], 0 */
    NV_CALL(8u, 0x112c01f0u, 1u);      /* 0x112da5cd call 0x112c01f0 */

r_8: /* 0x112da5d2 */
    NV_NEED(eax, 4u, 0x112da5d2u);
    esi = native_rd32(eax);            /* 0x112da5d2 mov esi, [eax] */
    NV_NEED(0x12125644u, 4u, 0x112da5d4u);
    eax = native_rd32(0x12125644u);    /* 0x112da5d4 mov eax, [0x12125644] */
    NV_NEED(esi, 4u, 0x112da5d9u);
    esi = native_rd32(esi);            /* 0x112da5d9 mov esi, [esi] */
    ecx = eax * 4u;                    /* 0x112da5db lea ecx, [eax*4] */
    native_wr32(esp + 0x28u, esi);     /* 0x112da5e2 mov [esp+0x28], esi */
    native_wr32(esp + 0x1cu, ecx);     /* 0x112da5e6 mov [esp+0x1c], ecx */

l_5f0: /* 0x112da5f0 */
    NV_NEED_FS(0x2cu, 0x112da5f0u);
    eax = native_rd32(fs_base + 0x2cu); /* 0x112da5f0 mov eax, fs:[0x2c] */
    NV_NEED(ecx + eax, 4u, 0x112da5f6u);
    ecx = native_rd32(ecx + eax);      /* 0x112da5f6 mov ecx, [ecx+eax] */
    NV_NEED(0x12032a3cu, 4u, 0x112da5f9u);
    eax = native_rd32(0x12032a3cu);    /* 0x112da5f9 mov eax, [0x12032a3c] */
    NV_NEED(ecx + 4u, 4u, 0x112da5feu);
    v = native_rd32(ecx + 4u);         /* 0x112da5fe cmp eax, [ecx+4] */
    NV_FLAGS(NATIVE_VFS_FL_SUB32, eax, v);
    if ((int32_t)eax > (int32_t)v) goto l_8fd; /* 0x112da604 jg 0x112da8fd */

l_60a: /* 0x112da60a */
    NV_NEED(0x12032a34u, 4u, 0x112da60au);
    v = native_rd32(0x12032a34u);      /* 0x112da60a cmp esi, [0x12032a34] */
    NV_FLAGS(NATIVE_VFS_FL_SUB32, esi, v);
    if (esi == v) {                    /* 0x112da610 je 0x112da8f3 */
        edi = native_rd32(esp); esp += 4u; /* 0x112da8f3 pop edi */
        esi = native_rd32(esp); esp += 4u; /* 0x112da8f4 pop esi */
        ebx = native_rd32(esp); esp += 4u; /* 0x112da8f5 pop ebx */
        NV_FLAGS(NATIVE_VFS_FL_ADD32, esp, 0x80u); /* 0x112da8f6 add esp, 0x80 */
        esp += 0x80u;
        o->end = NATIVE_VFS_END_RET;   /* 0x112da8fc ret */
        o->eip = native_rd32(esp);
        esp += 4u;
        goto stop;
    }
    eax = esi + 0x10u;                 /* 0x112da616 lea eax, [esi+0x10] */
    esp -= 4u; native_wr32(esp, eax);  /* 0x112da619 push eax */
    ecx = esp + 0x14u;                 /* 0x112da61a lea ecx, [esp+0x14] */
    NV_COPY(9u, 0x112da61eu);          /* 0x112da61e call 0x1011fe30 */

r_9: /* 0x112da623 */
    NV_NEED(esi + 0x14u, 4u, 0x112da623u);
    eax = native_rd32(esi + 0x14u);    /* 0x112da623 mov eax, [esi+0x14] */
    NV_NEED(eax + 4u, 4u, 0x112da626u);
    eax = native_rd32(eax + 4u);       /* 0x112da626 mov eax, [eax+4] */
    NV_NEED(eax, 4u, 0x112da629u);
    eax = native_rd32(eax);            /* 0x112da629 mov eax, [eax] */
    NV_NEED(eax + 0x10u, 4u, 0x112da62bu);
    eax = native_rd32(eax + 0x10u);    /* 0x112da62b mov eax, [eax+0x10] */
    native_wr32(esp + 0x18u, eax);     /* 0x112da62e mov [esp+0x18], eax */
    ecx = eax + 4u;                    /* 0x112da632 lea ecx, [eax+4] */
    eax = esp + 0x10u;                 /* 0x112da635 lea eax, [esp+0x10] */
    esp -= 4u; native_wr32(esp, eax);  /* 0x112da639 push eax */
    NV_CALL(10u, 0x112c1130u, 1u);     /* 0x112da63a call 0x112c1130 */

r_10: /* 0x112da63f */
    native_wr32(esp + 0x24u, eax);     /* 0x112da63f mov [esp+0x24], eax */
    NV_CALL(11u, 0x112e3c60u, 1u);     /* 0x112da643 call 0x112e3c60 */

r_11: /* 0x112da648 */
    esi = eax;                         /* 0x112da648 mov esi, eax */
    ecx = esp + 0x2cu;                 /* 0x112da64a lea ecx, [esp+0x2c] */
    eax = esp + 0x10u;                 /* 0x112da64e lea eax, [esp+0x10] */
    esp -= 4u; native_wr32(esp, eax);  /* 0x112da652 push eax */
    NV_COPY(12u, 0x112da653u);         /* 0x112da653 call 0x1011fe30 */

r_12: /* 0x112da658 */
    ecx = esp + 0x2cu;                 /* 0x112da658 lea ecx, [esp+0x2c] */
    NV_CALL(13u, 0x101028f0u, 1u);     /* 0x112da65c call 0x101028f0 */

r_13: /* 0x112da661 */
    ecx = eax;                         /* 0x112da661 mov ecx, eax */
    NV_CALL(14u, 0x10101a40u, 1u);     /* 0x112da663 call 0x10101a40 */

r_14: /* 0x112da668 */
    esp -= 4u; native_wr32(esp, eax);  /* 0x112da668 push eax */
    ecx = esp + 0x13u;                 /* 0x112da669 lea ecx, [esp+0x13] */
    NV_CALL(15u, 0x100f3040u, 1u);     /* 0x112da66d call 0x100f3040 */

r_15: /* 0x112da672 */
    NV_NEED(esi + 4u, 4u, 0x112da672u);
    ecx = native_rd32(esi + 4u);       /* 0x112da672 mov ecx, [esi+4] */
    edx = 0u;                          /* 0x112da675 xor edx, edx */
    NV_FLAGS(NATIVE_VFS_FL_LOGIC32, 0u, 0u);
    if (ecx == 0u) NV_HAND(0x112da677u); /* 0x112da677 div ecx */
    edx = eax % ecx;
    eax = edx;                         /* 0x112da679 mov eax, edx */
    native_wr32(esp + 0x20u, eax);     /* 0x112da67b mov [esp+0x20], eax */
    ebx = eax;                         /* 0x112da67f mov ebx, eax */
    NV_FLAGS(NATIVE_VFS_FL_SUB32, eax, ecx); /* 0x112da681 cmp eax, ecx */
    if (eax >= ecx) goto l_6d3;        /* 0x112da683 jae 0x112da6d3 */

l_685: /* 0x112da685; ecx = [esi+4] > ebx */
    k = native_vfs_skip(pt, esi, S, ebx, ecx - 1u);
    if (k != ebx) {
        ebx = k;
        edx = native_rd32(esi) + 8u * (k - 1u);
    }
    NV_NEED(esi, 4u, 0x112da685u);
    eax = native_rd32(esi);            /* 0x112da685 mov eax, [esi] */
    edi = ebx * 8u;                    /* 0x112da687 lea edi, [ebx*8] */
    esp -= 4u; native_wr32(esp, ecx);  /* 0x112da68e push ecx */
    NV_FLAGS(NATIVE_VFS_FL_ADD32, eax, edi); /* 0x112da68f add eax, edi */
    eax += edi;
    ecx = esp;                         /* 0x112da691 mov ecx, esp */
    esp -= 4u; native_wr32(esp, eax);  /* 0x112da693 push eax */
    NV_COPY(16u, 0x112da694u);         /* 0x112da694 call 0x1011fe30 */

r_16: /* 0x112da699 */
    ecx = esp + 0x14u;                 /* 0x112da699 lea ecx, [esp+0x14] */
    NV_EQ(17u, 0x112da69du);           /* 0x112da69d call 0x101206e0 */

r_17: /* 0x112da6a2 */
    NV_NEED(esi, 4u, 0x112da6a2u);
    edx = native_rd32(esi);            /* 0x112da6a2 mov edx, [esi] */
    NV_FLAGS(NATIVE_VFS_FL_ADD32, edx, edi); /* 0x112da6a4 add edx, edi */
    edx += edi;
    NV_FLAGS(NATIVE_VFS_FL_LOGIC8, eax & 0xffu, 0u); /* 0x112da6a6 test al, al */
    if ((eax & 0xffu) != 0u) goto l_8e7; /* 0x112da6a8 jne 0x112da8e7 */
    esp -= 4u; native_wr32(esp, ecx);  /* 0x112da6ae push ecx */
    ecx = esp;                         /* 0x112da6af mov ecx, esp */
    esp -= 4u; native_wr32(esp, edx);  /* 0x112da6b1 push edx */
    NV_COPY(18u, 0x112da6b2u);         /* 0x112da6b2 call 0x1011fe30 */

r_18: /* 0x112da6b7 */
    ecx = esi + 8u;                    /* 0x112da6b7 lea ecx, [esi+8] */
    NV_EQ(19u, 0x112da6bau);           /* 0x112da6ba call 0x101206e0 */

r_19: /* 0x112da6bf */
    NV_FLAGS(NATIVE_VFS_FL_LOGIC8, eax & 0xffu, 0u); /* 0x112da6bf test al, al */
    if ((eax & 0xffu) != 0u) goto l_8c3; /* 0x112da6c1 jne 0x112da8c3 */
    NV_NEED(esi + 4u, 4u, 0x112da6c7u);
    ecx = native_rd32(esi + 4u);       /* 0x112da6c7 mov ecx, [esi+4] */
    NV_FLAGS(NATIVE_VFS_FL_INC32, ebx, 0u); /* 0x112da6ca inc ebx */
    ++ebx;
    NV_FLAGS(NATIVE_VFS_FL_SUB32, ebx, ecx); /* 0x112da6cb cmp ebx, ecx */
    if (ebx < ecx) goto l_685;         /* 0x112da6cd jb 0x112da685 */
    eax = native_rd32(esp + 0x20u);    /* 0x112da6cf mov eax, [esp+0x20] */

l_6d3: /* 0x112da6d3 */
    ebx = 0u;                          /* 0x112da6d3 xor ebx, ebx */
    NV_FLAGS(NATIVE_VFS_FL_LOGIC32, eax, 0u); /* 0x112da6d5 test eax, eax */
    if (eax == 0u) goto l_72c;         /* 0x112da6d7 je 0x112da72c */

l_6e0: /* 0x112da6e0; [esp+0x20] > ebx */
    k = native_vfs_skip(pt, esi, S, ebx, native_rd32(esp + 0x20u) - 1u);
    if (k != ebx) {
        ebx = k;
        ecx = esi + 8u;
        edx = native_rd32(esi) + 8u * (k - 1u);
    }
    NV_NEED(esi, 4u, 0x112da6e0u);
    eax = native_rd32(esi);            /* 0x112da6e0 mov eax, [esi] */
    edi = ebx * 8u;                    /* 0x112da6e2 lea edi, [ebx*8] */
    esp -= 4u; native_wr32(esp, ecx);  /* 0x112da6e9 push ecx */
    NV_FLAGS(NATIVE_VFS_FL_ADD32, eax, edi); /* 0x112da6ea add eax, edi */
    eax += edi;
    ecx = esp;                         /* 0x112da6ec mov ecx, esp */
    esp -= 4u; native_wr32(esp, eax);  /* 0x112da6ee push eax */
    NV_COPY(20u, 0x112da6efu);         /* 0x112da6ef call 0x1011fe30 */

r_20: /* 0x112da6f4 */
    ecx = esp + 0x14u;                 /* 0x112da6f4 lea ecx, [esp+0x14] */
    NV_EQ(21u, 0x112da6f8u);           /* 0x112da6f8 call 0x101206e0 */

r_21: /* 0x112da6fd */
    NV_NEED(esi, 4u, 0x112da6fdu);
    edx = native_rd32(esi);            /* 0x112da6fd mov edx, [esi] */
    NV_FLAGS(NATIVE_VFS_FL_ADD32, edx, edi); /* 0x112da6ff add edx, edi */
    edx += edi;
    NV_FLAGS(NATIVE_VFS_FL_LOGIC8, eax & 0xffu, 0u); /* 0x112da701 test al, al */
    if ((eax & 0xffu) != 0u) goto l_8e7; /* 0x112da703 jne 0x112da8e7 */
    esp -= 4u; native_wr32(esp, ecx);  /* 0x112da709 push ecx */
    ecx = esp;                         /* 0x112da70a mov ecx, esp */
    esp -= 4u; native_wr32(esp, edx);  /* 0x112da70c push edx */
    NV_COPY(22u, 0x112da70du);         /* 0x112da70d call 0x1011fe30 */

r_22: /* 0x112da712 */
    ecx = esi + 8u;                    /* 0x112da712 lea ecx, [esi+8] */
    NV_EQ(23u, 0x112da715u);           /* 0x112da715 call 0x101206e0 */

r_23: /* 0x112da71a */
    NV_FLAGS(NATIVE_VFS_FL_LOGIC8, eax & 0xffu, 0u); /* 0x112da71a test al, al */
    if ((eax & 0xffu) != 0u) goto l_8c3; /* 0x112da71c jne 0x112da8c3 */
    NV_FLAGS(NATIVE_VFS_FL_INC32, ebx, 0u); /* 0x112da722 inc ebx */
    ++ebx;
    v = native_rd32(esp + 0x20u);      /* 0x112da723 cmp ebx, [esp+0x20] */
    NV_FLAGS(NATIVE_VFS_FL_SUB32, ebx, v);
    if (ebx < v) goto l_6e0;           /* 0x112da727 jb 0x112da6e0 */
    NV_NEED(esi + 4u, 4u, 0x112da729u);
    ecx = native_rd32(esi + 4u);       /* 0x112da729 mov ecx, [esi+4] */

l_72c: /* 0x112da72c */
    eax = ecx * 2u + 1u;               /* 0x112da72c lea eax, [ecx*2+1] */
    ecx = esi;                         /* 0x112da733 mov ecx, esi */
    esp -= 4u; native_wr32(esp, eax);  /* 0x112da735 push eax */
    NV_CALL(24u, 0x112dc030u, 1u);     /* 0x112da736 call 0x112dc030 */

r_24: /* 0x112da73b */
    eax = esp + 0x14u;                 /* 0x112da73b lea eax, [esp+0x14] */
    ecx = esi;                         /* 0x112da73f mov ecx, esi */
    esp -= 4u; native_wr32(esp, eax);  /* 0x112da741 push eax */
    eax = esp + 0x14u;                 /* 0x112da742 lea eax, [esp+0x14] */
    esp -= 4u; native_wr32(esp, eax);  /* 0x112da746 push eax */
    NV_CALL(25u, 0x112ddd70u, 1u);     /* 0x112da747 call 0x112ddd70 */

r_25: /* 0x112da74c */
    NV_NEED_FS(0x2cu, 0x112da74cu);
    eax = native_rd32(fs_base + 0x2cu); /* 0x112da74c mov eax, fs:[0x2c] */
    ecx = native_rd32(esp + 0x1cu);    /* 0x112da752 mov ecx, [esp+0x1c] */
    NV_NEED(ecx + eax, 4u, 0x112da756u);
    ecx = native_rd32(ecx + eax);      /* 0x112da756 mov ecx, [ecx+eax] */
    NV_NEED(0x12032b00u, 4u, 0x112da759u);
    eax = native_rd32(0x12032b00u);    /* 0x112da759 mov eax, [0x12032b00] */
    NV_NEED(ecx + 4u, 4u, 0x112da75eu);
    v = native_rd32(ecx + 4u);         /* 0x112da75e cmp eax, [ecx+4] */
    NV_FLAGS(NATIVE_VFS_FL_SUB32, eax, v);
    if ((int32_t)eax > (int32_t)v) goto l_93d; /* 0x112da764 jg 0x112da93d */

l_76a: /* 0x112da76a */
    eax = native_rd32(esp + 0x18u);    /* 0x112da76a mov eax, [esp+0x18] */
    NV_NEED(eax, 4u, 0x112da76eu);
    ecx = native_rd32(eax);            /* 0x112da76e mov ecx, [eax] */
    eax = esp + 0x38u;                 /* 0x112da770 lea eax, [esp+0x38] */
    esp -= 4u; native_wr32(esp, eax);  /* 0x112da774 push eax */
    ecx += 8u;                         /* 0x112da775 lea ecx, [ecx+8] */
    NV_CALL(26u, 0x100ff8c0u, 1u);     /* 0x112da778 call 0x100ff8c0 */

r_26: /* 0x112da77d */
    esi = native_rd32(esp + 0x24u);    /* 0x112da77d mov esi, [esp+0x24] */
    ecx = esp + 0x4cu;                 /* 0x112da781 lea ecx, [esp+0x4c] */
    edi = native_rd32(esp + 0x38u);    /* 0x112da785 mov edi, [esp+0x38] */
    ebx = native_rd32(esp + 0x3cu);    /* 0x112da789 mov ebx, [esp+0x3c] */
    esp -= 4u; native_wr32(esp, ecx);  /* 0x112da78d push ecx */
    NV_NEED(esi, 4u, 0x112da78eu);
    esi = native_rd32(esi);            /* 0x112da78e mov esi, [esi] */
    ecx = esi;                         /* 0x112da790 mov ecx, esi */
    NV_NEED(esi, 4u, 0x112da792u);
    eax = native_rd32(esi);            /* 0x112da792 mov eax, [esi] */
    NV_NEED(eax + 4u, 4u, 0x112da794u);
    NV_CALL(27u, native_rd32(eax + 4u), 0u); /* 0x112da794 call [eax+4] */

r_27: /* 0x112da797 */
    eax = esp + 0x4cu;                 /* 0x112da797 lea eax, [esp+0x4c] */
    native_wr32(esp + 0x50u, esi);     /* 0x112da79b mov [esp+0x50], esi */
    esp -= 4u; native_wr32(esp, eax);  /* 0x112da79f push eax */
    ecx = 0x119e1224u;                 /* 0x112da7a0 mov ecx, 0x119e1224 */
    native_wr32(esp + 0x58u, edi);     /* 0x112da7a5 mov [esp+0x58], edi */
    native_wr32(esp + 0x5cu, ebx);     /* 0x112da7a9 mov [esp+0x5c], ebx */
    NV_CALL(28u, 0x112d7dc0u, 1u);     /* 0x112da7ad call 0x112d7dc0 */

r_28: /* 0x112da7b2 */
    NV_NEED(0x12031f14u, 1u, 0x112da7b2u);
    v = native_vfs_rd8(0x12031f14u);   /* 0x112da7b2 cmp byte [0x12031f14], 0 */
    NV_FLAGS(NATIVE_VFS_FL_SUB8, v, 0u);
    if (v == 0u) goto l_8a9;           /* 0x112da7b9 je 0x112da8a9 */
    eax = native_rd32(esp + 0x24u);    /* 0x112da7bf mov eax, [esp+0x24] */
    ecx = native_rd32(esp + 0x1cu);    /* 0x112da7c3 mov ecx, [esp+0x1c] */
    NV_NEED(eax, 4u, 0x112da7c7u);
    esi = native_rd32(eax);            /* 0x112da7c7 mov esi, [eax] */
    NV_NEED_FS(0x2cu, 0x112da7c9u);
    eax = native_rd32(fs_base + 0x2cu); /* 0x112da7c9 mov eax, fs:[0x2c] */
    NV_NEED(ecx + eax, 4u, 0x112da7cfu);
    ecx = native_rd32(ecx + eax);      /* 0x112da7cf mov ecx, [ecx+eax] */
    NV_NEED(0x12032940u, 4u, 0x112da7d2u);
    eax = native_rd32(0x12032940u);    /* 0x112da7d2 mov eax, [0x12032940] */
    NV_NEED(ecx + 4u, 4u, 0x112da7d7u);
    v = native_rd32(ecx + 4u);         /* 0x112da7d7 cmp eax, [ecx+4] */
    NV_FLAGS(NATIVE_VFS_FL_SUB32, eax, v);
    if ((int32_t)eax > (int32_t)v) goto l_998; /* 0x112da7dd jg 0x112da998 */

l_7e3: /* 0x112da7e3 */
    eax = native_rd32(esp + 0x18u);    /* 0x112da7e3 mov eax, [esp+0x18] */
    ecx = esi;                         /* 0x112da7e7 mov ecx, esi */
    NV_NEED(eax, 4u, 0x112da7e9u);
    eax = native_rd32(eax);            /* 0x112da7e9 mov eax, [eax] */
    NV_NEED(eax + 0x1cu, 4u, 0x112da7ebu);
    eax = native_rd32(eax + 0x1cu);    /* 0x112da7eb mov eax, [eax+0x1c] */
    native_wr32(esp + 0x20u, eax);     /* 0x112da7ee mov [esp+0x20], eax */
    NV_NEED(esi, 4u, 0x112da7f2u);
    eax = native_rd32(esi);            /* 0x112da7f2 mov eax, [esi] */
    NV_NEED(eax + 0x10u, 4u, 0x112da7f4u);
    NV_CALL(29u, native_rd32(eax + 0x10u), 0u); /* 0x112da7f4 call [eax+0x10] */

r_29: /* 0x112da7f7 */
    NV_NEED(esi + 0x10u, 4u, 0x112da7f7u);
    edi = native_rd32(esi + 0x10u);    /* 0x112da7f7 mov edi, [esi+0x10] */
    ecx = esp + 0x40u;                 /* 0x112da7fa lea ecx, [esp+0x40] */
    NV_NEED(esi + 0x14u, 4u, 0x112da7feu);
    ebx = native_rd32(esi + 0x14u);    /* 0x112da7fe mov ebx, [esi+0x14] */
    esp -= 4u; native_wr32(esp, 0x1173b5f8u); /* 0x112da801 push 0x1173b5f8 */
    native_wr32(esp + 0x28u, eax);     /* 0x112da806 mov [esp+0x28], eax */
    NV_CALL(30u, 0x100f1bb0u, 1u);     /* 0x112da80a call 0x100f1bb0 */

r_30: /* 0x112da80f */
    NV_NEED(esi, 4u, 0x112da80fu);
    edx = native_rd32(esi);            /* 0x112da80f mov edx, [esi] */
    ecx = esi;                         /* 0x112da811 mov ecx, esi */
    NV_NEED(edx + 0xcu, 4u, 0x112da813u);
    NV_CALL(31u, native_rd32(edx + 0xcu), 0u); /* 0x112da813 call [edx+0xc] */

r_31: /* 0x112da816 */
    ecx = native_rd32(esp + 0x18u);    /* 0x112da816 mov ecx, [esp+0x18] */
    esi = eax;                         /* 0x112da81a mov esi, eax */
    NV_FLAGS(NATIVE_VFS_FL_ADD32, ecx, 0x14u); /* 0x112da81c add ecx, 0x14 */
    ecx += 0x14u;
    esp -= 4u; native_wr32(esp, ecx);  /* 0x112da81f push ecx */
    ecx = esp + 0x38u;                 /* 0x112da820 lea ecx, [esp+0x38] */
    NV_CALL(32u, 0x1011fdd0u, 1u);     /* 0x112da824 call 0x1011fdd0 */

r_32: /* 0x112da829 */
    eax = esp + 0x10u;                 /* 0x112da829 lea eax, [esp+0x10] */
    esp -= 4u; native_wr32(esp, eax);  /* 0x112da82d push eax */
    ecx = esp + 0x34u;                 /* 0x112da82e lea ecx, [esp+0x34] */
    NV_COPY(33u, 0x112da832u);         /* 0x112da832 call 0x1011fe30 */

r_33: /* 0x112da837 */
    eax = esp + 0x30u;                 /* 0x112da837 lea eax, [esp+0x30] */
    esp -= 4u; native_wr32(esp, eax);  /* 0x112da83b push eax */
    ecx = esp + 0x60u;                 /* 0x112da83c lea ecx, [esp+0x60] */
    NV_COPY(34u, 0x112da840u);         /* 0x112da840 call 0x1011fe30 */

r_34: /* 0x112da845 */
    eax = esp + 0x40u;                 /* 0x112da845 lea eax, [esp+0x40] */
    native_wr32(esp + 0x60u, esi);     /* 0x112da849 mov [esp+0x60], esi */
    esp -= 4u; native_wr32(esp, eax);  /* 0x112da84d push eax */
    ecx = esp + 0x68u;                 /* 0x112da84e lea ecx, [esp+0x68] */
    NV_CALL(35u, 0x100f1aa0u, 1u);     /* 0x112da852 call 0x100f1aa0 */

r_35: /* 0x112da857 */
    eax = native_rd32(esp + 0x24u);    /* 0x112da857 mov eax, [esp+0x24] */
    ecx = esp + 0x80u;                 /* 0x112da85b lea ecx, [esp+0x80] */
    native_wr32(esp + 0x7cu, eax);     /* 0x112da862 mov [esp+0x7c], eax */
    eax = esp + 0x34u;                 /* 0x112da866 lea eax, [esp+0x34] */
    esp -= 4u; native_wr32(esp, eax);  /* 0x112da86a push eax */
    native_vfs_wr8(esp + 0x74u, 0u);   /* 0x112da86b mov byte [esp+0x74], 0 */
    native_wr32(esp + 0x78u, edi);     /* 0x112da870 mov [esp+0x78], edi */
    native_wr32(esp + 0x7cu, ebx);     /* 0x112da874 mov [esp+0x7c], ebx */
    NV_COPY(36u, 0x112da878u);         /* 0x112da878 call 0x1011fe30 */

r_36: /* 0x112da87d */
    eax = native_rd32(esp + 0x20u);    /* 0x112da87d mov eax, [esp+0x20] */
    ecx = 0x12032934u;                 /* 0x112da881 mov ecx, 0x12032934 */
    native_wr32(esp + 0x84u, eax);     /* 0x112da886 mov [esp+0x84], eax */
    eax = esp + 0x5cu;                 /* 0x112da88d lea eax, [esp+0x5c] */
    esp -= 4u; native_wr32(esp, eax);  /* 0x112da891 push eax */
    NV_CALL(37u, 0x112d7f50u, 1u);     /* 0x112da892 call 0x112d7f50 */

r_37: /* 0x112da897 */
    ecx = esp + 0x64u;                 /* 0x112da897 lea ecx, [esp+0x64] */
    NV_CALL(38u, 0x100f1cc0u, 1u);     /* 0x112da89b call 0x100f1cc0 */

r_38: /* 0x112da8a0 */
    ecx = esp + 0x40u;                 /* 0x112da8a0 lea ecx, [esp+0x40] */
    NV_CALL(39u, 0x100f1cc0u, 1u);     /* 0x112da8a4 call 0x100f1cc0 */

r_39: /* 0x112da8a9 */
l_8a9: /* 0x112da8a9 */
    ecx = esp + 0x28u;                 /* 0x112da8a9 lea ecx, [esp+0x28] */
    NV_CALL(40u, 0x112ac2d0u, 1u);     /* 0x112da8ad call 0x112ac2d0 */

r_40: /* 0x112da8b2 */
    v = native_rd32(esp + 0x14u);      /* 0x112da8b2 inc dword [esp+0x14] */
    NV_FLAGS(NATIVE_VFS_FL_INC32, v, 0u);
    native_wr32(esp + 0x14u, v + 1u);
    esi = native_rd32(esp + 0x28u);    /* 0x112da8b6 mov esi, [esp+0x28] */
    ecx = native_rd32(esp + 0x1cu);    /* 0x112da8ba mov ecx, [esp+0x1c] */
    goto l_5f0;                        /* 0x112da8be jmp 0x112da5f0 */

l_8c3: /* 0x112da8c3 */
    NV_NEED(esi, 4u, 0x112da8c3u);
    ecx = native_rd32(esi);            /* 0x112da8c3 mov ecx, [esi] */
    eax = esp + 0x10u;                 /* 0x112da8c5 lea eax, [esp+0x10] */
    edi = ebx * 8u;                    /* 0x112da8c9 lea edi, [ebx*8] */
    esp -= 4u; native_wr32(esp, eax);  /* 0x112da8d0 push eax */
    NV_FLAGS(NATIVE_VFS_FL_ADD32, ecx, edi); /* 0x112da8d1 add ecx, edi */
    ecx += edi;
    NV_COPY(41u, 0x112da8d3u);         /* 0x112da8d3 call 0x1011fe30 */

r_41: /* 0x112da8d8 */
    NV_NEED(esi, 4u, 0x112da8d8u);
    ecx = native_rd32(esi);            /* 0x112da8d8 mov ecx, [esi] */
    eax = native_rd32(esp + 0x14u);    /* 0x112da8da mov eax, [esp+0x14] */
    NV_NEED(ecx + edi + 4u, 4u, 0x112da8deu);
    native_wr32(ecx + edi + 4u, eax);  /* 0x112da8de mov [ecx+edi+4], eax */
    goto r_25;                         /* 0x112da8e2 jmp 0x112da74c */

l_8e7: /* 0x112da8e7 */
    eax = native_rd32(esp + 0x14u);    /* 0x112da8e7 mov eax, [esp+0x14] */
    NV_NEED(edx + 4u, 4u, 0x112da8ebu);
    native_wr32(edx + 4u, eax);        /* 0x112da8eb mov [edx+4], eax */
    goto r_25;                         /* 0x112da8ee jmp 0x112da74c */

l_8fd: /* 0x112da8fd */
    esp -= 4u; native_wr32(esp, 0x12032a3cu); /* 0x112da8fd push 0x12032a3c */
    NV_CALL(42u, 0x11683a32u, 1u);     /* 0x112da902 call 0x11683a32 */

r_42: /* 0x112da907 */
    NV_FLAGS(NATIVE_VFS_FL_ADD32, esp, 4u); /* 0x112da907 add esp, 4 */
    esp += 4u;
    NV_NEED(0x12032a3cu, 4u, 0x112da90au);
    v = native_rd32(0x12032a3cu);      /* 0x112da90a cmp dword [0x12032a3c], -1 */
    NV_FLAGS(NATIVE_VFS_FL_SUB32, v, 0xffffffffu);
    if (v != 0xffffffffu) goto l_60a;  /* 0x112da911 jne 0x112da60a */
    ecx = 0x12032a34u;                 /* 0x112da917 mov ecx, 0x12032a34 */
    NV_CALL(43u, 0x112a7550u, 1u);     /* 0x112da91c call 0x112a7550 */

r_43: /* 0x112da921 */
    esp -= 4u; native_wr32(esp, 0x11724b00u); /* 0x112da921 push 0x11724b00 */
    NV_CALL(44u, 0x116838eau, 1u);     /* 0x112da926 call 0x116838ea */

r_44: /* 0x112da92b */
    esp -= 4u; native_wr32(esp, 0x12032a3cu); /* 0x112da92b push 0x12032a3c */
    NV_CALL(45u, 0x116839e8u, 1u);     /* 0x112da930 call 0x116839e8 */

r_45: /* 0x112da935 */
    NV_FLAGS(NATIVE_VFS_FL_ADD32, esp, 8u); /* 0x112da935 add esp, 8 */
    esp += 8u;
    goto l_60a;                        /* 0x112da938 jmp 0x112da60a */

l_93d: /* 0x112da93d */
    esp -= 4u; native_wr32(esp, 0x12032b00u); /* 0x112da93d push 0x12032b00 */
    NV_CALL(46u, 0x11683a32u, 1u);     /* 0x112da942 call 0x11683a32 */

r_46: /* 0x112da947 */
    NV_FLAGS(NATIVE_VFS_FL_ADD32, esp, 4u); /* 0x112da947 add esp, 4 */
    esp += 4u;
    NV_NEED(0x12032b00u, 4u, 0x112da94au);
    v = native_rd32(0x12032b00u);      /* 0x112da94a cmp dword [0x12032b00], -1 */
    NV_FLAGS(NATIVE_VFS_FL_SUB32, v, 0xffffffffu);
    if (v != 0xffffffffu) goto l_76a;  /* 0x112da951 jne 0x112da76a */
    esp -= 4u; native_wr32(esp, 0u);   /* 0x112da957 push 0 */
    esp -= 4u; native_wr32(esp, 0x124f80u); /* 0x112da959 push 0x124f80 */
    NV_NEED(0x119e1224u, 12u, 0x112da95eu);
    native_wr32(0x119e1224u, 0x124f8u); /* 0x112da95e mov dword [0x119e1224], 0x124f8 */
    native_wr32(0x119e1228u, 0u);       /* 0x112da968 mov dword [0x119e1228], 0 */
    NV_CALL(47u, 0x100fcc80u, 1u);      /* 0x112da972 call 0x100fcc80 */

r_47: /* 0x112da977 */
    esp -= 4u; native_wr32(esp, 0x11724b70u); /* 0x112da977 push 0x11724b70 */
    NV_NEED(0x119e122cu, 4u, 0x112da97cu);
    native_wr32(0x119e122cu, eax);      /* 0x112da97c mov [0x119e122c], eax */
    NV_CALL(48u, 0x116838eau, 1u);      /* 0x112da981 call 0x116838ea */

r_48: /* 0x112da986 */
    esp -= 4u; native_wr32(esp, 0x12032b00u); /* 0x112da986 push 0x12032b00 */
    NV_CALL(49u, 0x116839e8u, 1u);      /* 0x112da98b call 0x116839e8 */

r_49: /* 0x112da990 */
    NV_FLAGS(NATIVE_VFS_FL_ADD32, esp, 0x10u); /* 0x112da990 add esp, 0x10 */
    esp += 0x10u;
    goto l_76a;                         /* 0x112da993 jmp 0x112da76a */

l_998: /* 0x112da998 */
    esp -= 4u; native_wr32(esp, 0x12032940u); /* 0x112da998 push 0x12032940 */
    NV_CALL(50u, 0x11683a32u, 1u);      /* 0x112da99d call 0x11683a32 */

r_50: /* 0x112da9a2 */
    NV_FLAGS(NATIVE_VFS_FL_ADD32, esp, 4u); /* 0x112da9a2 add esp, 4 */
    esp += 4u;
    NV_NEED(0x12032940u, 4u, 0x112da9a5u);
    v = native_rd32(0x12032940u);       /* 0x112da9a5 cmp dword [0x12032940], -1 */
    NV_FLAGS(NATIVE_VFS_FL_SUB32, v, 0xffffffffu);
    if (v != 0xffffffffu) goto l_7e3;   /* 0x112da9ac jne 0x112da7e3 */
    esp -= 4u; native_wr32(esp, 0x117249d0u); /* 0x112da9b2 push 0x117249d0 */
    NV_NEED(0x12032934u, 12u, 0x112da9b7u);
    native_wr32(0x12032934u, 0u);       /* 0x112da9b7 mov dword [0x12032934], 0 */
    native_wr32(0x12032938u, 0u);       /* 0x112da9c1 mov dword [0x12032938], 0 */
    native_wr32(0x1203293cu, 0u);       /* 0x112da9cb mov dword [0x1203293c], 0 */
    NV_CALL(51u, 0x116838eau, 1u);      /* 0x112da9d5 call 0x116838ea */

r_51: /* 0x112da9da */
    esp -= 4u; native_wr32(esp, 0x12032940u); /* 0x112da9da push 0x12032940 */
    NV_CALL(52u, 0x116839e8u, 1u);      /* 0x112da9df call 0x116839e8 */

r_52: /* 0x112da9e4 */
    NV_FLAGS(NATIVE_VFS_FL_ADD32, esp, 8u); /* 0x112da9e4 add esp, 8 */
    esp += 8u;
    goto l_7e3;                         /* 0x112da9e7 jmp 0x112da7e3 */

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
    return 1;
#undef NV_FLAGS
#undef NV_HAND
#undef NV_NEED
#undef NV_NEED_FS
#undef NV_CALL
#undef NV_COPY
#undef NV_EQ
}

#endif /* ROME2_NATIVE_VFS_REFRESH_H */
