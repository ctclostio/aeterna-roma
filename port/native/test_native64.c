/*
 * test_native64.c - each native stand-in (port/native/live_native.c) against the lifted function it replaces,
 * in one x64 process linked against lifted.dll, under the live runner's protocol.
 *
 *     test_native64.exe <image.bin> [iterations]     differential: exit code 0 when every case agrees
 *     test_native64.exe <image.bin> bench            time per call, lifted and native, on typical inputs
 *     test_native64.exe <image.bin> cases <file>     the calls live.exe --native-capture recorded (below)
 *
 * Guest memory is identity-mapped as in the runner (port/lifted_live/live_main.c): fixed low host addresses
 * whose lift_ctx.pt entries point at themselves. A small dispatch loop does what live_main.c run() does with
 * the function table (live_core_get) and stands in for the allocator 0x100fcc80 and free 0x100fcc50 (cdecl), and
 * for the virtual call of 0x1038a6a0's kind-8 entries (VCALL_FN, thiscall with one argument).
 * Each case runs twice from the same memory, registers, flags, XMM, MXCSR and x87 state: once with the
 * stand-ins off (live_native_set(0): the table row hands every call to atomic_<entry>) and once on. Compared:
 * EAX..EDI, EIP, the arithmetic flags and DF, XMM0-7, MXCSR, the x87 control/status/tag words and registers,
 * every guest byte except the stack below the final ESP (see live_native.c), the allocator/free calls, and
 * how the run ended.
 */
#include <windows.h>
#include <immintrin.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>

#include "live.h"
#include "cbuffer_binds.h"
#include "cell_pairs.h"
#include "db_find_row.h"
#include "frustum_aabb.h"
#include "frustum_classify.h"
#include "layer_blend.h"
#include "matrix_inverses.h"
#include "name_insert.h"
#include "native_cases.h"
#include "resource_binds.h"
#include "string_alloc.h"
#include "string_equals.h"
#include "string_find.h"
#include "tile_feedback.h"
#include "unit_attribute.h"
#include "vfs_name_find.h"
#include "vfs_refresh.h"
#include "wstring_alloc.h"

#define SENTINEL 0xfffffff0u
#define DATA_LO 0x20000000u
#define DATA_SIZE 0x00400000u
#define STACK_LO 0x21000000u
#define STACK_SIZE 0x00010000u
#define TABLE_PAGE 0x1173e000u
#define UNMAPPED 0x30000000u
#define ALLOC_FN 0x100fcc80u
#define FREE_FN 0x100fcc50u
#define VCALL_FN 0xffffffe0u /* 0x1038a6a0: a kind-8 entry's virtual call (thiscall, one argument) */
#define MAX_CALLS 64
#define DEVICE_PAGE 0x120f5000u /* 0x1156d710: [0x120f5ccc] = DEVICE_OBJ, [DEVICE_OBJ] = DEVICE_VT, [DEVICE_VT + 0x9c] = SENTINEL */
#define DEVICE_OBJ 0x120f5d00u
#define DEVICE_VT 0x120f5d10u
#define BILIN_ENTRY 0x103c0230u /* terrain_sample.h NATIVE_BILIN_ENTRY (the header needs the includer's x87 thunks) */
#define BINDS_PAGE 0x11464000u  /* the image page of 0x11464310's jump table 0x1146442c, which its lifted form reads */
#define FORCE_PAGE (NATIVE_CBIND_FORCE & ~0xfffu) /* 0x11464040's byte 0x120ffa30: in DEVICE_PAGE's 64 KiB block */
#define STR_TERM_PAGE 0x11af4000u

/* lifted.dll (live_native.c): per stand-in k, [2k] calls run natively, [2k + 1] handed to the lifted body by a check */
#define NATIVE_N 23 /* live_native.c NATIVE_N: the stand-ins */
#define NATIVE_COUNTS (2 * NATIVE_N)
void live_native_counts(uint64_t out[2 * NATIVE_N]);
/* 0x1038a6a0's runs: [0] to the ret, handed back [1] at the pair call, [2] at an append to grow, [3] at a kind-8 entry, [4] elsewhere;
 * [5] entries walked, [6] ids appended, [7] runs from the return of 0x1038a450 */
void live_native_pairs_stats(uint64_t out[8]);
/* 0x1156d710's runs: ended [0] at DONE, [1] at PUSH to grow, [2] at a refused PUSH, [3] at COUNT; [4] texels, [5] pushes */
void live_native_tiles_stats(uint64_t out[6]);
/* 0x113e1550's runs: ended [0] at the ret, handed back [1] at the call of 0x11368fd0, [2] before the call of 0x11359a80, [3]
 * elsewhere; [4] i walked, [5] full points below the bound, [6] at or past it, [7] simple points */
void live_native_rays_stats(uint64_t out[8]);

/* ray_vertices.h's addresses (the header needs the includer's fstp) */
#define RAYS_ENTRY 0x113e1550u
#define RAYS_RESUME_H 0x113e17f4u /* the return of 0x11368fd0's call */
#define RAYS_RESUME_W 0x113e187du /* the return of 0x11359a80's call */
#define RAYS_HEIGHT_FN 0x11368fd0u
#define RAYS_DISPLACE_FN 0x11359a80u
#define RAYS_RDATA 0x11758000u   /* the page of 0x117580f4 and 0x1175810c */
#define RAYS_GLOBALS 0x120fb000u /* the page of the bytes 0x120fb7b8 and 0x120fb808 */
#define RAYS_FLAG_A 0x120fb808u
#define RAYS_FLAG_B 0x120fb7b8u
static uint8_t g_rdata_rays[4096]; /* the image's bytes of RAYS_RDATA */
static int g_rays_stubs;           /* drive() runs rays_stub for 0x11368fd0 and 0x11359a80 */
static uint32_t g_rays_n, g_rays_h[64], g_rays_mix;
/* 0x11464310's runs: [0] to the ret, handed back [1] at a binding, [2] at a tail slot; [3] bindings walked, [4] values appended */
void live_native_rbind_stats(uint64_t out[5]);
/* 0x11464040's runs: [0] to the ret, handed back [1] at an update, [2] at a slot; [3] from an update's return; [4] slots walked */
void live_native_cbind_stats(uint64_t out[5]);
/* 0x10340da0's segments: ended [0] at the ret, [1] at a call linked back to its return, [2] at a call left to the dispatch
 * loop, [3] at a linked call that came back elsewhere, [4] handed back at an instruction */
void live_native_steer_stats(uint64_t out[5]);
/* 0x112da500's segments: same [0..4] layout */
void live_native_vfs_stats(uint64_t out[5]);
void live_native_str_alloc_stats(uint64_t out[5]);
void live_native_wstr_alloc_stats(uint64_t out[5]);

#define G32(a) (*(volatile uint32_t *)(uintptr_t)(uint32_t)(a))
#define GP(a) ((uint8_t *)(uintptr_t)(uint32_t)(a))

typedef struct {
    uint32_t target, ret, esp, a0, a1, eax;
} call_ev;

typedef struct {
    uint32_t r[8], eip;
    uint8_t flags[7]; /* cf pf af zf sf of df */
    uint8_t xmm[8][16];
    uint32_t mxcsr;
    uint8_t x87[160]; /* fxsave image with FOP, FIP and FDP cleared */
    int end;          /* 0 returned to the sentinel, 1 stopped, 2 no code, 4 too many calls, 5 left 0x10340da0 (g_steer_mode 2) */
    call_ev calls[MAX_CALLS];
    int n_calls;
    uint8_t *mem; /* data [DATA_LO, data_hi) then the live stack [final ESP, stack top) */
    uint32_t mem_len, live_esp;
    int fallback; /* the lifted body ran (its coverage bytes were set) */
} outcome;

static const live_core *g_core;
static lift_ctx *g_c;
static uint8_t g_cov[4096];
static uint32_t g_data_hi, g_arena;
static uint32_t g_rng = 0x12345678u;

static uint32_t rnd(void) {
    g_rng ^= g_rng << 13;
    g_rng ^= g_rng >> 17;
    g_rng ^= g_rng << 5;
    return g_rng;
}

static uint32_t galloc(uint32_t size) { /* a guest block in the data region, 16-aligned */
    uint32_t p = (g_data_hi + 15u) & ~15u;
    if (p + size > DATA_LO + DATA_SIZE - 0x10000u) {
        fprintf(stderr, "test_native64: data region exhausted\n");
        exit(2);
    }
    g_data_hi = p + size;
    return p;
}

/* fldcw word [rcx] */
LIFT_THUNK(t_fldcw) = {0xd9, 0x29, 0xc3};
/* fld dword [rcx] */
LIFT_THUNK(t_fld) = {0xd9, 0x01, 0xc3};

/* Called before lift_ctx_create, whose allocations could otherwise land on these addresses. */
static void map_region(uint32_t lo, uint32_t size, DWORD watch) { /* watch: 0 or MEM_WRITE_WATCH */
    uint32_t base = lo & ~0xffffu; /* a reservation starts on the 64 KiB allocation granularity */
    if (VirtualAlloc((void *)(uintptr_t)base, lo + size - base, MEM_RESERVE | MEM_COMMIT | watch, PAGE_READWRITE) != (void *)(uintptr_t)base) {
        MEMORY_BASIC_INFORMATION mbi;
        char owner[MAX_PATH] = "";
        VirtualQuery((void *)(uintptr_t)lo, &mbi, sizeof mbi);
        GetModuleFileNameA((HMODULE)mbi.AllocationBase, owner, sizeof owner);
        fprintf(stderr, "test_native64: cannot map guest range %08x+%x at its own address (in %p+%zx, state %lx type %lx %s)\n",
                lo, size, mbi.AllocationBase, mbi.RegionSize, mbi.State, mbi.Type, owner);
        {
            uint64_t a = 0x10000u;
            while (a < (1ull << 32) && VirtualQuery((void *)(uintptr_t)a, &mbi, sizeof mbi) != 0u) {
                if (mbi.State != MEM_FREE) {
                    fprintf(stderr, "  in use: %p+%zx (allocation %p, type %lx)\n", mbi.BaseAddress, mbi.RegionSize, mbi.AllocationBase,
                            mbi.Type);
                }
                a = (uint64_t)(uintptr_t)mbi.BaseAddress + mbi.RegionSize;
            }
        }
        exit(2);
    }
}

static void set_pages(uint32_t lo, uint32_t size) {
    uint32_t pn;
    for (pn = lo >> 12; pn < (lo + size) >> 12; ++pn) {
        g_c->pt[pn] = GP(pn << 12);
    }
}

static const lift_fn_entry *find_fn(uint32_t eip) {
    uint32_t lo = 0u, hi = g_core->n_ranges;
    while (lo < hi) {
        uint32_t mid = (lo + hi) / 2u;
        const live_range *r = &g_core->ranges[mid];
        if (eip < r->lo) {
            hi = mid;
        } else if (eip >= r->hi) {
            lo = mid + 1u;
        } else {
            return &g_core->fns[r->fn];
        }
    }
    return NULL;
}

static outcome *g_cur_outcome;
static int g_str_mode;            /* 1: str8/wstr differential; 2: cases mode segment stop at ALLOC_FN */
static uint32_t g_str_alloc_kind; /* 0 normal, 1 UNMAPPED, 2 SENTINEL return, 3 lift_leave fault */

static void stub(lift_ctx *c, outcome *o) { /* cdecl: the caller pops the arguments */
    uint32_t esp = c->r[LM_ESP];
    if (g_str_mode == 1 && c->eip == ALLOC_FN && g_str_alloc_kind == 3u) {
        longjmp(c->jb, LIVE_JMP_STOP);
    }
    call_ev *e = &o->calls[o->n_calls++];
    e->target = c->eip;
    e->ret = G32(esp);
    e->esp = esp;
    e->a0 = G32(esp + 4u);
    e->a1 = G32(esp + 8u);
    if (c->eip == ALLOC_FN) {
        if (g_str_mode == 1 && g_str_alloc_kind == 1u) {
            e->eax = UNMAPPED;
        } else {
            uint32_t size = e->a0 > 0x10000u ? 0x10000u : e->a0;
            g_arena = (g_arena + 15u) & ~15u;
            e->eax = g_arena;
            g_arena += size + 16u;
        }
    } else {
        e->eax = 0u;
    }
    c->r[LM_EAX] = e->eax;
    c->r[LM_ECX] = 0x5eed0000u ^ (uint32_t)o->n_calls;
    c->r[LM_EDX] = 0x5eed1000u ^ (uint32_t)o->n_calls;
    c->eip = (g_str_mode == 1 && c->eip == ALLOC_FN && g_str_alloc_kind == 2u) ? SENTINEL : e->ret;
    c->r[LM_ESP] = esp + 4u;
}

static void vstub(lift_ctx *c, outcome *o) { /* thiscall with one argument: ret 4 */
    uint32_t esp = c->r[LM_ESP];
    call_ev *e = &o->calls[o->n_calls++];
    e->target = c->eip;
    e->ret = G32(esp);
    e->esp = esp;
    e->a0 = G32(esp + 4u);
    e->a1 = c->r[LM_ECX];
    e->eax = 0x5eed0001u;
    c->r[LM_EAX] = e->eax;
    c->r[LM_ECX] = 0x5eed0002u;
    c->r[LM_EDX] = 0x5eed0003u;
    c->eip = e->ret;
    c->r[LM_ESP] = esp + 8u;
}

static uint32_t g_stop; /* when not 0: drive() ends there as at SENTINEL (start_state.stop) */

/* A guest dword, 0 when its page is not mapped (the stubs read the frame through the case's pointers). */
static uint32_t rd_mapped(uint32_t a) {
    return g_c->pt[a >> 12] != NULL && g_c->pt[(a + 3u) >> 12] != NULL ? G32(a) : 0u;
}

/* 0x11368fd0 and 0x11359a80 (thiscall, four arguments, `ret 0x10`), as test_native32.c's stubs: the first pushes a float
 * (fld) from the point {x, y} at its third argument, its other arguments and ECX; the second writes three floats from
 * the {x, h, y} at its third argument to its first, which it returns in EAX. Both clobber EAX, ECX, EDX and an XMM
 * register. A call is logged while there is room; every call is counted. */
static void rays_stub(lift_ctx *c, outcome *o) {
    const uint32_t esp = c->r[LM_ESP], ret = G32(esp), a0 = G32(esp + 4u), a1 = G32(esp + 8u), a2 = G32(esp + 12u),
                   a3 = G32(esp + 16u);
    uint32_t v, k;
    if (c->eip == RAYS_HEIGHT_FN) {
        v = ((rd_mapped(a2) ^ rd_mapped(a2 + 4u) ^ a0 ^ a1 ^ a3 ^ c->r[LM_ECX]) & g_rays_mix) ^ g_rays_h[g_rays_n++ & 63u];
        LIFT_TX(t_fld)((void *)&v);
        c->r[LM_EAX] = 0x5eed0101u;
        c->r[LM_ECX] = 0x5eed0102u;
        c->r[LM_EDX] = 0x5eed0103u;
        memset(c->xmm[4], 0xff, 16u);
        memset(c->xmm[6], 0, 16u);
    } else {
        v = (a1 ^ a3 ^ c->r[LM_ECX]) & g_rays_mix;
        for (k = 0u; k < 12u; k += 4u) {
            const uint32_t x = rd_mapped(a2 + k) ^ v;
            if (g_c->pt[(a0 + k) >> 12] != NULL && g_c->pt[(a0 + k + 3u) >> 12] != NULL) G32(a0 + k) = x;
        }
        v = a0;
        c->r[LM_EAX] = a0;
        c->r[LM_ECX] = 0x5eed0202u;
        c->r[LM_EDX] = 0x5eed0203u;
        memset(c->xmm[5], 0xff, 16u);
    }
    if (o->n_calls < MAX_CALLS) {
        call_ev *e = &o->calls[o->n_calls];
        e->target = c->eip;
        e->ret = ret;
        e->esp = esp;
        e->a0 = a0;
        e->a1 = a3;
        e->eax = v;
    }
    ++o->n_calls;
    c->eip = ret;
    c->r[LM_ESP] = esp + 0x14u;
}

/* 0x10340da0 (steer_blend.h; the header needs the includer's x87 functions): its range, the starts of a segment (the
 * entry, then native_steer_resume: the return addresses of its ten calls) and its two direct callees. */
#define STEER_ENTRY 0x10340da0u
#define STEER_HI 0x10341220u       /* one past its `ret` at 0x1034121f */
#define STEER_TICK 0x10341c30u     /* 0x10340e08, 0x10340e57: call 0x10341c30 (ECX = ESI, no argument, `ret`) */
#define STEER_TO_WORLD 0x103751a0u /* 0x10340f8c: call 0x103751a0 (thiscall, one argument, `ret 4`) */
#define STEER_V10 0xffffffd0u      /* random cases: the +0x10 slot's stub (thiscall, `ret`; EAX g_steer_v10) */
#define STEER_V2C 0xffffffc0u      /* random cases: C's +0x2c slot's stub (thiscall, one argument, `ret 4`; EAX g_steer_v2c) */
static const uint32_t steer_resume[10] = {0x10340e0du, 0x10340e55u, 0x10340e5cu, 0x10340e68u, 0x103410d9u,
                                          0x10340f91u, 0x10340f31u, 0x10341094u, 0x10341053u, 0x103411b4u};
static int g_steer_mode; /* 1: drive stands in for 0x10341c30 and the two slots; 2: a run ends where EIP leaves the function */
static uint32_t g_steer_v10, g_steer_v2c;

static int steer_start(uint32_t eip) { /* 0 the entry, 1 + k the return of call k, -1 neither */
    int k;
    if (eip == STEER_ENTRY) return 0;
    for (k = 0; k < 10; ++k) {
        if (steer_resume[k] == eip) return k + 1;
    }
    return -1;
}

/* 0x10341c30 and the slots' stubs: EAX, ECX, EDX and every XMM register change, as a callee's may. */
static void steer_stub(lift_ctx *c, outcome *o) {
    uint32_t esp = c->r[LM_ESP], pop = c->eip == STEER_V2C ? 8u : 4u, k, b;
    call_ev *e = &o->calls[o->n_calls++];
    e->target = c->eip;
    e->ret = G32(esp);
    e->esp = esp;
    e->a0 = G32(esp + 4u);
    e->a1 = c->r[LM_ECX];
    e->eax = c->eip == STEER_V10 ? g_steer_v10 : c->eip == STEER_V2C ? g_steer_v2c : 0x5eed0004u;
    c->r[LM_EAX] = e->eax;
    c->r[LM_ECX] = 0x5eed0005u ^ (uint32_t)o->n_calls;
    c->r[LM_EDX] = 0x5eed0006u ^ (uint32_t)o->n_calls;
    for (k = 0u; k < 8u; ++k) {
        for (b = 0u; b < 16u; ++b) c->xmm[k][b] ^= (uint8_t)(0x5bu + 3u * k + b + (uint32_t)o->n_calls);
    }
    c->eip = e->ret;
    c->r[LM_ESP] = esp + pop;
}

/* 0x112da500 (vfs_refresh.h): its range, resume points, static .bss/.data pages, and synthetic stubs */
#define VFS_ENTRY NATIVE_VFS_ENTRY
#define VFS_HI 0x112da9ecu
#define VFS_BSS_VEC 0x119e1000u
#define VFS_BSS_TLS 0x12125000u
#define VFS_BSS_LO 0x12031000u
#define VFS_BSS_HI 0x12033000u
#define VFS_V27 0xffffffb0u /* synthetic vcall slot [eax+4] (thiscall, 1 arg -> ret 4) */
#define VFS_V29 0xffffffa0u /* synthetic vcall slot [eax+0x10] (thiscall, 0 arg -> ret 0) */
#define VFS_V31 0xffffff90u /* synthetic vcall slot [edx+0xc] (thiscall, 0 arg -> ret 0) */
static int g_vfs_mode; /* 1: stubs the callees but the lifted leaves 0x1011fe30, 0x101206e0, 0x1026ce40, 0x103751a0; 2: a recorded
                          segment, which ends outside the function and the two leaves its core runs */
static uint32_t g_vfs_arr, g_vfs_src_arr, g_vfs_src_empty, g_vfs_hashtbl, g_vfs_obj24_ptr, g_vfs_str_buf, g_vfs_hash_ret,
    g_vfs_alloc_seq;
static uint8_t g_vfs_kind;
static int g_vfs_count;           /* the run's probes are counted (the lifted function's run of a case) */
static int g_vfs_probes[6];       /* by vfs_count_probe */
static uint32_t g_vfs_longest;    /* the most slots a probe passed over */

/* How the probe of the table at tbl for key from slot hash % count ends, by the mapped slots as they are before the run: 0 at
 * the key, 1 at the empty key, 2 and 3 at them after the wrap to slot 0, 4 at neither (a full table), 5 at an unmapped slot.
 * For the counts only. */
static void vfs_count_probe(uint32_t tbl, uint32_t key, uint32_t hash) {
    uint32_t slots, n, empty, k;
    if (g_c->pt[tbl >> 12] == NULL || g_c->pt[(tbl + 11u) >> 12] == NULL || (n = G32(tbl + 4u)) == 0u) {
        return;
    }
    slots = G32(tbl);
    empty = G32(tbl + 8u);
    for (k = 0u; k < n; ++k) {
        const uint32_t i = (uint32_t)(((uint64_t)(hash % n) + k) % n), at = slots + 8u * i;
        if (g_c->pt[at >> 12] == NULL || G32(at) == key || G32(at) == empty) {
            ++g_vfs_probes[g_c->pt[at >> 12] == NULL ? 5 : (G32(at) == key ? 0 : 1) + (i < hash % n ? 2 : 0)];
            break;
        }
    }
    if (k == n) ++g_vfs_probes[4];
    if (k > g_vfs_longest) g_vfs_longest = k;
}

static int vfs_start(uint32_t eip) {
    uint32_t k;
    if (eip == VFS_ENTRY) return 0;
    for (k = 0u; k < NATIVE_VFS_N_SITES; ++k) {
        if (native_vfs_resume[k] == eip) return (int)k + 1;
    }
    return -1;
}

static uint32_t vfs_S(uint32_t eip, uint32_t esp) {
    int st = vfs_start(eip);
    return st <= 0 ? esp - 0x8cu : esp - (uint32_t)native_vfs_s_off[st - 1];
}

static int vfs_is_stub(uint32_t eip) {
    switch (eip) {
    case 0x112d2910u: case 0x112c01f0u: case 0x112e3c60u: case 0x112b5450u: case 0x112c1130u:
    case 0x101028f0u: case 0x10101a40u: case 0x100f3040u: case 0x112dc030u:
    case 0x112ddd70u: case 0x100ff8c0u: case 0x112d7dc0u: case 0x100f1bb0u: case 0x1011fdd0u:
    case 0x100f1aa0u: case 0x112d7f50u: case 0x100f1cc0u: case 0x112ac2d0u: case 0x11683a32u:
    case 0x112a7550u: case 0x116838eau: case 0x116839e8u: case VFS_V27:     case VFS_V29:
    case VFS_V31:
        return 1;
    default:
        return 0;
    }
}

static void vfs_stub(lift_ctx *c, outcome *o) {
    uint32_t esp = c->r[LM_ESP], ret = G32(esp), a0 = G32(esp + 4u), a1 = G32(esp + 8u), pop = 4u, eax = 0x5eed1000u ^ c->eip;
    call_ev *e = &o->calls[o->n_calls++];
    switch (c->eip) {
    case 0x112d2910u: eax = g_vfs_arr; break;
    case 0x112c01f0u:
        /* On the re-entrant inner call (kind 6, after site 28 entered), return the empty tree so inner 0x112da500 exits. */
        eax = (g_vfs_kind == 6u && o->n_calls > 1) ? g_vfs_src_empty : g_vfs_src_arr;
        break;
    case 0x112e3c60u: eax = g_vfs_hashtbl; break;
    case 0x112b5450u: eax = 0u; break;
    case 0x112c1130u: pop = 8u; eax = g_vfs_obj24_ptr; break;
    case 0x101028f0u: eax = g_vfs_str_buf; break;
    case 0x10101a40u: eax = 0x12345678u; break;
    case 0x100f3040u:
        pop = 8u;
        eax = g_vfs_hash_ret + (uint32_t)o->n_calls * 3u;
        if (g_vfs_count) vfs_count_probe(c->r[LM_ESI], G32(esp + 0x18u), eax); /* the probe comes next; S = ESP + 8 */
        break;
    case 0x112dc030u: pop = 8u; eax = 0u; break;
    case 0x112ddd70u: pop = 12u; eax = 0u; break;
    case 0x100ff8c0u: pop = 8u; eax = a0; break;
    case VFS_V27:     pop = 8u; eax = a0; break;
    case 0x112d7dc0u: pop = 8u; eax = 0u; break;
    case VFS_V29:     pop = 4u; eax = 0x5eed2900u; break;
    case 0x100f1bb0u: pop = 8u; eax = a0; break;
    case VFS_V31:     pop = 4u; eax = 0x5eed3100u; break;
    case 0x1011fdd0u: pop = 8u; eax = c->r[LM_ECX]; break;
    case 0x100f1aa0u: pop = 8u; eax = c->r[LM_ECX]; break;
    case 0x112d7f50u: pop = 8u; eax = 0u; break;
    case 0x100f1cc0u: pop = 4u; eax = 0u; break;
    case 0x112ac2d0u: {
        uint32_t cur = c->r[LM_ECX];
        if (g_c->pt[cur >> 12] != NULL && g_c->pt[(cur + 3u) >> 12] != NULL) {
            uint32_t node = G32(cur);
            if (node != 0u && g_c->pt[node >> 12] != NULL && g_c->pt[(node + 3u) >> 12] != NULL) {
                G32(cur) = G32(node);
            }
        }
        eax = cur;
        break;
    }
    case 0x11683a32u:
        if (a0 != 0u && g_c->pt[a0 >> 12] != NULL) G32(a0) = 0xffffffffu;
        eax = 0u;
        break;
    case 0x112a7550u: eax = 0u; break;
    case 0x116838eau: eax = 0u; break;
    case 0x116839e8u:
        if (a0 != 0u && g_c->pt[a0 >> 12] != NULL) G32(a0) = 1u;
        if (c->env.fs_base != 0u && g_c->pt[(c->env.fs_base + 0x2cu) >> 12] != NULL) {
            uint32_t ta = G32(c->env.fs_base + 0x2cu), idx = G32(0x12125644u);
            if (ta != 0u && g_c->pt[(ta + idx * 4u) >> 12] != NULL) {
                uint32_t slot = G32(ta + idx * 4u);
                if (slot != 0u && g_c->pt[(slot + 4u) >> 12] != NULL) G32(slot + 4u) = 1u;
            }
        }
        eax = 0u;
        break;
    default: break;
    }
    e->target = c->eip;
    e->ret = ret;
    e->esp = esp;
    e->a0 = a0;
    e->a1 = a1;
    e->eax = eax;
    c->r[LM_EAX] = eax;
    c->r[LM_ECX] = 0x5eed3000u ^ (uint32_t)o->n_calls;
    c->r[LM_EDX] = 0x5eed4000u ^ (uint32_t)o->n_calls;
    c->eip = ret;
    c->r[LM_ESP] = esp + pop;
    (void)g_vfs_alloc_seq;
}

static int drive(lift_ctx *c, outcome *o) {
    int j = setjmp(c->jb);
    ((_JUMP_BUFFER *)c->jb)->Frame = 0u; /* as live_main.c run(): longjmp without unwinding */
    if (j == LIVE_JMP_STOP) {
        return 1;
    }
    for (;;) {
        const lift_fn_entry *fe;
        if (c->eip == SENTINEL || (g_stop != 0u && c->eip == g_stop)) {
            return 0;
        }
        if (g_rays_stubs && (c->eip == RAYS_HEIGHT_FN || c->eip == RAYS_DISPLACE_FN)) {
            rays_stub(c, o);
            continue;
        }
        if (g_steer_mode == 2 && (c->eip < STEER_ENTRY || c->eip >= STEER_HI)) {
            return 5; /* a recorded segment of 0x10340da0 ends at its call */
        }
        if (g_vfs_mode == 2 && (c->eip < VFS_ENTRY || c->eip >= VFS_HI) && c->eip != 0x1011fe30u && c->eip != 0x101206e0u) {
            return 5; /* a recorded segment of 0x112da500 ends at its call */
        }
        if (g_str_mode == 2 && c->eip == ALLOC_FN) {
            return 5; /* a recorded entry segment of 0x100ef2c0/0x100ef330 ends at its allocator call */
        }
        if (g_vfs_mode == 1 && vfs_is_stub(c->eip)) {
            if (o->n_calls >= MAX_CALLS) {
                return 4;
            }
            vfs_stub(c, o);
            continue;
        }
        if (g_steer_mode == 1 && (c->eip == STEER_TICK || c->eip == STEER_V10 || c->eip == STEER_V2C)) {
            if (o->n_calls == MAX_CALLS) {
                return 4;
            }
            steer_stub(c, o);
            continue;
        }
        if (c->eip == ALLOC_FN || c->eip == FREE_FN || c->eip == VCALL_FN) {
            if (o->n_calls >= MAX_CALLS) {
                return 4;
            }
            if (c->eip == VCALL_FN) vstub(c, o); else stub(c, o);
            continue;
        }
        fe = find_fn(c->eip);
        if (fe == NULL) {
            return 2;
        }
        c->cov = g_cov;
        /* As live_main.c run(): a lifted function returns (port/lifted_live/live_only.h); a stand-in, and the atomic
         * form it hands its calls to, leave through lift_leave, which jumps to the setjmp above. */
        fe->fn(c);
    }
}

/* ---- one case: the state it starts from, run both ways --------------------------------------------- */
typedef struct {
    uint32_t r[8], entry, esp0, pop; /* pop: bytes ret pops after the return address */
    uint8_t flags[7], xmm[8][16];
    uint32_t mxcsr;
    uint16_t fcw;
    uint32_t x87_depth, x87_vals[8]; /* values on the x87 stack at entry (the ABI has none) */
    uint32_t resume; /* 0x1156d710's resume points: the run ends at the call after DONE, ESP = esp0 - 4 */
    uint32_t final_esp; /* when not 0: ESP after the run (0x11357e10's resume point: S + 0x30; 0x11448aa0's: F + 0x54) */
    uint64_t budget;    /* when not 0: the lifted instructions a run may take, then it ends (LIVE_JMP_STOP) */
    uint32_t stop;      /* when not 0: the run ends when it reaches this address (0x11450ea0: the call of 0x113e0990) */
    int esp_run;        /* when not 0: ESP after the run is the run's own (0x11464040: E + 0x18 at the ret, E - 0x24 at the
                           update's first call, through the device page's SENTINEL) */
    uint32_t fs_base;   /* guest FS base (c->env.fs_base); 0 when unused */
} start_state;

static uint8_t *g_snap_data, *g_snap_stack;
static void restore(void);
static int64_t g_ticks; /* time spent in drive(), the call itself */

static void run_case(const start_state *s, int native, outcome *o) {
    lift_ctx *c = g_c;
    uint8_t fx[512 + 64], *fxa = (uint8_t *)(((uintptr_t)fx + 63u) & ~(uintptr_t)63u);
    uint32_t final_esp;
    restore();
    g_arena = (g_data_hi + 0x1000u) & ~0xfffu;
    g_rays_n = 0u;
    memset(g_cov, 0, sizeof g_cov);
    memset(o->calls, 0, sizeof o->calls);
    o->n_calls = 0;
    memcpy(c->r, s->r, sizeof c->r);
    c->eip = s->entry;
    c->env.fs_base = s->fs_base;
    memcpy(&c->cf, s->flags, 7u);
    c->steps = 0u;
    c->budget = c->limit = s->budget != 0u ? s->budget : ~0ull;
    live_fp_enter(c); /* clears c->xmm: set after */
    memcpy(c->xmm, s->xmm, sizeof c->xmm);
    {
        uint32_t k;
        for (k = 0u; k < s->x87_depth; ++k) {
            LIFT_TX(t_fld)((void *)&s->x87_vals[k]);
        }
    }
    LIFT_TX(t_fldcw)((void *)&s->fcw);
    _mm_setcsr(s->mxcsr);
    live_native_set(native);
    g_stop = s->stop;
    {
        LARGE_INTEGER t0, t1;
        g_cur_outcome = o;
        QueryPerformanceCounter(&t0);
        o->end = drive(c, o);
        QueryPerformanceCounter(&t1);
        g_cur_outcome = NULL;
        g_ticks += t1.QuadPart - t0.QuadPart;
    }
    o->mxcsr = _mm_getcsr();
    _fxsave64(fxa);
    _mm_setcsr(0x1f80u);
    memcpy(o->x87, fxa, sizeof o->x87);
    memset(o->x87 + 6, 0, 18u); /* FOP, FIP, FDP: host addresses */
    memset(o->x87 + 24, 0, 8u); /* MXCSR (compared on its own), MXCSR_MASK */
    memcpy(o->r, c->r, sizeof o->r);
    o->eip = c->eip;
    memcpy(o->flags, &c->cf, 7u);
    memcpy(o->xmm, c->xmm, sizeof o->xmm);
    final_esp = o->end == 0 ? (s->esp_run ? c->r[LM_ESP] : s->final_esp ? s->final_esp : s->resume ? s->esp0 - 4u : s->esp0 + 4u + s->pop)
                            : s->esp0;
    if (o->end == 1 && c->r[LM_ESP] >= STACK_LO + 0x10u && c->r[LM_ESP] <= final_esp) {
        /* at a fault, also what the function has pushed since the start; 0x112da500's core keeps the dead stack exact too */
        final_esp = c->r[LM_ESP] - (g_vfs_mode ? 0x10u : 0u);
    }
    if (final_esp < STACK_LO || final_esp > STACK_LO + STACK_SIZE) {
        final_esp = STACK_LO + STACK_SIZE;
    }
    o->live_esp = final_esp;
    o->mem_len = (g_arena - DATA_LO) + (STACK_LO + STACK_SIZE - final_esp);
    o->mem = realloc(o->mem, o->mem_len);
    memcpy(o->mem, GP(DATA_LO), g_arena - DATA_LO);
    memcpy(o->mem + (g_arena - DATA_LO), GP(final_esp), STACK_LO + STACK_SIZE - final_esp);
    o->fallback = 0;
    {
        size_t k;
        for (k = 0u; k < sizeof g_cov; ++k) {
            o->fallback |= g_cov[k];
        }
    }
}

static int g_shown, g_changed; /* g_changed: cases whose run changed the data region (blocks or cells written) */
static char g_case_note[512]; /* what a maker says of its case, printed with a mismatch */

static int compare(const char *fn, int idx, const outcome *a, const outcome *b) {
    const char *what = NULL;
    if (a->end != b->end) what = "how the run ended";
    else if (memcmp(a->r, b->r, sizeof a->r) != 0 || a->eip != b->eip) what = "registers";
    else if (memcmp(a->flags, b->flags, 7u) != 0) what = "flags";
    else if (memcmp(a->xmm, b->xmm, sizeof a->xmm) != 0) what = "xmm";
    else if (a->mxcsr != b->mxcsr) what = "mxcsr";
    else if (memcmp(a->x87, b->x87, sizeof a->x87) != 0) what = "x87";
    else if (a->n_calls != b->n_calls || memcmp(a->calls, b->calls, sizeof a->calls) != 0) what = "calls";
    else if (a->mem_len != b->mem_len || memcmp(a->mem, b->mem, a->mem_len) != 0) what = "memory";
    if (what == NULL) {
        return 0;
    }
    if (g_shown++ < 10) {
        int k;
        printf("MISMATCH %s case %d: %s (end %d/%d, fallback %d/%d)\n", fn, idx, what, a->end, b->end, a->fallback, b->fallback);
        printf("  lifted:");
        for (k = 0; k < 8; ++k) printf(" %08x", a->r[k]);
        printf(" eip %08x mxcsr %04x flags %u%u%u%u%u%u%u\n", a->eip, a->mxcsr, a->flags[0], a->flags[1], a->flags[2],
               a->flags[3], a->flags[4], a->flags[5], a->flags[6]);
        printf("  native:");
        for (k = 0; k < 8; ++k) printf(" %08x", b->r[k]);
        printf(" eip %08x mxcsr %04x flags %u%u%u%u%u%u%u\n", b->eip, b->mxcsr, b->flags[0], b->flags[1], b->flags[2],
               b->flags[3], b->flags[4], b->flags[5], b->flags[6]);
        if (a->mem_len == b->mem_len) {
            uint32_t m, shown = 0u;
            for (m = 0u; m < a->mem_len && shown < 8u; ++m) {
                if (a->mem[m] != b->mem[m]) {
                    printf("  memory difference at offset %u: %02x vs %02x\n", m, a->mem[m], b->mem[m]);
                    ++shown;
                }
            }
        }
        if (g_case_note[0] != '\0') printf("  case: %s\n", g_case_note);
        for (k = 0; k < 8; ++k) {
            if (memcmp(a->xmm[k], b->xmm[k], 16u) != 0) printf("  xmm%d differs\n", k);
        }
    }
    return 1;
}

static void base_state(start_state *s, uint32_t entry, uint32_t pop) {
    int k;
    memset(s, 0, sizeof *s);
    s->entry = entry;
    s->pop = pop;
    for (k = 0; k < 8; ++k) s->r[k] = rnd();
    for (k = 0; k < 7; ++k) s->flags[k] = (uint8_t)(rnd() & 1u);
    s->flags[6] = 0u; /* DF clear, as the ABI requires at a call */
    for (k = 0; k < 8; ++k) {
        int b;
        for (b = 0; b < 16; ++b) s->xmm[k][b] = (uint8_t)rnd();
    }
    s->mxcsr = 0x1f80u;
    s->fcw = 0x027fu;
    s->esp0 = STACK_LO + STACK_SIZE - 0x200u - 4u * (rnd() % 16u);
    s->r[LM_ESP] = s->esp0;
}

/* Every run starts from the case's bytes [DATA_LO, g_data_hi) and the stack, and zero in the rest of the data
 * region: what an earlier case made there is cleared when the case is taken, and whatever a run wrote there (a
 * count at a stray address, the allocator stub's arena) when the next run starts (the region's write watch). */
static uint32_t g_made_hi = DATA_LO;

static void snapshot(void) {
    if (g_made_hi > g_data_hi) memset(GP(g_data_hi), 0, g_made_hi - g_data_hi);
    g_made_hi = g_data_hi;
    memcpy(g_snap_data, GP(DATA_LO), g_data_hi - DATA_LO);
    memcpy(g_snap_stack, GP(STACK_LO), STACK_SIZE);
}

static void restore(void) {
    void *pages[DATA_SIZE >> 12];
    ULONG_PTR n = DATA_SIZE >> 12, k;
    ULONG gran;
    if (GetWriteWatch(WRITE_WATCH_FLAG_RESET, GP(DATA_LO), DATA_SIZE, pages, &n, &gran) != 0u) {
        fprintf(stderr, "test_native64: GetWriteWatch failed (%lu)\n", GetLastError());
        exit(2);
    }
    for (k = 0u; k < n; ++k) {
        uint32_t lo = (uint32_t)(uintptr_t)pages[k], hi = lo + 4096u;
        if (lo < g_data_hi) lo = g_data_hi;
        if (hi > lo) memset(GP(lo), 0, hi - lo);
    }
    memcpy(GP(DATA_LO), g_snap_data, g_data_hi - DATA_LO);
    memcpy(GP(STACK_LO), g_snap_stack, STACK_SIZE);
}

static void fill(uint32_t addr, uint32_t len, int mode) {
    uint32_t k;
    for (k = 0u; k < len; ++k) {
        uint8_t v;
        switch (mode) {
        case 0: v = (uint8_t)rnd(); break;
        case 1: v = (uint8_t)((rnd() % 4u) * 85u); break;
        case 2: v = (uint8_t)(rnd() % 3u); break;
        case 3: v = (uint8_t)(rnd() & 1u ? 0u : 0xffu); break;
        default: v = (uint8_t)(k * 7u + (k >> 6)); break;
        }
        if ((k & 3u) == 3u && mode != 4) v = rnd() % 3u == 0u ? 0u : (uint8_t)(1u + rnd() % 255u);
        GP(addr)[k] = v;
    }
}

/* ---- 0x1156a650 -------------------------------------------------------------------------------------- */
static void make_dxt(start_state *s, int bench) {
    uint32_t w = bench ? 256u : rnd() % 65u, begin, end, bpr, pitch, rows, src, dst, ctx, range, dst_len, strips;
    if (!bench && rnd() % 3u == 0u) w &= ~3u;
    begin = bench ? 0u : rnd() % 24u;
    end = bench ? 16u : rnd() % 40u;
    if (!bench && rnd() % 2u) begin &= ~3u;
    bpr = (w + 3u) / 4u;
    pitch = bpr * 16u + (bench ? 0u : (rnd() % 3u) * 4u + (rnd() % 2u ? 0u : 16u));
    rows = (end > begin ? end : begin) + 8u;
    g_data_hi = DATA_LO;
    src = galloc(pitch * rows + 64u);
    fill(src, pitch * rows + 64u, bench ? 0 : (int)(rnd() % 5u));
    strips = end > begin ? (end - begin + 3u) / 4u : 0u;
    dst_len = ((begin * w) >> 1) + strips * bpr * 8u + 64u;
    if (!bench && rnd() % 16u == 0u) {
        dst = src + 16u * (rnd() % 8u); /* overlapping source and destination */
    } else {
        dst = galloc(dst_len);
        memset(GP(dst), 0xcd, dst_len);
    }
    ctx = galloc(0x18u);
    G32(ctx) = src;
    G32(ctx + 4u) = dst;
    G32(ctx + 8u) = w;
    G32(ctx + 0xcu) = 0xdeadbeefu;
    G32(ctx + 0x10u) = pitch;
    G32(ctx + 0x14u) = 0u;
    if (!bench && rnd() % 64u == 0u) G32(ctx) = UNMAPPED; /* faults in both */
    range = galloc(12u);
    G32(range) = begin;
    G32(range + 4u) = end;
    G32(range + 8u) = 4u;
    base_state(s, 0x1156a650u, 4u);
    s->r[LM_ECX] = ctx;
    G32(s->esp0) = SENTINEL;
    G32(s->esp0 + 4u) = range;
}

/* ---- 0x1018ce70 -------------------------------------------------------------------------------------- */
static uint32_t fbits(float f) {
    uint32_t u;
    memcpy(&u, &f, 4u);
    return u;
}

static uint32_t odd_float(void) {
    static const uint32_t k[] = {0x7fc00000u, 0xff800000u, 0x7f800000u, 0x00000001u, 0x80000000u, 0x00000000u, 0x7f7fffffu};
    return k[rnd() % (sizeof k / sizeof k[0])];
}

static void make_cells(start_state *s, int bench) {
    static const uint16_t fcws[] = {0x027fu, 0x007fu, 0x037fu, 0x0e7fu, 0x067fu, 0x0a7fu, 0x027eu};
    static const uint32_t csrs[] = {0x1f80u, 0x1f80u, 0x1f80u, 0x1f80u, 0x9f80u, 0x3f80u, 0x1fc0u, 0x1f00u, 0x1f81u, 0x1fa0u};
    uint32_t grid, centre, arr, data, cap, count, maxi, kind = bench ? 0u : rnd() % 16u;
    float cs = bench ? 1.0f : (float)(1u + rnd() % 8u) * 0.5f, cx, cy, r;
    g_data_hi = DATA_LO;
    maxi = bench ? 255u : (rnd() % 4u == 0u ? rnd() : rnd() % 48u);
    grid = galloc(0x30u);
    fill(grid, 0x30u, 0);
    G32(grid + 0x10u) = bench ? 0u : (rnd() % 4u == 0u ? rnd() : rnd() % 9u - 4u);
    G32(grid + 0x14u) = maxi;
    G32(grid + 0x1cu) = fbits(bench ? 0.0f : (float)(int)(rnd() % 64u) - 32.0f);
    G32(grid + 0x20u) = fbits(cs);
    G32(grid + 0x24u) = fbits(1.0f / cs);
    cx = bench ? (float)(rnd() % 240u) + 8.0f : (float)(int)(rnd() % 80u) - 16.0f + (float)(rnd() % 8u) * 0.25f;
    cy = bench ? (float)(rnd() % 240u) + 8.0f : (float)(int)(rnd() % 80u) - 16.0f + (float)(rnd() % 8u) * 0.25f;
    r = bench ? 2.0f + (float)(rnd() % 6u) : (float)(rnd() % 24u) * 0.375f;
    centre = galloc(8u);
    G32(centre) = fbits(cx);
    G32(centre + 4u) = fbits(cy);
    base_state(s, 0x1018ce70u, 0xcu);
    G32(s->esp0 + 8u) = fbits(r);
    if (kind == 1u) G32(centre + (rnd() & 4u)) = odd_float();
    if (kind == 2u) G32(s->esp0 + 8u) = odd_float();
    if (kind == 3u) G32(grid + 0x1cu + 4u * (rnd() % 3u)) = odd_float();
    if (kind == 4u) G32(s->esp0 + 8u) = fbits(-r);
    if (kind == 5u) G32(s->esp0 + 8u) = fbits(r * 1000.0f);
    if (kind >= 1u && kind <= 5u && maxi > 47u) {
        maxi = rnd() % 48u; /* the cell range can reach the clamp: keep it small */
        G32(grid + 0x14u) = maxi;
    }
    cap = bench ? 4096u : (rnd() % 5u == 0u ? 0u : 1u + rnd() % 300u);
    count = cap == 0u ? 0u : (rnd() % 4u == 0u ? cap : rnd() % (cap + 1u));
    if (!bench && rnd() % 32u == 0u) count = cap + 1u + rnd() % 4u;
    if (bench) count = 0u;
    if (kind == 7u) { /* a few slots, so the appends over the grid fields are followed by a grow */
        cap = 1u + rnd() % 3u;
        count = rnd() % cap;
    }
    arr = galloc(12u);
    data = cap != 0u ? galloc(8u * cap + 32u) : 0u;
    if (data != 0u) fill(data, 8u * cap + 32u, 0);
    if (kind == 6u && data != 0u) arr = data + 8u * (rnd() % (cap + 1u)); /* the array header inside its data */
    if (kind == 7u && cap != 0u) data = grid + 0x10u - 8u * (rnd() % 4u); /* data over the grid fields */
    if (kind == 8u && cap != 0u) data = centre - 8u * (rnd() % 3u);       /* data over the centre */
    if (kind == 9u && cap != 0u) data = s->esp0 - 0x40u;                  /* data over the frame */
    if (kind == 10u) data = UNMAPPED;                                     /* appends fault in both */
    G32(arr) = cap;
    G32(arr + 4u) = count;
    G32(arr + 8u) = data;
    s->r[LM_ECX] = grid;
    G32(s->esp0) = SENTINEL;
    G32(s->esp0 + 4u) = centre;
    G32(s->esp0 + 0xcu) = arr;
    if (!bench) {
        if (rnd() % 8u == 0u) {
            uint32_t k;
            s->x87_depth = 6u + rnd() % 3u; /* 8: ST7 in use at entry */
            for (k = 0u; k < 8u; ++k) s->x87_vals[k] = fbits((float)(k + 1u));
            if (maxi > 47u) { /* the overflowing fld makes y0 0xc0000000 + bias, clamped only by the largest index */
                maxi = rnd() % 48u;
                G32(grid + 0x14u) = maxi;
            }
        }
        s->fcw = rnd() % 3u == 0u ? fcws[rnd() % (sizeof fcws / sizeof fcws[0])] : 0x027fu;
        s->mxcsr = rnd() % 3u == 0u ? csrs[rnd() % (sizeof csrs / sizeof csrs[0])] : 0x1f80u;
    }
}

/* ---- 0x1156d710 (tile_feedback.h) ------------------------------------------------------------------------
 * A case starts at one of the four resume points with the frame at ESP (S) and runs to the first call after DONE,
 * `call [eax+0x9c]` (0x1156d833 / 0x1156d973, ESP = S there) through the object at 0x120f5ccc, whose method +0x9c
 * this harness makes SENTINEL (the device page); [S+0x20], the return address, is SENTINEL too, for the path with
 * nothing mapped (0x1156d74f: `ret 8`). The final ESP is S - 4 either way. With the stand-ins on the lifted
 * function still runs from where the core hands back, so its coverage is always set: the cases the core declined
 * at a resume point are counted from live_native_counts ([5]). */
static void device_page(void) {
    memset(GP(DEVICE_PAGE), 0, 4096u);
    G32(NATIVE_TILES_DEVICE) = DEVICE_OBJ;
    G32(DEVICE_OBJ) = DEVICE_VT;
    G32(DEVICE_VT + 0x9cu) = SENTINEL;
}

static uint16_t t_count(void) {
    static const uint16_t k[] = {0u, 0u, 0u, 0u, 0u, 1u, 2u, 3u, 0xfffdu, 0xfffeu, 0xffffu, 0x7fffu};
    return rnd() % 4u == 0u ? (uint16_t)rnd() : k[rnd() % (sizeof k / sizeof k[0])];
}

/* A texel naming cell (x, y) of grid b3 - 1 in byte order A (swap 0) or B. */
static uint32_t t_texel(uint32_t b3, uint32_t x, uint32_t y, int swap) {
    uint32_t lo = x & 0xffu, mid = y & 0xffu, hi = ((x >> 8) & 0xfu) | ((y >> 8) & 0xfu) << 4;
    return swap ? (hi | mid << 8 | lo << 16 | b3 << 24) : (lo | mid << 8 | hi << 16 | b3 << 24);
}

/* Runs of equal texels, which the core applies in one step: in every second case a texel repeats the one before it
 * in its row 7 times in 8. From a sequence of its own, so that every other draw stays. */
static void t_runs(uint32_t tex, uint32_t width, uint32_t rows, uint32_t pitchd) {
    static uint32_t n;
    uint32_t q = ++n * 2654435761u, i, c;
    for (i = 0u; (n & 1u) != 0u && i < rows; ++i) {
        for (c = 1u; c < width; ++c) {
            const uint32_t a = tex + 4u * (i * pitchd + c);
            q = q * 1664525u + 1013904223u;
            if ((q >> 29) != 0u) {
                G32(a) = G32(a - 4u);
            }
        }
    }
}

static void make_tiles(start_state *s, int bench) {
    static const uint32_t entries[4] = {NATIVE_TILES_MAPPED_A, NATIVE_TILES_PUSHED_A, NATIVE_TILES_MAPPED_B, NATIVE_TILES_PUSHED_B};
    uint32_t at = bench ? 0u : rnd() % 4u, swap = at >= 2u, kind = bench ? 99u : rnd() % 24u, S, obj, grids, count, reach;
    uint32_t i, tex, width, rows, pitchd, cap, size, data, gw[8], gh[8], gc[8];
    uint32_t rows_at = swap ? 0x10u : 0x18u, width_at = swap ? 0x18u : 0x10u;
    g_data_hi = DATA_LO;
    base_state(s, entries[at], 8u);
    s->resume = 1u;
    S = s->esp0;
    fill(S, 0x2cu, 0);
    /* bench: synthetic, 128 x 32 texels over 4 grids of 64 x 64 cells, a quarter of the texels naming no cell */
    width = bench ? 128u : rnd() % 8u == 0u ? 0u : 1u + rnd() % 40u;
    if ((at & 1u) != 0u && width == 0u) width = 1u + rnd() % 4u;
    rows = bench ? 32u : 1u + rnd() % 8u;
    pitchd = bench ? 128u : width + rnd() % 3u;
    if (kind == 14u && width > 1u) pitchd = rnd() % width; /* rows that overlap */
    count = bench ? 4u : rnd() % 10u == 0u ? 255u + rnd() % 40u : rnd() % 7u;
    reach = count < 255u ? count : 255u;
    grids = galloc(16u * reach + 4u);
    fill(grids, 16u * reach + 4u, 0);
    for (i = 0u; i < reach; ++i) {
        uint32_t e = grids + 16u * i, n, j;
        if (i >= 8u) { /* the texels name only the first 8; these hold no cells */
            G32(e + 4u) = rnd() % 2u ? 0u : rnd();
            G32(e + 8u) = 0u;
            continue;
        }
        gw[i] = bench ? 64u : rnd() % 6u == 0u ? 0u : 1u + rnd() % 10u;
        gh[i] = bench ? 64u : rnd() % 6u == 0u ? 0u : 1u + rnd() % 10u;
        if (!bench && i == 0u && rnd() % 20u == 0u) { /* x reaches 0xfff */
            gw[i] = 0xffeu + rnd() % 4u;
            gh[i] = 1u + rnd() % 2u;
        }
        n = gw[i] * gh[i];
        gc[i] = galloc(2u * n + 4u) + (!bench && rnd() % 4u == 0u ? 1u : 0u);
        for (j = 0u; j < n; ++j) {
            uint16_t v = bench ? (uint16_t)(rnd() % 8u == 0u ? 0u : 1u + rnd() % 200u) : t_count();
            memcpy(GP(gc[i] + 2u * j), &v, 2u);
        }
        G32(e) = gc[i];
        G32(e + 4u) = gw[i];
        G32(e + 8u) = gh[i];
    }
    tex = galloc(4u * (pitchd * (rows - 1u) + width) + 16u);
    fill(tex, 4u * (pitchd * (rows - 1u) + width) + 16u, 0);
    for (i = 0u; i < rows; ++i) {
        uint32_t c;
        for (c = 0u; c < width; ++c) {
            uint32_t a = tex + 4u * (i * pitchd + c), b3, x, y, q = rnd() % 10u;
            if (bench) {
                b3 = rnd() % 4u == 0u ? 0u : 1u + rnd() % 4u;
                x = rnd() % 64u;
                y = rnd() % 64u;
            } else {
                b3 = q < 3u ? 0u : q < 9u && reach != 0u ? 1u + rnd() % (reach < 8u ? reach : 8u) : rnd() % 256u;
                if (b3 != 0u && b3 - 1u < reach && b3 <= 8u && gw[b3 - 1u] != 0u && gh[b3 - 1u] != 0u && rnd() % 5u != 0u) {
                    x = rnd() % (gw[b3 - 1u] < 0x1000u ? gw[b3 - 1u] : 0x1000u);
                    y = rnd() % gh[b3 - 1u];
                    if (rnd() % 10u == 0u) x = gw[b3 - 1u] + rnd() % 3u;
                    if (rnd() % 10u == 0u) y = gh[b3 - 1u] + rnd() % 3u;
                } else {
                    x = rnd() % 0x1000u;
                    y = rnd() % 0x1000u;
                }
            }
            G32(a) = t_texel(b3, x & 0xfffu, y & 0xfffu, (int)swap);
        }
    }
    if (!bench) t_runs(tex, width, rows, pitchd);
    cap = bench ? 4096u : rnd() % 5u == 0u ? 0u : rnd() % 8u;
    size = bench ? 0u : cap != 0u ? rnd() % (cap + 1u) : 0u;
    if (!bench && rnd() % 16u == 0u) size = cap + rnd() % 3u;
    data = cap != 0u || size != 0u ? galloc(4u * (cap > size ? cap : size) + 8u) : (rnd() % 2u ? 0u : galloc(8u));
    obj = galloc(0x14u);
    if (reach != 0u && gw[0] != 0u && gh[0] != 0u && gw[0] < 0x1000u) {
        static const uint32_t at_s[5] = {0u, 4u, 8u, 0xcu, 0x28u}, at_o[3] = {8u, 0xcu, 0x10u}, at_t[5] = {0u, 4u, 8u, 0xcu, 0xeu};
        uint32_t to = 0u;
        if (kind == 1u) to = tex + 2u * (rnd() % (2u * width * rows + 1u)); /* cells over the texels */
        if (kind == 2u) to = obj + at_o[rnd() % 3u];                         /* over the object */
        if (kind == 3u) to = S + at_s[rnd() % 5u];                           /* over the frame */
        if (kind == 4u) to = grids + 16u * (rnd() % reach) + at_t[rnd() % 5u]; /* over the grid table */
        if (kind == 6u && data != 0u) data = gc[0] + 2u * (rnd() % (gw[0] * gh[0])); /* slots over cells */
        if (kind == 7u && reach > 1u && gw[1] * gh[1] <= gw[0] * gh[0]) G32(grids + 16u) = gc[0]; /* shared cells */
        if (kind == 18u) to = UNMAPPED;                                      /* counts fault in both */
        if (to != 0u) { /* one cell, put over what it is put over */
            G32(grids) = to;
            G32(grids + 4u) = 1u;
            G32(grids + 8u) = 1u;
        }
    }
    if (kind == 5u) { /* the one free slot over what the loop keeps */
        static const uint32_t at_s[5] = {0u, 4u, 8u, 0xcu, 0x28u};
        uint32_t q = rnd() % 3u, to = q == 0u ? tex + 4u * (rnd() % (width * rows + 1u)) : q == 1u ? S + at_s[rnd() % 5u] : obj + 0x10u;
        size = rnd() % 4u;
        cap = size + 1u;
        data = to - 4u * size;
    }
    if (kind == 9u && reach != 0u) obj = grids + 4u * (rnd() % (4u * reach - 4u + 1u)); /* object over the table */
    if (kind == 10u) tex = S + 4u * (rnd() % 10u);                                     /* texels over the frame */
    if (kind == 11u) { cap = 0u; size = 0u; data = 0u; }                               /* the first push allocates */
    if (kind == 16u) data = UNMAPPED;                                                  /* pushes fault in both */
    if (kind == 17u) tex = UNMAPPED;                                                   /* texels fault in both */
    G32(obj) = grids;
    G32(obj + 4u) = count;
    G32(obj + 8u) = cap;
    G32(obj + 0xcu) = size;
    G32(obj + 0x10u) = data;
    s->r[LM_ESI] = obj;
    G32(S + 0x20u) = SENTINEL;
    G32(S + width_at) = width;
    if ((at & 1u) == 0u) {
        s->r[LM_EAX] = kind == 12u ? 0u : tex;
        G32(S + 0x28u) = kind == 13u ? 0u : rows;
        G32(S + 0x1cu) = pitchd;
    } else {
        uint32_t r0 = rnd() % rows, c = 1u + rnd() % width;
        s->r[LM_EBX] = tex + 4u * (r0 * pitchd + c);
        s->r[LM_EBP] = width - c + 1u;
        G32(S + 0x14u) = tex + 4u * r0 * pitchd;
        G32(S + rows_at) = rows - r0;
        G32(S + 0x1cu) = 4u * pitchd;
        if (kind == 15u) s->r[LM_EBP] = 0u;
    }
    snprintf(g_case_note, sizeof g_case_note, "at %08x kind %u, %u x %u texels at %08x (pitch %u), %u grids at %08x, "
             "object %08x {cap %u, size %u, data %08x}, S %08x", s->entry, kind, width, rows, tex, pitchd, count, grids, obj,
             cap, size, data, S);
}

/* After a mismatch: the core alone from the case's snapshot (what it would hand back). */
static void tiles_dry(const start_state *s) {
    native_tiles_out o;
    int ran;
    restore();
    ran = native_tiles_run(g_c->pt, s->entry, s->r, &o);
    printf("  the core alone: %s at %08x after %u texels, %u pushes\n", ran ? "hands back" : "declines", ran ? o.eip : 0u,
           ran ? o.texels : 0u, ran ? o.pushes : 0u);
}

/* ---- 0x11357e10 (layer_blend.h) ------------------------------------------------------------------------------
 * A case starts at the resume point 0x11357e22 (after 0x101150a0) with ESP = S and runs to the `ret 4`, whose return
 * address [S+0x28] is SENTINEL: the final ESP is S + 0x30. With the stand-ins on, a case the core declines runs the
 * lifted body from the resume point, which sets its coverage: counted as handed to the lifted body. */
static uint32_t b_float(void) {
    static const uint32_t odd[] = {0x7fc00000u, 0xffc00001u, 0x7f800000u, 0xff800000u, 0x4f000000u, 0xcf000001u,
                                   0x00000001u, 0x80000000u, 0x00000000u, 0x7f7fffffu, 0x3f800000u, 0x43808000u};
    uint32_t q = rnd() % 10u;
    if (q == 0u) return odd[rnd() % (sizeof odd / sizeof odd[0])];
    if (q == 1u) return rnd();
    return fbits((float)(int)(rnd() % 600u) * 0.5f - (rnd() % 4u == 0u ? 100.0f : 0.0f) + (float)(rnd() % 256u) / 256.0f);
}

static uint16_t b_word(void) {
    static const uint16_t k[] = {0u, 1u, 0x7fffu, 0x8000u, 0xfffeu, 0xffffu};
    return rnd() % 4u == 0u ? k[rnd() % (sizeof k / sizeof k[0])] : (uint16_t)rnd();
}

static uint32_t b_factor(void) {
    static const uint32_t k[] = {0u, 1u, 0x80u, 0xffu, 0x100u, 0x101u, 0xffffffffu, 0x80000000u, 0x7fffffffu, 0x10000u};
    uint32_t q = rnd() % 8u;
    return q == 0u ? k[rnd() % (sizeof k / sizeof k[0])] : q == 1u ? rnd() : rnd() % 257u;
}

/* Kinds as test_native32.c's (0-7 ordinary, 8 no rows, 9 no elements, 10-16 the target over what the loop reads,
 * 17 ESI not the frame's this, 18 an MXCSR the core declines, 19 end below first: rows of elements to an unmapped
 * target, so that the lifted run ends at the first store), and 20-22 the layer bytes, the parameters or the target's
 * data unmapped (both fault alike). bench: 16 rows of 256 elements, two layers. */
/* A case whose target lies over what the loop reads (kinds 10-16) can change its own bounds (the rows, the elements
 * a row, the frame's counters), so its lifted run may take billions of instructions: every run of these makers ends
 * after BLEND_BUDGET lifted instructions, and both runs of a case the stand-in declines end alike. A case the core
 * runs is far shorter (an ordinary case: at most 6 rows of 24 elements), so the lifted run of one never reaches it. */
#define BLEND_BUDGET 20000000ull

static void make_blend(start_state *s, int bench) {
    static const uint32_t csrs[] = {0x9f80u, 0x1fc0u, 0x1f00u, 0x1d80u, 0x3f80u};
    uint32_t kind = bench ? 99u : rnd() % 23u, S, self, rows_at, first, n, width, stride, target, data, params, table, nl, i;
    uint32_t blend, ia, ib, shift[4], pairs[4], last;
    g_data_hi = DATA_LO;
    base_state(s, NATIVE_BLEND_RESUME, 4u);
    s->final_esp = s->esp0 + 0x30u;
    s->budget = BLEND_BUDGET;
    S = s->esp0;
    fill(S - 4u, 0x40u, 0);
    first = bench ? 0u : rnd() % 4u == 0u ? rnd() % 6u : rnd() % 3u;
    n = bench ? 16u : kind == 8u ? 0u : 1u + rnd() % 6u;
    width = bench ? 256u : kind == 9u ? 0u : kind != 19u && rnd() % 10u == 0u ? 0u : 1u + rnd() % 24u;
    stride = bench ? 256u : rnd() % 6u == 0u ? rnd() % (width + 1u) : width + rnd() % 3u;
    last = first + (n != 0u ? n - 1u : 0u);
    self = galloc(0x10u);
    rows_at = !bench && rnd() % 3u == 0u ? S + 0x30u + 4u * (rnd() % 4u) : galloc(8u);
    target = galloc(0x14u);
    data = galloc(4u * (stride * last + width) + 8u);
    fill(data, 4u * (stride * last + width) + 8u, 0);
    params = galloc(0x50u);
    fill(params, 0x50u, 0);
    nl = bench ? 2u : 1u + rnd() % 4u;
    table = galloc(0x48u * nl);
    fill(table, 0x48u * nl, 0);
    for (i = 0u; i < nl; ++i) {
        uint32_t sh = 0u, len;
        while ((1u << sh) < width && sh < 8u) ++sh;
        if (!bench) {
            sh += rnd() % 3u == 0u ? rnd() % 2u : 0u;
            if (rnd() % 8u == 0u) sh = rnd() % 3u;
        }
        shift[i] = sh | (!bench && rnd() % 4u == 0u ? rnd() & ~31u : 0u);
        len = 2u * ((last << sh) + width) + 4u;
        pairs[i] = galloc(len) + (!bench && rnd() % 3u == 0u ? 1u : 0u);
        fill(pairs[i], len - 1u, bench ? 0 : (int)(rnd() % 5u));
        G32(table + 0x48u * i + 0x10u) = pairs[i];
        G32(table + 0x48u * i + 0x18u) = shift[i];
    }
    ia = bench ? 0u : rnd() % nl;
    ib = bench ? 1u : rnd() % 3u == 0u ? ia : rnd() % nl;
    blend = galloc(0x10u);
    fill(blend, 0x10u, 0);
    G32(blend) = ia;
    G32(blend + 4u) = ib;
    G32(blend + 0xcu) = bench ? 0x80u : b_factor();
    *(uint16_t *)GP(params + 8u) = bench ? (uint16_t)0x100u : b_word();
    *(uint16_t *)GP(params + 0xau) = bench ? (uint16_t)0x200u : b_word();
    G32(params + 0x30u) = bench ? fbits(257.0f) : b_float();
    G32(params + 0x34u) = bench ? fbits(64.5f) : b_float();
    G32(params + 0x48u) = table;
    if (n != 0u && width != 0u) {
        uint32_t span = 4u * (stride * (n - 1u) + width), at = 0u;
        if (kind == 10u) at = S - 4u + 4u * (rnd() % 13u);
        if (kind == 11u) at = self + 4u * (rnd() % 4u);
        if (kind == 12u) at = params + (rnd() % 2u ? 8u : 0x30u + 4u * (rnd() % 2u));
        if (kind == 13u) at = blend + 4u * (rnd() % 4u);
        if (kind == 14u) at = table + 0x48u * ia + 0x10u + 4u * (rnd() % 3u);
        if (kind == 15u) at = pairs[ib] + 2u * ((first << (shift[ib] & 31u)) + rnd() % width);
        if (kind == 16u) at = rows_at + 4u * (rnd() % 2u);
        if (at != 0u) { /* a target dword on what the loop reads */
            data = at - 4u * stride * first - 4u * (rnd() % (span / 4u));
        }
    }
    if (kind == 20u) G32(table + 0x48u * ia + 0x10u) = UNMAPPED;
    if (kind == 21u) params = UNMAPPED;
    if (kind == 22u || kind == 19u) data = UNMAPPED; /* 19: about 4 billion rows, so the first store faults in both */
    G32(target + 4u) = stride;
    G32(target + 0x10u) = data;
    G32(self) = target;
    G32(self + 4u) = width;
    G32(self + 8u) = params;
    G32(self + 0xcu) = blend;
    s->r[LM_ESI] = self;
    G32(S + 0x24u) = kind == 17u ? self + 4u : self;
    G32(S + 0x28u) = SENTINEL;
    G32(S + 0x2cu) = rows_at;
    G32(rows_at) = first;
    G32(rows_at + 4u) = kind == 19u ? first - 1u - rnd() % 3u : first + n;
    if (!bench) {
        s->mxcsr = kind == 18u ? csrs[rnd() % (sizeof csrs / sizeof csrs[0])] : 0x1f80u | (rnd() % 4u == 0u ? rnd() % 64u : 0u);
    }
    snprintf(g_case_note, sizeof g_case_note, "kind %u, rows %u from %u, %u elements a row, stride %u, target data %08x, "
             "layers %u/%u of %u, S %08x, mxcsr %04x", kind, n, first, width, stride, data, ia, ib, nl, S, s->mxcsr);
}

/* ---- 0x11448aa0 (frustum_classify.h) --------------------------------------------------------------------------
 * A case starts at the resume point 0x11448b61 (after the virtual call) with ESP = F and runs to the `ret 0x14`, whose
 * return address [F+0x3c] is SENTINEL: the final ESP is F + 0x54. The xorps operand's image page (SIGN_PAGE) holds the
 * image's bytes. Kinds as test_native32.c's (0-7 ordinary, 8 no frustums, 9 more than 8, 10 odd floats, 11 arg5 with
 * every bit, 12 arg3 in the caller's stack, 13-16 a result dword over the frame, this, arg5 or the planes, 17 EDI not
 * arg3, 18 an MXCSR the core declines, 19 a sweep across a plane), and 20-21 this or arg3 unmapped (both fault
 * alike). bench: 6 frustums, each tested against its planes. */
#define SIGN_PAGE (NATIVE_FRUSTUM_SIGN & ~0xfffu)
static uint8_t g_sign_page[4096]; /* the image's bytes of SIGN_PAGE */

static uint32_t fr_val(float lo, float hi, int odd) {
    static const uint32_t k[] = {0x7fc00000u, 0xffc00001u, 0x7fa00000u, 0x7f800000u, 0xff800000u, 0x00000001u, 0x80000001u,
                                 0x007fffffu, 0x80000000u, 0x00000000u, 0x7f7fffffu, 0xff7fffffu};
    if (odd && rnd() % 12u == 0u) return k[rnd() % (sizeof k / sizeof k[0])];
    return fbits(lo + (hi - lo) * (float)(rnd() % 65536u) / 65536.0f);
}
static uint32_t fr_class(void) {
    static const uint32_t k[] = {0u, 1u, 2u, 2u, 3u, 3u, 3u, 4u, 0xffffffffu, 0x80000000u, 7u};
    return k[rnd() % (sizeof k / sizeof k[0])];
}

static void make_frustum(start_state *s, int bench) {
    static const uint32_t csrs[] = {0x9f80u, 0x1fc0u, 0x1f00u, 0x1d80u, 0x3f80u};
    uint32_t kind = bench ? 99u : rnd() % 22u, F, self, n, base, arg3, arg4, arg5, i, odd = kind == 10u;
    g_data_hi = DATA_LO;
    base_state(s, NATIVE_FRUSTUM_RESUME, 0x14u);
    s->final_esp = s->esp0 + 0x54u;
    s->budget = BLEND_BUDGET;
    F = s->esp0;
    fill(F - 0x40u, 0xc0u, 0);
    n = bench ? 6u : kind == 8u ? 0u : kind == 9u ? 9u + rnd() % 12u : rnd() % 9u;
    base = bench ? 0u : rnd() % 4u == 0u ? rnd() % 80u : rnd() % 4u == 0u ? rnd() : rnd() % 8u;
    self = galloc(0x780u + 0x60u * (n != 0u ? n : 1u));
    fill(self, 0x780u + 0x60u * (n != 0u ? n : 1u), 0);
    G32(self + 0x38u) = base;
    G32(self + 0x88u) = n;
    for (i = 0u; i < 6u * n; ++i) {
        const uint32_t q = self + 0x780u + 0x10u * i;
        G32(q) = bench ? fbits(i % 3u == 0u ? 1.0f : 0.0f) : fr_val(-1.0f, 1.0f, odd);
        G32(q + 4u) = bench ? fbits(i % 3u == 1u ? 1.0f : 0.0f) : fr_val(-1.0f, 1.0f, odd);
        G32(q + 8u) = bench ? fbits(i % 3u == 2u ? 1.0f : 0.0f) : fr_val(-1.0f, 1.0f, odd);
        G32(q + 0xcu) = bench ? fbits(50.0f) : fr_val(-8.0f, 8.0f, odd);
    }
    if (kind == 12u && n > 6u) n = 6u, G32(self + 0x88u) = n;
    arg3 = kind == 12u ? F + 0x54u + 4u * (rnd() % 3u) : galloc(0x28u + 4u * n);
    arg4 = rnd() % 2u ? rnd() : rnd() & ~4u;
    arg5 = bench || rnd() % 3u == 0u ? 0u : galloc(0x28u + 4u * n);
    if (kind == 11u && arg5 == 0u) arg5 = galloc(0x28u + 4u * n);
    G32(arg3) = bench ? 1u : fr_class();
    G32(arg3 + 0x20u) = rnd();
    G32(arg3 + 0x24u) = rnd();
    for (i = 0u; i < n; ++i) G32(arg3 + 8u + 4u * i) = rnd();
    if (arg5 != 0u) {
        G32(arg5 + 0x20u) = kind == 11u ? 0xffffffffu : rnd() % 3u == 0u ? 0u : rnd();
        G32(arg5 + 0x24u) = kind == 11u ? 0xffffffffu : rnd();
        for (i = 0u; i < n; ++i) G32(arg5 + 8u + 4u * i) = kind == 11u ? 2u + rnd() % 2u : fr_class();
    }
    if (n != 0u) {
        uint32_t over = 0u, wat;
        if (kind == 13u) over = F + 4u * (rnd() % 21u);
        if (kind == 14u) over = self + (rnd() % 2u ? 0x38u : 0x88u);
        if (kind == 15u && arg5 != 0u) over = arg5 + (rnd() % 2u ? 0x20u + 4u * (rnd() % 2u) : 8u + 4u * (rnd() % n));
        if (kind == 16u) over = self + 0x780u + 4u * (rnd() % (24u * n));
        if (over != 0u) {
            wat = rnd() % 3u;
            arg3 = over - (wat == 0u ? 0u : wat == 1u ? 0x20u + 4u * (rnd() % 2u) : 8u + 4u * (rnd() % n));
        }
        if (kind == 21u) arg3 = UNMAPPED;
    }
    G32(F + 8u) = bench ? fbits(1.0f) : fr_val(-4.0f, 4.0f, odd);
    G32(F + 0xcu) = bench ? fbits(0.5f) : fr_val(-4.0f, 4.0f, odd);
    G32(F + 0x10u) = bench ? fbits(0.25f) : fr_val(-4.0f, 4.0f, odd);
    G32(F + 0x20u) = bench ? fbits(2.0f) : fr_val(0.0f, 3.0f, odd);
    G32(F + 0x28u) = bench ? fbits(3.0f) : fr_val(-6.0f, 6.0f, odd);
    G32(F + 0x2cu) = bench ? fbits(-2.0f) : fr_val(-6.0f, 6.0f, odd);
    G32(F + 0x30u) = bench ? fbits(1.0f) : fr_val(-6.0f, 6.0f, odd);
    if (kind == 19u && n != 0u) {
        const uint32_t q = self + 0x780u;
        G32(q) = fbits(1.0f), G32(q + 4u) = 0u, G32(q + 8u) = 0u, G32(q + 0xcu) = 0u;
        G32(F + 0x30u) = fbits(-5.0f), G32(F + 0x20u) = fbits(1.0f), G32(F + 8u) = fbits(rnd() % 2u ? 8.0f : 1.0f);
    }
    G32(F + 0x34u) = kind == 20u ? UNMAPPED : self; /* kind 20: this unmapped, read at 0x11448bad */
    G32(F + 0x3cu) = SENTINEL;
    G32(F + 0x44u) = bench ? fbits(1.0f) : fr_val(0.0f, 2.0f, odd);
    G32(F + 0x48u) = arg3;
    G32(F + 0x4cu) = arg4;
    G32(F + 0x50u) = arg5;
    s->r[LM_EDI] = kind == 17u ? arg3 + 4u : arg3;
    if (!bench) {
        s->mxcsr = kind == 18u ? csrs[rnd() % (sizeof csrs / sizeof csrs[0])] : 0x1f80u | (rnd() % 4u == 0u ? rnd() % 64u : 0u);
    }
    snprintf(g_case_note, sizeof g_case_note, "kind %u, %u frustums from bit %u, this %08x, arg3 %08x, arg4 %08x, arg5 %08x, "
             "F %08x, mxcsr %04x", kind, n, base, self, arg3, arg4, arg5, F, s->mxcsr);
}

/* ---- 0x1038a6a0 (cell_pairs.h) ----------------------------------------------------------------------------------
 * A case starts at the entry or at one of the three resume points and runs to the `ret 4`, whose return address
 * ([S+0x3c]) is SENTINEL: the final ESP is S + 0x44. The lifted 0x101a2d50, 0x1038a450 and 0x11366550 run as the
 * function calls them (the allocator and free stubs for a grow); a kind-8 entry's virtual call goes to VCALL_FN, a
 * thiscall stub that pops its argument. The image's pages of the constants hold its bytes; 0x11bd17f8..0x11bd1800,
 * 0x11bd2484..0x11bd248c and the float pairs at 0x120351f0 the case's values. Kinds as test_native32.c's (0-7 ordinary,
 * 8 the vector's data over the bit set, 9 an other object is this, 10 two other objects overlap, 11 an other's pushed
 * fields over its own entry, 12 the vector's free slot over its count, 13 odd floats, 14 an MXCSR the core declines, 15
 * a full vector), and 16-20 unmapped: an other object, an entry, the vector's data, a cell's entry slot, the frame's
 * entry at the return of the virtual call (both fault alike). bench: from the entry, 4 cells of 6 entries, 8 others. */
#define PAIRS_RDATA_A 0x11750000u /* the page of 0x117506a0, 0x117506e8 and 0x1175076c */
#define PAIRS_RDATA_B 0x1176b000u /* the page of 0x1176b2e8 and 0x1176b35c */
#define PAIRS_GLOBALS 0x11bd1000u
#define PAIRS_T_LO 0x12035000u
#define PAIRS_T_HI 0x120b6000u
static uint8_t g_rdata_a[4096], g_rdata_b[4096]; /* the image's bytes of PAIRS_RDATA_A and PAIRS_RDATA_B */
static uint8_t g_binds_page[4096];                /* the image's bytes of BINDS_PAGE */

static float p_frand(void) {
    return (float)(rnd() >> 8) * (1.0f / 16777216.0f);
}

static uint32_t p_float(float lo, float hi, int odd) {
    static const uint32_t k[] = {0x7fc00000u, 0xffc00001u, 0x7fa00000u, 0x7f800000u, 0xff800000u,
                                 0x00000001u, 0x80000001u, 0x007fffffu, 0x80000000u, 0x00000000u};
    if (odd && rnd() % 12u == 0u) return k[rnd() % (sizeof k / sizeof k[0])];
    return fbits(lo + (hi - lo) * p_frand());
}

static uint32_t p_pos(float lo, float hi, int odd, int grid) {
    if (grid) return fbits(lo < 0.0f ? (float)((int)(rnd() % 5u) - 2) : 0.5f * (float)(rnd() % 5u));
    return p_float(lo, hi, odd);
}

static uint32_t p_mask(void) {
    static const uint32_t k[] = {0u, 0u, 0u, 0x400u, 0x800u, 0xc00u, 0x1000u, 0x1800u, 0x2000u, 0x2800u, 0x3000u, 0x40000000u,
                                 0x80000000u, 0x7ffe0000u};
    return rnd() % 8u == 0u ? rnd() : k[rnd() % (sizeof k / sizeof k[0])];
}

static uint32_t p_flags(void) {
    static const uint32_t bits[] = {1u, 2u, 4u, 0x20u, 0x80u, 0x200u, 0x8000u, 0x10000u};
    uint32_t f = 0u, i;
    if (rnd() % 10u == 0u) return rnd();
    for (i = 0u; i < 8u; ++i) {
        if (i < 3u ? rnd() % 4u != 0u : rnd() % (i == 4u || i == 6u ? 5u : 2u) == 0u) f |= bits[i];
    }
    return f;
}

static void p_obj450(uint32_t at, int odd) {
    uint32_t q = rnd() % 4u, obj, tab, i;
    if (q == 0u) {
        G32(at) = 0u;
        return;
    }
    obj = galloc(0x18u);
    tab = galloc(0x400u);
    G32(obj) = q == 1u ? rnd() % 3u : 1u;
    G32(obj + 4u) = p_float(-2.0f, 2.0f, odd);
    G32(obj + 8u) = p_float(-2.0f, 2.0f, odd);
    G32(obj + 0xcu) = rnd();
    G32(obj + 0x10u) = rnd();
    G32(obj + 0x14u) = tab;
    for (i = 0u; i < 0x100u; ++i) G32(tab + 4u * i) = p_float(0.0f, 4.0f, odd);
    G32(at) = obj;
}

static void p_tentry(uint32_t id, int odd) {
    G32(NATIVE_PAIRS_TABLE + 8u * id) = p_float(-1.0f, 1.0f, odd);
    G32(NATIVE_PAIRS_TABLE + 8u * id + 4u) = p_float(-1.0f, 1.0f, odd);
}

/* ---- 0x100ff8f0 (string_find.h) ------------------------------------------------------------------------
 * ECX: the string searched {length, ?, bytes}; [esp0+4] the string looked for; [esp0+8] the position. The needle is
 * mostly a piece of the string (sometimes changed in one byte, sometimes inside the string's own bytes, sometimes the
 * string itself), else random, empty or longer; small alphabets give partial matches. Rare cases: bytes at an
 * unmapped address (both runs fault where the search reads them, or the early answer reads none), and a length of 2^31
 * or more, which the core declines and the lifted function runs until it faults or its budget ends. */
static void make_find(start_state *s, int bench) {
    static const uint32_t alphabets[4] = {2u, 4u, 26u, 256u};
    uint32_t r = rnd() % 1000u, alphabet = bench ? 26u : alphabets[rnd() % 4u], hay_len, len, pos, hay_obj, nd_obj, hay;
    uint32_t needle, k;
    g_data_hi = DATA_LO;
    hay_len = bench ? 48u + rnd() % 64u : r < 80u ? 64u + rnd() % 3000u : rnd() % 10u == 0u ? 0u : rnd() % 80u;
    hay_obj = galloc(12u);
    nd_obj = galloc(12u);
    hay = galloc(hay_len + 16u);
    for (k = 0u; k < hay_len; ++k) GP(hay)[k] = (uint8_t)(alphabet == 256u ? rnd() : 'a' + rnd() % alphabet);
    len = hay_len != 0u ? rnd() % (hay_len + 1u) : 0u;
    if (len > 24u && rnd() % 4u != 0u) len = rnd() % 25u;
    if (!bench && r >= 600u && r < 650u) len = hay_len + 1u + rnd() % 8u; /* longer: the early answer */
    if (!bench && r >= 650u && r < 690u) len = 0u;
    needle = galloc(len + 16u);
    if (!bench && r >= 500u && r < 600u) {
        for (k = 0u; k < len; ++k) GP(needle)[k] = (uint8_t)(alphabet == 256u ? rnd() : 'a' + rnd() % alphabet);
    } else if (len != 0u && len <= hay_len) {
        memcpy(GP(needle), GP(hay + rnd() % (hay_len - len + 1u)), len);
        if (!bench && rnd() % 4u == 0u) GP(needle)[rnd() % len] ^= (uint8_t)(1u + rnd() % 255u);
    }
    if (!bench && r >= 690u && r < 760u && len <= hay_len) needle = hay + rnd() % (hay_len - len + 1u); /* inside the string */
    pos = bench || rnd() % 10u < 6u ? 0u : rnd() % (hay_len + 4u);
    if (!bench && r >= 760u && r < 800u) pos = rnd() % 2u ? hay_len + rnd() % 16u : 0xffffffffu - rnd() % 4u;
    G32(hay_obj) = hay_len;
    G32(hay_obj + 4u) = rnd();
    G32(hay_obj + 8u) = hay;
    G32(nd_obj) = len;
    G32(nd_obj + 4u) = rnd();
    G32(nd_obj + 8u) = needle;
    if (!bench && r >= 800u && r < 820u) G32(hay_obj + 8u) = UNMAPPED + (rnd() & 0xfffu); /* the string's bytes unmapped */
    if (!bench && r >= 820u && r < 840u) G32(nd_obj + 8u) = UNMAPPED + (rnd() & 0xfffu); /* the needle's bytes unmapped */
    if (!bench && r >= 840u && r < 850u) G32(hay_obj) = 0x80000000u + rnd() % 0x7fffffffu;
    if (!bench && r >= 850u && r < 860u) G32(nd_obj) = 0x80000000u + rnd() % 0x7fffffffu;
    if (!bench && r >= 860u && r < 880u) nd_obj = hay_obj; /* the string itself */
    base_state(s, NATIVE_FIND_ENTRY, 8u);
    s->r[LM_ECX] = hay_obj;
    s->budget = 20000000u; /* a huge length makes the lifted search run on through the data region */
    G32(s->esp0) = SENTINEL;
    G32(s->esp0 + 4u) = nd_obj;
    G32(s->esp0 + 8u) = pos;
}

/* ---- 0x100f28a0 (string_equals.h) ----------------------------------------------------------------------
 * [esp0+4] and [esp0+8] the two strings {length, ?, bytes}. Mostly equal bytes, or one byte changed, or different
 * lengths, random bytes, the same string twice, the same bytes twice, overlapping bytes; rare cases: bytes or a
 * string at an unmapped address (both runs fault alike, or the different lengths are found first), and equal lengths
 * of 2^31 or more, which the core declines and the lifted function runs until a byte differs, it faults or its
 * budget ends. The strings start at any address mod 256 (EAX keeps the upper 24 bits of where the loop stopped). */
static void make_eq(start_state *s, int bench) {
    static const uint32_t alphabets[4] = {2u, 4u, 26u, 256u};
    uint32_t r = rnd() % 1000u, alphabet = bench ? 26u : alphabets[rnd() % 4u], len, lenb, a_obj, b_obj, pa, pb, lb, k;
    g_data_hi = DATA_LO;
    (void)galloc(rnd() % 256u);
    len = bench ? 8u + rnd() % 40u : r < 80u ? 64u + rnd() % 3000u : rnd() % 10u == 0u ? 0u : rnd() % 80u;
    lenb = len;
    if (!bench && r >= 500u && r < 650u) {
        while (lenb == len) lenb = rnd() % 10u == 0u ? rnd() : rnd() % 90u;
    }
    a_obj = galloc(12u);
    b_obj = !bench && r >= 650u && r < 690u ? a_obj : galloc(12u);
    pa = galloc(len + 16u);
    for (k = 0u; k < len + 8u; ++k) GP(pa)[k] = (uint8_t)(alphabet == 256u ? rnd() : 'a' + rnd() % alphabet);
    pb = pa;
    if (!bench && r >= 720u && r < 760u) {
        pb = pa + rnd() % 9u; /* overlapping bytes */
    } else if (bench || r < 690u || r >= 720u) { /* 690-719: the same bytes twice (pb = pa) */
        lb = lenb > 100u && lenb != len ? 100u : lenb; /* different lengths: the bytes are not read */
        pb = galloc(lb + 16u);
        if (!bench && r >= 400u && r < 650u) {
            for (k = 0u; k < lb; ++k) GP(pb)[k] = (uint8_t)(alphabet == 256u ? rnd() : 'a' + rnd() % alphabet);
        } else {
            memcpy(GP(pb), GP(pa), len);
            if (len != 0u && !bench && ((r >= 300u && r < 400u) || (r < 80u && rnd() % 2u))) {
                GP(pb)[rnd() % 3u == 0u ? (rnd() % 2u ? 0u : len - 1u) : rnd() % len] ^= (uint8_t)(1u + rnd() % 255u);
            }
        }
    }
    G32(a_obj) = len;
    G32(a_obj + 4u) = rnd();
    G32(a_obj + 8u) = pa;
    if (b_obj != a_obj) {
        G32(b_obj) = lenb;
        G32(b_obj + 4u) = rnd();
        G32(b_obj + 8u) = pb;
    }
    if (!bench && r >= 800u && r < 820u) G32(a_obj + 8u) = UNMAPPED + (rnd() & 0xfffu); /* a's bytes unmapped */
    if (!bench && r >= 820u && r < 840u && b_obj != a_obj) G32(b_obj + 8u) = UNMAPPED + (rnd() & 0xfffu); /* b's */
    if (!bench && r >= 840u && r < 860u) {
        G32(a_obj) = 0x80000000u + rnd() % 0x7fffffffu;
        G32(b_obj) = G32(a_obj);
    }
    base_state(s, NATIVE_EQ_ENTRY, 0u);
    s->budget = 20000000u; /* a huge length makes the lifted loop run on through the data region */
    G32(s->esp0) = SENTINEL;
    G32(s->esp0 + 4u) = !bench && r >= 860u && r < 870u ? UNMAPPED + (rnd() & 0xfffu) : a_obj; /* a string unmapped */
    G32(s->esp0 + 8u) = b_obj;
}

static void make_pairs(start_state *s, int bench) {
    uint32_t kind = bench ? 99u : rnd() % 21u, S, self, arg, cells, count, i, j, nothers, others[8], ids[8], start, eip;
    uint32_t cur_cell, cur_e, cur_i, vcap, vcount, data, ncand = 0u, cand_e[64], cand_c[64], cand_i[64], bad_at = 0u;
    int odd = kind == 13u, over_used = 0, grid = !bench && rnd() % 2u == 0u;
    g_data_hi = DATA_LO;
    base_state(s, NATIVE_PAIRS_ENTRY, 4u);
    s->budget = BLEND_BUDGET;
    S = s->esp0 - 0x3cu;
    fill(S - 0x100u, 0x150u, 0);
    self = galloc(0xd0u);
    fill(self, 0xd0u, 0);
    GP(self + 0x38u)[0] = (uint8_t)(bench ? 1u : rnd() % 10u == 0u ? 0u : 1u + rnd() % 255u);
    G32(self + 0x40u) = bench ? 0x7u : rnd() % 10u == 0u ? p_flags() & ~0x287u : p_flags();
    G32(self + 0x34u) = rnd();
    GP(self + 0x3bu)[0] = (uint8_t)(rnd() % 2u);
    G32(self + 0x44u) = bench ? 0u : p_mask();
    G32(self + 0x4cu) = rnd() % 3u == 0u ? 0u : 1u + rnd() % 3u;
    for (i = 0x50u; i <= 0x58u; i += 4u) G32(self + i) = p_pos(-3.0f, 3.0f, odd, grid);
    G32(self + 0x5cu) = p_pos(0.0f, 4.0f, odd, grid);
    G32(self + 0x60u) = p_pos(0.0f, 4.0f, odd, grid);
    p_obj450(self + 0x64u, odd);
    *(uint16_t *)GP(self + 0x68u) = (uint16_t)(rnd() % 4u == 0u ? rnd() : rnd() % 96u);
    p_tentry(*(uint16_t *)GP(self + 0x68u), odd);
    for (i = 0x6cu; i <= 0xa0u; i += 4u) G32(self + i) = p_float(-2.0f, 2.0f, odd);
    G32(self + 0x94u) = rnd() % 3u == 0u ? 0u : rnd() % 5u;
    G32(self + 0xb4u) = rnd() % 3u;
    nothers = bench ? 8u : 1u + rnd() % 6u;
    for (j = 0u; j < nothers; ++j) {
        uint32_t o = galloc(0x80u);
        if (kind == 9u && j == 0u) o = self;
        if (kind == 10u && j == 1u) o = others[0] + 4u * (1u + rnd() % 8u);
        others[j] = o;
        ids[j] = bench ? j : kind == 12u ? 8u + rnd() % 88u : rnd() % 4u == 0u ? rnd() & 0xffffu : rnd() % 96u;
        if (o == self) continue;
        fill(o, 0x80u, 0);
        GP(o)[0] = (uint8_t)(bench ? 1u : rnd() % 6u == 0u ? rnd() % 3u : 1u);
        GP(o + 1u)[0] = (uint8_t)(bench ? 0u : rnd() % 6u == 0u ? 1u : 0u);
        GP(o + 2u)[0] = (uint8_t)(bench ? 0u : rnd() % 3u == 0u ? 1u : rnd() % 4u == 0u ? 2u : 0u);
        GP(o + 3u)[0] = (uint8_t)(rnd() % 2u);
        G32(o + 8u) = bench ? 0x7u : p_flags();
        G32(o + 0xcu) = bench ? 0u : rnd() % 3u == 0u ? G32(self + 0x44u) : p_mask();
        G32(o + 0x10u) = rnd() % 8u == 0u ? G32(self + 0x34u) : rnd();
        G32(o + 0x14u) = rnd() % 3u == 0u ? 0u : 1u + rnd() % 3u;
        for (i = 0x18u; i <= 0x20u; i += 4u) G32(o + i) = p_pos(-3.0f, 3.0f, odd, grid);
        G32(o + 0x24u) = p_pos(0.0f, 4.0f, odd, grid);
        G32(o + 0x28u) = p_pos(0.0f, 4.0f, odd, grid);
        p_obj450(o + 0x2cu, odd);
        *(uint16_t *)GP(o + 0x30u) = (uint16_t)(rnd() % 4u == 0u ? rnd() : rnd() % 96u);
        p_tentry(*(uint16_t *)GP(o + 0x30u), odd);
        for (i = 0x34u; i <= 0x68u; i += 4u) G32(o + i) = p_float(-2.0f, 2.0f, odd);
        G32(o + 0x5cu) = rnd() % 3u == 0u ? 0u : rnd() % 5u;
        G32(o + 0x7cu) = rnd() % 3u;
    }
    G32(self + 0x48u) = rnd() % 8u == 0u ? ids[0] | (rnd() << 16) : rnd();
    arg = galloc(0x2010u);
    memset(GP(arg), 0, 0x2000u);
    for (j = 0u; j < nothers && !bench; ++j) {
        if (rnd() % 4u == 0u) G32(arg + 4u * (ids[j] >> 5)) |= 1u << (ids[j] & 31u);
    }
    vcap = bench ? 4096u : rnd() % 6u == 0u ? 0u : 1u + rnd() % 64u;
    vcount = vcap == 0u ? 0u : bench ? 0u : kind == 15u ? vcap : rnd() % vcap;
    if (kind == 12u) {
        vcount = rnd() % 8u;
        vcap = vcount + 1u;
    }
    data = vcap != 0u ? galloc(2u * vcap) : rnd() % 2u ? galloc(4u) : 0u;
    if (kind == 8u && vcap != 0u) data = arg + 4u * (rnd() % 0x7f0u) - 2u * vcount;
    if (kind == 12u) data = arg + 0x2008u - 2u * vcount;
    if (kind == 18u) data = UNMAPPED;
    G32(arg + 0x2004u) = vcap;
    G32(arg + 0x2008u) = vcount;
    G32(arg + 0x200cu) = data;
    G32(0x11bd17f8u) = p_float(0.0f, 2.0f, odd);
    *(uint16_t *)GP(0x11bd17fcu) = (uint16_t)rnd();
    G32(0x11bd2484u) = rnd();
    G32(0x11bd2488u) = rnd();
    count = bench ? 4u : rnd() % 8u == 0u ? 0u : 1u + rnd() % 4u;
    cells = galloc(0x1cu * (count != 0u ? count : 1u));
    fill(cells, 0x1cu * (count != 0u ? count : 1u), 0);
    G32(self + 0xc8u) = cells;
    G32(self + 0xccu) = count;
    for (i = 0u; i < count; ++i) {
        uint32_t cell = cells + 0x1cu * i, slot = galloc(4u), n = bench ? 6u : rnd() % 5u, prev = slot;
        int cell_in = 0;
        G32(cell + 0x18u) = kind == 19u && i == count - 1u ? UNMAPPED : slot;
        G32(slot) = 0u;
        for (j = 0u; j < n; ++j) {
            uint32_t e, k = bench ? (i * 6u + j) % nothers : rnd() % nothers;
            if (!bench && !cell_in && rnd() % 10u == 0u) {
                e = cell;
                cell_in = 1;
            } else {
                e = galloc(0x18u);
                if (kind == 11u && !over_used && others[k] != self && (kind != 10u || k != 1u)) {
                    e = others[k] + 0x54u;
                    over_used = 1;
                }
                G32(e) = bench ? 0u : rnd() % 6u == 0u ? 8u : rnd() % 3u;
                G32(e + 4u) = ids[k] | (rnd() << 16);
                G32(e + 8u) = kind == 16u && bad_at == 0u ? UNMAPPED : others[k];
                if (kind == 16u) bad_at = e;
                if (G32(e) == 8u) {
                    uint32_t obj = galloc(4u), vt = galloc(0x4cu);
                    G32(e + 0xcu) = obj;
                    G32(obj) = vt;
                    G32(vt + 0x48u) = VCALL_FN;
                }
            }
            G32(prev == slot ? slot : prev + 0x14u) = e;
            prev = e;
            if (e != cell && ncand < 64u) {
                cand_e[ncand] = e;
                cand_c[ncand] = cell;
                cand_i[ncand] = i;
                ++ncand;
            }
        }
        G32(prev == slot ? slot : prev + 0x14u) = kind == 17u && i == 0u ? UNMAPPED : 0u;
    }
    start = bench || ncand == 0u ? 0u : rnd() % 4u;
    if (kind == 20u && ncand != 0u) start = 3u;
    if (start != 0u) {
        j = rnd() % ncand;
        cur_e = cand_e[j];
        cur_cell = cand_c[j];
        cur_i = cand_i[j];
        G32(S + 0x18u) = G32(self + 0x34u);
        G32(S + 0x1cu) = cur_i;
        G32(S + 0x30u) = cur_cell;
        G32(S + 0x34u) = kind == 20u ? UNMAPPED : cur_e;
        GP(S + 0x3au)[0] = (uint8_t)(rnd() % 2u);
        s->r[LM_ESI] = G32(cur_e + 8u);
        s->r[LM_EDI] = self;
        if (start == 2u) {
            for (i = 0x20u; i <= 0x2cu; i += 4u) G32(S + i) = p_float(-4.0f, 16.0f, odd);
            s->r[LM_EAX] = (rnd() & ~0xffu) | (rnd() % 3u == 0u ? 0u : 1u);
        } else if (start == 1u) {
            G32(S + 0x2cu) = G32(cur_e + 4u);
        }
    }
    eip = start == 0u ? NATIVE_PAIRS_ENTRY : start == 1u ? NATIVE_PAIRS_RESUME_PUSH : start == 2u ? NATIVE_PAIRS_RESUME_PAIR
                                                                                                  : NATIVE_PAIRS_RESUME_KIND8;
    s->entry = eip;
    s->esp0 = start == 0u ? S + 0x3cu : start == 2u ? S - 0x28u : S;
    s->r[LM_ESP] = s->esp0;
    s->final_esp = S + 0x44u;
    G32(S + 0x3cu) = SENTINEL;
    G32(S + 0x40u) = arg;
    if (start == 0u) s->r[LM_ECX] = self;
    if (!bench) {
        s->mxcsr = kind == 14u ? (rnd() % 2u ? 0x9f80u : 0x1f00u | rnd() % 64u) : 0x1f80u | (rnd() % 4u == 0u ? rnd() % 64u : 0u);
    }
    snprintf(g_case_note, sizeof g_case_note, "kind %u, from %08x, %u cells, %u others, vector %u/%u at %08x, S %08x, mxcsr %04x",
             kind, eip, count, nothers, vcount, vcap, data, S, s->mxcsr);
}

/* ---- 0x103c0230 (terrain_sample.h) ----------------------------------------------------------------------
 * From the entry to `ret 4` (ESP esp0 + 8), a grid of (largest << shift) + largest + 1 cells in the data region and
 * the point beside it. Kinds: 1-2 odd floats in the point or in the grid's offset, cell size and scale; 3 indices that
 * wrap (a bias of -2..2, a shift whose high bits are set, the largest index 0xfffffffe or 0xffffffff, so a negative
 * index is not clamped and q + 1 wraps; the cells around the grid's data); 4 cells not mapped (both fault); 5-7 the
 * point, the grid or the cells over the frame [esp0 - 0x1c, esp0 + 8), which the core declines (the cells after its
 * roundings). ST7 in use, an FCW with an exception unmasked or an MXCSR off its default: the glue declines. */
static void make_bilin(start_state *s, int bench) {
    static const uint16_t fcws[] = {0x027fu, 0x007fu, 0x037fu, 0x0e7fu, 0x067fu, 0x0a7fu, 0x027eu};
    static const uint32_t csrs[] = {0x1f80u, 0x1f80u, 0x1f80u, 0x1f80u, 0x9f80u, 0x3f80u, 0x1fc0u, 0x1f00u, 0x1f81u, 0x1fa0u};
    uint32_t grid, point, data, largest, shift, ncells, i, kind = bench ? 0u : rnd() % 24u, lo;
    float cs = bench ? 1.0f : (float)(1u + rnd() % 8u) * 0.5f, off = bench ? 0.0f : (float)(int)(rnd() % 64u) - 32.0f;
    float span;
    if (kind > 7u) kind = 0u;
    g_data_hi = DATA_LO;
    largest = bench ? 15u : kind == 7u ? rnd() % 2u : rnd() % 40u;
    for (shift = 0u; (1u << shift) <= largest; ++shift) {
    }
    if (!bench) shift += rnd() % 2u;
    ncells = (largest << shift) + largest + 1u;
    grid = galloc(0x28u);
    fill(grid, 0x28u, 0);
    data = galloc(8u * ncells + 8u * 80u) + 8u * 40u; /* 40 cells of slack each side (kind 3) */
    fill(data - 8u * 40u, 8u * ncells + 8u * 80u, 0);
    for (i = 0u; i < ncells; ++i) {
        G32(data + 8u * i) = bench || rnd() % 16u != 0u ? fbits((float)(int)(rnd() % 2001u) * 0.05f - 50.0f) : odd_float();
    }
    G32(grid) = kind == 4u ? UNMAPPED : data;
    G32(grid + 8u) = shift;
    G32(grid + 0x10u) = bench || rnd() % 4u != 0u ? 0u : rnd() % 9u - 4u;
    G32(grid + 0x14u) = largest;
    G32(grid + 0x1cu) = fbits(off);
    G32(grid + 0x20u) = fbits(cs);
    G32(grid + 0x24u) = fbits(1.0f / cs);
    point = galloc(8u);
    span = (float)largest + 6.0f;
    G32(point) = fbits(off + ((float)(rnd() % (uint32_t)span) - 2.0f + (float)(rnd() % 64u) * (1.0f / 64.0f)) * cs);
    G32(point + 4u) = fbits(off + ((float)(rnd() % (uint32_t)span) - 2.0f + (float)(rnd() % 64u) * (1.0f / 64.0f)) * cs);
    if (kind == 1u) G32(point + 4u * (rnd() % 2u)) = odd_float();
    if (kind == 2u) G32(grid + 0x1cu + 4u * (rnd() % 3u)) = odd_float();
    if (kind == 3u) {
        G32(grid + 8u) = (rnd() & ~31u) | rnd() % 3u;
        G32(grid + 0x10u) = rnd() % 5u - 2u;
        G32(grid + 0x14u) = 0xfffffffeu | (rnd() & 1u);
        G32(grid + 0x1cu) = fbits(0.0f);
        G32(grid + 0x20u) = fbits(1.0f);
        G32(grid + 0x24u) = fbits(1.0f);
        G32(point) = fbits((float)(int)(rnd() % 7u) - 3.0f + (float)(rnd() % 4u) * 0.25f);
        G32(point + 4u) = fbits((float)(int)(rnd() % 7u) - 3.0f + (float)(rnd() % 4u) * 0.25f);
    }
    base_state(s, BILIN_ENTRY, 4u);
    lo = s->esp0 - 0x1cu;
    if (kind == 5u) point = lo - 4u + 4u * (rnd() % 10u);
    if (kind == 6u) grid = lo - 0x24u + 4u * (rnd() % 17u);
    if (kind == 7u) G32(grid) = lo - 4u + 4u * (rnd() % 10u);
    s->r[LM_ECX] = grid;
    G32(s->esp0) = SENTINEL;
    G32(s->esp0 + 4u) = point;
    if (!bench) {
        if (rnd() % 16u == 0u) {
            uint32_t k;
            s->x87_depth = 6u + rnd() % 3u; /* 8: ST7 in use at entry */
            for (k = 0u; k < 8u; ++k) s->x87_vals[k] = fbits((float)(k + 1u));
        }
        s->fcw = rnd() % 3u == 0u ? fcws[rnd() % (sizeof fcws / sizeof fcws[0])] : 0x027fu;
        s->mxcsr = rnd() % 3u == 0u ? csrs[rnd() % (sizeof csrs / sizeof csrs[0])] : 0x1f80u;
    }
    snprintf(g_case_note, sizeof g_case_note, "kind %u, grid %08x (data %08x shift %08x bias %08x largest %08x), point %08x, "
             "esp0 %08x, fcw %04x mxcsr %04x depth %u", kind, grid, G32(grid), G32(grid + 8u), G32(grid + 0x10u),
             G32(grid + 0x14u), point, s->esp0, s->fcw, s->mxcsr, s->x87_depth);
}

/* ---- 0x10d99350 (unit_attribute.h) ------------------------------------------------------------------------
 * ECX the unit, [esp0+4] attr_id. Kinds: 0-1 the early return (attr_id 0x22 or more, signed; the unit sometimes
 * unmapped, which it does not read), 2 a negative attr_id (word_idx 0x3ffffff, the address wraps), 3 the first qword
 * at esp0 - 24 .. esp0 + 4 (over the pushed registers [esp0 - 12, esp0): declined), 4 the unit unmapped (declined, the
 * lifted function faults), 5-6 the bit in the first qword, 7 in the second, 8 in both, 9 in neither. */
static void make_attr(start_state *s, int bench) {
    uint32_t kind = bench ? 5u : rnd() % 10u, self, attr_id, bit, base, w[4], k;
    g_data_hi = DATA_LO;
    base_state(s, NATIVE_ATTR_ENTRY, 4u);
    if (kind <= 1u) {
        attr_id = rnd() % 3u == 0u ? 0x22u : rnd() % 2u ? 0x22u + rnd() % 100u : 0x7fffffffu - rnd() % 16u;
        self = rnd() % 2u ? galloc(0x100u) : UNMAPPED;
    } else if (kind == 2u) {
        attr_id = 0xffffffffu - rnd() % 64u;
        self = galloc(0x110u) - ((attr_id >> 6) << 3);
    } else if (kind == 3u) {
        attr_id = rnd() % 0x22u;
        self = s->esp0 - 0xe8u - 24u + 4u * (rnd() % 8u);
    } else if (kind == 4u) {
        attr_id = rnd() % 0x22u;
        self = UNMAPPED + (rnd() & 0xff0u);
    } else {
        attr_id = bench ? 12u : rnd() % 0x22u;
        self = galloc(0x110u);
        fill(self, 0x110u, 0);
    }
    bit = attr_id & 63u;
    if (kind == 2u || kind >= 5u) {
        base = self + ((attr_id >> 6) << 3) + 0xe8u;
        for (k = 0u; k < 4u; ++k) {
            w[k] = rnd() % 4u == 0u ? 0u : rnd();
        }
        w[bit >> 5] &= ~(1u << (bit & 31u));
        w[2u + (bit >> 5)] &= ~(1u << (bit & 31u));
        k = kind == 2u ? rnd() % 4u : kind <= 6u ? 1u : kind == 7u ? 2u : kind == 8u ? 3u : 0u;
        if (k & 1u) w[bit >> 5] |= 1u << (bit & 31u);
        if (k & 2u) w[2u + (bit >> 5)] |= 1u << (bit & 31u);
        for (k = 0u; k < 4u; ++k) {
            G32(base + 4u * k) = w[k];
        }
    }
    s->r[LM_ECX] = self;
    G32(s->esp0) = SENTINEL;
    G32(s->esp0 + 4u) = attr_id;
    snprintf(g_case_note, sizeof g_case_note, "kind %u, unit %08x, attr_id %08x, eax %08x, esp0 %08x", kind, self, attr_id,
             s->r[LM_EAX], s->esp0);
}

/* ---- 0x10d9a080 (db_find_row.h) ---------------------------------------------------------------------------
 * ECX the table ([+0x10] count, [+0x14] the pointer array), [esp0+4] key_c, [esp0+8] key_4. Kinds: 0 an empty array
 * (count 0, or 0x40000000 times 1-3, when the array is not read), 1-3 a match first, inside, last, 4 none, 5 rows with
 * key_c only, 6 two matches, 7 elements sharing rows, 8 the array over the pushed registers [esp0 - 8, esp0) (declined),
 * 9 a row field over them (declined when the search reaches it), 10 a count of 0x40000000 or more whose array is not
 * empty (declined), 11 a row unmapped (declined when the search reaches it; the lifted function faults). */
static void make_dbfind(start_state *s, int bench) {
    uint32_t kind = bench ? 2u : rnd() % 12u, self, arr, count, n_el, i, hit, hit2;
    uint32_t key_c = rnd(), key_4 = rnd();
    g_data_hi = DATA_LO;
    base_state(s, NATIVE_DBFIND_ENTRY, 8u);
    self = galloc(0x20u);
    fill(self, 0x20u, 0);
    n_el = bench ? 16u : kind == 0u ? 0u : kind == 6u ? 2u + rnd() % 23u : 1u + rnd() % 24u;
    count = kind == 0u && rnd() % 3u == 0u ? 0x40000000u * (1u + rnd() % 3u) : kind == 10u ? 0x40000000u * (1u + rnd() % 3u) + n_el
                                                                                            : n_el;
    hit = bench ? 8u : kind == 1u ? 0u : kind == 3u ? n_el - 1u : kind == 6u ? rnd() % (n_el - 1u) : n_el != 0u ? rnd() % n_el : 0u;
    hit2 = kind == 6u ? n_el - 1u : 0xffffffffu;
    arr = n_el != 0u ? galloc(4u * n_el) : count != 0u ? rnd() : rnd() % 2u ? 0u : galloc(4u);
    for (i = 0u; i < n_el; ++i) {
        uint32_t row = kind == 7u && i != 0u && rnd() % 2u ? G32(arr + 4u * (rnd() % i)) : galloc(0x14u), rc, r4;
        if (kind == 11u && i == hit) {
            row = UNMAPPED + (rnd() & 0xff0u);
        } else if (kind == 9u && i == hit) {
            row = rnd() % 2u ? s->esp0 - 8u - 0xcu + 4u * (rnd() % 2u) : s->esp0 - 8u; /* +0xc over it; or +0xc = key_c, +4 over it */
        }
        G32(arr + 4u * i) = row;
        if (row < DATA_LO || row >= g_data_hi) {
            continue;
        }
        rc = rnd();
        r4 = rnd();
        if (rc == key_c && r4 == key_4) rc ^= 1u;
        if ((bench || (kind >= 1u && kind <= 3u) || kind == 6u || kind == 7u) && (i == hit || i == hit2)) {
            rc = key_c;
            r4 = key_4;
        } else if (kind == 5u && rnd() % 2u == 0u) {
            rc = key_c;
            r4 = key_4 ^ (1u + rnd() % 255u);
        }
        G32(row + 4u) = r4;
        G32(row + 0xcu) = rc;
    }
    if (kind == 8u) {
        arr = s->esp0 - 4u - 4u * (rnd() % (n_el + 1u));
    }
    G32(self + 0x10u) = count;
    G32(self + 0x14u) = arr;
    s->r[LM_ECX] = self;
    G32(s->esp0) = SENTINEL;
    G32(s->esp0 + 4u) = key_c;
    G32(s->esp0 + 8u) = key_4;
    snprintf(g_case_note, sizeof g_case_note, "kind %u, table %08x, array %08x, count %08x, keys %08x %08x, esp0 %08x", kind,
             self, arr, count, key_c, key_4, s->esp0);
}

/* ---- 0x11450ea0 (matrix_inverses.h) ---------------------------------------------------------------------------
 * A case starts at the resume point 0x114510e9 (the return of the virtual call 0x114510e3) with ESP = E and runs to the
 * first call of 0x113e0990 (start_state.stop): the final ESP is E - 8, the call's return address at [E-8]. The lifted
 * leaf 0x115b4c90 runs from the table; the constants' image pages (TABLE_PAGE, SIGN_PAGE, MINV_MONE_PAGE,
 * MINV_EPS_PAGE) hold the image's bytes. Kinds as test_native32.c's (0-3 ordinary, 4 random floats, 5 odd floats, 6 a
 * singular product, 7 |det M| at the threshold, 8 scales the product cancels, 9 a tiny det P or det V, 10 det P =
 * FLT_MIN, 11 a store over the frame, the other's rows or a count, 12 V's rows stored over M, 13 a written range over
 * a dword that decides (declined), 14 an MXCSR the core declines, half with odd floats, 15 sticky MXCSR flags), and
 * 16-17 arg2's slot or a destination row or count unmapped (declined). bench: a view and a projection matrix, three
 * inverses, both stores. */
#define MINV_MONE_PAGE (NATIVE_MINV_MONE & ~0xfffu) /* 0x11740000: in the 64 KiB block of SIGN_PAGE */
#define MINV_EPS_PAGE (NATIVE_MINV_EPS & ~0xfffu)   /* 0x11758000: in the 64 KiB block of PAIRS_RDATA_A */
static uint8_t g_mone_page[4096], g_eps_page[4096]; /* the image's bytes of those pages */

static float mv_rand(void) {
    return (float)(rnd() % 65536u) / 65536.0f;
}
static void mv_put(uint32_t a, const float m[16]) {
    uint32_t i;
    for (i = 0u; i < 16u; ++i) G32(a + 4u * i) = fbits(m[i]);
}
static void mv_fill(float m[16], float lo, float hi) {
    uint32_t i;
    for (i = 0u; i < 16u; ++i) m[i] = lo + (hi - lo) * mv_rand();
}
static void mv_diag(float m[16], float a, float b, float c, float d) {
    memset(m, 0, 16u * sizeof m[0]);
    m[0] = a, m[5] = b, m[10] = c, m[15] = d;
}
static float mv_unit(float v[3]) { /* v made unit length; 0 when it was too short */
    float n = v[0] * v[0] + v[1] * v[1] + v[2] * v[2], w;
    if (n < 1e-6f) return 0.0f;
    w = 1.0f / _mm_cvtss_f32(_mm_sqrt_ss(_mm_set_ss(n)));
    v[0] *= w, v[1] *= w, v[2] *= w;
    return 1.0f;
}
static void mv_view(float m[16]) { /* orthonormal rows (Gram-Schmidt) and a translation in row 3 */
    float a[3], b[3], d;
    uint32_t i;
    do {
        for (i = 0u; i < 3u; ++i) a[i] = mv_rand() - 0.5f, b[i] = mv_rand() - 0.5f;
        d = a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
        for (i = 0u; i < 3u; ++i) b[i] -= d * a[i] / (a[0] * a[0] + a[1] * a[1] + a[2] * a[2] + 1e-30f);
    } while (mv_unit(a) == 0.0f || mv_unit(b) == 0.0f);
    m[0] = a[0], m[1] = a[1], m[2] = a[2], m[3] = 0.0f;
    m[4] = b[0], m[5] = b[1], m[6] = b[2], m[7] = 0.0f;
    m[8] = a[1] * b[2] - a[2] * b[1], m[9] = a[2] * b[0] - a[0] * b[2], m[10] = a[0] * b[1] - a[1] * b[0], m[11] = 0.0f;
    for (i = 12u; i < 15u; ++i) m[i] = 2000.0f * mv_rand() - 1000.0f;
    m[15] = 1.0f;
}
static void mv_proj(float m[16]) { /* a perspective projection */
    float xs = 0.5f + 2.0f * mv_rand(), ys = 0.5f + 2.0f * mv_rand(), zn = 0.05f + mv_rand(), zf = zn + 10.0f + 5000.0f * mv_rand();
    memset(m, 0, 16u * sizeof m[0]);
    m[0] = xs, m[5] = ys, m[10] = zf / (zf - zn), m[11] = 1.0f, m[14] = -zn * zf / (zf - zn);
}
static float mv_pow10(int e) {
    double v = 1.0;
    for (; e > 0; --e) v *= 10.0;
    for (; e < 0; ++e) v /= 10.0;
    return (float)v;
}

static void make_minv(start_state *s, int bench) {
    static const uint32_t csrs[] = {0x9f80u, 0x1fc0u, 0x1f00u, 0x1d80u, 0x3f80u, 0x5f80u};
    static const uint32_t odd[] = {0x7fc00000u, 0xffc00001u, 0x7fa00000u, 0x7f800000u, 0xff800000u, 0x00000001u, 0x80000001u,
                                   0x007fffffu, 0x80000000u, 0x00000000u, 0x7f7fffffu, 0xff7fffffu};
    uint32_t kind = bench ? 99u : rnd() % 18u, sub = rnd() % 8u, E, ebp, arg2, o1, o2, dst1, dst2, cnt1, cnt2, f1, f2, i;
    float V[16], P[16], A[16], B[16], S[4];
    g_data_hi = DATA_LO;
    base_state(s, NATIVE_MINV_RESUME, 0u);
    E = STACK_LO + STACK_SIZE - 0x400u - 4u * (rnd() % 32u);
    ebp = E + 0x1b0u + 4u * (rnd() % 8u);
    s->esp0 = E;
    s->r[LM_ESP] = E;
    s->r[LM_EBP] = ebp;
    s->stop = NATIVE_MINV_EXIT;
    s->final_esp = E - 8u;
    s->budget = BLEND_BUDGET;
    fill(E - 0x40u, 0x240u, 0);
    switch (kind) {
    case 4:
        mv_fill(V, -2.0f, 2.0f), mv_fill(P, -2.0f, 2.0f);
        break;
    case 6:
        mv_view(V), mv_proj(P);
        P[3] = P[7] = P[11] = P[15] = 0.0f;
        break;
    case 7:
        mv_diag(V, 1.0f, 1.0f, 1.0f, 1.0f);
        mv_diag(P, sub & 1u ? 0.001f : 0.0011f, 1.0f, 1.0f, 1.0f);
        break;
    case 8:
        mv_fill(A, -2.0f, 2.0f), mv_fill(B, -2.0f, 2.0f);
        for (i = 0u; i < 4u; ++i) S[i] = mv_pow10((int)(rnd() % 71u) - 35);
        for (i = 0u; i < 16u; ++i) V[i] = A[i] * S[i & 3u], P[i] = B[i] / S[i >> 2];
        break;
    case 9:
    case 12: {
        const float a = mv_pow10(-9 - (int)(rnd() % 2u)) * (1.0f + mv_rand()), b = mv_pow10(-11 - (int)(rnd() % 2u)) * (1.0f + mv_rand());
        if (kind == 12u || sub & 1u) {
            mv_diag(V, a, a, a, b), mv_diag(P, 1.0f / a, 1.0f / a, 1.0f / a, 1.0f / b);
        } else {
            mv_diag(P, a, a, a, b), mv_diag(V, 1.0f / a, 1.0f / a, 1.0f / a, 1.0f / b);
        }
        break;
    }
    case 10:
        mv_diag(V, 1e35f, 1.0f, 1.0f, 1.0f), mv_diag(P, 1.17549435e-38f, 1.0f, 1.0f, 1.0f);
        if (sub & 1u) P[1] = 0.5f;
        break;
    default:
        mv_view(V), mv_proj(P);
        break;
    }
    mv_put(E + 0x38u, V);
    mv_put(E + 0x100u, P);
    if (kind == 5u || (kind == 14u && (sub & 1u) != 0u)) { /* 14: odd floats under an MXCSR with exceptions unmasked */
        for (i = 0u; i < 32u; ++i) {
            if (rnd() % 6u == 0u) G32(E + (i < 16u ? 0x38u + 4u * i : 0x100u + 4u * (i - 16u))) = odd[rnd() % (sizeof odd / sizeof odd[0])];
        }
    }
    arg2 = galloc(0x340u);
    fill(arg2, 0x340u, 0);
    o1 = arg2 + NATIVE_MINV_C1, o2 = arg2 + NATIVE_MINV_C2;
    dst1 = galloc(0x50u) + (rnd() % 2u ? 4u * (rnd() % 4u) : 0u), dst2 = galloc(0x40u);
    cnt1 = galloc(0x28u), cnt2 = galloc(0x28u);
    fill(dst1, 0x40u, 0), fill(dst2, 0x40u, 0), fill(cnt1, 0x28u, 0), fill(cnt2, 0x28u, 0);
    f1 = bench ? 1u : rnd() % 4u == 0u ? 0u : rnd() % 2u ? 1u : rnd() | 1u;
    f2 = bench ? 1u : rnd() % 4u == 0u ? 0u : rnd() % 2u ? 1u : rnd() | 1u;
    if (kind == 11u) {
        static const uint32_t at[] = {0x38u, 0x100u, 0x140u, 0x78u, 0x14cu, 0xbcu, 0x180u};
        f1 = f2 = 1u;
        switch (sub) {
        case 0: dst1 = E + at[rnd() % 7u] + 4u * (rnd() % 4u); break;
        case 1: dst2 = E + at[rnd() % 7u] + 4u * (rnd() % 4u); break;
        case 2: dst1 = E - 8u - 4u * (rnd() % 4u); break;
        case 3: cnt1 = E + 0x140u + 4u * (rnd() % 16u) - 0x24u; break;
        case 4: cnt2 = o1 + 0x10u - 0x24u; cnt1 = cnt2; break;
        case 5: dst2 = dst1 + 4u * (rnd() % 8u); break;
        case 6: cnt1 = dst2 + 4u * (rnd() % 16u) - 0x24u; break;
        default: cnt1 = o1 + 0x10u - 0x24u; break;
        }
    } else if (kind == 12u) {
        f2 = 1u;
        dst2 = E + 0x140u;
    } else if (kind == 13u) {
        f1 = f2 = 1u;
        switch (sub) {
        case 0: dst1 = ebp + 0xcu - 4u * (rnd() % 16u); break;
        case 1: dst1 = o2 + 0x14u - 4u * (rnd() % 16u); break;
        case 2: dst1 = o1 + 0xcu - 4u * (rnd() % 4u); break;
        case 3: cnt1 = o2 + 0x60u - 0x24u; break;
        case 4: cnt2 = ebp + 0xcu - 0x24u; break;
        case 5: dst2 = o2 + 0x60u - 4u * (rnd() % 16u); break;
        case 6: ebp = E - 0x10u + 4u * (rnd() % 0x64u); s->r[LM_EBP] = ebp; break;
        default: dst1 = o2 + 0xcu - 4u * (rnd() % 16u); break;
        }
    } else if (kind == 17u) {
        f1 = f2 = 1u;
        if (sub & 1u) dst2 = UNMAPPED + (rnd() & 0xfffu); else cnt1 = UNMAPPED + (rnd() & 0xfffu);
    }
    G32(o1 + 0x14u) = f1, G32(o1 + 0x60u) = dst1, G32(o1 + 0xcu) = cnt1;
    G32(o2 + 0x14u) = f2, G32(o2 + 0x60u) = dst2, G32(o2 + 0xcu) = cnt2;
    G32(ebp + 0xcu) = kind == 16u ? UNMAPPED + (rnd() & 0xfffu) : arg2;
    if (!bench) {
        s->mxcsr = kind == 14u ? csrs[rnd() % (sizeof csrs / sizeof csrs[0])]
                   : kind == 15u ? 0x1f80u | rnd() % 64u
                                 : 0x1f80u | (rnd() % 4u == 0u ? rnd() % 64u : 0u);
    }
    snprintf(g_case_note, sizeof g_case_note, "kind %u/%u, E %08x, ebp %08x, arg2 %08x, flags %x/%x, rows %08x/%08x, counts "
             "%08x/%08x, mxcsr %04x", kind, sub, E, ebp, G32(ebp + 0xcu), f1, f2, dst1, dst2, cnt1, cnt2, s->mxcsr);
}

/* ---- 0x113e1550 (ray_vertices.h) ----------------------------------------------------------------------------
 * A case starts at the entry (ECX this, [esp0] SENTINEL, [esp0 + 4] the range {first, end}) or at the return of one
 * of the two calls (ESP = S, the frame of point j of i as the function has it there) and runs to the `ret 4`: the
 * final ESP is EBP + 12. 0x11368fd0 and 0x11359a80 are rays_stub (test_native32.c's stubs). The image's pages of the
 * constants hold its bytes; the bytes 0x120fb808 and 0x120fb7b8 the case's. Kinds as test_native32.c's: 0-4 from the
 * entry, 5 RESUME_H, 6 RESUME_W, 7 odd floats, 8 the records of one i (one or two) over this's floats, Q, the object
 * (its base, so the next record faults in both), the pairs, the bytes or the holder (not over n, m or the range's
 * end: a run of billions of steps, past the budget), 9 the same over the frame (the core hands back; the lifted
 * function writes them; at S+0x18.., S+0x34.. or the frame's top: not over i or m's copy, a run past the budget),
 * 10 the object, the pointer to the pairs, the pairs or the records unmapped (both fault, the flags compared), 11 an
 * MXCSR the core declines, 12 this over the frame (declined),
 * 13 a large n, 14 first > end (i runs on to pairs at the stack's top, unmapped: both fault), 15 RESUME_H with an x87
 * exception unmasked (declined) or ST7 in use. bench: from the entry, 4 i of 8 full points past the bound, n 256. */
static uint32_t r_float64(float lo, float hi, int odd) {
    static const uint32_t k[] = {0x7fc00000u, 0xffc00001u, 0x7fa00000u, 0x7f800000u, 0xff800000u, 0x00000001u, 0x80000001u,
                                 0x007fffffu, 0x80000000u, 0x00000000u, 0x7f7fffffu, 0xff7fffffu, 0x4f800000u, 0xcf000000u,
                                 0x7fc12345u, 0xffd00000u};
    if (odd && rnd() % 3u == 0u) return k[rnd() % (sizeof k / sizeof k[0])];
    return fbits(lo + (hi - lo) * (float)(rnd() % 65536u) / 65536.0f);
}

static void make_rays(start_state *s, int bench) {
    static const uint16_t fcws[] = {0x027eu, 0x037bu, 0x0277u, 0x027du};
    uint32_t kind = bench ? 99u : rnd() % 16u, E, ebp, S, self, obj, holder, arr, bytes, base, arg, Q, P, first, end, count;
    uint32_t n, m, i, eip, nrec;
    const int odd = kind == 7u;
    g_data_hi = DATA_LO;
    base_state(s, RAYS_ENTRY, 4u);
    s->budget = BLEND_BUDGET;
    E = s->esp0;
    ebp = E - 4u;
    S = (ebp & ~0xfu) - 0xb0u;
    fill(S - 0x40u, E + 8u - (S - 0x40u), 0);
    first = bench ? 0u : kind == 14u ? 3u + rnd() % 3u : rnd() % 4u;
    end = bench ? 4u : kind == 14u ? rnd() % 3u : kind == 8u || kind == 9u ? first + 1u : first + (rnd() % 10u == 0u ? 0u : 1u + rnd() % 5u);
    count = kind == 14u ? 2u : end - first;
    n = bench ? 256u : kind == 13u ? 0x400u + rnd() % 0x4000u : rnd() % 8u == 0u ? rnd() % 2u : 2u + rnd() % 300u;
    m = bench ? 8u : kind == 8u || kind == 9u ? 1u + rnd() % 2u : rnd() % 10u == 0u ? 0u : rnd() % 6u == 0u ? 24u + rnd() % 137u
                                                                                                         : 1u + rnd() % 24u;
    self = kind == 12u ? S + 4u * (rnd() % 0x30u) : galloc(0x60u);
    obj = galloc(0xcu);
    holder = galloc(4u);
    arr = kind == 14u ? STACK_LO + STACK_SIZE - 8u * (first + count) : galloc(8u * (first + count) + 8u);
    bytes = galloc(first + count + 0x40u);
    nrec = m * (first + count);
    base = !bench && rnd() % 12u == 0u ? 0u : galloc(0x1cu * nrec + 4u);
    Q = galloc(0x10u);
    P = galloc(0x74u);
    arg = !bench && rnd() % 4u == 0u ? E + 8u + 4u * (rnd() % 4u) : galloc(8u);
    if (kind != 12u) fill(self, 0x60u, 0);
    fill(bytes, first + count + 0x40u, 2);
    if (base != 0u) fill(base, 0x1cu * nrec + 4u, 0);
    G32(arg) = first;
    G32(arg + 4u) = end;
    G32(self) = obj;
    G32(self + 4u) = n;
    G32(self + 8u) = holder;
    G32(self + 0xcu) = bytes;
    G32(self + 0x10u) = bench               ? fbits(0.0f)
                        : rnd() % 3u == 0u  ? fbits(0.5f * (float)(rnd() % 97u))
                        : rnd() % 4u == 0u  ? r_float64(0.0f, 4000.0f, odd) /* near points for tens of points: c meets k */
                                            : r_float64(0.0f, 48.0f, odd);
    G32(self + 0x14u) = m;
    G32(self + 0x18u) = r_float64(-1000.0f, 1000.0f, odd);
    G32(self + 0x1cu) = r_float64(-1000.0f, 1000.0f, odd);
    {
        const float r1 = 4000.0f * (float)(rnd() % 65536u) / 65536.0f;
        const float r2 = r1 + (rnd() % 4u == 0u ? 0.0f : 60000.0f * (float)(rnd() % 65536u) / 65536.0f);
        const float q1 = 0.5f * (float)(rnd() % 80u), q2 = q1 + 0.5f * (float)(rnd() % 40u); /* d2 = t*t: comiss's "equal" */
        const int sq = rnd() % 4u == 0u;
        G32(self + 0x20u) = bench ? fbits(1.0f) : odd && rnd() % 4u == 0u ? r_float64(0.0f, 1.0f, 1) : fbits(sq ? q1 * q1 : r1);
        G32(self + 0x24u) = bench ? fbits(1e9f) : odd && rnd() % 4u == 0u ? r_float64(0.0f, 1.0f, 1) : fbits(sq ? q2 * q2 : r2);
    }
    G32(self + 0x28u) = rnd();
    G32(self + 0x2cu) = rnd();
    G32(self + 0x30u) = Q;
    G32(Q + 0xcu) = P;
    G32(P + 0x10u) = r_float64(-4.0f, 4.0f, odd);
    G32(P + 0x70u) = rnd();
    G32(obj + 8u) = base;
    G32(holder) = arr;
    for (i = 0u; i < first + count; ++i) {
        const int unit = !bench && rnd() % 4u == 0u; /* {1, 0} or {0, 1}: d2 = t*t */
        const uint32_t which = rnd() % 2u;
        G32(arr + 8u * i) = unit ? (which ? 0x3f800000u : 0u) : r_float64(-1.0f, 1.0f, odd);
        G32(arr + 8u * i + 4u) = unit ? (which ? 0u : 0x3f800000u) : r_float64(-1.0f, 1.0f, odd);
    }
    GP(RAYS_FLAG_A)[0] = (uint8_t)(bench ? 0u : rnd() % 5u == 0u ? 1u + rnd() % 255u : 0u);
    GP(RAYS_FLAG_B)[0] = (uint8_t)(bench ? 0u : rnd() % 2u);
    if (kind == 8u && base != 0u) { /* the run's records (at most 0x38 bytes) over another structure */
        const uint32_t w = rnd() % 6u;
        const uint32_t at = w == 0u ? self + 0x18u + 4u * (rnd() % 3u) /* floats, Q */
                          : w == 1u ? Q + 4u * (rnd() % 4u)          /* Q: read at the entry only */
                          : w == 2u ? obj + 4u * (rnd() % 3u)
                          : w == 3u ? arr + 8u * first + 4u * (rnd() % 3u)
                          : w == 4u ? bytes + first + rnd() % 4u
                                    : holder;
        base = at - 0x1cu * m * first;
        G32(obj + 8u) = base;
    }
    if (kind == 9u && base != 0u) { /* the run's records (at most 0x38 bytes) over the frame, not over i or m's copy */
        const uint32_t w = rnd() % 3u;
        base = (w == 0u ? S + 0x18u + 4u * (rnd() % 8u) : w == 1u ? S + 0x34u + 4u * (rnd() % 6u) : ebp + 12u - 0x1cu * m - 4u * (rnd() % 2u)) -
               0x1cu * m * first;
        G32(obj + 8u) = base;
    }
    if (kind == 10u) { /* the object, the pointer to the pairs, the pairs or the records unmapped */
        const uint32_t w = rnd() % 4u;
        if (w == 0u) G32(self) = UNMAPPED + (rnd() & 0xff0u);
        else if (w == 1u) G32(self + 8u) = UNMAPPED + (rnd() & 0xff0u);
        else if (w == 2u) G32(holder) = UNMAPPED + (rnd() & 0xff0u);
        else G32(obj + 8u) = UNMAPPED + (rnd() & 0xff0u);
    }
    if (odd && rnd() % 2u == 0u) { /* NaNs of different payloads on both sides of an addss or mulss */
        static const uint32_t nans[] = {0x7fc00000u, 0xffc00001u, 0x7fa00000u, 0x7fc12345u, 0xffd00000u, 0xff800001u};
        G32(self + 0x18u) = nans[rnd() % 6u];
        G32(self + 0x1cu) = nans[rnd() % 6u];
        for (i = 0u; i < first + count; ++i) {
            if (rnd() % 2u == 0u) G32(arr + 8u * i) = nans[rnd() % 6u];
            if (rnd() % 2u == 0u) G32(arr + 8u * i + 4u) = nans[rnd() % 6u];
        }
    }
    for (i = 0u; i < 64u; ++i) g_rays_h[i] = r_float64(-200.0f, 200.0f, odd);
    g_rays_mix = bench || rnd() % 3u == 0u ? 0u : rnd() % 2u == 0u ? 0x0000ffffu : 0x807fffffu;
    if (!bench) {
        s->mxcsr = kind == 11u ? (rnd() % 2u ? 0x9f80u : 0x1f00u | rnd() % 64u) : 0x1f80u | (rnd() % 4u == 0u ? rnd() % 64u : 0u);
        if (rnd() % 4u == 0u) s->fcw = (uint16_t)(rnd() % 2u ? 0x007fu : 0x0e7fu);
    }
    eip = kind == 5u || kind == 15u ? RAYS_RESUME_H : kind == 6u ? RAYS_RESUME_W : RAYS_ENTRY;
    if (eip != RAYS_ENTRY && (count == 0u || m == 0u)) eip = RAYS_ENTRY;
    G32(ebp + 4u) = SENTINEL;
    G32(ebp + 8u) = arg;
    if (eip == RAYS_ENTRY) {
        s->r[LM_ECX] = self;
    } else { /* the frame at a return of a call (0x113e17ef or 0x113e1878), of point j of i */
        const uint32_t ci = first + rnd() % count, cj = rnd() % m, k = 4u << (rnd() % 5u);
        const uint32_t x = r_float64(-1000.0f, 1000.0f, odd), y = r_float64(-1000.0f, 1000.0f, odd);
        const uint32_t w = rnd() % 3u == 0u ? 0x3f800000u : rnd() % 4u == 0u ? (rnd() % 2u ? 0x80000000u : 0u) : r_float64(-0.5f, 1.0f, odd);
        G32(ebp) = rnd();
        G32(S + 0x10u) = w;
        G32(S + 0x14u) = ci;
        G32(S + 0x18u) = rnd() % 4u == 0u ? k - rnd() % 2u : rnd() % 70u; /* c: k at 0x113e18ed, k - 1 at the next point */
        G32(S + 0x1cu) = fbits(0.5f * (float)(1u << (rnd() % 14u)));
        G32(S + 0x20u) = r_float64(0.0f, 4000.0f, odd);
        G32(S + 0x24u) = cj;
        G32(S + 0x28u) = G32(arr + 8u * ci);
        G32(S + 0x2cu) = G32(arr + 8u * ci + 4u);
        G32(S + 0x30u) = rnd() % 16u == 0u ? UNMAPPED : P;
        G32(S + 0x4cu) = w;
        G32(S + 0x50u) = x;
        G32(S + 0x54u) = y;
        G32(S + 0x60u) = x;
        G32(S + 0x64u) = 0u;
        G32(S + 0x68u) = 0u;
        G32(S + 0x6cu) = 0u;
        s->r[LM_EBX] = self;
        s->r[LM_EBP] = ebp;
        s->r[LM_ESI] = k;
        s->r[LM_EDI] = m * ci + cj;
        if (eip == RAYS_RESUME_H) { /* ST0: 0x11368fd0's result */
            s->x87_depth = kind == 15u && rnd() % 2u ? 8u : 1u + rnd() % 3u;
            for (i = 0u; i < s->x87_depth; ++i) s->x87_vals[i] = r_float64(-200.0f, 200.0f, odd);
            if (kind == 15u) s->fcw = fcws[rnd() % (sizeof fcws / sizeof fcws[0])];
        } else {
            const uint32_t h = r_float64(-200.0f, 200.0f, odd);
            G32(S + 0x40u) = x;
            G32(S + 0x44u) = h;
            G32(S + 0x48u) = y;
            G32(S + 0x8cu) = x;
            G32(S + 0x90u) = h;
            G32(S + 0x94u) = y;
            s->r[LM_EAX] = rnd() % 8u == 0u ? galloc(12u) : S + 0xa4u;
            for (i = 0u; i < 3u; ++i) G32(s->r[LM_EAX] + 4u * i) = r_float64(-1000.0f, 1000.0f, odd);
            if (rnd() % 16u == 0u) s->r[LM_EAX] = UNMAPPED; /* declined; the original faults */
        }
        s->entry = eip;
        s->esp0 = S;
        s->r[LM_ESP] = S;
    }
    s->final_esp = ebp + 12u;
    snprintf(g_case_note, sizeof g_case_note, "kind %u, from %08x, range %u..%u, n %u, m %u, this %08x, records at %08x, "
             "flags %u/%u, S %08x, mxcsr %04x, fcw %04x, mix %08x", kind, eip, first, end, n, m, self, base,
             GP(RAYS_FLAG_A)[0], GP(RAYS_FLAG_B)[0], S, s->mxcsr, s->fcw, g_rays_mix);
}

/* ---- 0x1033fd90 (spatial_insert.h) ------------------------------------------------------------------------ */
#define SINS_ENTRY 0x1033fd90u /* spatial_insert.h NATIVE_SINS_ENTRY (the header needs the includer's x87 thunks) */
#define SINS_PAD 0x11bd17f8u   /* spatial_insert.h NATIVE_SINS_PAD: the .data float 0x1033fda4 adds, in PAIRS_GLOBALS */

/* Kinds: 0-7 ordinary (bench: 3 x 3 cells whose lists each start at a record); 8 odd floats; 9 wrapping indices (the
 * largest index 0xfffffffe or 0xffffffff); 10 the records over the cells; 11 lists whose first record's +0x10 is a cell
 * or a record; 12 a cell over this+0xcc, or the first record's +0x14 over the grid's cells pointer or over this+0xcc;
 * 13 the object, the grid pointer's holder or the grid over the frame; 14 cells, records or a list's first record near
 * the frame (half of them with the frame and the saved registers 0); 15 the object, the grid, the cells, the records or a list's first record unmapped; 16 FP control (FCW,
 * ST7 in use, MXCSR); 17 up to 41 x 41 cells; 18 lists that start at random addresses. */
static void make_sins(start_state *s, int bench) {
    static const uint16_t fcws[] = {0x027fu, 0x007fu, 0x037fu, 0x0e7fu, 0x067fu, 0x0a7fu, 0x027eu};
    static const uint32_t csrs[] = {0x1f80u, 0x1f80u, 0x1f80u, 0x1f80u, 0x9f80u, 0x3f80u, 0x1fc0u, 0x1f00u, 0x1f81u, 0x1fa0u};
    uint32_t kind = bench ? 0u : rnd() % 19u, sub = rnd() % 3u, grid, own, A, self, pool, data, base, count0, largest, shift;
    uint32_t ncells, total, slack = 64u, nodes, i, lo, gp;
    float cs = bench ? 1.0f : (float)(1u + rnd() % 8u) * 0.5f;
    g_data_hi = DATA_LO;
    largest = bench ? 15u : kind == 17u ? 20u + rnd() % 21u : kind == 12u && sub == 0u ? rnd() % 4u : rnd() % 12u;
    for (shift = 0u; (1u << shift) <= largest; ++shift) {
    }
    if (!bench) shift += rnd() % 2u;
    ncells = (largest << shift) + largest + 1u;
    total = ncells + 2u * slack;
    nodes = (largest + 1u) * (largest + 1u) < 256u ? 256u : (largest + 1u) * (largest + 1u);
    grid = galloc(0x28u);
    fill(grid, 0x28u, 0);
    own = galloc(0xc0u);
    fill(own, 0xc0u, 0);
    A = galloc(0x6cu);
    fill(A, 0x6cu, 0);
    self = galloc(0xd0u);
    fill(self, 0xd0u, 0);
    pool = galloc(0x14u * 64u);
    fill(pool, 0x14u * 64u, 0);
    data = galloc(4u * total) + 4u * slack;
    for (i = 0u; i < total; ++i) {
        G32(data - 4u * slack + 4u * i) = !bench && rnd() % 3u == 0u ? 0u : kind == 18u && rnd() % 4u == 0u ? rnd()
                                                                                                         : pool + 0x14u * (rnd() % 64u);
    }
    G32(grid) = data;
    G32(grid + 8u) = shift;
    G32(grid + 0x10u) = bench || rnd() % 4u != 0u ? 0u : rnd() % 9u - 4u;
    G32(grid + 0x14u) = largest;
    G32(grid + 0x24u) = fbits(1.0f / cs);
    G32(A + 0x68u) = own;
    G32(self + 0x30u) = A;
    GP(self + 0x3bu)[0] = (uint8_t)(bench ? 0u : rnd() % 3u == 0u ? 1u : rnd() % 4u);
    GP(self + 0xc1u)[0] = (uint8_t)rnd();
    gp = own + ((GP(self + 0xc1u)[0] & 0x20u) != 0u ? 0xbcu : 0xb0u);
    G32(gp) = grid;
    if (bench) {
        G32(self + 0x50u) = fbits((float)(2u + rnd() % 10u) + 0.5f);
        G32(self + 0x58u) = fbits((float)(2u + rnd() % 10u) + 0.5f);
        G32(self + 0x60u) = fbits(1.0f);
    } else {
        float span = ((float)largest + 5.0f) * cs;
        G32(self + 0x50u) = fbits(-2.0f * cs + span * (float)(rnd() % 4096u) * (1.0f / 4096.0f));
        G32(self + 0x58u) = fbits(-2.0f * cs + span * (float)(rnd() % 4096u) * (1.0f / 4096.0f));
        G32(self + 0x60u) = kind == 17u ? fbits(24.0f * cs * (float)(rnd() % 4096u) * (1.0f / 4096.0f))
                            : rnd() % 6u == 0u ? 0u : fbits(3.0f * cs * (float)(rnd() % 4096u) * (1.0f / 4096.0f));
    }
    G32(SINS_PAD) = rnd() % 4u == 0u ? 0u : fbits(cs * (float)(rnd() % 4096u) * (1.0f / 4096.0f));
    count0 = bench ? rnd() % 64u : rnd() % 8u == 0u ? 0u : rnd() % 4u == 0u ? 0xffffffffu : rnd() % 16u;
    base = galloc(0x1cu * (nodes + 2u) + 0x20u) + 0x1cu - 0x1cu * count0;
    G32(self + 0xc8u) = base;
    G32(self + 0xccu) = count0;
    if (kind == 8u) {
        static const uint32_t at[3] = {0x50u, 0x58u, 0x60u};
        uint32_t n = 1u + rnd() % 3u, k;
        for (i = 0u; i < n; ++i) {
            k = rnd() % 5u;
            if (k < 3u) G32(self + at[k]) = odd_float();
            else if (k == 3u) G32(SINS_PAD) = odd_float();
            else G32(grid + 0x24u) = odd_float();
        }
        if (sub == 0u) { /* NaNs of different payloads in both operands */
            G32(grid + 0x24u) = 0x7f800001u + rnd() % 0x7fffffu;
            G32(self + 0x50u + 8u * (rnd() % 3u)) = 0xff800001u + rnd() % 0x7fffffu;
        }
    }
    if (kind == 9u) {
        G32(grid + 8u) = (rnd() & ~31u) | rnd() % 3u;
        G32(grid + 0x10u) = rnd() % 5u - 2u;
        G32(grid + 0x14u) = 0xfffffffeu | (rnd() & 1u);
        G32(grid + 0x24u) = fbits(1.0f);
        G32(self + 0x50u) = fbits((float)(int)(rnd() % 7u) - 3.0f + (float)(rnd() % 4u) * 0.25f);
        G32(self + 0x58u) = fbits((float)(int)(rnd() % 7u) - 3.0f + (float)(rnd() % 4u) * 0.25f);
        G32(self + 0x60u) = fbits((float)(rnd() % 7u) * 0.25f);
        GP(self + 0x3bu)[0] = 0u;
    }
    if (kind == 10u) G32(self + 0xc8u) = data + 4u * (rnd() % ncells) - 0x1cu * count0;
    if (kind == 11u) {
        for (i = 0u; i < ncells; ++i) {
            if (rnd() % 3u == 0u) G32(data + 4u * i) = rnd() % 2u ? data + 4u * (rnd() % ncells) - 0x10u : base + 0x1cu * (count0 + rnd() % nodes);
        }
    }
    if (kind == 12u) {
        if (sub == 0u) { /* radius 0, no pad: mostly one cell; the cells pointer puts one of them over this+0xcc */
            G32(self + 0x60u) = 0u;
            GP(self + 0x3bu)[0] = 0u;
            G32(grid) = self + 0xccu - 4u * (rnd() % ncells);
        } else {
            for (i = 0u; i < total; ++i) G32(data - 4u * slack + 4u * i) = 0u;
            if (sub == 2u) {
                count0 = rnd() % 4u;
                G32(self + 0xccu) = count0;
            }
            G32(self + 0xc8u) = (sub == 1u ? grid : self + 0xccu) - 0x14u - 0x1cu * count0;
        }
    }
    base_state(s, SINS_ENTRY, 0u);
    lo = s->esp0 - 0x24u;
    if (kind == 13u) {
        uint32_t at = lo - 0x40u + 4u * (rnd() % 0x20u);
        if (sub == 0u) {
            uint32_t to = lo - 0xd0u + 4u + 4u * (rnd() % 0x2au);
            for (i = 0x30u; i < 0xd0u; i += 4u) G32(to + i) = G32(self + i);
            self = to;
        } else if (sub == 1u) {
            G32(at) = grid;
            G32(A + 0x68u) = at - ((GP(self + 0xc1u)[0] & 0x20u) != 0u ? 0xbcu : 0xb0u);
        } else {
            for (i = 0u; i < 0x28u; i += 4u) G32(at + i) = G32(grid + i);
            G32(gp) = at;
        }
    }
    if (kind == 14u) {
        if (rnd() % 2u == 0u) { /* a list's first record read from the frame is 0 before the call and after */
            for (i = lo; i < s->esp0; i += 4u) G32(i) = 0u;
            s->r[LM_EBX] = s->r[LM_EBP] = s->r[LM_ESI] = s->r[LM_EDI] = 0u;
        }
        if (sub == 0u) G32(grid) = lo + 4u * (rnd() % 12u) - 4u * (rnd() % ncells);
        else if (sub == 1u) G32(self + 0xc8u) = lo + 4u * (rnd() % 12u) - 0x18u - 0x1cu * (count0 + rnd() % 12u);
        else {
            for (i = 0u; i < ncells; ++i) {
                if (rnd() % 4u == 0u) G32(data + 4u * i) = lo + 4u * (rnd() % 12u) - 0x10u;
            }
        }
    }
    if (kind == 15u) {
        uint32_t q = rnd() % 5u;
        if (q == 0u) self = UNMAPPED - 0xd0u + 4u * (1u + rnd() % 0x40u);
        else if (q == 1u) G32(gp) = UNMAPPED - 0x28u + 4u * (1u + rnd() % 0x20u);
        else if (q == 2u) G32(grid) = UNMAPPED - 4u * (rnd() % ncells);
        else if (q == 3u) G32(self + 0xc8u) = UNMAPPED - 0x18u - 0x1cu * (count0 + rnd() % 12u);
        else {
            for (i = 0u; i < ncells; ++i) {
                if (rnd() % 4u == 0u) G32(data + 4u * i) = UNMAPPED + 4u * (rnd() % 16u) - 0x10u;
            }
        }
    }
    s->r[LM_ECX] = self;
    G32(s->esp0) = SENTINEL;
    if (!bench && (kind == 16u || rnd() % 8u == 0u)) {
        if (rnd() % 3u == 0u) {
            uint32_t k;
            s->x87_depth = 6u + rnd() % 3u; /* 8: ST7 in use at entry */
            for (k = 0u; k < 8u; ++k) s->x87_vals[k] = fbits((float)(k + 1u));
        }
        s->fcw = fcws[rnd() % (sizeof fcws / sizeof fcws[0])];
        s->mxcsr = csrs[rnd() % (sizeof csrs / sizeof csrs[0])];
    }
    snprintf(g_case_note, sizeof g_case_note, "kind %u/%u, this %08x, grid %08x (cells %08x shift %08x bias %08x largest %08x scale "
             "%08x), records %08x count %08x, esp0 %08x, fcw %04x mxcsr %04x depth %u", kind, sub, self, grid, G32(grid),
             G32(grid + 8u), G32(grid + 0x10u), G32(grid + 0x14u), G32(grid + 0x24u), base, count0, s->esp0, s->fcw, s->mxcsr,
             s->x87_depth);
}

/* ---- 0x11464310 (resource_binds.h) ----------------------------------------------------------------------
 * this: +0x38 the count, +0x3c the bindings (12 bytes: +0 p, +8 q), +0x54 the list's data; [E+4] the appended count,
 * [E+8] the unchanged prefix, [E+0xc] the slots bound before (0x80 or count + 4 of them). p+8 is r: 0, or an object with
 * a type at +4 (mostly 1-0x40: through the jump table 0x1146442c or past it) and a value at +0x30; q (the binding's +8) is
 * 0 or an object with a byte at +0x3c. The slots before hold r for a prefix (counted as unchanged), then others; past
 * the bindings, non-zero slots up to a zero (the tail). Kinds (rnd() % 24): 0-9 ordinary; 10 a binding with p = 0;
 * 11 more bindings than 0x80; 12 none; 13 arg1, arg2 or this's count over the frame [E-0x14, E+0x10) (declined); 14 a
 * slot of arg3 or a p+8 over the frame (handed back); 15 the list's data so that an append lands in the frame (handed
 * back); 16 arg1 over a slot of arg3, or arg1 = arg2; 17 the list over arg3's slots, this or the bindings; 18 an r, q, p
 * or the bindings unmapped (both fault alike); 19 the list unmapped; 20 arg3's slots running off the data region; 21 a
 * slot of arg3 over a binding's +8 or an r+0x30 (handed back); 22 the tail's slots running into the frame; 23 an r whose
 * +4 lies in the frame (read for the jump only). The bench: 16 bindings, the first 8 unchanged, the others changed. */
static void make_rbind(start_state *s, int bench) {
    uint32_t kind = bench ? 99u : rnd() % 24u, E, lo, self, count, arr, list, a1, a2, a3, nslots, i, prefix, stop, tail_end;
    uint32_t rs[0x80u + 24u], ps[0x80u + 24u];
    g_data_hi = DATA_LO;
    base_state(s, NATIVE_RBIND_ENTRY, 0xcu);
    s->budget = 20000000u;
    E = s->esp0;
    lo = E - NATIVE_RBIND_BELOW;
    count = bench ? 16u : kind == 12u ? 0u : kind == 11u ? 0x80u + 1u + rnd() % 20u : rnd() % 20u;
    self = galloc(0x60u);
    fill(self, 0x60u, 0);
    arr = galloc(12u * count + 16u);
    fill(arr, 12u * count + 16u, 0);
    nslots = (count > 0x80u ? count : 0x80u) + 4u;
    a3 = galloc(4u * nslots);
    list = galloc(4u * (count + 0x80u) + 16u);
    fill(list, 4u * (count + 0x80u) + 16u, 0);
    a1 = galloc(4u);
    a2 = galloc(4u);
    G32(a1) = rnd();
    G32(a2) = rnd();
    prefix = bench ? 8u : rnd() % 3u == 0u ? count : rnd() % (count + 1u);
    stop = kind == 10u && count != 0u ? rnd() % count : count;
    for (i = 0u; i < count; ++i) {
        uint32_t e = arr + 12u * i, p = 0u, r = 0u, q = 0u;
        if (i != stop) {
            p = galloc(0x10u);
            fill(p, 0x10u, 0);
            r = bench || rnd() % 6u != 0u ? galloc(0x40u) : 0u;
            if (r != 0u) {
                fill(r, 0x40u, 0);
                G32(r + 4u) = bench ? 1u + rnd() % 0x38u : rnd() % 8u == 0u ? rnd() : rnd() % 0x40u;
            }
            q = rnd() % 3u == 0u ? 0u : galloc(0x40u);
            if (q != 0u) {
                fill(q, 0x40u, 0);
                GP(q + 0x3cu)[0] = (uint8_t)(rnd() % 2u);
            }
            G32(p + 8u) = r;
        }
        G32(e) = p;
        G32(e + 8u) = q;
        rs[i] = r;
        ps[i] = p;
    }
    tail_end = count + (rnd() % 4u == 0u ? 0x80u : rnd() % 12u); /* the tail's non-zero slots end there (or at 0x80) */
    for (i = 0u; i < nslots; ++i) {
        uint32_t v;
        if (i < count) {
            v = i < prefix ? rs[i] : rnd() % 3u == 0u ? 0u : rnd() % 2u ? rs[i] ^ (rnd() % 2u ? 0x40u : 0u) : rnd();
            if (i >= prefix && v == rs[i] && rnd() % 2u) v = rs[i] + 0x40u; /* a changed binding after the prefix */
        } else {
            v = i < tail_end ? (rnd() % 2u ? galloc(0x10u) : rnd() | 1u) : 0u;
        }
        G32(a3 + 4u * i) = v;
    }
    G32(self + 0x38u) = count;
    G32(self + 0x3cu) = arr;
    G32(self + 0x54u) = list;
    switch (kind) {
    case 13:
        if (rnd() % 3u == 0u) {
            a1 = lo + 4u * (rnd() % 9u);
        } else if (rnd() % 2u) {
            a2 = lo + rnd() % 0x22u;
        } else { /* this's count over the frame */
            self = lo + rnd() % 0x20u - 0x38u;
        }
        break;
    case 14:
        if (count != 0u && rnd() % 2u) {
            i = rnd() % count;
            if (ps[i] != 0u) G32(ps[i] + 8u) = lo + 4u * (rnd() % 8u); /* r from the frame */
            else a3 = lo - 4u * (rnd() % (count + 1u));
        } else {
            a3 = lo - 4u * (rnd() % (count + 1u)); /* a slot over the frame */
        }
        break;
    case 15:
        list = lo - 4u * (rnd() % 6u);
        G32(self + 0x54u) = list;
        break;
    case 16:
        if (rnd() % 2u) a1 = a3 + 4u * (rnd() % 8u);
        else a2 = a1;
        break;
    case 17: {
        const uint32_t k = rnd() % 3u;
        list = k == 0u ? a3 + 4u * (rnd() % 8u) : k == 1u ? self + 4u * (rnd() % 0x10u) : arr + 4u * (rnd() % 8u);
        G32(self + 0x54u) = list;
        break;
    }
    case 18:
        if (count == 0u || rnd() % 5u == 0u) {
            G32(self + 0x3cu) = UNMAPPED + (rnd() & 0xff0u);
        } else {
            i = rnd() % count;
            if (ps[i] == 0u || rnd() % 3u == 0u) G32(arr + 12u * i) = UNMAPPED + (rnd() & 0xff0u);
            else if (rnd() % 2u) G32(ps[i] + 8u) = UNMAPPED + (rnd() & 0xff0u);
            else G32(arr + 12u * i + 8u) = UNMAPPED + (rnd() & 0xff0u);
        }
        break;
    case 19:
        G32(self + 0x54u) = UNMAPPED + (rnd() & 0xff0u);
        break;
    case 20: { /* arg3's slots past some index lie past the data region */
        const uint32_t k = 1u + rnd() % (count + 8u), at = DATA_LO + DATA_SIZE - 4u * k;
        for (i = 0u; i < k; ++i) G32(at + 4u * i) = G32(a3 + 4u * i);
        a3 = at;
        break;
    }
    case 21:
        if (count != 0u) {
            i = rnd() % count;
            if (rs[i] != 0u && rnd() % 2u) a3 = rs[i] + 0x30u - 4u * i;
            else a3 = arr + 12u * i + 8u - 4u * i;
        }
        break;
    case 22: { /* the slots end below the frame and run on into it */
        const uint32_t k = count + 1u + rnd() % 6u;
        for (i = 0u; i < k; ++i) G32(lo - 4u * k + 4u * i) = i < count ? G32(a3 + 4u * i) : rnd() | 1u;
        a3 = lo - 4u * k;
        break;
    }
    case 23:
        if (count != 0u && ps[i = rnd() % count] != 0u) G32(ps[i] + 8u) = lo - 4u + 4u * (rnd() % 4u);
        break;
    default:
        break;
    }
    s->r[LM_ECX] = self;
    G32(E) = SENTINEL;
    G32(E + 4u) = a1;
    G32(E + 8u) = a2;
    G32(E + 0xcu) = a3;
    snprintf(g_case_note, sizeof g_case_note, "kind %u, %u bindings (p = 0 at %u), prefix %u, tail to %u; this %08x arg1 %08x "
             "arg2 %08x arg3 %08x list %08x, E %08x", kind, count, stop, prefix, tail_end, self, a1, a2, a3, G32(self + 0x54u), E);
}

/* ---- 0x11464040 (cbuffer_binds.h) ----------------------------------------------------------------------
 * this: +4 the count, +8 the slots (8 bytes: a key, an index into arg4), +0x14 the list's data; [E+8] the appended count,
 * [E+0xc] the unchanged prefix, [E+0x10] arg4 (objects: +0x20 a buffer or 0, +0x24 a version), [E+0x14] arg5 (the
 * buffers bound before). A buffer: +0 a vtable (its +0xc read before the update's first call), +0x14 an object whose
 * byte +0x10 is 0 for a buffer to update, +0x1c the value appended, +0x24 its version, +0x2c a size. The byte 0x120ffa30
 * (FORCE_PAGE, in the device page's block) is 0 or 1. Each case starts at the entry or (a third) at the resume point
 * 0x11464133 with ESP = E - 0x20, the frame as the original leaves it there (this at [E-4], this + 0xc at [E-0xc], the
 * flag byte at [E-0xd]), ESI a buffer and EBP the slot; it ends at the `ret 0x14` or at the next update's first call
 * (the device page's +0x9c is SENTINEL), ESP the run's own. Kinds (rnd() % 24): 0-9 ordinary; 10 a key of 0; 11 every
 * buffer bound before and up to date (to the ret); 12 no slots; 13 arg2, arg3 or this's count over the frame [E-0x20,
 * E+0x18) (declined); 14 the list's data so that an append lands in the frame; 15 arg5's slot over arg2, or arg2 = arg3;
 * 16 the list over arg5, this or the slots; 17 a buffer's +0x14 object over its own +0x24 (its byte read after the
 * write); 18 the slots, an object, a buffer, its +0x14 object or the list unmapped (both fault alike); 19 arg5's slot
 * over a buffer's +0x24; 20 an index whose arg4 entry lies in the frame; 21 arg4 unmapped; 22 at the resume point,
 * arg2 over the resumed slot of arg5 (declined unless the slot matches); 23 every buffer to update. The bench: 8 slots, all bound before and up to
 * date (the steady state: no update, nothing appended). */
static void make_cbind(start_state *s, int bench) {
    uint32_t kind = bench ? 99u : rnd() % 24u, E, lo, self, count, arr, list, a2, a3, a4, a5, nobj, nb, i, stop, prefix;
    uint32_t bufs[8], objs[8], slot_cb[24];
    const int resume = !bench && rnd() % 3u == 0u;
    g_data_hi = DATA_LO;
    base_state(s, NATIVE_CBIND_ENTRY, 0x14u);
    s->budget = 20000000u;
    s->esp_run = 1;
    E = s->esp0;
    lo = E - NATIVE_CBIND_BELOW;
    count = bench ? 8u : kind == 12u ? 0u : 1u + rnd() % 20u;
    self = galloc(0x20u);
    fill(self, 0x20u, 0);
    nb = bench ? 8u : 1u + rnd() % 8u;
    for (i = 0u; i < nb; ++i) {
        const uint32_t b = galloc(0x40u), vt = galloc(0x20u), t = galloc(0x20u);
        fill(b, 0x40u, 0);
        fill(vt, 0x20u, 0);
        fill(t, 0x20u, 0);
        G32(b) = vt;
        G32(b + 0x14u) = kind == 17u && rnd() % 2u ? b + 0x14u : t;
        GP(t + 0x10u)[0] = (uint8_t)(bench || kind == 11u ? 1u : kind == 23u ? 0u : rnd() % 3u != 0u);
        G32(b + 0x24u) = rnd() % 4u;
        G32(b + 0x2cu) = rnd() % 0x100u;
        bufs[i] = b;
    }
    nobj = bench ? 8u : 1u + rnd() % 8u;
    a4 = galloc(4u * nobj);
    for (i = 0u; i < nobj; ++i) {
        const uint32_t o = galloc(0x30u), b = bench ? bufs[i] : rnd() % 5u == 0u && kind != 11u ? 0u : bufs[rnd() % nb];
        fill(o, 0x30u, 0);
        G32(o + 0x20u) = b;
        G32(o + 0x24u) = b != 0u && (bench || kind == 11u || rnd() % 3u != 0u) ? G32(b + 0x24u) : rnd() % 4u;
        G32(a4 + 4u * i) = o;
        objs[i] = o;
    }
    arr = galloc(8u * count + 8u);
    stop = kind == 10u ? rnd() % count : count;
    for (i = 0u; i < count; ++i) {
        const uint32_t idx = bench ? i : rnd() % nobj;
        G32(arr + 8u * i) = i == stop ? 0u : 1u + rnd() % 0xffffu;
        G32(arr + 8u * i + 4u) = idx;
        slot_cb[i] = G32(objs[idx] + 0x20u);
    }
    a5 = galloc(4u * count + 16u);
    prefix = bench || kind == 11u ? count : rnd() % 2u ? rnd() % (count + 1u) : count;
    for (i = 0u; i < count + 4u; ++i) {
        G32(a5 + 4u * i) = i < count && i < prefix ? slot_cb[i] : rnd() % 3u == 0u ? 0u : rnd() % 2u ? bufs[rnd() % nb] : rnd();
    }
    a2 = galloc(4u);
    a3 = galloc(4u);
    G32(a2) = rnd() % 4u;
    G32(a3) = rnd();
    list = galloc(4u * count + 32u);
    fill(list, 4u * count + 32u, 0);
    G32(self + 4u) = count;
    G32(self + 8u) = arr;
    G32(self + 0x14u) = list;
    GP(NATIVE_CBIND_FORCE)[0] = (uint8_t)(bench || kind == 11u ? 0u : rnd() % 4u == 0u);
    switch (kind) {
    case 13:
        if (rnd() % 3u == 0u) a2 = lo + 4u * (rnd() % 14u);
        else if (rnd() % 2u) a3 = lo + rnd() % 0x36u;
        else self = lo + 4u * (rnd() % 8u);
        break;
    case 14:
        list = lo - 4u * (rnd() % 6u) - (resume ? 4u * G32(a2) : 0u);
        G32(self + 0x14u) = list;
        break;
    case 15:
        if (rnd() % 2u) a2 = a5 + 4u * (rnd() % (count + 1u));
        else a3 = a2;
        break;
    case 16: {
        const uint32_t k = rnd() % 3u;
        list = k == 0u ? a5 + 4u * (rnd() % 4u) : k == 1u ? self + 4u * (rnd() % 4u) : arr + 4u * (rnd() % 4u);
        G32(self + 0x14u) = list;
        break;
    }
    case 18: {
        const uint32_t k = rnd() % 5u, bad = UNMAPPED + (rnd() & 0xff0u);
        if (k == 0u) G32(self + 8u) = bad;
        else if (k == 1u) G32(a4 + 4u * (rnd() % nobj)) = bad;
        else if (k == 2u) G32(objs[rnd() % nobj] + 0x20u) = bad;
        else if (k == 3u) G32(bufs[rnd() % nb] + 0x14u) = bad;
        else G32(self + 0x14u) = bad;
        break;
    }
    case 19:
        if (count != 0u && slot_cb[i = rnd() % count] != 0u) a5 = slot_cb[i] + 0x24u - 4u * i;
        break;
    case 20:
        if (count != 0u) G32(arr + 8u * (rnd() % count) + 4u) = (lo - a4) / 4u + rnd() % 8u;
        break;
    case 21:
        a4 = UNMAPPED + (rnd() & 0xff0u);
        break;
    default:
        break;
    }
    G32(E) = SENTINEL;
    G32(E + 4u) = rnd();
    G32(E + 8u) = a2;
    G32(E + 0xcu) = a3;
    G32(E + 0x10u) = a4;
    G32(E + 0x14u) = a5;
    s->r[LM_ECX] = self;
    if (resume) { /* the state at 0x11464133 as the original leaves it after an update's calls */
        const uint32_t at = count != 0u && rnd() % 6u != 0u ? rnd() % count : count + rnd() % 2u;
        s->entry = NATIVE_CBIND_RESUME;
        s->r[LM_ESP] = lo;
        fill(lo, 0x20u, 0);
        G32(E - 4u) = self;
        G32(E - 0xcu) = self + 0xcu;
        GP(E - 0xdu)[0] = (uint8_t)(rnd() % 2u);
        s->r[LM_EBP] = at;
        s->r[LM_ESI] = at < count && slot_cb[at] != 0u && rnd() % 4u != 0u ? slot_cb[at] : bufs[rnd() % nb];
        if (kind == 22u) {
            a2 = a5 + 4u * at;
            G32(E + 8u) = a2;
        }
    }
    snprintf(g_case_note, sizeof g_case_note, "kind %u, %s, %u slots (key 0 at %u), prefix %u, %u buffers, %u objects, force %u; "
             "this %08x arg2 %08x arg3 %08x arg4 %08x arg5 %08x list %08x, E %08x", kind, resume ? "resume" : "entry", count,
             stop, prefix, nb, nobj, GP(NATIVE_CBIND_FORCE)[0], self, a2, a3, a4, a5, G32(self + 0x14u), E);
}

/* ---- 0x11456d10 (frustum_aabb.h) --------------------------------------------------------------------------------
 * From the entry to `ret 4` (ESP esp0 + 8): ECX six planes {a, b, c, d}, the argument a box {low, high}; the image's
 * pages of its three constants (TABLE_PAGE: 0x1173e2c0 and 0x1173e2c4, SIGN_PAGE: 0x117453c0) hold the image's bytes.
 * Kinds as test_native32.c's: 0 random boxes and planes, three in four of the planes near the box (pass 2 runs); 1 odd
 * floats in them (NaNs of either sign and other payloads, infinities, denormals, zeros); 2 a box whose low corner is
 * above its high one on some axes, or of no extent; 3 planes and boxes of halves from -4 to 4 and -0.0 (sums that meet
 * the comparisons' bounds exactly); 4 the box or 5 the planes over the frame [esp0 - 0x18, esp0 + 8) and 6 an MXCSR the
 * core declines (declined); 7 the box or the planes not mapped (declined; the lifted function faults); 8 NaNs of random
 * payloads in half the planes' values and in a box corner; 9 signed zeros and denormals in boxes that straddle 0 and in
 * planes of halves, the last plane all zeros in half of them. bench: a view frustum's six planes (synthetic) and
 * boxes in front of it, across it and outside it. */
static uint32_t ab_odd(void) {
    static const uint32_t k[] = {0x7fc00000u, 0xffc00001u, 0x7fa00000u, 0xffa00003u, 0x7f800000u, 0xff800000u, 0x00000001u,
                                 0x80000001u, 0x007fffffu, 0x80000000u, 0x00000000u, 0x7f7fffffu, 0xff7fffffu};
    return rnd() % 4u == 0u ? (0x7f800001u + rnd() % 0x7fffffu) | (rnd() << 31) : k[rnd() % (sizeof k / sizeof k[0])];
}

static float ab_f(float lo, float hi) {
    return lo + (hi - lo) * (float)(rnd() % 65536u) / 65536.0f;
}

static uint32_t ab_half(void) { /* -4..4 in halves, or -0.0 */
    return rnd() % 8u == 0u ? 0x80000000u : fbits((float)((int)(rnd() % 17u) - 8) * 0.5f);
}

static void make_aabb(start_state *s, int bench) {
    static const uint32_t csrs[] = {0x9f80u, 0x1fc0u, 0x1f00u, 0x1d80u, 0x3f80u, 0x5f80u, 0x7f80u};
    static const float view[6][4] = {{0.0f, 0.0f, 1.0f, -1.0f},          {0.0f, 0.0f, -1.0f, 100.0f},
                                     {0.7071068f, 0.0f, 0.7071068f, 0.0f}, {-0.7071068f, 0.0f, 0.7071068f, 0.0f},
                                     {0.0f, 0.7071068f, 0.7071068f, 0.0f}, {0.0f, -0.7071068f, 0.7071068f, 0.0f}};
    static const uint32_t z_low[4] = {0x80000000u, 0x00000000u, 0x80000001u, 0x807fffffu};
    static const uint32_t z_high[4] = {0x00000000u, 0x80000000u, 0x00000001u, 0x007fffffu};
    uint32_t kind = bench ? 0u : rnd() % 20u, self, box, lo, i, j, zero5 = rnd() % 2u;
    float c[3], e[3], rad;
    if (kind > 9u) kind = 0u;
    g_data_hi = DATA_LO;
    self = galloc(NATIVE_AABB_PLANES);
    box = galloc(NATIVE_AABB_BOX);
    for (i = 0u; i < 3u; ++i) {
        c[i] = bench ? (i == 2u ? ab_f(-10.0f, 110.0f) : ab_f(-60.0f, 60.0f)) : ab_f(-6.0f, 6.0f);
        e[i] = bench ? ab_f(0.5f, 8.0f) : ab_f(0.0f, 3.0f);
    }
    rad = 0.7f * (e[0] + e[1] + e[2]);
    for (j = 0u; j < 6u; ++j) { /* three in four of the random planes with d putting the box's centre near them */
        const float a = ab_f(-1.0f, 1.0f), b = ab_f(-1.0f, 1.0f), cc = ab_f(-1.0f, 1.0f);
        const float d = rnd() % 4u != 0u ? -(a * c[0] + b * c[1] + cc * c[2]) + rad * ab_f(-1.2f, 1.2f) : ab_f(-8.0f, 8.0f);
        const float v[4] = {a, b, cc, d};
        for (i = 0u; i < 4u; ++i) {
            G32(self + 0x10u * j + 4u * i) = bench ? fbits(view[j][i])
                                             : kind == 3u ? ab_half()
                                             : kind == 1u && rnd() % 6u == 0u ? ab_odd()
                                             : kind == 8u && rnd() % 2u ? (0x7f800001u + rnd() % 0x7fffffu) | (rnd() << 31)
                                             : kind == 9u ? ((j == 5u && zero5) || rnd() % 3u == 0u ? rnd() << 31 : ab_half())
                                             : fbits(v[i]);
        }
    }
    for (i = 0u; i < 3u; ++i) {
        G32(box + 4u * i) = kind == 3u ? ab_half()
                            : kind == 9u ? (rnd() % 2u ? fbits(-0.5f * (float)(1u + rnd() % 4u)) : z_low[rnd() % 4u])
                            : fbits(c[i] - e[i]);
        G32(box + 0xcu + 4u * i) = kind == 3u ? ab_half()
                                   : kind == 9u ? (rnd() % 2u ? fbits(0.5f * (float)(1u + rnd() % 4u)) : z_high[rnd() % 4u])
                                   : fbits(c[i] + e[i]);
        if (kind == 1u && rnd() % 4u == 0u) G32(box + 4u * i + 0xcu * (rnd() % 2u)) = ab_odd();
        if (kind == 8u && rnd() % 4u == 0u) G32(box + 4u * i + 0xcu * (rnd() % 2u)) = (0x7f800001u + rnd() % 0x7fffffu) | (rnd() << 31);
        if (kind == 2u && rnd() % 2u) { /* the high corner's value as the low one: swapped, or both the same */
            const uint32_t t = G32(box + 4u * i);
            G32(box + 4u * i) = G32(box + 0xcu + 4u * i);
            if (rnd() % 3u != 0u) G32(box + 0xcu + 4u * i) = t;
        }
    }
    base_state(s, NATIVE_AABB_ENTRY, 4u);
    lo = s->esp0 - NATIVE_AABB_BELOW;
    if (kind == 4u) box = lo - 0x14u + 4u * (rnd() % 13u);
    if (kind == 5u) self = lo - 0x5cu + 4u * (rnd() % 31u);
    if (kind == 7u) {
        if (rnd() % 2u) box = UNMAPPED; else self = UNMAPPED;
    }
    s->r[LM_ECX] = self;
    G32(s->esp0) = SENTINEL;
    G32(s->esp0 + 4u) = box;
    if (!bench) {
        s->mxcsr = kind == 6u ? csrs[rnd() % (sizeof csrs / sizeof csrs[0])] : 0x1f80u | (rnd() % 4u == 0u ? rnd() % 64u : 0u);
    }
    snprintf(g_case_note, sizeof g_case_note, "kind %u, planes %08x, box %08x, esp0 %08x, mxcsr %04x", kind, self, box,
             s->esp0, s->mxcsr);
}

/* ---- 0x112c1130 (vfs_name_find.h) ---------------------------------------------------------------------------
 * ECX the table ([0] items, [4] bucket_count, [8] empty_name), [esp0+4] arg1 -> key -> +8 str.
 * Kinds: 0 match first, 1 match wrap, 2 miss empty L1, 3 miss empty L2, 4 miss full (half with start == 0),
 * 5 key == empty_name (match wins), 6 string edge (empty, 1-2 bytes, signed bytes, page-crossing), 7 zero buckets
 * (declined; divide by zero in atomic_112c1130), 8 operand over written frame [esp0-44, esp0) (declined), 9 unmapped
 * (declined; atomic_112c1130 faults), 10 huge bucket_count >= 0x20000000 (declined). */
static uint32_t vfs_hash_ref64(uint32_t str_addr) {
    uint16_t lo16 = 0u, hi16 = 0u;
    uint32_t idx = 0u;
    const uint8_t *p = GP(str_addr);
    while (p[idx] != 0u) {
        uint8_t b = p[idx];
        uint16_t ext = (uint16_t)((b & 0x80u) ? (b | 0xff00u) : b);
        if ((idx & 1u) == 0u) lo16 = (uint16_t)(lo16 + ext);
        else hi16 = (uint16_t)(hi16 + ext);
        ++idx;
    }
    return ((uint32_t)hi16 << 16) | (uint32_t)lo16;
}

static void make_vfs_find(start_state *s, int bench) {
    uint32_t kind = bench ? 0u : rnd() % 11u, self, arg1, key, str, items, bucket_count, empty_name;
    uint32_t str_len, i, hash, start, stop_at;
    g_data_hi = DATA_LO;
    base_state(s, NATIVE_VFS_FIND_ENTRY, 4u);
    self = galloc(12u);
    arg1 = galloc(4u);
    key = galloc(16u);
    if (bench) {
        str_len = 24u;
    } else if (kind == 6u) {
        uint32_t sub = rnd() % 5u;
        str_len = sub == 0u ? 0u : sub == 1u ? 1u : sub == 2u ? 2u : sub == 3u ? 300u + rnd() % 400u : 4100u + rnd() % 200u;
    } else {
        str_len = 1u + rnd() % 48u;
    }
    if (kind == 6u && str_len >= 4096u) {
        uint32_t next_pg = (g_data_hi + 0xfffu) & ~0xfffu;
        if (next_pg > g_data_hi && next_pg - g_data_hi < str_len) {
            (void)galloc(next_pg - g_data_hi - (1u + rnd() % 16u));
        }
    }
    str = galloc(str_len + 1u);
    for (i = 0u; i < str_len; ++i) {
        GP(str)[i] = (uint8_t)(kind == 6u ? (rnd() % 2u ? 0x80u + rnd() % 128u : 1u + rnd() % 127u) : 1u + rnd() % 255u);
    }
    GP(str)[str_len] = 0u;
    if (!bench && ((kind == 4u && rnd() % 2u == 0u) || kind == 10u)) {
        GP(str)[0] = 0u;
    }
    G32(arg1) = key;
    G32(key + 8u) = str;
    hash = vfs_hash_ref64(str);
    bucket_count = bench ? 64u
                 : kind == 7u ? 0u
                 : kind == 10u ? 0x20000000u + rnd() % 0x100000u
                 : kind == 1u || kind == 3u ? 3u + rnd() % 29u
                                            : 1u + rnd() % 32u;
    if (!bench && (kind == 1u || kind == 3u) && hash % bucket_count == 0u) {
        bucket_count = (hash % 31u != 0u) ? 31u : 29u;
        if (hash % bucket_count == 0u) {
            GP(str)[0] = (uint8_t)(1u + rnd() % 126u);
            GP(str)[1] = 0u;
            hash = vfs_hash_ref64(str);
        }
    }
    empty_name = kind == 5u ? key : (key ^ (1u + rnd() % 255u));
    {
        uint32_t n_slots = kind == 7u ? 0u : kind == 10u ? 4u : bucket_count;
        items = n_slots != 0u ? galloc(8u * n_slots) : galloc(8u);
        start = bucket_count != 0u && kind != 10u ? hash % bucket_count : 0u;
        if (bench || kind == 0u || kind == 5u || kind == 10u) {
            stop_at = start;
        } else if (kind == 1u || kind == 3u) {
            stop_at = rnd() % start;
        } else if (kind == 2u) {
            stop_at = start + rnd() % (bucket_count - start);
        } else if (kind == 6u) {
            stop_at = rnd() % bucket_count;
        } else {
            stop_at = bucket_count;
        }
        for (i = 0u; i < n_slots; ++i) {
            uint32_t kw = rnd();
            if (kw == key || kw == empty_name) kw ^= 2u;
            G32(items + i * 8u) = kw;
            G32(items + i * 8u + 4u) = rnd();
        }
        if (bench || kind == 0u || kind == 1u || kind == 5u || kind == 10u || (kind == 6u && rnd() % 2u)) {
            G32(items + stop_at * 8u) = key;
        } else if (kind == 2u || kind == 3u || kind == 6u) {
            G32(items + stop_at * 8u) = empty_name;
        }
    }
    if (!bench && kind == 8u) {
        uint32_t which = rnd() % 5u;
        if (which == 0u) {
            arg1 = s->esp0 - 4u - 4u * (rnd() % 10u);
        } else if (which == 1u) {
            key = s->esp0 - 12u - 4u * (rnd() % 8u);
            G32(arg1) = key;
        } else if (which == 2u) {
            str = s->esp0 - 1u - rnd() % 40u;
            G32(key + 8u) = str;
        } else if (which == 3u) {
            self = s->esp0 - 12u - 4u * (rnd() % 8u);
        } else {
            uint32_t bad_slot = s->esp0 - 4u - 4u * (rnd() % 10u);
            items = bad_slot - (start << 3);
        }
    } else if (!bench && kind == 9u) {
        uint32_t bad_addr = UNMAPPED + (rnd() & 0xff0u);
        uint32_t which = rnd() % 5u;
        if (which == 0u) arg1 = bad_addr;
        else if (which == 1u) G32(arg1) = bad_addr;
        else if (which == 2u) G32(key + 8u) = bad_addr;
        else if (which == 3u) self = bad_addr;
        else items = bad_addr - (start << 3);
    }
    if (self >= DATA_LO && self < g_data_hi) {
        G32(self) = items;
        G32(self + 4u) = bucket_count;
        G32(self + 8u) = empty_name;
    }
    s->r[LM_ECX] = self;
    G32(s->esp0) = SENTINEL;
    G32(s->esp0 + 4u) = arg1;
    snprintf(g_case_note, sizeof g_case_note, "kind %u, table %08x, items %08x, buckets %08x, arg1 %08x, esp0 %08x", kind,
             self, items, bucket_count, arg1, s->esp0);
}

/* ---- 0x10340da0 (steer_blend.h): a stand-in that calls ----------------------------------------------------
 * From the entry or the return of one of its ten calls to its `ret` (ESP E + 4, S + 0x2c), every call made: 0x10341c30
 * and the slots +0x10 and C's +0x2c are drive's stubs (steer_stub), the +0x50 slot is a lifted function, 0x1026ce40
 * (thiscall, `ret 4`; it stores the word [ECX+0x68] at its argument and returns the argument) or 0x103751a0 (thiscall,
 * `ret 4`: it stores three floats at its argument and returns it), and G's call of 0x103751a0 is the lifted function;
 * which functions the slots hold in the game the bytes do not say, these are lifted functions of the slots' calling
 * convention. Each case runs three times from the same state: stand-ins off; on with links off (each call goes back to
 * drive's loop, which enters the stand-in again at the call's return through the table row); on with links on
 * (live_link_set as live.exe's link_init: the lifted callees are called from the stand-in's frame and return to it;
 * 0x10341c30 and the stubs have no record, so those calls go back to drive as before). Both on runs are compared with
 * the off run. Kinds: 0-9 ordinary (the choice after B forced to D, F or G in turn, or as drawn), 10-12 the +0x50
 * slot 0x103751a0 (its matrix pointer [+0x10] zero or a block), 13 odd floats (NaNs of any payload half the time; the
 * pairs at 0x120351f0 hold one NaN in 16), 14 the vtable unmapped (the core hands
 * back at the first virtual call, the lifted body faults there), 15 [[+0x18]+0x44] unmapped (C: at 0x103410d4), 16
 * the +0x2c result unmapped (at 0x103410d9), 17 the +0x10 result unmapped (at 0x103411c2), 18 the +0x50 slot
 * 0x103751a0 with [+0x10] unmapped (a fault inside the callee: with links on, LIVE_JMP_STOP leaves through the
 * stand-in's frame), 19 an MXCSR or x87 control word off the default, or ST7 in use (the glue declines), 20 the +0x50
 * slot 0x10340da0 itself, from the return of the second call with A's conditions: with links on the stand-in enters
 * the stand-in from its own frame, the inner one leaves at its call of 0x10341c30 (no record), so the outer one's
 * linked call comes back elsewhere and it returns; the inner `ret` pops no argument, so the outer one goes on 4 bytes
 * off its frame, as the original does. Besides the three runs' state, the links' own count is checked: a linked call
 * comes back elsewhere in every case of kind 20 and in no other. */
static uint32_t g_steer_kind; /* make_steer's kind of the case */

static uint32_t st_nan(void) { /* a NaN of any sign and payload, quiet or signalling */
    uint32_t m = rnd() & 0x7fffffu;
    return (rnd() & 0x80000000u) | 0x7f800000u | (m != 0u ? m : 1u);
}

/* odd: kind 13's odd floats, and NaNs half the time (which operand's payload an SSE instruction keeps) */
static uint32_t st_val(int odd) {
    return odd && rnd() % 2u ? st_nan() : fr_val(-4.0f, 4.0f, odd);
}

static void make_steer(start_state *s, int bench) {
    static const uint32_t obj_floats[] = {0x20u, 0x50u, 0x58u, 0x98u, 0x9cu, 0xa0u, 0x14cu, 0x168u, 0x16cu, 0x17cu, 0x180u,
                                          0x184u, 0x1a0u, 0x1a4u, 0x1a8u, 0x1b8u, 0x1bcu, 0x1c4u};
    static const uint32_t csrs[] = {0x1f00u, 0x1e80u, 0x9f80u, 0x3f80u, 0x1fc0u};
    static const uint16_t fcws[] = {0x027eu, 0x0e7bu, 0x007fu, 0x037fu};
    static int filled;
    uint32_t kind = bench ? 0u : rnd() % 21u, start = kind == 20u ? 3u : rnd() % 3u == 0u ? 1u + rnd() % 10u : 0u, eip, S, obj,
             vt, i, w;
    int odd = kind == 13u;
    if (!filled) { /* the pairs at 0x120351f0: whatever index a word or G's rounding picks */
        for (i = PAIRS_T_LO; i < PAIRS_T_HI; i += 4u) G32(i) = rnd() % 16u == 0u ? st_nan() : fr_val(-2.0f, 2.0f, rnd() % 64u == 0u);
        filled = 1;
    }
    g_steer_kind = kind;
    eip = start == 0u ? STEER_ENTRY : steer_resume[start - 1u];
    g_data_hi = DATA_LO;
    base_state(s, eip, 0u);
    s->budget = BLEND_BUDGET;
    S = start == 0u ? s->esp0 - 0x28u : s->esp0;
    s->final_esp = S + 0x2cu;
    fill(S - 0x100u, 0x150u, 0);
    for (i = 8u; i <= 0x24u; i += 4u) G32(S + i) = st_val(odd);
    if (rnd() % 3u == 0u) G32(S + 0x14u) = 0u;
    G32(S + 0x28u) = SENTINEL; /* the return address: [E] */
    obj = galloc(0x1d0u);
    fill(obj, 0x1d0u, 0);
    for (i = 0u; i < sizeof obj_floats / sizeof obj_floats[0]; ++i) G32(obj + obj_floats[i]) = st_val(odd);
    if (rnd() % 3u == 0u) G32(obj + 0x9cu) = 0u;
    *(uint16_t *)GP(obj + 0x68u) = (uint16_t)(rnd() % 4u == 0u ? rnd() : rnd() % 96u);
    vt = galloc(0x60u);
    G32(obj) = kind == 14u ? UNMAPPED : vt;
    G32(vt + 0x10u) = STEER_V10;
    G32(vt + 0x50u) = kind >= 10u && kind <= 12u || kind == 18u ? STEER_TO_WORLD : 0x1026ce40u;
    G32(obj + 0x10u) = kind == 18u ? UNMAPPED : kind == 10u ? 0u : galloc(0x50u); /* the +0x50 slot 0x103751a0's matrix */
    G32(obj + 0x18cu) = rnd() % 2u ? 0u : galloc(0x50u);                         /* G's call: ECX = ESI + 0x17c, [+0x10] */
    for (i = 0u; i < 2u; ++i) {
        const uint32_t m = G32(i == 0u ? obj + 0x10u : obj + 0x18cu);
        uint32_t q;
        if (m != 0u && m != UNMAPPED) {
            for (q = 0u; q < 0x50u; q += 4u) G32(m + q) = st_val(odd);
        }
    }
    if (kind == 15u || kind == 16u || rnd() % 3u == 0u) { /* C */
        const uint32_t o18 = galloc(0x48u), o44 = galloc(8u), vt44 = galloc(0x30u);
        G32(obj + 0x18u) = o18;
        G32(o18 + 0x44u) = kind == 15u ? UNMAPPED : o44;
        G32(o44) = vt44;
        G32(vt44 + 0x2cu) = STEER_V2C;
    } else {
        G32(obj + 0x18u) = 0u;
    }
    g_steer_v2c = kind == 16u ? UNMAPPED : galloc(0x3cu);
    if (g_steer_v2c != UNMAPPED) {
        for (i = 0x24u; i < 0x3cu; i += 4u) G32(g_steer_v2c + i) = st_val(odd);
        if (rnd() % 4u == 0u) {
            for (i = 0x24u; i < 0x30u; i += 4u) G32(g_steer_v2c + i + 0xcu) = G32(g_steer_v2c + i); /* no difference */
        }
    }
    g_steer_v10 = kind == 17u ? UNMAPPED : galloc(0x1d8u);
    if (g_steer_v10 != UNMAPPED) G32(g_steer_v10 + 0x1d4u) = rnd();
    if (rnd() % 4u == 0u) G32(S + 0x14u) = G32(obj + (rnd() % 2u ? 0x1bcu : 0x168u)); /* the clamps' equal case */
    GP(obj + 0x139u)[0] = (uint8_t)(rnd() % 4u == 0u ? rnd() | 8u : rnd() & ~8u);
    GP(obj + 0x1b0u)[0] = (uint8_t)(rnd() % 3u == 0u ? rnd() & ~0xeu : rnd());
    GP(0x11bd1b20u)[0] = (uint8_t)(rnd() % 3u == 0u ? 1u + rnd() % 255u : 0u);
    switch (kind % 4u) { /* the choice after B: D, F or G, or as drawn */
    case 0u: GP(obj + 0x1b0u)[0] |= 8u; break;
    case 1u:
        GP(obj + 0x1b0u)[0] &= (uint8_t)~0xeu;
        GP(0x11bd1b20u)[0] = 0u;
        G32(obj + 0x130u) &= ~0x40u;
        GP(obj + 0x138u)[0] &= (uint8_t)~4u;
        break;
    case 2u:
        GP(obj + 0x1b0u)[0] &= (uint8_t)~0xeu;
        GP(0x11bd1b20u)[0] = 1u;
        break;
    default: break;
    }
    if (start == 0u && rnd() % 2u) GP(obj + 0x1b0u)[0] |= 0x10u; /* A, with [+0x18] zero */
    if (kind == 20u) {
        G32(vt + 0x50u) = STEER_ENTRY;
        G32(obj + 0x18u) = 0u;
        GP(obj + 0x1b0u)[0] |= 0x10u;
    }
    *(uint16_t *)GP(0x11bd16dcu) = (uint16_t)rnd();
    for (i = 0u; i < 0xcu; i += 4u) G32(0x11bd193cu + i) = st_val(odd);
    switch (eip) { /* EAX at a return: what the call returned */
    case 0x10340e68u: case 0x10340f31u: case 0x10341094u: case 0x10341053u: /* +0x50: the word's address */
        s->r[LM_EAX] = rnd() % 3u == 0u ? galloc(2u) : rnd() % 2u ? S + 8u : S + 4u;
        w = rnd() % 4u == 0u ? rnd() & 0xffffu : rnd() % 64u;
        *(uint16_t *)GP(s->r[LM_EAX]) = (uint16_t)w;
        if (eip == 0x10340e68u && rnd() % 8u == 0u && s->r[LM_EAX] != S + 4u) {
            *(uint16_t *)GP(S + 4u) = (uint16_t)(w - 0x8000u); /* ax - [S+4] = 0x8000 */
        }
        break;
    case 0x103410d9u: s->r[LM_EAX] = g_steer_v2c; break;
    case 0x10340f91u: /* 0x103751a0: its argument S+0x1c, or a block */
        s->r[LM_EAX] = rnd() % 4u == 0u ? galloc(0xcu) : S + 0x1cu;
        for (i = 0u; i < 0xcu; i += 4u) G32(s->r[LM_EAX] + i) = st_val(odd);
        if (rnd() % 6u == 0u) {
            G32(s->r[LM_EAX]) = G32(S + 8u);
            G32(s->r[LM_EAX] + 8u) = G32(S + 0x18u);
        }
        break;
    case 0x103411b4u: s->r[LM_EAX] = g_steer_v10; break;
    default: break;
    }
    if (start == 0u) s->r[LM_ECX] = obj; else s->r[LM_ESI] = obj;
    if (kind == 19u) {
        switch (rnd() % 3u) {
        case 0u: s->mxcsr = csrs[rnd() % (sizeof csrs / sizeof csrs[0])]; break;
        case 1u: s->fcw = fcws[rnd() % (sizeof fcws / sizeof fcws[0])]; break;
        default:
            s->x87_depth = 8u; /* ST7 in use */
            for (i = 0u; i < 8u; ++i) s->x87_vals[i] = fbits((float)(i + 1u));
            break;
        }
    } else if (!bench && rnd() % 8u == 0u) {
        s->mxcsr = 0x1f80u | rnd() % 64u; /* sticky flags: the default */
    }
    snprintf(g_case_note, sizeof g_case_note, "kind %u, from %08x, object %08x ([+0x18] %08x, [+0x1b0] %02x, [+0x139] %02x, "
             "[+0x130] %08x, [+0x138] %02x), S %08x, eax %08x, mxcsr %04x, fcw %04x, depth %u", kind, eip, obj,
             G32(obj + 0x18u), GP(obj + 0x1b0u)[0], GP(obj + 0x139u)[0], G32(obj + 0x130u), GP(obj + 0x138u)[0], S,
             s->r[LM_EAX], s->mxcsr, s->fcw, s->x87_depth);
}

/* Links as live.exe's link_init sets them: a record per function of the table, fn NULL for the stand-ins that leave
 * by lift_leave (live_main.c: those not in g_native_returns); find gives -1 where drive has a stub. */
static live_link_rec *g_steer_recs;
static uint32_t g_steer_entered, g_steer_none;
static volatile long g_steer_zero[2];

static int steer_find(uint32_t eip) {
    const lift_fn_entry *fe;
    if (eip == STEER_TICK) {
        return -1;
    }
    fe = find_fn(eip);
    return fe != NULL ? (int)(fe - g_core->fns) : -1;
}

static void steer_links(int on) {
    static const uint32_t leaves[6] = {0x1156a650u, 0x1018ce70u, 0x1156d710u, 0x11357e10u, 0x11448aa0u, 0x1038a6a0u};
    if (g_steer_recs == NULL) {
        uint32_t i, k;
        g_steer_recs = calloc(g_core->n_fns + 1u, sizeof *g_steer_recs);
        if (g_steer_recs == NULL) exit(2);
        for (i = 0u; i < g_core->n_fns; ++i) {
            g_steer_recs[i].fn = g_core->fns[i].fn;
            g_steer_recs[i].cov = g_cov;
            g_steer_recs[i].entered = &g_steer_entered;
            for (k = 0u; k < 6u; ++k) {
                if (g_core->fns[i].entry == leaves[k]) g_steer_recs[i].fn = NULL;
            }
        }
        g_steer_recs[g_core->n_fns].cov = g_cov;
        g_steer_recs[g_core->n_fns].entered = &g_steer_none;
    }
    live_link_set(g_steer_recs, g_core->n_fns, steer_find, &g_steer_zero[0], &g_steer_zero[1], 0x10000u, on);
}

/* sr[0] the on runs' segments with links off, sr[1] with links on (live_native_steer_stats); *linked the calls the
 * links made (entries of a lifted callee from the stand-in's frame); *faulted the cases that ended at a fault. */
static int steer_differential(int iterations, int *handed, uint64_t sr[2][5], uint32_t *linked, int *faulted) {
    static outcome a, b, l;
    int i, k, bad = 0;
    *handed = 0;
    *faulted = 0;
    *linked = 0u;
    memset(sr, 0, 2u * 5u * sizeof sr[0][0]);
    g_steer_mode = 1;
    for (i = 0; i < iterations; ++i) {
        start_state s;
        uint64_t n0[2 * NATIVE_N], n1[2 * NATIVE_N], s0[5], s1[5];
        uint32_t e0;
        int d;
        make_steer(&s, 0);
        snapshot();
        run_case(&s, 0, &a);
        live_native_counts(n0);
        live_native_steer_stats(s0);
        run_case(&s, 1, &b);
        live_native_counts(n1);
        live_native_steer_stats(s1);
        for (k = 0; k < 5; ++k) sr[0][k] += s1[k] - s0[k];
        *handed += n1[35] != n0[35] || s1[4] != s0[4];
        d = compare("0x10340da0", i, &a, &b);
        steer_links(1);
        e0 = g_steer_entered;
        live_native_steer_stats(s0);
        run_case(&s, 1, &l);
        live_native_steer_stats(s1);
        steer_links(0);
        *linked += g_steer_entered - e0;
        for (k = 0; k < 5; ++k) sr[1][k] += s1[k] - s0[k];
        d |= compare("0x10340da0 (linked calls)", i, &a, &l);
        /* The links themselves: a linked call comes back elsewhere only when a slot holds 0x10340da0 (kind 20), and
         * there at least once (the inner stand-in leaves at its call of 0x10341c30, which has no record). */
        if (g_steer_kind == 20u ? s1[3] == s0[3] : s1[3] != s0[3]) {
            if (g_shown++ < 10) {
                printf("MISMATCH 0x10340da0 (linked calls) case %d: %llu linked calls came back elsewhere (kind %u)\n  case: %s\n",
                       i, (unsigned long long)(s1[3] - s0[3]), g_steer_kind, g_case_note);
            }
            d = 1;
        }
        bad += d != 0;
        *faulted += a.end == 1;
        if (!a.fallback && a.end != 2) {
            printf("INVALID 0x10340da0 case %d: with the stand-ins off the lifted body did not run\n", i);
            ++bad;
        }
        if (memcmp(a.mem, g_snap_data, a.mem_len < g_data_hi - DATA_LO ? a.mem_len : g_data_hi - DATA_LO) != 0) {
            ++g_changed;
        }
    }
    g_steer_mode = 0;
    return bad;
}

/* ---- 0x112da500 (vfs_refresh.h): a segmented integer + TLS stand-in that calls -------------------------------- */
static live_link_rec *g_vfs_recs;
static uint32_t g_vfs_entered, g_vfs_none;
static volatile long g_vfs_zero[2];

static int vfs_find(uint32_t eip) {
    const lift_fn_entry *fe;
    if (eip != 0x1011fe30u && eip != 0x101206e0u && eip != 0x1026ce40u && eip != 0x103751a0u && eip != VFS_ENTRY) {
        return -1;
    }
    fe = find_fn(eip);
    return fe != NULL ? (int)(fe - g_core->fns) : -1;
}

static void vfs_links(int on) {
    static const uint32_t leaves[6] = {0x1156a650u, 0x1018ce70u, 0x1156d710u, 0x11357e10u, 0x11448aa0u, 0x1038a6a0u};
    if (g_vfs_recs == NULL) {
        uint32_t i, k;
        g_vfs_recs = calloc(g_core->n_fns + 1u, sizeof *g_vfs_recs);
        if (g_vfs_recs == NULL) exit(2);
        for (i = 0u; i < g_core->n_fns; ++i) {
            g_vfs_recs[i].fn = g_core->fns[i].fn;
            g_vfs_recs[i].cov = g_cov;
            g_vfs_recs[i].entered = &g_vfs_entered;
            for (k = 0u; k < 6u; ++k) {
                if (g_core->fns[i].entry == leaves[k]) g_vfs_recs[i].fn = NULL;
            }
        }
        g_vfs_recs[g_core->n_fns].cov = g_cov;
        g_vfs_recs[g_core->n_fns].entered = &g_vfs_none;
    }
    live_link_set(g_vfs_recs, g_core->n_fns, vfs_find, &g_vfs_zero[0], &g_vfs_zero[1], 0x10000u, on);
}

/* Kinds 6-17 below; 0-5 have nothing unmapped or overlapping. 13 and 14: the slots of the first and the second probe loop run
 * into an unmapped page past the data region, whose top 64 KiB are zero (13: the slots before it; 14: also the stack region's
 * first, which the first loop reads). 15: the copy loop's new or old array does. 16: the table or its slots lie in the frame,
 * where the loops store. 17: the table is unmapped at a leaf's return in the loops: the core runs the other leaf, whose cmp's
 * flags stand at the hand-back, or hands back at its call. */
static void make_vfs(start_state *s, int bench) {
    const uint32_t data_end = DATA_LO + DATA_SIZE;
    uint32_t kind = bench ? 0u : rnd() % 18u;
    uint32_t start, eip, S, i, cap, cnt, n_nodes, key, empty, fills;
    uint32_t teb, tls_arr, tls_slot, tls_idx, sentinel;
    uint32_t nodes[3], old_buf, new_buf, hslots, hcap, node_obj, inner_obj, obj24, vt24, mat, s18_hdr;
    (void)bench;
    g_vfs_kind = (uint8_t)kind;
    if (kind == 6u) start = 29u; /* site 28's resume (0x112da7b2): enters vcall site 29 ([eax+0x10] = VFS_ENTRY) */
    else if (kind == 7u) start = 9u; /* site 8's resume (0x112da5d2): node = UNMAPPED - 0x10 -> fault inside 0x1011fe30 (site 9) */
    else if (kind == 8u) start = 27u; /* site 26's resume (0x112da77d): vcall site 27 -> 0x103751a0([obj24+0x10]=UNMAPPED) */
    else if (kind == 9u) start = rnd() % 2u ? 9u : 26u;
    else if (kind == 10u) start = 16u; /* site 15's resume (0x112da672): div ecx with [hashtbl+4] == 0 */
    else if (kind == 11u) start = rnd() % 2u ? 27u : 29u;
    else if (kind == 12u) start = 0u;
    else if (kind == 13u || kind == 14u || kind == 16u) start = 16u;
    else if (kind == 15u) start = 4u;
    else if (kind == 17u) start = 17u + 2u * (rnd() % 4u);
    else start = rnd() % 3u == 0u ? (1u + rnd() % NATIVE_VFS_N_SITES) : 0u;
    eip = start == 0u ? VFS_ENTRY : native_vfs_resume[start - 1u];
    g_data_hi = DATA_LO;
    base_state(s, eip, 0u);
    s->budget = 2u * BLEND_BUDGET; /* a probe whose slot count a store changed runs to the data region's end: 22 million */
    if (kind == 12u) {
        s->esp0 = UNMAPPED + 0x20u;
        s->r[LM_ESP] = s->esp0;
        snprintf(g_case_note, sizeof g_case_note, "kind %u (unmapped frame), start %08x, esp0 %08x", kind, eip, s->esp0);
        return;
    }
    S = start == 0u ? s->esp0 - 0x8cu : s->esp0 - (uint32_t)native_vfs_s_off[start - 1u];
    s->final_esp = S + 0x90u;
    fill(S - 0x20u, 0xb4u, 0);
    G32(S + 0x8cu) = SENTINEL;

    /* TLS block */
    tls_idx = rnd() % 4u;
    teb = galloc(0x40u);
    tls_arr = galloc(32u);
    tls_slot = galloc(16u);
    G32(0x12125644u) = tls_idx;
    G32(teb + 0x2cu) = tls_arr;
    G32(tls_arr + tls_idx * 4u) = tls_slot;
    G32(tls_slot + 4u) = rnd() % 3u;
    s->fs_base = kind == 9u ? UNMAPPED : teb;

    /* .bss / .data state */
    G32(0x12032a3cu) = rnd() % 3u ? G32(tls_slot + 4u) : G32(tls_slot + 4u) + 1u;
    G32(0x12032b00u) = rnd() % 3u ? G32(tls_slot + 4u) : G32(tls_slot + 4u) + 1u;
    G32(0x12032940u) = rnd() % 3u ? G32(tls_slot + 4u) : G32(tls_slot + 4u) + 1u;
    GP(0x12031f14u)[0] = kind == 6u ? 1u : (uint8_t)(rnd() % 2u);
    G32(0x119e1224u) = 0u;
    G32(0x119e1228u) = 0u;
    G32(0x119e122cu) = 0u;
    G32(0x12032934u) = 0u;
    G32(0x12032938u) = 0u;
    G32(0x1203293cu) = 0u;

    sentinel = galloc(32u);
    G32(0x12032a34u) = sentinel;
    n_nodes = kind == 6u ? 0u : (1u + rnd() % 2u);
    for (i = 0u; i < 3u; ++i) nodes[i] = galloc(32u);
    node_obj = galloc(32u);
    inner_obj = galloc(32u);
    {
        uint32_t p1 = galloc(16u), p2 = galloc(16u), p3 = galloc(32u);
        s18_hdr = galloc(32u);
        G32(s18_hdr) = inner_obj;
        G32(s18_hdr + 0x14u) = rnd();
        G32(inner_obj + 8u) = rnd();
        G32(inner_obj + 0x1cu) = rnd();
        G32(p3 + 0x10u) = s18_hdr;
        G32(p2) = p3;
        G32(p1 + 4u) = p2;
        G32(node_obj + 0x14u) = p1;
        G32(node_obj + 0x10u) = rnd();
    }
    key = rnd();
    empty = rnd() % 16u == 0u ? key : rnd();
    for (i = 0u; i < n_nodes; ++i) {
        memcpy(GP(nodes[i]), GP(node_obj), 32u);
        G32(nodes[i] + 0x10u) = rnd() % 4u ? key : rnd();
        G32(nodes[i]) = (i + 1u < n_nodes) ? nodes[i + 1u] : sentinel;
    }
    G32(sentinel) = sentinel;

    /* Arrays and hash table */
    cap = 1u + rnd() % 5u;
    cnt = rnd() % cap;
    old_buf = galloc(cap * 16u + 16u);
    new_buf = galloc((cap + 6u) * 16u + 16u);
    fill(old_buf, cap * 16u + 16u, 0);
    g_vfs_arr = galloc(16u);
    G32(g_vfs_arr) = rnd() % 2u ? cap : 0u;
    G32(g_vfs_arr + 4u) = cnt;
    G32(g_vfs_arr + 8u) = (rnd() % 3u == 0u && start != 5u) ? 0u : old_buf;

    g_vfs_src_arr = galloc(16u);
    {
        uint32_t root_ptr = galloc(8u);
        G32(root_ptr) = kind == 7u ? (UNMAPPED - 0x10u) : (n_nodes > 0u ? nodes[0] : sentinel);
        G32(g_vfs_src_arr) = root_ptr;
        G32(g_vfs_src_arr + 4u) = (rnd() % 6u == 0u) ? 0x80000001u : (rnd() % (cap + 4u));
    }
    g_vfs_src_empty = galloc(16u);
    {
        uint32_t empty_ptr = galloc(8u);
        G32(empty_ptr) = sentinel;
        G32(g_vfs_src_empty) = empty_ptr;
        G32(g_vfs_src_empty + 4u) = 0u;
    }

    /* The table: the key in no slot, in one or in a quarter of them (fills / 3), the empty key likewise (fills % 3); one in
     * eight has up to 1600 slots, so that a probe goes over pages. */
    hcap = kind == 10u ? 0u : 1u + rnd() % (rnd() % 8u == 0u ? 1600u : 6u);
    hslots = galloc((hcap ? hcap : 1u) * 8u + 8u);
    fill(hslots, (hcap ? hcap : 1u) * 8u + 8u, 0);
    fills = rnd() % 9u;
    for (i = 0u; i < hcap; ++i) {
        if (fills / 3u == 2u && rnd() % 4u == 0u) G32(hslots + 8u * i) = key;
        if (fills % 3u == 2u && rnd() % 4u == 0u) G32(hslots + 8u * i) = empty;
    }
    if (hcap != 0u && fills / 3u == 1u) G32(hslots + 8u * (rnd() % hcap)) = key;
    if (hcap != 0u && fills % 3u == 1u) G32(hslots + 8u * (rnd() % hcap)) = empty;
    g_vfs_hashtbl = galloc(16u);
    G32(g_vfs_hashtbl) = hslots;
    G32(g_vfs_hashtbl + 4u) = hcap;
    G32(g_vfs_hashtbl + 8u) = empty;
    g_vfs_hash_ret = rnd();

    obj24 = galloc(0x80u);
    fill(obj24, 0x80u, 0);
    vt24 = galloc(0x20u);
    mat = kind == 8u ? UNMAPPED : galloc(0x50u);
    if (mat != UNMAPPED) fill(mat, 0x50u, 0);
    G32(obj24 + 0x10u) = mat;
    G32(obj24) = (kind == 11u) ? UNMAPPED : vt24;
    if (kind == 8u) G32(vt24 + 4u) = 0x103751a0u;
    else {
        uint32_t r27 = rnd() % 3u;
        G32(vt24 + 4u) = r27 == 0u ? 0x1026ce40u : r27 == 1u ? 0x103751a0u : VFS_V27;
    }
    G32(vt24 + 0x10u) = kind == 6u ? VFS_ENTRY : VFS_V29;
    G32(vt24 + 0xcu) = VFS_V31;
    g_vfs_obj24_ptr = galloc(8u);
    G32(g_vfs_obj24_ptr) = obj24;
    g_vfs_str_buf = galloc(16u);
    G32(g_vfs_str_buf) = rnd();

    /* Consistent stack locals across resume sites */
    G32(S + 0x10u) = key;
    G32(S + 0x14u) = rnd() % 4u;
    G32(S + 0x18u) = s18_hdr;
    G32(S + 0x1cu) = tls_idx * 4u;
    G32(S + 0x20u) = hcap ? rnd() % hcap : 0u;
    G32(S + 0x24u) = (start == 4u || start == 5u) ? old_buf : g_vfs_obj24_ptr;
    G32(S + 0x28u) = n_nodes > 0u ? nodes[0] : sentinel;
    if (kind == 6u) G32(S + 0x28u) = sentinel;

    /* Per-resume register prerequisites */
    if (start == 1u || start == 2u) s->r[LM_EAX] = g_vfs_arr;
    if (start == 2u) s->r[LM_EBX] = g_vfs_arr;
    if (start == 3u) { s->r[LM_EAX] = g_vfs_src_arr; s->r[LM_EBX] = g_vfs_arr; }
    if (start == 4u) { s->r[LM_EAX] = new_buf; s->r[LM_EBX] = g_vfs_arr; s->r[LM_ESI] = G32(S + 0x24u) = old_buf; }
    if (start == 5u) {
        uint32_t idx = cnt ? rnd() % cnt : 0u;
        s->r[LM_EBX] = g_vfs_arr;
        G32(g_vfs_arr + 4u) = cnt ? cnt : 1u;
        G32(g_vfs_arr + 8u) = new_buf;
        G32(S + 0x1cu) = idx;
        G32(S + 0x24u) = old_buf;
        s->r[LM_EDI] = old_buf + 8u + idx * 16u;
        s->r[LM_ESI] = new_buf + idx * 16u;
    }
    if (start == 7u || start == 12u) s->r[LM_EAX] = g_vfs_hashtbl;
    if (start == 9u) s->r[LM_EAX] = g_vfs_src_arr;
    if (start == 10u) s->r[LM_ESI] = nodes[0];
    if (start == 11u) { s->r[LM_EAX] = g_vfs_obj24_ptr; s->r[LM_ESI] = nodes[0]; }
    if (start >= 13u && start <= 16u) { s->r[LM_ESI] = g_vfs_hashtbl; s->r[LM_EAX] = g_vfs_str_buf; }
    if (start >= 17u && start <= 24u) {
        uint32_t pr = hcap ? rnd() % hcap : 0u;
        s->r[LM_ESI] = g_vfs_hashtbl;
        s->r[LM_EBX] = pr;
        s->r[LM_EDI] = pr * 8u;
        s->r[LM_EAX] = rnd() % 2u;
        if ((start & 1u) != 0u && rnd() % 8u != 0u) G32(S - 4u) = G32(hslots + 8u * pr); /* 0x1011fe30 has just copied it */
    }
    if (kind == 17u) s->r[LM_ESI] = UNMAPPED + 4u * (rnd() % 0x400u);
    if (kind == 13u) { /* mapped slots, all zero, then the unmapped page */
        uint32_t m = 1u + rnd() % 1500u, h = rnd() % m;
        G32(g_vfs_hashtbl) = data_end - 8u * m;
        G32(g_vfs_hashtbl + 4u) = m + 1u + rnd() % 8u;
        s->r[LM_EAX] = h;
    }
    if (kind == 14u) { /* the hash's slot is at the stack region's start; from there to the end neither key; then as kind 13 */
        uint32_t m = 1u + rnd() % 1500u, h = m + (STACK_LO - data_end) / 8u + rnd() % 64u;
        G32(g_vfs_hashtbl) = data_end - 8u * m;
        G32(g_vfs_hashtbl + 4u) = h + 1u + rnd() % 1500u;
        s->r[LM_EAX] = h;
    }
    if (kind == 15u) {
        uint32_t part = data_end - 16u * (rnd() % 4u) - 4u * (rnd() % 5u);
        cnt = 4u + rnd() % 3u;
        G32(g_vfs_arr + 4u) = cnt;
        if (rnd() % 2u) {
            s->r[LM_EAX] = part;
        } else {
            s->r[LM_ESI] = part;
            s->r[LM_EAX] = galloc(cnt * 16u);
            G32(S + 0x24u) = part;
        }
    }
    if (kind == 16u) {
        uint32_t at, n = 1u + rnd() % 12u;
        s->r[LM_EAX] = rnd();
        if (rnd() % 2u) { /* the last slot at [S - 4], [S - 8] or [S - 0xc]; nothing the function reads later lies in one */
            G32(g_vfs_hashtbl) = S + 4u - 4u * (rnd() % 3u) - 8u * n;
            G32(g_vfs_hashtbl + 4u) = n;
            switch (rnd() % 8u) { /* the key or the empty key a word the loops store there: a count, an address, a return */
            case 0u: G32(S + 0x10u) = G32(g_vfs_hashtbl + 4u); break;
            case 1u: G32(S + 0x10u) = S - 8u; break;
            case 2u: G32(S + 0x10u) = native_vfs_resume[16]; break;
            case 3u: G32(S + 0x10u) = native_vfs_resume[20]; break;
            case 4u: G32(g_vfs_hashtbl + 8u) = S + 0x10u; break;
            case 5u: G32(g_vfs_hashtbl + 8u) = native_vfs_resume[18]; break;
            case 6u: G32(g_vfs_hashtbl + 8u) = native_vfs_resume[22]; break;
            default: break;
            }
        } else {
            do { /* not with the slot count in a dword the loops store (they would run to the data region's end), nor over the
                    return address [S + 0x8c] (the ret would run whatever the empty key is the address of) */
                at = S - 0x18u + 4u * (rnd() % 0x27u);
            } while (at + 4u >= S - 0xcu && at + 4u < S);
            G32(at) = hslots;
            G32(at + 4u) = hcap;
            G32(at + 8u) = empty;
            g_vfs_hashtbl = s->r[LM_ESI] = at;
        }
    }
    if (start == 25u || start == 26u) s->r[LM_ESI] = g_vfs_hashtbl;
    if ((start >= 27u && start <= 32u) || start >= 51u) s->r[LM_ESI] = obj24;
    if (start == 42u) {
        uint32_t pr = hcap ? rnd() % hcap : 0u;
        s->r[LM_ESI] = g_vfs_hashtbl;
        s->r[LM_EDI] = pr * 8u;
    }
    if (start >= 43u && start <= 50u) {
        s->r[LM_ESI] = n_nodes > 0u ? nodes[0] : sentinel;
        if (start == 43u) s->r[LM_EAX] = 0xffffffffu;
        if (start == 48u) s->r[LM_EAX] = galloc(0x124f80u);
    }
    snprintf(g_case_note, sizeof g_case_note, "kind %u, start %08x (site %u), fs_base %08x, esp0 %08x", kind, eip, start,
             s->fs_base, s->esp0);
}

static int vfs_differential(int iterations, int *handed, uint64_t sr[2][5], uint32_t *linked, int *faulted) {
    static outcome a, b, l;
    static uint8_t bss_snap[0x4000], bss_a[0x4000], bss_run[0x4000];
    int i, k, bad = 0;
    *handed = 0;
    *faulted = 0;
    *linked = 0u;
    memset(sr, 0, 2u * 5u * sizeof sr[0][0]);
    memset(g_vfs_probes, 0, sizeof g_vfs_probes);
    g_vfs_longest = 0u;
    g_vfs_mode = 1;
    for (i = 0; i < iterations; ++i) {
        start_state s;
        uint64_t n0[2 * NATIVE_N], n1[2 * NATIVE_N], s0[5], s1[5];
        uint32_t e0;
        int d;
        make_vfs(&s, 0);
        snapshot();
        memcpy(bss_snap, GP(VFS_BSS_VEC), 0x1000u);
        memcpy(bss_snap + 0x1000u, GP(VFS_BSS_TLS), 0x1000u);
        memcpy(bss_snap + 0x2000u, GP(VFS_BSS_LO), 0x2000u);
        if (s.entry == 0x112da672u) {
            restore();
            vfs_count_probe(s.r[LM_ESI], G32(s.r[LM_ESP] + 0x10u), s.r[LM_EAX]);
        }
        g_vfs_count = 1;
        run_case(&s, 0, &a);
        g_vfs_count = 0;
        memcpy(bss_a, GP(VFS_BSS_VEC), 0x1000u);
        memcpy(bss_a + 0x1000u, GP(VFS_BSS_TLS), 0x1000u);
        memcpy(bss_a + 0x2000u, GP(VFS_BSS_LO), 0x2000u);

        memcpy(GP(VFS_BSS_VEC), bss_snap, 0x1000u);
        memcpy(GP(VFS_BSS_TLS), bss_snap + 0x1000u, 0x1000u);
        memcpy(GP(VFS_BSS_LO), bss_snap + 0x2000u, 0x2000u);
        live_native_counts(n0);
        live_native_vfs_stats(s0);
        run_case(&s, 1, &b);
        live_native_counts(n1);
        live_native_vfs_stats(s1);
        for (k = 0; k < 5; ++k) sr[0][k] += s1[k] - s0[k];
        *handed += n1[39] != n0[39] || s1[4] != s0[4];
        d = compare("0x112da500", i, &a, &b);
        memcpy(bss_run, GP(VFS_BSS_VEC), 0x1000u);
        memcpy(bss_run + 0x1000u, GP(VFS_BSS_TLS), 0x1000u);
        memcpy(bss_run + 0x2000u, GP(VFS_BSS_LO), 0x2000u);
        if (memcmp(bss_a, bss_run, sizeof bss_a) != 0) {
            if (g_shown++ < 10) printf("MISMATCH 0x112da500 case %d: .bss globals differ\n  case: %s\n", i, g_case_note);
            d = 1;
        }

        memcpy(GP(VFS_BSS_VEC), bss_snap, 0x1000u);
        memcpy(GP(VFS_BSS_TLS), bss_snap + 0x1000u, 0x1000u);
        memcpy(GP(VFS_BSS_LO), bss_snap + 0x2000u, 0x2000u);
        vfs_links(1);
        e0 = g_vfs_entered;
        live_native_vfs_stats(s0);
        run_case(&s, 1, &l);
        live_native_vfs_stats(s1);
        vfs_links(0);
        *linked += g_vfs_entered - e0;
        for (k = 0; k < 5; ++k) sr[1][k] += s1[k] - s0[k];
        d |= compare("0x112da500 (linked calls)", i, &a, &l);
        memcpy(bss_run, GP(VFS_BSS_VEC), 0x1000u);
        memcpy(bss_run + 0x1000u, GP(VFS_BSS_TLS), 0x1000u);
        memcpy(bss_run + 0x2000u, GP(VFS_BSS_LO), 0x2000u);
        if (memcmp(bss_a, bss_run, sizeof bss_a) != 0) {
            if (g_shown++ < 10) printf("MISMATCH 0x112da500 (linked calls) case %d: .bss globals differ\n  case: %s\n", i, g_case_note);
            d = 1;
        }
        if (g_vfs_kind == 6u ? s1[3] == s0[3] : s1[3] != s0[3]) {
            if (g_shown++ < 10) {
                printf("MISMATCH 0x112da500 (linked calls) case %d: %llu linked calls came back elsewhere (kind %u)\n  case: %s\n",
                       i, (unsigned long long)(s1[3] - s0[3]), g_vfs_kind, g_case_note);
            }
            d = 1;
        }
        bad += d != 0;
        *faulted += a.end == 1;
        if (!a.fallback && a.end != 2) {
            printf("INVALID 0x112da500 case %d: with the stand-ins off the lifted body did not run\n", i);
            ++bad;
        }
        if (memcmp(a.mem, g_snap_data, a.mem_len < g_data_hi - DATA_LO ? a.mem_len : g_data_hi - DATA_LO) != 0) {
            ++g_changed;
        }
    }
    g_vfs_mode = 0;
    return bad;
}

/* ---- 0x112ddee0 (name_insert.h) ------------------------------------------------------------------------
 * this: +0 buckets (8 bytes/slot: +0 key, +4 val), +4 count, +8 empty_key; [E+4] &key, [E+8] &val (`ret 8`).
 * Kinds: 0-9 hits/inserts/collisions/wraps/key==empty_key/empty-string/signed-long-strings; 10 full table
 * (rehash: core declines, atomic_112ddee0 grows to 2*count+1 via 0x10102f50 -> ALLOC_FN, recursively reinserts,
 * frees via FREE_FN); 11-12 overlap frame or this/arg2 (declined); 13 unmapped (both fault alike). */
static uint32_t nins_hash64(const uint8_t *s) {
    uint16_t di = 0u, si = 0u;
    uint32_t i;
    for (i = 0u; s[i] != 0u; ++i) {
        if ((i & 1u) == 0u) di = (uint16_t)(di + (uint16_t)(int16_t)(int8_t)s[i]);
        else si = (uint16_t)(si + (uint16_t)(int16_t)(int8_t)s[i]);
    }
    return ((uint32_t)si << 16) | (uint32_t)di;
}

static void make_nins(start_state *s, int bench) {
    uint32_t kind = bench ? 0u : rnd() % 14u;
    uint32_t self, buckets, count, empty_key, arg1, arg2, key_val, str_addr, s_len, val, hash, start_idx, target_idx, i, lo;
    g_data_hi = DATA_LO;
    base_state(s, NATIVE_NINS_ENTRY, 8u);
    s->budget = 2000000u;
    lo = s->esp0 - NATIVE_NINS_BELOW;
    self = galloc(12u);
    arg1 = galloc(4u);
    arg2 = galloc(4u);
    key_val = galloc(12u);
    s_len = bench ? 12u : kind == 7u ? 0u : kind == 8u ? (40u + rnd() % 260u) : (1u + rnd() % 32u);
    str_addr = galloc(s_len + 1u);
    for (i = 0u; i < s_len; ++i) {
        uint8_t ch = kind == 8u ? (uint8_t)(0x80u + rnd() % 127u) : (uint8_t)('a' + rnd() % 26u);
        if (kind == 8u && rnd() % 3u == 0u) ch = (uint8_t)(1u + rnd() % 127u);
        GP(str_addr)[i] = ch;
    }
    GP(str_addr)[s_len] = 0u;
    G32(key_val + 8u) = str_addr;
    G32(arg1) = key_val;
    val = rnd();
    G32(arg2) = val;
    hash = nins_hash64(GP(str_addr));
    count = bench ? 16u : kind == 10u ? (1u + rnd() % 8u) : (1u + rnd() % 20u);
    if ((kind == 2u || kind == 5u) && count >= 2u && (hash % count) == 0u) {
        GP(str_addr)[0] = (uint8_t)('b' + rnd() % 20u);
        if (s_len == 0u) { GP(str_addr)[0] = 'x'; GP(str_addr)[1] = 0u; }
        hash = nins_hash64(GP(str_addr));
        if ((hash % count) == 0u) count += (hash % (count + 1u)) != 0u ? 1u : 2u;
    }
    empty_key = kind == 6u ? key_val : (rnd() % 2u ? 0u : (rnd() | 1u));
    if (empty_key == key_val && kind != 6u) empty_key ^= 1u;
    buckets = galloc(4u + count * 8u) + 4u;
    G32(buckets - 4u) = buckets - 4u;
    start_idx = hash % count;
    target_idx = bench ? start_idx
               : (kind == 2u || kind == 5u) ? (start_idx != 0u ? rnd() % start_idx : 0u)
               : (kind == 1u || kind == 4u) ? ((start_idx + 1u + rnd() % count) % count)
                                            : start_idx;
    for (i = 0u; i < count; ++i) {
        uint32_t kobj = galloc(12u), ks = galloc(8u), c;
        GP(ks)[0] = (uint8_t)('k' + (i % 15u));
        GP(ks)[1] = 0u;
        G32(kobj + 8u) = ks;
        c = kobj;
        if (c == key_val || c == empty_key) c ^= 0x100u;
        if (kind == 10u) {
            G32(buckets + i * 8u) = c;
        } else {
            uint32_t step = (i + count - start_idx) % count, tstep = (target_idx + count - start_idx) % count;
            if (step < tstep) G32(buckets + i * 8u) = c;
            else if (step == tstep) G32(buckets + i * 8u) = (bench || kind <= 2u || kind == 6u) ? key_val : empty_key;
            else G32(buckets + i * 8u) = rnd() % 3u == 0u ? c : empty_key;
        }
        G32(buckets + i * 8u + 4u) = rnd();
    }
    G32(self) = buckets;
    G32(self + 4u) = count;
    G32(self + 8u) = empty_key;
    if (kind == 11u) {
        uint32_t w = rnd() % 5u;
        if (w == 0u) self = lo + 4u * (rnd() % 14u);
        else if (w == 1u) arg1 = lo + 4u * (rnd() % 14u);
        else if (w == 2u) arg2 = lo + 4u * (rnd() % 14u);
        else if (w == 3u) G32(key_val + 8u) = lo + rnd() % 0x38u;
        else { buckets = lo + 4u * (rnd() % 14u) - start_idx * 8u; G32(self) = buckets; }
    } else if (kind == 12u) {
        if (rnd() % 2u) { buckets = self - target_idx * 8u + 4u * (rnd() % 2u); G32(self) = buckets; }
        else arg2 = buckets + target_idx * 8u;
    } else if (kind == 13u) {
        uint32_t w = rnd() % 5u;
        if (w == 0u) arg1 = UNMAPPED;
        else if (w == 1u) G32(arg1) = UNMAPPED;
        else if (w == 2u) G32(key_val + 8u) = UNMAPPED;
        else if (w == 3u) self = UNMAPPED;
        else { buckets = UNMAPPED - target_idx * 8u; G32(self) = buckets; }
    }
    s->r[LM_ECX] = self;
    G32(s->esp0) = SENTINEL;
    G32(s->esp0 + 4u) = arg1;
    G32(s->esp0 + 8u) = arg2;
    snprintf(g_case_note, sizeof g_case_note, "kind %u, this %08x, buckets %08x, count %u, start %u, target %u, esp0 %08x",
             kind, self, buckets, count, start_idx, target_idx, s->esp0);
}

/* ---- 0x100ef2c0 (string_alloc.h) and 0x100ef330 (wstring_alloc.h) ---------------------------------------- */
typedef void (*str_maker)(start_state *s, int bench);
static live_link_rec *g_str_recs;

static void str_alloc_link_stub(lift_ctx *c) {
    stub(c, g_cur_outcome);
}

static int str_find(uint32_t eip) {
    const lift_fn_entry *fe = find_fn(eip);
    return fe != NULL ? (int)(fe - g_core->fns) : -1;
}

static void str_links(int on) {
    if (g_str_recs == NULL) {
        uint32_t i;
        g_str_recs = calloc(g_core->n_fns + 1u, sizeof *g_str_recs);
        if (g_str_recs == NULL) exit(2);
        for (i = 0u; i < g_core->n_fns; ++i) {
            g_str_recs[i].fn = g_core->fns[i].entry == ALLOC_FN ? str_alloc_link_stub : g_core->fns[i].fn;
            g_str_recs[i].cov = g_cov;
            g_str_recs[i].entered = &g_steer_entered;
        }
        g_str_recs[g_core->n_fns].cov = g_cov;
        g_str_recs[g_core->n_fns].entered = &g_steer_none;
    }
    live_link_set(g_str_recs, g_core->n_fns, str_find, &g_steer_zero[0], &g_steer_zero[1], 0x10000u, on);
}

static uint32_t g_str_kind;

static void make_str8(start_state *s, int bench) {
    uint32_t kind = bench ? 1u : rnd() % 12u;
    uint32_t start = bench ? 0u : (kind >= 3u && kind <= 6u) || (kind == 9u) ? 1u : rnd() % 2u;
    uint32_t eip = start == 0u ? NATIVE_STR8_ENTRY : NATIVE_STR8_RESUME;
    uint32_t S, obj, src, buf, cap, len, begin, end, i;
    g_str_kind = kind;
    g_str_alloc_kind = 0u;
    g_data_hi = DATA_LO;
    base_state(s, eip, 8u);
    s->esp_run = 1;
    S = start == 0u ? s->esp0 - 0x18u : s->esp0;
    fill(S - 0x40u, 0x80u, 0);
    cap = kind == 0u ? 0u : bench ? 32u : 1u + rnd() % 80u;
    len = bench ? 24u : kind == 4u ? 0u : rnd() % 80u;
    src = galloc(len + 16u);
    for (i = 0u; i < len + 16u; ++i) GP(src)[i] = (uint8_t)rnd();
    buf = galloc(cap + 96u);
    if (kind == 6u && len > 0u) {
        uint32_t off = rnd() % (len < 16u ? len : 16u);
        buf = src + off;
        if (cap + 16u > len + 16u - off) cap = len > off ? len - off : 0u;
    }
    if (kind == 7u) {
        obj = UNMAPPED;
    } else if (kind == 2u) {
        obj = S + 4u * (rnd() % 4u);
    } else {
        obj = galloc(12u);
    }
    if (obj != UNMAPPED) {
        G32(obj) = cap;
        G32(obj + 4u) = rnd();
        G32(obj + 8u) = rnd();
    }
    begin = src;
    end = kind == 5u ? begin - (1u + rnd() % 16u) : begin + len;
    if (kind == 9u && start == 1u) {
        uint32_t sub = rnd() % 3u;
        if (sub == 0u) {
            begin = UNMAPPED;
            end = UNMAPPED + 8u;
        } else if (sub == 1u) {
            end = begin;
            if (obj != UNMAPPED) {
                cap = UNMAPPED - ((buf + 8u) & ~3u);
                G32(obj) = cap;
            }
        } else {
            buf = DATA_LO + DATA_SIZE - 8u;
            len = 8u;
            end = begin + len;
        }
    }
    if (kind == 8u && start == 0u && cap != 0u) g_str_alloc_kind = 1u;
    if (kind == 10u && start == 0u && cap != 0u) g_str_alloc_kind = 2u;
    if (kind == 11u && start == 0u && cap != 0u) g_str_alloc_kind = 3u;
    G32(S + 0x18u) = SENTINEL;
    G32(S + 0x1cu) = begin;
    G32(S + 0x20u) = end;
    GP(NATIVE_STR8_TERM)[0] = (uint8_t)rnd();
    if (start == 0u) {
        s->r[LM_ECX] = obj;
    } else {
        s->r[LM_ESI] = obj;
        s->r[LM_EAX] = kind == 8u ? UNMAPPED : (buf + (rnd() % 4u));
    }
    snprintf(g_case_note, sizeof g_case_note, "str8 kind %u start %u obj %08x cap %u len %u alloc_kind %u",
             kind, start, obj, cap, len, g_str_alloc_kind);
}

static void make_wstr(start_state *s, int bench) {
    uint32_t kind = bench ? 1u : rnd() % 12u;
    uint32_t start = bench ? 0u : (kind >= 3u && kind <= 6u) || (kind == 9u) ? 1u : rnd() % 2u;
    uint32_t eip = start == 0u ? NATIVE_WSTR_ENTRY : NATIVE_WSTR_RESUME;
    uint32_t S, obj, src, buf, cap, nbytes, begin, end, i;
    g_str_kind = kind;
    g_str_alloc_kind = 0u;
    g_data_hi = DATA_LO;
    base_state(s, eip, 8u);
    s->esp_run = 1;
    S = start == 0u ? s->esp0 - 0x18u : s->esp0;
    fill(S - 0x40u, 0x80u, 0);
    cap = kind == 0u ? 0u : bench ? 32u : 1u + rnd() % 60u;
    nbytes = bench ? 48u : kind == 4u ? 0u : rnd() % 120u;
    src = galloc(nbytes + 16u);
    for (i = 0u; i < nbytes + 16u; ++i) GP(src)[i] = (uint8_t)rnd();
    buf = galloc(cap * 2u + 160u);
    if (kind == 6u && nbytes > 2u) {
        uint32_t off = rnd() % (nbytes < 16u ? nbytes : 16u);
        buf = src + off;
        if (cap * 2u + 16u > nbytes + 16u - off) cap = nbytes > off ? (nbytes - off) / 2u : 0u;
    }
    if (kind == 7u) {
        obj = UNMAPPED;
    } else if (kind == 2u) {
        obj = S + 4u * (rnd() % 4u);
    } else {
        obj = galloc(12u);
    }
    if (obj != UNMAPPED) {
        G32(obj) = cap;
        G32(obj + 4u) = rnd();
        G32(obj + 8u) = rnd();
    }
    begin = src;
    end = kind == 5u ? begin - (1u + rnd() % 16u) : begin + nbytes;
    if (kind == 9u && start == 1u) {
        uint32_t sub = rnd() % 3u;
        if (sub == 0u) {
            begin = UNMAPPED;
            end = UNMAPPED + 8u;
        } else if (sub == 1u) {
            end = begin;
            if (obj != UNMAPPED) {
                cap = (UNMAPPED - ((buf + 8u) & ~3u)) / 2u;
                G32(obj) = cap;
            }
        } else {
            buf = DATA_LO + DATA_SIZE - 8u;
            nbytes = 8u;
            end = begin + nbytes;
        }
    }
    if (kind == 8u && start == 0u && cap != 0u) g_str_alloc_kind = 1u;
    if (kind == 10u && start == 0u && cap != 0u) g_str_alloc_kind = 2u;
    if (kind == 11u && start == 0u && cap != 0u) g_str_alloc_kind = 3u;
    G32(S + 0x18u) = SENTINEL;
    G32(S + 0x1cu) = begin;
    G32(S + 0x20u) = end;
    *(uint16_t *)GP(NATIVE_WSTR_TERM) = (uint16_t)rnd();
    if (start == 0u) {
        s->r[LM_ECX] = obj;
    } else {
        s->r[LM_EDI] = obj;
        s->r[LM_EAX] = kind == 8u ? UNMAPPED : (buf + (rnd() % 4u));
    }
    snprintf(g_case_note, sizeof g_case_note, "wstr kind %u start %u obj %08x cap %u nbytes %u alloc_kind %u",
             kind, start, obj, cap, nbytes, g_str_alloc_kind);
}

static int str_differential(const char *label, str_maker make, void (*get_stats)(uint64_t[5]), int count_idx,
                            int iterations, int *handed, uint64_t sr[2][5], uint32_t *linked, int *faulted) {
    static outcome a, b, l;
    int i, k, bad = 0;
    *handed = 0;
    *faulted = 0;
    *linked = 0u;
    memset(sr, 0, 2u * 5u * sizeof sr[0][0]);
    g_str_mode = 1;
    for (i = 0; i < iterations; ++i) {
        start_state s;
        uint64_t n0[2 * NATIVE_N], n1[2 * NATIVE_N], s0[5], s1[5];
        uint32_t e0;
        int d;
        make(&s, 0);
        snapshot();
        run_case(&s, 0, &a);
        live_native_counts(n0);
        get_stats(s0);
        run_case(&s, 1, &b);
        live_native_counts(n1);
        get_stats(s1);
        for (k = 0; k < 5; ++k) sr[0][k] += s1[k] - s0[k];
        *handed += n1[count_idx] != n0[count_idx] || s1[4] != s0[4];
        d = compare(label, i, &a, &b);
        str_links(1);
        e0 = g_steer_entered;
        get_stats(s0);
        run_case(&s, 1, &l);
        get_stats(s1);
        str_links(0);
        *linked += g_steer_entered - e0;
        for (k = 0; k < 5; ++k) sr[1][k] += s1[k] - s0[k];
        d |= compare(label, i, &a, &l);
        if (g_str_alloc_kind == 2u ? s1[3] == s0[3] : s1[3] != s0[3]) {
            if (g_shown++ < 10) {
                printf("MISMATCH %s (linked) case %d: else %llu, alloc_kind %u\n  case: %s\n",
                       label, i, (unsigned long long)(s1[3] - s0[3]), g_str_alloc_kind, g_case_note);
            }
            d = 1;
        }
        bad += d != 0;
        *faulted += a.end == 1;
        if (!a.fallback && a.end != 2) {
            printf("INVALID %s case %d: with the stand-ins off the lifted body did not run\n", label, i);
            ++bad;
        }
        if (memcmp(a.mem, g_snap_data, a.mem_len < g_data_hi - DATA_LO ? a.mem_len : g_data_hi - DATA_LO) != 0) {
            ++g_changed;
        }
    }
    g_str_mode = 0;
    return bad;
}

/* ---- recorded calls (cases mode) -----------------------------------------------------------------------
 * test_native64.exe <image.bin> cases <file>: every call of a NATIVE function that live.exe --native-capture
 * recorded (native_cases.h), at its own addresses: this process reserves the free part of its low 4 GiB before
 * lifted.dll is loaded, as live.exe does, and commits the pages of one case at a time. Each case runs from the
 * recorded registers, flags, XMM0-7, MXCSR, x87 state and guest bytes with the stand-ins off and on and is
 * compared as a random case is: memory over every page of the case (the recorded bytes, zero around them) except
 * the stack below the final ESP, and the allocator stub's arena, a 16 MiB run of free pages no case uses. */
#define REC_MARGIN 0x4000u
#define ARENA_SIZE 0x01000000u

/* fxsave64 [rcx] / fxrstor64 [rcx] */
LIFT_THUNK(t_fxsave64) = {0x48, 0x0f, 0xae, 0x01, 0xc3};
LIFT_THUNK(t_fxrstor64) = {0x48, 0x0f, 0xae, 0x09, 0xc3};

/* The recorded x87 state and MXCSR; every XMM register keeps its value (the image is this moment's fxsave). */
static __declspec(noinline) void load_x87(const uint8_t *fx, uint32_t mxcsr) {
    __declspec(align(16)) uint8_t img[512];
    LIFT_TX(t_fxsave64)(img);
    memcpy(img, fx, 6u); /* FCW, FSW, abridged tag word, reserved */
    memset(img + 6, 0, 18u);
    memcpy(img + 24, &mxcsr, 4u);
    memcpy(img + 32, fx + 32, 128u); /* ST0-7 */
    LIFT_TX(t_fxrstor64)(img);
}

static uint8_t g_block_used[0x10000]; /* 64 KiB blocks of the low 4 GiB: 1 reserved here, 2 a case's */
static uint32_t g_arena_lo;

static void reserve_low(void) {
    MEMORY_BASIC_INFORMATION mbi;
    uint64_t a = 0x10000u;
    while (a < (1ull << 32) && VirtualQuery((void *)(uintptr_t)a, &mbi, sizeof mbi) != 0u) {
        uint64_t lo = ((uint64_t)(uintptr_t)mbi.BaseAddress + 0xffffu) & ~0xffffull, hi = (uint64_t)(uintptr_t)mbi.BaseAddress + mbi.RegionSize;
        a = hi;
        if (hi > (1ull << 32)) hi = 1ull << 32;
        hi &= ~0xffffull;
        if (mbi.State == MEM_FREE && lo < hi && VirtualAlloc((void *)(uintptr_t)lo, (SIZE_T)(hi - lo), MEM_RESERVE, PAGE_NOACCESS) != NULL) {
            memset(g_block_used + (lo >> 16), 1, (size_t)((hi - lo) >> 16));
        }
    }
}

typedef struct rec_ref {
    const native_case_head *h;
    const native_case_ptr *ptr;
    const native_case_range **rg;
    const uint8_t **bytes;
} rec_ref;

static uint32_t *g_pages, g_npages, g_pages_cap;
static uint8_t *g_page_snap;

static void add_pages(uint64_t lo, uint64_t hi) {
    uint64_t p;
    for (p = lo >> 12; p << 12 < hi; ++p) {
        if (g_npages == g_pages_cap) {
            g_pages_cap = g_pages_cap != 0u ? 2u * g_pages_cap : 1024u;
            g_pages = realloc(g_pages, g_pages_cap * sizeof *g_pages);
            if (g_pages == NULL) exit(2);
        }
        g_pages[g_npages++] = (uint32_t)p;
    }
}

static int u32_order(const void *a, const void *b) {
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return x < y ? -1 : x > y ? 1 : 0;
}

/* The pages of a case: its ranges and REC_MARGIN of stack below its ESP. 0 when one leaves the 32-bit space. */
static int case_pages(const rec_ref *k) {
    uint32_t i, n = 0u, esp = k->h->r[LM_ESP];
    g_npages = 0u;
    for (i = 0u; i < k->h->n_ranges; ++i) {
        if ((uint64_t)k->rg[i]->addr + k->rg[i]->len > 1ull << 32) return 0;
        if ((k->rg[i]->flags & NATIVE_RANGE_FIXED) && (k->rg[i]->addr & ~0xfffu) == RAYS_GLOBALS &&
            (uint64_t)k->rg[i]->addr + k->rg[i]->len <= RAYS_GLOBALS + 4096u) {
            continue; /* committed once, beside DEVICE_PAGE (main) */
        }
        add_pages(k->rg[i]->addr, (uint64_t)k->rg[i]->addr + k->rg[i]->len);
    }
    if (esp < 0x10000u + REC_MARGIN || esp > 0xfffffff0u) return 0;
    add_pages(esp - REC_MARGIN, (uint64_t)esp + 4u);
    qsort(g_pages, g_npages, sizeof *g_pages, u32_order);
    for (i = 0u; i < g_npages; ++i) {
        if (n == 0u || g_pages[n - 1u] != g_pages[i]) g_pages[n++] = g_pages[i];
    }
    g_npages = n;
    return 1;
}

/* FORCE_PAGE (0x120ffa30's) is this harness's, committed for the whole run in a block no case maps (3): a case's
 * ranges there are copied into it, it is snapshotted and compared as a case's page is, and it is cleared after the
 * case, not decommitted. map_pages refuses any other page of that block. */
static void unmap_pages(void) {
    uint32_t i;
    for (i = 0u; i < g_npages; ++i) {
        if (g_pages[i] == FORCE_PAGE >> 12) {
            memset(GP(FORCE_PAGE), 0, 4096u);
            continue;
        }
        VirtualFree(GP(g_pages[i] << 12), 4096u, MEM_DECOMMIT);
        g_c->pt[g_pages[i]] = NULL;
    }
}

static int map_pages(void) {
    uint32_t i;
    for (i = 0u; i < g_npages; ++i) {
        if (g_pages[i] == FORCE_PAGE >> 12) continue;
        if (g_block_used[g_pages[i] >> 4] == 0u || g_block_used[g_pages[i] >> 4] == 3u ||
            VirtualAlloc(GP(g_pages[i] << 12), 4096u, MEM_COMMIT, PAGE_READWRITE) != GP(g_pages[i] << 12)) {
            g_npages = i;
            unmap_pages();
            return 0;
        }
        g_c->pt[g_pages[i]] = GP(g_pages[i] << 12);
    }
    return 1;
}

static int pairs_resume(uint32_t eip) {
    return eip == NATIVE_PAIRS_RESUME_PUSH || eip == NATIVE_PAIRS_RESUME_PAIR || eip == NATIVE_PAIRS_RESUME_KIND8;
}

static uint32_t pairs_frame(uint32_t eip, uint32_t esp) { /* S, the frame of 0x1038a6a0 (cell_pairs.h) */
    return eip == NATIVE_PAIRS_ENTRY ? esp - 0x3cu : eip == NATIVE_PAIRS_RESUME_PAIR ? esp + 0x28u : esp;
}

static int rays_resume(uint32_t eip) {
    return eip == RAYS_RESUME_H || eip == RAYS_RESUME_W;
}

static void run_rec(const rec_ref *k, int native, uint32_t pop, outcome *o) {
    lift_ctx *c = g_c;
    uint8_t fx[512 + 64], *fxa = (uint8_t *)(((uintptr_t)fx + 63u) & ~(uintptr_t)63u);
    uint32_t i, final_esp, esp0 = k->h->r[LM_ESP], off, len;
    for (i = 0u; i < g_npages; ++i) {
        memcpy(GP(g_pages[i] << 12), g_page_snap + (size_t)i * 4096u, 4096u);
    }
    memset(GP(g_arena_lo), 0, g_arena - g_arena_lo);
    g_arena = g_arena_lo;
    g_rays_n = 0u;
    memset(g_cov, 0, sizeof g_cov);
    memset(o->calls, 0, sizeof o->calls);
    o->n_calls = 0;
    memcpy(c->r, k->h->r, sizeof c->r);
    c->eip = k->h->entry;
    c->env.fs_base = k->h->fs_base;
    memcpy(&c->cf, k->h->flags, 7u);
    c->steps = 0u;
    live_fp_enter(c); /* clears c->xmm: set after */
    memcpy(c->xmm, k->h->xmm, sizeof c->xmm);
    load_x87(k->h->fx, k->h->mxcsr);
    live_native_set(native);
    g_stop = k->h->entry == NATIVE_MINV_RESUME ? NATIVE_MINV_EXIT : 0u;
    g_cur_outcome = o;
    o->end = drive(c, o);
    g_cur_outcome = NULL;
    o->mxcsr = _mm_getcsr();
    _fxsave64(fxa);
    _mm_setcsr(0x1f80u);
    memcpy(o->x87, fxa, sizeof o->x87);
    memset(o->x87 + 6, 0, 18u);
    memset(o->x87 + 24, 0, 8u);
    memcpy(o->r, c->r, sizeof o->r);
    o->eip = c->eip;
    memcpy(o->flags, &c->cf, 7u);
    memcpy(o->xmm, c->xmm, sizeof o->xmm);
    final_esp = g_vfs_mode == 2   ? (o->end == 0 ? (vfs_S(k->h->entry, esp0) + 0x90u) : o->end == 5 ? c->r[LM_ESP] : esp0)
                : g_steer_mode == 2 ? (o->end == 0 ? (k->h->entry == STEER_ENTRY ? esp0 + 4u : esp0 + 0x2cu) : o->end == 5 ? c->r[LM_ESP] : esp0)
                : g_str_mode == 2 ? (o->end == 0 ? (k->h->entry == NATIVE_STR8_ENTRY || k->h->entry == NATIVE_WSTR_ENTRY ? esp0 + 0xcu : esp0 + 0x24u)
                                                 : o->end == 5 ? c->r[LM_ESP] : esp0)
                : o->end == 0 ? (k->h->entry == NATIVE_CBIND_ENTRY || k->h->entry == NATIVE_CBIND_RESUME ? c->r[LM_ESP]
                               : k->h->entry == NATIVE_BLEND_RESUME     ? esp0 + 0x30u
                               : k->h->entry == NATIVE_FRUSTUM_RESUME ? esp0 + 0x54u
                               : native_tiles_entry(k->h->entry) >= 0 ? esp0 - 4u
                               : pairs_resume(k->h->entry)            ? pairs_frame(k->h->entry, esp0) + 0x44u
                               : k->h->entry == NATIVE_MINV_RESUME    ? esp0 - 8u
                               : rays_resume(k->h->entry)             ? k->h->r[LM_EBP] + 12u
                                                                      : esp0 + 4u + pop)
                            : esp0;
    o->live_esp = final_esp;
    len = g_npages * 4096u + (g_arena - g_arena_lo);
    o->mem_len = len;
    o->mem = realloc(o->mem, len);
    for (i = 0u; i < g_npages; ++i) {
        uint32_t base = g_pages[i] << 12, b;
        memcpy(o->mem + (size_t)i * 4096u, GP(base), 4096u);
        for (b = 0u; b < 4096u; ++b) { /* the stack below the final ESP: not compared */
            if (base + b >= esp0 - REC_MARGIN && base + b < final_esp) o->mem[(size_t)i * 4096u + b] = 0u;
        }
    }
    off = g_npages * 4096u;
    memcpy(o->mem + off, GP(g_arena_lo), g_arena - g_arena_lo);
    o->fallback = 0;
    for (i = 0u; i < sizeof g_cov; ++i) {
        o->fallback |= g_cov[i];
    }
}

static int run_cases(const char *path, const uint8_t *table_page) {
    static outcome a, b;
    native_cases_file fh;
    uint8_t *file;
    size_t size, pos;
    rec_ref *refs = NULL;
    uint32_t n = 0u, cap = 0u, i, partial = 0u, other = 0u, run;
    int cases[NATIVE_N] = {0}, bad[NATIVE_N] = {0}, back[NATIVE_N] = {0}, unmapped[NATIVE_N] = {0}, image[NATIVE_N] = {0}, fi;
    uint64_t tiles_ran = 0u, pairs_ran = 0u, minv_ran = 0u, rays_ran = 0u, sins_ran = 0u, rbind_ran = 0u, cbind_ran = 0u,
             steer_ran = 0u, vfs_ran = 0u, str8_ran = 0u, wstr_ran = 0u;
    static const char *const names[NATIVE_N] = {"1156a650", "1018ce70", "1156d710", "11357e10", "11448aa0", "1038a6a0", "103c0230",
                                                "100ff8f0", "100f28a0", "10d99350", "10d9a080", "11450ea0", "113e1550", "1033fd90",
                                                "11464310", "11464040", "11456d10", "10340da0", "112c1130", "112da500",
                                                "112ddee0", "100ef2c0", "100ef330"};
    FILE *f = fopen(path, "rb");
    if (f == NULL || _fseeki64(f, 0, SEEK_END) != 0) {
        fprintf(stderr, "test_native64: cannot read %s\n", path);
        return 2;
    }
    size = (size_t)_ftelli64(f);
    file = malloc(size + 1u);
    if (file == NULL || _fseeki64(f, 0, SEEK_SET) != 0 || fread(file, 1u, size, f) != size) {
        fprintf(stderr, "test_native64: cannot read %s\n", path);
        return 2;
    }
    fclose(f);
    memcpy(&fh, file, size >= sizeof fh ? sizeof fh : 0u);
    if (size < sizeof fh || fh.magic != NATIVE_CASES_MAGIC || fh.version != NATIVE_CASES_VERSION || fh.head_size != sizeof(native_case_head)) {
        fprintf(stderr, "test_native64: %s: not a native cases file of version %u\n", path, NATIVE_CASES_VERSION);
        return 2;
    }
    for (pos = sizeof fh; pos + sizeof(native_case_head) <= size;) { /* the index, and the blocks the cases use */
        const native_case_head *h = (const native_case_head *)(file + pos);
        const uint8_t *q, *end;
        rec_ref r;
        if (h->magic != NATIVE_CASE_MAGIC || h->size < sizeof *h) {
            fprintf(stderr, "test_native64: %s: bad record at offset %zu\n", path, pos);
            return 2;
        }
        if (pos + h->size > size) {
            ++partial;
            break;
        }
        pos += h->size;
        if (h->entry != 0x1156a650u && h->entry != 0x1018ce70u && native_tiles_entry(h->entry) < 0 && h->entry != NATIVE_BLEND_RESUME &&
            h->entry != NATIVE_FRUSTUM_RESUME && h->entry != NATIVE_PAIRS_ENTRY && !pairs_resume(h->entry) &&
            h->entry != BILIN_ENTRY && h->entry != NATIVE_FIND_ENTRY && h->entry != NATIVE_EQ_ENTRY && h->entry != NATIVE_ATTR_ENTRY &&
            h->entry != NATIVE_DBFIND_ENTRY && h->entry != NATIVE_MINV_RESUME && h->entry != RAYS_ENTRY && !rays_resume(h->entry) &&
            h->entry != SINS_ENTRY && h->entry != NATIVE_RBIND_ENTRY && h->entry != NATIVE_CBIND_ENTRY &&
            h->entry != NATIVE_CBIND_RESUME && h->entry != NATIVE_AABB_ENTRY && steer_start(h->entry) < 0 &&
            h->entry != NATIVE_VFS_FIND_ENTRY && vfs_start(h->entry) < 0 && h->entry != NATIVE_NINS_ENTRY &&
            h->entry != NATIVE_STR8_ENTRY && h->entry != NATIVE_STR8_RESUME && h->entry != NATIVE_WSTR_ENTRY &&
            h->entry != NATIVE_WSTR_RESUME) {
            ++other;
            continue;
        }
        r.h = h;
        r.ptr = (const native_case_ptr *)(h + 1);
        r.rg = malloc((h->n_ranges + 1u) * sizeof *r.rg);
        r.bytes = malloc((h->n_ranges + 1u) * sizeof *r.bytes);
        if (r.rg == NULL || r.bytes == NULL) exit(2);
        q = (const uint8_t *)(r.ptr + h->n_ptrs);
        end = (const uint8_t *)h + h->size;
        for (i = 0u; i < h->n_ranges; ++i) {
            if (q + sizeof(native_case_range) > end) exit(2);
            r.rg[i] = (const native_case_range *)q;
            r.bytes[i] = q + sizeof(native_case_range);
            q = r.bytes[i] + ((r.rg[i]->len + 3u) & ~3u);
            if (q > end) {
                fprintf(stderr, "test_native64: %s: record past its end at offset %zu\n", path, pos);
                return 2;
            }
        }
        if (n == cap) {
            cap = cap != 0u ? 2u * cap : 1024u;
            refs = realloc(refs, cap * sizeof *refs);
            if (refs == NULL) exit(2);
        }
        refs[n++] = r;
        if (case_pages(&r)) {
            for (i = 0u; i < g_npages; ++i) {
                if (g_block_used[g_pages[i] >> 4] == 1u) g_block_used[g_pages[i] >> 4] = 2u;
            }
        }
    }
    for (run = 0u, i = 0x10u; i < 0x10000u && run < ARENA_SIZE >> 16; ++i) { /* the arena: free blocks no case uses */
        run = g_block_used[i] == 1u ? run + 1u : 0u;
    }
    if (run < ARENA_SIZE >> 16) {
        fprintf(stderr, "test_native64: no 16 MiB of the low 4 GiB is free of every case\n");
        return 2;
    }
    g_arena_lo = (i - run) << 16;
    if (VirtualAlloc(GP(g_arena_lo), ARENA_SIZE, MEM_COMMIT, PAGE_READWRITE) != GP(g_arena_lo)) {
        fprintf(stderr, "test_native64: cannot commit the arena at %08x\n", g_arena_lo);
        return 2;
    }
    set_pages(g_arena_lo, ARENA_SIZE);
    g_arena = g_arena_lo;
    for (i = 0u; i < n; ++i) {
        const rec_ref *k = &refs[i];
        uint32_t j, pop = k->h->entry == 0x1156a650u || k->h->entry == NATIVE_PAIRS_ENTRY || k->h->entry == BILIN_ENTRY ||
                                  k->h->entry == NATIVE_ATTR_ENTRY || k->h->entry == RAYS_ENTRY || k->h->entry == NATIVE_AABB_ENTRY ||
                                  k->h->entry == NATIVE_VFS_FIND_ENTRY
                              ? 4u
                          : k->h->entry == NATIVE_FIND_ENTRY || k->h->entry == NATIVE_DBFIND_ENTRY ||
                            k->h->entry == NATIVE_NINS_ENTRY                                                             ? 8u
                          : k->h->entry == NATIVE_EQ_ENTRY || k->h->entry == SINS_ENTRY || steer_start(k->h->entry) >= 0 ||
                                    vfs_start(k->h->entry) >= 0 || k->h->entry == NATIVE_STR8_ENTRY ||
                                    k->h->entry == NATIVE_STR8_RESUME || k->h->entry == NATIVE_WSTR_ENTRY ||
                                    k->h->entry == NATIVE_WSTR_RESUME                                                    ? 0u
                          : k->h->entry == NATIVE_CBIND_ENTRY || k->h->entry == NATIVE_CBIND_RESUME                       ? 0x14u
                                                                                                                          : 0xcu;
        int image_ok = 1;
        fi = k->h->entry == NATIVE_WSTR_ENTRY || k->h->entry == NATIVE_WSTR_RESUME ? 22
             : k->h->entry == NATIVE_STR8_ENTRY || k->h->entry == NATIVE_STR8_RESUME ? 21
             : k->h->entry == NATIVE_NINS_ENTRY                                 ? 20
             : vfs_start(k->h->entry) >= 0                                    ? 19
             : k->h->entry == NATIVE_VFS_FIND_ENTRY                           ? 18
             : steer_start(k->h->entry) >= 0                                  ? 17
             : k->h->entry == NATIVE_AABB_ENTRY                               ? 16
             : k->h->entry == NATIVE_CBIND_ENTRY || k->h->entry == NATIVE_CBIND_RESUME ? 15
             : k->h->entry == NATIVE_RBIND_ENTRY                              ? 14
             : k->h->entry == SINS_ENTRY                                      ? 13
             : k->h->entry == RAYS_ENTRY || rays_resume(k->h->entry)          ? 12
             : k->h->entry == NATIVE_MINV_RESUME                              ? 11
             : k->h->entry == NATIVE_DBFIND_ENTRY                             ? 10
             : k->h->entry == NATIVE_ATTR_ENTRY                               ? 9
             : k->h->entry == NATIVE_EQ_ENTRY                                 ? 8
             : k->h->entry == NATIVE_FIND_ENTRY                               ? 7
             : k->h->entry == BILIN_ENTRY                                     ? 6
             : k->h->entry == NATIVE_PAIRS_ENTRY || pairs_resume(k->h->entry) ? 5
             : k->h->entry == NATIVE_FRUSTUM_RESUME ? 4
             : k->h->entry == NATIVE_BLEND_RESUME   ? 3
             : native_tiles_entry(k->h->entry) >= 0 ? 2
                                                    : k->h->entry == 0x1018ce70u;
        ++cases[fi];
        if (!case_pages(k) || !map_pages()) {
            ++unmapped[fi];
            printf("NOT MAPPED %08x call %u: a page of its %u ranges is not free in this process\n", k->h->entry, k->h->call,
                   k->h->n_ranges);
            continue;
        }
        for (j = 0u; j < k->h->n_ranges; ++j) {
            const native_case_range *r = k->rg[j];
            if (r->flags & NATIVE_RANGE_IMAGE) { /* a page of the image whose bytes this process has read */
                const uint32_t pg = r->addr & ~0xfffu;
                const uint8_t *img = pg == TABLE_PAGE      ? table_page
                                     : pg == SIGN_PAGE     ? g_sign_page
                                     : pg == PAIRS_RDATA_A ? g_rdata_a
                                     : pg == PAIRS_RDATA_B ? g_rdata_b
                                     : pg == MINV_MONE_PAGE ? g_mone_page
                                     : pg == MINV_EPS_PAGE  ? g_eps_page
                                     : pg == RAYS_RDATA    ? g_rdata_rays
                                     : pg == BINDS_PAGE    ? g_binds_page
                                                           : NULL;
                if (img == NULL || (uint64_t)r->addr + r->len > pg + 4096u || memcmp(img + (r->addr - pg), k->bytes[j], r->len) != 0) {
                    image_ok = 0;
                }
            }
            memcpy(GP(r->addr), k->bytes[j], r->len);
        }
        for (j = 0u; j < k->h->n_ranges; ++j) { /* a slot the function calls through: this harness's stub */
            if ((k->rg[j]->flags & NATIVE_RANGE_VCALL) && k->rg[j]->len == 4u) G32(k->rg[j]->addr) = VCALL_FN;
        }
        if (fi == 2) {
            G32(k->h->r[LM_ESP] + 0x20u) = SENTINEL; /* the return address, above the frame (tile_feedback.h) */
        } else if (fi == 3) {
            G32(k->h->r[LM_ESP] + 0x28u) = SENTINEL; /* the return address, above the frame (layer_blend.h) */
        } else if (fi == 4) {
            G32(k->h->r[LM_ESP] + 0x3cu) = SENTINEL; /* the return address (frustum_classify.h) */
        } else if (fi == 5) {
            G32(pairs_frame(k->h->entry, k->h->r[LM_ESP]) + 0x3cu) = SENTINEL; /* the return address (cell_pairs.h) */
        } else if (fi == 11) {
            /* matrix_inverses.h: the run ends at the call of 0x113e0990 (run_rec's g_stop); [ESP] is the frame's */
        } else if (fi == 12 && rays_resume(k->h->entry)) {
            G32(k->h->r[LM_EBP] + 4u) = SENTINEL; /* the return address, above the frame (ray_vertices.h) */
        } else if (k->h->entry == NATIVE_CBIND_RESUME) {
            G32(k->h->r[LM_ESP] + NATIVE_CBIND_BELOW) = SENTINEL; /* the return address (cbuffer_binds.h) */
        } else if (fi == 17 && k->h->entry != STEER_ENTRY) {
            G32(k->h->r[LM_ESP] + 0x28u) = SENTINEL; /* the return address, above the frame (steer_blend.h) */
        } else if (fi == 19) {
            G32(vfs_S(k->h->entry, k->h->r[LM_ESP]) + 0x8cu) = SENTINEL; /* the return address, above the frame (vfs_refresh.h) */
        } else if ((fi == 21 || fi == 22) && k->h->entry != NATIVE_STR8_ENTRY && k->h->entry != NATIVE_WSTR_ENTRY) {
            G32(k->h->r[LM_ESP] + 0x18u) = SENTINEL; /* the return address at resume */
        } else {
            G32(k->h->r[LM_ESP]) = SENTINEL; /* the return address */
        }
        g_page_snap = realloc(g_page_snap, (size_t)g_npages * 4096u);
        if (g_page_snap == NULL) exit(2);
        for (j = 0u; j < g_npages; ++j) {
            memcpy(g_page_snap + (size_t)j * 4096u, GP(g_pages[j] << 12), 4096u);
        }
        if (!image_ok) {
            ++image[fi];
            ++bad[fi];
            printf("MISMATCH %08x recorded call %u: its recorded bytes of the image are not this image's\n", k->h->entry, k->h->call);
        } else {
            char name[64];
            uint64_t n0[2 * NATIVE_N], n1[2 * NATIVE_N];
            uint64_t s0[5], s1[5], v0[5], v1[5];
            g_rays_stubs = fi == 12;
            for (j = 0u; j < 64u; ++j) g_rays_h[j] = fbits((float)j - 32.0f);
            g_rays_mix = 0x0000ffffu;
            g_steer_mode = fi == 17 ? 2 : 0; /* one segment: to the next call, or the ret */
            g_vfs_mode = fi == 19 ? 2 : 0;   /* one segment: to the next call, or the ret */
            g_str_mode = (fi == 21 || fi == 22) ? 2 : 0;
            run_rec(k, 0, pop, &a);
            live_native_counts(n0);
            live_native_steer_stats(s0);
            live_native_vfs_stats(v0);
            run_rec(k, 1, pop, &b);
            live_native_counts(n1);
            g_rays_stubs = 0;
            live_native_steer_stats(s1);
            live_native_vfs_stats(v1);
            g_steer_mode = 0;
            g_vfs_mode = 0;
            g_str_mode = 0;
            sprintf(name, "%08x recorded call %u", k->h->entry, k->h->call);
            bad[fi] += compare(name, (int)i, &a, &b);
            if (fi == 2) {
                back[fi] += n1[5] != n0[5]; /* declined at a resume point (the lifted function runs the rest either way) */
                tiles_ran += n1[4] - n0[4];
            } else if (fi == 5) {
                back[fi] += n1[11] != n0[11]; /* declined (the lifted callees run either way) */
                pairs_ran += n1[10] - n0[10];
            } else if (fi == 11) {
                back[fi] += n1[23] != n0[23]; /* declined (the lifted function makes the call at the end either way) */
                minv_ran += n1[22] - n0[22];
            } else if (fi == 12) {
                back[fi] += n1[25] != n0[25]; /* declined (the stubs of the callees run either way) */
                rays_ran += n1[24] - n0[24];
            } else if (fi == 13) {
                back[fi] += b.fallback; /* declined at the entry or handed back at the loop's head */
                sins_ran += n1[26] - n0[26];
            } else if (fi == 14) {
                back[fi] += n1[29] != n0[29]; /* declined (a run it handed back ends in the lifted function too) */
                rbind_ran += n1[28] - n0[28];
            } else if (fi == 15) {
                back[fi] += n1[31] != n0[31]; /* declined (an update's calls run in the lifted function either way) */
                cbind_ran += n1[30] - n0[30];
            } else if (fi == 17) {
                back[fi] += n1[35] != n0[35] || s1[4] != s0[4]; /* declined, or handed back at an instruction */
                steer_ran += n1[34] - n0[34];
            } else if (fi == 19) {
                back[fi] += n1[39] != n0[39] || v1[4] != v0[4]; /* declined, or handed back at an instruction */
                vfs_ran += n1[38] - n0[38];
            } else if (fi == 21) {
                back[fi] += n1[43] != n0[43];
                str8_ran += n1[42] - n0[42];
            } else if (fi == 22) {
                back[fi] += n1[45] != n0[45];
                wstr_ran += n1[44] - n0[44];
            } else {
                back[fi] += b.fallback;
            }
            if (!a.fallback) {
                printf("INVALID %s: with the stand-ins off the lifted body did not run\n", name);
                ++bad[fi];
            }
        }
        unmap_pages();
    }
    for (fi = 0; fi < NATIVE_N; ++fi) {
        printf("recorded 0x%s: %d cases, %d mismatches, %d handed to the lifted body, %d not mapped\n", names[fi], cases[fi],
               bad[fi], back[fi], unmapped[fi]);
        printf("RESULT lifted recorded %s cases=%d mismatches=%d handed_back=%d unmapped=%d image_differs=%d", names[fi],
               cases[fi], bad[fi], back[fi], unmapped[fi], image[fi]);
        if (fi == 2) printf(" core_runs=%llu", (unsigned long long)tiles_ran);
        if (fi == 5) printf(" core_runs=%llu", (unsigned long long)pairs_ran);
        if (fi == 11) printf(" core_runs=%llu", (unsigned long long)minv_ran);
        if (fi == 12) printf(" core_runs=%llu", (unsigned long long)rays_ran);
        if (fi == 13) printf(" core_runs=%llu", (unsigned long long)sins_ran);
        if (fi == 14) printf(" core_runs=%llu", (unsigned long long)rbind_ran);
        if (fi == 15) printf(" core_runs=%llu", (unsigned long long)cbind_ran);
        if (fi == 17) printf(" core_runs=%llu", (unsigned long long)steer_ran);
        if (fi == 19) printf(" core_runs=%llu", (unsigned long long)vfs_ran);
        if (fi == 21) printf(" core_runs=%llu", (unsigned long long)str8_ran);
        if (fi == 22) printf(" core_runs=%llu", (unsigned long long)wstr_ran);
        printf("\n");
    }
    printf("recorded file %s: %u records of these functions, %u of other functions, %u cut short at the end\n", path, n,
           other, partial);
    for (fi = 0; fi < NATIVE_N; ++fi) {
        if (bad[fi] != 0 || unmapped[fi] != 0) return 1;
    }
    return 0;
}

typedef void (*maker)(start_state *s, int bench);

/* declined_k < 0: a case was handed to the lifted body when its coverage was set; else when live_native_counts
 * [declined_k] went up (0x1156d710, whose lifted function runs the rest of every call). */
static int differential(const char *name, maker make, int iterations, int *fallbacks, int declined_k) {
    static outcome a, b;
    int i, bad = 0;
    *fallbacks = 0;
    for (i = 0; i < iterations; ++i) {
        start_state s;
        uint64_t n0[2 * NATIVE_N], n1[2 * NATIVE_N], t0[6], t1[6];
        make(&s, 0);
        snapshot();
        run_case(&s, 0, &a);
        live_native_counts(n0);
        live_native_tiles_stats(t0);
        run_case(&s, 1, &b);
        live_native_counts(n1);
        live_native_tiles_stats(t1);
        {
            int shown = g_shown, d = compare(name, i, &a, &b);
            bad += d;
            if (d && declined_k == 5 && shown < 10) {
                tiles_dry(&s);
                printf("  the on run: the core ran %llu times (ended %llu DONE, %llu PUSH grow, %llu PUSH refused, %llu COUNT; "
                       "%llu texels, %llu pushes), declined %llu times\n", (unsigned long long)(n1[4] - n0[4]),
                       (unsigned long long)(t1[0] - t0[0]), (unsigned long long)(t1[1] - t0[1]), (unsigned long long)(t1[2] - t0[2]),
                       (unsigned long long)(t1[3] - t0[3]), (unsigned long long)(t1[4] - t0[4]), (unsigned long long)(t1[5] - t0[5]),
                       (unsigned long long)(n1[5] - n0[5]));
            }
        }
        *fallbacks += declined_k < 0 ? b.fallback : n1[declined_k] != n0[declined_k];
        if (!a.fallback && a.end != 2) {
            printf("INVALID %s case %d: with the stand-ins off the lifted body did not run\n", name, i);
            ++bad;
        }
        if (memcmp(a.mem, g_snap_data, a.mem_len < g_data_hi - DATA_LO ? a.mem_len : g_data_hi - DATA_LO) != 0) {
            ++g_changed;
        }
    }
    return bad;
}

static double bench_one(maker make, int native, int calls, int *fallbacks) {
    static outcome o;
    LARGE_INTEGER f;
    double best = 1e30;
    int rep, i;
    QueryPerformanceFrequency(&f);
    *fallbacks = 0;
    for (rep = 0; rep < 5; ++rep) {
        g_rng = 0xbeef1234u;
        g_ticks = 0;
        for (i = 0; i < calls; ++i) {
            start_state s;
            make(&s, 1);
            snapshot();
            run_case(&s, native, &o);
            *fallbacks += native && o.fallback;
        }
        if ((double)g_ticks / (double)f.QuadPart < best) best = (double)g_ticks / (double)f.QuadPart;
    }
    return best / calls;
}

int main(int argc, char **argv) {
    FILE *f;
    uint8_t page[4096];
    int iterations = 20000, bad = 0, fb1, fb2;
    if (argc < 2) {
        fprintf(stderr, "usage: test_native64 <image.bin> [iterations|bench]\n");
        return 2;
    }
    f = fopen(argv[1], "rb");
    if (f == NULL || fseek(f, (long)(TABLE_PAGE - 0x10000000u), SEEK_SET) != 0 || fread(page, 1u, sizeof page, f) != sizeof page ||
        fseek(f, (long)(SIGN_PAGE - 0x10000000u), SEEK_SET) != 0 || fread(g_sign_page, 1u, sizeof g_sign_page, f) != sizeof g_sign_page ||
        fseek(f, (long)(PAIRS_RDATA_A - 0x10000000u), SEEK_SET) != 0 || fread(g_rdata_a, 1u, sizeof g_rdata_a, f) != sizeof g_rdata_a ||
        fseek(f, (long)(PAIRS_RDATA_B - 0x10000000u), SEEK_SET) != 0 || fread(g_rdata_b, 1u, sizeof g_rdata_b, f) != sizeof g_rdata_b ||
        fseek(f, (long)(MINV_MONE_PAGE - 0x10000000u), SEEK_SET) != 0 || fread(g_mone_page, 1u, sizeof g_mone_page, f) != sizeof g_mone_page ||
        fseek(f, (long)(MINV_EPS_PAGE - 0x10000000u), SEEK_SET) != 0 || fread(g_eps_page, 1u, sizeof g_eps_page, f) != sizeof g_eps_page ||
        fseek(f, (long)(RAYS_RDATA - 0x10000000u), SEEK_SET) != 0 || fread(g_rdata_rays, 1u, sizeof g_rdata_rays, f) != sizeof g_rdata_rays ||
        fseek(f, (long)(BINDS_PAGE - 0x10000000u), SEEK_SET) != 0 || fread(g_binds_page, 1u, sizeof g_binds_page, f) != sizeof g_binds_page) {
        fprintf(stderr, "test_native64: cannot read %s\n", argv[1]);
        return 2;
    }
    fclose(f);
    if (argc == 4 && strcmp(argv[2], "cases") == 0) {
        reserve_low(); /* before lifted.dll is loaded and lift_ctx_create allocates */
        if (g_block_used[DEVICE_PAGE >> 16] != 1u || VirtualAlloc(GP(DEVICE_PAGE), 4096u, MEM_COMMIT, PAGE_READWRITE) != GP(DEVICE_PAGE) ||
            VirtualAlloc(GP(RAYS_GLOBALS), 4096u, MEM_COMMIT, PAGE_READWRITE) != GP(RAYS_GLOBALS) ||
            VirtualAlloc(GP(FORCE_PAGE), 4096u, MEM_COMMIT, PAGE_READWRITE) != GP(FORCE_PAGE)) {
            fprintf(stderr, "test_native64: cannot commit the pages of 0x120f5ccc, 0x120fb7b8 and 0x120ffa30\n");
            return 2;
        }
        g_block_used[DEVICE_PAGE >> 16] = 3u; /* no case's page, nor the arena */
        g_core = live_core_get();
        g_c = lift_ctx_create();
        lift_set_thunks(g_c, g_core->thunks, g_core->n_thunks);
        g_c->budget = g_c->limit = ~0ull;
        set_pages(DEVICE_PAGE, 4096u);
        set_pages(RAYS_GLOBALS, 4096u);
        set_pages(FORCE_PAGE, 4096u);
        device_page();
        return run_cases(argv[3], page);
    }
    map_region(DATA_LO, DATA_SIZE, MEM_WRITE_WATCH);
    map_region(STACK_LO, STACK_SIZE, 0u);
    map_region(TABLE_PAGE, 4096u, 0u);
    memcpy(GP(TABLE_PAGE), page, sizeof page);
    map_region(SIGN_PAGE, 4096u, 0u); /* reserves from 0x11740000: MINV_MONE_PAGE is in it */
    memcpy(GP(SIGN_PAGE), g_sign_page, sizeof g_sign_page);
    memcpy(GP(MINV_MONE_PAGE), g_mone_page, sizeof g_mone_page);
    map_region(DEVICE_PAGE, FORCE_PAGE + 4096u - DEVICE_PAGE, 0u); /* one 64 KiB block: 0x120f5ccc, 0x120fb7b8 and 0x120ffa30 */
    device_page();
    map_region(BINDS_PAGE, 4096u, 0u);
    memcpy(GP(BINDS_PAGE), g_binds_page, sizeof g_binds_page);
    map_region(PAIRS_RDATA_A, MINV_EPS_PAGE + 4096u - PAIRS_RDATA_A, 0u); /* to MINV_EPS_PAGE (RAYS_RDATA), one 64 KiB block */
    memcpy(GP(PAIRS_RDATA_A), g_rdata_a, sizeof g_rdata_a);
    memcpy(GP(MINV_EPS_PAGE), g_eps_page, sizeof g_eps_page);
    memcpy(GP(RAYS_RDATA), g_rdata_rays, sizeof g_rdata_rays);
    map_region(PAIRS_RDATA_B, 4096u, 0u);
    memcpy(GP(PAIRS_RDATA_B), g_rdata_b, sizeof g_rdata_b);
    map_region(PAIRS_GLOBALS, 0x2000u, 0u);
    map_region(PAIRS_T_LO, PAIRS_T_HI - PAIRS_T_LO, 0u);
    map_region(VFS_BSS_VEC, 4096u, 0u);
    map_region(VFS_BSS_TLS, 4096u, 0u);
    map_region(STR_TERM_PAGE, 4096u, 0u);
    g_core = live_core_get();
    g_c = lift_ctx_create();
    lift_set_thunks(g_c, g_core->thunks, g_core->n_thunks);
    g_c->budget = g_c->limit = ~0ull;
    set_pages(DATA_LO, DATA_SIZE);
    set_pages(STACK_LO, STACK_SIZE);
    set_pages(TABLE_PAGE, 4096u);
    set_pages(SIGN_PAGE, 4096u);
    set_pages(DEVICE_PAGE, 4096u);
    set_pages(FORCE_PAGE, 4096u);
    set_pages(BINDS_PAGE, 4096u);
    set_pages(PAIRS_RDATA_A, 4096u);
    set_pages(PAIRS_RDATA_B, 4096u);
    set_pages(MINV_MONE_PAGE, 4096u);
    set_pages(MINV_EPS_PAGE, 4096u);
    set_pages(RAYS_RDATA, 4096u);
    set_pages(RAYS_GLOBALS, 4096u);
    set_pages(PAIRS_GLOBALS, 0x2000u);
    set_pages(PAIRS_T_LO, PAIRS_T_HI - PAIRS_T_LO);
    set_pages(VFS_BSS_VEC, 4096u);
    set_pages(VFS_BSS_TLS, 4096u);
    set_pages(VFS_BSS_LO, VFS_BSS_HI - VFS_BSS_LO);
    set_pages(STR_TERM_PAGE, 4096u);
    g_snap_data = malloc(DATA_SIZE);
    g_snap_stack = malloc(STACK_SIZE);
    if (argc > 2 && strcmp(argv[2], "tiles") == 0) { /* 0x1156d710's cases alone */
        int fb;
        iterations = argc > 3 ? atoi(argv[3]) : iterations;
        bad = differential("0x1156d710", make_tiles, iterations, &fb, 5);
        printf("0x1156d710: %d cases, %d mismatches, %d handed to the lifted body, %d wrote memory\n", iterations, bad, fb,
               g_changed);
        return bad != 0;
    }
    if (argc > 2 && strcmp(argv[2], "bench") == 0) {
        int f1, f2, f3, f4;
        double l1 = bench_one(make_dxt, 0, 400, &f1), n1 = bench_one(make_dxt, 1, 400, &f2);
        double l2 = bench_one(make_cells, 0, 400, &f3), n2 = bench_one(make_cells, 1, 400, &f4);
        printf("0x1156a650 (256 px x 16 rows per call): lifted %.1f us, native %.1f us per call (%.1fx), %d native calls handed back\n",
               l1 * 1e6, n1 * 1e6, l1 / n1, f2);
        printf("0x1018ce70 (radius 2-7 cells, empty array): lifted %.2f us, native %.2f us per call (%.1fx), %d native calls handed back\n",
               l2 * 1e6, n2 * 1e6, l2 / n2, f4);
        {
            uint64_t c0[2 * NATIVE_N], c1[2 * NATIVE_N];
            int f5, f6;
            double l3 = bench_one(make_tiles, 0, 400, &f5), n3;
            live_native_counts(c0);
            n3 = bench_one(make_tiles, 1, 400, &f6);
            live_native_counts(c1);
            printf("0x1156d710 (synthetic: 128 x 32 texels, 4 grids of 64 x 64, from 0x1156d749 to the call after DONE): "
                   "lifted %.1f us, native %.1f us per call (%.1fx), %llu core runs, %llu declined\n", l3 * 1e6, n3 * 1e6, l3 / n3,
                   (unsigned long long)(c1[4] - c0[4]), (unsigned long long)(c1[5] - c0[5]));
            (void)f5;
            (void)f6;
        }
        {
            uint64_t c0[2 * NATIVE_N], c1[2 * NATIVE_N];
            int f7, f8;
            double l4 = bench_one(make_blend, 0, 400, &f7), n4;
            live_native_counts(c0);
            n4 = bench_one(make_blend, 1, 400, &f8);
            live_native_counts(c1);
            printf("0x11357e10 (synthetic: 16 rows of 256 elements, from 0x11357e22 to the ret): lifted %.1f us, native %.1f us per "
                   "call (%.1fx), %llu core runs, %llu declined\n", l4 * 1e6, n4 * 1e6, l4 / n4, (unsigned long long)(c1[6] - c0[6]),
                   (unsigned long long)(c1[7] - c0[7]));
            (void)f7;
        }
        {
            uint64_t c0[2 * NATIVE_N], c1[2 * NATIVE_N];
            int f9, f10;
            double l5 = bench_one(make_frustum, 0, 2000, &f9), n5;
            live_native_counts(c0);
            n5 = bench_one(make_frustum, 1, 2000, &f10);
            live_native_counts(c1);
            printf("0x11448aa0 (synthetic: 6 frustums, each tested against its 6 planes, from 0x11448b61 to the ret): lifted %.2f us, "
                   "native %.2f us per call (%.1fx), %llu core runs, %llu declined\n", l5 * 1e6, n5 * 1e6, l5 / n5,
                   (unsigned long long)(c1[8] - c0[8]), (unsigned long long)(c1[9] - c0[9]));
            (void)f9;
        }
        {
            uint64_t c0[2 * NATIVE_N], c1[2 * NATIVE_N];
            int f11, f12;
            double l6 = bench_one(make_pairs, 0, 2000, &f11), n6;
            live_native_counts(c0);
            n6 = bench_one(make_pairs, 1, 2000, &f12);
            live_native_counts(c1);
            printf("0x1038a6a0 (synthetic: 4 cells of 6 entries, 8 other objects, from the entry to the ret): lifted %.2f us, "
                   "native %.2f us per call (%.1fx), %llu core runs, %llu declined\n", l6 * 1e6, n6 * 1e6, l6 / n6,
                   (unsigned long long)(c1[10] - c0[10]), (unsigned long long)(c1[11] - c0[11]));
            (void)f11;
            (void)f12;
        }
        {
            uint64_t c0[2 * NATIVE_N], c1[2 * NATIVE_N];
            int f13, f14;
            double l7 = bench_one(make_bilin, 0, 4000, &f13), n7;
            live_native_counts(c0);
            n7 = bench_one(make_bilin, 1, 4000, &f14);
            live_native_counts(c1);
            printf("0x103c0230 (synthetic: a grid of 16 by 16 cells, from the entry to the ret): lifted %.3f us, native %.3f us "
                   "per call (%.1fx), %llu core runs, %llu declined\n", l7 * 1e6, n7 * 1e6, l7 / n7,
                   (unsigned long long)(c1[12] - c0[12]), (unsigned long long)(c1[13] - c0[13]));
            (void)f13;
            (void)f14;
        }
        {
            uint64_t c0[2 * NATIVE_N], c1[2 * NATIVE_N];
            int f15, f16;
            double l8 = bench_one(make_find, 0, 2000, &f15), n8;
            live_native_counts(c0);
            n8 = bench_one(make_find, 1, 2000, &f16);
            live_native_counts(c1);
            printf("0x100ff8f0 (synthetic: a needle of up to 24 letters from a string of 48-111 of 26 letters, from the entry to "
                   "the ret): lifted %.2f us, native %.2f us per call (%.1fx), %llu core runs, %llu declined\n", l8 * 1e6,
                   n8 * 1e6, l8 / n8, (unsigned long long)(c1[14] - c0[14]), (unsigned long long)(c1[15] - c0[15]));
            (void)f15;
            (void)f16;
        }
        {
            uint64_t c0[2 * NATIVE_N], c1[2 * NATIVE_N];
            int f17, f18;
            double l9 = bench_one(make_eq, 0, 2000, &f17), n9;
            live_native_counts(c0);
            n9 = bench_one(make_eq, 1, 2000, &f18);
            live_native_counts(c1);
            printf("0x100f28a0 (synthetic: two equal strings of 8-47 of 26 letters, from the entry to the ret): lifted %.2f us, "
                   "native %.2f us per call (%.1fx), %llu core runs, %llu declined\n", l9 * 1e6, n9 * 1e6, l9 / n9,
                   (unsigned long long)(c1[16] - c0[16]), (unsigned long long)(c1[17] - c0[17]));
            (void)f17;
            (void)f18;
        }
        {
            uint64_t c0[2 * NATIVE_N], c1[2 * NATIVE_N];
            int f19, f20;
            double l10 = bench_one(make_attr, 0, 8000, &f19), n10;
            live_native_counts(c0);
            n10 = bench_one(make_attr, 1, 8000, &f20);
            live_native_counts(c1);
            printf("0x10d99350 (synthetic: attr_id 12, the bit in the first qword, from the entry to the ret): lifted %.3f us, "
                   "native %.3f us per call (%.1fx), %llu core runs, %llu declined\n", l10 * 1e6, n10 * 1e6, l10 / n10,
                   (unsigned long long)(c1[18] - c0[18]), (unsigned long long)(c1[19] - c0[19]));
            (void)f19;
            (void)f20;
        }
        {
            uint64_t c0[2 * NATIVE_N], c1[2 * NATIVE_N];
            int f21, f22;
            double l11 = bench_one(make_dbfind, 0, 8000, &f21), n11;
            live_native_counts(c0);
            n11 = bench_one(make_dbfind, 1, 8000, &f22);
            live_native_counts(c1);
            printf("0x10d9a080 (synthetic: 16 rows, the match the 9th, from the entry to the ret): lifted %.3f us, native %.3f us "
                   "per call (%.1fx), %llu core runs, %llu declined\n", l11 * 1e6, n11 * 1e6, l11 / n11,
                   (unsigned long long)(c1[20] - c0[20]), (unsigned long long)(c1[21] - c0[21]));
            (void)f21;
            (void)f22;
        }
        {
            uint64_t c0[2 * NATIVE_N], c1[2 * NATIVE_N];
            int f19, f20;
            double l10 = bench_one(make_minv, 0, 2000, &f19), n10;
            live_native_counts(c0);
            n10 = bench_one(make_minv, 1, 2000, &f20);
            live_native_counts(c1);
            printf("0x11450ea0 (synthetic: a view and a projection matrix, three inverses, both stores, from the resume point "
                   "to the call of 0x113e0990): lifted %.2f us, native %.2f us per call (%.1fx), %llu core runs, %llu declined\n",
                   l10 * 1e6, n10 * 1e6, l10 / n10, (unsigned long long)(c1[22] - c0[22]), (unsigned long long)(c1[23] - c0[23]));
            (void)f19;
            (void)f20;
        }
        {
            uint64_t c0[NATIVE_COUNTS], c1[NATIVE_COUNTS];
            int f19, f20;
            double l10, n10;
            g_rays_stubs = 1;
            l10 = bench_one(make_rays, 0, 2000, &f19);
            live_native_counts(c0);
            n10 = bench_one(make_rays, 1, 2000, &f20);
            live_native_counts(c1);
            g_rays_stubs = 0;
            printf("0x113e1550 (synthetic: 4 i of 8 full points past the bound, n 256, the callees this harness's stubs, from "
                   "the entry to the ret): lifted %.2f us, native %.2f us per call (%.1fx), %llu core runs, %llu declined\n",
                   l10 * 1e6, n10 * 1e6, l10 / n10, (unsigned long long)(c1[24] - c0[24]), (unsigned long long)(c1[25] - c0[25]));
            (void)f19;
            (void)f20;
        }
        {
            uint64_t c0[2 * NATIVE_N], c1[2 * NATIVE_N];
            int f19, f20;
            double l10 = bench_one(make_sins, 0, 4000, &f19), n10;
            live_native_counts(c0);
            n10 = bench_one(make_sins, 1, 4000, &f20);
            live_native_counts(c1);
            printf("0x1033fd90 (synthetic: 3 by 3 cells of a 16 by 16 grid, each list starting at a record, from the entry to the "
                   "ret): lifted %.3f us, native %.3f us per call (%.1fx), %llu core runs, %llu handed back\n", l10 * 1e6, n10 * 1e6,
                   l10 / n10, (unsigned long long)(c1[26] - c0[26]), (unsigned long long)(c1[27] - c0[27]));
            (void)f19;
            (void)f20;
        }
        {
            uint64_t c0[2 * NATIVE_N], c1[2 * NATIVE_N];
            int f19, f20;
            double l10 = bench_one(make_rbind, 0, 4000, &f19), n10;
            live_native_counts(c0);
            n10 = bench_one(make_rbind, 1, 4000, &f20);
            live_native_counts(c1);
            printf("0x11464310 (synthetic: 16 bindings, the first 8 as bound before, from the entry to the ret): lifted %.3f us, "
                   "native %.3f us per call (%.1fx), %llu core runs, %llu declined\n", l10 * 1e6, n10 * 1e6, l10 / n10,
                   (unsigned long long)(c1[28] - c0[28]), (unsigned long long)(c1[29] - c0[29]));
            (void)f19;
            (void)f20;
        }
        {
            uint64_t c0[2 * NATIVE_N], c1[2 * NATIVE_N];
            int f21, f22;
            double l11 = bench_one(make_cbind, 0, 4000, &f21), n11;
            live_native_counts(c0);
            n11 = bench_one(make_cbind, 1, 4000, &f22);
            live_native_counts(c1);
            printf("0x11464040 (synthetic: 8 constant buffers, all bound before and up to date, from the entry to the ret): "
                   "lifted %.3f us, native %.3f us per call (%.1fx), %llu core runs, %llu declined\n", l11 * 1e6, n11 * 1e6,
                   l11 / n11, (unsigned long long)(c1[30] - c0[30]), (unsigned long long)(c1[31] - c0[31]));
            (void)f21;
            (void)f22;
        }
        {
            uint64_t c0[2 * NATIVE_N], c1[2 * NATIVE_N];
            int f19, f20;
            double l10 = bench_one(make_aabb, 0, 4000, &f19), n10;
            live_native_counts(c0);
            n10 = bench_one(make_aabb, 1, 4000, &f20);
            live_native_counts(c1);
            printf("0x11456d10 (synthetic: boxes of 1-16 units within 60 of a view frustum's axis, from the entry to the ret): "
                   "lifted %.3f us, native %.3f us per call (%.1fx), %llu core runs, %llu declined\n", l10 * 1e6, n10 * 1e6,
                   l10 / n10, (unsigned long long)(c1[32] - c0[32]), (unsigned long long)(c1[33] - c0[33]));
            (void)f19;
            (void)f20;
        }
        {
            uint64_t c0[2 * NATIVE_N], c1[2 * NATIVE_N];
            int f19, f20;
            double l10 = bench_one(make_vfs_find, 0, 8000, &f19), n10;
            live_native_counts(c0);
            n10 = bench_one(make_vfs_find, 1, 8000, &f20);
            live_native_counts(c1);
            printf("0x112c1130 (synthetic: 64-bucket table, 24-byte name, hit at start): lifted %.3f us, native %.3f us per call "
                   "(%.1fx), %llu core runs, %llu declined\n", l10 * 1e6, n10 * 1e6, l10 / n10,
                   (unsigned long long)(c1[36] - c0[36]), (unsigned long long)(c1[37] - c0[37]));
            (void)f19;
            (void)f20;
        }
        {
            uint64_t c0[2 * NATIVE_N], c1[2 * NATIVE_N];
            int f21, f22;
            double l11 = bench_one(make_nins, 0, 4000, &f21), n11;
            live_native_counts(c0);
            n11 = bench_one(make_nins, 1, 4000, &f22);
            live_native_counts(c1);
            printf("0x112ddee0 (synthetic: 16-bucket table hit on 12-byte key string, from the entry to the ret 8): "
                   "lifted %.3f us, native %.3f us per call (%.1fx), %llu core runs, %llu declined\n", l11 * 1e6, n11 * 1e6,
                   l11 / n11, (unsigned long long)(c1[40] - c0[40]), (unsigned long long)(c1[41] - c0[41]));
            (void)f21;
            (void)f22;
        }
        (void)f1;
        (void)f3;
        return 0;
    }
    if (argc > 2) iterations = atoi(argv[2]);
    bad = differential("0x1156a650", make_dxt, iterations, &fb1, -1);
    printf("0x1156a650: %d cases, %d mismatches, %d handed to the lifted body, %d wrote memory\n", iterations, bad, fb1, g_changed);
    g_changed = 0;
    {
        int bad2 = differential("0x1018ce70", make_cells, iterations, &fb2, -1);
        printf("0x1018ce70: %d cases, %d mismatches, %d handed to the lifted body, %d wrote memory\n", iterations, bad2, fb2, g_changed);
        bad += bad2;
    }
    g_changed = 0;
    {
        uint64_t n0[2 * NATIVE_N], n1[2 * NATIVE_N];
        int fb3, bad3;
        live_native_counts(n0);
        bad3 = differential("0x1156d710", make_tiles, iterations, &fb3, 5);
        live_native_counts(n1);
        printf("0x1156d710: %d cases, %d mismatches, %d handed to the lifted body (declined at the resume point), %d wrote "
               "memory; the core ran %llu times\n", iterations, bad3, fb3, g_changed, (unsigned long long)(n1[4] - n0[4]));
        bad += bad3;
    }
    g_changed = 0;
    {
        uint64_t n0[2 * NATIVE_N], n1[2 * NATIVE_N];
        int fb4, bad4;
        live_native_counts(n0);
        bad4 = differential("0x11357e10", make_blend, iterations, &fb4, -1);
        live_native_counts(n1);
        printf("0x11357e10: %d cases, %d mismatches, %d handed to the lifted body (declined at the resume point), %d wrote "
               "memory; the core ran %llu times\n", iterations, bad4, fb4, g_changed, (unsigned long long)(n1[6] - n0[6]));
        bad += bad4;
    }
    g_changed = 0;
    {
        uint64_t n0[2 * NATIVE_N], n1[2 * NATIVE_N];
        int fb5, bad5;
        live_native_counts(n0);
        bad5 = differential("0x11448aa0", make_frustum, iterations, &fb5, -1);
        live_native_counts(n1);
        printf("0x11448aa0: %d cases, %d mismatches, %d handed to the lifted body (declined at the resume point), %d wrote "
               "memory; the core ran %llu times\n", iterations, bad5, fb5, g_changed, (unsigned long long)(n1[8] - n0[8]));
        bad += bad5;
    }
    g_changed = 0;
    {
        uint64_t n0[2 * NATIVE_N], n1[2 * NATIVE_N], p0[8], p1[8];
        int fb6, bad6;
        live_native_counts(n0);
        live_native_pairs_stats(p0);
        bad6 = differential("0x1038a6a0", make_pairs, iterations, &fb6, 11);
        live_native_counts(n1);
        live_native_pairs_stats(p1);
        printf("0x1038a6a0: %d cases, %d mismatches, %d handed to the lifted body (declined), %d wrote memory; the core ran %llu "
               "times (ended at the ret %llu, handed back at the call of 0x1038a450 %llu, an append to grow %llu, a kind-8 entry "
               "%llu, elsewhere %llu; %llu entries walked, %llu ids appended, %llu runs from the return of 0x1038a450)\n",
               iterations, bad6, fb6, g_changed, (unsigned long long)(n1[10] - n0[10]), (unsigned long long)(p1[0] - p0[0]),
               (unsigned long long)(p1[1] - p0[1]), (unsigned long long)(p1[2] - p0[2]), (unsigned long long)(p1[3] - p0[3]),
               (unsigned long long)(p1[4] - p0[4]), (unsigned long long)(p1[5] - p0[5]), (unsigned long long)(p1[6] - p0[6]),
               (unsigned long long)(p1[7] - p0[7]));
        bad += bad6;
    }
    g_changed = 0;
    {
        uint64_t n0[2 * NATIVE_N], n1[2 * NATIVE_N];
        int fb7, bad7;
        live_native_counts(n0);
        bad7 = differential("0x103c0230", make_bilin, iterations, &fb7, -1);
        live_native_counts(n1);
        printf("0x103c0230: %d cases, %d mismatches, %d handed to the lifted body (declined), %d wrote memory; the core ran "
               "%llu times\n", iterations, bad7, fb7, g_changed, (unsigned long long)(n1[12] - n0[12]));
        bad += bad7;
    }
    g_changed = 0;
    {
        uint64_t n0[2 * NATIVE_N], n1[2 * NATIVE_N];
        int fb8, bad8;
        live_native_counts(n0);
        bad8 = differential("0x100ff8f0", make_find, iterations, &fb8, -1);
        live_native_counts(n1);
        printf("0x100ff8f0: %d cases, %d mismatches, %d handed to the lifted body (declined), %d wrote memory; the core ran %llu "
               "times\n", iterations, bad8, fb8, g_changed, (unsigned long long)(n1[14] - n0[14]));
        bad += bad8;
    }
    g_changed = 0;
    {
        uint64_t n0[2 * NATIVE_N], n1[2 * NATIVE_N];
        int fb9, bad9;
        live_native_counts(n0);
        bad9 = differential("0x100f28a0", make_eq, iterations, &fb9, -1);
        live_native_counts(n1);
        printf("0x100f28a0: %d cases, %d mismatches, %d handed to the lifted body (declined), %d wrote memory; the core ran %llu "
               "times\n", iterations, bad9, fb9, g_changed, (unsigned long long)(n1[16] - n0[16]));
        bad += bad9;
    }
    g_changed = 0;
    {
        uint64_t n0[2 * NATIVE_N], n1[2 * NATIVE_N];
        int fb10, bad10;
        live_native_counts(n0);
        bad10 = differential("0x10d99350", make_attr, iterations, &fb10, -1);
        live_native_counts(n1);
        printf("0x10d99350: %d cases, %d mismatches, %d handed to the lifted body (declined), %d wrote memory; the core ran %llu "
               "times\n", iterations, bad10, fb10, g_changed, (unsigned long long)(n1[18] - n0[18]));
        bad += bad10;
    }
    g_changed = 0;
    {
        uint64_t n0[2 * NATIVE_N], n1[2 * NATIVE_N];
        int fb11, bad11;
        live_native_counts(n0);
        bad11 = differential("0x10d9a080", make_dbfind, iterations, &fb11, -1);
        live_native_counts(n1);
        printf("0x10d9a080: %d cases, %d mismatches, %d handed to the lifted body (declined), %d wrote memory; the core ran %llu "
               "times\n", iterations, bad11, fb11, g_changed, (unsigned long long)(n1[20] - n0[20]));
        bad += bad11;
    }
    g_changed = 0;
    {
        uint64_t n0[2 * NATIVE_N], n1[2 * NATIVE_N];
        int fb10, bad10;
        live_native_counts(n0);
        bad10 = differential("0x11450ea0", make_minv, iterations, &fb10, 23);
        live_native_counts(n1);
        printf("0x11450ea0: %d cases, %d mismatches, %d handed to the lifted body (declined), %d wrote memory; the core ran %llu "
               "times\n", iterations, bad10, fb10, g_changed, (unsigned long long)(n1[22] - n0[22]));
        bad += bad10;
    }
    g_changed = 0;
    {
        uint64_t n0[NATIVE_COUNTS], n1[NATIVE_COUNTS], r0[8], r1[8];
        int fb10, bad10;
        live_native_counts(n0);
        live_native_rays_stats(r0);
        g_rays_stubs = 1;
        bad10 = differential("0x113e1550", make_rays, iterations, &fb10, 25);
        g_rays_stubs = 0;
        live_native_counts(n1);
        live_native_rays_stats(r1);
        printf("0x113e1550: %d cases, %d mismatches, %d handed to the lifted body (declined), %d wrote memory; the core ran %llu "
               "times (ended at the ret %llu, handed back at the call of 0x11368fd0 %llu, before the call of 0x11359a80 %llu, "
               "elsewhere %llu; %llu i walked, %llu full points below the bound, %llu at or past it, %llu simple points)\n",
               iterations, bad10, fb10, g_changed, (unsigned long long)(n1[24] - n0[24]), (unsigned long long)(r1[0] - r0[0]),
               (unsigned long long)(r1[1] - r0[1]), (unsigned long long)(r1[2] - r0[2]), (unsigned long long)(r1[3] - r0[3]),
               (unsigned long long)(r1[4] - r0[4]), (unsigned long long)(r1[5] - r0[5]), (unsigned long long)(r1[6] - r0[6]),
               (unsigned long long)(r1[7] - r0[7]));
        bad += bad10;
    }
    g_changed = 0;
    {
        uint64_t n0[2 * NATIVE_N], n1[2 * NATIVE_N];
        int fb13, bad13;
        live_native_counts(n0);
        bad13 = differential("0x1033fd90", make_sins, iterations, &fb13, -1);
        live_native_counts(n1);
        printf("0x1033fd90: %d cases, %d mismatches, %d handed to the lifted body (declined at the entry or handed back at the "
               "loop's head 0x1033fef0), %d wrote memory; the core ran to the ret %llu times and handed %llu calls back\n",
               iterations, bad13, fb13, g_changed, (unsigned long long)(n1[26] - n0[26]), (unsigned long long)(n1[27] - n0[27]));
        bad += bad13;
    }
    g_changed = 0;
    {
        uint64_t n0[2 * NATIVE_N], n1[2 * NATIVE_N], r0[5], r1[5];
        int fb10, bad10;
        live_native_counts(n0);
        live_native_rbind_stats(r0);
        bad10 = differential("0x11464310", make_rbind, iterations, &fb10, 29);
        live_native_counts(n1);
        live_native_rbind_stats(r1);
        printf("0x11464310: %d cases, %d mismatches, %d handed to the lifted body (declined), %d wrote memory; the core ran %llu "
               "times (ended %llu at the ret, handed back %llu at a binding, %llu at a tail slot; %llu bindings, %llu values "
               "appended)\n", iterations, bad10, fb10, g_changed, (unsigned long long)(n1[28] - n0[28]),
               (unsigned long long)(r1[0] - r0[0]), (unsigned long long)(r1[1] - r0[1]), (unsigned long long)(r1[2] - r0[2]),
               (unsigned long long)(r1[3] - r0[3]), (unsigned long long)(r1[4] - r0[4]));
        bad += bad10;
    }
    g_changed = 0;
    {
        uint64_t n0[2 * NATIVE_N], n1[2 * NATIVE_N], r0[5], r1[5];
        int fb11, bad11;
        live_native_counts(n0);
        live_native_cbind_stats(r0);
        bad11 = differential("0x11464040", make_cbind, iterations, &fb11, 31);
        live_native_counts(n1);
        live_native_cbind_stats(r1);
        printf("0x11464040: %d cases, %d mismatches, %d handed to the lifted body (declined), %d wrote memory; the core ran %llu "
               "times (ended %llu at the ret, handed back %llu at an update, %llu at a slot; %llu from the resume point; %llu "
               "slots)\n", iterations, bad11, fb11, g_changed, (unsigned long long)(n1[30] - n0[30]),
               (unsigned long long)(r1[0] - r0[0]), (unsigned long long)(r1[1] - r0[1]), (unsigned long long)(r1[2] - r0[2]),
               (unsigned long long)(r1[3] - r0[3]), (unsigned long long)(r1[4] - r0[4]));
        bad += bad11;
    }
    g_changed = 0;
    {
        uint64_t n0[2 * NATIVE_N], n1[2 * NATIVE_N];
        int fb10, bad10;
        live_native_counts(n0);
        bad10 = differential("0x11456d10", make_aabb, iterations, &fb10, -1);
        live_native_counts(n1);
        printf("0x11456d10: %d cases, %d mismatches, %d handed to the lifted body (declined), %d wrote memory; the core ran "
               "%llu times\n", iterations, bad10, fb10, g_changed, (unsigned long long)(n1[32] - n0[32]));
        bad += bad10;
    }
    g_changed = 0;
    {
        uint64_t n0[2 * NATIVE_N], n1[2 * NATIVE_N], sr[2][5];
        uint32_t linked = 0u;
        int fb10, bad10, faulted;
        live_native_counts(n0);
        bad10 = steer_differential(iterations, &fb10, sr, &linked, &faulted);
        live_native_counts(n1);
        printf("0x10340da0: %d cases, %d mismatches, %d handed to the lifted body (declined, or handed back at an unmapped "
               "read), %d wrote memory, %d ended at a fault; the core ran %llu segments (declined %llu): links off, %llu ended "
               "at the ret, %llu at a call left to the dispatch loop, %llu handed back; links on, %llu at the ret, %llu at a "
               "call linked back to its return, %llu at a call left to the dispatch loop, %llu at a linked call back "
               "elsewhere, %llu handed back; %u linked calls\n", iterations, bad10, fb10, g_changed, faulted,
               (unsigned long long)(n1[34] - n0[34]), (unsigned long long)(n1[35] - n0[35]), (unsigned long long)sr[0][0],
               (unsigned long long)sr[0][2], (unsigned long long)sr[0][4], (unsigned long long)sr[1][0],
               (unsigned long long)sr[1][1], (unsigned long long)sr[1][2], (unsigned long long)sr[1][3],
               (unsigned long long)sr[1][4], linked);
        bad += bad10;
    }
    g_changed = 0;
    {
        uint64_t n0[2 * NATIVE_N], n1[2 * NATIVE_N];
        int fb18, bad18;
        live_native_counts(n0);
        bad18 = differential("0x112c1130", make_vfs_find, iterations, &fb18, -1);
        live_native_counts(n1);
        printf("0x112c1130: %d cases, %d mismatches, %d handed to the lifted body (declined), %d wrote memory; the core ran "
               "%llu times\n", iterations, bad18, fb18, g_changed, (unsigned long long)(n1[36] - n0[36]));
        bad += bad18;
    }
    g_changed = 0;
    {
        uint64_t n0[2 * NATIVE_N], n1[2 * NATIVE_N], vr[2][5];
        uint32_t linked = 0u;
        int fb19, bad19, faulted;
        live_native_counts(n0);
        bad19 = vfs_differential(iterations, &fb19, vr, &linked, &faulted);
        live_native_counts(n1);
        printf("0x112da500: %d cases, %d mismatches, %d handed to the lifted body (declined, or handed back at an unmapped "
               "read/div), %d wrote memory, %d ended at a fault; the core ran %llu segments (declined %llu): links off, %llu "
               "ended at the ret, %llu at a call left to the dispatch loop, %llu handed back; links on, %llu at the ret, %llu "
               "at a call linked back to its return, %llu at a call left to the dispatch loop, %llu at a linked call back "
               "elsewhere, %llu handed back; %u linked calls\n", iterations, bad19, fb19, g_changed, faulted,
               (unsigned long long)(n1[38] - n0[38]), (unsigned long long)(n1[39] - n0[39]), (unsigned long long)vr[0][0],
               (unsigned long long)vr[0][2], (unsigned long long)vr[0][4], (unsigned long long)vr[1][0],
               (unsigned long long)vr[1][1], (unsigned long long)vr[1][2], (unsigned long long)vr[1][3],
               (unsigned long long)vr[1][4], linked);
        printf("  0x112da500's probes: %d ended at the key, %d at the empty key, %d and %d at them after the wrap, %d found the "
               "table full, %d ran into an unmapped page; the longest passed over %u slots\n", g_vfs_probes[0], g_vfs_probes[1],
               g_vfs_probes[2], g_vfs_probes[3], g_vfs_probes[4], g_vfs_probes[5], g_vfs_longest);
        bad += bad19;
    }
    g_changed = 0;
    {
        uint64_t n0[2 * NATIVE_N], n1[2 * NATIVE_N];
        int fb20, bad20;
        live_native_counts(n0);
        bad20 = differential("0x112ddee0", make_nins, iterations, &fb20, 41);
        live_native_counts(n1);
        printf("0x112ddee0: %d cases, %d mismatches, %d handed to the lifted body (declined/rehash), %d wrote memory; the core "
               "ran %llu times\n", iterations, bad20, fb20, g_changed, (unsigned long long)(n1[40] - n0[40]));
        bad += bad20;
    }
    g_changed = 0;
    {
        uint64_t n0[2 * NATIVE_N], n1[2 * NATIVE_N], sr[2][5];
        uint32_t linked = 0u;
        int fb21, bad21, faulted;
        live_native_counts(n0);
        bad21 = str_differential("0x100ef2c0", make_str8, live_native_str_alloc_stats, 43, iterations, &fb21, sr, &linked, &faulted);
        live_native_counts(n1);
        printf("0x100ef2c0: %d cases, %d mismatches, %d handed to the lifted body, %d wrote memory, %d ended at a fault; the core ran "
               "%llu segments (declined %llu): links off %llu ret/%llu loop/%llu hand, links on %llu ret/%llu linked/%llu loop/"
               "%llu else/%llu hand; %u linked calls\n", iterations, bad21, fb21, g_changed, faulted,
               (unsigned long long)(n1[42] - n0[42]), (unsigned long long)(n1[43] - n0[43]), (unsigned long long)sr[0][0],
               (unsigned long long)sr[0][2], (unsigned long long)sr[0][4], (unsigned long long)sr[1][0],
               (unsigned long long)sr[1][1], (unsigned long long)sr[1][2], (unsigned long long)sr[1][3],
               (unsigned long long)sr[1][4], linked);
        bad += bad21;
    }
    g_changed = 0;
    {
        uint64_t n0[2 * NATIVE_N], n1[2 * NATIVE_N], sr[2][5];
        uint32_t linked = 0u;
        int fb22, bad22, faulted;
        live_native_counts(n0);
        bad22 = str_differential("0x100ef330", make_wstr, live_native_wstr_alloc_stats, 45, iterations, &fb22, sr, &linked, &faulted);
        live_native_counts(n1);
        printf("0x100ef330: %d cases, %d mismatches, %d handed to the lifted body, %d wrote memory, %d ended at a fault; the core ran "
               "%llu segments (declined %llu): links off %llu ret/%llu loop/%llu hand, links on %llu ret/%llu linked/%llu loop/"
               "%llu else/%llu hand; %u linked calls\n", iterations, bad22, fb22, g_changed, faulted,
               (unsigned long long)(n1[44] - n0[44]), (unsigned long long)(n1[45] - n0[45]), (unsigned long long)sr[0][0],
               (unsigned long long)sr[0][2], (unsigned long long)sr[0][4], (unsigned long long)sr[1][0],
               (unsigned long long)sr[1][1], (unsigned long long)sr[1][2], (unsigned long long)sr[1][3],
               (unsigned long long)sr[1][4], linked);
        bad += bad22;
    }
    return bad != 0;
}
