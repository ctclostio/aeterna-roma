/*
 * live_native.c - native stand-ins for lifted functions in the live runner (lifted.dll).
 *
 * scripts/lift/live_ops.py lists the entries in NATIVE; build_live.py points their row of the function
 * table at live_native_<entry> and still lifts each one as atomic_<entry>. A stand-in follows the lifted
 * function's protocol (port/lifted_live/live.h): it is entered at any address of the function's ranges,
 * leaves through lift_leave with ESP and EIP as the function's ret leaves them, and never returns. It hands
 * the call to atomic_<entry> when it is entered anywhere but the entry, while the stand-ins are off
 * (live.exe --native 0), and when its checks find a case it does not reproduce; it does that before it writes
 * anything the lifted code would not write the same way. A stand-in of live_ops.NATIVE_RETURNS (0x103c0230) leaves
 * by returning instead, with ESP and EIP set the same way, as a lifted function of the live build does
 * (port/lifted_live/live_only.h), and so does its atomic_<entry> (build_live.py leaves its lift_leave to
 * live_only.h): a linked call (live.exe link_init) reaches it and goes on at its return address.
 *
 * Guest-visible state at the ret is the lifted function's: memory above the final ESP, EAX..EDI, the
 * arithmetic flags, XMM0-7, MXCSR and the x87 state. The frame below the final ESP is not written (as for
 * live_ops.INLINE_LEAFS), and no instructions are counted (as for import shims).
 *
 * scripts/lift/verify_native.py admits a stand-in (port/native/admitted.json): its lifted function's ledger row,
 * the original bytes and the lifted function on randomised calls and on calls recorded from a real battle run
 * (live.exe --native-capture, below), and the Pydna replay's ticks with the stand-ins on and off.
 *
 * 0x100ff8f0 (string_find.h) and 0x100f28a0 (string_equals.h) are the stand-ins that leave by returning, as a lifted
 * function of the core objects does (port/lifted_live/live_only.h), and so do their lifted forms (build_live.py keeps
 * their lift_leave as the macro, live_ops.NATIVE_RETURNS): a linked call (live_link_call) can call them from a hot
 * caller and go on at the return address, which it cannot do with a stand-in that leaves through lift_leave
 * (live_main.c link_init).
 *
 * 0x11456d10 (frustum_aabb.h) is another stand-in that leaves by returning (live_ops.NATIVE_RETURNS): its one direct
 * caller, the hot 0x1138fce0, calls it as a linked call. It is stand-in 16 of NATIVE_N.
 *
 * 0x10340da0 (steer_blend.h) is stand-in 17 of NATIVE_N. It returns too (live_ops.NATIVE_RETURNS)
 * and is the pilot of a stand-in that calls: its core runs from the entry or the return of a call to the next call, and
 * the stand-in makes that call a linked call itself (live_link_call, live_link_icall), going on at the return when the
 * callee's C function comes back there (docs/m5_hand_order.md, decision B).
 *
 * 0x112da500 (vfs_refresh.h) is stand-in 19 of NATIVE_N. It returns too (live_ops.NATIVE_RETURNS) and follows the
 * same segmented model at 38 of its 53 call sites; its core runs the calls of two leaves at the other 15 itself.
 */
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include "../lifted_live/live.h"

#include <intrin.h>
#include <stdlib.h>

#include "cbuffer_binds.h"
#include "cell_pairs.h"
#include "db_find_row.h"
#include "dxt1_strip.h"
#include "frustum_aabb.h"
#include "frustum_classify.h"
#include "grid_cells.h"
#include "layer_blend.h"
#include "matrix_inverses.h"
#include "name_insert.h"
#include "native_cases.h"
#include "ray_vertices.h"
#include "spatial_insert.h"
#include "resource_binds.h"
#include "steer_blend.h"
#include "string_alloc.h"
#include "string_equals.h"
#include "string_find.h"
#include "terrain_sample.h"
#include "tile_feedback.h"
#include "unit_attribute.h"
#include "vfs_name_find.h"
#include "vfs_refresh.h"
#include "wstring_alloc.h"

LIFT_NORETURN void atomic_1156a650(lift_ctx *c);
LIFT_NORETURN void atomic_1018ce70(lift_ctx *c);
LIFT_NORETURN void atomic_1156d710(lift_ctx *c);
LIFT_NORETURN void atomic_11357e10(lift_ctx *c);
LIFT_NORETURN void atomic_11448aa0(lift_ctx *c);
LIFT_NORETURN void atomic_1038a6a0(lift_ctx *c);
LIFT_NORETURN void atomic_11450ea0(lift_ctx *c);
void atomic_103c0230(lift_ctx *c); /* these return (live_ops.NATIVE_RETURNS) */
void atomic_100ff8f0(lift_ctx *c);
void atomic_100f28a0(lift_ctx *c);
void atomic_10d99350(lift_ctx *c);
void atomic_10d9a080(lift_ctx *c);
LIFT_NORETURN void atomic_113e1550(lift_ctx *c);
void atomic_1033fd90(lift_ctx *c);
void atomic_11464310(lift_ctx *c);
void atomic_11464040(lift_ctx *c);
void atomic_11456d10(lift_ctx *c);
void atomic_10340da0(lift_ctx *c);
void atomic_112c1130(lift_ctx *c);
void atomic_112da500(lift_ctx *c);
void atomic_112ddee0(lift_ctx *c);
void atomic_100ef2c0(lift_ctx *c);
void atomic_100ef330(lift_ctx *c);

#define NATIVE_N 23u /* the stand-ins, in the order of live.exe's report: 0x1156a650, 0x1018ce70, 0x1156d710, 0x11357e10,
                       0x11448aa0, 0x1038a6a0, 0x103c0230, 0x100ff8f0, 0x100f28a0, 0x10d99350, 0x10d9a080, 0x11450ea0,
                       0x113e1550, 0x1033fd90, 0x11464310, 0x11464040, 0x11456d10, 0x10340da0, 0x112c1130, 0x112da500,
                       0x112ddee0, 0x100ef2c0, 0x100ef330 */

/* ---- on/off ---------------------------------------------------------------------------------------------
 * The stand-ins are on unless live.exe is given --native 0, which hands every call to the lifted function, so
 * one build can be timed and compared both ways (the owner's decision of 2026-12-01; a command-line option, not
 * an environment variable, because live.exe hands its environment to the guest). From 2026-11-28 they were off
 * unless the environment had LIVE_NATIVE=1, after two of four battle-load runs with LIVE_NATIVE=1 hung during
 * the database load. The cause was not the stand-ins: the PeekMessage shims gave Windows a host MSG for the null
 * lpMsg of the game's message drains, so with a WM_PAINT pending a drain never ended (commit 6f0559d; the hang
 * was seen with and without the stand-ins). live_native_set switches them (live.exe's option, a test harness). */
static volatile long native_mode = 1, native_skipped;

static int native_on(void) {
    return (int)native_mode;
}

/* Stand-in k (the order of native_counts below) on: the stand-ins on and k not skipped (live.exe --native-skip). */
static int native_on_k(unsigned k) {
    return (int)native_mode && (native_skipped & (1l << k)) == 0;
}

int live_native_set(int on) {
    long prev = InterlockedExchange(&native_mode, on != 0);
    return (int)prev;
}

/* live.exe --native-skip ENTRY: that stand-in hands every call to its lifted function while the others run, so one
 * build can be timed with and without it. 0 when ENTRY is not a stand-in's. The `!= 0u` keeps a 0 in entries[] (an
 * index left empty) from matching ENTRY 0, which live_main.c passes for the {0u} of g_native_default_off. */
int live_native_skip(uint32_t entry) {
    static const uint32_t entries[NATIVE_N] = {0x1156a650u, 0x1018ce70u, 0x1156d710u, 0x11357e10u, 0x11448aa0u, 0x1038a6a0u,
                                               0x103c0230u, 0x100ff8f0u, 0x100f28a0u, 0x10d99350u, 0x10d9a080u, 0x11450ea0u,
                                               0x113e1550u, 0x1033fd90u, 0x11464310u, 0x11464040u, 0x11456d10u, 0x10340da0u,
                                               0x112c1130u, 0x112da500u, 0x112ddee0u, 0x100ef2c0u, 0x100ef330u};
    unsigned k;
    for (k = 0u; k < NATIVE_N; ++k) {
        if (entries[k] != 0u && entries[k] == entry) {
            _InterlockedOr(&native_skipped, 1l << k);
            return 1;
        }
    }
    return 0;
}

/* Calls at a stand-in's entry while the stand-ins are on: [2k] ran natively, [2k+1] handed to the lifted
 * function by a check, for k = 0 (0x1156a650), 1 (0x1018ce70), 2 (0x1156d710, whose "entries" are its four
 * resume points, tile_feedback.h), 3 (0x11357e10, whose "entry" is its resume point, layer_blend.h), 4
 * (0x11448aa0, whose "entry" is its resume point, frustum_classify.h), 5 (0x1038a6a0, whose "entries" are its
 * entry and the returns of its three calls, cell_pairs.h), 6 (0x103c0230, terrain_sample.h), 7 (0x100ff8f0),
 * 8 (0x100f28a0), 9 (0x10d99350, unit_attribute.h), 10 (0x10d9a080, db_find_row.h), 11 (0x11450ea0, whose "entry"
 * is its resume point, matrix_inverses.h), 12 (0x113e1550, whose "entries" are its entry and the returns of its two
 * calls, ray_vertices.h), 13 (0x1033fd90, spatial_insert.h: [27] counts its hand-backs at the entry and at its
 * loop's head), 14 (0x11464310, resource_binds.h), 15 (0x11464040, whose "entries" are its entry and the return of
 * its update's method +0x10, cbuffer_binds.h), 16 (0x11456d10, frustum_aabb.h), 17 (0x10340da0, whose "entries"
 * are its entry and the returns of its ten calls, each segment counted, steer_blend.h) and 18 (0x112c1130,
 * vfs_name_find.h). live.exe prints them in its report. */
static volatile __int64 native_counts[2u * NATIVE_N];

static void native_count(unsigned k) {
    _InterlockedIncrement64(&native_counts[k]);
}

void live_native_counts(uint64_t out[2u * NATIVE_N]) {
    unsigned k;
    for (k = 0u; k < 2u * NATIVE_N; ++k) {
        out[k] = (uint64_t)native_counts[k];
    }
}

/* ---- capture (live.exe --native-capture FILE) -------------------------------------------------------------
 * At a stand-in's entry, with the stand-ins on or off and before either form runs, a sample of the calls is
 * written to FILE as native_cases.h records: the first CAP_FIRST calls of each function, then every CAP_EVERY-th,
 * at most CAP_CASES records of a function and CAP_BYTES bytes in all. A record holds the ranges the function's
 * core header names as read or written (dxt1_strip.h, grid_cells.h, tile_feedback.h); a call with one of them
 * unmapped, or with more than CAP_CASE_BYTES of them, is not recorded (counted as skipped). 0x1156d710's records
 * hold a read-back texture each: its calls (at its resume points) are sampled more thinly (CAP_TILES_FIRST,
 * CAP_TILES_EVERY) and its records have a budget of their own (CAP_TILES_BYTES), so that they cannot crowd out the
 * others'. The Pydna replay (388 ticks) makes 10241 calls at the resume points, and its records are about 12 MiB
 * each (the grids' cells), so a sample of the first 64 and every 8th filled the budget with the first 63 calls
 * (2026-12-01, native_admit_off): the first 4 and every 192nd spread about 57 over the whole battle. 0x11357e10's
 * records hold rows of its layers and its target (layer_blend.h); they are sampled as CAP_BLEND_FIRST and
 * CAP_BLEND_EVERY say, with a budget of their own (CAP_BLEND_BYTES). 0x11448aa0's records (frustum_classify.h) are
 * small (its frame, results and planes), but its calls are many: they are sampled as CAP_FRUSTUM_FIRST and
 * CAP_FRUSTUM_EVERY say, so that the CAP_CASES records spread over more of the battle. 0x1038a6a0's records
 * (cell_pairs.h) hold the rest of an object's walk; they are sampled as CAP_PAIRS_FIRST and CAP_PAIRS_EVERY say, with a
 * budget of their own (CAP_PAIRS_BYTES). 0x103c0230's records (terrain_sample.h) are small (its frame, point, grid
 * fields and four cells), and its calls are many on every pool thread: they are sampled as CAP_BILIN_FIRST and
 * CAP_BILIN_EVERY say. 0x10d99350's records (unit_attribute.h) are small (its frame and two qwords) and its calls many:
 * CAP_ATTR_FIRST and CAP_ATTR_EVERY. 0x10d9a080's (db_find_row.h) hold a table's pointer array and a field or two of
 * each row it reads: CAP_DBFIND_FIRST and CAP_DBFIND_EVERY, with a budget of their own (CAP_DBFIND_BYTES).
 * 0x113e1550's records (ray_vertices.h) hold its frame, its object's fields, the pairs and
 * records of the rest of its range; its calls run on the main thread and the pool threads, and are sampled as
 * CAP_RAYS_FIRST and CAP_RAYS_EVERY say, with the budget of the string functions (CAP_STR_BYTES).
 * 0x1033fd90's records (spatial_insert.h) are small (its frame, the object's fields, the grid, its
 * cells and records); a call of more than CAP_SINS_CELLS cells is not recorded; its calls are sampled as CAP_SINS_FIRST
 * and CAP_SINS_EVERY say. 0x11464310's and 0x11464040's records (resource_binds.h, cbuffer_binds.h) hold one walk of a
 * shader's bindings each, a few KiB; their calls are many in every frame: they are sampled as CAP_BINDS_FIRST and
 * CAP_BINDS_EVERY say, with a budget of their own each (CAP_BINDS_BYTES). 0x11456d10's records (frustum_aabb.h) are
 * small (its frame, box, planes and the image's three constants: about 1 KiB with the header), and its calls are many
 * on the main thread: they are sampled as CAP_AABB_FIRST and CAP_AABB_EVERY say, within the per-function budget of
 * the string functions (CAP_STR_BYTES).
 * 0x10340da0's records (steer_blend.h) are one segment each, from the entry or the return of a
 * call (each is recorded where it starts, as a call): its frame, the object and the few words the segment reads, about
 * 1.5 KiB with the header; they are sampled as CAP_STEER_FIRST and CAP_STEER_EVERY say, within the per-function budget
 * of the string functions (CAP_STR_BYTES).
 * Nothing guest-visible changes: the x87 state is read with fxsave, MXCSR with stmxcsr. */
#define CAP_FIRST 1024u
#define CAP_EVERY 64u
#define CAP_TILES_FIRST 4u
#define CAP_TILES_EVERY 192u
#define CAP_BLEND_FIRST 64u
#define CAP_BLEND_EVERY 256u
#define CAP_FRUSTUM_FIRST 256u
#define CAP_FRUSTUM_EVERY 1024u
#define CAP_PAIRS_FIRST 256u
#define CAP_PAIRS_EVERY 1024u
#define CAP_BILIN_FIRST 256u
#define CAP_BILIN_EVERY 512u
#define CAP_RAYS_FIRST 256u
#define CAP_RAYS_EVERY 512u
#define CAP_AABB_FIRST 256u
#define CAP_AABB_EVERY 1024u
#define CAP_STEER_FIRST 256u
#define CAP_STEER_EVERY 1024u
#define CAP_VFS_FIND_FIRST 256u
#define CAP_VFS_FIND_EVERY 1024u
#define CAP_VFS_FIRST 256u
#define CAP_VFS_EVERY 128u
#define CAP_VFS_LEAF_EVERY 0x400000u   /* 0x112da500's starts at a leaf's return: 800 million a run, stand-in off */
#define CAP_NTBL_FIRST 256u            /* 0x112ddee0 (name_insert.h) */
#define CAP_NTBL_EVERY 512u
#define CAP_NTBL_BYTES 0x4000000ull    /* 64 MiB */
#define CAP_PAIRS_BYTES 0x20000000ull  /* 512 MiB */
#define CAP_STR_FIRST 256u             /* 0x100ff8f0 and 0x100f28a0: many calls, each small */
#define CAP_STR_EVERY 4096u
#define CAP_STR_BYTES 0x4000000ull     /* 64 MiB each */
#define CAP_STR_CASE_BYTES 0x40000u    /* 256 KiB: a call with a longer string is not recorded */
#define CAP_ATTR_FIRST 256u
#define CAP_ATTR_EVERY 1024u
#define CAP_DBFIND_FIRST 256u
#define CAP_DBFIND_EVERY 256u
#define CAP_DBFIND_BYTES 0x4000000ull  /* 64 MiB */
#define CAP_SINS_FIRST 256u            /* 0x1033fd90: many calls on every pool thread, each small */
#define CAP_SINS_EVERY 512u
#define CAP_SINS_CELLS 128u            /* 0x1033fd90: a call with more cells is not recorded (a range a row, one a list) */
#define CAP_BINDS_FIRST 256u           /* 0x11464310 and 0x11464040 */
#define CAP_BINDS_EVERY 1024u
#define CAP_BINDS_BYTES 0x4000000ull   /* 64 MiB each */
#define CAP_BINDS_RANGES 4096u
#define CAP_BINDS_PTRS 4096u
#define CAP_PAIRS_RANGES 16384u
#define CAP_PAIRS_PTRS 16384u
#define CAP_CASES 16384u
#define CAP_CASE_BYTES 0x1000000u      /* 16 MiB */
#define CAP_TILES_BYTES 0x30000000ull  /* 768 MiB */
#define CAP_BLEND_BYTES 0x10000000ull  /* 256 MiB */
#define CAP_BYTES 0x80000000ull        /* 2 GiB */

static HANDLE cap_file = INVALID_HANDLE_VALUE;
static SRWLOCK cap_lock = SRWLOCK_INIT;
static uint64_t cap_bytes, cap_fn_bytes[NATIVE_N];
static volatile __int64 cap_calls[NATIVE_N], cap_written[NATIVE_N], cap_skipped[NATIVE_N];

int live_native_capture_open(const char *path) {
    native_cases_file h = {NATIVE_CASES_MAGIC, NATIVE_CASES_VERSION, (uint32_t)sizeof(native_case_head), 0u};
    DWORD wrote = 0u;
    HANDLE f = CreateFileA(path, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) {
        return 0;
    }
    if (!WriteFile(f, &h, (DWORD)sizeof h, &wrote, NULL) || wrote != sizeof h) {
        CloseHandle(f);
        return 0;
    }
    cap_bytes = sizeof h;
    cap_file = f;
    return 1;
}

/* [k]: 0 = 0x1156a650, 1 = 0x1018ce70, 2 = 0x1156d710 (its resume points), 3 = 0x11357e10, 4 = 0x11448aa0 (their
 * resume points), 5 = 0x1038a6a0, 6 = 0x103c0230, 7 = 0x100ff8f0, 8 = 0x100f28a0, 9 = 0x10d99350, 10 = 0x10d9a080,
 * 11 = 0x11450ea0 (its resume point), 12 = 0x113e1550 (its entry and resume points), 13 = 0x1033fd90, 14 = 0x11464310,
 * 15 = 0x11464040 (its entry and its resume point), 16 = 0x11456d10, 17 = 0x10340da0 (its segments),
 * 18 = 0x112c1130: calls at the entry, records written, sampled calls not recorded. */
void live_native_capture_counts(uint64_t calls[NATIVE_N], uint64_t written[NATIVE_N], uint64_t skipped[NATIVE_N]) {
    unsigned k;
    for (k = 0u; k < NATIVE_N; ++k) {
        calls[k] = (uint64_t)cap_calls[k];
        written[k] = (uint64_t)cap_written[k];
        skipped[k] = (uint64_t)cap_skipped[k];
    }
}

typedef struct cap_case {
    native_case_range *rg; /* rg_own, or a larger array (0x1038a6a0) */
    native_case_ptr *ptr;
    uint32_t n, np, rg_cap, ptr_cap;
    int bad; /* a range unmapped, or too many */
    native_case_range rg_own[512];
    native_case_ptr ptr_own[264]; /* 0x1156d710: six, and one for each grid of the table a texel can reach (255) */
} cap_case;

static void cap_init(cap_case *k) {
    memset(k, 0, sizeof *k);
    k->rg = k->rg_own;
    k->ptr = k->ptr_own;
    k->rg_cap = sizeof k->rg_own / sizeof k->rg_own[0];
    k->ptr_cap = sizeof k->ptr_own / sizeof k->ptr_own[0];
}

static void cap_range(cap_case *k, uint8_t *const *pt, uint32_t addr, uint64_t len, uint32_t flags) {
    if (len == 0u) {
        return;
    }
    if (len > CAP_CASE_BYTES || !native_mapped(pt, addr, len) || k->n == k->rg_cap) {
        k->bad = 1;
        return;
    }
    k->rg[k->n].addr = addr;
    k->rg[k->n].len = (uint32_t)len;
    k->rg[k->n].flags = flags;
    ++k->n;
}

static void cap_ptr(cap_case *k, uint32_t kind, uint32_t where) {
    if (k->np == k->ptr_cap) {
        k->bad = 1;
        return;
    }
    k->ptr[k->np].kind = kind;
    k->ptr[k->np].where = where;
    ++k->np;
}

static int cap_order(const void *a, const void *b) {
    const native_case_range *x = a, *y = b;
    return x->addr < y->addr ? -1 : x->addr > y->addr ? 1 : 0;
}

/* Sorts the ranges and joins those that overlap or touch and have the same flags; of slots called through, only those that
 * overlap: each stays the one dword a harness puts its stub in (NATIVE_RANGE_VCALL). */
static void cap_merge(cap_case *k) {
    uint32_t i, n = 0u;
    qsort(k->rg, k->n, sizeof k->rg[0], cap_order);
    for (i = 0u; i < k->n; ++i) {
        native_case_range *last = n != 0u ? &k->rg[n - 1u] : NULL;
        if (last != NULL && last->flags == k->rg[i].flags &&
            (uint64_t)k->rg[i].addr < (uint64_t)last->addr + last->len + ((last->flags & NATIVE_RANGE_VCALL) == 0u)) {
            uint64_t end = (uint64_t)k->rg[i].addr + k->rg[i].len;
            if (end > (uint64_t)last->addr + last->len) {
                last->len = (uint32_t)(end - last->addr);
            }
        } else {
            k->rg[n++] = k->rg[i];
        }
    }
    k->n = n;
}

/* Whether call number `call` of stand-in idx is in the sample. */
static int cap_wanted(unsigned idx, uint64_t call) {
    uint64_t first = idx == 2u   ? CAP_TILES_FIRST
                     : idx == 3u ? CAP_BLEND_FIRST
                     : idx == 4u ? CAP_FRUSTUM_FIRST
                     : idx == 5u ? CAP_PAIRS_FIRST
                     : idx == 6u ? CAP_BILIN_FIRST
                     : idx == 9u ? CAP_ATTR_FIRST
                     : idx == 10u ? CAP_DBFIND_FIRST
                     : idx == 11u ? CAP_FIRST /* 0x11450ea0: small records */
                     : idx == 12u ? CAP_RAYS_FIRST
                     : idx == 13u ? CAP_SINS_FIRST
                     : idx == 14u || idx == 15u ? CAP_BINDS_FIRST
                     : idx == 16u ? CAP_AABB_FIRST
                     : idx == 17u ? CAP_STEER_FIRST
                     : idx == 18u ? CAP_VFS_FIND_FIRST
                     : idx == 19u ? CAP_VFS_FIRST
                     : idx == 20u ? CAP_NTBL_FIRST
                     : idx == 7u || idx == 8u || idx == 21u || idx == 22u ? CAP_STR_FIRST
                                 : CAP_FIRST;
    uint64_t every = idx == 2u   ? CAP_TILES_EVERY
                     : idx == 3u ? CAP_BLEND_EVERY
                     : idx == 4u ? CAP_FRUSTUM_EVERY
                     : idx == 5u ? CAP_PAIRS_EVERY
                     : idx == 6u ? CAP_BILIN_EVERY
                     : idx == 9u ? CAP_ATTR_EVERY
                     : idx == 10u ? CAP_DBFIND_EVERY
                     : idx == 11u ? CAP_EVERY
                     : idx == 12u ? CAP_RAYS_EVERY
                     : idx == 13u ? CAP_SINS_EVERY
                     : idx == 14u || idx == 15u ? CAP_BINDS_EVERY
                     : idx == 16u ? CAP_AABB_EVERY
                     : idx == 17u ? CAP_STEER_EVERY
                     : idx == 18u ? CAP_VFS_FIND_EVERY
                     : idx == 19u ? CAP_VFS_EVERY
                     : idx == 20u ? CAP_NTBL_EVERY
                     : idx == 7u || idx == 8u || idx == 21u || idx == 22u ? CAP_STR_EVERY
                                 : CAP_EVERY;
    return cap_file != INVALID_HANDLE_VALUE && (call < first || call % every == 0u) && (uint64_t)cap_written[idx] < CAP_CASES;
}

static int cap_ptr_order(const void *a, const void *b) {
    const native_case_ptr *x = a, *y = b;
    return x->kind != y->kind ? (x->kind < y->kind ? -1 : 1) : x->where < y->where ? -1 : x->where > y->where ? 1 : 0;
}

/* Drops a pointer named twice (a harness moves each named dword once). */
static void cap_ptr_unique(cap_case *k) {
    uint32_t i, n = 0u;
    qsort(k->ptr, k->np, sizeof k->ptr[0], cap_ptr_order);
    for (i = 0u; i < k->np; ++i) {
        if (n == 0u || k->ptr[n - 1u].kind != k->ptr[i].kind || k->ptr[n - 1u].where != k->ptr[i].where) {
            k->ptr[n++] = k->ptr[i];
        }
    }
    k->np = n;
}

static void cap_write(lift_ctx *c, unsigned idx, uint64_t call, cap_case *k) {
    __declspec(align(16)) uint8_t fx[512];
    native_case_head h;
    uint64_t size = sizeof h + (uint64_t)k->np * sizeof(native_case_ptr), data = 0u;
    uint32_t i;
    uint8_t *buf, *p;
    DWORD wrote = 0u;
    int ok;
    if (k->bad) {
        _InterlockedIncrement64(&cap_skipped[idx]);
        return;
    }
    cap_merge(k);
    cap_ptr_unique(k);
    size = sizeof h + (uint64_t)k->np * sizeof(native_case_ptr);
    for (i = 0u; i < k->n; ++i) {
        data += sizeof(native_case_range) + ((k->rg[i].len + 3u) & ~3ull);
    }
    if (data > CAP_CASE_BYTES || (buf = malloc((size_t)(size + data))) == NULL) {
        _InterlockedIncrement64(&cap_skipped[idx]);
        return;
    }
    _fxsave64(fx);
    memset(fx + 6, 0, 18u);   /* FOP, FIP, FDP: host addresses */
    memset(fx + 160, 0, 352u); /* the host's XMM registers and the reserved area */
    memset(&h, 0, sizeof h);
    h.magic = NATIVE_CASE_MAGIC;
    h.size = (uint32_t)(size + data);
    h.entry = c->eip;
    h.call = (uint32_t)call;
    h.thread = GetCurrentThreadId();
    memcpy(h.r, c->r, sizeof h.r);
    memcpy(h.flags, &c->cf, 7u);
    h.mxcsr = _mm_getcsr();
    h.n_ptrs = k->np;
    h.n_ranges = k->n;
    h.fs_base = c->env.fs_base;
    memcpy(h.xmm, c->xmm, sizeof h.xmm);
    memcpy(h.fx, fx, sizeof h.fx);
    p = buf;
    memcpy(p, &h, sizeof h);
    p += sizeof h;
    memcpy(p, k->ptr, k->np * sizeof(native_case_ptr));
    p += k->np * sizeof(native_case_ptr);
    for (i = 0u; i < k->n; ++i) {
        uint32_t pad = ((k->rg[i].len + 3u) & ~3u) - k->rg[i].len;
        memcpy(p, &k->rg[i], sizeof k->rg[i]);
        p += sizeof k->rg[i];
        memcpy(p, NATIVE_GP(k->rg[i].addr), k->rg[i].len);
        p += k->rg[i].len;
        memset(p, 0, pad);
        p += pad;
    }
    AcquireSRWLockExclusive(&cap_lock);
    ok = cap_bytes + size + data <= CAP_BYTES && (uint64_t)cap_written[idx] < CAP_CASES &&
         (idx != 2u || cap_fn_bytes[idx] + size + data <= CAP_TILES_BYTES) &&
         (idx != 3u || cap_fn_bytes[idx] + size + data <= CAP_BLEND_BYTES) &&
         (idx != 5u || cap_fn_bytes[idx] + size + data <= CAP_PAIRS_BYTES) &&
         ((idx != 7u && idx != 8u && idx != 12u && idx != 16u && idx != 17u && idx != 18u && idx != 19u && idx != 21u && idx != 22u) ||
          cap_fn_bytes[idx] + size + data <= CAP_STR_BYTES) &&
         (idx != 10u || cap_fn_bytes[idx] + size + data <= CAP_DBFIND_BYTES) &&
         ((idx != 14u && idx != 15u) || cap_fn_bytes[idx] + size + data <= CAP_BINDS_BYTES) &&
         (idx != 20u || cap_fn_bytes[idx] + size + data <= CAP_NTBL_BYTES);
    if (ok) {
        ok = WriteFile(cap_file, buf, (DWORD)(size + data), &wrote, NULL) && wrote == size + data;
        cap_bytes += wrote;
        cap_fn_bytes[idx] += wrote;
    }
    ReleaseSRWLockExclusive(&cap_lock);
    free(buf);
    _InterlockedIncrement64(ok ? &cap_written[idx] : &cap_skipped[idx]);
}

/* 0x1156a650: the frame [esp0 - 0xa8, esp0 + 8), ctx+0..0x14, range+0..8, the source rows, the destination
 * (dxt1_strip.h); pointers: ESP, ECX = ctx, [esp0+4] = range, ctx+0 = source, ctx+4 = destination. */
static void cap_1156a650(lift_ctx *c) {
    uint64_t call = (uint64_t)_InterlockedIncrement64(&cap_calls[0]) - 1u;
    uint32_t esp0 = c->r[LM_ESP], ctx = c->r[LM_ECX], range, s, r;
    native_dxt1_plan p;
    cap_case k;
    if (!cap_wanted(0u, call)) {
        return;
    }
    cap_init(&k);
    cap_range(&k, c->pt, esp0 - 0xa8u, 0xb0u, 0u);
    cap_range(&k, c->pt, ctx, 0x14u, 0u);
    if (k.bad) {
        cap_write(c, 0u, call, &k);
        return;
    }
    range = native_rd32(esp0 + 4u);
    cap_range(&k, c->pt, range, 8u, 0u);
    if (k.bad || !native_dxt1_plan_make(ctx, range, &p)) {
        k.bad = 1;
        cap_write(c, 0u, call, &k);
        return;
    }
    cap_range(&k, c->pt, p.dst, (uint64_t)8u * p.blocks * p.strips, 0u);
    for (s = 0u; s < p.strips && p.blocks != 0u; ++s) {
        for (r = 0u; r < 4u; ++r) {
            cap_range(&k, c->pt, p.pitch * (p.begin + 4u * s + r) + p.src, (uint64_t)16u * p.blocks, 0u);
        }
        if (k.n > k.rg_cap - 4u) {
            cap_merge(&k);
        }
    }
    cap_ptr(&k, NATIVE_PTR_REG, LM_ESP);
    cap_ptr(&k, NATIVE_PTR_REG, LM_ECX);
    cap_ptr(&k, NATIVE_PTR_MEM, esp0 + 4u);
    cap_ptr(&k, NATIVE_PTR_MEM, ctx);
    cap_ptr(&k, NATIVE_PTR_MEM, ctx + 4u);
    cap_write(c, 0u, call, &k);
}

/* 0x1018ce70: the frame [esp0 - 0x48, esp0 + 0x10), grid+0x10..0x28, the centre, the array header, the table
 * 0x1173e300 (the image's, never moved), and the array's data [data, data + 8 * capacity), which an append writes
 * and a grow copies from (grid_cells.h); pointers: ESP, ECX = grid, [esp0+4] = centre, [esp0+0xc] = array, and
 * array+8 = data when the data was recorded. */
static void cap_1018ce70(lift_ctx *c) {
    uint64_t call = (uint64_t)_InterlockedIncrement64(&cap_calls[1]) - 1u;
    uint32_t esp0 = c->r[LM_ESP], grid = c->r[LM_ECX], centre, arr, cap, data;
    cap_case k;
    if (!cap_wanted(1u, call)) {
        return;
    }
    cap_init(&k);
    cap_range(&k, c->pt, esp0 - 0x48u, 0x58u, 0u);
    if (k.bad) {
        cap_write(c, 1u, call, &k);
        return;
    }
    centre = native_rd32(esp0 + 4u);
    arr = native_rd32(esp0 + 0xcu);
    cap_range(&k, c->pt, grid + 0x10u, 0x18u, 0u);
    cap_range(&k, c->pt, centre, 8u, 0u);
    cap_range(&k, c->pt, arr, 12u, 0u);
    cap_range(&k, c->pt, NATIVE_U2D_TABLE, 16u, NATIVE_RANGE_IMAGE);
    if (k.bad) {
        cap_write(c, 1u, call, &k);
        return;
    }
    cap = native_rd32(arr);
    data = native_rd32(arr + 8u);
    cap_ptr(&k, NATIVE_PTR_REG, LM_ESP);
    cap_ptr(&k, NATIVE_PTR_REG, LM_ECX);
    cap_ptr(&k, NATIVE_PTR_MEM, esp0 + 4u);
    cap_ptr(&k, NATIVE_PTR_MEM, esp0 + 0xcu);
    if (cap != 0u && data != 0u) {
        cap_range(&k, c->pt, data, (uint64_t)8u * cap, 0u);
        cap_ptr(&k, NATIVE_PTR_MEM, arr + 8u);
    }
    cap_write(c, 1u, call, &k);
}

/* 0x1156d710 at a resume point (tile_feedback.h): the frame [S, S + 0x2c), the object +0..0x14, the grid table
 * entries a texel can reach, the cells of each such grid a texel can name (x < min(width, 0x1000), y < min(height,
 * 0x1000): 12 bits each), the texel rows the loop reads from there on, and the array's data [data, data + 4 *
 * max(capacity, count)), which a push writes and a grow copies. Pointers: ESP, ESI, the texels (EAX at 0x1156d749 /
 * 0x1156d87c; EBX and the row's address S+0x14 at 0x1156d7fd / 0x1156d93d), object+0 (the table), object+0x10 (the
 * data, when recorded) and each grid's +0 (its cells). A grid whose cells cannot be one range is not recorded. */
static void cap_1156d710(lift_ctx *c) {
    uint64_t call = (uint64_t)_InterlockedIncrement64(&cap_calls[2]) - 1u;
    uint32_t S = c->r[LM_ESP], esi = c->r[LM_ESI], at = (uint32_t)native_tiles_entry(c->eip), swap = at >= 2u;
    uint32_t grids, count, cap, size, data, reach, i, width, rows, pitch;
    cap_case k;
    if (!cap_wanted(2u, call)) {
        return;
    }
    cap_init(&k);
    cap_range(&k, c->pt, S, 0x2cu, 0u);
    cap_range(&k, c->pt, esi, 0x14u, 0u);
    if (k.bad) {
        cap_write(c, 2u, call, &k);
        return;
    }
    cap_ptr(&k, NATIVE_PTR_REG, LM_ESP);
    cap_ptr(&k, NATIVE_PTR_REG, LM_ESI);
    grids = native_rd32(esi);
    count = native_rd32(esi + 4u);
    cap = native_rd32(esi + 8u);
    size = native_rd32(esi + 0xcu);
    data = native_rd32(esi + 0x10u);
    reach = count < 255u ? count : 255u;
    if (reach != 0u) {
        cap_range(&k, c->pt, grids, 16ull * reach, 0u);
        cap_ptr(&k, NATIVE_PTR_MEM, esi);
    }
    for (i = 0u; i < reach && !k.bad; ++i) {
        uint32_t e = grids + 16u * i, cells = native_rd32(e), w = native_rd32(e + 4u), h = native_rd32(e + 8u);
        uint64_t wx = w < 0x1000u ? w : 0x1000u, hy = h < 0x1000u ? h : 0x1000u, last;
        if (wx == 0u || hy == 0u) {
            continue;
        }
        last = (uint64_t)w * (hy - 1u) + (wx - 1u); /* the largest index imul/add can give */
        if (last >= 0x80000000ull) {                /* lea edx, [eax+edi*2] would wrap */
            k.bad = 1;
            break;
        }
        cap_range(&k, c->pt, cells, 2u * (last + 1u), 0u);
        cap_ptr(&k, NATIVE_PTR_MEM, e);
        if (k.n > k.rg_cap - 8u) {
            cap_merge(&k);
        }
    }
    width = native_rd32(S + (swap ? 0x18u : 0x10u));
    if ((at & 1u) == 0u) {
        uint32_t eax = c->r[LM_EAX];
        rows = native_rd32(S + 0x28u);
        pitch = native_rd32(S + 0x1cu) << 2;
        if (eax != 0u && rows != 0u && rows <= NATIVE_TILES_ROWS_MAX && width != 0u) {
            cap_range(&k, c->pt, eax, (uint64_t)(rows - 1u) * pitch + 4ull * width, 0u);
            cap_ptr(&k, NATIVE_PTR_REG, LM_EAX);
        }
    } else {
        uint32_t rowptr = native_rd32(S + 0x14u), ebp = c->r[LM_EBP], ebx = c->r[LM_EBX];
        rows = native_rd32(S + (swap ? 0x10u : 0x18u));
        pitch = native_rd32(S + 0x1cu);
        if (ebp - 1u <= NATIVE_TILES_ROWS_MAX && rows - 1u <= NATIVE_TILES_ROWS_MAX) {
            cap_range(&k, c->pt, ebx, 4ull * (ebp - 1u), 0u);
            if (width != 0u && rows > 1u) {
                if ((uint64_t)rowptr + pitch >= 0x100000000ull) {
                    k.bad = 1;
                } else {
                    cap_range(&k, c->pt, rowptr + pitch, (uint64_t)(rows - 2u) * pitch + 4ull * width, 0u);
                }
            }
            cap_ptr(&k, NATIVE_PTR_REG, LM_EBX);
            cap_ptr(&k, NATIVE_PTR_MEM, S + 0x14u);
        }
    }
    if (data != 0u && (cap > size ? cap : size) != 0u) {
        cap_range(&k, c->pt, data, 4ull * (cap > size ? cap : size), 0u);
        cap_ptr(&k, NATIVE_PTR_MEM, esi + 0x10u);
    }
    cap_write(c, 2u, call, &k);
}

/* 0x11357e10 at its resume point (layer_blend.h): the frame [S - 4, S + 0x30), this +0..0x10, the rows {first, end};
 * when there are rows, the target +0..0x14; when a row has elements, the parameters' +8..0xc, +0x30..0x38 and
 * +0x48..0x4c, the blend +0..0x10, the two layer entries' +0x10..0x1c, and the spans of the rows' layer bytes and
 * target dwords. Pointers: ESP, ESI, the frame's this (S+0x24) and rows (S+0x2c), this+0 (target), +8 (parameters),
 * +0xc (blend), target+0x10 (its data), parameters+0x48 (the table) and each layer entry's +0x10 (its bytes). */
static void cap_11357e10(lift_ctx *c) {
    uint64_t call = (uint64_t)_InterlockedIncrement64(&cap_calls[3]) - 1u;
    uint32_t S = c->r[LM_ESP], self = c->r[LM_ESI], rows_at, first, n, width, target, stride, data, params, blend, table, la, lb;
    uint32_t sa, sb, da, db, k;
    uint64_t dlo = 0u, dhi = 0u, alo = 0u, ahi = 0u, blo = 0u, bhi = 0u;
    cap_case kc;
    if (!cap_wanted(3u, call)) {
        return;
    }
    cap_init(&kc);
    cap_range(&kc, c->pt, S - 4u, 0x34u, 0u);
    cap_range(&kc, c->pt, self, 0x10u, 0u);
    if (kc.bad) {
        cap_write(c, 3u, call, &kc);
        return;
    }
    cap_ptr(&kc, NATIVE_PTR_REG, LM_ESP);
    cap_ptr(&kc, NATIVE_PTR_REG, LM_ESI);
    cap_ptr(&kc, NATIVE_PTR_MEM, S + 0x24u);
    cap_ptr(&kc, NATIVE_PTR_MEM, S + 0x2cu);
    rows_at = native_rd32(S + 0x2cu);
    cap_range(&kc, c->pt, rows_at, 8u, 0u);
    if (kc.bad) {
        cap_write(c, 3u, call, &kc);
        return;
    }
    first = native_rd32(rows_at);
    n = native_rd32(rows_at + 4u) - first;
    width = native_rd32(self + 4u);
    target = native_rd32(self);
    if (n == 0u) {
        cap_write(c, 3u, call, &kc);
        return;
    }
    cap_range(&kc, c->pt, target, 0x14u, 0u);
    cap_ptr(&kc, NATIVE_PTR_MEM, self);
    if (kc.bad || width == 0u || n > NATIVE_BLEND_ROWS_MAX || width > NATIVE_BLEND_ROWS_MAX) {
        kc.bad |= width != 0u; /* rows of elements past the limits: not recorded */
        cap_write(c, 3u, call, &kc);
        return;
    }
    stride = native_rd32(target + 4u);
    data = native_rd32(target + 0x10u);
    params = native_rd32(self + 8u);
    blend = native_rd32(self + 0xcu);
    cap_ptr(&kc, NATIVE_PTR_MEM, target + 0x10u);
    cap_ptr(&kc, NATIVE_PTR_MEM, self + 8u);
    cap_ptr(&kc, NATIVE_PTR_MEM, self + 0xcu);
    cap_range(&kc, c->pt, params + 8u, 4u, 0u);
    cap_range(&kc, c->pt, params + 0x30u, 8u, 0u);
    cap_range(&kc, c->pt, params + 0x48u, 4u, 0u);
    cap_range(&kc, c->pt, blend, 0x10u, 0u);
    if (kc.bad) {
        cap_write(c, 3u, call, &kc);
        return;
    }
    table = native_rd32(params + 0x48u);
    cap_ptr(&kc, NATIVE_PTR_MEM, params + 0x48u);
    la = table + native_rd32(blend) * 0x48u;
    lb = table + native_rd32(blend + 4u) * 0x48u;
    cap_range(&kc, c->pt, la + 0x10u, 0xcu, 0u);
    cap_range(&kc, c->pt, lb + 0x10u, 0xcu, 0u);
    if (kc.bad) {
        cap_write(c, 3u, call, &kc);
        return;
    }
    cap_ptr(&kc, NATIVE_PTR_MEM, la + 0x10u);
    if (lb != la) {
        cap_ptr(&kc, NATIVE_PTR_MEM, lb + 0x10u);
    }
    da = native_rd32(la + 0x10u);
    sa = native_rd32(la + 0x18u) & 31u;
    db = native_rd32(lb + 0x10u);
    sb = native_rd32(lb + 0x18u) & 31u;
    for (k = 0u; k < n; ++k) { /* the spans of the rows, as the core walks them */
        uint32_t row = first + k, d = data + 4u * (stride * row), a = da + 2u * (row << sa), b = db + 2u * (row << sb);
        if (k == 0u || d < dlo) dlo = d;
        if (k == 0u || (uint64_t)d + 4ull * width > dhi) dhi = (uint64_t)d + 4ull * width;
        if (k == 0u || a < alo) alo = a;
        if (k == 0u || (uint64_t)a + 2ull * width > ahi) ahi = (uint64_t)a + 2ull * width;
        if (k == 0u || b < blo) blo = b;
        if (k == 0u || (uint64_t)b + 2ull * width > bhi) bhi = (uint64_t)b + 2ull * width;
    }
    cap_range(&kc, c->pt, (uint32_t)dlo, dhi - dlo, 0u);
    cap_range(&kc, c->pt, (uint32_t)alo, ahi - alo, 0u);
    cap_range(&kc, c->pt, (uint32_t)blo, bhi - blo, 0u);
    cap_write(c, 3u, call, &kc);
}

/* 0x11448aa0 at its resume point (frustum_classify.h): the frame [F, F + 0x54), this +0x38 and +0x88; when there
 * are frustums, arg3's +0..4, +0x20..0x28 and +8..8 + 4n, arg5's +0x20..0x28 and +8..8 + 4n when arg5 is not 0, the
 * planes of every frustum (this + 0x780, 0x60 bytes each) and the xorps operand (an image range). Pointers: ESP,
 * EDI (arg3, kept from the entry), the frame's this (F+0x34), arg3 (F+0x48) and arg5 (F+0x50). */
static void cap_11448aa0(lift_ctx *c) {
    uint64_t call = (uint64_t)_InterlockedIncrement64(&cap_calls[4]) - 1u;
    uint32_t F = c->r[LM_ESP], self, n, arg3, arg5;
    cap_case kc;
    if (!cap_wanted(4u, call)) {
        return;
    }
    cap_init(&kc);
    cap_range(&kc, c->pt, F, 0x54u, 0u);
    if (kc.bad) {
        cap_write(c, 4u, call, &kc);
        return;
    }
    cap_ptr(&kc, NATIVE_PTR_REG, LM_ESP);
    cap_ptr(&kc, NATIVE_PTR_REG, LM_EDI);
    cap_ptr(&kc, NATIVE_PTR_MEM, F + 0x34u);
    cap_ptr(&kc, NATIVE_PTR_MEM, F + 0x48u);
    cap_ptr(&kc, NATIVE_PTR_MEM, F + 0x50u);
    self = native_rd32(F + 0x34u);
    arg3 = native_rd32(F + 0x48u);
    arg5 = native_rd32(F + 0x50u);
    cap_range(&kc, c->pt, self + 0x38u, 4u, 0u);
    cap_range(&kc, c->pt, self + 0x88u, 4u, 0u);
    if (kc.bad) {
        cap_write(c, 4u, call, &kc);
        return;
    }
    n = native_rd32(self + 0x88u);
    if (n == 0u || n > NATIVE_FRUSTUM_MAX) {
        kc.bad |= n != 0u; /* more frustums than the core takes: not recorded */
        cap_write(c, 4u, call, &kc);
        return;
    }
    cap_range(&kc, c->pt, arg3, 4u, 0u);
    cap_range(&kc, c->pt, arg3 + 0x20u, 8u, 0u);
    cap_range(&kc, c->pt, arg3 + 8u, 4ull * n, 0u);
    if (arg5 != 0u) {
        cap_range(&kc, c->pt, arg5 + 0x20u, 8u, 0u);
        cap_range(&kc, c->pt, arg5 + 8u, 4ull * n, 0u);
    }
    cap_range(&kc, c->pt, self + 0x780u, 0x60ull * n, 0u);
    cap_range(&kc, c->pt, NATIVE_FRUSTUM_SIGN, 16u, NATIVE_RANGE_IMAGE);
    cap_write(c, 4u, call, &kc);
}

/* 0x1038a6a0 at its entry or a resume point (cell_pairs.h): the frame ([ESP, ESP + 8) at the entry, else [ESP,
 * S + 0x44)), this +0..0xd0, its cells (0x1c bytes each) and each cell's entry slot; then the rest of its walk from
 * where the call is: each entry +0..0x18 and, when it is not its cell, its other object +0..0x80; the bit set and
 * vector [arg, arg + 0x2010) and the vector's data [data, data + 2 * capacity); for this and each other object, the
 * object 0x1038a450 reads (at +0x64 and +0x2c: +0..0x18, and its 256 floats at [+0x14]) and its id's float pair
 * (0x120351f0 + 8 * the u16 at +0x68 / +0x30: FIXED); for an entry of kind 8, its object's first dword and the vtable
 * slot +0x48 it calls (VCALL); 0x11bd17f8..0x11bd1800 and 0x11bd2484..0x11bd248c (FIXED) and the image's constants
 * the code reads (IMAGE). Pointers: ESP, ECX (entry) or EDI and ESI (resume points), the frame's arg, cell and entry,
 * this +0xc8 and +0x64, each cell's +0x18 and its slot, each entry's +8, +0xc (kind 8) and +0x14, each other's +0x2c,
 * each such object's +0x14, a kind-8 object's +0 and the vector's data. A walk of more than CAP_PAIRS_WALK entries is
 * not recorded. */
#define CAP_PAIRS_WALK 4096u

static void cap_pairs_obj(cap_case *k, uint8_t *const *pt, uint32_t at) {
    uint32_t obj = native_rd32(at), tab;
    if (obj == 0u) {
        return;
    }
    cap_ptr(k, NATIVE_PTR_MEM, at);
    cap_range(k, pt, obj, 0x18u, 0u);
    if (k->bad) {
        return;
    }
    tab = native_rd32(obj + 0x14u);
    if (tab != 0u) {
        cap_range(k, pt, tab, 0x400u, 0u);
        cap_ptr(k, NATIVE_PTR_MEM, obj + 0x14u);
    }
}

static void cap_1038a6a0(lift_ctx *c) {
    static const uint32_t image[8][2] = {{0x1173e2b4u, 0x20u}, {NATIVE_PAIRS_ABS, 16u}, {NATIVE_PAIRS_SIGN, 16u},
                                         {0x1176b2e8u, 4u},    {0x1176b35cu, 4u},       {0x117506a0u, 4u},
                                         {0x117506e8u, 4u},    {0x1175076cu, 4u}};
    uint64_t call = (uint64_t)_InterlockedIncrement64(&cap_calls[5]) - 1u;
    uint8_t *const *pt = c->pt;
    uint32_t eip = c->eip, esp = c->r[LM_ESP], S, self, arg, cells = 0u, count, i = 0u, cell = 0u, e = 0u, walked = 0u, vcap, data;
    cap_case *k;
    if (!cap_wanted(5u, call)) {
        return;
    }
    k = malloc(sizeof *k);
    if (k == NULL) {
        _InterlockedIncrement64(&cap_skipped[5]);
        return;
    }
    cap_init(k);
    k->rg = malloc(CAP_PAIRS_RANGES * sizeof *k->rg);
    k->ptr = malloc(CAP_PAIRS_PTRS * sizeof *k->ptr);
    k->rg_cap = CAP_PAIRS_RANGES;
    k->ptr_cap = CAP_PAIRS_PTRS;
    if (k->rg == NULL || k->ptr == NULL) {
        _InterlockedIncrement64(&cap_skipped[5]);
        goto done;
    }
    cap_ptr(k, NATIVE_PTR_REG, LM_ESP);
    if (eip == NATIVE_PAIRS_ENTRY) {
        S = esp - 0x3cu;
        self = c->r[LM_ECX];
        cap_range(k, pt, esp, 8u, 0u);
        cap_ptr(k, NATIVE_PTR_REG, LM_ECX);
        i = 0u;
    } else {
        S = eip == NATIVE_PAIRS_RESUME_PAIR ? esp + 0x28u : esp;
        self = c->r[LM_EDI];
        cap_range(k, pt, esp, (uint64_t)S + 0x44u - esp, 0u);
        cap_range(k, pt, c->r[LM_ESI], 0x80u, 0u);
        cap_ptr(k, NATIVE_PTR_REG, LM_EDI);
        cap_ptr(k, NATIVE_PTR_REG, LM_ESI);
        if (!k->bad) {
            cell = native_rd32(S + 0x30u);
            e = native_rd32(S + 0x34u);
            i = native_rd32(S + 0x1cu) + 1u;
            cap_ptr(k, NATIVE_PTR_MEM, S + 0x30u);
            cap_ptr(k, NATIVE_PTR_MEM, S + 0x34u);
        }
    }
    if (k->bad) {
        cap_write(c, 5u, call, k);
        goto done;
    }
    cap_ptr(k, NATIVE_PTR_MEM, S + 0x40u);
    arg = native_rd32(S + 0x40u);
    cap_range(k, pt, self, 0xd0u, 0u);
    cap_range(k, pt, arg, 0x2010u, 0u);
    if (k->bad) {
        cap_write(c, 5u, call, k);
        goto done;
    }
    vcap = native_rd32(arg + 0x2004u);
    data = native_rd32(arg + 0x200cu);
    if (data != 0u && vcap != 0u) {
        cap_range(k, pt, data, 2ull * vcap, 0u);
        cap_ptr(k, NATIVE_PTR_MEM, arg + 0x200cu);
    }
    cells = native_rd32(self + 0xc8u);
    count = native_rd32(self + 0xccu);
    if (count > 0x10000u) {
        k->bad = 1;
    } else if (count != 0u) {
        cap_range(k, pt, cells, 0x1cull * count, 0u);
        cap_ptr(k, NATIVE_PTR_MEM, self + 0xc8u);
    }
    cap_pairs_obj(k, pt, self + 0x64u);
    cap_range(k, pt, NATIVE_PAIRS_TABLE + 8u * native_pairs_rd16(self + 0x68u), 8u, NATIVE_RANGE_FIXED);
    cap_range(k, pt, 0x11bd17f8u, 8u, NATIVE_RANGE_FIXED);
    cap_range(k, pt, 0x11bd2484u, 8u, NATIVE_RANGE_FIXED);
    for (vcap = 0u; vcap < 8u; ++vcap) {
        cap_range(k, pt, image[vcap][0], image[vcap][1], NATIVE_RANGE_IMAGE);
    }
    while (!k->bad) {
        uint32_t o;
        if (e == 0u) { /* the next cell's list */
            uint32_t slot;
            if (i >= count) {
                break;
            }
            cell = cells + 0x1cu * i;
            ++i;
            slot = native_rd32(cell + 0x18u);
            cap_ptr(k, NATIVE_PTR_MEM, cell + 0x18u);
            cap_range(k, pt, slot, 4u, 0u);
            if (k->bad) {
                break;
            }
            cap_ptr(k, NATIVE_PTR_MEM, slot);
            e = native_rd32(slot);
            continue;
        }
        if (++walked > CAP_PAIRS_WALK) {
            k->bad = 1;
            break;
        }
        cap_range(k, pt, e, 0x18u, 0u);
        if (k->bad) {
            break;
        }
        cap_ptr(k, NATIVE_PTR_MEM, e + 0x14u);
        if (e != cell) {
            o = native_rd32(e + 8u);
            cap_ptr(k, NATIVE_PTR_MEM, e + 8u);
            cap_range(k, pt, o, 0x80u, 0u);
            if (k->bad) {
                break;
            }
            cap_pairs_obj(k, pt, o + 0x2cu);
            cap_range(k, pt, NATIVE_PAIRS_TABLE + 8u * native_pairs_rd16(o + 0x30u), 8u, NATIVE_RANGE_FIXED);
            if (native_rd32(e) == 8u) {
                const uint32_t obj = native_rd32(e + 0xcu);
                cap_ptr(k, NATIVE_PTR_MEM, e + 0xcu);
                cap_range(k, pt, obj, 4u, 0u);
                if (!k->bad) {
                    cap_ptr(k, NATIVE_PTR_MEM, obj);
                    cap_range(k, pt, native_rd32(obj) + 0x48u, 4u, NATIVE_RANGE_VCALL);
                }
            }
        }
        if (k->n > k->rg_cap - 16u) {
            cap_merge(k);
            if (k->n > k->rg_cap - 16u) {
                k->bad = 1;
            }
        }
        e = native_rd32(e + 0x14u);
    }
    cap_write(c, 5u, call, k);
done:
    if (k->rg != k->rg_own) free(k->rg);
    if (k->ptr != k->ptr_own) free(k->ptr);
    free(k);
}

/* 0x100ff8f0 at its entry (string_find.h): the frame [esp0 - 20, esp0 + 12), the two strings' fields [ECX, ECX + 12)
 * and [arg1, arg1 + 12), the string's bytes [hay, hay + hay_len) (the core checks them all) and the needle [needle,
 * needle + len) when the search reads it; a call whose lengths the core declines, or with more than
 * CAP_STR_CASE_BYTES of either, is not recorded. Pointers: ESP, ECX, [esp0 + 4] = arg1, ECX + 8 = the string's bytes,
 * arg1 + 8 = the needle's. Its calls are many (every lookup of a name of the start-up's tables), so the sample is thin
 * and has a budget of its own (CAP_STR_*). */
static void cap_100ff8f0(lift_ctx *c) {
    uint64_t call = (uint64_t)_InterlockedIncrement64(&cap_calls[7]) - 1u;
    uint32_t esp0 = c->r[LM_ESP], ecx = c->r[LM_ECX], arg1, len, hay_len, hay, pos, start, end;
    cap_case k;
    if (!cap_wanted(7u, call)) {
        return;
    }
    cap_init(&k);
    cap_range(&k, c->pt, esp0 - 20u, 32u, 0u);
    cap_range(&k, c->pt, ecx, 12u, 0u);
    if (k.bad) {
        cap_write(c, 7u, call, &k);
        return;
    }
    arg1 = native_rd32(esp0 + 4u);
    cap_range(&k, c->pt, arg1, 12u, 0u);
    if (k.bad) {
        cap_write(c, 7u, call, &k);
        return;
    }
    len = native_rd32(arg1);
    hay_len = native_rd32(ecx);
    hay = native_rd32(ecx + 8u);
    pos = native_rd32(esp0 + 8u);
    if (hay_len >= 0x80000000u || len >= 0x80000000u || hay_len > CAP_STR_CASE_BYTES || len > CAP_STR_CASE_BYTES) {
        k.bad = 1;
        cap_write(c, 7u, call, &k);
        return;
    }
    start = hay + (pos < hay_len ? pos : hay_len);
    end = hay + hay_len;
    cap_range(&k, c->pt, hay, hay_len, 0u);
    if (end - start >= len) {
        cap_range(&k, c->pt, native_rd32(arg1 + 8u), len, 0u);
    }
    cap_ptr(&k, NATIVE_PTR_REG, LM_ESP);
    cap_ptr(&k, NATIVE_PTR_REG, LM_ECX);
    cap_ptr(&k, NATIVE_PTR_MEM, esp0 + 4u);
    cap_ptr(&k, NATIVE_PTR_MEM, ecx + 8u);
    cap_ptr(&k, NATIVE_PTR_MEM, arg1 + 8u);
    cap_write(c, 7u, call, &k);
}

/* 0x100f28a0 at its entry (string_equals.h): the frame [esp0 - 4, esp0 + 12), the two strings' fields [a, a + 12) and
 * [b, b + 12), and, when their lengths are equal, their bytes [pa, pa + len) and [pb, pb + len); a call whose length
 * the core declines, or with more than CAP_STR_CASE_BYTES, is not recorded. Pointers: ESP, [esp0 + 4] = a,
 * [esp0 + 8] = b, and a + 8, b + 8 when their bytes are recorded. Sampled as 0x100ff8f0 is (CAP_STR_*). */
static void cap_100f28a0(lift_ctx *c) {
    uint64_t call = (uint64_t)_InterlockedIncrement64(&cap_calls[8]) - 1u;
    uint32_t esp0 = c->r[LM_ESP], a, b, len;
    cap_case k;
    if (!cap_wanted(8u, call)) {
        return;
    }
    cap_init(&k);
    cap_range(&k, c->pt, esp0 - 4u, 16u, 0u);
    if (k.bad) {
        cap_write(c, 8u, call, &k);
        return;
    }
    a = native_rd32(esp0 + 4u);
    b = native_rd32(esp0 + 8u);
    cap_range(&k, c->pt, a, 12u, 0u);
    cap_range(&k, c->pt, b, 12u, 0u);
    if (k.bad) {
        cap_write(c, 8u, call, &k);
        return;
    }
    len = native_rd32(a);
    if (len == native_rd32(b) && len != 0u) {
        if (len > CAP_STR_CASE_BYTES) {
            k.bad = 1;
            cap_write(c, 8u, call, &k);
            return;
        }
        cap_range(&k, c->pt, native_rd32(a + 8u), len, 0u);
        cap_range(&k, c->pt, native_rd32(b + 8u), len, 0u);
        cap_ptr(&k, NATIVE_PTR_MEM, a + 8u);
        cap_ptr(&k, NATIVE_PTR_MEM, b + 8u);
    }
    cap_ptr(&k, NATIVE_PTR_REG, LM_ESP);
    cap_ptr(&k, NATIVE_PTR_MEM, esp0 + 4u);
    cap_ptr(&k, NATIVE_PTR_MEM, esp0 + 8u);
    cap_write(c, 8u, call, &k);
}

/* ---- x87 -------------------------------------------------------------------------------------------------
 * The host x87 unit holds the guest's x87 state (as for the lifted code's own x87 thunks). */
LIFT_THUNK(native_x87_fld_m32) = {0xd9, 0x01, 0xc3};   /* fld dword [rcx] */
LIFT_THUNK(native_x87_fadd_st0) = {0xdc, 0xc0, 0xc3};  /* fadd st0, st0 */
LIFT_THUNK(native_x87_fadd_m32) = {0xd8, 0x01, 0xc3};  /* fadd dword [rcx] */
LIFT_THUNK(native_x87_fistp_m32) = {0xdb, 0x19, 0xc3}; /* fistp dword [rcx] */
LIFT_THUNK(native_x87_fnstenv) = {0xd9, 0x31, 0xd9, 0x29, 0xc3}; /* fnstenv [rcx]; fldcw [rcx]: the CW fnstenv masked */
LIFT_THUNK(native_x87_fpatan) = {0xd9, 0xf3, 0xc3};   /* fpatan */
LIFT_THUNK(native_x87_fstp_m32) = {0xd9, 0x19, 0xc3}; /* fstp dword [rcx] */

static int32_t native_x87_round2(const uint32_t *v, const uint32_t *m) {
    int32_t r;
    LIFT_TX(native_x87_fld_m32)((void *)v);
    LIFT_TX(native_x87_fadd_st0)(NULL);
    LIFT_TX(native_x87_fadd_m32)((void *)m);
    LIFT_TX(native_x87_fistp_m32)(&r);
    return r;
}

/* MXCSR (sticky flags aside) is 0x1f80 and the x87 control word masks every exception: then no SSE or x87
 * instruction traps and SSE rounds to nearest with no flush-to-zero, the environment the native code assumes.
 * The x87 rounding itself runs the guest's instructions under the guest's precision and rounding control.
 * ST7, where the first fld (1018cebf) pushes, is empty: else that fld overflows and frees the register, and a
 * later return 0 would have the lifted body start from a different x87 stack than the original's. */
static int native_fp_default(void) {
    uint32_t env[7]; /* control, status, tag word, ... */
    LIFT_TX(native_x87_fnstenv)(env);
    return (_mm_getcsr() & ~0x3fu) == 0x1f80u && (env[0] & 0x3fu) == 0x3fu &&
           ((env[2] >> (2u * (((env[1] >> 11) + 7u) & 7u))) & 3u) == 3u;
}

/* ---- 0x1156a650: DXT1 strip (dxt1_strip.h) ------------------------------------------------------------ */
void live_native_1156a650(lift_ctx *c) {
    native_dxt1_plan p;
    uint8_t row3[16];
    uint32_t esp0 = c->r[LM_ESP], ctx = c->r[LM_ECX], range, ret;
    if (cap_file != INVALID_HANDLE_VALUE && c->eip == 0x1156a650u) {
        cap_1156a650(c);
    }
    if (c->eip != 0x1156a650u || !native_on_k(0u)) {
        atomic_1156a650(c);
    }
    if (!native_mapped(c->pt, esp0 - 0xa8u, 0xb0u)) {
        native_count(1u);
        atomic_1156a650(c);
    }
    range = native_rd32(esp0 + 4u);
    if (!native_mapped(c->pt, ctx, 0x14u) || !native_mapped(c->pt, range, 8u) ||
        !native_dxt1_plan_make(ctx, range, &p) || !native_dxt1_check(c->pt, &p, ctx, range, esp0)) {
        native_count(1u);
        atomic_1156a650(c);
    }
    native_count(0u);
    if (native_dxt1_run(&p, row3)) {
        memcpy(c->xmm[0], row3, 16u); /* 1156a6e5 movups xmm0, the last block's fourth row */
    }
    c->r[LM_EAX] = range;   /* 1156ac84 */
    c->r[LM_EDX] = p.width; /* the last width read (1156a65d / ac66) */
    /* ECX: the context, reloaded at 1156ac58 */
    (void)lift_add32(c, esp0 - 0x98u, 0x98u); /* 1156ac9f add esp, 0x98: the flags at ret */
    ret = lift_r32(c, esp0);
    c->r[LM_ESP] = esp0 + 8u; /* 1156aca5 ret 4 */
    c->eip = ret;
    lift_leave(c);
}

/* ---- 0x1018ce70: grid cells in a circle (grid_cells.h) ----------------------------------------------- */
void live_native_1018ce70(lift_ctx *c) {
    native_cells_out o;
    uint32_t esp0 = c->r[LM_ESP], ret, i;
    if (cap_file != INVALID_HANDLE_VALUE && c->eip == 0x1018ce70u) {
        cap_1018ce70(c);
    }
    if (c->eip != 0x1018ce70u || !native_on_k(1u)) {
        atomic_1018ce70(c); /* also every return into the function from the allocator or free */
    }
    if (!native_fp_default() || !native_cells(c->pt, c->r[LM_ECX], esp0, &o)) {
        native_count(3u);
        atomic_1018ce70(c);
    }
    native_count(2u);
    c->r[LM_EAX] = o.eax;
    c->r[LM_ECX] = o.ecx;
    c->r[LM_EDX] = o.edx;
    (void)lift_sub32(c, o.cmp_a, o.cmp_b); /* 1018cfa1 / d188 cmp: the flags at ret */
    for (i = 0u; i < 7u; ++i) {
        if ((o.xmm_mask >> i) & 1u) {
            memcpy(c->xmm[i], o.xmm[i], 16u);
        }
    }
    ret = lift_r32(c, esp0);
    c->r[LM_ESP] = esp0 + 0x10u; /* 1018d198 ret 0xc */
    c->eip = ret;
    lift_leave(c);
}

/* ---- 0x1156d710: the read-back texels' grid counts (tile_feedback.h) ------------------------------------
 * The stand-in runs only at the function's four resume points; everywhere else, the entry included (it maps the
 * texture through 0x1156df00), it hands over to the lifted function at the same address. From a resume point it
 * runs the loop and hands over at DONE, PUSH or COUNT with the state the original has there. What the runs did,
 * for live.exe's report: [0] ended at DONE, [1] at PUSH with the array full (0x100eaf40 grows it), [2] at PUSH for
 * a slot the checks refused, [3] at COUNT; [4] texels read, [5] pushes made here. */
static volatile __int64 tiles_stats[6];

void live_native_tiles_stats(uint64_t out[6]) {
    unsigned k;
    for (k = 0u; k < 6u; ++k) {
        out[k] = (uint64_t)tiles_stats[k];
    }
}

void live_native_1156d710(lift_ctx *c) {
    native_tiles_out o;
    uint32_t i;
    int at = native_tiles_entry(c->eip);
    if (at >= 0 && cap_file != INVALID_HANDLE_VALUE) {
        cap_1156d710(c);
    }
    if (at < 0 || !native_on_k(2u)) {
        atomic_1156d710(c);
    }
    if (!native_tiles_run(c->pt, c->eip, c->r, &o)) {
        native_count(5u);
        atomic_1156d710(c);
    }
    native_count(4u);
    if (o.eip == NATIVE_TILES_DONE_A || o.eip == NATIVE_TILES_DONE_B) {
        i = 0u;
    } else if (o.eip == NATIVE_TILES_PUSH_A || o.eip == NATIVE_TILES_PUSH_B) {
        i = native_rd32(c->r[LM_ESI] + 0xcu) >= native_rd32(c->r[LM_ESI] + 8u) ? 1u : 2u;
    } else {
        i = 3u;
    }
    _InterlockedIncrement64(&tiles_stats[i]);
    _InterlockedExchangeAdd64(&tiles_stats[4], (__int64)o.texels);
    _InterlockedExchangeAdd64(&tiles_stats[5], (__int64)o.pushes);
    for (i = 0u; i < 8u; ++i) {
        c->r[i] = o.r[i]; /* ESP and ESI are unchanged */
    }
    if (o.fl_add) {
        (void)lift_add32(c, o.fl_a, o.fl_b); /* 0x1156d7d3 add edi, edx */
    } else {
        (void)lift_sub32(c, o.fl_a, o.fl_b); /* 0x1156d816 sub edx, 1 / 0x1156d7e7 cmp eax, 1 */
    }
    c->eip = o.eip;
    atomic_1156d710(c);
}

/* ---- 0x11357e10: rows of two layers blended into packed u16 pairs (layer_blend.h) ---------------------------
 * The stand-in runs only at the resume point after 0x101150a0 (the CRT's _controlfp_s, which the lifted function
 * calls from its entry); there it runs every row to the `ret 4`. Everywhere else, the entry included, and when the
 * core declines, it hands over to the lifted function at the same address. [0] rows walked, [1] elements made. */
static volatile __int64 blend_stats[2];

void live_native_blend_stats(uint64_t out[2]) {
    out[0] = (uint64_t)blend_stats[0];
    out[1] = (uint64_t)blend_stats[1];
}

void live_native_11357e10(lift_ctx *c) {
    native_blend_out o;
    uint32_t i;
    if (c->eip == NATIVE_BLEND_RESUME && cap_file != INVALID_HANDLE_VALUE) {
        cap_11357e10(c);
    }
    if (c->eip != NATIVE_BLEND_RESUME || !native_on_k(3u)) {
        atomic_11357e10(c);
    }
    if (!native_blend_run(c->pt, c->r, &o)) {
        native_count(7u);
        atomic_11357e10(c);
    }
    native_count(6u);
    _InterlockedExchangeAdd64(&blend_stats[0], (__int64)o.rows);
    _InterlockedExchangeAdd64(&blend_stats[1], (__int64)o.elements);
    for (i = 0u; i < 8u; ++i) {
        c->r[i] = o.r[i];
    }
    if (o.xmm_set) {
        for (i = 0u; i < 5u; ++i) {
            memset(c->xmm[i], 0, 16u);
            memcpy(c->xmm[i], &o.xmm[i], 4u);
        }
    }
    (void)lift_add32(c, o.fl_a, 0x1cu); /* 0x11357faa add esp, 0x1c: the flags at ret */
    c->eip = o.eip;                     /* 0x11357fad ret 4 */
    lift_leave(c);
}

/* ---- 0x11448aa0: a swept sphere classified against each frustum's six planes (frustum_classify.h) -----------
 * The stand-in runs only at the resume point after the virtual call 0x11448b5e (whose callee the lifted function
 * reaches through the dispatcher); there it runs every frustum to the `ret 0x14`. Everywhere else, the entry
 * included, and when the core declines, it hands over to the lifted function at the same address. [0] frustums
 * walked, [1] of them tested against planes, [2] planes tested. */
static volatile __int64 frustum_stats[3];

void live_native_frustum_stats(uint64_t out[3]) {
    out[0] = (uint64_t)frustum_stats[0];
    out[1] = (uint64_t)frustum_stats[1];
    out[2] = (uint64_t)frustum_stats[2];
}

void live_native_11448aa0(lift_ctx *c) {
    native_frustum_out o;
    uint32_t i;
    if (c->eip == NATIVE_FRUSTUM_RESUME && cap_file != INVALID_HANDLE_VALUE) {
        cap_11448aa0(c);
    }
    if (c->eip != NATIVE_FRUSTUM_RESUME || !native_on_k(4u)) {
        atomic_11448aa0(c);
    }
    if (!native_frustum_run(c->pt, c->r, &o)) {
        native_count(9u);
        atomic_11448aa0(c);
    }
    native_count(8u);
    _InterlockedExchangeAdd64(&frustum_stats[0], (__int64)o.frustums);
    _InterlockedExchangeAdd64(&frustum_stats[1], (__int64)o.tested);
    _InterlockedExchangeAdd64(&frustum_stats[2], (__int64)o.planes);
    for (i = 0u; i < 8u; ++i) {
        c->r[i] = o.r[i];
        if (o.xmm_set & (1u << i)) {
            memcpy(c->xmm[i], o.xmm[i], 16u);
        }
    }
    (void)lift_add32(c, o.fl_a, 0x34u); /* 0x11448d20 add esp, 0x34: the flags at ret */
    c->eip = o.eip;                     /* 0x11448d23 ret 0x14 */
    lift_leave(c);
}

/* ---- 0x1038a6a0: an object's grid cells walked, each other object met once (cell_pairs.h) ----------------------
 * The stand-in runs from the entry and from the returns of the function's three calls (0x1038a784, 0x1038a91b,
 * 0x1038ad8a); everywhere else, and when the core declines, it hands over to the lifted function at the same address.
 * The core hands the function back at its calls (0x101a2d50 with no room, 0x1038a450, the virtual call of a kind-8
 * entry) and before a read of an unmapped byte, with the state the original has there. [0] ran to the `ret 4`, handed
 * back [1] at the call of 0x1038a450, [2] at an append with no room, [3] at a kind-8 entry, [4] elsewhere; [5] entries
 * walked, [6] ids appended here, [7] runs from the return of 0x1038a450. */
static volatile __int64 pairs_stats[8];

void live_native_pairs_stats(uint64_t out[8]) {
    unsigned k;
    for (k = 0u; k < 8u; ++k) {
        out[k] = (uint64_t)pairs_stats[k];
    }
}

void live_native_1038a6a0(lift_ctx *c) {
    native_pairs_out o;
    const uint32_t eip = c->eip;
    uint32_t i;
    const int start = eip == NATIVE_PAIRS_ENTRY || eip == NATIVE_PAIRS_RESUME_PUSH || eip == NATIVE_PAIRS_RESUME_PAIR ||
                      eip == NATIVE_PAIRS_RESUME_KIND8;
    if (start && cap_file != INVALID_HANDLE_VALUE) {
        cap_1038a6a0(c);
    }
    if (!start || !native_on_k(5u)) {
        atomic_1038a6a0(c);
    }
    if (!native_pairs_run(c->pt, eip, c->r, (const uint8_t(*)[16])c->xmm, &o)) {
        native_count(11u);
        atomic_1038a6a0(c);
    }
    native_count(10u);
    i = o.done                                ? 0u
        : o.eip == NATIVE_PAIRS_AT_PAIR       ? 1u
        : o.eip == NATIVE_PAIRS_AT_PUSH       ? 2u
        : o.eip == NATIVE_PAIRS_AT_KIND8      ? 3u
                                              : 4u;
    _InterlockedIncrement64(&pairs_stats[i]);
    _InterlockedExchangeAdd64(&pairs_stats[5], (__int64)o.entries);
    _InterlockedExchangeAdd64(&pairs_stats[6], (__int64)o.appended);
    _InterlockedExchangeAdd64(&pairs_stats[7], (__int64)o.pairs);
    for (i = 0u; i < 8u; ++i) {
        c->r[i] = o.r[i];
    }
    memcpy(c->xmm, o.xmm, sizeof o.xmm);
    switch (o.fl_kind) {
    case NATIVE_PAIRS_FL_ADD:
        (void)lift_add32(c, o.fl_a, o.fl_b); /* 0x1038adbc add esp, 0x34: the flags at ret */
        break;
    case NATIVE_PAIRS_FL_SUB:
        (void)lift_sub32(c, o.fl_a, o.fl_b); /* cmp */
        break;
    case NATIVE_PAIRS_FL_LOGIC:
        (void)lift_logic32(c, o.fl_a); /* test eax, eax */
        break;
    case NATIVE_PAIRS_FL_BTS:
        (void)lift_logic32(c, o.fl_a); /* 0x1038a75c and edx, 0x1f */
        lift_bt_flags(c, 0u);          /* 0x1038a762 bts ecx, edx: the bit was clear */
        break;
    default: /* comiss: bits 15..8 SF:ZF:0:AF:0:PF:1:CF, bit 0 OF */
        c->cf = (uint8_t)((o.fl_a >> 8) & 1u);
        c->pf = (uint8_t)((o.fl_a >> 10) & 1u);
        c->af = (uint8_t)((o.fl_a >> 12) & 1u);
        c->zf = (uint8_t)((o.fl_a >> 14) & 1u);
        c->sf = (uint8_t)((o.fl_a >> 15) & 1u);
        c->of = (uint8_t)(o.fl_a & 1u);
        break;
    }
    c->eip = o.eip;
    if (o.done) {
        lift_leave(c); /* 0x1038adbf ret 4 */
    }
    if (o.called) { /* as lift_leave keeps it at the original's last call of 0x101a2d50, for a fault of the rest */
        ((_JUMP_BUFFER *)c->jb)->MxCsr = o.mx_call;
    }
    atomic_1038a6a0(c);
}

/* ---- 0x103c0230: a terrain grid sampled bilinearly at a point (terrain_sample.h) ---------------------------------
 * Capture: the frame [E - 0x1c, E + 8), the point, the grid +0..0x28, the image's 1.0f and {0.0, 2^32} (IMAGE) and the
 * four cells the call reads. The cells come from the call's own roundings: the core runs on the call's state between
 * an fxsave and an fxrstor of the x87 unit, the MXCSR and the host XMM registers, so nothing guest-visible changes; a
 * call whose FP state the stand-in declines, or whose cells the core does not reach, is not recorded. Pointers: ESP,
 * ECX (the grid), the argument (the point) and the grid's +0 (the cells). */
static void cap_103c0230(lift_ctx *c) {
    uint64_t call = (uint64_t)_InterlockedIncrement64(&cap_calls[6]) - 1u;
    uint32_t esp0 = c->r[LM_ESP], grid = c->r[LM_ECX], k;
    __declspec(align(16)) uint8_t fx[512];
    native_bilin_out o;
    cap_case kc;
    int ok;
    if (!cap_wanted(6u, call)) {
        return;
    }
    cap_init(&kc);
    cap_range(&kc, c->pt, esp0 - NATIVE_BILIN_BELOW, NATIVE_BILIN_FRAME, 0u);
    if (kc.bad) {
        cap_write(c, 6u, call, &kc);
        return;
    }
    cap_range(&kc, c->pt, native_rd32(esp0 + 4u), 8u, 0u);
    cap_range(&kc, c->pt, grid, 0x28u, 0u);
    cap_range(&kc, c->pt, NATIVE_BILIN_ONE, 4u, NATIVE_RANGE_IMAGE);
    cap_range(&kc, c->pt, NATIVE_BILIN_U2D, 16u, NATIVE_RANGE_IMAGE);
    if (kc.bad || !native_fp_default()) {
        kc.bad = 1;
        cap_write(c, 6u, call, &kc);
        return;
    }
    cap_ptr(&kc, NATIVE_PTR_REG, LM_ESP);
    cap_ptr(&kc, NATIVE_PTR_REG, LM_ECX);
    cap_ptr(&kc, NATIVE_PTR_MEM, esp0 + 4u);
    cap_ptr(&kc, NATIVE_PTR_MEM, grid);
    _fxsave64(fx);
    ok = native_bilin(c->pt, grid, esp0, &o);
    _fxrstor64(fx);
    if (!ok) {
        kc.bad = 1;
        cap_write(c, 6u, call, &kc);
        return;
    }
    for (k = 0u; k < 4u; ++k) {
        cap_range(&kc, c->pt, o.cell[k], 4u, 0u);
    }
    cap_write(c, 6u, call, &kc);
}

/* The stand-in runs from the entry to the `ret 4` and returns (live_ops.NATIVE_RETURNS), as does atomic_103c0230, to
 * which it hands every call while it is off, a call entered elsewhere, and a state the core declines. */
void live_native_103c0230(lift_ctx *c) {
    native_bilin_out o;
    uint32_t esp0 = c->r[LM_ESP], i;
    if (cap_file != INVALID_HANDLE_VALUE && c->eip == NATIVE_BILIN_ENTRY) {
        cap_103c0230(c);
    }
    if (c->eip != NATIVE_BILIN_ENTRY || !native_on_k(6u)) {
        atomic_103c0230(c);
        return;
    }
    if (!native_fp_default() || !native_bilin(c->pt, c->r[LM_ECX], esp0, &o)) {
        native_count(13u);
        atomic_103c0230(c);
        return;
    }
    native_count(12u);
    c->r[LM_EAX] = o.eax;
    c->r[LM_ECX] = o.ecx;
    c->r[LM_EDX] = o.edx;
    for (i = 0u; i < 6u; ++i) {
        memcpy(c->xmm[i], o.xmm[i], 16u);
    }
    LIFT_TX(native_x87_fld_m32)(&o.result); /* 0x103c03ba fld dword [esp+0x10] */
    (void)lift_add32(c, esp0 - 0xcu, 0xcu); /* 0x103c03be add esp, 0xc: the flags at ret */
    c->eip = lift_r32(c, esp0);             /* 0x103c03c1 ret 4 */
    c->r[LM_ESP] = esp0 + 8u;
}

/* ---- 0x100ff8f0: the first place a counted byte string holds another (string_find.h) ----------------------------
 * The stand-in runs the whole function from its entry; anywhere else (no call leaves it, so only a resumed fault or
 * stop would enter it there), while the stand-ins are off and when the core declines, the lifted function runs. It
 * returns instead of leaving through lift_leave, and so does that lifted form (live_ops.NATIVE_RETURNS): live.exe
 * links calls to it (link_init). */
void live_native_100ff8f0(lift_ctx *c) {
    native_find_out o;
    const uint32_t esp0 = c->r[LM_ESP];
    if (c->eip == NATIVE_FIND_ENTRY && cap_file != INVALID_HANDLE_VALUE) {
        cap_100ff8f0(c);
    }
    if (c->eip != NATIVE_FIND_ENTRY || !native_on_k(7u)) {
        atomic_100ff8f0(c);
        return;
    }
    if (!native_find_run(c->pt, c->r[LM_ECX], esp0, &o)) {
        native_count(15u);
        atomic_100ff8f0(c);
        return;
    }
    native_count(14u);
    c->r[LM_EAX] = o.eax;               /* 0x100ffa01 cmove eax, edx */
    c->r[LM_ECX] = o.ecx;
    c->r[LM_EDX] = 0xffffffffu;         /* 0x100ff9f6 or edx, -1 */
    (void)lift_add32(c, esp0 - 8u, 8u); /* 0x100ffa05 add esp, 8: the flags at the ret */
    c->eip = native_rd32(esp0);         /* 0x100ffa08 ret 8: the stack was found mapped */
    c->r[LM_ESP] = esp0 + 12u;
}

/* ---- 0x100f28a0: whether two counted byte strings hold the same bytes (string_equals.h) ------------------------
 * As 0x100ff8f0: the whole function from its entry, else the lifted function; both return. */
void live_native_100f28a0(lift_ctx *c) {
    native_eq_out o;
    const uint32_t esp0 = c->r[LM_ESP];
    if (c->eip == NATIVE_EQ_ENTRY && cap_file != INVALID_HANDLE_VALUE) {
        cap_100f28a0(c);
    }
    if (c->eip != NATIVE_EQ_ENTRY || !native_on_k(8u)) {
        atomic_100f28a0(c);
        return;
    }
    if (!native_eq_run(c->pt, esp0, &o)) {
        native_count(17u);
        atomic_100f28a0(c);
        return;
    }
    native_count(16u);
    c->r[LM_EAX] = o.eax;
    c->r[LM_ECX] = o.ecx;
    c->r[LM_EDX] = o.edx;
    if (o.equal) {
        (void)lift_sub32(c, o.eax, o.eax); /* 0x100f28b8 / 0x100f28c9 cmp eax, esi: equal */
    } else {
        (void)lift_logic8(c, 0u); /* 0x100f28ae / 0x100f28d1 xor al, al */
    }
    c->eip = native_rd32(esp0); /* 0x100f28b0 / 0x100f28d0 / 0x100f28d4 ret: the stack was found mapped */
    c->r[LM_ESP] = esp0 + 4u;
}

/* ---- 0x10d99350: whether a land unit has an attribute bit set (unit_attribute.h) ----------------------------------
 * Capture at the entry: the frame [esp0 - 4, esp0 + 8) at the early return (attr_id >= 0x22, signed), else the frame
 * [esp0 - 12, esp0 + 8), the qword at ECX + (attr_id >> 6) * 8 + 0xe8 and, when that one has not the bit, the qword after
 * it. Pointers: ESP, and ECX (the unit) when the qwords are recorded. */
static void cap_10d99350(lift_ctx *c) {
    uint64_t call = (uint64_t)_InterlockedIncrement64(&cap_calls[9]) - 1u;
    uint32_t esp0 = c->r[LM_ESP], self = c->r[LM_ECX], attr_id, bit, base;
    cap_case kc;
    if (!cap_wanted(9u, call)) {
        return;
    }
    cap_init(&kc);
    cap_range(&kc, c->pt, esp0 - 4u, 12u, 0u);
    if (kc.bad) {
        cap_write(c, 9u, call, &kc);
        return;
    }
    cap_ptr(&kc, NATIVE_PTR_REG, LM_ESP);
    attr_id = native_rd32(esp0 + 4u);
    if ((int32_t)attr_id < 0x22) {
        bit = attr_id & 63u;
        base = (uint32_t)(self + ((attr_id >> 6) << 3) + 0xe8u);
        cap_range(&kc, c->pt, esp0 - 12u, 20u, 0u);
        cap_range(&kc, c->pt, base, 8u, 0u);
        if (!kc.bad && ((native_rd32(base + 4u * (bit >> 5)) >> (bit & 31u)) & 1u) == 0u) {
            cap_range(&kc, c->pt, base + 8u, 8u, 0u);
        }
        cap_ptr(&kc, NATIVE_PTR_REG, LM_ECX);
    }
    cap_write(c, 9u, call, &kc);
}

/* The stand-in runs the whole function from its entry and returns (live_ops.NATIVE_RETURNS), as atomic_10d99350 does,
 * to which it hands every call while it is off, a call entered elsewhere, and a state the core declines. */
void live_native_10d99350(lift_ctx *c) {
    native_attr_out o;
    const uint32_t esp0 = c->r[LM_ESP];
    if (c->eip == NATIVE_ATTR_ENTRY && cap_file != INVALID_HANDLE_VALUE) {
        cap_10d99350(c);
    }
    if (c->eip != NATIVE_ATTR_ENTRY || !native_on_k(9u)) {
        atomic_10d99350(c);
        return;
    }
    if (!native_attr_run(c->pt, c->r[LM_ECX], c->r[LM_EAX], esp0, &o)) {
        native_count(19u);
        atomic_10d99350(c);
        return;
    }
    native_count(18u);
    c->r[LM_EAX] = o.eax;
    c->r[LM_ECX] = o.ecx;
    c->r[LM_EDX] = o.edx;
    (void)lift_logic32(c, o.fl_val); /* 0x10d9938d / 0x10d993a3 or ecx, eax; 0x10d993a9 / 0x10d993b7 xor al, al */
    c->eip = native_rd32(esp0);      /* 0x10d993ac / 0x10d993b4 / 0x10d993ba ret 4: the stack was found mapped */
    c->r[LM_ESP] = esp0 + 8u;
}

/* ---- 0x10d9a080: the first row of a table's pointer array with two fields equal to the keys (db_find_row.h) -------
 * Capture at the entry: the frame [esp0 - 8, esp0 + 12), [ECX + 0x10, ECX + 0x18), the array [arr, arr + count * 4) and
 * the fields of the rows the search reads (+0xc, and +4 when +0xc is key_c) up to the match; a call whose count the
 * core declines (0x40000000 or more with a non-empty array) is not recorded. Pointers: ESP, ECX, ECX + 0x14 (the array)
 * and each element read (a row). */
static void cap_10d9a080(lift_ctx *c) {
    uint64_t call = (uint64_t)_InterlockedIncrement64(&cap_calls[10]) - 1u;
    uint32_t esp0 = c->r[LM_ESP], self = c->r[LM_ECX], arr, count, key_c, key_4, i;
    cap_case *kc;
    if (!cap_wanted(10u, call)) {
        return;
    }
    kc = malloc(sizeof *kc);
    if (kc == NULL) {
        _InterlockedIncrement64(&cap_skipped[10]);
        return;
    }
    cap_init(kc);
    kc->rg = malloc(CAP_PAIRS_RANGES * sizeof *kc->rg);
    kc->ptr = malloc(CAP_PAIRS_PTRS * sizeof *kc->ptr);
    kc->rg_cap = CAP_PAIRS_RANGES;
    kc->ptr_cap = CAP_PAIRS_PTRS;
    if (kc->rg == NULL || kc->ptr == NULL) {
        _InterlockedIncrement64(&cap_skipped[10]);
        goto done;
    }
    cap_range(kc, c->pt, esp0 - 8u, 20u, 0u);
    cap_range(kc, c->pt, (uint32_t)(self + 0x10u), 8u, 0u);
    if (kc->bad) {
        cap_write(c, 10u, call, kc);
        goto done;
    }
    cap_ptr(kc, NATIVE_PTR_REG, LM_ESP);
    cap_ptr(kc, NATIVE_PTR_REG, LM_ECX);
    arr = native_rd32((uint32_t)(self + 0x14u));
    count = native_rd32((uint32_t)(self + 0x10u));
    if (arr != (uint32_t)(arr + (count << 2))) {
        if (count >= 0x40000000u) {
            kc->bad = 1;
            cap_write(c, 10u, call, kc);
            goto done;
        }
        cap_range(kc, c->pt, arr, (uint64_t)count * 4u, 0u);
        cap_ptr(kc, NATIVE_PTR_MEM, (uint32_t)(self + 0x14u));
        key_c = native_rd32(esp0 + 4u);
        key_4 = native_rd32(esp0 + 8u);
        for (i = 0u; i < count && !kc->bad; ++i) {
            uint32_t elem = arr + i * 4u, row = native_rd32(elem);
            cap_ptr(kc, NATIVE_PTR_MEM, elem);
            cap_range(kc, c->pt, (uint32_t)(row + 0xcu), 4u, 0u);
            if (kc->bad) {
                break;
            }
            if (native_rd32((uint32_t)(row + 0xcu)) == key_c) {
                cap_range(kc, c->pt, (uint32_t)(row + 4u), 4u, 0u);
                if (!kc->bad && native_rd32((uint32_t)(row + 4u)) == key_4) {
                    break;
                }
            }
            if (kc->n > kc->rg_cap - 8u) {
                cap_merge(kc);
                if (kc->n > kc->rg_cap - 8u) {
                    kc->bad = 1;
                }
            }
        }
    }
    cap_write(c, 10u, call, kc);
done:
    if (kc->rg != kc->rg_own) free(kc->rg);
    if (kc->ptr != kc->ptr_own) free(kc->ptr);
    free(kc);
}

/* As 0x10d99350: the whole function from its entry, else the lifted function; both return. */
void live_native_10d9a080(lift_ctx *c) {
    native_dbfind_out o;
    const uint32_t esp0 = c->r[LM_ESP];
    if (c->eip == NATIVE_DBFIND_ENTRY && cap_file != INVALID_HANDLE_VALUE) {
        cap_10d9a080(c);
    }
    if (c->eip != NATIVE_DBFIND_ENTRY || !native_on_k(10u)) {
        atomic_10d9a080(c);
        return;
    }
    if (!native_dbfind_run(c->pt, c->r[LM_ECX], esp0, &o)) {
        native_count(21u);
        atomic_10d9a080(c);
        return;
    }
    native_count(20u);
    c->r[LM_EAX] = o.eax;
    c->r[LM_ECX] = o.ecx;
    c->r[LM_EDX] = o.edx;
    (void)lift_logic32(c, 0u); /* 0x10d9a0ab xor eax, eax, or the equal cmp at 0x10d9a09e: the same flags */
    c->eip = native_rd32(esp0); /* 0x10d9a0ae / 0x10d9a0b5 ret 8: the stack was found mapped */
    c->r[LM_ESP] = esp0 + 12u;
}

/* ---- 0x11450ea0: a matrix product, its determinants and inverses, stored to shader constants (matrix_inverses.h) ---
 * Records at the resume point: the frame [E - 4, E + 0x190), arg2's slot [ebp+0xc], each constant's [c+0x14] (c = arg2
 * + 0x274 and + 0x2d8) and, when that is not 0, [c+0xc..c+0x14), [c+0x60], the rows [[c+0x60], +0x40) and
 * [[c+0xc]+0x24], and the image's constants the region reads (IMAGE). Pointers: ESP, EBP, [ebp+0xc] (arg2) and, for a
 * constant whose [c+0x14] is not 0, [c+0xc] and [c+0x60]. */
static void cap_11450ea0(lift_ctx *c) {
    static const uint32_t consts[6][2] = {{NATIVE_MINV_SIGN, 4u}, {NATIVE_MINV_ABS, 16u}, {NATIVE_MINV_THR, 4u},
                                          {NATIVE_MINV_EPS, 4u},  {NATIVE_MINV_ONE, 4u},  {NATIVE_MINV_MONE, 4u}};
    uint64_t call = (uint64_t)_InterlockedIncrement64(&cap_calls[11]) - 1u;
    const uint32_t E = c->r[LM_ESP], ebp = c->r[LM_EBP];
    uint32_t arg2, i, s;
    cap_case k;
    if (!cap_wanted(11u, call)) {
        return;
    }
    cap_init(&k);
    cap_range(&k, c->pt, E - NATIVE_MINV_LO, NATIVE_MINV_LO + NATIVE_MINV_HI, 0u);
    cap_range(&k, c->pt, ebp + 0xcu, 4u, 0u);
    if (k.bad) {
        cap_write(c, 11u, call, &k);
        return;
    }
    cap_ptr(&k, NATIVE_PTR_REG, LM_ESP);
    cap_ptr(&k, NATIVE_PTR_REG, LM_EBP);
    cap_ptr(&k, NATIVE_PTR_MEM, ebp + 0xcu);
    arg2 = native_rd32(ebp + 0xcu);
    for (i = 0u; i < 2u && !k.bad; ++i) {
        s = arg2 + (i == 0u ? NATIVE_MINV_C1 : NATIVE_MINV_C2);
        cap_range(&k, c->pt, s + 0x14u, 4u, 0u);
        if (k.bad || native_rd32(s + 0x14u) == 0u) {
            continue;
        }
        cap_range(&k, c->pt, s + 0xcu, 8u, 0u);
        cap_range(&k, c->pt, s + 0x60u, 4u, 0u);
        if (k.bad) {
            continue;
        }
        cap_range(&k, c->pt, native_rd32(s + 0x60u), 0x40u, 0u);
        cap_range(&k, c->pt, native_rd32(s + 0xcu) + 0x24u, 4u, 0u);
        cap_ptr(&k, NATIVE_PTR_MEM, s + 0xcu);
        cap_ptr(&k, NATIVE_PTR_MEM, s + 0x60u);
    }
    for (i = 0u; i < 6u; ++i) {
        cap_range(&k, c->pt, consts[i][0], consts[i][1], NATIVE_RANGE_IMAGE);
    }
    cap_write(c, 11u, call, &k);
}

/* The stand-in runs only at the resume point after the virtual call 0x114510e3 (whose callee the lifted function
 * reaches through the dispatcher); there it runs to the first call of 0x113e0990 (AT_A on the identity path, AT_B
 * otherwise) and hands the function to the lifted body at that call, with the state the original has there.
 * Everywhere else, the entry included, and when the core declines, it hands over to the lifted function at the same
 * address. [0] runs to AT_A, [1] to AT_B with M's inverse, [2] to AT_B with M (tiny determinant); [3] P's inverse
 * computed, [4] V's; [5] rows stored by the block at 0x11451be3, [6] by the block at 0x114520c6. */
static volatile __int64 minv_stats[7];

void live_native_minv_stats(uint64_t out[7]) {
    unsigned k;
    for (k = 0u; k < 7u; ++k) {
        out[k] = (uint64_t)minv_stats[k];
    }
}

void live_native_11450ea0(lift_ctx *c) {
    native_minv_out o;
    uint32_t i;
    if (c->eip == NATIVE_MINV_RESUME && cap_file != INVALID_HANDLE_VALUE) {
        cap_11450ea0(c);
    }
    if (c->eip != NATIVE_MINV_RESUME || !native_on_k(11u)) {
        atomic_11450ea0(c);
    }
    if (!native_minv_run(c->pt, c->r, &o)) {
        native_count(23u);
        atomic_11450ea0(c);
    }
    native_count(22u);
    _InterlockedIncrement64(&minv_stats[o.path]);
    for (i = 0u; i < 2u; ++i) {
        if (o.inverses & (1u << i)) {
            _InterlockedIncrement64(&minv_stats[3u + i]);
        }
        if (o.stored & (1u << i)) {
            _InterlockedIncrement64(&minv_stats[5u + i]);
        }
    }
    for (i = 0u; i < 8u; ++i) {
        c->r[i] = o.r[i];
        memcpy(c->xmm[i], o.xmm[i], 16u);
    }
    c->cf = o.fl[0];
    c->pf = o.fl[1];
    c->af = o.fl[2];
    c->zf = o.fl[3];
    c->sf = o.fl[4];
    c->of = o.fl[5];
    c->eip = o.eip; /* call 0x113e0990: the lifted body makes it */
    atomic_11450ea0(c);
}

/* ---- 0x113e1550: points along the float pairs of a range, each a 28-byte record (ray_vertices.h) ------------------
 * Capture, at the entry and at the returns of its two calls: the frame [S - 16, EBP + 12) (S and EBP from ESP at the
 * entry; at a return ESP is S), this +0..0x34, arg +0..8, P +0x10 and +0x70 when mapped (P = [Q+0xc] at the entry, with
 * Q+0xc; [S+0x30] at a return), the pointer to the pairs, the pairs, the byte array (when the flags have it read), the
 * object's +8 and the records of i from [arg] (at the entry) or [S+0x14] (at a return) up to [arg+4], at RESUME_W the 12
 * bytes at EAX, the image's constants (IMAGE) and the bytes 0x120fb808 and 0x120fb7b8 (FIXED). A call whose range,
 * pairs or records come to more than CAP_CASE_BYTES, or one of them unmapped, is not recorded. Pointers: ESP, ECX (the
 * entry) or EBX and EBP (a return), EAX (RESUME_W), this +0, +8 and +0xc (when the byte array is recorded), +0x30 (the
 * entry), Q+0xc (the entry) or S+0x30 (a return) when P is recorded, EBP+8 (arg), the object +8 when its records are
 * recorded, and the pointer to the pairs. */
static void cap_113e1550(lift_ctx *c) {
    static const uint32_t image[6][2] = {{NATIVE_RAYS_STEP0, 4u}, {NATIVE_RAYS_ONE, 4u},   {NATIVE_RAYS_U2D, 16u},
                                         {NATIVE_RAYS_LIMIT, 4u}, {NATIVE_RAYS_BIAS, 4u}, {NATIVE_RAYS_SCALE, 4u}};
    uint64_t call = (uint64_t)_InterlockedIncrement64(&cap_calls[12]) - 1u, count;
    uint8_t *const *pt = c->pt;
    const uint32_t eip = c->eip;
    uint32_t ebp, S, self, arg, i, end, P, holder, obj, base, m, j;
    cap_case k;
    if (!cap_wanted(12u, call)) {
        return;
    }
    cap_init(&k);
    if (eip == NATIVE_RAYS_ENTRY) {
        ebp = c->r[LM_ESP] - 4u;
        self = c->r[LM_ECX];
    } else {
        ebp = c->r[LM_EBP];
        self = c->r[LM_EBX];
    }
    S = (ebp & ~0xfu) - 0xb0u;
    if (ebp < 0x100u || ebp > 0xfffffff0u || (eip != NATIVE_RAYS_ENTRY && c->r[LM_ESP] != S)) {
        k.bad = 1;
        cap_write(c, 12u, call, &k);
        return;
    }
    cap_range(&k, pt, S - 0x10u, ebp + 0xcu - (S - 0x10u), 0u);
    cap_range(&k, pt, self, 0x34u, 0u);
    if (k.bad) {
        cap_write(c, 12u, call, &k);
        return;
    }
    arg = native_rd32(ebp + 8u);
    cap_range(&k, pt, arg, 8u, 0u);
    if (k.bad) {
        cap_write(c, 12u, call, &k);
        return;
    }
    i = eip == NATIVE_RAYS_ENTRY ? native_rd32(arg) : native_rd32(S + 0x14u);
    end = native_rd32(arg + 4u);
    count = (uint32_t)(end - i);
    if (eip == NATIVE_RAYS_ENTRY) {
        const uint32_t q = native_rd32(self + 0x30u);
        cap_range(&k, pt, q + 0xcu, 4u, 0u);
        cap_ptr(&k, NATIVE_PTR_MEM, self + 0x30u);
        P = k.bad ? 0u : native_rd32(q + 0xcu);
        if (!k.bad && native_mapped(pt, P + 0x10u, 4u) && native_mapped(pt, P + 0x70u, 4u)) {
            cap_ptr(&k, NATIVE_PTR_MEM, q + 0xcu);
        }
    } else {
        P = native_rd32(S + 0x30u);
        if (native_mapped(pt, P + 0x10u, 4u) && native_mapped(pt, P + 0x70u, 4u)) {
            cap_ptr(&k, NATIVE_PTR_MEM, S + 0x30u);
        }
    }
    if (!k.bad && native_mapped(pt, P + 0x10u, 4u) && native_mapped(pt, P + 0x70u, 4u)) {
        cap_range(&k, pt, P + 0x10u, 4u, 0u);
        cap_range(&k, pt, P + 0x70u, 4u, 0u);
    }
    if (eip == NATIVE_RAYS_RESUME_W) {
        cap_range(&k, pt, c->r[LM_EAX], 12u, 0u);
        cap_ptr(&k, NATIVE_PTR_REG, LM_EAX);
    }
    if (count != 0u && !k.bad) {
        holder = native_rd32(self + 8u);
        cap_range(&k, pt, holder, 4u, 0u);
        if (!k.bad) {
            cap_range(&k, pt, native_rd32(holder) + 8u * i, 8u * count, 0u);
            cap_ptr(&k, NATIVE_PTR_MEM, self + 8u);
            cap_ptr(&k, NATIVE_PTR_MEM, holder);
        }
        if (native_mapped(pt, NATIVE_RAYS_FLAG_A, 1u) && native_mapped(pt, NATIVE_RAYS_FLAG_B, 1u) &&
            *NATIVE_GP(NATIVE_RAYS_FLAG_A) == 0u && *NATIVE_GP(NATIVE_RAYS_FLAG_B) != 0u) {
            cap_range(&k, pt, native_rd32(self + 0xcu) + i, count, 0u);
            cap_ptr(&k, NATIVE_PTR_MEM, self + 0xcu);
        }
        obj = native_rd32(self);
        cap_range(&k, pt, obj + 8u, 4u, 0u);
        m = native_rd32(self + 0x14u);
        base = k.bad ? 0u : native_rd32(obj + 8u);
        if (base != 0u && m != 0u) {
            j = base + 0x1cu * (m * i);
            cap_range(&k, pt, j, 0x1cu * (uint64_t)m * count, 0u);
            cap_ptr(&k, NATIVE_PTR_MEM, obj + 8u);
        }
        cap_ptr(&k, NATIVE_PTR_MEM, self);
    }
    for (j = 0u; j < 6u; ++j) {
        cap_range(&k, pt, image[j][0], image[j][1], NATIVE_RANGE_IMAGE);
    }
    cap_range(&k, pt, NATIVE_RAYS_FLAG_B, 1u, NATIVE_RANGE_FIXED);
    cap_range(&k, pt, NATIVE_RAYS_FLAG_A, 1u, NATIVE_RANGE_FIXED);
    cap_ptr(&k, NATIVE_PTR_REG, LM_ESP);
    if (eip == NATIVE_RAYS_ENTRY) {
        cap_ptr(&k, NATIVE_PTR_REG, LM_ECX);
    } else {
        cap_ptr(&k, NATIVE_PTR_REG, LM_EBX);
        cap_ptr(&k, NATIVE_PTR_REG, LM_EBP);
    }
    cap_ptr(&k, NATIVE_PTR_MEM, ebp + 8u);
    cap_write(c, 12u, call, &k);
}

/* fstp dword [rcx] (native_x87_fstp_m32, with the x87 thunks above): 0x113e17ff, on the host x87 unit, which holds
 * the guest's x87 state. */
static void native_rays_fstp(uint32_t addr) {
    LIFT_TX(native_x87_fstp_m32)(NATIVE_GP(addr));
}

/* The x87 control word masks every exception: the fstp at RESUME_H cannot trap. */
static int native_x87_masked(void) {
    uint32_t env[7];
    LIFT_TX(native_x87_fnstenv)(env);
    return (env[0] & 0x3fu) == 0x3fu;
}

/* The core's runs: [0] ended at the ret, handed back [1] at the call of 0x11368fd0, [2] before the call of 0x11359a80,
 * [3] elsewhere; [4] i walked, [5] full points below the bound, [6] full points at or past it, [7] simple points. */
static volatile __int64 rays_stats[8];

void live_native_rays_stats(uint64_t out[8]) {
    unsigned k;
    for (k = 0u; k < 8u; ++k) {
        out[k] = (uint64_t)rays_stats[k];
    }
}

/* As 0x1038a6a0: the core from the entry and from the returns of the calls (RESUME_H, RESUME_W), which ends at the
 * `ret 4` (lift_leave) or hands the function to atomic_113e1550 at a call or before a read the checks refuse. */
void live_native_113e1550(lift_ctx *c) {
    native_rays_out o;
    const uint32_t eip = c->eip;
    uint32_t i;
    const int start = eip == NATIVE_RAYS_ENTRY || eip == NATIVE_RAYS_RESUME_H || eip == NATIVE_RAYS_RESUME_W;
    if (start && cap_file != INVALID_HANDLE_VALUE) {
        cap_113e1550(c);
    }
    if (!start || !native_on_k(12u)) {
        atomic_113e1550(c);
    }
    if ((eip == NATIVE_RAYS_RESUME_H && !native_x87_masked()) ||
        !native_rays_run(c->pt, eip, c->r, (const uint8_t(*)[16])c->xmm, NATIVE_RAYS_MAX, &o)) {
        native_count(25u);
        atomic_113e1550(c);
    }
    native_count(24u);
    i = o.done                                 ? 0u
        : o.eip == NATIVE_RAYS_AT_HEIGHT       ? 1u
        : o.eip == NATIVE_RAYS_AT_DISPLACE     ? 2u
                                               : 3u;
    _InterlockedIncrement64(&rays_stats[i]);
    _InterlockedExchangeAdd64(&rays_stats[4], (__int64)o.rows);
    _InterlockedExchangeAdd64(&rays_stats[5], (__int64)o.near_pts);
    _InterlockedExchangeAdd64(&rays_stats[6], (__int64)o.far_pts);
    _InterlockedExchangeAdd64(&rays_stats[7], (__int64)o.simple_pts);
    for (i = 0u; i < 8u; ++i) {
        c->r[i] = o.r[i];
    }
    memcpy(c->xmm, o.xmm, sizeof o.xmm);
    switch (o.fl_kind) {
    case NATIVE_RAYS_FL_SUB:
        (void)lift_sub32(c, o.fl_a, o.fl_b); /* cmp */
        break;
    case NATIVE_RAYS_FL_LOGIC:
        (void)lift_logic32(c, o.fl_a); /* test */
        break;
    case NATIVE_RAYS_FL_ADD:
        (void)lift_add32(c, o.fl_a, o.fl_b); /* 0x113e1797 add eax, 0x3f800000 */
        break;
    default: /* comiss: bits 15..8 SF:ZF:0:AF:0:PF:1:CF, bit 0 OF */
        c->cf = (uint8_t)((o.fl_a >> 8) & 1u);
        c->pf = (uint8_t)((o.fl_a >> 10) & 1u);
        c->af = (uint8_t)((o.fl_a >> 12) & 1u);
        c->zf = (uint8_t)((o.fl_a >> 14) & 1u);
        c->sf = (uint8_t)((o.fl_a >> 15) & 1u);
        c->of = (uint8_t)(o.fl_a & 1u);
        break;
    }
    c->eip = o.eip;
    if (o.done) {
        lift_leave(c); /* 0x113e1a4e ret 4 */
    }
    atomic_113e1550(c);
}

/* ---- 0x1033fd90: an object pushed onto the lists of the grid cells its box covers (spatial_insert.h) -------------
 * Capture: the frame [E - 0x24, E + 4), the object's fields +0x30..+0xd0, [this+0x30]+0x68, the grid pointer the call
 * picks, the grid +0..0x28 and the .data float 0x11bd17f8 when the call uses it (FIXED); then, from the call's own range
 * (the core's plan, run between an fxsave and an fxrstor of the x87 unit, the MXCSR and the host XMM registers, as for
 * 0x103c0230), the records the call fills [N, N + 0x1c * cells), its cells (a range a row) and the +0x10 of each list's
 * first record. A call whose FP state the stand-in declines, which the core declines, or of more than CAP_SINS_CELLS
 * cells is not recorded. Pointers: ESP, ECX (the object), this+0x30, [this+0x30]+0x68, the grid pointer, the grid's +0,
 * this+0xc8 (the records) and each cell whose list is not empty. */
static void cap_1033fd90(lift_ctx *c) {
    uint64_t call = (uint64_t)_InterlockedIncrement64(&cap_calls[13]) - 1u;
    uint32_t esp0 = c->r[LM_ESP], self = c->r[LM_ECX], a, gp, y, x, cells, shift;
    __declspec(align(16)) uint8_t fx[512];
    native_sins_range p;
    cap_case kc;
    int ok;
    if (!cap_wanted(13u, call)) {
        return;
    }
    cap_init(&kc);
    cap_range(&kc, c->pt, esp0 - NATIVE_SINS_BELOW, NATIVE_SINS_FRAME, 0u);
    cap_range(&kc, c->pt, self + NATIVE_SINS_FIELDS, NATIVE_SINS_FIELDS_LEN, 0u);
    if (kc.bad || !native_fp_default()) {
        kc.bad = 1;
        cap_write(c, 13u, call, &kc);
        return;
    }
    _fxsave64(fx);
    ok = native_sins_plan(c->pt, self, esp0, &p);
    _fxrstor64(fx);
    if (!ok) {
        kc.bad = 1;
        cap_write(c, 13u, call, &kc);
        return;
    }
    a = native_rd32(self + 0x30u);
    gp = native_rd32(a + 0x68u) + ((NATIVE_GP(self + 0xc1u)[0] & 0x20u) != 0u ? 0xbcu : 0xb0u);
    cap_range(&kc, c->pt, a + 0x68u, 4u, 0u);
    cap_range(&kc, c->pt, gp, 4u, 0u);
    cap_range(&kc, c->pt, p.grid, 0x28u, 0u);
    if (NATIVE_GP(self + 0x3bu)[0] == 1u) {
        cap_range(&kc, c->pt, NATIVE_SINS_PAD, 4u, NATIVE_RANGE_FIXED);
    }
    cap_ptr(&kc, NATIVE_PTR_REG, LM_ESP);
    cap_ptr(&kc, NATIVE_PTR_REG, LM_ECX);
    cap_ptr(&kc, NATIVE_PTR_MEM, self + 0x30u);
    cap_ptr(&kc, NATIVE_PTR_MEM, a + 0x68u);
    cap_ptr(&kc, NATIVE_PTR_MEM, gp);
    cap_ptr(&kc, NATIVE_PTR_MEM, p.grid);
    cap_ptr(&kc, NATIVE_PTR_MEM, self + 0xc8u);
    if (p.y0 < p.y_end && p.x0 < p.x_end) {
        const uint64_t n = (uint64_t)(p.y_end - p.y0) * (p.x_end - p.x0);
        if (n > CAP_SINS_CELLS) {
            kc.bad = 1;
            cap_write(c, 13u, call, &kc);
            return;
        }
        cap_range(&kc, c->pt, native_rd32(self + 0xc8u) + 0x1cu * native_rd32(self + 0xccu), 0x1cu * n, 0u);
        cells = native_rd32(p.grid);
        shift = native_rd32(p.grid + 8u);
        for (y = p.y0; y != p.y_end && !kc.bad; ++y) {
            const uint32_t row = cells + 4u * ((y << (shift & 31u)) + p.x0);
            cap_range(&kc, c->pt, row, 4u * (uint64_t)(p.x_end - p.x0), 0u);
            for (x = 0u; x < p.x_end - p.x0 && !kc.bad; ++x) {
                const uint32_t head = native_rd32(row + 4u * x);
                if (head != 0u) {
                    cap_range(&kc, c->pt, head + 0x10u, 4u, 0u);
                    cap_ptr(&kc, NATIVE_PTR_MEM, row + 4u * x);
                }
            }
        }
    }
    cap_write(c, 13u, call, &kc);
}

/* The stand-in runs from the entry to the `ret` and returns (live_ops.NATIVE_RETURNS), as does atomic_1033fd90, to
 * which it hands every call while it is off, a call entered elsewhere, and a state the core declines; a cell the core
 * hands back (spatial_insert.h) goes on in atomic_1033fd90 from the loop's head 0x1033fef0, with the frame the core
 * wrote, and returns from there. */
void live_native_1033fd90(lift_ctx *c) {
    native_sins_out o;
    const uint32_t esp0 = c->r[LM_ESP];
    uint32_t i;
    if (c->eip == NATIVE_SINS_ENTRY && cap_file != INVALID_HANDLE_VALUE) {
        cap_1033fd90(c);
    }
    if (c->eip != NATIVE_SINS_ENTRY || !native_on_k(13u)) {
        atomic_1033fd90(c);
        return;
    }
    if (!native_fp_default() || !native_sins_run(c->pt, c->r, &o)) {
        native_count(27u);
        atomic_1033fd90(c);
        return;
    }
    for (i = 0u; i < 6u; ++i) {
        memcpy(c->xmm[i], o.xmm[i], 16u);
    }
    if (!o.done) {
        native_count(27u);
        memcpy(c->r, o.r, sizeof o.r);
        (void)lift_sub32(c, o.fl_a, o.fl_b); /* 0x1033fee5 cmp eax, ecx / 0x1033ff3a cmp esi, ecx */
        c->eip = NATIVE_SINS_LOOP;
        atomic_1033fd90(c);
        return;
    }
    native_count(26u);
    c->r[LM_EAX] = o.r[0];
    c->r[LM_ECX] = o.r[1];
    c->r[LM_EDX] = o.r[2];
    (void)lift_add32(c, o.fl_a, o.fl_b); /* 0x1033ff53 add esp, 0x14: the flags at the ret */
    c->eip = native_rd32(esp0);          /* 0x1033ff56 ret: the frame was found mapped */
    c->r[LM_ESP] = esp0 + 4u;
}

/* ---- 0x11464310 and 0x11464040: a shader's bindings against the ones bound before ----------------------------------
 * Their records (cap_11464310, cap_11464040) take a range array of their own (CAP_BINDS_RANGES, CAP_BINDS_PTRS): a
 * shader's walk names a few ranges for each binding. */
static cap_case *cap_binds_case(void) {
    cap_case *k = malloc(sizeof *k);
    if (k == NULL) {
        return NULL;
    }
    cap_init(k);
    k->rg = malloc(CAP_BINDS_RANGES * sizeof *k->rg);
    k->ptr = malloc(CAP_BINDS_PTRS * sizeof *k->ptr);
    k->rg_cap = CAP_BINDS_RANGES;
    k->ptr_cap = CAP_BINDS_PTRS;
    if (k->rg == NULL || k->ptr == NULL) {
        free(k->rg);
        free(k->ptr);
        free(k);
        return NULL;
    }
    return k;
}

static void cap_binds_free(cap_case *k) {
    free(k->rg);
    free(k->ptr);
    free(k);
}

static void cap_binds_room(cap_case *k) { /* the walk adds at most 8 ranges a binding */
    if (k->n > k->rg_cap - 8u) {
        cap_merge(k);
        if (k->n > k->rg_cap - 8u) {
            k->bad = 1;
        }
    }
}

/* 0x11464310 at its entry (resource_binds.h): the frame [E - 0x14, E + 0x10), arg1, arg2, this+0x38..0x40 and this+0x54;
 * then what the walk reads, followed on the values read as the function follows them (a write over a later read, which
 * the core declines, is not followed): each binding's +0, p+8 and arg3's slot; for a changed r that is not 0, r+4,
 * the binding's +8 (q), q+0x3c, r+0x30 and the jump table's dword (IMAGE); the tail's slots of arg3; the list's data
 * [list, list + 4 * appends). Pointers: ESP, ECX, [E+4], [E+8], [E+0xc], this+0x3c, this+0x54, each binding's +0 and +8,
 * p+8, and the slots of arg3 the walk compares with p+8. */
static void cap_11464310(lift_ctx *c) {
    uint64_t call = (uint64_t)_InterlockedIncrement64(&cap_calls[14]) - 1u;
    uint8_t *const *pt = c->pt;
    uint32_t E = c->r[LM_ESP], self = c->r[LM_ECX], a1, a2, a3, count, arr, list, i = 0u, cnt = 0u, flag = 1u;
    cap_case *k;
    if (!cap_wanted(14u, call)) {
        return;
    }
    k = cap_binds_case();
    if (k == NULL) {
        _InterlockedIncrement64(&cap_skipped[14]);
        return;
    }
    cap_ptr(k, NATIVE_PTR_REG, LM_ESP);
    cap_ptr(k, NATIVE_PTR_REG, LM_ECX);
    cap_range(k, pt, E - NATIVE_RBIND_BELOW, NATIVE_RBIND_FRAME, 0u);
    if (k->bad) {
        goto write;
    }
    a1 = native_rd32(E + 4u);
    a2 = native_rd32(E + 8u);
    a3 = native_rd32(E + 0xcu);
    cap_ptr(k, NATIVE_PTR_MEM, E + 4u);
    cap_ptr(k, NATIVE_PTR_MEM, E + 8u);
    cap_ptr(k, NATIVE_PTR_MEM, E + 0xcu);
    cap_range(k, pt, a1, 4u, 0u);
    cap_range(k, pt, a2, 4u, 0u);
    cap_range(k, pt, self + 0x38u, 8u, 0u);
    cap_range(k, pt, self + 0x54u, 4u, 0u);
    if (k->bad) {
        goto write;
    }
    cap_ptr(k, NATIVE_PTR_MEM, self + 0x3cu);
    cap_ptr(k, NATIVE_PTR_MEM, self + 0x54u);
    count = native_rd32(self + 0x38u);
    arr = native_rd32(self + 0x3cu);
    list = native_rd32(self + 0x54u);
    for (i = 0u; i < count && !k->bad; ++i) {
        uint32_t e = arr + 12u * i, slot = a3 + 4u * i, p, r;
        cap_binds_room(k);
        cap_range(k, pt, e, 4u, 0u);
        if (k->bad || (p = native_rd32(e)) == 0u) {
            break;
        }
        cap_ptr(k, NATIVE_PTR_MEM, e);
        cap_range(k, pt, p + 8u, 4u, 0u);
        cap_range(k, pt, slot, 4u, 0u);
        if (k->bad) {
            break;
        }
        cap_ptr(k, NATIVE_PTR_MEM, p + 8u);
        cap_ptr(k, NATIVE_PTR_MEM, slot);
        r = native_rd32(p + 8u);
        if (flag && native_rd32(slot) == r) {
            continue;
        }
        flag = 0u;
        if (r != 0u) {
            uint32_t type, q;
            cap_range(k, pt, r + 4u, 4u, 0u);
            cap_range(k, pt, e + 8u, 4u, 0u);
            cap_range(k, pt, r + 0x30u, 4u, 0u);
            if (k->bad) {
                break;
            }
            cap_ptr(k, NATIVE_PTR_MEM, e + 8u);
            type = native_rd32(r + 4u) - 1u;
            if (type <= 0x37u) {
                cap_range(k, pt, NATIVE_RBIND_TABLE + 4u * type, 4u, NATIVE_RANGE_IMAGE);
            }
            q = native_rd32(e + 8u);
            if (q != 0u) {
                cap_range(k, pt, q + 0x3cu, 1u, 0u);
            }
        }
        ++cnt;
    }
    for (; i < 0x80u && !k->bad; ++i) { /* the tail */
        cap_binds_room(k);
        cap_range(k, pt, a3 + 4u * i, 4u, 0u);
        if (k->bad || native_rd32(a3 + 4u * i) == 0u) {
            break;
        }
        ++cnt;
    }
    cap_range(k, pt, list, 4ull * cnt, 0u);
write:
    cap_write(c, 14u, call, k);
    cap_binds_free(k);
}

/* The stand-in runs from the entry to the `ret 0xc`, or to where a check hands the rest back (resource_binds.h), and
 * returns (live_ops.NATIVE_RETURNS), as does atomic_11464310, to which it hands every call while it is off, a call
 * entered elsewhere, a state the core declines and the rest of a call it handed back. [0] runs to the ret, handed back
 * [1] at a binding, [2] at a tail slot; [3] bindings walked, [4] values appended. */
static volatile __int64 rbind_stats[5];

void live_native_rbind_stats(uint64_t out[5]) {
    unsigned k;
    for (k = 0u; k < 5u; ++k) {
        out[k] = (uint64_t)rbind_stats[k];
    }
}

void live_native_11464310(lift_ctx *c) {
    native_rbind_out o;
    uint32_t i;
    if (cap_file != INVALID_HANDLE_VALUE && c->eip == NATIVE_RBIND_ENTRY) {
        cap_11464310(c);
    }
    if (c->eip != NATIVE_RBIND_ENTRY || !native_on_k(14u)) {
        atomic_11464310(c);
        return;
    }
    if (!native_rbind_run(c->pt, c->r, &o)) {
        native_count(29u);
        atomic_11464310(c);
        return;
    }
    native_count(28u);
    _InterlockedIncrement64(&rbind_stats[o.done ? 0 : o.eip == NATIVE_RBIND_TOP ? 1 : 2]);
    _InterlockedExchangeAdd64(&rbind_stats[3], (__int64)o.bindings);
    _InterlockedExchangeAdd64(&rbind_stats[4], (__int64)o.appends);
    for (i = 0u; i < 8u; ++i) {
        c->r[i] = o.r[i];
    }
    if (o.fl_kind == NATIVE_RBIND_FL_SUB) {
        (void)lift_sub32(c, o.fl_a, o.fl_b); /* cmp: 0x1146433d, 0x114643e7, 0x114643f0, 0x114643f8 or 0x11464419 */
    } else {
        (void)lift_logic32(c, o.fl_a);       /* 0x11464346 xor ecx, ecx */
    }
    c->eip = o.eip;                          /* 0x11464428 ret 0xc, or the hand-back */
    if (!o.done) {
        atomic_11464310(c);
    }
}

/* 0x11464040 at its entry or its resume point (cbuffer_binds.h): the frame [E - 0x20, E + 0x18), arg2, arg3, this+4..0xc
 * and EDI+8 (the list's data pointer: this+0x14 from the entry, [E-0xc]+8 at the resume point); then what the walk
 * reads, followed on the values read as the function follows them: each slot's key and index, arg4's object, its +0x20
 * (b) and +0x24, arg5's slot, b+0x24, the byte 0x120ffa30 (FIXED: the image's .data), b+0x14, the byte [b+0x14]+0x10,
 * b+0x1c, and the list's data the walk appends to; at a slot that is updated the walk ends (the harnesses stop at the
 * update's first call, through 0x120f5ccc, which they make their own) after b+0, b+0x2c and the method +0xc of b's
 * vtable. Pointers: ESP, ECX (from the entry) or ESI (at the resume point), [E+8], [E+0xc], [E+0x10], [E+0x14],
 * [E-4] and [E-0xc] (at the resume point), this+8, EDI+8, arg4's objects, their +0x20, arg5's slots (compared with b),
 * b+0x14 and b+0. */
static void cap_11464040(lift_ctx *c) {
    uint64_t call = (uint64_t)_InterlockedIncrement64(&cap_calls[15]) - 1u;
    uint8_t *const *pt = c->pt;
    const int from_entry = c->eip == NATIVE_CBIND_ENTRY;
    const uint32_t E = from_entry ? c->r[LM_ESP] : c->r[LM_ESP] + NATIVE_CBIND_BELOW;
    uint32_t self, edi, a2, a3, a4, a5, count, arr, list, cnt0 = 0u, cnt, i = 0u, cb, flag;
    cap_case *k;
    if (!cap_wanted(15u, call)) {
        return;
    }
    k = cap_binds_case();
    if (k == NULL) {
        _InterlockedIncrement64(&cap_skipped[15]);
        return;
    }
    cap_ptr(k, NATIVE_PTR_REG, LM_ESP);
    cap_range(k, pt, E - NATIVE_CBIND_BELOW, NATIVE_CBIND_FRAME, 0u);
    if (k->bad) {
        goto write;
    }
    a2 = native_rd32(E + 8u);
    a3 = native_rd32(E + 0xcu);
    a4 = native_rd32(E + 0x10u);
    a5 = native_rd32(E + 0x14u);
    cap_ptr(k, NATIVE_PTR_MEM, E + 8u);
    cap_ptr(k, NATIVE_PTR_MEM, E + 0xcu);
    cap_ptr(k, NATIVE_PTR_MEM, E + 0x10u);
    cap_ptr(k, NATIVE_PTR_MEM, E + 0x14u);
    cap_range(k, pt, a2, 4u, 0u);
    cap_range(k, pt, a3, 4u, 0u);
    if (from_entry) {
        self = c->r[LM_ECX];
        edi = self + 0xcu;
        flag = 1u;
        cap_ptr(k, NATIVE_PTR_REG, LM_ECX);
    } else {
        self = native_rd32(E - 4u);
        edi = native_rd32(E - 0xcu);
        flag = NATIVE_GP(E - 0xdu)[0];
        cap_ptr(k, NATIVE_PTR_MEM, E - 4u);
        cap_ptr(k, NATIVE_PTR_MEM, E - 0xcu);
        cap_ptr(k, NATIVE_PTR_REG, LM_ESI);
    }
    cap_range(k, pt, self + 4u, 8u, 0u);
    cap_range(k, pt, edi + 8u, 4u, 0u);
    if (k->bad) {
        goto write;
    }
    cap_ptr(k, NATIVE_PTR_MEM, self + 8u);
    cap_ptr(k, NATIVE_PTR_MEM, edi + 8u);
    count = native_rd32(self + 4u);
    arr = native_rd32(self + 8u);
    list = native_rd32(edi + 8u);
    if (!from_entry) {
        cnt0 = native_rd32(a2);
        i = c->r[LM_EBP];
        cb = c->r[LM_ESI];
        cap_range(k, pt, a5 + 4u * i, 4u, 0u);
        if (k->bad) {
            goto write;
        }
        cap_ptr(k, NATIVE_PTR_MEM, a5 + 4u * i);
        if (!(flag != 0u && native_rd32(a5 + 4u * i) == cb)) {
            flag = 0u;
            cap_range(k, pt, cb + 0x1cu, 4u, 0u);
            ++cnt0; /* the list from the count the resumed slot appends at */
            cap_range(k, pt, list + 4u * (cnt0 - 1u), 4u, 0u);
        }
        ++i;
    }
    cnt = cnt0;
    for (; i < count && !k->bad; ++i) {
        uint32_t s = arr + 8u * i, obj, ver, a5v, skip = 0u;
        cap_binds_room(k);
        cap_range(k, pt, s, 4u, 0u);
        if (k->bad || native_rd32(s) == 0u) {
            break;
        }
        cap_range(k, pt, s + 4u, 4u, 0u);
        if (k->bad) {
            break;
        }
        cap_range(k, pt, a4 + 4u * native_rd32(s + 4u), 4u, 0u);
        if (k->bad) {
            break;
        }
        cap_ptr(k, NATIVE_PTR_MEM, a4 + 4u * native_rd32(s + 4u));
        obj = native_rd32(a4 + 4u * native_rd32(s + 4u));
        cap_range(k, pt, obj + 0x20u, 4u, 0u);
        cap_range(k, pt, a5 + 4u * i, 4u, 0u);
        if (k->bad) {
            break;
        }
        cap_ptr(k, NATIVE_PTR_MEM, obj + 0x20u);
        cap_ptr(k, NATIVE_PTR_MEM, a5 + 4u * i);
        cb = native_rd32(obj + 0x20u);
        if (cb == 0u) {
            ++cnt;
            continue;
        }
        cap_range(k, pt, obj + 0x24u, 4u, 0u);
        if (k->bad) {
            break;
        }
        ver = native_rd32(obj + 0x24u);
        a5v = native_rd32(a5 + 4u * i);
        if (a5v == cb) {
            cap_range(k, pt, cb + 0x24u, 4u, 0u);
            if (k->bad) {
                break;
            }
            if (ver == native_rd32(cb + 0x24u)) {
                cap_range(k, pt, NATIVE_CBIND_FORCE, 1u, NATIVE_RANGE_FIXED);
                skip = !k->bad && NATIVE_GP(NATIVE_CBIND_FORCE)[0] == 0u;
            }
        }
        if (!skip) {
            uint32_t t;
            cap_range(k, pt, cb + 0x24u, 4u, 0u);
            cap_range(k, pt, cb + 0x14u, 4u, 0u);
            if (k->bad) {
                break;
            }
            cap_ptr(k, NATIVE_PTR_MEM, cb + 0x14u);
            t = native_rd32(cb + 0x14u);
            cap_range(k, pt, t + 0x10u, 1u, 0u);
            if (k->bad) {
                break;
            }
            if (NATIVE_GP(t + 0x10u)[0] == 0u) { /* the update: its reads before the first call (0x114640de..0x114640e9) */
                cap_range(k, pt, cb, 4u, 0u);
                cap_range(k, pt, cb + 0x2cu, 4u, 0u);
                if (!k->bad) {
                    cap_ptr(k, NATIVE_PTR_MEM, cb);
                    cap_range(k, pt, native_rd32(cb) + 0xcu, 4u, 0u);
                }
                break;
            }
        }
        if (flag != 0u && a5v == cb) {
            continue;
        }
        flag = 0u;
        cap_range(k, pt, cb + 0x1cu, 4u, 0u);
        ++cnt;
    }
    cap_range(k, pt, list + 4u * cnt0, 4ull * (cnt - cnt0), 0u);
write:
    cap_write(c, 15u, call, k);
    cap_binds_free(k);
}

/* The stand-in runs from the entry, and from the return of the update's method +0x10 (NATIVE_CBIND_RESUME), to the
 * `ret 0x14` or to where it hands the rest back: at an update (NATIVE_CBIND_UPDATE), whose calls the lifted function
 * makes as linked calls (live_ops.NATIVE_LINKED) and walks on itself (method +0x10's return comes back here only when
 * run() dispatches it: that call's link declined, or its callee left through run()), or at a slot a check refused
 * (NATIVE_CBIND_TOP). It returns (live_ops.NATIVE_RETURNS), as does atomic_11464040, to which it hands every call
 * while it is off, a call entered elsewhere (the update's other calls' returns among them, when run() dispatches
 * them), a state the core declines and the rest of a call it handed back. [0] runs to the ret, handed back [1] at an
 * update, [2] at a slot; [3] runs from the resume point; [4] slots walked. */
static volatile __int64 cbind_stats[5];

void live_native_cbind_stats(uint64_t out[5]) {
    unsigned k;
    for (k = 0u; k < 5u; ++k) {
        out[k] = (uint64_t)cbind_stats[k];
    }
}

void live_native_11464040(lift_ctx *c) {
    native_cbind_out o;
    const uint32_t eip = c->eip;
    const int start = eip == NATIVE_CBIND_ENTRY || eip == NATIVE_CBIND_RESUME;
    uint32_t i;
    if (start && cap_file != INVALID_HANDLE_VALUE) {
        cap_11464040(c);
    }
    if (!start || !native_on_k(15u)) {
        atomic_11464040(c);
        return;
    }
    if (!native_cbind_run(c->pt, eip, c->r, &o)) {
        native_count(31u);
        atomic_11464040(c);
        return;
    }
    native_count(30u);
    _InterlockedIncrement64(&cbind_stats[o.done ? 0 : o.eip == NATIVE_CBIND_UPDATE ? 1 : 2]);
    if (eip == NATIVE_CBIND_RESUME) {
        _InterlockedIncrement64(&cbind_stats[3]);
    }
    _InterlockedExchangeAdd64(&cbind_stats[4], (__int64)o.slots);
    for (i = 0u; i < 8u; ++i) {
        c->r[i] = o.r[i];
    }
    if (o.fl_kind == NATIVE_CBIND_FL_ADD) {
        (void)lift_add32(c, o.fl_a, o.fl_b); /* 0x1146418b / 0x11464196 add esp, 0x10: the flags at the ret */
    } else {
        (void)lift_sub32(c, o.fl_a, o.fl_b); /* cmp: 0x1146406e, 0x1146417c or 0x114640d8 */
    }
    c->eip = o.eip;                          /* 0x1146418e / 0x11464199 ret 0x14, or the hand-back */
    if (!o.done) {
        atomic_11464040(c);
    }
}

/* ---- 0x11456d10: an axis-aligned box classified against six planes (frustum_aabb.h) -----------------------------
 * Capture: the frame [E - 0x18, E + 8), the box (the argument, 0x18 bytes), the planes [ECX, ECX + 0x60) and the
 * image's 0x117453c0 and 0x1173e2c0..0x1173e2c8 (IMAGE). Pointers: ESP, ECX and the argument. */
static void cap_11456d10(lift_ctx *c) {
    uint64_t call = (uint64_t)_InterlockedIncrement64(&cap_calls[16]) - 1u;
    const uint32_t esp0 = c->r[LM_ESP];
    cap_case k;
    if (!cap_wanted(16u, call)) {
        return;
    }
    cap_init(&k);
    cap_range(&k, c->pt, esp0 - NATIVE_AABB_BELOW, NATIVE_AABB_FRAME, 0u);
    if (k.bad) {
        cap_write(c, 16u, call, &k);
        return;
    }
    cap_range(&k, c->pt, native_rd32(esp0 + 4u), NATIVE_AABB_BOX, 0u);
    cap_range(&k, c->pt, c->r[LM_ECX], NATIVE_AABB_PLANES, 0u);
    cap_range(&k, c->pt, NATIVE_AABB_SIGN, 4u, NATIVE_RANGE_IMAGE);
    cap_range(&k, c->pt, NATIVE_AABB_QUARTER, 8u, NATIVE_RANGE_IMAGE); /* 0x1173e2c0 and NATIVE_AABB_HALF */
    cap_ptr(&k, NATIVE_PTR_REG, LM_ESP);
    cap_ptr(&k, NATIVE_PTR_REG, LM_ECX);
    cap_ptr(&k, NATIVE_PTR_MEM, esp0 + 4u);
    cap_write(c, 16u, call, &k);
}

/* The stand-in runs from the entry to its `ret 4` and returns (live_ops.NATIVE_RETURNS), as does atomic_11456d10, to
 * which it hands every call while it is off, a call entered elsewhere (no call leaves the function, so only a resumed
 * fault or stop enters it there), and a state the core declines. */
void live_native_11456d10(lift_ctx *c) {
    native_aabb_out o;
    const uint32_t esp0 = c->r[LM_ESP];
    uint32_t i;
    if (c->eip == NATIVE_AABB_ENTRY && cap_file != INVALID_HANDLE_VALUE) {
        cap_11456d10(c);
    }
    if (c->eip != NATIVE_AABB_ENTRY || !native_on_k(16u)) {
        atomic_11456d10(c);
        return;
    }
    if (!native_aabb_run(c->pt, c->r[LM_ECX], esp0, &o)) {
        native_count(33u);
        atomic_11456d10(c);
        return;
    }
    native_count(32u);
    c->r[LM_EAX] = o.eax;
    c->r[LM_ECX] = o.ecx;
    c->r[LM_EDX] = o.edx;
    for (i = 0u; i < 8u; ++i) {
        if (o.xmm_set & (1u << i)) {
            memcpy(c->xmm[i], o.xmm[i], 16u);
        }
    }
    (void)lift_add32(c, esp0 - 0x10u, 0x10u); /* 0x11456ded / dfc / f05 / f12 add esp, 0x10: the flags at the ret */
    c->eip = native_rd32(esp0);               /* ret 4: the frame was found mapped */
    c->r[LM_ESP] = esp0 + 8u;
}

/* ---- 0x10340da0: a stand-in that calls (steer_blend.h) ---------------------------------------------------------
 * The core runs one segment of the function: from the entry, or from the return of one of its ten calls, to the next
 * call, the ret or an instruction it hands back at. The stand-in, entered at any of those starts, runs a segment and,
 * when it ended at a call (the return address pushed, EIP the target), makes the call a linked call: live_link_call
 * for the direct calls of 0x10341c30 and 0x103751a0, live_link_icall for the virtual ones, each site with its own
 * cache of its target, as LIVE_CALL and LIVE_ICALL do in a hot lifted function (port/lifted_live/live_only.h). When the
 * callee's C function returns with EIP at the call's return address the stand-in runs the next segment from there;
 * when the call is not linked (links off, a stop or exit pending, too little host stack, a target with no C function
 * of its own: an import, a stand-in that leaves by lift_leave) or the callee came back with EIP elsewhere (a guest
 * unwind, a jump elsewhere), it returns, and the dispatch loop goes on at EIP: a later return to one of the function's
 * returns enters the stand-in again there (the function table's row). So the guest runs the same instructions in the
 * same order whether a call is linked or not, and the host frames the stand-in holds are only its own and the linked
 * callees': guest state lives in the context and guest memory at every call, the frame holds no lock, allocation or
 * handler, and a LIVE_JMP_STOP longjmp (a fault, the budget) out of a linked callee drops it with the rest (run() longjmps
 * without unwinding: live_main.c). A guest exception or C++ throw is raised by an import (RaiseException and the like),
 * which never links: the chain of linked calls has returned to the dispatch loop before the import runs, so a guest
 * unwind never passes through the stand-in's frame. Every thread has its own context, so the stand-in is reentrant (it
 * keeps nothing but the sites' caches, which live_link_call and live_link_icall update atomically).
 *
 * The stand-in declines (atomic_10340da0 runs from where it was entered, to its next call, then the stand-in comes back
 * at the call's return through the dispatch loop) while the stand-ins are off or this one is skipped, entered anywhere
 * but a start, under a non-default MXCSR or x87 control word or with ST7 in use (native_fp_default), and when the core
 * declines (the frame, the object or a static address unmapped). It hands back (atomic_10340da0 from that instruction)
 * where the core stopped before an unmapped read.
 *
 * Capture: at each start, the frame [S-8, S+0x2c), the object [ESI, ESI+0x1c8) (ECX at the entry), the .data words
 * the function reads (FIXED), the image's three constants (IMAGE), the vtable slots +0x10 and +0x50 and the slot +0x2c
 * of the object at [[+0x18]+0x44] (VCALL), and what the segment reads through EAX: the word at a +0x50 call's return
 * and its pair at 0x120351f0, the block a +0x2c call returned, the three floats 0x103751a0 returned (and the pair the
 * x87 rounding picks: run on copies between fxsave and fxrstor), the dword +0x1d4 of the +0x10 call's return.
 * Pointers: ESP, ECX or ESI, EAX at a return, the vtable and the chain's pointers in memory. */
static void native_steer_x87_atan(uint32_t y, uint32_t x, uint32_t out) {
    LIFT_TX(native_x87_fld_m32)(NATIVE_GP(y));
    LIFT_TX(native_x87_fld_m32)(NATIVE_GP(x));
    LIFT_TX(native_x87_fpatan)(NULL);
    LIFT_TX(native_x87_fstp_m32)(NATIVE_GP(out));
}

static void native_steer_x87_fistp(uint32_t src, uint32_t dst) {
    LIFT_TX(native_x87_fld_m32)(NATIVE_GP(src));
    LIFT_TX(native_x87_fistp_m32)(NATIVE_GP(dst));
}

static int native_steer_start(uint32_t eip) {
    uint32_t k;
    if (eip == NATIVE_STEER_ENTRY) return 1;
    for (k = 0u; k < NATIVE_STEER_N_SITES; ++k) {
        if (native_steer_resume[k] == eip) return 1;
    }
    return 0;
}

/* [0] segments that ended at the ret, [1] at a call that was linked and came back to its return (the stand-in went
 * on), [2] at a call left to the dispatch loop (not linked), [3] linked calls that came back with EIP elsewhere (the
 * stand-in returned), [4] segments handed back at an instruction (an unmapped read). */
static volatile __int64 steer_stats[5];

void live_native_steer_stats(uint64_t out[5]) {
    unsigned k;
    for (k = 0u; k < 5u; ++k) {
        out[k] = (uint64_t)steer_stats[k];
    }
}

static void cap_10340da0(lift_ctx *c) {
    uint64_t call = (uint64_t)_InterlockedIncrement64(&cap_calls[17]) - 1u;
    const uint32_t eip = c->eip, esp = c->r[LM_ESP], eax = c->r[LM_EAX];
    const uint32_t S = eip == NATIVE_STEER_ENTRY ? esp - 0x28u : esp, obj = eip == NATIVE_STEER_ENTRY ? c->r[LM_ECX] : c->r[LM_ESI];
    uint32_t vt, p;
    cap_case k;
    if (!cap_wanted(17u, call)) {
        return;
    }
    cap_init(&k);
    cap_range(&k, c->pt, S - 8u, 0x34u, 0u);
    cap_range(&k, c->pt, obj, NATIVE_STEER_OBJ, 0u);
    cap_range(&k, c->pt, 0x11bd16dcu, 2u, NATIVE_RANGE_FIXED);
    cap_range(&k, c->pt, 0x11bd193cu, 0xcu, NATIVE_RANGE_FIXED);
    cap_range(&k, c->pt, 0x11bd1b20u, 1u, NATIVE_RANGE_FIXED);
    cap_range(&k, c->pt, NATIVE_STEER_ANGLE, 4u, NATIVE_RANGE_IMAGE);
    cap_range(&k, c->pt, NATIVE_STEER_SCALE, 4u, NATIVE_RANGE_IMAGE);
    cap_range(&k, c->pt, NATIVE_STEER_ONE, 4u, NATIVE_RANGE_IMAGE);
    if (k.bad) {
        cap_write(c, 17u, call, &k);
        return;
    }
    cap_ptr(&k, NATIVE_PTR_REG, LM_ESP);
    cap_ptr(&k, NATIVE_PTR_REG, eip == NATIVE_STEER_ENTRY ? LM_ECX : LM_ESI);
    vt = native_rd32(obj);
    if (native_mapped(c->pt, vt + 0x10u, 4u) && native_mapped(c->pt, vt + 0x50u, 4u)) {
        cap_range(&k, c->pt, vt + 0x10u, 4u, NATIVE_RANGE_VCALL);
        cap_range(&k, c->pt, vt + 0x50u, 4u, NATIVE_RANGE_VCALL);
        cap_ptr(&k, NATIVE_PTR_MEM, obj);
    }
    p = native_rd32(obj + 0x18u); /* C: [[+0x18]+0x44], its vtable's +0x2c */
    if (p != 0u && native_mapped(c->pt, p + 0x44u, 4u)) {
        const uint32_t o44 = native_rd32(p + 0x44u);
        cap_range(&k, c->pt, p + 0x44u, 4u, 0u);
        cap_ptr(&k, NATIVE_PTR_MEM, obj + 0x18u);
        if (native_mapped(c->pt, o44, 4u) && native_mapped(c->pt, native_rd32(o44) + 0x2cu, 4u)) {
            cap_range(&k, c->pt, o44, 4u, 0u);
            cap_range(&k, c->pt, native_rd32(o44) + 0x2cu, 4u, NATIVE_RANGE_VCALL);
            cap_ptr(&k, NATIVE_PTR_MEM, p + 0x44u);
            cap_ptr(&k, NATIVE_PTR_MEM, o44);
        }
    }
    switch (eip) {
    case 0x10340e68u: /* after +0x50: the word */
        if (native_mapped(c->pt, eax, 2u)) {
            cap_range(&k, c->pt, eax, 2u, 0u);
            cap_ptr(&k, NATIVE_PTR_REG, LM_EAX);
        }
        break;
    case 0x10340f31u: /* after +0x50: the word and its pair */
    case 0x10341094u:
    case 0x10341053u:
        if (native_mapped(c->pt, eax, 2u)) {
            const uint32_t w = (uint32_t)*(const uint16_t *)NATIVE_GP(eax);
            cap_range(&k, c->pt, eax, 2u, 0u);
            cap_ptr(&k, NATIVE_PTR_REG, LM_EAX);
            cap_range(&k, c->pt, NATIVE_STEER_PAIRS + 8u * w, 8u, NATIVE_RANGE_FIXED);
        }
        break;
    case 0x103410d9u: /* after +0x2c: the block it returned */
        if (native_mapped(c->pt, eax + 0x24u, 0x18u)) {
            cap_range(&k, c->pt, eax + 0x24u, 0x18u, 0u);
            cap_ptr(&k, NATIVE_PTR_REG, LM_EAX);
        }
        break;
    case 0x10340f91u: /* after 0x103751a0: its three floats, and the pair the rounding picks (0x10340f91..0x10340fef) */
        if (native_mapped(c->pt, eax, 0xcu)) {
            __declspec(align(16)) uint8_t fx[512];
            uint32_t a, b, t, w;
            int32_t i;
            __m128 x0, x1;
            cap_range(&k, c->pt, eax, 0xcu, 0u);
            cap_ptr(&k, NATIVE_PTR_REG, LM_EAX);
            if (!native_fp_default()) { /* an unmasked exception would trap here: the record goes without the pair */
                break;
            }
            _fxsave64(fx);
            x1 = _mm_sub_ss(native_steer_ld(eax), native_steer_ld(S + 8u));
            x0 = _mm_sub_ss(native_steer_ld(eax + 8u), native_steer_ld(S + 0x18u));
            _mm_store_ss((float *)&a, x1);
            _mm_store_ss((float *)&b, x0);
            x1 = _mm_add_ss(_mm_mul_ss(x1, x1), _mm_mul_ss(x0, x0));
            if (_mm_comigt_ss(x1, native_steer_ld(S + 0x14u))) {
                LIFT_TX(native_x87_fld_m32)(&a);
                LIFT_TX(native_x87_fld_m32)(&b);
                LIFT_TX(native_x87_fpatan)(NULL);
                LIFT_TX(native_x87_fstp_m32)(&t);
                _mm_store_ss((float *)&t, _mm_mul_ss(_mm_load_ss((const float *)&t), native_steer_ld(NATIVE_STEER_SCALE)));
                LIFT_TX(native_x87_fld_m32)(&t);
                LIFT_TX(native_x87_fistp_m32)(&i);
                w = (uint32_t)i & 0xffffu;
                cap_range(&k, c->pt, NATIVE_STEER_PAIRS + 8u * w, 8u, NATIVE_RANGE_FIXED);
            }
            _fxrstor64(fx);
        }
        break;
    case 0x103411b4u: /* after +0x10: its +0x1d4 */
        if (native_mapped(c->pt, eax + 0x1d4u, 4u)) {
            cap_range(&k, c->pt, eax + 0x1d4u, 4u, 0u);
            cap_ptr(&k, NATIVE_PTR_REG, LM_EAX);
        }
        break;
    default:
        break;
    }
    cap_write(c, 17u, call, &k);
}

/* The arithmetic flags at the core's stop (steer_blend.h fl_kind), as the lifted helpers set them. */
static void native_steer_flags(lift_ctx *c, const native_steer_out *o) {
    switch (o->fl_kind) {
    case NATIVE_STEER_FL_KEEP:
        break;
    case NATIVE_STEER_FL_LOGIC8:
        (void)lift_logic8(c, o->fl_a);
        break;
    case NATIVE_STEER_FL_LOGIC32:
        (void)lift_logic32(c, o->fl_a);
        break;
    case NATIVE_STEER_FL_SUB8:
        (void)lift_sub8(c, o->fl_a, o->fl_b);
        break;
    case NATIVE_STEER_FL_SUB16:
        (void)lift_sub16(c, o->fl_a, o->fl_b);
        break;
    case NATIVE_STEER_FL_SUB32:
        (void)lift_sub32(c, o->fl_a, o->fl_b);
        break;
    case NATIVE_STEER_FL_ADD32:
        (void)lift_add32(c, o->fl_a, o->fl_b);
        break;
    default: /* comiss: bits 15..8 SF:ZF:0:AF:0:PF:1:CF, bit 0 OF */
        c->cf = (uint8_t)((o->fl_a >> 8) & 1u);
        c->pf = (uint8_t)((o->fl_a >> 10) & 1u);
        c->af = (uint8_t)((o->fl_a >> 12) & 1u);
        c->zf = (uint8_t)((o->fl_a >> 14) & 1u);
        c->sf = (uint8_t)((o->fl_a >> 15) & 1u);
        c->of = (uint8_t)(o->fl_a & 1u);
        break;
    }
}

void live_native_10340da0(lift_ctx *c) {
    static volatile uint32_t sites[NATIVE_STEER_N_SITES];   /* the direct calls' caches (live_link_call) */
    static volatile uint64_t isites[NATIVE_STEER_N_SITES];  /* the virtual calls' (live_link_icall) */
    native_steer_out o;
    if (!native_steer_start(c->eip) || !native_on_k(17u)) {
        if (cap_file != INVALID_HANDLE_VALUE && native_steer_start(c->eip)) {
            cap_10340da0(c);
        }
        atomic_10340da0(c);
        return;
    }
    for (;;) {
        if (cap_file != INVALID_HANDLE_VALUE) {
            cap_10340da0(c);
        }
        if (!native_fp_default() || !native_steer_run(c->pt, c->eip, c->r, (const uint8_t(*)[16])c->xmm, &o)) {
            native_count(35u);
            atomic_10340da0(c);
            return;
        }
        native_count(34u);
        memcpy(c->r, o.r, sizeof o.r);
        memcpy(c->xmm, o.xmm, sizeof o.xmm);
        native_steer_flags(c, &o);
        c->eip = o.eip;
        if (o.end == NATIVE_STEER_END_RET) {
            _InterlockedIncrement64(&steer_stats[0]);
            return;
        }
        if (o.end == NATIVE_STEER_END_HAND) {
            _InterlockedIncrement64(&steer_stats[4]);
            atomic_10340da0(c);
            return;
        }
        if (!(o.direct ? live_link_call(c, &sites[o.site], o.eip) : live_link_icall(c, &isites[o.site]))) {
            _InterlockedIncrement64(&steer_stats[2]);
            return; /* the dispatch loop makes the call */
        }
        if (c->eip != native_steer_resume[o.site]) {
            _InterlockedIncrement64(&steer_stats[3]);
            return; /* the dispatch loop goes on at c->eip */
        }
        _InterlockedIncrement64(&steer_stats[1]);
    }
}

/* ---- 0x112c1130: VFS name-table lookup (vfs_name_find.h) ---------------------------------------------------------
 * Capture at the entry: the frame [esp0 - 44, esp0 + 8), [this, this + 12), [arg1, arg1 + 4), [key + 8, key + 12),
 * the C-string up to and including its NUL byte, and each probed slot [slot, slot + 4) up to key or empty_name.
 * Pointers: ESP, ECX, [esp0 + 4] (arg1), arg1 (key), key + 8 (str), this (items), matched slot, and this + 8
 * (when empty_name == key). */
static void cap_112c1130(lift_ctx *c) {
    uint64_t call = (uint64_t)_InterlockedIncrement64(&cap_calls[18]) - 1u;
    uint32_t esp0 = c->r[LM_ESP], this_ptr = c->r[LM_ECX], arg1, key, str, p, str_len = 0u;
    uint32_t items, bucket_count, empty_name, start, i, slot, slot_name;
    uint16_t lo16 = 0u, hi16 = 0u;
    cap_case *kc;
    if (!cap_wanted(18u, call)) {
        return;
    }
    kc = malloc(sizeof *kc);
    if (kc == NULL) {
        _InterlockedIncrement64(&cap_skipped[18]);
        return;
    }
    cap_init(kc);
    kc->rg = malloc(CAP_PAIRS_RANGES * sizeof *kc->rg);
    kc->ptr = malloc(CAP_PAIRS_PTRS * sizeof *kc->ptr);
    kc->rg_cap = CAP_PAIRS_RANGES;
    kc->ptr_cap = CAP_PAIRS_PTRS;
    if (kc->rg == NULL || kc->ptr == NULL) {
        _InterlockedIncrement64(&cap_skipped[18]);
        goto done;
    }
    if (esp0 < NATIVE_VFS_FIND_BELOW) {
        kc->bad = 1;
        cap_write(c, 18u, call, kc);
        goto done;
    }
    cap_range(kc, c->pt, esp0 - NATIVE_VFS_FIND_BELOW, NATIVE_VFS_FIND_FRAME, 0u);
    cap_range(kc, c->pt, this_ptr, 12u, 0u);
    if (kc->bad) {
        cap_write(c, 18u, call, kc);
        goto done;
    }
    cap_ptr(kc, NATIVE_PTR_REG, LM_ESP);
    cap_ptr(kc, NATIVE_PTR_REG, LM_ECX);
    arg1 = native_rd32(esp0 + 4u);
    cap_range(kc, c->pt, arg1, 4u, 0u);
    if (kc->bad) {
        cap_write(c, 18u, call, kc);
        goto done;
    }
    cap_ptr(kc, NATIVE_PTR_MEM, esp0 + 4u);
    key = native_rd32(arg1);
    cap_range(kc, c->pt, (uint32_t)(key + 8u), 4u, 0u);
    if (kc->bad) {
        cap_write(c, 18u, call, kc);
        goto done;
    }
    cap_ptr(kc, NATIVE_PTR_MEM, arg1);
    str = native_rd32((uint32_t)(key + 8u));
    cap_ptr(kc, NATIVE_PTR_MEM, (uint32_t)(key + 8u));
    p = str;
    for (;;) {
        uint8_t b;
        if (str_len >= CAP_STR_CASE_BYTES || !native_mapped(c->pt, p, 1u)) {
            kc->bad = 1;
            cap_write(c, 18u, call, kc);
            goto done;
        }
        b = *NATIVE_GP(p);
        ++str_len;
        if (b == 0u) {
            break;
        }
        {
            uint16_t ext = (uint16_t)((b & 0x80u) ? (b | 0xff00u) : b);
            if (((str_len - 1u) & 1u) == 0u) {
                lo16 = (uint16_t)(lo16 + ext);
            } else {
                hi16 = (uint16_t)(hi16 + ext);
            }
        }
        if (p == 0xffffffffu) {
            kc->bad = 1;
            cap_write(c, 18u, call, kc);
            goto done;
        }
        ++p;
    }
    cap_range(kc, c->pt, str, str_len, 0u);
    items = native_rd32(this_ptr);
    bucket_count = native_rd32(this_ptr + 4u);
    empty_name = native_rd32(this_ptr + 8u);
    if (bucket_count == 0u || bucket_count >= 0x20000000u) {
        kc->bad = 1;
        cap_write(c, 18u, call, kc);
        goto done;
    }
    cap_ptr(kc, NATIVE_PTR_MEM, this_ptr);
    if (empty_name == key) {
        cap_ptr(kc, NATIVE_PTR_MEM, (uint32_t)(this_ptr + 8u));
    }
    start = (((uint32_t)hi16 << 16) | (uint32_t)lo16) % bucket_count;
    for (i = 0u; i < bucket_count && !kc->bad; ++i) {
        uint32_t idx = start + i;
        if (idx >= bucket_count) {
            idx -= bucket_count;
        }
        slot = (uint32_t)(items + (idx << 3));
        cap_range(kc, c->pt, slot, 4u, 0u);
        if (kc->bad) {
            break;
        }
        slot_name = native_rd32(slot);
        if (slot_name == key) {
            cap_ptr(kc, NATIVE_PTR_MEM, slot);
            break;
        }
        if (slot_name == empty_name) {
            break;
        }
        if (kc->n > kc->rg_cap - 8u) {
            cap_merge(kc);
            if (kc->n > kc->rg_cap - 8u) {
                kc->bad = 1;
            }
        }
    }
    cap_write(c, 18u, call, kc);
done:
    if (kc->rg != kc->rg_own) free(kc->rg);
    if (kc->ptr != kc->ptr_own) free(kc->ptr);
    free(kc);
}

void live_native_112c1130(lift_ctx *c) {
    native_vfs_find_out o;
    const uint32_t esp0 = c->r[LM_ESP];
    if (c->eip == NATIVE_VFS_FIND_ENTRY && cap_file != INVALID_HANDLE_VALUE) {
        cap_112c1130(c);
    }
    if (c->eip != NATIVE_VFS_FIND_ENTRY || !native_on_k(18u)) {
        atomic_112c1130(c);
        return;
    }
    if (!native_vfs_find_run(c->pt, c->r[LM_ECX], esp0, &o)) {
        native_count(37u);
        atomic_112c1130(c);
        return;
    }
    native_count(36u);
    c->r[LM_EAX] = o.eax;
    c->r[LM_ECX] = o.ecx;
    c->r[LM_EDX] = o.edx;
    (void)lift_add32(c, esp0 - 8u, 8u); /* 0x112c11fb / 0x112c1208 add esp, 8: the flags at the ret */
    c->eip = native_rd32(esp0);         /* 0x112c11fe / 0x112c120b ret 4: the stack was found mapped */
    c->r[LM_ESP] = esp0 + 8u;
}

/* ---- 0x112da500: VFS mount-table refresh (vfs_refresh.h) -------------------------------------------------
 * Segmented stand-in: it makes 38 of the function's 53 calls (same protocol as live_native_10340da0; no x87 or SSE), and
 * the core runs the other 15, to two leaves. */
static volatile __int64 vfs_stats[5];

void live_native_vfs_stats(uint64_t out[5]) {
    unsigned k;
    for (k = 0u; k < 5u; ++k) {
        out[k] = (uint64_t)vfs_stats[k];
    }
}

static void cap_vfs_tls(cap_case *k, uint8_t *const *pt, uint32_t fs_base, uint32_t ecx_off) {
    if (fs_base != 0u && fs_base <= 0xffffffffu - 0x2cu && native_mapped(pt, fs_base + 0x2cu, 4u)) {
        uint32_t arr = native_rd32(fs_base + 0x2cu);
        cap_range(k, pt, fs_base + 0x2cu, 4u, 0u);
        cap_ptr(k, NATIVE_PTR_MEM, fs_base + 0x2cu);
        if (native_mapped(pt, arr + ecx_off, 4u)) {
            uint32_t blk = native_rd32(arr + ecx_off);
            cap_range(k, pt, arr + ecx_off, 4u, 0u);
            cap_ptr(k, NATIVE_PTR_MEM, arr + ecx_off);
            if (native_mapped(pt, blk + 4u, 4u)) {
                cap_range(k, pt, blk + 4u, 4u, 0u);
            }
        }
    }
}

/* What 0x112da616..0x112da62e read of the tree node (nothing of the list's end, [0x12032a34]): its key [node + 0x10] and
 * [[[[node + 0x14] + 4]] + 0x10]. */
static void cap_vfs_node(cap_case *k, uint8_t *const *pt, uint32_t node) {
    static const uint32_t off[3] = {4u, 0u, 0x10u};
    uint32_t at = node + 0x14u, j;
    if (node == native_rd32(0x12032a34u) || !native_mapped(pt, node + 0x10u, 8u)) {
        return;
    }
    cap_range(k, pt, node + 0x10u, 4u, 0u);
    for (j = 0u; native_mapped(pt, at, 4u); ++j) {
        cap_range(k, pt, at, 4u, 0u);
        cap_ptr(k, NATIVE_PTR_MEM, at);
        if (j == 3u) {
            return;
        }
        at = native_rd32(at) + off[j];
    }
}

/* The table at tbl (ESI) and the slots the probe loops read from slot i on, up to the first that holds the key [S + 0x10] or
 * the table's empty key: i is in the second loop, which ends at slot hash, when second is not 0, else in the first, which ends
 * at the table's end and is followed by the second. */
static void cap_vfs_probe(cap_case *k, uint8_t *const *pt, uint32_t tbl, uint32_t S, uint32_t i, uint32_t hash, int second) {
    uint32_t slots, count, empty, key, lo, end, v;
    cap_range(k, pt, tbl, 12u, 0u);
    cap_ptr(k, NATIVE_PTR_REG, LM_ESI);
    cap_ptr(k, NATIVE_PTR_MEM, tbl);
    if (k->bad) {
        return;
    }
    slots = native_rd32(tbl);
    count = native_rd32(tbl + 4u);
    empty = native_rd32(tbl + 8u);
    key = native_rd32(S + 0x10u);
    for (;; i = 0u, second = 1) {
        end = second ? hash : count;
        for (lo = i; i < end; ++i) {
            if (!native_mapped(pt, slots + 8u * i, 8u)) {
                k->bad = 1;
                return;
            }
            v = native_rd32(slots + 8u * i);
            if (v == key || v == empty) {
                cap_range(k, pt, slots + 8u * lo, 8ull * (i - lo + 1u), 0u);
                return;
            }
        }
        cap_range(k, pt, slots + 8u * lo, 8ull * (end > lo ? end - lo : 0u), 0u);
        if (second) {
            return;
        }
    }
}

/* A start's record holds what its segment reads and writes: vfs_refresh.h has the segments. */
static void cap_112da500(lift_ctx *c) {
    uint64_t call = (uint64_t)_InterlockedIncrement64(&cap_calls[19]) - 1u;
    const uint32_t eip = c->eip, esp = c->r[LM_ESP], eax = c->r[LM_EAX], ebx = c->r[LM_EBX], esi = c->r[LM_ESI];
    uint32_t S = 0u, k_i;
    cap_case k;
    if (!cap_wanted(19u, call)) {
        return;
    }
    if (eip == NATIVE_VFS_ENTRY) {
        S = esp - 0x8cu;
    } else {
        for (k_i = 0u; k_i < NATIVE_VFS_N_SITES && native_vfs_resume[k_i] != eip; ++k_i) {
        }
        if (k_i == NATIVE_VFS_N_SITES ||
            (native_vfs_leaf_site(k_i) && call >= CAP_VFS_FIRST && call % CAP_VFS_LEAF_EVERY != 0u)) {
            return;
        }
        S = esp - (uint32_t)native_vfs_s_off[k_i];
    }
    cap_init(&k);
    if (S < 0x14u) {
        k.bad = 1;
        cap_write(c, 19u, call, &k);
        return;
    }
    cap_range(&k, c->pt, S - 0x14u, 0xa4u, 0u);
    cap_range(&k, c->pt, 0x12125644u, 4u, NATIVE_RANGE_FIXED);
    cap_range(&k, c->pt, 0x12032a3cu, 4u, NATIVE_RANGE_FIXED);
    cap_range(&k, c->pt, 0x12032a34u, 4u, NATIVE_RANGE_FIXED);
    cap_range(&k, c->pt, 0x12032b00u, 4u, NATIVE_RANGE_FIXED);
    cap_range(&k, c->pt, 0x119e1224u, 12u, NATIVE_RANGE_FIXED);
    cap_range(&k, c->pt, 0x12031f14u, 1u, NATIVE_RANGE_FIXED);
    cap_range(&k, c->pt, 0x12032940u, 4u, NATIVE_RANGE_FIXED);
    cap_range(&k, c->pt, 0x12032934u, 12u, NATIVE_RANGE_FIXED);
    if (k.bad) {
        cap_write(c, 19u, call, &k);
        return;
    }
    cap_ptr(&k, NATIVE_PTR_REG, LM_ESP);
    switch (eip) {
    case 0x112da50eu:
        cap_range(&k, c->pt, eax + 4u, 4u, 0u);
        cap_ptr(&k, NATIVE_PTR_REG, LM_EAX);
        break;
    case 0x112da521u:
        cap_range(&k, c->pt, eax + 4u, 4u, 0u);
        cap_range(&k, c->pt, ebx, 12u, 0u);
        cap_ptr(&k, NATIVE_PTR_REG, LM_EAX);
        cap_ptr(&k, NATIVE_PTR_REG, LM_EBX);
        if (native_mapped(c->pt, ebx, 12u)) {
            uint32_t cnt = native_rd32(ebx + 4u), buf = native_rd32(ebx + 8u);
            if (buf != 0u && cnt != 0u && native_mapped(c->pt, buf, 16ull * cnt)) {
                cap_range(&k, c->pt, buf, 16ull * cnt, 0u);
                cap_ptr(&k, NATIVE_PTR_MEM, ebx + 8u);
            }
        }
        break;
    case 0x112da54au: /* the copy loop, from the old array [S + 0x24] to the new one */
    case 0x112da581u:
        cap_range(&k, c->pt, ebx, 12u, 0u);
        cap_ptr(&k, NATIVE_PTR_REG, LM_EBX);
        cap_ptr(&k, NATIVE_PTR_REG, LM_ESI);
        cap_ptr(&k, NATIVE_PTR_REG, eip == 0x112da54au ? LM_EAX : LM_EDI);
        cap_ptr(&k, NATIVE_PTR_MEM, ebx + 8u);
        cap_ptr(&k, NATIVE_PTR_MEM, S + 0x24u);
        if (!k.bad) {
            uint64_t len = 16ull * native_rd32(ebx + 4u);
            cap_range(&k, c->pt, native_rd32(S + 0x24u), len, 0u);
            cap_range(&k, c->pt, eip == 0x112da54au ? eax : native_rd32(ebx + 8u), len, 0u);
        }
        break;
    case 0x112da5d2u:
        cap_vfs_tls(&k, c->pt, c->env.fs_base, native_rd32(0x12125644u) * 4u);
        if (native_mapped(c->pt, eax, 4u)) {
            uint32_t p = native_rd32(eax);
            cap_range(&k, c->pt, eax, 4u, 0u);
            cap_ptr(&k, NATIVE_PTR_REG, LM_EAX);
            if (native_mapped(c->pt, p, 4u)) {
                cap_range(&k, c->pt, p, 4u, 0u);
                cap_ptr(&k, NATIVE_PTR_MEM, eax);
                cap_ptr(&k, NATIVE_PTR_MEM, p);
                cap_vfs_node(&k, c->pt, native_rd32(p));
            }
        }
        break;
    case 0x112da8b2u:
        cap_vfs_tls(&k, c->pt, c->env.fs_base, native_rd32(S + 0x1cu));
        cap_ptr(&k, NATIVE_PTR_MEM, S + 0x28u);
        cap_vfs_node(&k, c->pt, native_rd32(S + 0x28u));
        break;
    case 0x112da623u:
    case 0x112da907u:
    case 0x112da935u:
        cap_ptr(&k, NATIVE_PTR_REG, LM_ESI);
        cap_vfs_node(&k, c->pt, esi);
        break;
    case 0x112da672u:
    case 0x112da699u:
    case 0x112da6a2u:
    case 0x112da6b7u:
    case 0x112da6bfu:
    case 0x112da6f4u:
    case 0x112da6fdu:
    case 0x112da712u:
    case 0x112da71au:
    case 0x112da8d8u:
        if (eip == 0x112da672u) {
            uint32_t count = native_mapped(c->pt, esi + 4u, 4u) ? native_rd32(esi + 4u) : 0u;
            uint32_t hash = count != 0u ? eax % count : 0u;
            cap_vfs_probe(&k, c->pt, esi, S, hash, hash, 0);
        } else if (eip != 0x112da8d8u) {
            cap_vfs_probe(&k, c->pt, esi, S, ebx, native_rd32(S + 0x20u), eip >= 0x112da6f4u);
        } else if (native_mapped(c->pt, esi, 4u)) { /* the slot the key went to; its value is still to be written */
            cap_range(&k, c->pt, esi, 4u, 0u);
            cap_range(&k, c->pt, native_rd32(esi) + c->r[LM_EDI], 8u, 0u);
            cap_ptr(&k, NATIVE_PTR_REG, LM_ESI);
            cap_ptr(&k, NATIVE_PTR_MEM, esi);
        }
        /* fall through: a probe that finds a slot goes on at 0x112da74c (r_25), which reads [S+0x18] */
    case 0x112da74cu:
    case 0x112da947u:
    case 0x112da76au:
    case 0x112da77du:
    case 0x112da7b2u:
    case 0x112da9a2u:
    case 0x112da7f7u:
    case 0x112da80fu:
    case 0x112da816u:
    case 0x112da990u:
    case 0x112da9e4u: {
        uint32_t s18 = native_rd32(S + 0x18u), s24 = native_rd32(S + 0x24u);
        cap_vfs_tls(&k, c->pt, c->env.fs_base, native_rd32(S + 0x1cu));
        if (native_mapped(c->pt, s18, 4u)) {
            uint32_t p18 = native_rd32(s18);
            cap_range(&k, c->pt, s18, 4u, 0u);
            cap_ptr(&k, NATIVE_PTR_MEM, S + 0x18u);
            if (native_mapped(c->pt, p18, 0x20u)) {
                cap_range(&k, c->pt, p18, 0x20u, 0u);
                cap_ptr(&k, NATIVE_PTR_MEM, s18);
            }
        }
        if (native_mapped(c->pt, s24, 4u)) {
            uint32_t obj = native_rd32(s24);
            cap_range(&k, c->pt, s24, 4u, 0u);
            cap_ptr(&k, NATIVE_PTR_MEM, S + 0x24u);
            if (native_mapped(c->pt, obj, 0x18u)) {
                uint32_t vt = native_rd32(obj);
                cap_range(&k, c->pt, obj, 0x18u, 0u);
                cap_ptr(&k, NATIVE_PTR_MEM, s24);
                if (native_mapped(c->pt, vt + 4u, 0x10u)) {
                    cap_range(&k, c->pt, vt + 4u, 4u, NATIVE_RANGE_VCALL);
                    cap_range(&k, c->pt, vt + 0xcu, 4u, NATIVE_RANGE_VCALL);
                    cap_range(&k, c->pt, vt + 0x10u, 4u, NATIVE_RANGE_VCALL);
                    cap_ptr(&k, NATIVE_PTR_MEM, obj);
                }
            }
        }
        if (eip == 0x112da7f7u || eip == 0x112da80fu || eip == 0x112da9a2u || eip == 0x112da9e4u) {
            if (native_mapped(c->pt, esi, 0x18u)) {
                uint32_t vt = native_rd32(esi);
                cap_range(&k, c->pt, esi, 0x18u, 0u);
                cap_ptr(&k, NATIVE_PTR_REG, LM_ESI);
                if (native_mapped(c->pt, vt + 0xcu, 8u)) {
                    cap_range(&k, c->pt, vt + 0xcu, 4u, NATIVE_RANGE_VCALL);
                    cap_range(&k, c->pt, vt + 0x10u, 4u, NATIVE_RANGE_VCALL);
                    cap_ptr(&k, NATIVE_PTR_MEM, esi);
                }
            }
        }
        break;
    }
    default:
        break;
    }
    cap_write(c, 19u, call, &k);
}

static void native_vfs_flags(lift_ctx *c, const native_vfs_out *o) {
    switch (o->fl_kind) {
    case NATIVE_VFS_FL_KEEP:
        break;
    case NATIVE_VFS_FL_LOGIC8:
        (void)lift_logic8(c, o->fl_a);
        break;
    case NATIVE_VFS_FL_LOGIC32:
        (void)lift_logic32(c, o->fl_a);
        break;
    case NATIVE_VFS_FL_SUB8:
        (void)lift_sub8(c, o->fl_a, o->fl_b);
        break;
    case NATIVE_VFS_FL_SUB32:
        (void)lift_sub32(c, o->fl_a, o->fl_b);
        break;
    case NATIVE_VFS_FL_ADD32:
        (void)lift_add32(c, o->fl_a, o->fl_b);
        break;
    case NATIVE_VFS_FL_SHL32:
        (void)lift_shl32(c, o->fl_a, o->fl_b);
        break;
    default: /* NATIVE_VFS_FL_INC32 */
        (void)lift_inc32(c, o->fl_a);
        break;
    }
}

void live_native_112da500(lift_ctx *c) {
    static volatile uint32_t sites[NATIVE_VFS_N_SITES];
    static volatile uint64_t isites[NATIVE_VFS_N_SITES];
    native_vfs_out o;
    if (!native_vfs_start(c->eip) || !native_on_k(19u)) {
        if (cap_file != INVALID_HANDLE_VALUE && native_vfs_start(c->eip)) {
            cap_112da500(c);
        }
        atomic_112da500(c);
        return;
    }
    for (;;) {
        if (cap_file != INVALID_HANDLE_VALUE) {
            cap_112da500(c);
        }
        if (!native_vfs_run(c->pt, c->env.fs_base, c->eip, c->r, &o)) {
            native_count(39u);
            atomic_112da500(c);
            return;
        }
        native_count(38u);
        memcpy(c->r, o.r, sizeof o.r);
        native_vfs_flags(c, &o);
        c->eip = o.eip;
        if (o.end == NATIVE_VFS_END_RET) {
            _InterlockedIncrement64(&vfs_stats[0]);
            return;
        }
        if (o.end == NATIVE_VFS_END_HAND) {
            _InterlockedIncrement64(&vfs_stats[4]);
            atomic_112da500(c);
            return;
        }
        if (!(o.direct ? live_link_call(c, &sites[o.site], o.eip) : live_link_icall(c, &isites[o.site]))) {
            _InterlockedIncrement64(&vfs_stats[2]);
            return; /* the dispatch loop makes the call */
        }
        if (c->eip != native_vfs_resume[o.site]) {
            _InterlockedIncrement64(&vfs_stats[3]);
            return; /* the dispatch loop goes on at c->eip */
        }
        _InterlockedIncrement64(&vfs_stats[1]);
    }
}

/* ---- 0x112ddee0: VFS name-table insert-or-assign (name_insert.h) -------------------------------------------------
 * Capture: the frame [E - 0x34, E + 0x0c), this [ECX, ECX + 12), [E+4] (arg1), [E+8] (arg2), [key + 8] (string ptr),
 * the NUL-terminated string, and the visited bucket slots along the probe sequence. Full-table rehashes are skipped
 * (k->bad = 1) so recorded cases never need dynamic allocator/recursion replay. */
static volatile __int64 ntbl_stats[4]; /* [0] hits, [1] inserts, [2] declines, [3] probes */

void live_native_ntbl_stats(uint64_t out[4]) {
    unsigned k;
    for (k = 0u; k < 4u; ++k) {
        out[k] = (uint64_t)ntbl_stats[k];
    }
}

static void cap_112ddee0(lift_ctx *c) {
    uint64_t call = (uint64_t)_InterlockedIncrement64(&cap_calls[20]) - 1u;
    uint8_t *const *pt = c->pt;
    const uint32_t esp0 = c->r[LM_ESP], this_ptr = c->r[LM_ECX];
    uint32_t arg1, arg2, key_val, s, hash, count, buckets, empty_key, start_idx, step, len;
    cap_case *k;
    if (!cap_wanted(20u, call)) {
        return;
    }
    k = cap_binds_case();
    if (k == NULL) {
        _InterlockedIncrement64(&cap_skipped[20]);
        return;
    }
    cap_ptr(k, NATIVE_PTR_REG, LM_ESP);
    cap_ptr(k, NATIVE_PTR_REG, LM_ECX);
    if (esp0 < NATIVE_NINS_BELOW) {
        k->bad = 1;
        goto write;
    }
    cap_range(k, pt, esp0 - NATIVE_NINS_BELOW, NATIVE_NINS_FRAME, 0u);
    cap_range(k, pt, this_ptr, 12u, 0u);
    if (k->bad) {
        goto write;
    }
    arg1 = native_rd32(esp0 + 4u);
    arg2 = native_rd32(esp0 + 8u);
    cap_ptr(k, NATIVE_PTR_MEM, esp0 + 4u);
    cap_ptr(k, NATIVE_PTR_MEM, esp0 + 8u);
    cap_range(k, pt, arg1, 4u, 0u);
    cap_range(k, pt, arg2, 4u, 0u);
    if (k->bad) {
        goto write;
    }
    key_val = native_rd32(arg1);
    if (key_val != 0u) {
        cap_ptr(k, NATIVE_PTR_MEM, arg1);
    }
    if (key_val > 0xfffffff4u) {
        k->bad = 1;
        goto write;
    }
    cap_range(k, pt, key_val + 8u, 4u, 0u);
    if (k->bad) {
        goto write;
    }
    s = native_rd32(key_val + 8u);
    if (s != 0u) {
        cap_ptr(k, NATIVE_PTR_MEM, key_val + 8u);
    }
    {
        uint16_t di = 0u, si = 0u;
        for (len = 0u; len < NATIVE_NINS_MAX_STR; ++len) {
            uint8_t ch;
            if ((uint64_t)s + len >= 0x100000000ull || !native_mapped(pt, s + len, 1u)) {
                k->bad = 1;
                goto write;
            }
            ch = NATIVE_GP(s + len)[0];
            if (ch == 0u) {
                ++len;
                break;
            }
            if ((len & 1u) == 0u) {
                di = (uint16_t)(di + (uint16_t)(int16_t)(int8_t)ch);
            } else {
                si = (uint16_t)(si + (uint16_t)(int16_t)(int8_t)ch);
            }
        }
        if (len >= NATIVE_NINS_MAX_STR && NATIVE_GP(s + len - 1u)[0] != 0u) {
            k->bad = 1;
            goto write;
        }
        hash = ((uint32_t)si << 16) | (uint32_t)di;
    }
    cap_range(k, pt, s, len, 0u);
    count = native_rd32(this_ptr + 4u);
    buckets = native_rd32(this_ptr);
    empty_key = native_rd32(this_ptr + 8u);
    if (count == 0u || count >= 0x20000000u || buckets == 0u) {
        k->bad = 1;
        goto write;
    }
    cap_ptr(k, NATIVE_PTR_MEM, this_ptr);
    if (empty_key != 0u && empty_key == key_val) {
        cap_ptr(k, NATIVE_PTR_MEM, this_ptr + 8u);
    }
    start_idx = hash % count;
    for (step = 0u; step < count && !k->bad; ++step) {
        uint32_t idx = start_idx + step;
        uint64_t slot64;
        uint32_t slot, bkey;
        if (idx >= count) {
            idx -= count;
        }
        slot64 = (uint64_t)buckets + (uint64_t)idx * 8u;
        if (slot64 + 8ull > 0x100000000ull) {
            k->bad = 1;
            break;
        }
        slot = (uint32_t)slot64;
        cap_binds_room(k);
        cap_range(k, pt, slot, 8u, 0u);
        if (k->bad) {
            break;
        }
        bkey = native_rd32(slot);
        if (bkey == key_val) {
            if (bkey != 0u) {
                cap_ptr(k, NATIVE_PTR_MEM, slot);
            }
            break;
        }
        if (bkey == empty_key) {
            break;
        }
    }
    if (step == count) {
        k->bad = 1;
    }
write:
    cap_write(c, 20u, call, k);
    cap_binds_free(k);
}

/* The stand-in runs the fast path from entry to `ret 8` and returns (live_ops.NATIVE_RETURNS), as does atomic_112ddee0,
 * to which it hands calls while off, calls entered elsewhere, full-table rehashes, and declined states. */
void live_native_112ddee0(lift_ctx *c) {
    native_nins_out o;
    const uint32_t esp0 = c->r[LM_ESP];
    if (c->eip == NATIVE_NINS_ENTRY && cap_file != INVALID_HANDLE_VALUE) {
        cap_112ddee0(c);
    }
    if (c->eip != NATIVE_NINS_ENTRY || !native_on_k(20u)) {
        atomic_112ddee0(c);
        return;
    }
    if (!native_nins_run(c->pt, c->r[LM_ECX], esp0, &o)) {
        native_count(41u);
        _InterlockedIncrement64(&ntbl_stats[2]);
        atomic_112ddee0(c);
        return;
    }
    native_count(40u);
    _InterlockedIncrement64(&ntbl_stats[o.hit ? 0 : 1]);
    _InterlockedExchangeAdd64(&ntbl_stats[3], (__int64)o.probes);
    c->r[LM_EAX] = o.eax;
    c->r[LM_ECX] = o.ecx;
    c->r[LM_EDX] = o.edx;
    (void)lift_add32(c, esp0 - 0x10u, 0x10u); /* 0x112de09a / 0x112de0b5 add esp, 0x10: the flags at the ret */
    c->eip = native_rd32(esp0);               /* ret 8: the frame was found mapped */
    c->r[LM_ESP] = esp0 + 12u;
}

/* ---- 0x100ef2c0: counted byte string from range, with allocator call (string_alloc.h) ------------------------
 * Index 21. Decision-B stand-in: calls 0x100fcc80 via live_link_call. */
static volatile __int64 str8_stats[5];

void live_native_str_alloc_stats(uint64_t out[5]) {
    unsigned k;
    for (k = 0u; k < 5u; ++k) {
        out[k] = (uint64_t)str8_stats[k];
    }
}

static void cap_100ef2c0(lift_ctx *c) {
    uint64_t call = (uint64_t)_InterlockedIncrement64(&cap_calls[21]) - 1u;
    const uint32_t eip = c->eip, esp = c->r[LM_ESP];
    cap_case k;
    if (!cap_wanted(21u, call)) {
        return;
    }
    cap_init(&k);
    cap_range(&k, c->pt, NATIVE_STR8_TERM, 1u, NATIVE_RANGE_FIXED);
    if (eip == NATIVE_STR8_ENTRY) {
        cap_range(&k, c->pt, (uint32_t)(esp - 0x1cu), 0x28u, 0u);
        cap_range(&k, c->pt, c->r[LM_ECX], 12u, 0u);
        if (!k.bad) {
            cap_ptr(&k, NATIVE_PTR_REG, LM_ESP);
            cap_ptr(&k, NATIVE_PTR_REG, LM_ECX);
        }
    } else {
        uint32_t obj = c->r[LM_ESI], cap, begin, end, edx, len = 0u;
        cap_range(&k, c->pt, esp, 0x24u, 0u);
        cap_range(&k, c->pt, obj, 12u, 0u);
        if (!k.bad) {
            cap_ptr(&k, NATIVE_PTR_REG, LM_ESP);
            cap_ptr(&k, NATIVE_PTR_REG, LM_ESI);
            cap = native_rd32(obj);
            begin = native_rd32(esp + 0x1cu);
            end = native_rd32(esp + 0x20u);
            edx = (c->r[LM_EAX] + 8u) & 0xfffffffcu;
            if (begin < end) {
                len = end - begin;
                if (len > CAP_STR_CASE_BYTES) {
                    k.bad = 1;
                } else {
                    cap_range(&k, c->pt, begin, len, 0u);
                    cap_ptr(&k, NATIVE_PTR_MEM, esp + 0x1cu);
                    cap_ptr(&k, NATIVE_PTR_MEM, esp + 0x20u);
                }
            }
            if ((uint64_t)cap + 1u > CAP_STR_CASE_BYTES || (uint64_t)edx + cap >= 0x100000000ull) {
                k.bad = 1;
            } else {
                cap_range(&k, c->pt, (uint32_t)(edx - 4u), 4ull + cap + 1u, 0u);
                if (len > (uint64_t)cap + 1u) {
                    cap_range(&k, c->pt, edx, len, 0u);
                }
                cap_ptr(&k, NATIVE_PTR_REG, LM_EAX);
            }
        }
    }
    cap_write(c, 21u, call, &k);
}

static void native_str8_flags(lift_ctx *c, const native_str8_out *o) {
    switch (o->fl_kind) {
    case NATIVE_STR8_FL_KEEP:
        break;
    case NATIVE_STR8_FL_LOGIC32:
        (void)lift_logic32(c, o->fl_a);
        break;
    case NATIVE_STR8_FL_ADD32:
        (void)lift_add32(c, o->fl_a, o->fl_b);
        break;
    default:
        (void)lift_sub32(c, o->fl_a, o->fl_b);
        break;
    }
}

void live_native_100ef2c0(lift_ctx *c) {
    static volatile uint32_t alloc_site;
    native_str8_out o;
    const int start = c->eip == NATIVE_STR8_ENTRY || c->eip == NATIVE_STR8_RESUME;
    if (!start || !native_on_k(21u)) {
        if (cap_file != INVALID_HANDLE_VALUE && start) {
            cap_100ef2c0(c);
        }
        atomic_100ef2c0(c);
        return;
    }
    for (;;) {
        if (cap_file != INVALID_HANDLE_VALUE) {
            cap_100ef2c0(c);
        }
        if (!native_str8_run(c->pt, c->eip, c->r, &o)) {
            native_count(43u);
            atomic_100ef2c0(c);
            return;
        }
        native_count(42u);
        memcpy(c->r, o.r, sizeof o.r);
        native_str8_flags(c, &o);
        c->eip = o.eip;
        if (o.end == NATIVE_STR8_END_RET) {
            _InterlockedIncrement64(&str8_stats[0]);
            return;
        }
        if (o.end == NATIVE_STR8_END_HAND) {
            _InterlockedIncrement64(&str8_stats[4]);
            atomic_100ef2c0(c);
            return;
        }
        if (!live_link_call(c, &alloc_site, o.eip)) {
            _InterlockedIncrement64(&str8_stats[2]);
            return; /* the dispatch loop makes the call */
        }
        if (c->eip != NATIVE_STR8_RESUME) {
            _InterlockedIncrement64(&str8_stats[3]);
            return; /* the dispatch loop goes on at c->eip */
        }
        _InterlockedIncrement64(&str8_stats[1]);
    }
}

/* ---- 0x100ef330: counted wide string from range, with allocator call (wstring_alloc.h) ----------------------
 * Index 22. Decision-B stand-in: calls 0x100fcc80 via live_link_call. */
static volatile __int64 wstr_stats[5];

void live_native_wstr_alloc_stats(uint64_t out[5]) {
    unsigned k;
    for (k = 0u; k < 5u; ++k) {
        out[k] = (uint64_t)wstr_stats[k];
    }
}

static void cap_100ef330(lift_ctx *c) {
    uint64_t call = (uint64_t)_InterlockedIncrement64(&cap_calls[22]) - 1u;
    const uint32_t eip = c->eip, esp = c->r[LM_ESP];
    cap_case k;
    if (!cap_wanted(22u, call)) {
        return;
    }
    cap_init(&k);
    cap_range(&k, c->pt, NATIVE_WSTR_TERM, 2u, NATIVE_RANGE_FIXED);
    if (eip == NATIVE_WSTR_ENTRY) {
        cap_range(&k, c->pt, (uint32_t)(esp - 0x1cu), 0x28u, 0u);
        cap_range(&k, c->pt, c->r[LM_ECX], 12u, 0u);
        if (!k.bad) {
            cap_ptr(&k, NATIVE_PTR_REG, LM_ESP);
            cap_ptr(&k, NATIVE_PTR_REG, LM_ECX);
        }
    } else {
        uint32_t obj = c->r[LM_EDI], cap, begin, end, esi, nw = 0u;
        uint64_t nbytes = 0u, cap_bytes_w;
        cap_range(&k, c->pt, esp, 0x24u, 0u);
        cap_range(&k, c->pt, obj, 12u, 0u);
        if (!k.bad) {
            cap_ptr(&k, NATIVE_PTR_REG, LM_ESP);
            cap_ptr(&k, NATIVE_PTR_REG, LM_EDI);
            cap = native_rd32(obj);
            begin = native_rd32(esp + 0x1cu);
            end = native_rd32(esp + 0x20u);
            esi = (c->r[LM_EAX] + 8u) & 0xfffffffcu;
            if (begin <= end) {
                nw = (uint32_t)(end - begin + 1u) >> 1;
                nbytes = (uint64_t)nw * 2u;
                if (nbytes > CAP_STR_CASE_BYTES) {
                    k.bad = 1;
                } else if (nw > 0u) {
                    cap_range(&k, c->pt, begin, nbytes, 0u);
                    cap_ptr(&k, NATIVE_PTR_MEM, esp + 0x1cu);
                    cap_ptr(&k, NATIVE_PTR_MEM, esp + 0x20u);
                }
            }
            cap_bytes_w = (uint64_t)cap * 2u + 2u;
            if (cap_bytes_w > CAP_STR_CASE_BYTES || (uint64_t)esi + cap_bytes_w > 0x100000000ull) {
                k.bad = 1;
            } else {
                cap_range(&k, c->pt, (uint32_t)(esi - 4u), 4ull + cap_bytes_w, 0u);
                if (nbytes > cap_bytes_w) {
                    cap_range(&k, c->pt, esi, nbytes, 0u);
                }
                cap_ptr(&k, NATIVE_PTR_REG, LM_EAX);
            }
        }
    }
    cap_write(c, 22u, call, &k);
}

static void native_wstr_flags(lift_ctx *c, const native_wstr_out *o) {
    switch (o->fl_kind) {
    case NATIVE_WSTR_FL_KEEP:
        break;
    case NATIVE_WSTR_FL_LOGIC32:
        (void)lift_logic32(c, o->fl_a);
        break;
    case NATIVE_WSTR_FL_ADD32:
        (void)lift_add32(c, o->fl_a, o->fl_b);
        break;
    case NATIVE_WSTR_FL_INC32:
        c->cf = (uint8_t)o->fl_b;
        (void)lift_inc32(c, o->fl_a);
        break;
    default:
        (void)lift_sub32(c, o->fl_a, o->fl_b);
        break;
    }
}

void live_native_100ef330(lift_ctx *c) {
    static volatile uint32_t alloc_site;
    native_wstr_out o;
    const int start = c->eip == NATIVE_WSTR_ENTRY || c->eip == NATIVE_WSTR_RESUME;
    if (!start || !native_on_k(22u)) {
        if (cap_file != INVALID_HANDLE_VALUE && start) {
            cap_100ef330(c);
        }
        atomic_100ef330(c);
        return;
    }
    for (;;) {
        if (cap_file != INVALID_HANDLE_VALUE) {
            cap_100ef330(c);
        }
        if (!native_wstr_run(c->pt, c->eip, c->r, &o)) {
            native_count(45u);
            atomic_100ef330(c);
            return;
        }
        native_count(44u);
        memcpy(c->r, o.r, sizeof o.r);
        native_wstr_flags(c, &o);
        c->eip = o.eip;
        if (o.end == NATIVE_WSTR_END_RET) {
            _InterlockedIncrement64(&wstr_stats[0]);
            return;
        }
        if (o.end == NATIVE_WSTR_END_HAND) {
            _InterlockedIncrement64(&wstr_stats[4]);
            atomic_100ef330(c);
            return;
        }
        if (!live_link_call(c, &alloc_site, o.eip)) {
            _InterlockedIncrement64(&wstr_stats[2]);
            return; /* the dispatch loop makes the call */
        }
        if (c->eip != NATIVE_WSTR_RESUME) {
            _InterlockedIncrement64(&wstr_stats[3]);
            return; /* the dispatch loop goes on at c->eip */
        }
        _InterlockedIncrement64(&wstr_stats[1]);
    }
}
