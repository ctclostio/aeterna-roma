/*
 * test_x64.c - the game's code translated to x64 (x64_rt.h, x64_stubs.asm) against its lifted functions, in a console
 * process linked against lifted.dll. It starts no game and opens no window: it maps the game's image and runs single
 * functions of it on made-up states. scripts/lift/x64/check_x64.py run builds it and reads its output.
 *
 *     test_x64.exe <image.bin> <game_x64.bin> <stack_bytes.tsv> step|calls <part> <parts> <rounds> <seed> <address>
 *                  <exact> [coverage]
 *
 *     test_x64.exe <image.bin> <game_x64.bin> <stack_bytes.tsv> trace <seed> <epoch> 1 0 <address> 1
 *
 * trace: one run of calls again (the numbers of its DIFF line; of nest with X64_NEST in the environment), both ways
 * instruction by instruction, up to the first one they start from different registers.
 *
 *     test_x64.exe <image.bin> <game_x64.bin> <stack_bytes.tsv> bench <part> <parts> <rounds> <seed> <address> <exact>
 *
 * bench: calls, and each run that both ended alike after BENCH_STEPS instructions or more is made BENCH_RUNS times more
 * each way, timed, with its pages in place. The lifted functions run with their linked calls, as in live.exe.
 *
 *     test_x64.exe <image.bin> <game_x64.bin> <stack_bytes.tsv> cases <part> <parts> <most> <seed> <address> <exact>
 *                  <coverage> <cases.bin>
 *
 * cases: calls the game made, which live.exe --native-capture recorded (port/native/native_cases.h): each of the first
 * <most> of every entry point (0: all) is run both ways from its recorded registers and bytes, compared as calls does,
 * and timed as bench does, a third way with the native stand-ins on. Memory the record does not hold is zero.
 *
 * nest (the same arguments): calls, with imports that do what the runner's do besides returning. They call the guest back
 * (guest_call), up to NEST_CALLS times; go on in a frame above, in the same call or outside of it, as an exception does
 * whose handler is there, by returning elsewhere, by lift_leave or by the C runtime's own jump behind a catch block
 * (0x116bf003); and end the thread. A run that stops inside a nested call stops the ones around it.
 *
 * stop (the same arguments): with the page of the poll word taken away, as guest_interrupt of live_main.c does to stop the
 * guest's threads, every function must leave at its entry with the state it was entered with.
 *
 *     test_x64.exe <image.bin> <game_x64.bin> <stack_bytes.tsv> native|nativebench 0 1 <rounds> <seed> 0 1 [cases.bin]
 *
 * native: the native functions of --x64-native (x64_rt.h) against the same translated code without them, from the
 * resume points they are entered at: <rounds> made-up states of 0x1156d710, and the calls cases.bin recorded there,
 * their array given room so that the loop runs to its end.
 * Compared as calls does, the dead stack below the final ESP aside. nativebench: the recorded calls, or without them a
 * made-up 960 x 540 frame, timed both ways on the core the process is on.
 *
 * address: only that instruction or function (hexadecimal; 0: all). exact: 1 on a performance core, whose undefined flags
 * the lifted code has (docs/lifted_tier.md); 0 elsewhere, where step does not compare them.
 *
 * step: every translated instruction alone, from a random state: the lifted function for one step, then the
 * instruction's x64 code under the processor's trap flag until it reaches the start of another guest instruction or
 * leaves. Both must end at the same guest address with the same state. Where the lifted instruction faults, the x64 code
 * must be handed back with the state it started from; so must an instruction without an x64 form.
 *
 * calls: every function called, and entered at a random instruction, from a random state: once through the lifted
 * functions, once as run() does it with --x64 1. Calls go wherever the code goes; an import returns a made-up value and
 * pops what its stdcall name says. A run the lifted code does not finish in BUDGET instructions or PAGE_CAP pages is
 * left out and counted.
 *
 * Compared: the eight registers, EIP, the status flags and DF, XMM0-7, MXCSR, the x87 state without its last-instruction
 * fields, the imports called with their arguments, and every byte of guest memory. Of whole functions, only the two whose
 * callers read the flags they return (translate.py FLAG_RESULTS) are held to the flags: elsewhere the translation drops
 * them after a return.
 *
 * The lifted hot code runs four two- to five-instruction functions in place of calls to them (live_ops.py INLINE_LEAFS)
 * and does not write their return addresses on the stack. step makes those calls itself. calls lets a dword differ that
 * holds such a return address in the x64 run; a run that differs otherwise is made again an instruction at a time with
 * those calls made, and counts as leaf when that is what the x64 code did. The hot code also compiles ADDPS and
 * MULPS to C that may swap the operands, so of two NaNs it may return the other one: such lanes, x87 registers and
 * dwords of memory that are NaNs in both runs are counted (nan), and a run that stored one is listed (NAN).
 *
 * calls also leaves out, and counts:
 *   landed   control goes to an address no code calls or returns to, which made-up pointers and return addresses do. The
 *            code there may read flags the translation has dropped after a return, for no caller of its functions does. Or
 *            (nest) it returns to the runner from a call it has unwound past.
 *   host     (step also) the lifted code faults on a page of the low 4 GiB that Windows keeps in every process
 *            (0x7ffe0000), which the x64 code reads, as the original does.
 *   env      fnsave or fnstenv ran, and memory or registers differ: the lifted code keeps the address of the last x87
 *            instruction itself, so the image it stores has another one after x64 code.
 *
 * Guest memory: the image at its address, a pool, a stack and a thread block, all of pointer-rich values; any other
 * address outside the first and last 64 KiB gets a page of such values when it is first touched.
 */
#include <windows.h>
#include <immintrin.h>
#include <intrin.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../native/native_cases.h"
#include "live.h"

#define GP(a) ((uint8_t *)(uintptr_t)(uint32_t)(a))
#define IMPORT_BASE 0xfffe0000u
#define IMPORT_STEP 8u
#define RET_SENTINEL 0xfffffff0u
#define RING 16u
#define POOL_LO 0x30000000u
#define POOL_PAGES 16u
#define STACK_LO 0x21000000u
#define STACK_PAGES 4u
#define TEB_LO 0x22000000u
#define BASE_PAGES (POOL_PAGES + STACK_PAGES + 1u)
#define PAGE_CAP 8192u /* other pages a run may touch: a recorded call */
#define PAGES_MADE_UP 1024u /* and a made-up one */
#define BUDGET 50000ull
#define TRANSFERS 200000u
#define BENCH_STEPS 500u
#define BENCH_RUNS 3
#define LINK_ROOM (4u << 20)
#define NEST_CALLS 40u /* in one run */
#define JUMP_TO_CONTINUATION 0x116bf003u
#define MAX_IMPORTS 4096u
#define SHOWN 40u
#define HANG_MS 10000u

/* ---- what x64_rt.h uses of live_main.c ---- */
typedef struct run_level {
    struct run_level *outer;
    uint32_t ceil;
    uint32_t slot; /* where the sentinel is that the call returns to */
    jmp_buf outer_jb;
} run_level;
static __declspec(thread) lift_ctx *g_c;
static __declspec(thread) run_level *g_level;
static __declspec(thread) uint32_t g_ring[RING];
static __declspec(thread) uint64_t g_thread_transfers;
static __declspec(thread) int g_thread_exiting;
static volatile long g_stopping, g_exit_tid;
static void *g_x64_poll;
static uint32_t g_nimp;
static uint16_t *g_pprot;
static DWORD host_prot(uint32_t p) {
    return p;
}
static void die(const char *what) {
    fprintf(stderr, "test_x64: %s (error %lu)\n", what, GetLastError());
    exit(2);
}
static int g_x64;
#include "x64_rt.h"

static const live_core *g_core;
static uint32_t g_image_size, g_epoch, g_import_pop[MAX_IMPORTS];
static uint8_t *g_pristine;
static uint8_t *g_cov, *g_cov_run; /* a byte per lifted instruction: ran in a compared run; ran in this run */
static uint32_t *g_cov_off;
static int g_show; /* X64_SHOW in the environment: print where runs that differ start to, and where recorded calls fault */
static uint8_t *g_step_ok; /* step: a byte per translated instruction: ran to its end both ways with one result */
static const native_case_head *g_case; /* the recorded call being run, or NULL */
static uint32_t g_case_slot, g_case_ret; /* where its return address is on the stack; that address */
static uint32_t g_page_cap = PAGES_MADE_UP, g_transfers = TRANSFERS;
static uint64_t g_budget = BUDGET;

/* ---- made-up values ---- */
static uint32_t mix(uint32_t x) {
    x ^= x >> 16;
    x *= 0x7feb352du;
    x ^= x >> 15;
    x *= 0x846ca68bu;
    return x ^ (x >> 16);
}

static uint32_t value(uint32_t x) {
    const uint32_t v = x >> 4;
    float f;
    switch (x & 15u) {
    case 7u: case 8u: return v & 0xffu;
    case 9u: return 0u;
    case 10u: f = (float)((int)(v % 4000u) - 2000) / 16.0f; memcpy(&x, &f, 4u); return x;
    case 11u: return g_core->fns[v % g_core->n_fns].entry;
    case 12u: return v & 3u;
    case 13u: return mix(x);
    case 14u: return 0xffffffffu - (v & 15u);
    case 15u: return LM_IMAGE_BASE + (v % g_image_size & ~3u);
    default: return POOL_LO + (v % (POOL_PAGES * LM_PAGE - 256u) & ~3u);
    }
}

static void made_page(uint32_t pn, uint32_t *out) {
    const uint32_t base = g_epoch + pn * 0x9e3779b1u;
    uint32_t i;
    if (g_case != NULL) {
        memset(out, 0, LM_PAGE);
        return;
    }
    for (i = 0u; i < LM_PAGE / 4u; ++i) {
        out[i] = value(mix(base + i * 0x85ebca6bu));
    }
    if (pn == TEB_LO >> 12) {
        out[6] = TEB_LO;
    }
}

/* ---- guest memory ---- */
enum { P_FREE, P_HOST, P_IMAGE, P_BASE, P_EXTRA, P_DIRTY };
static uint8_t g_page[1u << 20];
static uint32_t g_base[BASE_PAGES];
static uint8_t *g_base_init;
static uint32_t g_extra[PAGE_CAP], g_n_extra; /* pages beyond the base ones: made-up, or of the image and written to */
static uint8_t *g_after[2];                   /* BASE_PAGES + PAGE_CAP pages: each written page as the run left it */
static uint8_t g_written[2][BASE_PAGES + PAGE_CAP];
static volatile int g_overflow;

static int page_in(uint64_t where, int write) {
    const uint32_t pn = (uint32_t)(where >> 12);
    DWORD old;
    if (where < 0x10000u || where >= 0xffff0000u) {
        return 0;
    }
    if (g_page[pn] == P_FREE) {
        if (g_n_extra >= g_page_cap) {
            g_overflow = 1;
            return 0;
        }
        if (VirtualAlloc(GP(pn << 12), LM_PAGE, MEM_COMMIT, PAGE_READWRITE) == NULL) {
            die("cannot commit a guest page");
        }
        made_page(pn, (uint32_t *)GP(pn << 12));
        g_page[pn] = P_EXTRA;
    } else if (g_page[pn] == P_IMAGE && write && g_n_extra < g_page_cap) {
        VirtualProtect(GP(pn << 12), LM_PAGE, PAGE_READWRITE, &old);
        g_page[pn] = P_DIRTY;
    } else {
        g_overflow |= g_page[pn] == P_IMAGE && write;
        return 0;
    }
    g_extra[g_n_extra++] = pn;
    return 1;
}

/* Page i of the run as it was before it. */
static const uint8_t *page_before(uint32_t i) {
    static uint32_t made[LM_PAGE / 4u];
    const uint32_t pn = i < BASE_PAGES ? g_base[i] : g_extra[i - BASE_PAGES];
    if (i < BASE_PAGES) {
        return g_base_init + i * LM_PAGE;
    }
    if (g_page[pn] == P_DIRTY) {
        return g_pristine + ((pn << 12) - LM_IMAGE_BASE);
    }
    made_page(pn, made);
    return (const uint8_t *)made;
}

/* Keeps what run w wrote and puts every page back. */
static void memory_after(int w) {
    uint32_t i;
    for (i = 0u; i < BASE_PAGES + g_n_extra; ++i) {
        const uint32_t pn = i < BASE_PAGES ? g_base[i] : g_extra[i - BASE_PAGES];
        const uint8_t *init = page_before(i);
        g_written[w][i] = memcmp(GP(pn << 12), init, LM_PAGE) != 0;
        if (g_written[w][i]) {
            memcpy(g_after[w] + (size_t)i * LM_PAGE, GP(pn << 12), LM_PAGE);
            memcpy(GP(pn << 12), init, LM_PAGE);
        }
    }
    for (; i < BASE_PAGES + PAGE_CAP && w == 0; ++i) {
        g_written[0][i] = 0u; /* pages only the second run may touch */
    }
}

static void memory_done(void) {
    uint32_t i;
    DWORD old;
    for (i = 0u; i < g_n_extra; ++i) {
        const uint32_t pn = g_extra[i];
        if (g_page[pn] == P_DIRTY) {
            VirtualProtect(GP(pn << 12), LM_PAGE, PAGE_READONLY, &old);
            g_page[pn] = P_IMAGE;
        } else {
            VirtualFree(GP(pn << 12), LM_PAGE, MEM_DECOMMIT);
            g_page[pn] = P_FREE;
        }
    }
    g_n_extra = 0u;
    g_overflow = 0;
}

static uint32_t img32(uint32_t rva) {
    uint32_t v;
    memcpy(&v, g_pristine + rva, 4u);
    return v;
}

/* Whether a is a call the lifted hot code may run in place, by its return address. */
static int leaf_call(uint32_t ret) {
    const uint32_t at = ret - 5u;
    uint32_t to;
    if (at - LM_IMAGE_BASE >= g_image_size - 8u || g_pristine[at - LM_IMAGE_BASE] != 0xe8u) {
        return 0;
    }
    memcpy(&to, g_pristine + (at - LM_IMAGE_BASE) + 1u, 4u);
    to += ret;
    return to == 0x1011fe30u || to == 0x101206e0u || to == 0x10101a40u || to == 0x101028f0u;
}

static uint32_t g_nan_stored; /* by the run compared last */

static int is_nan(uint32_t v) {
    return (v & 0x7fffffffu) > 0x7f800000u;
}

static int memory_same(uint32_t *where) {
    uint32_t i, k, o, x, y;
    for (i = 0u; i < BASE_PAGES + g_n_extra; ++i) {
        const uint8_t *a, *b;
        if (!g_written[0][i] && !g_written[1][i]) {
            continue;
        }
        a = g_written[0][i] ? g_after[0] + (size_t)i * LM_PAGE : page_before(i);
        b = g_written[1][i] ? g_after[1] + (size_t)i * LM_PAGE : page_before(i);
        for (k = memcmp(a, b, LM_PAGE) == 0 ? LM_PAGE : 0u; k < LM_PAGE; ++k) {
            if (a[k] != b[k]) {
                for (o = 0u; o < 4u; ++o) { /* the dword that starts o bytes back, wherever it is aligned */
                    if (k < o || k - o + 4u > LM_PAGE) {
                        continue;
                    }
                    memcpy(&x, a + k - o, 4u);
                    memcpy(&y, b + k - o, 4u);
                    if (is_nan(x) && is_nan(y)) {
                        ++g_nan_stored;
                        break;
                    }
                    if (leaf_call(y)) {
                        break;
                    }
                }
                if (o == 4u) {
                    *where = ((i < BASE_PAGES ? g_base[i] : g_extra[i - BASE_PAGES]) << 12) + k;
                    return 0;
                }
                k += 3u - o;
            }
        }
    }
    return 1;
}

/* ---- states ---- */
typedef struct state {
    uint32_t r[8], eip;
    uint8_t flags[7]; /* cf pf af zf sf of df */
    uint8_t xmm[8][16];
    uint32_t mxcsr;
    uint8_t x87[160]; /* fxsave: control, status and tag words, then ST0-7 */
    uint32_t imports, import_hash;
    const uint8_t *fx; /* of a recorded call: its fxsave image */
} state;
static uint32_t g_imports, g_import_hash;

LIFT_THUNK(t_fld) = {0xd9, 0x01, 0xc3};   /* fld dword ptr [rcx]; ret */
LIFT_THUNK(t_fldcw) = {0xd9, 0x29, 0xc3}; /* fldcw word ptr [rcx]; ret */

static void start(const state *s) {
    lift_ctx *c = g_c;
    uint32_t k;
    memcpy(c->r, s->r, sizeof c->r);
    c->eip = s->eip;
    memcpy(&c->cf, s->flags, 7u);
    memset(c->ymm_hi, 0, sizeof c->ymm_hi);
    c->steps = 0u;
    c->status = LM_S_OK;
    c->tkind = 0u;
    g_imports = g_import_hash = 0u;
    _mm256_zeroupper();
    _mm_setcsr(0x1f80u); /* a run that stopped left the guest's by its longjmp */
    live_fp_enter(c);
    memcpy(c->xmm, s->xmm, sizeof c->xmm);
    if (s->fx != NULL) {
        __declspec(align(64)) uint8_t fx[512];
        _fxsave64(fx);
        memcpy(fx, s->fx, 6u); /* control, status and tag words, ST0-7 */
        memset(fx + 6, 0, 18u);
        memcpy(fx + 32, s->fx + 32, 128u);
        _fxrstor64(fx);
    } else {
        for (k = 0u; k < s->imports; ++k) { /* of a starting state: how many values are on the x87 stack */
            LIFT_TX(t_fld)((void *)&s->r[k & 7u]);
        }
        LIFT_TX(t_fldcw)((void *)s->x87);
    }
    _mm_setcsr(s->mxcsr);
}

/* stopped: the lifted runtime ended the run and has put the host's floating-point state back. */
static void finish(state *s, int stopped) {
    __declspec(align(64)) uint8_t fx[512];
    lift_ctx *c = g_c;
    const uint8_t *from = c->fx;
    if (!stopped) {
        _fxsave64(fx);
        _mm_setcsr(c->host_mxcsr);
        _xrstor64(c->host_fx, 1u);
        c->in_trial = 0u;
        from = fx;
    }
    memcpy(s->r, c->r, sizeof s->r);
    s->eip = c->eip;
    memcpy(s->flags, &c->cf, 7u);
    memcpy(s->xmm, c->xmm, sizeof s->xmm);
    s->mxcsr = lm_get32(from + LM_FX_MXCSR);
    memcpy(s->x87, from, sizeof s->x87);
    memset(s->x87 + 6, 0, 26u);
    s->imports = g_imports;
    s->import_hash = g_import_hash;
}

static void random_state(state *s, uint32_t seed, int string) {
    static const uint32_t csr[8] = {0x1f80u, 0x1f80u, 0x1f80u, 0x1f80u, 0x1f80u, 0x9fc0u, 0x3f80u, 0x1fa1u};
    static const uint16_t fcw[8] = {0x027fu, 0x027fu, 0x027fu, 0x027fu, 0x027fu, 0x007fu, 0x037fu, 0x0e7fu};
    uint32_t k, x = mix(seed);
    memset(s, 0, sizeof *s);
    for (k = 0u; k < 8u; ++k) {
        s->r[k] = value(x = mix(x + k + 1u));
    }
    s->r[LM_ESP] = STACK_LO + 0x2000u + (x >> 7 & 0x1ffu) * 4u;
    if ((x & 3u) != 0u) {
        s->r[LM_EBP] = s->r[LM_ESP] + (x >> 16 & 0x7fu) * 4u;
    }
    x = mix(x);
    if ((x & 3u) == 0u) {
        s->r[LM_EDX] = 0u; /* a division that does not overflow */
    }
    if (string) {
        s->r[LM_ECX] = x >> 2 & 31u;
    }
    for (k = 0u; k < 6u; ++k) {
        s->flags[k] = (uint8_t)(x >> (8u + k) & 1u);
    }
    s->flags[6] = (uint8_t)(string ? x >> 14 & 1u : (x >> 14 & 31u) == 0u);
    for (k = 0u; k < 32u; ++k) {
        const uint32_t v = value(x = mix(x + k));
        memcpy(&s->xmm[k / 4u][4u * (k & 3u)], &v, 4u);
    }
    x = mix(x);
    s->mxcsr = csr[x & 7u];
    memcpy(s->x87, &fcw[x >> 3 & 7u], 2u);
    s->imports = (x >> 6) % 7u;
}

static int is_nan80(const uint8_t *st) {
    uint64_t m;
    memcpy(&m, st, 8u);
    return (lm_get16(st + 8) & 0x7fffu) == 0x7fffu && m << 1 != 0u;
}

/* Lanes and x87 registers that are NaNs in both states are made alike and counted. */
static uint64_t same_nans(const state *a, state *b) {
    uint32_t k, x, y;
    uint64_t n = 0u;
    for (k = 32u; k < 160u; k += 16u) {
        if (memcmp(a->x87 + k, b->x87 + k, 10u) != 0 && is_nan80(a->x87 + k) && is_nan80(b->x87 + k)) {
            memcpy(b->x87 + k, a->x87 + k, 10u);
            ++n;
        }
    }
    for (k = 0u; k < 32u; ++k) {
        memcpy(&x, &a->xmm[k / 4u][4u * (k & 3u)], 4u);
        memcpy(&y, &b->xmm[k / 4u][4u * (k & 3u)], 4u);
        if (x != y && is_nan(x) && is_nan(y)) {
            memcpy(&b->xmm[k / 4u][4u * (k & 3u)], &x, 4u);
            ++n;
        }
    }
    return n;
}

/* What differs between two ends, or NULL. */
static const char *differs(const state *a, const state *b, int flags, char *detail) {
    static const char *const reg[8] = {"eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"};
    uint32_t k, where;
    g_nan_stored = 0u;
    if (a->eip != b->eip) {
        sprintf(detail, "%08x %08x", a->eip, b->eip);
        return "eip";
    }
    for (k = 0u; k < 8u; ++k) {
        if (a->r[k] != b->r[k] && is_nan(a->r[k]) && is_nan(b->r[k])) {
            ++g_nan_stored;
        } else if (a->r[k] != b->r[k]) {
            sprintf(detail, "%s %08x %08x", reg[k], a->r[k], b->r[k]);
            return "registers";
        }
    }
    if (a->imports != b->imports || a->import_hash != b->import_hash) {
        sprintf(detail, "%u %u", a->imports, b->imports);
        return "imports";
    }
    if (!memory_same(&where)) {
        sprintf(detail, "at %08x", where);
        return "memory";
    }
    if (memcmp(a->xmm, b->xmm, sizeof a->xmm) != 0) {
        for (k = 0u; memcmp(a->xmm[k], b->xmm[k], 16u) == 0; ++k) {
        }
        sprintf(detail, "xmm%u", k);
        return "xmm";
    }
    if (a->mxcsr != b->mxcsr) {
        sprintf(detail, "%04x %04x", a->mxcsr, b->mxcsr);
        return "mxcsr";
    }
    if (memcmp(a->x87, b->x87, sizeof a->x87) != 0) {
        sprintf(detail, "status %04x %04x", lm_get16(a->x87 + 2), lm_get16(b->x87 + 2));
        return "x87";
    }
    if (flags && memcmp(a->flags, b->flags, 7u) != 0) {
        sprintf(detail, "cpazsod %u%u%u%u%u%u%u %u%u%u%u%u%u%u", a->flags[0], a->flags[1], a->flags[2], a->flags[3], a->flags[4],
                a->flags[5], a->flags[6], b->flags[0], b->flags[1], b->flags[2], b->flags[3], b->flags[4], b->flags[5], b->flags[6]);
        return "flags";
    }
    return NULL;
}

/* ---- lifted code ---- */
static int find_fn(uint32_t eip) {
    static uint64_t cache[1u << 18]; /* live_main.c's: address << 32 | function index */
    const uint32_t slot = (eip ^ (eip >> 14)) & 0x3ffffu;
    uint32_t lo = 0u, hi = g_core->n_ranges;
    if (eip != 0u && (uint32_t)(cache[slot] >> 32) == eip) {
        return (int)(uint32_t)cache[slot];
    }
    while (lo < hi) {
        const uint32_t mid = lo + (hi - lo) / 2u;
        const live_range *r = &g_core->ranges[mid];
        if (eip < r->lo) {
            hi = mid;
        } else if (eip >= r->hi) {
            lo = mid + 1u;
        } else {
            cache[slot] = (uint64_t)eip << 32 | r->fn;
            return (int)r->fn;
        }
    }
    return -1;
}

static uint32_t g_ran[4096], g_n_ran; /* functions entered in this run, for the coverage */

static void lifted(lift_ctx *c, uint32_t fn) {
    c->cov = g_cov_run + g_cov_off[fn];
    if (g_n_ran < sizeof g_ran / sizeof g_ran[0]) {
        g_ran[g_n_ran++] = fn;
    }
    g_core->fns[fn].fn(c);
}

static void cov_done(int keep) {
    uint32_t i, k;
    for (i = 0u; i < g_n_ran; ++i) {
        for (k = g_cov_off[g_ran[i]]; k < g_cov_off[g_ran[i] + 1u]; ++k) {
            g_cov[k] |= (uint8_t)(keep && g_cov_run[k]);
            g_cov_run[k] = 0u;
        }
    }
    g_n_ran = 0u;
}

static int g_nest, g_way; /* mode nest; whether the run is the x64 one */
static int g_stop_code;   /* what call_run returned in the nested call that ended the run */
static uint32_t g_n_nested;
static uint64_t g_nested, g_unwound[3], g_ended, g_crossed[2]; /* crossed: nested calls left from outside, each way */
static int call_run(lift_ctx *c, int x64, uint32_t ceil);
static int after_call(uint32_t a);
static int landing(uint32_t a);

/* As guest_call of live_main.c: 0 when the guest returned or the thread ends. */
static int guest_call(lift_ctx *c, uint32_t entry, uint32_t nargs, uint32_t seed) {
    const uint32_t esp = c->r[LM_ESP];
    uint32_t i;
    int code;
    for (i = 0u; i <= nargs; ++i) {
        const uint32_t v = i == nargs ? RET_SENTINEL : value(mix(seed + i));
        c->r[LM_ESP] -= 4u;
        memcpy(GP(c->r[LM_ESP]), &v, 4u);
    }
    c->eip = entry;
    ++g_n_nested;
    ++g_nested;
    code = call_run(c, g_way, esp);
    if (code == 0) {
        c->r[LM_ESP] = esp;
    }
    return code;
}

/* Goes on behind the first call whose return address is at from or above it, in the call the import was made in or
 * outside of it. What an import does depends on nothing the guest cannot see: translated code leaves a nested call the
 * guest has unwound past later than the lifted functions do, at its next import or return. 0: there is none near. */
static int unwind(lift_ctx *c, uint32_t from, uint32_t how) {
    uint32_t at, v = 0u, w;
    for (at = (from + 3u) & ~3u; at < from + 0x800u && at < 0xfffe0000u; at += 4u) {
        memcpy(&v, GP(at), 4u);
        if (v - LM_IMAGE_BASE - 8u < g_image_size - 16u && after_call(v) && !leaf_call(v)) {
            break;
        }
        v = 0u;
    }
    if (v == 0u) {
        return 0;
    }
    ++g_unwound[how];
    at += 4u;
    if (how < 2u) {
        c->eip = v;
        c->r[LM_ESP] = at;
        if (how == 1u) {
            lift_leave(c);
        }
        return 1;
    }
    w = (c->r[LM_ESP] - 0x100u) & ~3u;  /* the registration node: esp to go on with below it, ebp above */
    memcpy(GP(w - 4u), &at, 4u);
    memcpy(GP(TEB_LO), &w, 4u);         /* fs:[0]: a registration to take off */
    memcpy(GP(w - 0x40u + 4u), &v, 4u); /* _JumpToContinuation(target, node) */
    memcpy(GP(w - 0x40u + 8u), &w, 4u);
    c->r[LM_ESP] = w - 0x40u;
    c->eip = JUMP_TO_CONTINUATION;
    return 1;
}

/* An import: a made-up result, its arguments popped. 1: the stack pointer is no address it can read, or the run stopped
 * in a nested call; 2: the thread ends. */
static int import_call(lift_ctx *c, run_level *level, uint32_t k) {
    const uint32_t esp = c->r[LM_ESP];
    uint32_t i, args[5];
    (void)level;
    if (esp < 0x10000u || esp >= 0xfffeff00u) {
        return 1;
    }
    memcpy(args, GP(esp), sizeof args);
    ++g_imports;
    for (i = 0u; i < 5u; ++i) {
        g_import_hash = mix(g_import_hash + args[i] + i);
    }
    g_import_hash = mix(g_import_hash + k * 31u + esp);
    c->r[LM_EAX] = value(mix(g_import_hash));
    c->r[LM_ECX] = value(mix(g_import_hash + 1u));
    c->r[LM_EDX] = value(mix(g_import_hash + 2u));
    if (g_nest) {
        const uint32_t h = mix(g_import_hash + 3u);
        if ((h & 7u) < 4u && g_n_nested < NEST_CALLS) {
            uint32_t entry = g_core->fns[(h >> 5) % g_core->n_fns].entry;
            int code;
            if (!landing(entry) || entry == 0x116a0c88u || entry == 0x116a0d98u || entry == 0x116b8348u) {
                entry = g_core->fns[0].entry; /* not one that reads flags, as nothing outside of the guest calls */
            }
            code = guest_call(c, entry, h >> 3 & 3u, h);
            if (g_thread_exiting) {
                return 2;
            }
            if (code != 0) {
                g_stop_code = g_stopping != 0 ? g_stop_code : code;
                g_stopping = 1;
                return 1;
            }
        } else if ((h & 7u) < 6u && g_n_nested != 0u && unwind(c, esp + 32u + (h >> 8 & 0x3fcu), (h >> 3) % 3u)) {
            return 0;
        } else if ((h & 0xffu) == 0xffu) {
            ++g_ended;
            g_thread_exiting = 1;
            return 2;
        }
    }
    c->eip = args[0];
    c->r[LM_ESP] = esp + 4u + g_import_pop[k];
    return 0;
}

/* ---- faults, and the trap flag ---- */
static volatile int g_stepping, g_tracing;
static uint32_t g_step_k, g_step_n, g_step_string;
static const uint64_t *g_step_to; /* where t_step jumps */
static uint8_t *g_step_code;

typedef struct trace_row {
    uint32_t eip, r[8];
} trace_row;
#define TRACE_CAP 100000u
static trace_row *g_trace[2];
static uint32_t g_trace_n[2];

static void trace_add(int w, uint32_t eip, const uint32_t *r) {
    if (g_trace_n[w] < TRACE_CAP) {
        g_trace[w][g_trace_n[w]].eip = eip;
        memcpy(g_trace[w][g_trace_n[w]++].r, r, 32u);
    }
}

static LONG CALLBACK faults(EXCEPTION_POINTERS *ep) {
    const EXCEPTION_RECORD *er = ep->ExceptionRecord;
    CONTEXT *hc = ep->ContextRecord;
    if (er->ExceptionCode == EXCEPTION_SINGLE_STEP && g_tracing) {
        const uint64_t at = hc->Rip - (uint64_t)(uintptr_t)g_x64_code;
        if (at < g_x64_size) {
            const uint32_t a = x64_guest_of((uint32_t)at);
            if (g_x64_map[a] == hc->Rip) {
                const uint32_t r[8] = {(uint32_t)hc->Rax, (uint32_t)hc->Rcx, (uint32_t)hc->Rdx, (uint32_t)hc->Rbx,
                                       (uint32_t)hc->R15, (uint32_t)hc->Rbp, (uint32_t)hc->Rsi, (uint32_t)hc->Rdi};
                trace_add(1, a, r);
            }
        }
        hc->EFlags |= 0x100u;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (er->ExceptionCode == EXCEPTION_SINGLE_STEP && g_stepping) {
        const uint64_t at = hc->Rip - (uint64_t)(uintptr_t)g_x64_code;
        hc->EFlags |= 0x100u;
        if (at < g_x64_size) {
            const uint32_t from = g_x64_host[g_step_k], to = g_step_k + 1u < g_x64_n ? g_x64_host[g_step_k + 1u] : g_x64_size;
            if (g_step_n++ == 0u || (at > from && at < to) || (at == from && g_step_string)) {
                return EXCEPTION_CONTINUE_EXECUTION;
            }
            {
                const uint32_t a = x64_guest_of((uint32_t)at);
                if (g_x64_map[a] != hc->Rip) {
                    return EXCEPTION_CONTINUE_EXECUTION; /* padding, or an exit behind the last instruction */
                }
                hc->R8 = a;
                hc->Rip = (uint64_t)(uintptr_t)x64_exit;
            }
        } else if (hc->Rip == (uint64_t)(uintptr_t)x64_probe) {
            hc->Rip = *(const uint64_t *)(uintptr_t)hc->Rsp;
            hc->Rsp += 8u;
            return EXCEPTION_CONTINUE_EXECUTION;
        } else if (hc->Rip == (uint64_t)(uintptr_t)x64_import) {
            hc->Rip = (uint64_t)(uintptr_t)x64_exit;
        }
        hc->EFlags &= ~0x100u;
        g_stepping = 0;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (er->ExceptionCode == EXCEPTION_SINGLE_STEP) { /* a trace that ended in the runner's own code */
        hc->EFlags &= ~0x100u;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (er->ExceptionCode == EXCEPTION_ACCESS_VIOLATION && er->NumberParameters >= 2u
        && page_in(er->ExceptionInformation[1], er->ExceptionInformation[0] == 1u)) {
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ---- the tests ---- */
static uint64_t g_same, g_faults, g_formless, g_budget_out, g_wild, g_leaf, g_nan, g_landed, g_host, g_env, g_diffs;
static int g_env_ran;
static volatile LONG64 g_since;
static volatile uint32_t g_now, g_now_seed;
static lift_ctx *g_hang_c;
static HANDLE g_main;

static DWORD WINAPI watch(LPVOID unused) {
    (void)unused;
    for (;;) {
        const LONG64 since = g_since;
        Sleep(250u);
        if (since != 0 && since == g_since && GetTickCount64() - (ULONGLONG)since > HANG_MS) {
            CONTEXT hc;
            HMODULE in = NULL;
            hc.ContextFlags = CONTEXT_CONTROL;
            SuspendThread(g_main);
            if (GetThreadContext(g_main, &hc)
                && GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                                      (const char *)(uintptr_t)hc.Rip, &in)) {
                printf("HANG in the module at %p, %llx from its start\n", (void *)in, hc.Rip - (uint64_t)(uintptr_t)in);
            }
            printf("HANG at %08x seed %u epoch %u: the %s code did not end in %u s; at %08x, %u nested calls\n", g_now, g_now_seed,
                   g_epoch, g_way ? "x64" : "lifted", HANG_MS / 1000u, g_hang_c != NULL ? g_hang_c->eip : 0u, g_n_nested);
            fflush(stdout);
            ExitProcess(3);
        }
    }
}

static void report(uint32_t a, uint32_t seed, const char *what, const char *detail) {
    if (g_diffs++ < SHOWN) {
        printf("DIFF %08x seed %u epoch %u: %s: lifted, x64: %s\n", a, seed, g_epoch, what, detail);
    }
}

/* The flags the instruction at raw (n bytes) leaves undefined, bit k for state.flags[k]. */
static uint32_t undefined_flags(const uint8_t *raw, uint32_t n, uint32_t ecx) {
    enum { CF = 1, PF = 2, AF = 4, ZF = 8, SF = 16, OF = 32 };
    uint32_t p = 0u, ext, count = raw[n - 1u] & 31u;
    while (p + 1u < n && strchr("\x66\xf2\xf3\xf0\x26\x2e\x36\x3e\x64\x65", raw[p]) != NULL && raw[p] != 0u) {
        ++p;
    }
    ext = p + 1u < n ? raw[p + 1u] >> 3 & 7u : 0u;
    switch (raw[p]) {
    case 0xd2u: case 0xd3u: count = ecx & 31u; /* fall through */
    case 0xc0u: case 0xc1u: return (count != 1u ? OF : 0u) | (ext >= 4u ? AF : 0u) | (count > 8u && ext >= 4u ? CF : 0u);
    case 0xd0u: case 0xd1u: return ext >= 4u ? AF : 0u;
    case 0xf6u: case 0xf7u: return ext >= 6u ? 63u : ext >= 4u ? PF | AF | ZF | SF : ext < 2u ? AF : 0u;
    case 0x69u: case 0x6bu: return PF | AF | ZF | SF;
    case 0x80u: case 0x81u: case 0x83u: return ext == 1u || ext == 4u || ext == 6u ? AF : 0u;
    case 0x84u: case 0x85u: case 0xa8u: case 0xa9u: return AF;
    case 0x0fu: break;
    default: return raw[p] < 0x38u && (raw[p] >> 3 == 1u || raw[p] >> 3 == 4u || raw[p] >> 3 == 6u) ? AF : 0u;
    }
    switch (raw[p + 1u]) {
    case 0xafu: return PF | AF | ZF | SF;
    case 0xa5u: case 0xadu: count = ecx & 31u; /* fall through */
    case 0xa4u: case 0xacu: return count > 15u && p != 0u ? 63u : AF | (count != 1u ? OF : 0u);
    case 0xbcu: case 0xbdu: return 63u & ~(uint32_t)ZF;
    case 0xa3u: case 0xabu: case 0xb3u: case 0xbbu: case 0xbau: return OF | SF | AF | PF;
    default: return 0u;
    }
}

static int g_exact;

static int step_lifted(lift_ctx *c, int fn) {
    const int j = setjmp(c->jb);
    ((_JUMP_BUFFER *)c->jb)->Frame = 0u;
    if (j == 0) {
        c->budget = c->limit = 1u;
        lifted(c, (uint32_t)fn);
        return 0;
    }
    return j != LIVE_JMP_STOP ? 0 : c->tkind == LM_T_STEP ? 1 : 2;
}

/* Three times out of four an indirect call or jump (raw: its opcode byte) gets a function to go to: in its register, or in
 * the made-up dword that the base register of its memory operand is then set for. */
static void aim(state *s, const uint8_t *raw, uint32_t seed) {
    static uint32_t page[LM_PAGE / 4u];
    const uint32_t op = raw[1] >> 3 & 7u, mod = raw[1] >> 6, rm = raw[1] & 7u, x = mix(seed ^ 0x9e3779b9u);
    uint32_t base = rm, index = LM_ESP, scale = 0u, p = 2u, disp = 0u, pn, i;
    if (raw[0] != 0xffu || (op != 2u && op != 4u) || (x & 3u) == 0u) {
        return;
    }
    if (mod == 3u) {
        s->r[rm] = g_core->fns[(x >> 2) % g_core->n_fns].entry;
        return;
    }
    if (rm == LM_ESP) {
        base = raw[p] & 7u;
        index = raw[p] >> 3 & 7u;
        scale = raw[p++] >> 6;
    }
    if (base == LM_ESP || base == index || (base == LM_EBP && mod == 0u)) {
        return; /* the stack pointer, a register used twice, or no base register */
    }
    if (mod == 1u) {
        disp = (uint32_t)(int8_t)raw[p];
    } else if (mod == 2u) {
        memcpy(&disp, raw + p, 4u);
    }
    pn = 0x40000u + (x >> 4 & 0xffffu);
    made_page(pn, page);
    for (i = x >> 20 & 0x3ffu; i < LM_PAGE / 4u; ++i) {
        const int fn = find_fn(page[i]);
        if (fn >= 0 && g_core->fns[fn].entry == page[i]) {
            s->r[base] = (pn << 12) + 4u * i - disp - (index != LM_ESP ? s->r[index] << scale : 0u);
            return;
        }
    }
}

/* A division by a dword that is 0 in the image (a variable the game sets first) gets a divisor there, and a dividend that fits. */
static void divisor(state *s, const uint8_t *raw, uint32_t seed) {
    uint32_t at;
    memcpy(&at, raw + 2, 4u);
    if (raw[0] == 0xf7u && (raw[1] & 0xf7u) == 0x35u && at - LM_IMAGE_BASE < g_image_size - 4u
        && *(const uint32_t *)(g_pristine + (at - LM_IMAGE_BASE)) == 0u) {
        *(uint32_t *)GP(at) = (mix(seed) | 1u) & 0x7fff7fffu;
        s->r[LM_EAX] &= 0x7fff7fffu;
        s->r[LM_EDX] = 0u;
    }
}

static void test_step(uint32_t k, uint32_t seed) {
    static state s, a, b;
    char detail[96] = "";
    const char *what;
    const uint32_t at = g_x64_guest[k], n = (k + 1u < g_x64_n ? g_x64_guest[k + 1u] : at + 1u) - at;
    const uint8_t *raw = GP(at);
    const int fn = find_fn(at);
    int end, handed;
    uint32_t p = 0u;
    int rep = 0, string;
    while (p + 1u < n && (raw[p] == 0x66u || raw[p] == 0xf2u || raw[p] == 0xf3u)) {
        rep |= raw[p++] != 0x66u;
    }
    string = raw[p] >= 0xa4u && raw[p] <= 0xafu && raw[p] != 0xa8u && raw[p] != 0xa9u;
    g_step_string = rep && string; /* the trap flag stops it after each repetition */
    random_state(&s, seed, string);
    aim(&s, raw + p, seed);
    s.eip = at;
    if (fn < 0) {
        report(at, seed, "no lifted function", "");
        return;
    }
    divisor(&s, raw + (p + 6u <= n ? p : 0u), seed);
    start(&s);
    if (raw[0] == 0xe8u && leaf_call(at + n)) {
        g_c->r[LM_ESP] -= 4u;
        *(uint32_t *)GP(g_c->r[LM_ESP]) = at + n;
        memcpy(&g_c->eip, raw + 1, 4u);
        g_c->eip += at + n;
        end = 0;
    } else {
        end = step_lifted(g_c, fn);
    }
    finish(&a, end != 0);
    for (; g_step_string && end == 1 && a.eip == at; finish(&a, end != 0)) { /* a repetition is a step */
        memcpy(&b, &a, sizeof b);
        b.imports = 0u; /* nothing on the x87 stack to load: a string instruction leaves it alone */
        start(&b);
        end = step_lifted(g_c, fn);
    }
    if (g_step_string) { /* the x87 values were loaded for the first repetition only */
        memcpy(a.x87 + 2, "\0\0\0\0", 4u);
        memset(a.x87 + 32, 0, sizeof a.x87 - 32u);
    }
    cov_done(0);
    memory_after(0);
    if (end == 2 && (g_overflow || (g_c->tkind == LM_T_FAULT && g_page[g_c->tb >> 12] == P_HOST))) {
        ++*(g_overflow ? &g_budget_out : &g_host);
        memory_done();
        return;
    }
    divisor(&s, raw + (p + 6u <= n ? p : 0u), seed);
    start(&s);
    g_step_k = k;
    g_step_n = 0u;
    *(uint64_t *)g_step_to = g_x64_map[at];
    g_stepping = 1;
    handed = x64_run(g_c, (uint64_t)(uintptr_t)g_step_code);
    g_stepping = 0;
    finish(&b, 0);
    memory_after(1);
    if (end == 2 || handed) { /* the x64 code must have been handed back, with the state as it was */
        state was;
        start(&s);
        finish(&was, 0);
        if (end == 2 && !handed) {
            what = "the lifted instruction faults, the x64 code went on";
        } else {
            memcpy(g_written[0], g_written[1], sizeof g_written[0]);
            for (p = 0u; p < BASE_PAGES + g_n_extra && !g_written[1][p]; ++p) {
            }
            what = p < BASE_PAGES + g_n_extra ? "memory written by an instruction handed back" : differs(&was, &b, 1, detail);
        }
        if (what == NULL) { /* wild: an indirect call or jump to where no code is, which run() reports */
            ++*(end == 2 ? &g_faults : a.eip - g_x64_lo >= g_x64_span && a.eip < IMPORT_BASE ? &g_wild : &g_formless);
        }
    } else {
        const uint32_t skip = g_exact ? 0u : undefined_flags(raw, n, s.r[LM_ECX]);
        for (p = 0u; p < 6u; ++p) {
            if ((skip >> p & 1u) != 0u) {
                b.flags[p] = a.flags[p];
            }
        }
        if (g_step_string) {
            memcpy(b.x87 + 2, "\0\0\0\0", 4u);
            memset(b.x87 + 32, 0, sizeof b.x87 - 32u);
        }
        if (n == 3u && raw[0] == 0x0fu && (raw[1] == 0x58u || raw[1] == 0x59u)) {
            g_nan += same_nans(&a, &b);
        }
        what = differs(&a, &b, 1, detail);
        if (what == NULL && g_nan_stored != 0u) {
            what = "a NaN stored";
        }
        g_same += what == NULL;
        g_step_ok[k] |= what == NULL;
    }
    if (what != NULL) {
        report(at, seed, what, detail);
        if (g_show) {
            printf("  from eax %08x ecx %08x edx %08x ebx %08x esp %08x ebp %08x esi %08x edi %08x\n", s.r[0], s.r[1], s.r[2], s.r[3],
                   s.r[4], s.r[5], s.r[6], s.r[7]);
        }
    }
    memory_done();
}

/* Whether a, an address inside the image, is where a call instruction ends. */
static int after_call(uint32_t a) {
    uint32_t lo = 0u, hi = g_x64_n;
    const uint8_t *b;
    while (hi - lo > 1u) { /* the last instruction before a */
        const uint32_t mid = lo + (hi - lo) / 2u;
        if (g_x64_guest[mid] < a) lo = mid; else hi = mid;
    }
    if (hi == g_x64_n || g_x64_guest[hi] != a) {
        return 0;
    }
    for (b = g_pristine + (g_x64_guest[lo] - LM_IMAGE_BASE); *b == 0xf2u || *b == 0x2eu || *b == 0x3eu || *b == 0x64u; ++b) {
    }
    return b < g_pristine + (a - LM_IMAGE_BASE) && (*b == 0xe8u || (*b == 0xffu && (b[1] >> 3 & 7u) == 2u)) && a - g_x64_guest[lo] < 9u;
}

/* Whether a call can go to a, or return to it. */
static int landing(uint32_t a) {
    static const uint32_t tail[3] = {0x103e703bu, 0x1093c35eu, 0x10b74e8eu}; /* check_x64.py entries: they read flags */
    uint32_t lo = 0u, hi = g_core->n_fns;
    if (a - LM_IMAGE_BASE - 8u >= g_image_size - 16u) {
        return 1; /* no code there: the run ends */
    }
    while (lo < hi) {
        const uint32_t mid = lo + (hi - lo) / 2u;
        if (g_core->fns[mid].entry < a) lo = mid + 1u; else hi = mid;
    }
    if (lo < g_core->n_fns && g_core->fns[lo].entry == a) {
        return a != tail[0] && a != tail[1] && a != tail[2];
    }
    return after_call(a);
}

/* The recorded call's return address, once its memory is in place: at the stack pointer when it was recorded at its
 * function's entry; when it was recorded inside the function, the first address above that follows a call of it, or an
 * indirect call when there is none. 0: not found. */
static uint32_t case_slot(uint32_t esp, uint32_t len) {
    const uint32_t entry = g_core->fns[find_fn(g_case->entry)].entry;
    uint32_t at, v, to, other = 0u;
    if (entry == g_case->entry) {
        return esp;
    }
    for (at = esp; at + 4u <= esp + len; at += 4u) {
        v = *(const uint32_t *)GP(at);
        if (v - LM_IMAGE_BASE - 8u >= g_image_size - 16u || find_fn(v) < 0 || !after_call(v)) {
            continue;
        }
        memcpy(&to, g_pristine + (v - LM_IMAGE_BASE) - 4u, 4u);
        if (g_pristine[v - LM_IMAGE_BASE - 5u] == 0xe8u && to + v == entry) {
            return at;
        }
        if (other == 0u && g_pristine[v - LM_IMAGE_BASE - 5u] != 0xe8u) {
            other = at;
        }
    }
    return other;
}

void live_probe_set_each(live_probe_fn each); /* live_rt.c */

/* What each way's run hit: the number of probes, and a hash of them with the registers --probe-trace reads. A probed
 * instruction that translated code hands to its lifted function (it faulted) is counted a second time by that function:
 * g_probe_again leaves that one out. */
static const uint32_t *g_probes;
static uint32_t g_n_probes;
static uint64_t g_probe_n[2], g_probe_hash[2], g_probed;
static int g_probe_way, g_probe_again;
static void probe_seen(lift_ctx *c, uint32_t i) {
    uint64_t h = g_probe_hash[g_probe_way] * 1099511628211ull + i;
    uint32_t k;
    if (g_probe_again) {
        g_probe_again = 0;
        return;
    }
    for (k = 0u; k < 8u; ++k) {
        h = h * 1099511628211ull + c->r[k];
    }
    g_probe_hash[g_probe_way] = h;
    ++g_probe_n[g_probe_way];
}
static void probes_from(int way) {
    g_probe_way = way;
    g_probe_again = 0;
    g_probe_n[way] = g_probe_hash[way] = 0u;
}
static int is_probe(uint32_t at) {
    uint32_t i;
    for (i = 0u; i < g_n_probes && g_probes[i] != at; ++i) {
    }
    return i < g_n_probes;
}

/* 0: returned to the sentinel; 1: a fault or an instruction no lifted code runs; 2: control left for no code; 3: the
 * run was given up; 4: it landed where no call goes; 5: the thread ends. x64: as run() of live_main.c does it with
 * --x64 1. ceil: of a nested call, the stack pointer above which the guest has left it (0: none). */
static int call_run(lift_ctx *c, int x64, uint32_t ceil) {
    run_level level;
    volatile uint32_t n = 0u;
    volatile int lifted_next = 0;
    int j, code;
    level.outer = g_level;
    level.ceil = ceil;
    level.slot = c->r[LM_ESP];
    memcpy(level.outer_jb, c->jb, sizeof level.outer_jb);
    g_level = &level;
    j = setjmp(c->jb);
    ((_JUMP_BUFFER *)c->jb)->Frame = 0u;
    if (j == LIVE_JMP_STOP && g_tracing && !x64 && c->tkind == LM_T_STEP && g_trace_n[0] < TRACE_CAP) {
        const uint8_t *fx = c->fx; /* the next instruction: live_fp_enter's work, with the state the step left */
        c->host_mxcsr = _mm_getcsr();
        _fxsave64(c->host_fx);
        c->fx_valid = 0u;
        c->in_trial = 1u;
        c->tkind = 0u;
        c->status = LM_S_OK;
        _xrstor64(fx, 1u);
        _mm_setcsr(lm_get32(fx + LM_FX_MXCSR));
    } else if (j == LIVE_JMP_STOP) {
        code = c->tkind == LM_T_STEP || g_overflow ? 3 : 1;
        goto done;
    }
    for (;;) {
        const uint32_t eip = c->eip, k = (eip - IMPORT_BASE) / IMPORT_STEP;
        int fn;
        if (g_stopping != 0) {
            code = g_stop_code;
            goto done;
        }
        if (g_thread_exiting) {
            code = 5;
            goto done;
        }
        if (level.outer != NULL && c->r[LM_ESP] > level.ceil) {
            ++g_crossed[x64];
            g_level = level.outer;
            memcpy(c->jb, level.outer_jb, sizeof level.outer_jb);
            lift_leave(c);
        }
        if (eip == RET_SENTINEL) { /* 4: by one a call has left behind that the guest unwound past */
            code = g_nest && c->r[LM_ESP] - level.slot - 4u > 0xffu ? 4 : 0;
            goto done;
        }
        if (g_case != NULL && c->r[LM_ESP] > g_case_slot && eip == g_case_ret) {
            code = 0;
            goto done;
        }
        if (++n > g_transfers || g_overflow) {
            code = 3;
            goto done;
        }
        if (eip >= IMPORT_BASE && k < g_nimp && eip % IMPORT_STEP == 0u) {
            if (import_call(c, &level, k) == 1 && g_stopping == 0) {
                code = 2;
                goto done;
            }
            continue;
        }
        if (x64 && !lifted_next) {
            uint64_t host = x64_host(eip);
            if (host != 0u && g_tracing) {
                *(uint64_t *)g_step_to = host;
                host = (uint64_t)(uintptr_t)g_step_code;
            }
            if (host != 0u) {
                lifted_next = x64_run(c, host);
                continue;
            }
        }
        if (x64 && lifted_next && x64_native_run(c)) {
            lifted_next = 0;
            continue;
        }
        if (lifted_next) {
            const uint8_t *raw = g_pristine + (eip - LM_IMAGE_BASE);
            raw += raw[0] == 0x9bu;
            g_probe_again = is_probe(eip);
            g_env_ran |= (raw[0] == 0xd9u || raw[0] == 0xddu) && raw[1] < 0xc0u && (raw[1] >> 3 & 7u) == 6u;
        }
        lifted_next = 0;
        if ((fn = find_fn(eip)) < 0) {
            code = 2;
            goto done;
        }
        if (!x64 && n > 1u && !g_tracing && g_case == NULL && !landing(eip)) {
            code = 4;
            goto done;
        }
        if (g_tracing && !x64) {
            trace_add(0, eip, c->r);
            if (eip - LM_IMAGE_BASE < g_image_size - 8u && g_pristine[eip - LM_IMAGE_BASE] == 0xe8u && leaf_call(eip + 5u)
                && c->r[LM_ESP] - 0x10004u < 0xfffe0000u) { /* a call the hot code runs in place, made */
                const uint32_t ret = eip + 5u;
                c->r[LM_ESP] -= 4u;
                memcpy(GP(c->r[LM_ESP]), &ret, 4u);
                c->eip = ret + img32(eip + 1u - LM_IMAGE_BASE);
                ++c->steps;
                continue;
            }
            c->budget = c->limit = c->steps + 1u;
        }
        lifted(c, (uint32_t)fn);
    }
done:
    g_level = level.outer;
    memcpy(c->jb, level.outer_jb, sizeof level.outer_jb);
    return code;
}

/* A whole run, from the state start() has put in c. */
static int whole_run(lift_ctx *c, int x64) {
    int code;
    g_level = NULL;
    g_way = x64;
    g_n_nested = 0u;
    code = call_run(c, x64, 0u);
    g_stopping = 0;
    g_thread_exiting = 0;
    return code;
}

static int g_bench;

typedef struct bench_row { /* of an entry point's recorded calls; of all made-up ones */
    uint32_t entry, runs, ended[4]; /* ended: returned, faulted, left for no code, given up */
    uint32_t strayed;               /* touched pages the record does not hold, the stack below it apart */
    uint64_t steps, cycles[3];      /* lifted, x64, lifted with the native stand-ins on */
} bench_row;
static bench_row g_rows[64];
static uint32_t g_n_rows = 1u;

static bench_row *row_of(uint32_t entry) {
    uint32_t i;
    for (i = 0u; i < g_n_rows && g_rows[i].entry != entry; ++i) {
    }
    if (i == sizeof g_rows / sizeof g_rows[0]) {
        die("too many entry points");
    }
    g_rows[i].entry = entry;
    g_n_rows = i == g_n_rows ? i + 1u : g_n_rows;
    return &g_rows[i];
}

/* What a run finds in memory besides the pages' own values. */
/* ---- native and nativebench: made-up states of 0x1156d710 ----
 * The frame at S in the test's stack, the object, grids, counts, array and texels in pages of their own, and the object
 * at 0x120f5ccc whose method +0x9c is the sentinel: the run ends at the first call after the last row. */
#define SY_OBJ 0x40000000u
#define SY_GRIDS 0x40001000u
#define SY_DEVICE 0x40002000u
#define SY_DATA 0x40004000u
#define SY_CELLS 0x40010000u /* 0x2000 a grid */
#define SY_TEX 0x40100000u
#define SY_S (STACK_LO + 3u * LM_PAGE)
static int g_ab;             /* native, nativebench: run_both is translated without and with the native functions */
static int g_synth;          /* the state run_both is given is a made-up one of these */
static uint32_t g_synth_seed, g_synth_width, g_synth_rows;
static uint32_t g_sy;

static uint32_t sy(uint32_t n) {
    g_sy += 0x9e3779b9u;
    return mix(g_sy) % n;
}

static void put32(uint32_t a, uint32_t v) {
    memcpy(GP(a), &v, 4u);
}

/* The object at 0x120f5ccc, whose method +0x9c is the sentinel: a run ends at the call after the last row. */
static void end_at_vcall(void) {
    put32(NATIVE_TILES_DEVICE, SY_DEVICE);
    put32(SY_DEVICE, SY_DEVICE + 0x10u);
    put32(SY_DEVICE + 0x10u + 0x9cu, RET_SENTINEL);
}

/* The state of g_synth_seed: its memory, and in *s its registers. */
static void synth(state *s) {
    const uint32_t swap = (g_sy = g_synth_seed, sy(2u)), S = SY_S - 4u * sy(8u);
    const uint32_t width = g_synth_width != 0u ? g_synth_width : 1u + sy(64u), rows = g_synth_rows != 0u ? g_synth_rows : 1u + sy(8u);
    const uint32_t pitch = width + sy(3u), grids = 1u + sy(6u), big = g_synth_width != 0u;
    /* runs: a texel repeats the one before it in its row, big frames as the recorded one (a run of 40 texels) */
    const uint32_t repeat = big ? 975u : sy(2u) != 0u ? 875u : 300u;
    uint32_t gw[6], gh[6], i, c, t = 0u, size = sy(4u), cap = size + (big ? 4096u : sy(4u) == 0u ? sy(3u) : 256u), data = SY_DATA;
    for (i = 0u; i < grids; ++i) {
        const uint32_t cells = SY_CELLS + 0x2000u * i + (sy(4u) == 0u ? 1u : 0u);
        gw[i] = big ? 64u : sy(8u) == 0u ? 0u : 1u + sy(10u);
        gh[i] = big ? 64u : sy(8u) == 0u ? 0u : 1u + sy(10u);
        for (c = 0u; c < gw[i] * gh[i]; ++c) {
            static const uint16_t k[] = {0u, 0u, 0u, 0u, 1u, 2u, 0xfffdu, 0xfffeu, 0xffffu};
            const uint16_t v = sy(5u) == 0u ? (uint16_t)sy(0x10000u) : k[sy(sizeof k / sizeof k[0])];
            memcpy(GP(cells + 2u * c), &v, 2u);
        }
        put32(SY_GRIDS + 16u * i, cells);
        put32(SY_GRIDS + 16u * i + 4u, gw[i]);
        put32(SY_GRIDS + 16u * i + 8u, gh[i]);
    }
    if (!big && gw[0] * gh[0] != 0u && sy(8u) == 0u) {
        data = SY_CELLS + 2u * sy(gw[0] * gh[0]) - 4u * size; /* a slot over a count */
        cap = size + 1u + sy(4u);
    }
    for (i = 0u; i < rows; ++i) {
        for (c = 0u; c < width; ++c) {
            if (c == 0u ? (i == 0u || sy(2u) == 0u) : sy(1000u) >= repeat) {
                const uint32_t b3 = sy(10u) < 3u ? 0u : sy(20u) == 0u ? 1u + sy(255u) : 1u + sy(grids);
                const uint32_t g = b3 != 0u && b3 <= grids ? b3 - 1u : 0u;
                const uint32_t x = sy(10u) == 0u ? gw[g] + sy(3u) : sy(gw[g] + 1u), y = sy(10u) == 0u ? gh[g] + sy(3u) : sy(gh[g] + 1u);
                const uint32_t lo = x & 0xffu, mid = y & 0xffu, hi = ((x >> 8) & 0xfu) | ((y >> 8) & 0xfu) << 4;
                t = swap ? (hi | mid << 8 | lo << 16 | b3 << 24) : (lo | mid << 8 | hi << 16 | b3 << 24);
            }
            put32(SY_TEX + 4u * (i * pitch + c), t);
        }
    }
    put32(SY_OBJ, SY_GRIDS);
    put32(SY_OBJ + 4u, grids);
    put32(SY_OBJ + 8u, cap);
    put32(SY_OBJ + 0xcu, size);
    put32(SY_OBJ + 0x10u, data);
    end_at_vcall();
    for (i = 0u; i < 0x2cu; i += 4u) {
        put32(S + i, mix(g_synth_seed + i));
    }
    put32(S + (swap ? 0x18u : 0x10u), width);
    put32(S + 0x1cu, pitch);
    put32(S + 0x20u, RET_SENTINEL);
    put32(S + 0x28u, rows);
    for (i = 0u; i < 8u; ++i) {
        s->r[i] = mix(g_synth_seed ^ (i + 1u));
    }
    s->r[LM_EAX] = SY_TEX;
    s->r[LM_ESP] = S;
    s->r[LM_ESI] = SY_OBJ;
    s->eip = swap ? NATIVE_TILES_MAPPED_B : NATIVE_TILES_MAPPED_A;
    s->mxcsr = 0x1f80u;
    s->x87[0] = 0x7fu;
    s->x87[1] = 0x02u;
}

/* The stack below the final ESP is dead: the translated loop's pushes are there, and the native code makes none. */
static void dead_stack(uint32_t esp) {
    const uint32_t lo = esp - 0x200u;
    uint32_t i;
    for (i = 0u; i < BASE_PAGES + g_n_extra; ++i) {
        const uint32_t page = (i < BASE_PAGES ? g_base[i] : g_extra[i - BASE_PAGES]) << 12;
        const uint32_t from = page > lo ? page : lo, to = page + LM_PAGE < esp ? page + LM_PAGE : esp;
        uint32_t w;
        if (from >= to) {
            continue;
        }
        for (w = 0u; w < 2u; ++w) {
            if (!g_written[w][i]) {
                memcpy(g_after[w] + (size_t)i * LM_PAGE, page_before(i), LM_PAGE);
                g_written[w][i] = 1u;
            }
        }
        memcpy(g_after[1] + (size_t)i * LM_PAGE + (from - page), g_after[0] + (size_t)i * LM_PAGE + (from - page), to - from);
    }
}

static void put_memory(const state *s) {
    const uint8_t *p = (const uint8_t *)(g_case + 1);
    uint32_t i, frame = 0u;
    if (g_synth) {
        static state made;
        synth(&made);
        return;
    }
    if (g_case == NULL) {
        *(uint32_t *)GP(s->r[LM_ESP]) = RET_SENTINEL;
        return;
    }
    for (p += g_case->n_ptrs * sizeof(native_case_ptr), i = 0u; i < g_case->n_ranges; ++i) {
        const native_case_range *r = (const native_case_range *)p;
        p += sizeof *r;
        if ((r->flags & NATIVE_RANGE_IMAGE) == 0u || memcmp(GP(r->addr), p, r->len) != 0) {
            memcpy(GP(r->addr), p, r->len);
        }
        if (s->r[LM_ESP] - r->addr < r->len) {
            frame = r->addr + r->len - s->r[LM_ESP];
        }
        p += (r->len + 3u) & ~3u;
    }
    if (g_ab) { /* the recorded frame's loop to its end: its array is empty and would grow at the first push */
        put32(s->r[LM_ESI] + 8u, 0x100000u);
        put32(s->r[LM_ESI] + 0x10u, SY_DATA);
        end_at_vcall();
    }
    g_case_slot = case_slot(s->r[LM_ESP], frame);
    g_case_ret = g_case_slot != 0u ? *(const uint32_t *)GP(g_case_slot) : 0u;
}

static void bench(const state *s, uint64_t steps, uint32_t end_at) {
    static live_link_rec *recs;
    static uint8_t *cov;
    static uint32_t entered;
    uint8_t *const cov_run = g_cov_run;
    uint64_t best[3] = {~0ull, ~0ull, ~0ull};
    static state end;
    bench_row *row = row_of(g_case != NULL ? g_case->entry : 0u);
    const int ways = g_case != NULL ? 3 : 2;
    uint32_t i;
    int k;
    if (recs == NULL) {
        cov = calloc((size_t)g_cov_off[g_core->n_fns] + 1u, 1u);
        recs = calloc((size_t)g_core->n_fns + 1u, sizeof *recs);
        if (cov == NULL || recs == NULL) {
            die("out of memory");
        }
        for (i = 0u; i < g_core->n_fns; ++i) {
            recs[i].fn = g_core->fns[i].fn;
            recs[i].cov = cov + g_cov_off[i];
            recs[i].entered = &entered;
        }
        recs[g_core->n_fns].cov = cov;
        recs[g_core->n_fns].entered = &entered;
    }
    g_cov_run = cov;
    for (k = 0; k < ways * BENCH_RUNS; ++k) {
        const int way = k % ways;
        uint64_t t;
        int how;
        put_memory(s);
        live_native_set(way == 2);
        live_link_set(recs, g_core->n_fns, find_fn, &g_stopping, &g_exit_tid, LINK_ROOM, way != 1);
        start(s);
        g_c->budget = g_c->limit = ~0ull;
        t = __rdtsc();
        how = whole_run(g_c, way == 1);
        t = __rdtsc() - t;
        best[way] = t < best[way] ? t : best[way];
        finish(&end, g_c->in_trial == 0u);
        memory_after(way & 1);
        if (how != 0 || end.eip != end_at) {
            ++g_diffs;
            printf("DIFF %08x: timed run %d ended with %d at %08x, not %08x\n", s->eip, k, how, end.eip, end_at);
            break;
        }
    }
    live_native_set(0);
    live_link_set(NULL, 0u, NULL, NULL, NULL, 0u, 0);
    g_n_ran = 0u;
    g_cov_run = cov_run;
    row->steps += steps;
    for (k = 0; k < ways; ++k) {
        row->cycles[k] += best[k];
    }
    ++row->runs;
}

/* Whether the run touched a page its record does not hold, the stack below the call's apart. pages: the record's. */
static int strayed(uint32_t pages) {
    uint32_t i;
    for (i = pages; i < g_n_extra; ++i) {
        if ((g_extra[i] << 12) - ((g_case->r[LM_ESP] & ~(LM_PAGE - 1u)) - 0x40000u) > 0x40000u) {
            return 1;
        }
    }
    return 0;
}

static void run_both(const state *s, uint32_t at, uint32_t seed);
static void trace_run(const state *s, uint32_t at, uint32_t seed, uint32_t *at0, uint32_t *at1);
static void print_trace(uint32_t i, uint32_t j);

static void test_call(uint32_t at, uint32_t seed) {
    static state s;
    random_state(&s, seed, 0);
    s.eip = at;
    s.flags[6] = 0u;
    run_both(&s, at, seed);
}

static void run_both(const state *s, uint32_t at, uint32_t seed) {
    static state a, b;
    char detail[96] = "";
    const char *what;
    int end, end2;
    uint64_t steps;
    uint32_t pages;
    put_memory(s);
    pages = g_n_extra;
    start(s);
    g_c->budget = g_c->limit = g_budget;
    g_hang_c = g_c;
    g_now = at;
    g_now_seed = seed;
    g_since = g_case == NULL ? (LONG64)GetTickCount64() : 0;
    probes_from(0);
    x64_natives(0);
    end = whole_run(g_c, g_ab);
    g_since = 0;
    steps = g_c->steps;
    finish(&a, g_c->in_trial == 0u);
    memory_after(0);
    if (end == 3 || end == 4 || (end == 1 && g_c->tkind == LM_T_FAULT && g_page[g_c->tb >> 12] == P_HOST)) {
        ++*(end == 3 ? &g_budget_out : end == 4 ? &g_landed : &g_host);
        cov_done(0);
        memory_done();
        return;
    }
    cov_done(1);
    put_memory(s);
    start(s);
    g_c->budget = g_c->limit = ~0ull;
    g_env_ran = 0;
    g_since = (LONG64)GetTickCount64();
    probes_from(1);
    x64_natives(g_ab);
    end2 = whole_run(g_c, 1);
    g_since = 0;
    finish(&b, g_c->in_trial == 0u);
    memory_after(1);
    cov_done(0);
    g_nan += same_nans(&a, &b);
    if (g_ab) {
        dead_stack(a.r[LM_ESP]);
    }
    if (end != end2) {
        sprintf(detail, "%d %d at %08x %08x", end, end2, a.eip, b.eip);
        what = "how the run ended";
    } else {
        what = differs(&a, &b, end == 0 && (at == 0x116b3215u || at == 0x116b3258u), detail);
        if (what == NULL && (g_probe_n[0] != g_probe_n[1] || g_probe_hash[0] != g_probe_hash[1])) {
            sprintf(detail, "%llu %llu", g_probe_n[0], g_probe_n[1]);
            report(at, seed, "probe hits", detail);
        }
        g_probed += g_probe_n[1];
    }
    if (end2 == 4) {
        ++g_landed;
        memory_done();
        return;
    }
    if (what != NULL && !g_tracing && !g_env_ran && !g_ab) {
        /* the lifted run again, an instruction at a time, with the calls made that its hot code runs in place */
        memset(g_written[1] + BASE_PAGES + g_n_extra, 0, PAGE_CAP - g_n_extra); /* pages only this run may touch */
        put_memory(s);
        start(s);
        g_trace_n[0] = 0u;
        g_tracing = 1;
        end = whole_run(g_c, 0);
        g_tracing = 0;
        finish(&a, g_c->in_trial == 0u);
        memory_after(0);
        cov_done(0);
        (void)same_nans(&a, &b);
        if (end != end2) {
            sprintf(detail, "%d %d at %08x %08x", end, end2, a.eip, b.eip);
        } else if (differs(&a, &b, end == 0 && (at == 0x116b3215u || at == 0x116b3258u), detail) == NULL) {
            ++g_leaf;
            memory_done();
            return;
        }
    }
    if (what != NULL && g_tracing) {
    } else if (what != NULL && g_env_ran) {
        ++g_env;
    } else if (what != NULL) {
        report(at, seed, what, detail);
        if (g_show) {
            uint32_t i, j;
            memory_done();
            trace_run(s, at, seed, &i, &j);
            print_trace(i, j);
        }
    } else {
        if (g_case != NULL) {
            bench_row *row = row_of(g_case->entry);
            ++row->ended[end];
            if (end == 1 && g_show) {
                printf("FAULT %08x: at %08x, address %08x, after %llu instructions\n", at, a.eip, g_c->tb, steps);
            }
            row->strayed += (uint32_t)strayed(pages);
        }
        if (g_nan_stored != 0u) {
            g_nan += g_nan_stored;
            printf("NAN %08x seed %u epoch %u: %u dwords\n", at, seed, g_epoch, g_nan_stored);
        }
        ++*(end == 0 || end == 5 ? &g_same : end == 1 ? &g_faults : &g_wild);
        if (g_bench && end == 0 && (g_case != NULL || steps >= BENCH_STEPS)) {
            bench(s, steps, a.eip);
        }
    }
    memory_done();
}

static void test_stop(uint32_t at, uint32_t seed) {
    static state s, a, b;
    char detail[96] = "";
    const char *what;
    random_state(&s, seed, 0);
    s.eip = at;
    start(&s);
    finish(&a, 0);
    memory_after(0);
    start(&s);
    what = x64_run(g_c, g_x64_map[at]) ? "handed back" : NULL;
    finish(&b, 0);
    memory_after(1);
    if (what == NULL) {
        what = differs(&a, &b, 1, detail);
    }
    g_same += what == NULL;
    if (what != NULL) {
        report(at, seed, what, detail);
    }
    memory_done();
}

/* Traces the run both ways. *at0, *at1: the rows they first differ in, or where one of them ends. */
static void trace_run(const state *s, uint32_t at, uint32_t seed, uint32_t *at0, uint32_t *at1) {
    uint32_t i, j;
    g_trace_n[0] = g_trace_n[1] = 0u;
    g_tracing = 1;
    run_both(s, at, seed);
    g_tracing = 0;
    for (i = j = 0u; i < g_trace_n[0] && j < g_trace_n[1]; ++i, ++j) {
        if (memcmp(&g_trace[0][i], &g_trace[1][j], sizeof g_trace[0][i]) != 0) {
            break;
        }
    }
    *at0 = i;
    *at1 = j;
}

static void print_trace(uint32_t i, uint32_t j) {
    uint32_t k, from;
    printf("traced %u lifted, %u x64 instructions; the same up to %u\n", g_trace_n[0], g_trace_n[1], i);
    for (from = i > 12u ? i - 12u : 0u, k = j - (i - from); from < i + 3u && from < g_trace_n[0]; ++from, ++k) {
        const trace_row *a = &g_trace[0][from], *b = k < g_trace_n[1] ? &g_trace[1][k] : a;
        printf("TRACE %08x %08x %08x %08x %08x %08x %08x %08x %08x\n", a->eip, a->r[0], a->r[1], a->r[2], a->r[3], a->r[4],
               a->r[5], a->r[6], a->r[7]);
        if (memcmp(a, b, sizeof *a) != 0) {
            printf("  x64 %08x %08x %08x %08x %08x %08x %08x %08x %08x\n", b->eip, b->r[0], b->r[1], b->r[2], b->r[3], b->r[4],
                   b->r[5], b->r[6], b->r[7]);
        }
    }
}

static void test_trace(uint32_t at, uint32_t seed) {
    static state s;
    uint32_t i, j;
    random_state(&s, seed, 0);
    s.eip = at;
    s.flags[6] = 0u;
    trace_run(&s, at, seed, &i, &j);
    print_trace(i, j);
}

/* ---- recorded calls ---- */
static void test_case(const native_case_head *h) {
    static state s;
    memset(&s, 0, sizeof s);
    memcpy(s.r, h->r, sizeof s.r);
    s.eip = h->entry;
    memcpy(s.flags, h->flags, 7u);
    memcpy(s.xmm, h->xmm, sizeof s.xmm);
    s.mxcsr = h->mxcsr;
    s.fx = h->fx;
    g_case = h;
    if (find_fn(h->entry) < 0) {
        die("a recorded call of no lifted function");
    }
    run_both(&s, h->entry, h->call);
    g_case = NULL;
}

/* 1: every range of the record is where this process can put it. */
static int case_fits(const native_case_head *h, const uint8_t *end) {
    const uint8_t *p = (const uint8_t *)(h + 1) + h->n_ptrs * sizeof(native_case_ptr);
    uint32_t i;
    uint64_t pn;
    for (i = 0u; i < h->n_ranges; ++i) {
        const native_case_range *r = (const native_case_range *)p;
        for (pn = r->addr >> 12; pn <= ((uint64_t)r->addr + r->len - (r->len != 0u)) >> 12; ++pn) {
            if (pn < 0x10u || pn >= 0xffff0u || g_page[pn] == P_HOST) {
                return 0;
            }
        }
        p += sizeof *r + ((r->len + 3u) & ~3u);
    }
    if (p != end) {
        die("a record is not laid out as native_cases.h says");
    }
    return 1;
}

/* The file's records, each at a multiple of parts by its number; returns how many were run. */
static uint32_t test_cases(const char *path, uint32_t part, uint32_t parts, uint32_t most, uint32_t only) {
    const HANDLE f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0u, NULL);
    const HANDLE m = f != INVALID_HANDLE_VALUE ? CreateFileMappingA(f, NULL, PAGE_READONLY, 0u, 0u, NULL) : NULL;
    const uint8_t *view = m != NULL ? MapViewOfFile(m, FILE_MAP_READ, 0u, 0u, 0u) : NULL;
    const native_cases_file *head = (const native_cases_file *)view;
    LARGE_INTEGER size;
    uint64_t at;
    uint32_t n = 0u, ran = 0u, unfit = 0u, seen[64] = {0};
    if (view == NULL || !GetFileSizeEx(f, &size) || head->magic != NATIVE_CASES_MAGIC || head->version != NATIVE_CASES_VERSION
        || head->head_size != sizeof(native_case_head)) {
        die("cannot read the recorded calls");
    }
    for (at = sizeof *head; at + sizeof(native_case_head) <= (uint64_t)size.QuadPart; ++n) {
        const native_case_head *h = (const native_case_head *)(view + at);
        if (h->magic != NATIVE_CASE_MAGIC || h->size < sizeof *h || at + h->size > (uint64_t)size.QuadPart) {
            break;
        }
        at += h->size;
        if ((only != 0u && h->entry != only) || (seen[row_of(h->entry) - g_rows]++ >= most && most != 0u) || n % parts != part) {
            continue;
        }
        if (!case_fits(h, view + at)) {
            ++unfit;
            continue;
        }
        test_case(h);
        ++ran;
    }
    printf("cases: %u of the part's records need addresses this process does not have\n", unfit);
    return ran;
}

/* ---- start ---- */
static void load_image(const char *path) {
    FILE *f = fopen(path, "rb");
    long size;
    if (f == NULL || fseek(f, 0, SEEK_END) != 0 || (size = ftell(f)) <= 0 || fseek(f, 0, SEEK_SET) != 0) {
        die("cannot read the image");
    }
    g_image_size = ((uint32_t)size + LM_PAGE - 1u) & ~(LM_PAGE - 1u);
    g_pristine = VirtualAlloc(NULL, g_image_size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (g_pristine == NULL || fread(g_pristine, 1u, (size_t)size, f) != (size_t)size) {
        die("cannot read the image");
    }
    fclose(f);
}

static void reserve_guest(void) {
    MEMORY_BASIC_INFORMATION mbi;
    uint64_t a = 0x10000u, end = 1ull << 32;
    x64_reserve();
    while (a < end && VirtualQuery((void *)(uintptr_t)a, &mbi, sizeof mbi) != 0u) {
        uint64_t lo = (uint64_t)(uintptr_t)mbi.BaseAddress, hi = lo + mbi.RegionSize, pn;
        a = hi;
        hi = hi > end ? end : hi;
        if (mbi.State == MEM_FREE) {
            const uint64_t from = (lo + 0xffffu) & ~0xffffull;
            if (from < hi && VirtualAlloc((void *)(uintptr_t)from, (SIZE_T)(hi - from), MEM_RESERVE, PAGE_NOACCESS) == NULL) {
                die("cannot reserve the guest's addresses");
            }
            hi = from < hi ? from : hi;
        }
        for (pn = lo >> 12; pn < hi >> 12; ++pn) {
            g_page[pn] = P_HOST;
        }
    }
}

/* The import table's slots get the runner's import addresses; what a call pops comes from the file of stdcall names. */
static void bind_imports(const char *pops) {
    FILE *f = fopen(pops, "r");
    static char names[8192][64];
    static uint32_t bytes[8192];
    uint32_t n = 0u, d, i, k;
    while (f != NULL && n < 8192u && fscanf(f, "%63s %u", names[n], &bytes[n]) == 2) {
        ++n;
    }
    if (f == NULL || n == 0u) {
        die("cannot read the stdcall names");
    }
    fclose(f);
    for (d = img32(img32(0x3cu) + 24u + 96u + 8u); img32(d + 12u) != 0u; d += 20u) {
        const uint32_t look = img32(d) != 0u ? img32(d) : img32(d + 16u);
        for (i = 0u; img32(look + 4u * i) != 0u && g_nimp < MAX_IMPORTS; ++i) {
            const uint32_t hint = img32(look + 4u * i), slot = IMPORT_BASE + IMPORT_STEP * g_nimp;
            if ((hint & 0x80000000u) == 0u) {
                for (k = 0u; k < n && strcmp(names[k], (const char *)g_pristine + hint + 2u) != 0; ++k) {
                }
                g_import_pop[g_nimp] = k < n ? bytes[k] : 0u;
            }
            ++g_nimp;
            memcpy(g_pristine + img32(d + 16u) + 4u * i, &slot, 4u);
        }
    }
}

static void new_epoch(uint32_t epoch) {
    uint32_t i;
    g_epoch = epoch;
    for (i = 0u; i < BASE_PAGES; ++i) {
        made_page(g_base[i], (uint32_t *)(g_base_init + i * LM_PAGE));
        memcpy(GP(g_base[i] << 12), g_base_init + i * LM_PAGE, LM_PAGE);
    }
}

/* ---- native and nativebench ---- */
/* x64_flags_of against the processor: add / sub, then pushfq. */
LIFT_THUNK(t_add_fl) = {0x8b, 0xc1, 0x03, 0xc2, 0x9c, 0x58, 0xc3}; /* mov eax, ecx; add eax, edx; pushfq; pop rax; ret */
LIFT_THUNK(t_sub_fl) = {0x8b, 0xc1, 0x2b, 0xc2, 0x9c, 0x58, 0xc3}; /* mov eax, ecx; sub eax, edx; pushfq; pop rax; ret */

static uint32_t flags_differences(uint32_t n) {
    static const uint32_t edge[] = {0u, 1u, 2u, 0xfu, 0x10u, 0x7fffffffu, 0x80000000u, 0x80000001u, 0xfffffffeu, 0xffffffffu};
    uint32_t i, bad = 0u;
    g_sy = 1u;
    for (i = 0u; i < n; ++i) {
        const uint32_t add = i & 1u, a = sy(2u) != 0u ? edge[sy(10u)] : mix(sy(1u << 30) + 1u), b = sy(2u) != 0u ? edge[sy(10u)] : mix(i);
        const uint32_t f = ((uint32_t(*)(uint32_t, uint32_t))(uintptr_t)(add ? t_add_fl : t_sub_fl))(a, b);
        lift_ctx c;
        x64_flags_of(&c, add, a, b);
        bad += c.cf != (f & 1u) || c.pf != (f >> 2 & 1u) || c.af != (f >> 4 & 1u) || c.zf != (f >> 6 & 1u) || c.sf != (f >> 7 & 1u)
               || c.of != (f >> 11 & 1u);
    }
    return bad;
}

/* One run of s, translated without (on 0) or with the native functions: the time of the run alone, in microseconds. */
static double timed_run(state *s, int on) {
    static state out;
    LARGE_INTEGER t0, t1, hz;
    int end;
    put_memory(s);
    start(s);
    x64_natives(on);
    g_c->budget = g_c->limit = ~0ull;
    QueryPerformanceCounter(&t0);
    end = whole_run(g_c, 1);
    QueryPerformanceCounter(&t1);
    finish(&out, g_c->in_trial == 0u);
    if (end != 0) {
        printf("BENCH run ended %d at %08x\n", end, out.eip);
    }
    memory_after(1);
    memory_done();
    QueryPerformanceFrequency(&hz);
    return (double)(t1.QuadPart - t0.QuadPart) * 1e6 / (double)hz.QuadPart;
}

static void time_both(state *s, const char *name) {
    double best[2] = {1e30, 1e30};
    const ULONGLONG until = GetTickCount64() + 4000u;
    uint32_t reps = 0u, on;
    while (GetTickCount64() < until || reps < 5u) {
        for (on = 0u; on < 2u; ++on) {
            const double us = timed_run(s, (int)on);
            best[on] = us < best[on] ? us : best[on];
        }
        ++reps;
    }
    printf("BENCH %s: translated %.0f us, native %.0f us (%.1fx), best of %u each\n", name, best[0], best[1], best[0] / best[1], reps);
}

static void native_state(state *s, int bench) {
    memset(s, 0, sizeof *s);
    g_synth = 1;
    g_synth_width = bench ? 960u : 0u;
    g_synth_rows = bench ? 540u : 0u;
    g_page_cap = PAGE_CAP;
    synth(s);
    memory_after(1); /* the state's registers are wanted, its memory is made again at each run */
    memory_done();
}

static int test_native(int bench, uint32_t rounds, uint32_t seed, const char *cases) {
    static state s;
    uint32_t i, ran = 0u, recorded = 0u, flags = 0u;
    g_ab = 1;
    g_budget = ~0ull;
    if (!bench) {
        flags = flags_differences(1000000u);
        printf("x64_flags_of: %u differences in 1000000\n", flags);
    }
    for (i = 0u; i < (bench ? cases == NULL : rounds); ++i) {
        g_synth_seed = mix(seed * 1000003u + i);
        new_epoch(mix(g_synth_seed) | 1u);
        native_state(&s, bench);
        if (bench) {
            time_both(&s, "made-up 960 x 540 texels");
        } else {
            run_both(&s, s.eip, g_synth_seed);
            ++ran;
        }
        g_synth = 0;
    }
    if (cases != NULL) {
        const HANDLE f = CreateFileA(cases, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0u, NULL);
        const HANDLE m = f != INVALID_HANDLE_VALUE ? CreateFileMappingA(f, NULL, PAGE_READONLY, 0u, 0u, NULL) : NULL;
        const uint8_t *view = m != NULL ? MapViewOfFile(m, FILE_MAP_READ, 0u, 0u, 0u) : NULL;
        LARGE_INTEGER size;
        uint64_t at;
        if (view == NULL || !GetFileSizeEx(f, &size) || ((const native_cases_file *)view)->magic != NATIVE_CASES_MAGIC) {
            die("cannot read the recorded calls");
        }
        g_page_cap = PAGE_CAP;
        for (at = sizeof(native_cases_file); at + sizeof(native_case_head) <= (uint64_t)size.QuadPart;) {
            const native_case_head *h = (const native_case_head *)(view + at);
            if (h->magic != NATIVE_CASE_MAGIC || h->size < sizeof *h || at + h->size > (uint64_t)size.QuadPart) {
                break;
            }
            at += h->size;
            /* the recorded calls at a resume point the native code takes over at */
            if ((h->entry != NATIVE_TILES_MAPPED_A && h->entry != NATIVE_TILES_MAPPED_B) || !case_fits(h, view + at)) {
                continue;
            }
            ++recorded;
            if (bench) {
                static state r;
                memset(&r, 0, sizeof r);
                memcpy(r.r, h->r, sizeof r.r);
                r.eip = h->entry;
                memcpy(r.flags, h->flags, 7u);
                memcpy(r.xmm, h->xmm, sizeof r.xmm);
                r.mxcsr = h->mxcsr;
                r.fx = h->fx;
                g_case = h;
                time_both(&r, "a recorded call");
                g_case = NULL;
            } else {
                test_case(h);
            }
        }
    }
    printf("%s: %u made-up states, %u recorded calls, same %llu faulted %llu wild %llu left-out %llu host %llu differences %llu; "
           "native code ran %lld times, declined %lld\n", bench ? "nativebench" : "native", ran, recorded, g_same, g_faults, g_wild,
           g_budget_out, g_host, g_diffs, g_x64_native_ran[0], g_x64_native_declined[0]);
    return flags != 0u || g_diffs != 0ull || (!bench && g_x64_native_ran[0] == 0);
}

int main(int argc, char **argv) {
    static const uint8_t step[] = {0x9c, 0x81, 0x0c, 0x24, 0x00, 0x01, 0x00, 0x00, 0x9d, /* pushfq; or [rsp], 100h; popfq */
                                   0xff, 0x25, 0xf1, 0x0f, 0x00, 0x00};                  /* jmp [rip+0ff1h]: the next page */
    uint32_t part, parts, rounds, seed, only = 0u, i, r, tested = 0u, steps;
    uint64_t covered = 0u, total;
    const volatile int64_t *hits;
    DWORD old;
    if (argc < 11) {
        fprintf(stderr, "usage: test_x64 image.bin game_x64.bin stack_bytes.tsv step|calls part parts rounds seed address exact "
                        "[coverage]\n");
        return 2;
    }
    steps = strcmp(argv[4], "step") == 0;
    g_bench = strcmp(argv[4], "bench") == 0 || strcmp(argv[4], "cases") == 0;
    part = strtoul(argv[5], NULL, 0);
    parts = strtoul(argv[6], NULL, 0);
    rounds = strtoul(argv[7], NULL, 0);
    seed = strtoul(argv[8], NULL, 0);
    only = strtoul(argv[9], NULL, 16);
    g_exact = strcmp(argv[10], "1") == 0;
    g_nest = strcmp(argv[4], "nest") == 0 || getenv("X64_NEST") != NULL;
    g_show = getenv("X64_SHOW") != NULL;
    g_x64 = 1;
    snprintf(g_x64_path, sizeof g_x64_path, "%s", argv[2]);
    reserve_guest();
    g_core = live_core_get();
    live_native_set(0);
    g_c = lift_ctx_create();
    load_image(argv[1]);
    bind_imports(argv[3]);
    lift_set_image(g_c, GP(LM_IMAGE_BASE), g_image_size);
    lift_set_thunks(g_c, g_core->thunks, g_core->n_thunks);
    lift_set_env(g_c, TEB_LO, NULL, NULL, 0u);
    g_c->mode = 0u;
    g_pprot = calloc(1u << 20, sizeof *g_pprot);
    g_cov_off = calloc((size_t)g_core->n_fns + 1u, sizeof *g_cov_off);
    for (i = 0u; i < g_core->n_fns; ++i) {
        g_cov_off[i + 1u] = g_cov_off[i] + g_core->fns[i].n_insn;
    }
    total = g_cov_off[g_core->n_fns];
    g_cov = calloc((size_t)total + 1u, 1u);
    g_cov_run = calloc((size_t)total + 1u, 1u);
    g_base_init = malloc(BASE_PAGES * LM_PAGE);
    g_after[0] = malloc((size_t)(BASE_PAGES + PAGE_CAP) * LM_PAGE);
    g_after[1] = malloc((size_t)(BASE_PAGES + PAGE_CAP) * LM_PAGE);
    if (g_pprot == NULL || g_cov == NULL || g_cov_run == NULL || g_base_init == NULL || g_after[0] == NULL || g_after[1] == NULL) {
        die("out of memory");
    }
    for (i = 0u; i < BASE_PAGES; ++i) {
        g_base[i] = i < POOL_PAGES ? (POOL_LO >> 12) + i : i < POOL_PAGES + STACK_PAGES ? (STACK_LO >> 12) + i - POOL_PAGES : TEB_LO >> 12;
        if (g_page[g_base[i]] != P_FREE || VirtualAlloc(GP(g_base[i] << 12), LM_PAGE, MEM_COMMIT, PAGE_READWRITE) == NULL) {
            die("cannot map the test's own pages");
        }
        g_page[g_base[i]] = P_BASE;
    }
    for (i = 0u; i < g_image_size >> 12; ++i) {
        if (g_page[(LM_IMAGE_BASE >> 12) + i] != P_FREE) {
            die("the image's addresses are taken");
        }
        g_page[(LM_IMAGE_BASE >> 12) + i] = P_IMAGE;
    }
    if (VirtualAlloc(GP(LM_IMAGE_BASE), g_image_size, MEM_COMMIT, PAGE_READWRITE) == NULL) {
        die("cannot map the image");
    }
    memcpy(GP(LM_IMAGE_BASE), g_pristine, g_image_size);
    VirtualProtect(GP(LM_IMAGE_BASE), g_image_size, PAGE_READONLY, &old);
    for (i = 0x10u; i < 0xffff0u; ++i) {
        g_c->pt[i] = g_page[i] == P_HOST ? NULL : GP(i << 12);
    }
    g_n_probes = live_probe_set(NULL, &g_probes, &hits);
    x64_init(g_probes, g_n_probes);
    live_probe_set_each(probe_seen);
    g_trace[0] = malloc(TRACE_CAP * sizeof *g_trace[0]);
    g_trace[1] = malloc(TRACE_CAP * sizeof *g_trace[1]);
    g_step_ok = calloc(g_x64_n, 1u);
    if (g_trace[0] == NULL || g_trace[1] == NULL || g_step_ok == NULL) {
        die("out of memory");
    }
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &g_main, 0u, FALSE, DUPLICATE_SAME_ACCESS);
    g_step_code = VirtualAlloc(NULL, 2u * LM_PAGE, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    if (g_step_code == NULL || AddVectoredExceptionHandler(1u, faults) == NULL || CreateThread(NULL, 0u, watch, NULL, 0u, NULL) == NULL) {
        die("cannot start");
    }
    memcpy(g_step_code, step, sizeof step);
    g_step_to = (const uint64_t *)(g_step_code + LM_PAGE);
    if (strcmp(argv[4], "trace") == 0) {
        new_epoch(parts);
        test_trace(only, part);
        return 0;
    }
    if (strcmp(argv[4], "native") == 0 || strcmp(argv[4], "nativebench") == 0) {
        return test_native(argv[4][6] == 'b', rounds, seed, argc > 11 ? argv[11] : NULL);
    }
    if (strcmp(argv[4], "stop") == 0) {
        VirtualProtect(g_x64_poll, 1u, PAGE_NOACCESS, &old);
    }
    if (strcmp(argv[4], "cases") == 0) {
        if (argc < 13) {
            die("cases: no file");
        }
        g_page_cap = PAGE_CAP;
        g_budget = 1ull << 40;
        g_transfers = 0xffffffffu;
        new_epoch(1u);
        tested = test_cases(argv[12], part, parts, rounds, only);
        rounds = 0u;
    }
    for (r = 0u; r < rounds; ++r) {
        uint32_t n = steps ? g_x64_n : g_core->n_fns, first = 0u;
        if (only != 0u) { /* its block of values, as in a run of all */
            for (i = 0u; i < n && only != (steps ? g_x64_guest[i] : g_core->fns[i].entry); ++i) {
            }
            first = i - i % (steps ? 4096u : 64u);
            n = i < n ? i + 1u : n;
        }
        for (i = first; i < n; ++i) {
            const uint32_t block = i / (steps ? 4096u : 64u), s = mix(seed * 1000003u + r) + i;
            if (block % parts != part) {
                continue;
            }
            if (g_epoch == 0u || i % (steps ? 4096u : 64u) == 0u) {
                new_epoch(mix(s) | 1u);
            }
            if (only != 0u && only != (steps ? g_x64_guest[i] : g_core->fns[i].entry)) {
                continue;
            }
            ++tested;
            if (strcmp(argv[4], "stop") == 0) {
                test_stop(g_core->fns[i].entry, s);
            } else if (steps) {
                test_step(i, s);
            } else {
                test_call(g_core->fns[i].entry, s);
                { /* and from an instruction in it */
                    const uint32_t entry = g_core->fns[i].entry;
                    uint32_t lo = 0u, hi = g_x64_n;
                    while (hi - lo > 1u) {
                        const uint32_t mid = lo + (hi - lo) / 2u;
                        if (g_x64_guest[mid] <= entry) lo = mid; else hi = mid;
                    }
                    lo += mix(s ^ 0x5bd1e995u) % (g_core->fns[i].n_insn + 1u);
                    test_call(g_x64_guest[lo < g_x64_n ? lo : g_x64_n - 1u], s ^ 0x80000000u);
                }
            }
        }
    }
    /* and from every probe, eight times a round */
    for (r = 0u; only == 0u && (g_nest || strcmp(argv[4], "calls") == 0) && r < 8u * rounds; ++r) {
        for (i = 0u; i < g_n_probes; ++i) {
            if (i % parts == part) {
                const uint32_t s = mix(seed * 1000003u + r) ^ mix(i + 1u);
                new_epoch(mix(s) | 1u);
                ++tested;
                test_call(g_probes[i], s);
            }
        }
    }
    for (i = 0u; i < total; ++i) {
        covered += g_cov[i];
    }
    printf("%s part %u of %u: tested %u same %llu faulted %llu formless %llu wild %llu left-out %llu leaf %llu nan %llu "
           "landed %llu host %llu env %llu probed %llu differences %llu covered %llu of %llu\n", argv[4], part, parts, tested, g_same, g_faults, g_formless, g_wild, g_budget_out,
           g_leaf, g_nan, g_landed, g_host, g_env, g_probed, g_diffs, covered, total);
    if (g_nest) {
        printf("nest: calls %llu elsewhere %llu lift_leave %llu jump %llu threads-ended %llu left-lifted %llu left-x64 %llu\n", g_nested,
               g_unwound[0], g_unwound[1], g_unwound[2], g_ended, g_crossed[0], g_crossed[1]);
    }
    for (i = 0u; g_bench && i < g_n_rows; ++i) {
        const bench_row *w = &g_rows[i];
        printf("ROW %08x %u %llu %llu %llu %llu %u %u %u %u\n", w->entry, w->runs, w->steps, w->cycles[0], w->cycles[1],
               w->cycles[2], w->ended[0], w->ended[1], w->ended[2], w->strayed);
    }
    if (argc > 11) { /* the coverage, for the union of the parts */
        FILE *f = fopen(argv[11], "wb");
        const size_t n = steps ? g_x64_n : (size_t)total;
        if (f == NULL || fwrite(steps ? g_step_ok : g_cov, 1u, n, f) != n) {
            die("cannot write the coverage");
        }
        fclose(f);
    }
    return g_diffs != 0u;
}
