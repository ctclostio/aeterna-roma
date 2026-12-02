/*
 * harness.c - each raised function (scripts/lift/raise/raiser.py) against the lifted function it is raised from, in
 * one x64 process linked against lifted.dll, under the live runner's protocol. Generalised from
 * port/native/test_native64.c (the M4 admission harness): the same identity-mapped guest memory, the same dispatch
 * loop (live_main.c run(): lift_leave longjmps back to it), the same comparison of everything guest-visible.
 *
 *     raise_harness.exe <image.bin> random <entry> <cases> [seed]   differential on randomised calls
 *     raise_harness.exe <image.bin> bench <entry> <cases>           time per call: lifted, raised (and the stand-in)
 *     raise_harness.exe <image.bin> cases <entry> <file>            the calls live.exe --native-capture recorded
 *
 * Each case runs from one state twice (lifted: the function table's row, the /O2 hot form; raised: raised_<entry>)
 * and compares EAX..EDI, EIP, the six status flags and DF, XMM0-7, MXCSR, the x87 state (fxsave image without FOP,
 * FIP, FDP), every call the function made (target, return address, ESP, four argument dwords), how the run ended,
 * and every guest byte either run wrote: write-watched pages of the image, the data region, the whole stack (also
 * below the final ESP: a raised function writes what the lifted one writes) and the TEB page. A call that leaves the
 * function goes to a stub (the allocator 0x100fcc80 gets a block of an arena; any other callee returns a
 * pointer-rich value in EAX and pops what meta.calls says it pops; a callee that returns on the x87 stack pushes
 * 1.5). A raised function that hands an instruction back runs the lifted function from there; the case counts as
 * handed back (the lifted body's coverage bytes were set).
 *
 * Randomised states: registers, stack arguments and a data region of "pointer-rich" dwords (pointers into the
 * region, small integers, floats, 0, -1, anything), random status flags, XMM lanes of floats. The image is mapped at
 * its own address as it is on disk (globals hold their initial values). For 0x1018ce70 and 0x1156a650 the input
 * makers of test_native64.c are used instead (the grid and the strip they describe), and recorded calls exist.
 */
#include <windows.h>
#include <immintrin.h>
#include <intrin.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>

#include "live.h"
#include "native_cases.h"
#include "rz_pilot.h"

#define SENTINEL 0xfffffff0u
#define IMAGE_LO 0x10000000u
#define DATA_LO 0x20000000u
#define DATA_SIZE 0x00400000u
#define STACK_LO 0x21000000u
#define STACK_SIZE 0x00010000u
#define TEB_LO 0x22000000u
#define UNMAPPED 0x30000000u
#define ALLOC_FN 0x100fcc80u
#define FREE_FN 0x100fcc50u
#define MAX_CALLS 64
#define BUDGET 20000000ull /* lifted steps a case may take */

#define G32(a) (*(volatile uint32_t *)(uintptr_t)(uint32_t)(a))
#define GP(a) ((uint8_t *)(uintptr_t)(uint32_t)(a))


/* lifted.dll (live_native.c) */
void live_native_counts(uint64_t out[6]);

/* lift_rt.c's out-of-line memory paths, which lifted.dll does not export and the inline accessors of a raised unit
 * (fast_inc/lift_rt.h, live_sse.h) still name: reached only for an access that straddles two pages (both mapped,
 * as the raised check requires; the identity mapping makes them one host range, so no bounce buffer is needed) or,
 * if the raiser's check were wrong, for an unmapped one: then the harness reports it and ends. */
static int g_c_mapped(uint32_t a, uint32_t n);
static uint32_t g_straddles;
static uint8_t *rz_host(lift_ctx *c, const char *what, uint32_t a, uint32_t n) {
    if (!g_c_mapped(a, n)) {
        printf("UNCOVERED %s at %08x+%u (eip %08x): a raised access the check did not cover\n", what, a, n, c->eip);
        fflush(stdout);
        ExitProcess(5);
    }
    ++g_straddles;
    return (uint8_t *)(uintptr_t)a;
}
uint8_t *lift_mptr(lift_ctx *c, uint32_t addr, uint32_t len) { return rz_host(c, "lift_mptr", addr, len); }
void lift_fault_gp(lift_ctx *c) {
    printf("UNCOVERED #GP at eip %08x: a raised aligned access the check did not cover\n", c->eip);
    fflush(stdout);
    ExitProcess(5);
}
void lift_bounce_commit(lift_ctx *c) { (void)c; }
uint32_t lift_r8(lift_ctx *c, uint32_t a) { return *rz_host(c, "lift_r8", a, 1u); }
uint32_t lift_r16(lift_ctx *c, uint32_t a) { uint16_t v; memcpy(&v, rz_host(c, "lift_r16", a, 2u), 2u); return v; }
uint32_t lift_r32(lift_ctx *c, uint32_t a) { uint32_t v; memcpy(&v, rz_host(c, "lift_r32", a, 4u), 4u); return v; }
void lift_w8(lift_ctx *c, uint32_t a, uint32_t v) { *rz_host(c, "lift_w8", a, 1u) = (uint8_t)v; }
void lift_w16(lift_ctx *c, uint32_t a, uint32_t v) { uint16_t w = (uint16_t)v; memcpy(rz_host(c, "lift_w16", a, 2u), &w, 2u); }
void lift_w32(lift_ctx *c, uint32_t a, uint32_t v) { memcpy(rz_host(c, "lift_w32", a, 4u), &v, 4u); }

typedef struct call_ev {
    uint32_t target, ret, esp, a[4], eax;
} call_ev;

typedef struct outcome {
    uint32_t r[8], eip;
    uint8_t flags[7]; /* cf pf af zf sf of df */
    uint8_t xmm[8][16];
    uint32_t mxcsr;
    uint8_t x87[160];
    int end; /* 0 returned to the sentinel, 1 stopped, 3 fn returned, 4 too many calls, 5 budget, 6 a stub's stack unmapped */
    call_ev calls[MAX_CALLS];
    int n_calls;
    uint32_t *pages; /* guest pages the run wrote, ascending, and their bytes after it */
    uint8_t *bytes;
    uint32_t n_pages, cap;
    int fallback;
    uint64_t cycles, steps;
} outcome;

static const live_core *g_core;
static lift_ctx *g_c;
static const rz_pilot *g_pilot;
static int g_mode; /* 0 lifted, 1 raised, 2 the native stand-in (the table row with live_native_set(1)) */
static uint8_t g_cov[8192], g_cov_union[8192];
static uint32_t g_rng = 0x12345678u, g_used, g_made_hi, g_arena, g_image_size;
static uint8_t *g_image_pristine, *g_snap_data, *g_snap_stack, g_teb_pristine[4096];
static int g_cases_mode;

static uint32_t rnd(void) {
    g_rng ^= g_rng << 13;
    g_rng ^= g_rng >> 17;
    g_rng ^= g_rng << 5;
    return g_rng;
}

static uint32_t fbits(float f) {
    uint32_t u;
    memcpy(&u, &f, 4u);
    return u;
}

/* fld dword [rcx]; fldcw word [rcx] */
LIFT_THUNK(t_fld) = {0xd9, 0x01, 0xc3};
LIFT_THUNK(t_fldcw) = {0xd9, 0x29, 0xc3};

/* ---- guest memory ---------------------------------------------------------------------------------------- */
typedef struct region {
    uint32_t lo, size;
} region;
static region g_regions[4]; /* ascending: image, data, stack, TEB */
static uint32_t g_n_regions;

static void map_region(uint32_t lo, uint32_t size) {
    uint32_t base = lo & ~0xffffu;
    if (VirtualAlloc((void *)(uintptr_t)base, lo + size - base, MEM_RESERVE | MEM_COMMIT | MEM_WRITE_WATCH, PAGE_READWRITE)
        != (void *)(uintptr_t)base) {
        fprintf(stderr, "raise_harness: cannot map guest range %08x+%x at its own address (error %lu)\n", lo, size,
                GetLastError());
        exit(2);
    }
    g_regions[g_n_regions].lo = lo;
    g_regions[g_n_regions].size = size;
    ++g_n_regions;
}

static void set_pages(uint32_t lo, uint32_t size) {
    uint32_t pn;
    for (pn = lo >> 12; pn < (lo + size + 4095u) >> 12; ++pn) g_c->pt[pn] = GP(pn << 12);
}

static int mapped(uint32_t a, uint32_t n);
static int g_c_mapped(uint32_t a, uint32_t n) { return mapped(a, n); }

static int mapped(uint32_t a, uint32_t n) {
    uint32_t p;
    if ((uint64_t)a + n > 0x100000000ull) return 0;
    for (p = a >> 12; p <= (a + n - 1u) >> 12; ++p) {
        if (g_c->pt[p] == NULL) return 0;
    }
    return 1;
}

/* What page p held when the case started. */
static const uint8_t *snap_page(uint32_t p) {
    static uint8_t zero[4096], tmp[4096];
    uint32_t a = p << 12;
    if (a >= IMAGE_LO && a < IMAGE_LO + g_image_size) return g_image_pristine + (a - IMAGE_LO);
    if (a >= DATA_LO && a < DATA_LO + DATA_SIZE) {
        uint32_t off = a - DATA_LO;
        if (off >= g_used) return zero;
        if (off + 4096u <= g_used) return g_snap_data + off;
        memset(tmp, 0, sizeof tmp);
        memcpy(tmp, g_snap_data + off, g_used - off);
        return tmp;
    }
    if (a >= STACK_LO && a < STACK_LO + STACK_SIZE) return g_snap_stack + (a - STACK_LO);
    if (a == TEB_LO) return g_teb_pristine;
    return zero;
}

/* The pages the run wrote (each region's write watch, reset), kept in o, then put back as the case started. */
static void collect(outcome *o) {
    static void *pages[0x4000];
    uint32_t i;
    o->n_pages = 0u;
    for (i = 0u; i < g_n_regions; ++i) {
        ULONG_PTR n = sizeof pages / sizeof pages[0], k;
        ULONG gran;
        if (GetWriteWatch(WRITE_WATCH_FLAG_RESET, GP(g_regions[i].lo & ~0xfffu), (g_regions[i].size + 4095u) & ~0xfffu, pages,
                          &n, &gran) != 0u) {
            fprintf(stderr, "raise_harness: GetWriteWatch failed (%lu)\n", GetLastError());
            exit(2);
        }
        for (k = 0u; k < n; ++k) {
            uint32_t p = (uint32_t)((uintptr_t)pages[k] >> 12);
            if (o->n_pages == o->cap) {
                o->cap = o->cap ? 2u * o->cap : 64u;
                o->pages = realloc(o->pages, o->cap * sizeof *o->pages);
                o->bytes = realloc(o->bytes, (size_t)o->cap * 4096u);
                if (o->pages == NULL || o->bytes == NULL) exit(2);
            }
            o->pages[o->n_pages] = p;
            memcpy(o->bytes + (size_t)o->n_pages * 4096u, GP(p << 12), 4096u);
            ++o->n_pages;
            memcpy(GP(p << 12), snap_page(p), 4096u);
        }
    }
    for (i = 0u; i < g_n_regions; ++i) { /* the restores above were writes too */
        ULONG_PTR n = sizeof pages / sizeof pages[0];
        ULONG gran;
        GetWriteWatch(WRITE_WATCH_FLAG_RESET, GP(g_regions[i].lo & ~0xfffu), (g_regions[i].size + 4095u) & ~0xfffu, pages, &n,
                      &gran);
    }
}

/* ---- the dispatch loop -------------------------------------------------------------------------------------- */
static const lift_fn_entry *find_fn(uint32_t eip) {
    uint32_t lo = 0u, hi = g_core->n_ranges;
    while (lo < hi) {
        uint32_t mid = (lo + hi) / 2u;
        const live_range *r = &g_core->ranges[mid];
        if (eip < r->lo) hi = mid;
        else if (eip >= r->hi) lo = mid + 1u;
        else return &g_core->fns[r->fn];
    }
    return NULL;
}

static uint32_t rich(void);

static int stub(lift_ctx *c, outcome *o) {
    uint32_t esp = c->r[LM_ESP], k, pop = 0u, fp = 0u;
    call_ev *e;
    if (!mapped(esp, 20u)) return 0;
    e = &o->calls[o->n_calls++];
    e->target = c->eip;
    e->ret = G32(esp);
    e->esp = esp;
    for (k = 0u; k < 4u; ++k) e->a[k] = G32(esp + 4u + 4u * k);
    for (k = 0u; k < g_pilot->n_calls; ++k) {
        if (g_pilot->calls[k].ret == e->ret) {
            pop = g_pilot->calls[k].pop;
            fp = g_pilot->calls[k].fp_ret;
        }
    }
    if (c->eip == ALLOC_FN) {
        uint32_t size = e->a[0] > 0x10000u ? 0x10000u : e->a[0];
        g_arena = (g_arena + 15u) & ~15u;
        e->eax = g_arena;
        g_arena += size + 16u;
    } else if (c->eip == FREE_FN) {
        e->eax = 0u;
    } else {
        e->eax = g_cases_mode ? 0u : DATA_LO + ((((uint32_t)o->n_calls * 0x9e3779b1u) >> 8) % (g_used / 4u)) * 4u;
    }
    if (fp) {
        float v = 1.5f;
        LIFT_TX(t_fld)(&v);
    }
    c->r[LM_EAX] = e->eax;
    c->r[LM_ECX] = 0x5eed0000u ^ (uint32_t)o->n_calls;
    c->r[LM_EDX] = 0x5eed1000u ^ (uint32_t)o->n_calls;
    c->eip = e->ret;
    c->r[LM_ESP] = esp + 4u + pop;
    return 1;
}

static int drive(lift_ctx *c, outcome *o) {
    int j = setjmp(c->jb);
    ((_JUMP_BUFFER *)c->jb)->Frame = 0u; /* as live_main.c run(): longjmp without unwinding */
    if (j == LIVE_JMP_STOP) return c->steps >= c->limit ? 5 : 1;
    for (;;) {
        const lift_fn_entry *fe;
        if (c->eip == SENTINEL) return 0;
        fe = find_fn(c->eip);
        if (fe != NULL && fe->entry == g_pilot->entry) {
            c->cov = g_cov;
            if (g_mode == 1) g_pilot->raised(c);
            else fe->fn(c);
            return 3;
        }
        if (o->n_calls == MAX_CALLS) return 4;
        if (!stub(c, o)) return 6;
    }
}

/* A raised function keeps no step count (the lifted function's budget ends a run that does not stop), so a wrong
 * one may loop for ever: a run that takes more than WATCH_MS ends the harness with HANG. */
#define WATCH_MS 20000u
static volatile LONG64 g_run_since; /* GetTickCount64 when the current run began; 0 between runs */
static volatile LONG g_run_mode, g_run_case;

static DWORD WINAPI watchdog(void *arg) {
    (void)arg;
    for (;;) {
        LONG64 since = g_run_since;
        Sleep(500u);
        if (since != 0 && since == g_run_since && GetTickCount64() - (ULONGLONG)since > WATCH_MS) {
            printf("HANG %08x case %ld: a %s run took more than %u s\n", g_pilot->entry, g_run_case,
                   g_run_mode == 0 ? "lifted" : g_run_mode == 1 ? "raised" : "native", WATCH_MS / 1000u);
            fflush(stdout);
            ExitProcess(6);
        }
    }
}

static int drive_watched(lift_ctx *c, outcome *o) {
    int end;
    g_run_mode = g_mode;
    g_run_since = (LONG64)GetTickCount64();
    end = drive(c, o);
    g_run_since = 0;
    return end;
}

/* ---- one case: the state it starts from, run one way ------------------------------------------------------- */
typedef struct start_state {
    uint32_t r[8], esp0;
    uint8_t flags[7], xmm[8][16];
    uint32_t mxcsr;
    uint16_t fcw;
    uint32_t x87_depth, x87_vals[8];
} start_state;

static void run_case(const start_state *s, int mode, outcome *o) {
    lift_ctx *c = g_c;
    uint8_t fx[512 + 64], *fxa = (uint8_t *)(((uintptr_t)fx + 63u) & ~(uintptr_t)63u);
    uint32_t k;
    g_arena = (DATA_LO + g_used + 0x1000u) & ~0xfffu;
    memset(g_cov, 0, sizeof g_cov);
    o->n_calls = 0;
    memset(o->calls, 0, sizeof o->calls);
    memcpy(c->r, s->r, sizeof c->r);
    c->eip = g_pilot->entry;
    memcpy(&c->cf, s->flags, 7u);
    c->steps = 0u;
    c->budget = c->limit = BUDGET;
    live_fp_enter(c); /* clears c->xmm: set after */
    memcpy(c->xmm, s->xmm, sizeof c->xmm);
    for (k = 0u; k < s->x87_depth; ++k) LIFT_TX(t_fld)((void *)&s->x87_vals[k]);
    LIFT_TX(t_fldcw)((void *)&s->fcw);
    _mm_setcsr(s->mxcsr);
    live_native_set(mode == 2);
    g_mode = mode;
    {
        uint64_t t0 = __rdtsc();
        o->end = drive_watched(c, o);
        o->cycles = __rdtsc() - t0;
    }
    o->steps = c->steps;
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
    o->fallback = 0;
    for (k = 0u; k < sizeof g_cov; ++k) o->fallback |= g_cov[k];
    if (mode == 0) {
        for (k = 0u; k < sizeof g_cov; ++k) g_cov_union[k] |= g_cov[k];
    }
    collect(o);
}

static int g_shown, g_flags_at_fault;
static char g_note[256];

/* Bytes [g_skip_lo, g_skip_hi) are not compared: set only for the native stand-in against the lifted function, whose
 * admission rule (test_native64.c) leaves out the stack below the final ESP. The raised function is held to all of it. */
static uint32_t g_skip_lo, g_skip_hi;

static int mem_differs(const outcome *a, const outcome *b, uint32_t *where) {
    uint32_t i = 0u, j = 0u;
    while (i < a->n_pages || j < b->n_pages) {
        uint32_t pa = i < a->n_pages ? a->pages[i] : 0xffffffffu, pb = j < b->n_pages ? b->pages[j] : 0xffffffffu, p, k;
        const uint8_t *x, *y;
        if (pa == pb) {
            p = pa;
            x = a->bytes + (size_t)i++ * 4096u;
            y = b->bytes + (size_t)j++ * 4096u;
        } else if (pa < pb) {
            p = pa;
            x = a->bytes + (size_t)i++ * 4096u;
            y = snap_page(pa);
        } else {
            p = pb;
            x = snap_page(pb);
            y = b->bytes + (size_t)j++ * 4096u;
        }
        for (k = 0u; k < 4096u; ++k) {
            if (x[k] != y[k] && !((p << 12) + k >= g_skip_lo && (p << 12) + k < g_skip_hi)) {
                *where = (p << 12) + k;
                return 1;
            }
        }
    }
    return 0;
}

static int compare(int idx, const outcome *a, const outcome *b, const char *label) {
    const char *what = NULL;
    uint32_t where = 0u;
    if (a->end != b->end) what = "how the run ended";
    else if (memcmp(a->r, b->r, sizeof a->r) != 0 || a->eip != b->eip) what = "registers";
    else if (memcmp(a->flags, b->flags, 7u) != 0) what = "flags";
    else if (memcmp(a->xmm, b->xmm, sizeof a->xmm) != 0) what = "xmm";
    else if (a->mxcsr != b->mxcsr) what = "mxcsr";
    else if (memcmp(a->x87, b->x87, sizeof a->x87) != 0) what = "x87";
    else if (a->n_calls != b->n_calls || memcmp(a->calls, b->calls, sizeof a->calls) != 0) what = "calls";
    else if (mem_differs(a, b, &where)) what = "memory";
    if (what == NULL) return 0;
    /* only the status flags differ, and both runs stopped at a fault (raiser.py --flags live leaves the flags that
     * are dead at a failed check stale in c) */
    if (strcmp(what, "flags") == 0 && a->end == 1) ++g_flags_at_fault;
    if (g_shown++ < 10) {
        int k;
        printf("MISMATCH %08x case %d: %s (end %d/%d, handed back %d/%d)", g_pilot->entry, idx, what, a->end, b->end,
               a->fallback, b->fallback);
        if (where) printf(" at %08x", where);
        printf("\n  lifted:");
        for (k = 0; k < 8; ++k) printf(" %08x", a->r[k]);
        printf(" eip %08x mxcsr %04x flags %u%u%u%u%u%u%u\n  %s:", a->eip, a->mxcsr, a->flags[0], a->flags[1],
               a->flags[2], a->flags[3], a->flags[4], a->flags[5], a->flags[6], label);
        for (k = 0; k < 8; ++k) printf(" %08x", b->r[k]);
        printf(" eip %08x mxcsr %04x flags %u%u%u%u%u%u%u\n", b->eip, b->mxcsr, b->flags[0], b->flags[1], b->flags[2],
               b->flags[3], b->flags[4], b->flags[5], b->flags[6]);
        if (g_note[0]) printf("  case: %s\n", g_note);
    }
    return 1;
}

/* ---- randomised states ----------------------------------------------------------------------------------------- */
/* A pointer-rich dword: what a register, an argument or a word of the data region holds. Each case draws how
 * pointer-rich it is (g_pdens percent pointers into the data region) and whether half its words come from a small
 * pool of values (so that compares of two words find them equal now and then). */
static uint32_t g_pdens = 40u, g_pool[16], g_pool_n;

static uint32_t rich(void) {
    uint32_t r;
    if (g_pool_n != 0u && rnd() % 2u) return g_pool[rnd() % g_pool_n];
    if (rnd() % 100u < g_pdens) return rnd() % 8u ? DATA_LO + (rnd() % (g_used / 4u)) * 4u : DATA_LO + rnd() % g_used;
    r = rnd() % 60u;
    if (r < 16u) return rnd() % 16u;
    if (r < 26u) return fbits((float)((int)(rnd() % 2049u) - 1024) / 16.0f);
    if (r < 34u) return 0u;
    if (r < 38u) return 0xffffffffu;
    if (r < 46u) return fbits((float)(rnd() % 1025u) / 1024.0f);
    return rnd();
}

static void base_state(start_state *s) {
    int k;
    memset(s, 0, sizeof *s);
    for (k = 0; k < 8; ++k) s->r[k] = rich();
    for (k = 0; k < 6; ++k) s->flags[k] = (uint8_t)(rnd() & 1u);
    s->flags[6] = 0u; /* DF clear, as the ABI requires at a call */
    for (k = 0; k < 8; ++k) {
        int b;
        for (b = 0; b < 16; b += 4) {
            uint32_t v = rnd() % 4u ? fbits((float)((int)(rnd() % 4097u) - 2048) / 64.0f) : rnd();
            memcpy(&s->xmm[k][b], &v, 4u);
        }
    }
    s->mxcsr = 0x1f80u;
    s->fcw = 0x027fu;
    s->esp0 = STACK_LO + STACK_SIZE - 0x400u - 4u * (rnd() % 32u);
    s->r[LM_ESP] = s->esp0;
}

static void begin_data(uint32_t used) {
    if (g_made_hi > DATA_LO + used) memset(GP(DATA_LO + used), 0, g_made_hi - (DATA_LO + used));
    g_used = used;
}

/* x87 control words and MXCSR values a randomised call may start with (make_cells' set, from test_native64.c):
 * 0x027e and 0x1f00 unmask the invalid-operation exception, so a raised function's FP guard (raised_rt.h
 * rz_fp_masked) is exercised, and a function raised without one is reported from a stale c->eip (the mutation
 * check_raised.py --mutate fpguard). */
static const uint16_t g_fcws[] = {0x027fu, 0x007fu, 0x037fu, 0x0e7fu, 0x067fu, 0x0a7fu, 0x027eu};
static const uint32_t g_csrs[] = {0x1f80u, 0x1f80u, 0x1f80u, 0x1f80u, 0x9f80u, 0x3f80u, 0x1fc0u, 0x1f00u, 0x1f81u, 0x1fa0u};

static void fp_control(start_state *s) {
    s->fcw = rnd() % 3u == 0u ? g_fcws[rnd() % (sizeof g_fcws / sizeof g_fcws[0])] : 0x027fu;
    s->mxcsr = rnd() % 3u == 0u ? g_csrs[rnd() % (sizeof g_csrs / sizeof g_csrs[0])] : 0x1f80u;
}

static void make_generic(start_state *s, int bench) {
    static const uint32_t dens[] = {30u, 60u, 85u};
    uint32_t k, used = 0x4000u + (rnd() % 8u) * 0x2000u;
    begin_data(used);
    g_pdens = dens[rnd() % 3u];
    g_pool_n = 0u;
    {
        uint32_t pool[16], n = rnd() % 3u == 0u ? 0u : 2u + rnd() % 14u;
        for (k = 0u; k < n; ++k) pool[k] = rich();
        memcpy(g_pool, pool, sizeof pool);
        g_pool_n = n;
    }
    for (k = 0u; k < used; k += 4u) G32(DATA_LO + k) = rich();
    g_made_hi = DATA_LO + used;
    base_state(s);
    for (k = STACK_LO; k < STACK_LO + STACK_SIZE; k += 4u) G32(k) = rich();
    G32(s->esp0) = SENTINEL;
    if (!bench) fp_control(s); /* timed calls keep the masked defaults (and the same draws as before) */
    snprintf(g_note, sizeof g_note, "generic, %u bytes of data, %u%% pointers, pool %u, esp %08x, fcw %04x, mxcsr %04x", used,
             g_pdens, g_pool_n, s->esp0, s->fcw, s->mxcsr);
}

/* 0x1156a650 and 0x1018ce70: the input makers of port/native/test_native64.c (make_dxt, make_cells), to their
 * layouts: dxt1_strip.h and grid_cells.h. */
static uint32_t galloc(uint32_t size) {
    uint32_t p = (DATA_LO + g_used + 15u) & ~15u;
    if (p + size > DATA_LO + DATA_SIZE - 0x20000u) exit(2);
    g_used = p + size - DATA_LO;
    return p;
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

static void plain_state(start_state *s, int bench) {
    base_state(s);
    if (bench) {
        int k;
        for (k = 0; k < 6; ++k) s->flags[k] = 0u;
    }
}

static void make_dxt(start_state *s, int bench) {
    uint32_t w = bench ? 256u : rnd() % 65u, begin, end, bpr, pitch, rows, src, dst, ctx, range, dst_len, strips;
    begin_data(0u);
    if (!bench && rnd() % 3u == 0u) w &= ~3u;
    begin = bench ? 0u : rnd() % 24u;
    end = bench ? 16u : rnd() % 40u;
    if (!bench && rnd() % 2u) begin &= ~3u;
    bpr = (w + 3u) / 4u;
    pitch = bpr * 16u + (bench ? 0u : (rnd() % 3u) * 4u + (rnd() % 2u ? 0u : 16u));
    rows = (end > begin ? end : begin) + 8u;
    src = galloc(pitch * rows + 64u);
    fill(src, pitch * rows + 64u, bench ? 0 : (int)(rnd() % 5u));
    strips = end > begin ? (end - begin + 3u) / 4u : 0u;
    dst_len = ((begin * w) >> 1) + strips * bpr * 8u + 64u;
    if (!bench && rnd() % 16u == 0u) {
        dst = src + 16u * (rnd() % 8u);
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
    if (!bench && rnd() % 64u == 0u) G32(ctx) = UNMAPPED;
    range = galloc(12u);
    G32(range) = begin;
    G32(range + 4u) = end;
    G32(range + 8u) = 4u;
    g_made_hi = DATA_LO + g_used;
    plain_state(s, bench);
    s->r[LM_ECX] = ctx;
    G32(s->esp0) = SENTINEL;
    G32(s->esp0 + 4u) = range;
    snprintf(g_note, sizeof g_note, "dxt w %u rows %u-%u pitch %u", w, begin, end, pitch);
}

static uint32_t odd_float(void) {
    static const uint32_t k[] = {0x7fc00000u, 0xff800000u, 0x7f800000u, 0x00000001u, 0x80000000u, 0x00000000u, 0x7f7fffffu};
    return k[rnd() % (sizeof k / sizeof k[0])];
}

static void make_cells(start_state *s, int bench) {
    uint32_t grid, centre, arr, data, cap, count, maxi, kind = bench ? 0u : rnd() % 16u;
    float cs = bench ? 1.0f : (float)(1u + rnd() % 8u) * 0.5f, cx, cy, r;
    begin_data(0u);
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
    plain_state(s, bench);
    G32(s->esp0 + 8u) = fbits(r);
    if (kind == 1u) G32(centre + (rnd() & 4u)) = odd_float();
    if (kind == 2u) G32(s->esp0 + 8u) = odd_float();
    if (kind == 3u) G32(grid + 0x1cu + 4u * (rnd() % 3u)) = odd_float();
    if (kind == 4u) G32(s->esp0 + 8u) = fbits(-r);
    if (kind == 5u) G32(s->esp0 + 8u) = fbits(r * 1000.0f);
    if (kind >= 1u && kind <= 5u && maxi > 47u) {
        maxi = rnd() % 48u;
        G32(grid + 0x14u) = maxi;
    }
    cap = bench ? 4096u : (rnd() % 5u == 0u ? 0u : 1u + rnd() % 300u);
    count = cap == 0u ? 0u : (rnd() % 4u == 0u ? cap : rnd() % (cap + 1u));
    if (!bench && rnd() % 32u == 0u) count = cap + 1u + rnd() % 4u;
    if (bench) count = 0u;
    if (kind == 7u) {
        cap = 1u + rnd() % 3u;
        count = rnd() % cap;
    }
    arr = galloc(12u);
    data = cap != 0u ? galloc(8u * cap + 32u) : 0u;
    if (data != 0u) fill(data, 8u * cap + 32u, 0);
    if (kind == 6u && data != 0u) arr = data + 8u * (rnd() % (cap + 1u));
    if (kind == 7u && cap != 0u) data = grid + 0x10u - 8u * (rnd() % 4u);
    if (kind == 8u && cap != 0u) data = centre - 8u * (rnd() % 3u);
    if (kind == 9u && cap != 0u) data = s->esp0 - 0x40u;
    if (kind == 10u) data = UNMAPPED;
    G32(arr) = cap;
    G32(arr + 4u) = count;
    G32(arr + 8u) = data;
    g_made_hi = DATA_LO + g_used;
    s->r[LM_ECX] = grid;
    G32(s->esp0) = SENTINEL;
    G32(s->esp0 + 4u) = centre;
    G32(s->esp0 + 0xcu) = arr;
    if (!bench) {
        if (rnd() % 8u == 0u) {
            uint32_t k;
            s->x87_depth = 6u + rnd() % 3u;
            for (k = 0u; k < 8u; ++k) s->x87_vals[k] = fbits((float)(k + 1u));
            if (maxi > 47u) {
                maxi = rnd() % 48u;
                G32(grid + 0x14u) = maxi;
            }
        }
        fp_control(s);
    }
    snprintf(g_note, sizeof g_note, "cells kind %u cap %u count %u maxi %u", kind, cap, count, maxi);
}

static void make(start_state *s, int bench) {
    if (g_pilot->entry == 0x1156a650u) {
        make_dxt(s, bench);
    } else if (g_pilot->entry == 0x1018ce70u) {
        make_cells(s, bench);
    } else {
        make_generic(s, bench);
    }
    /* the case's bytes, for restores; then the write watch starts from here */
    memcpy(g_snap_data, GP(DATA_LO), g_used);
    memcpy(g_snap_stack, GP(STACK_LO), STACK_SIZE);
    {
        outcome scratch = {0};
        collect(&scratch); /* resets the watch (and puts back what the maker wrote, which is the snapshot) */
        free(scratch.pages);
        free(scratch.bytes);
    }
}

static int random_mode(int cases, uint32_t seed) {
    static outcome a, b;
    int i, bad = 0, compared = 0, handed = 0, budget = 0, ended[8] = {0}, raised_fb = 0;
    uint32_t k, reached = 0u;
    g_rng = seed;
    for (i = 0; i < cases; ++i) {
        start_state s;
        g_run_case = i;
        make(&s, 0);
        run_case(&s, 0, &a);
        if (a.end == 5) {
            ++budget;
            continue;
        }
        run_case(&s, 1, &b);
        ++compared;
        ++ended[a.end & 7];
        bad += compare(i, &a, &b, "raised");
        handed += b.fallback;
        raised_fb += b.fallback && !a.fallback;
        if (!a.fallback && a.end == 0) {
            printf("INVALID %08x case %d: the lifted body did not run\n", g_pilot->entry, i);
            ++bad;
        }
    }
    for (k = 0u; k < g_pilot->n_insn && k < sizeof g_cov_union; ++k) reached += g_cov_union[k];
    printf("RESULT random %08x cases=%d compared=%d mismatches=%d flags_only_at_fault=%d handed_back=%d budget=%d "
           "returned=%d stopped=%d calls_cut=%d stub_stack=%d reached=%u insns=%u\n", g_pilot->entry, cases, compared, bad,
           g_flags_at_fault, handed, budget, ended[0], ended[1], ended[4], ended[6], reached, g_pilot->n_insn);
    return bad != 0;
}

/* Time per call, the drive loop included (setjmp, the table lookup, the function, lift_leave's jump back): the
 * protocol a call costs in live.exe. Each case runs once per form, the forms interleaved, three timed rounds after one that warms up and picks the cases; the best
 * round's total per form. Cases where the lifted function does not return or a form hands back are left out. */
static int bench_mode(int cases) {
    static outcome o;
    uint64_t best[3] = {~0ull, ~0ull, ~0ull};
    int forms = g_pilot->entry == 0x1156a650u || g_pilot->entry == 0x1018ce70u || g_pilot->entry == 0x1156d710u ? 3 : 2;
    int rep, i, used = 0, handed = 0;
    unsigned char *keep = calloc((size_t)cases, 1u);
    LARGE_INTEGER f, q0, q1;
    uint64_t t0, t1;
    QueryPerformanceFrequency(&f);
    QueryPerformanceCounter(&q0);
    t0 = __rdtsc();
    for (rep = 0; rep < 4; ++rep) {
        uint64_t sum[3] = {0, 0, 0};
        g_rng = 0xbeef1234u;
        for (i = 0; i < cases; ++i) {
            start_state s;
            int m;
            g_run_case = i;
            make(&s, 1);
            for (m = 0; m < forms; ++m) {
                run_case(&s, m, &o);
                if (rep == 0) {
                    if (m == 0) keep[i] = o.end == 0;
                    if (m == 1 && o.fallback) keep[i] = 0, ++handed;
                }
                if (keep[i]) sum[m] += o.cycles;
            }
            if (rep == 0 && keep[i]) ++used;
        }
        if (rep == 0) continue; /* the first round warms up and picks the cases */
        for (i = 0; i < forms; ++i) best[i] = sum[i] < best[i] ? sum[i] : best[i];
    }
    t1 = __rdtsc();
    QueryPerformanceCounter(&q1);
    {
        double ghz = (double)(t1 - t0) / ((double)(q1.QuadPart - q0.QuadPart) / (double)f.QuadPart) / 1e9;
        double l = (double)best[0] / ghz / used, r = (double)best[1] / ghz / used;
        printf("RESULT bench %08x cases=%d used=%d raised_handed_back=%d lifted_ns=%.1f raised_ns=%.1f speedup=%.2f", g_pilot->entry,
               cases, used, handed, l, r, l / r);
        if (forms == 3) {
            double n = (double)best[2] / ghz / used;
            printf(" native_ns=%.1f native_speedup=%.2f", n, l / n);
        }
        printf(" tsc_ghz=%.3f\n", ghz);
    }
    free(keep);
    return 0;
}

/* ---- recorded calls (cases mode): test_native64.c's run_cases, for one raised function ---------------------------- */
#define REC_MARGIN 0x4000u
#define ARENA_SIZE 0x01000000u
LIFT_THUNK(t_fxsave64) = {0x48, 0x0f, 0xae, 0x01, 0xc3};
LIFT_THUNK(t_fxrstor64) = {0x48, 0x0f, 0xae, 0x09, 0xc3};

static __declspec(noinline) void load_x87(const uint8_t *fx, uint32_t mxcsr) {
    __declspec(align(16)) uint8_t img[512];
    LIFT_TX(t_fxsave64)(img);
    memcpy(img, fx, 6u);
    memset(img + 6, 0, 18u);
    memcpy(img + 24, &mxcsr, 4u);
    memcpy(img + 32, fx + 32, 128u);
    LIFT_TX(t_fxrstor64)(img);
}

static uint8_t g_block_used[0x10000];
static uint32_t g_arena_lo, *g_rpages, g_nrpages, g_rpages_cap;
static uint8_t *g_rpage_snap;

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

static void add_rpage(uint64_t lo, uint64_t hi) {
    uint64_t p;
    for (p = lo >> 12; p << 12 < hi; ++p) {
        if (g_nrpages == g_rpages_cap) {
            g_rpages_cap = g_rpages_cap ? 2u * g_rpages_cap : 1024u;
            g_rpages = realloc(g_rpages, g_rpages_cap * sizeof *g_rpages);
            if (g_rpages == NULL) exit(2);
        }
        g_rpages[g_nrpages++] = (uint32_t)p;
    }
}

static int u32_order(const void *a, const void *b) {
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return x < y ? -1 : x > y ? 1 : 0;
}

typedef struct rec_ref {
    const native_case_head *h;
    const native_case_range **rg;
    const uint8_t **bytes;
} rec_ref;

static int case_pages(const rec_ref *k) {
    uint32_t i, n = 0u, esp = k->h->r[LM_ESP];
    g_nrpages = 0u;
    for (i = 0u; i < k->h->n_ranges; ++i) {
        if ((uint64_t)k->rg[i]->addr + k->rg[i]->len > 1ull << 32) return 0;
        add_rpage(k->rg[i]->addr, (uint64_t)k->rg[i]->addr + k->rg[i]->len);
    }
    if (esp < 0x10000u + REC_MARGIN || esp > 0xfffffff0u) return 0;
    add_rpage(esp - REC_MARGIN, (uint64_t)esp + 4u);
    qsort(g_rpages, g_nrpages, sizeof *g_rpages, u32_order);
    for (i = 0u; i < g_nrpages; ++i) {
        if (n == 0u || g_rpages[n - 1u] != g_rpages[i]) g_rpages[n++] = g_rpages[i];
    }
    g_nrpages = n;
    return 1;
}

static void unmap_rpages(void) {
    uint32_t i;
    for (i = 0u; i < g_nrpages; ++i) {
        VirtualFree(GP(g_rpages[i] << 12), 4096u, MEM_DECOMMIT);
        g_c->pt[g_rpages[i]] = NULL;
    }
}

static int map_rpages(void) {
    uint32_t i;
    for (i = 0u; i < g_nrpages; ++i) {
        if (g_block_used[g_rpages[i] >> 4] == 0u || VirtualAlloc(GP(g_rpages[i] << 12), 4096u, MEM_COMMIT, PAGE_READWRITE) != GP(g_rpages[i] << 12)) {
            g_nrpages = i;
            unmap_rpages();
            return 0;
        }
        g_c->pt[g_rpages[i]] = GP(g_rpages[i] << 12);
    }
    return 1;
}

static void run_rec(const rec_ref *k, int mode, outcome *o) {
    lift_ctx *c = g_c;
    uint8_t fx[512 + 64], *fxa = (uint8_t *)(((uintptr_t)fx + 63u) & ~(uintptr_t)63u);
    uint32_t i, len;
    for (i = 0u; i < g_nrpages; ++i) memcpy(GP(g_rpages[i] << 12), g_rpage_snap + (size_t)i * 4096u, 4096u);
    memset(GP(g_arena_lo), 0, g_arena - g_arena_lo);
    g_arena = g_arena_lo;
    memset(g_cov, 0, sizeof g_cov);
    memset(o->calls, 0, sizeof o->calls);
    o->n_calls = 0;
    memcpy(c->r, k->h->r, sizeof c->r);
    c->eip = k->h->entry;
    memcpy(&c->cf, k->h->flags, 7u);
    c->steps = 0u;
    c->budget = c->limit = BUDGET;
    live_fp_enter(c);
    memcpy(c->xmm, k->h->xmm, sizeof c->xmm);
    load_x87(k->h->fx, k->h->mxcsr);
    live_native_set(mode == 2);
    g_mode = mode;
    {
        uint64_t t0 = __rdtsc();
        o->end = drive_watched(c, o);
        o->cycles = __rdtsc() - t0;
    }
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
    len = g_nrpages + ((g_arena - g_arena_lo + 4095u) >> 12);
    if (len > o->cap) {
        o->cap = len;
        o->pages = realloc(o->pages, o->cap * sizeof *o->pages);
        o->bytes = realloc(o->bytes, (size_t)o->cap * 4096u);
        if (o->pages == NULL || o->bytes == NULL) exit(2);
    }
    o->n_pages = 0u;
    for (i = 0u; i < g_nrpages; ++i) { /* every page of the case, the stack below the final ESP too */
        o->pages[o->n_pages] = g_rpages[i];
        memcpy(o->bytes + (size_t)o->n_pages++ * 4096u, GP(g_rpages[i] << 12), 4096u);
    }
    for (i = g_arena_lo; i < g_arena; i += 4096u) {
        o->pages[o->n_pages] = i >> 12;
        memcpy(o->bytes + (size_t)o->n_pages++ * 4096u, GP(i), 4096u);
    }
    o->fallback = 0;
    for (i = 0u; i < sizeof g_cov; ++i) o->fallback |= g_cov[i];
    if (mode == 0) {
        for (i = 0u; i < sizeof g_cov; ++i) g_cov_union[i] |= g_cov[i];
    }
}

static int cases_mode(const char *path, int forms) {
    static outcome a, b, n;
    uint8_t *file;
    size_t size, pos;
    FILE *f = fopen(path, "rb");
    native_cases_file fh;
    uint32_t i, run = 0u, count = 0u, reached = 0u;
    int bad = 0, handed = 0, unmapped = 0, other = 0, budget = 0, native_bad = 0;
    uint64_t cyc[3] = {0, 0, 0};
    if (f == NULL || _fseeki64(f, 0, SEEK_END) != 0) {
        fprintf(stderr, "raise_harness: cannot read %s\n", path);
        return 2;
    }
    size = (size_t)_ftelli64(f);
    file = malloc(size);
    if (file == NULL || _fseeki64(f, 0, SEEK_SET) != 0 || fread(file, 1u, size, f) != size) {
        fprintf(stderr, "raise_harness: cannot read %s\n", path);
        return 2;
    }
    fclose(f);
    memcpy(&fh, file, sizeof fh);
    if (fh.magic != NATIVE_CASES_MAGIC || fh.version != NATIVE_CASES_VERSION || fh.head_size != sizeof(native_case_head)) {
        fprintf(stderr, "raise_harness: %s: not a native cases file of version %u\n", path, NATIVE_CASES_VERSION);
        return 2;
    }
    /* the blocks the cases use, then the arena: 16 MiB of free blocks none of them uses */
    for (pos = sizeof fh; pos + sizeof(native_case_head) <= size;) {
        const native_case_head *h = (const native_case_head *)(file + pos);
        const uint8_t *q;
        rec_ref r;
        if (h->magic != NATIVE_CASE_MAGIC || h->size < sizeof *h || pos + h->size > size) break;
        pos += h->size;
        if (h->entry != g_pilot->entry) continue;
        r.h = h;
        r.rg = malloc((h->n_ranges + 1u) * sizeof *r.rg);
        r.bytes = malloc((h->n_ranges + 1u) * sizeof *r.bytes);
        q = (const uint8_t *)((const native_case_ptr *)(h + 1) + h->n_ptrs);
        for (i = 0u; i < h->n_ranges; ++i) {
            r.rg[i] = (const native_case_range *)q;
            r.bytes[i] = q + sizeof(native_case_range);
            q = r.bytes[i] + ((r.rg[i]->len + 3u) & ~3u);
        }
        if (case_pages(&r)) {
            for (i = 0u; i < g_nrpages; ++i) {
                if (g_block_used[g_rpages[i] >> 4] == 1u) g_block_used[g_rpages[i] >> 4] = 2u;
            }
        }
        free(r.rg);
        free(r.bytes);
    }
    for (run = 0u, i = 0x10u; i < 0x10000u && run < ARENA_SIZE >> 16; ++i) run = g_block_used[i] == 1u ? run + 1u : 0u;
    if (run < ARENA_SIZE >> 16) {
        fprintf(stderr, "raise_harness: no 16 MiB of the low 4 GiB is free of every case\n");
        return 2;
    }
    g_arena_lo = (i - run) << 16;
    if (VirtualAlloc(GP(g_arena_lo), ARENA_SIZE, MEM_COMMIT, PAGE_READWRITE) != GP(g_arena_lo)) return 2;
    set_pages(g_arena_lo, ARENA_SIZE);
    g_arena = g_arena_lo;
    for (pos = sizeof fh; pos + sizeof(native_case_head) <= size;) {
        const native_case_head *h = (const native_case_head *)(file + pos);
        const uint8_t *q;
        rec_ref r;
        uint32_t j;
        if (h->magic != NATIVE_CASE_MAGIC || h->size < sizeof *h || pos + h->size > size) break;
        pos += h->size;
        if (h->entry != g_pilot->entry) {
            ++other;
            continue;
        }
        r.h = h;
        r.rg = malloc((h->n_ranges + 1u) * sizeof *r.rg);
        r.bytes = malloc((h->n_ranges + 1u) * sizeof *r.bytes);
        q = (const uint8_t *)((const native_case_ptr *)(h + 1) + h->n_ptrs);
        for (j = 0u; j < h->n_ranges; ++j) {
            r.rg[j] = (const native_case_range *)q;
            r.bytes[j] = q + sizeof(native_case_range);
            q = r.bytes[j] + ((r.rg[j]->len + 3u) & ~3u);
        }
        ++count;
        g_run_case = (LONG)count;
        if (!case_pages(&r) || !map_rpages()) {
            ++unmapped;
            free(r.rg);
            free(r.bytes);
            continue;
        }
        for (j = 0u; j < h->n_ranges; ++j) memcpy(GP(r.rg[j]->addr), r.bytes[j], r.rg[j]->len);
        G32(h->r[LM_ESP]) = SENTINEL; /* the return address */
        g_rpage_snap = realloc(g_rpage_snap, (size_t)g_nrpages * 4096u);
        for (j = 0u; j < g_nrpages; ++j) memcpy(g_rpage_snap + (size_t)j * 4096u, GP(g_rpages[j] << 12), 4096u);
        run_rec(&r, 0, &a);
        if (a.end == 5) {
            ++budget;
        } else {
            run_rec(&r, 1, &b);
            bad += compare((int)count, &a, &b, "raised");
            handed += b.fallback;
            cyc[0] += a.cycles;
            cyc[1] += b.cycles;
            if (forms == 3) {
                run_rec(&r, 2, &n);
                cyc[2] += n.cycles;
                g_skip_lo = h->r[LM_ESP] - REC_MARGIN;
                g_skip_hi = a.r[LM_ESP];
                native_bad += compare((int)count, &a, &n, "native");
                g_skip_lo = g_skip_hi = 0u;
            }
        }
        unmap_rpages();
        free(r.rg);
        free(r.bytes);
    }
    for (i = 0u; i < g_pilot->n_insn && i < sizeof g_cov_union; ++i) reached += g_cov_union[i];
    printf("RESULT recorded %08x cases=%u mismatches=%d handed_back=%d unmapped=%d budget=%d reached=%u insns=%u "
           "lifted_cycles=%llu raised_cycles=%llu", g_pilot->entry, count, bad, handed, unmapped, budget, reached,
           g_pilot->n_insn, (unsigned long long)cyc[0], (unsigned long long)cyc[1]);
    if (forms == 3) printf(" native_cycles=%llu native_mismatches=%d", (unsigned long long)cyc[2], native_bad);
    printf(" other_records=%d\n", other);
    return bad != 0 || unmapped != 0 || count == 0u;
}

/* ---- main ---------------------------------------------------------------------------------------------------- */
int main(int argc, char **argv) {
    uint32_t entry, k;
    FILE *f;
    if (argc < 5) {
        fprintf(stderr, "usage: raise_harness <image.bin> random|bench|cases <entry> <cases|file> [seed]\n");
        return 2;
    }
    entry = (uint32_t)strtoul(argv[3], NULL, 16);
    for (k = 0u; k < rz_n_pilots; ++k) {
        if (rz_pilots[k].entry == entry) g_pilot = &rz_pilots[k];
    }
    if (g_pilot == NULL) {
        fprintf(stderr, "raise_harness: %08x is not raised in this build\n", entry);
        return 2;
    }
    f = fopen(argv[1], "rb");
    if (f == NULL || _fseeki64(f, 0, SEEK_END) != 0) {
        fprintf(stderr, "raise_harness: cannot read %s\n", argv[1]);
        return 2;
    }
    g_image_size = (uint32_t)_ftelli64(f);
    g_image_pristine = malloc(g_image_size);
    if (g_image_pristine == NULL || _fseeki64(f, 0, SEEK_SET) != 0 || fread(g_image_pristine, 1u, g_image_size, f) != g_image_size) {
        fprintf(stderr, "raise_harness: cannot read %s\n", argv[1]);
        return 2;
    }
    fclose(f);
    g_snap_data = malloc(DATA_SIZE);
    g_snap_stack = malloc(STACK_SIZE);
    if (strcmp(argv[2], "cases") == 0) {
        g_cases_mode = 1;
        reserve_low(); /* before lifted.dll is loaded and lift_ctx_create allocates */
        g_core = live_core_get();
        g_c = lift_ctx_create();
        lift_set_thunks(g_c, g_core->thunks, g_core->n_thunks);
    } else {
        /* every guest range before lifted.dll is loaded (delay-loaded at the first call) */
        map_region(IMAGE_LO, (g_image_size + 4095u) & ~4095u);
        memcpy(GP(IMAGE_LO), g_image_pristine, g_image_size);
        map_region(DATA_LO, DATA_SIZE);
        map_region(STACK_LO, STACK_SIZE);
        map_region(TEB_LO, 4096u);
        memset(g_teb_pristine, 0, sizeof g_teb_pristine);
        /* NT_TIB: ExceptionList (end of the chain), StackBase, StackLimit, Self */
        {
            uint32_t tib[7] = {0xffffffffu, STACK_LO + STACK_SIZE, STACK_LO, 0u, 0u, 0u, TEB_LO};
            memcpy(g_teb_pristine, tib, sizeof tib);
            memcpy(GP(TEB_LO), g_teb_pristine, 4096u);
        }
        g_core = live_core_get();
        g_c = lift_ctx_create();
        lift_set_thunks(g_c, g_core->thunks, g_core->n_thunks);
        set_pages(IMAGE_LO, g_image_size);
        set_pages(DATA_LO, DATA_SIZE);
        set_pages(STACK_LO, STACK_SIZE);
        set_pages(TEB_LO, 4096u);
        g_c->env.fs_base = TEB_LO;
        {
            outcome scratch = {0};
            collect(&scratch);
            free(scratch.pages);
            free(scratch.bytes);
        }
    }
    {
        const lift_fn_entry *fe = find_fn(entry);
        if (fe == NULL || fe->entry != entry) {
            fprintf(stderr, "raise_harness: %08x has no row in lifted.dll's function table\n", entry);
            return 2;
        }
        *g_pilot->fallback = fe->fn; /* the raised function hands back to the table's row (native stand-ins off) */
    }
    live_native_set(0);
    CloseHandle(CreateThread(NULL, 0u, watchdog, NULL, 0u, NULL));
    if (strcmp(argv[2], "random") == 0) return random_mode(atoi(argv[4]), argc > 5 ? (uint32_t)strtoul(argv[5], NULL, 0) : 0x12345678u);
    if (strcmp(argv[2], "bench") == 0) return bench_mode(atoi(argv[4]));
    if (strcmp(argv[2], "cases") == 0) {
        int forms = entry == 0x1156a650u || entry == 0x1018ce70u ? 3 : 2;
        return cases_mode(argv[4], forms);
    }
    fprintf(stderr, "raise_harness: unknown mode %s\n", argv[2]);
    return 2;
}
