/*
 * x64_rt.h - live.exe --x64 1: the game's code runs translated to x64 machine code (scripts/lift/x64/translate.py
 * makes generated/lifted/x64/game_x64.bin) instead of as lifted C. Part of live_main.c, which includes it before run().
 *
 * run() enters translated code at c->eip where there is some (x64_host) and is back when the code leaves: to a guest
 * address without translated code, at a return that no translated call is waiting for, at a stop, or for one
 * instruction the lifted function has to run. Calls, returns and jumps between translated functions, and imports
 * (x64_import_call), stay inside.
 *
 * A host fault in translated code changed no guest register or memory of its instruction (encode.py), so x64_fault
 * hands the instruction to its lifted function, which faults again and is handled as it always was. That is how page
 * protections, guard pages, divide errors and unmasked floating-point exceptions reach the guest.
 *
 * --x64-native: a few resume points of game functions have native C in place of their translated code (x64_natives).
 *
 * Stops: every translated function reads the poll word as it is entered. guest_interrupt takes that page away, so the
 * read faults and the thread comes back to run(), which looks at g_stopping and g_exit_tid.
 */
#ifndef ROME2_X64_RT_H
#define ROME2_X64_RT_H

#include "../native/tile_feedback.h"

#define X64_MAGIC 0x34365841u
#define X64_VERSION 2u
typedef struct x64_header {
    uint32_t magic, version, code_at, code_size, n, guest_at, host_at, functions, probes_at, n_probes;
} x64_header;

_Static_assert(offsetof(lift_ctx, r) == 0u && offsetof(lift_ctx, eip) == 0x20u && offsetof(lift_ctx, df) == 0x2au
                   && offsetof(lift_ctx, xmm) == 0x40u && offsetof(lift_ctx, ymm_hi) == 0x100u,
               "x64_stubs.asm and encode.py use these offsets");

#ifdef LIVE_X64 /* x64_stubs.asm, which build_live.py and live_private.py link; a live.exe without it refuses --x64 1 */
uint32_t x64_enter(lift_ctx *c, uint64_t host, uint32_t ax, uint64_t *map, uint32_t fs_base);
void x64_exit(void);
void x64_fallback(void);
void x64_import(void);
void x64_probe(void);
#else
static uint32_t x64_enter(lift_ctx *c, uint64_t host, uint32_t ax, uint64_t *map, uint32_t fs_base) {
    (void)c, (void)host, (void)ax, (void)map, (void)fs_base;
    return 0u;
}
static void x64_exit(void) {}
static void x64_fallback(void) {}
static void x64_import(void) {}
static void x64_probe(void) {}
#endif

/* Byte offsets from the map (r12): the table translate.py's islands and the stubs jump through, and the poll word. */
enum { X64_SLOT_EXIT = -0x1080, X64_SLOT_FALLBACK = -0x1078, X64_SLOT_PROBE = -0x1070, X64_SLOT_IMPORT_FN = -0x1068,
       X64_SLOT_PROBE_FN = -0x1060, X64_POLL = -8 };
#define X64_HEADROOM 0x10000u     /* of the map's region, below the map */
#define X64_WRAP_ROOM 0x20000u    /* kept unmapped above 4 GiB: a base register and a displacement under 64 KiB end there */

static char g_x64_path[MAX_PATH]; /* --x64-file */
static const uint8_t *g_x64_code;
static const uint32_t *g_x64_guest, *g_x64_host; /* per translated instruction, both ascending */
static uint32_t g_x64_size, g_x64_n, g_x64_lo, g_x64_span;
static uint64_t *g_x64_map;       /* host address to go to for a guest address; x64_exit where there is no code */
static volatile LONG64 g_x64_enters, g_x64_lifted, g_x64_faults, g_x64_polled;
static struct { volatile LONG at, n; } g_x64_lifted_at[64]; /* where the lifted function took over, and how often */
static int import_call(lift_ctx *c, run_level *level, uint32_t k);

/* The guest address of the instruction whose code holds offset at. */
static uint32_t x64_guest_of(uint32_t at) {
    uint32_t lo = 0u, hi = g_x64_n;
    while (hi - lo > 1u) {
        uint32_t mid = lo + (hi - lo) / 2u;
        if (g_x64_host[mid] <= at) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    return g_x64_guest[lo];
}

static uint64_t x64_host(uint32_t eip) {
    uint64_t h = eip - g_x64_lo < g_x64_span ? g_x64_map[eip] : 0u;
    return h == (uint64_t)(uintptr_t)x64_exit ? 0u : h;
}

/* ---- native C at resume points (--x64-native 1) ------------------------------------------------------------
 * A row: up to two guest addresses whose translated code gets an INT3, and the function run() then calls in place of
 * the lifted one. It runs from c->eip, leaves the guest's state at the address where translated code goes on and
 * returns 1; 0: it declines, having written nothing, and the lifted function runs from c->eip. Another native
 * function is another row. */

/* The status flags of a + b (add 1) or a - b (0), 32 bits. */
static void x64_flags_of(lift_ctx *c, uint32_t add, uint32_t a, uint32_t b) {
    const uint32_t r = add ? a + b : a - b;
    uint32_t p = r & 0xffu;
    p ^= p >> 4;
    c->cf = (uint8_t)(add ? r < a : a < b);
    c->pf = (uint8_t)(~(0x6996u >> (p & 0xfu)) & 1u); /* 0x6996: the nibbles with an odd number of ones */
    c->af = (uint8_t)(((a ^ b ^ r) >> 4) & 1u);
    c->zf = (uint8_t)(r == 0u);
    c->sf = (uint8_t)(r >> 31);
    c->of = (uint8_t)(((add ? ~(a ^ b) : a ^ b) & (a ^ r)) >> 31);
}

/* 0x1156d710's texel loop (port/native/tile_feedback.h). Not at the resume points after a push that grows the array
 * (0x1156d7fd / 0x1156d93d): the translated loop passes them once a texel, and goes on itself from there. */
static int x64_tiles(lift_ctx *c) {
    native_tiles_out o;
    if (!native_tiles_run(c->pt, c->eip, c->r, &o)) {
        return 0;
    }
    memcpy(c->r, o.r, sizeof o.r);
    x64_flags_of(c, o.fl_add, o.fl_a, o.fl_b);
    c->eip = o.eip;
    return 1;
}

static const struct x64_native {
    uint32_t at[2]; /* 0: none */
    int (*run)(lift_ctx *c);
} g_x64_natives[] = {
    {{NATIVE_TILES_MAPPED_A, NATIVE_TILES_MAPPED_B}, x64_tiles},
};
#define X64_NATIVES (sizeof g_x64_natives / sizeof g_x64_natives[0])

static int g_x64_native = 1;       /* --x64-native 0|1 */
static int g_x64_natives_in;       /* the INT3s are in the translation */
static uint8_t g_x64_native_was[X64_NATIVES][2];
static volatile LONG64 g_x64_native_ran[X64_NATIVES], g_x64_native_declined[X64_NATIVES];

/* The row whose native code is in place at eip, or -1. */
static int x64_native_at(uint32_t eip) {
    uint32_t i;
    for (i = 0u; g_x64_natives_in && i < X64_NATIVES; ++i) {
        if (eip != 0u && (eip == g_x64_natives[i].at[0] || eip == g_x64_natives[i].at[1])) {
            return (int)i;
        }
    }
    return -1;
}

/* For run(), when the instruction at c->eip was handed to it: 1 when native code has run from there. */
static int x64_native_run(lift_ctx *c) {
    const int i = x64_native_at(c->eip);
    if (i < 0) {
        return 0;
    }
    if (!g_x64_natives[i].run(c)) {
        _InterlockedIncrement64(&g_x64_native_declined[i]);
        return 0;
    }
    _InterlockedIncrement64(&g_x64_native_ran[i]);
    return 1;
}

static LONG CALLBACK x64_fault(EXCEPTION_POINTERS *ep) {
    const EXCEPTION_RECORD *er = ep->ExceptionRecord;
    CONTEXT *hc = ep->ContextRecord;
    const uint64_t at = hc->Rip - (uint64_t)(uintptr_t)g_x64_code;
    const uint64_t where = er->NumberParameters >= 2u ? er->ExceptionInformation[1] : 0u;
    DWORD old;
    if (at >= g_x64_size || g_c == NULL || hc->R13 != (uint64_t)(uintptr_t)g_c) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    hc->R8 = x64_guest_of((uint32_t)at);
    if (er->ExceptionCode == EXCEPTION_ACCESS_VIOLATION && where - ((uint64_t)(uintptr_t)g_x64_map - 0x1000u) < 0x1000u) {
        hc->Rip = (uint64_t)(uintptr_t)x64_exit;
        _InterlockedIncrement64(&g_x64_polled);
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (er->ExceptionCode == STATUS_GUARD_PAGE_VIOLATION && where <= 0xffffffffu
        && (g_pprot[where >> 12] & PAGE_GUARD) != 0u) { /* the host took the guard away: the lifted access must meet it */
        VirtualProtect(GP(where & ~0xfffull), LM_PAGE, host_prot(g_pprot[where >> 12]), &old);
    }
    hc->Rip = (uint64_t)(uintptr_t)x64_fallback;
    if (er->ExceptionCode != EXCEPTION_BREAKPOINT || x64_native_at((uint32_t)hc->R8) < 0) {
        _InterlockedIncrement64(&g_x64_faults);
    }
    return EXCEPTION_CONTINUE_EXECUTION;
}

/* x64_import's C side: runs the import at c->eip as run() does. 0: translated code must leave to run(). */
static uint32_t x64_import_call(lift_ctx *c) {
    run_level *level = g_level;
    const uint32_t eip = c->eip, k = (eip - IMPORT_BASE) / IMPORT_STEP;
    if (g_stopping != 0 || g_exit_tid != 0 || g_thread_exiting || (level->outer != NULL && c->r[LM_ESP] > level->ceil)
        || k >= g_nimp || (eip - IMPORT_BASE) % IMPORT_STEP != 0u) {
        return 0u;
    }
    g_ring[g_thread_transfers++ % RING] = eip;
    return import_call(c, level, k) == 0 && g_stopping == 0 && g_exit_tid == 0 && !g_thread_exiting;
}

static void x64_probe_call(lift_ctx *c, uint32_t i) {
    live_probe_hit(c, i);
}

/* The status flags as x64_enter takes them: LAHF's byte in bits 8-15, OF in bit 0. */
static uint32_t x64_flags_pack(const lift_ctx *c) {
    return ((uint32_t)c->sf << 15) | ((uint32_t)c->zf << 14) | ((uint32_t)c->af << 12) | ((uint32_t)c->pf << 10) | 0x200u |
           ((uint32_t)c->cf << 8) | c->of;
}

/* Runs translated code from c->eip, whose code is at host, until it leaves. 1: its next instruction is for the lifted
 * function. */
static int x64_run(lift_ctx *c, uint64_t host) {
    const uint32_t fl = x64_enter(c, host, x64_flags_pack(c), g_x64_map, c->env.fs_base);
    uint32_t i;
    c->cf = (uint8_t)(fl & 1u);
    c->pf = (uint8_t)(fl >> 2 & 1u);
    c->af = (uint8_t)(fl >> 4 & 1u);
    c->zf = (uint8_t)(fl >> 6 & 1u);
    c->sf = (uint8_t)(fl >> 7 & 1u);
    c->df = (uint8_t)(fl >> 10 & 1u);
    c->of = (uint8_t)(fl >> 11 & 1u);
    _InterlockedIncrement64(&g_x64_enters);
    if ((fl & 0x10000u) == 0u) {
        return 0;
    }
    if (x64_native_at(c->eip) >= 0) { /* counted by x64_native_run */
        return 1;
    }
    _InterlockedIncrement64(&g_x64_lifted);
    for (i = 0u; i < sizeof g_x64_lifted_at / sizeof g_x64_lifted_at[0]; ++i) {
        const LONG was = _InterlockedCompareExchange(&g_x64_lifted_at[i].at, (LONG)c->eip, 0);
        if (was == 0 || was == (LONG)c->eip) {
            _InterlockedIncrement(&g_x64_lifted_at[i].n);
            break;
        }
    }
    return 1;
}

static void x64_slot(int at, const void *value) {
    *(const void **)((uint8_t *)g_x64_map + at) = value;
}

/* The default translation: ..\x64\game_x64.bin of live.exe's folder. */
static void x64_options(void) {
    if (g_x64_path[0] == '\0') {
        char *name;
        uint32_t up;
        GetModuleFileNameA(NULL, g_x64_path, sizeof g_x64_path - 20u);
        for (up = 0u; up < 2u && (name = strrchr(g_x64_path, '\\')) != NULL; ++up) {
            *name = '\0';
        }
        strcat(g_x64_path, "\\x64\\game_x64.bin");
    }
}

/* The addresses just above 4 GiB must fault (X64_WRAP_ROOM). About one start in 3,000 a thread of Windows' DLL loader
 * has its stack there: 64 MB reserved (live.exe's own stack size), of which it commits a few pages at the far end. That
 * is as good while the thread lives, and x64_hold takes the addresses when it has ended. */
static int x64_wrap_taken(void) {
    return VirtualAlloc((void *)(uintptr_t)0x100000000ull, X64_WRAP_ROOM, MEM_RESERVE, PAGE_NOACCESS) != NULL;
}

static DWORD WINAPI x64_hold(LPVOID unused) {
    (void)unused;
    while (!x64_wrap_taken()) {
        Sleep(100u);
    }
    return 0u;
}

/* With the guest's addresses (reserve_guest_space), before anything of the host's lands there. */
static void x64_reserve(void) {
    MEMORY_BASIC_INFORMATION m;
    HANDLE hold;
    if (!g_x64 || x64_wrap_taken()) {
        return;
    }
    if (VirtualQuery((void *)(uintptr_t)0x100000000ull, &m, sizeof m) == 0u || m.State != MEM_RESERVE || m.RegionSize < X64_WRAP_ROOM
        || (hold = CreateThread(NULL, 0x10000u, x64_hold, NULL, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL)) == NULL) {
        die("--x64 1: the addresses just above 4 GiB are in use; start it again");
    }
    CloseHandle(hold);
    printf("x64: the addresses just above 4 GiB are a thread's unused stack\n");
}

/* Maps the translation and builds the map. Before guest code runs, once the page tables exist. probes: lifted.dll's. */
static void x64_init(const uint32_t *probes, uint32_t n_probes) {
    HANDLE f = CreateFileA(g_x64_path, GENERIC_READ | GENERIC_EXECUTE, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0u, NULL), m;
    LARGE_INTEGER size = {0}, q0, q1, hz;
    const uint8_t *view;
    const x64_header *h;
    uint8_t *region;
    uint64_t i, end;
    int cpu[4];
#ifndef LIVE_X64
    die("--x64 1: this live.exe was built without x64_stubs.asm");
#endif
    __cpuidex(cpu, 7, 0);
    if ((cpu[1] & 0x120) != 0x120) {
        die("--x64 1: the translation uses AVX2 and BMI2, which this processor does not have");
    }
    QueryPerformanceCounter(&q0);
    if (f == INVALID_HANDLE_VALUE || !GetFileSizeEx(f, &size) || size.QuadPart < (LONGLONG)sizeof *h
        || (m = CreateFileMappingW(f, NULL, PAGE_EXECUTE_READ, 0u, 0u, NULL)) == NULL
        || (view = MapViewOfFile(m, FILE_MAP_READ | FILE_MAP_EXECUTE, 0u, 0u, 0u)) == NULL) {
        fprintf(stderr, "live: --x64 1: cannot map %s (error %lu); build_live.py makes it\n", g_x64_path, GetLastError());
        exit(2);
    }
    h = (const x64_header *)view;
    if (h->magic != X64_MAGIC || h->version != X64_VERSION || h->n == 0u
        || (uint64_t)h->host_at + 4ull * h->n > (uint64_t)size.QuadPart || (uint64_t)h->code_at + h->code_size > h->guest_at
        || (uint64_t)h->probes_at + 4ull * h->n_probes > (uint64_t)size.QuadPart) {
        die("--x64 1: not a translation this live.exe can run (build_live.py makes one)");
    }
    if (h->n_probes != n_probes || memcmp(view + h->probes_at, probes, 4u * n_probes) != 0) {
        die("--x64 1: the translation has other probes than lifted.dll (build_live.py makes both)");
    }
    g_x64_code = view + h->code_at;
    g_x64_size = h->code_size;
    g_x64_n = h->n;
    g_x64_guest = (const uint32_t *)(view + h->guest_at);
    g_x64_host = (const uint32_t *)(view + h->host_at);
    g_x64_lo = g_x64_guest[0] & ~(LM_PAGE - 1u);
    g_x64_span = ((g_x64_guest[g_x64_n - 1u] + LM_PAGE) & ~(LM_PAGE - 1u)) - g_x64_lo;
    region = VirtualAlloc(NULL, (8ull << 32) + X64_HEADROOM, MEM_RESERVE, PAGE_NOACCESS);
    if (region == NULL) {
        die("--x64 1: cannot reserve the address map");
    }
    g_x64_map = (uint64_t *)(region + X64_HEADROOM);
    if (VirtualAlloc((uint8_t *)g_x64_map - 0x2000, 0x2000u, MEM_COMMIT, PAGE_READWRITE) == NULL
        || VirtualAlloc(&g_x64_map[g_x64_lo], 8ull * g_x64_span, MEM_COMMIT, PAGE_READWRITE) == NULL
        || VirtualAlloc(&g_x64_map[IMPORT_BASE], 8ull * ((1ull << 32) - IMPORT_BASE), MEM_COMMIT, PAGE_READWRITE) == NULL) {
        die("--x64 1: out of memory");
    }
    x64_slot(X64_SLOT_EXIT, (const void *)(uintptr_t)x64_exit);
    x64_slot(X64_SLOT_FALLBACK, (const void *)(uintptr_t)x64_fallback);
    x64_slot(X64_SLOT_PROBE, (const void *)(uintptr_t)x64_probe);
    x64_slot(X64_SLOT_IMPORT_FN, (const void *)(uintptr_t)x64_import_call);
    x64_slot(X64_SLOT_PROBE_FN, (const void *)(uintptr_t)x64_probe_call);
    for (i = g_x64_lo, end = (uint64_t)g_x64_lo + g_x64_span; i < end; ++i) {
        g_x64_map[i] = (uint64_t)(uintptr_t)x64_exit;
    }
    for (i = IMPORT_BASE; i < 1ull << 32; ++i) {
        g_x64_map[i] = (uint64_t)(uintptr_t)(i % IMPORT_STEP == 0u ? (void *)(uintptr_t)x64_import : (void *)(uintptr_t)x64_exit);
    }
    for (i = 0u; i < g_x64_n; ++i) {
        g_x64_map[g_x64_guest[i]] = (uint64_t)(uintptr_t)(g_x64_code + g_x64_host[i]);
    }
    if (AddVectoredExceptionHandler(1u, x64_fault) == NULL) {
        die("--x64 1: cannot add the fault handler");
    }
    g_x64_poll = (uint8_t *)g_x64_map - 0x1000;
    QueryPerformanceCounter(&q1);
    QueryPerformanceFrequency(&hz);
    printf("x64: on: %u instructions of %u functions run as x64 code (%.1f MB at %p, ready in %llu ms)\n", g_x64_n, h->functions,
           g_x64_size / 1e6, (const void *)g_x64_code, (unsigned long long)((q1.QuadPart - q0.QuadPart) * 1000 / hz.QuadPart));
}

/* Hands the guest instruction at eip to run() every time translated code reaches it: an INT3 in the place of its code, which
 * x64_fault treats as an instruction that faults. run() looks at every address it is handed (--record-stop) and has the
 * lifted function run it. */
static uint8_t x64_poke(uint32_t eip, uint8_t byte) {
    uint8_t *at = (uint8_t *)(uintptr_t)x64_host(eip), was;
    DWORD old;
    if (at == NULL) {
        return 0u; /* no translated code there: run() gets the address as it is */
    }
    if (!VirtualProtect(at, 1u, PAGE_EXECUTE_WRITECOPY, &old)) {
        die("--x64 1: cannot write to the translation");
    }
    was = *at;
    *at = byte;
    VirtualProtect(at, 1u, old, &old);
    FlushInstructionCache(GetCurrentProcess(), at, 1u);
    return was;
}

static void x64_break(uint32_t eip) {
    (void)x64_poke(eip, 0xccu);
}

/* Puts the native functions' INT3s into the translation (on 1) or takes them out. While no guest code runs. */
static void x64_natives(int on) {
    uint32_t i, k;
    if (on == g_x64_natives_in) {
        return;
    }
    for (i = 0u; i < X64_NATIVES; ++i) {
        for (k = 0u; k < 2u; ++k) {
            const uint32_t at = g_x64_natives[i].at[k];
            if (at != 0u && on) {
                g_x64_native_was[i][k] = x64_poke(at, 0xccu);
            } else if (at != 0u) {
                (void)x64_poke(at, g_x64_native_was[i][k]);
            }
        }
    }
    g_x64_natives_in = on;
}

static void x64_report(void) {
    uint32_t i;
    printf("x64: entered %lld times from the dispatch loop, %lld instructions run lifted (%lld of them after a fault), %lld "
           "stops at a function's entry\n", g_x64_enters, g_x64_lifted, g_x64_faults, g_x64_polled);
    for (i = 0u; i < X64_NATIVES; ++i) {
        if (g_x64_natives_in) {
            printf("x64: native code at %08x: ran %lld times, declined %lld\n", g_x64_natives[i].at[0], g_x64_native_ran[i],
                   g_x64_native_declined[i]);
        } else {
            printf("x64: native code at %08x: off (--x64-native 0)\n", g_x64_natives[i].at[0]);
        }
    }
    for (i = 0u; i < sizeof g_x64_lifted_at / sizeof g_x64_lifted_at[0] && g_x64_lifted_at[i].at != 0; ++i) {
        printf("[x64-lifted] %08lx %ld\n", (unsigned long)g_x64_lifted_at[i].at, g_x64_lifted_at[i].n);
    }
}

#endif /* ROME2_X64_RT_H */
