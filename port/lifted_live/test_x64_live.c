/*
 * test_x64_live.c - live.exe's own dispatch loop, import shims, fault handlers, guest exceptions, threads and stops,
 * with single functions of the image's C runtime in place of the game. scripts/lift/x64/check_x64.py live runs it with
 * --x64 0 and with --x64 1 and compares the lines that start with "[t] "; the "[ms] " lines are times.
 *
 * It is live_main.c with this file's test_body where the DLL's entry and entry_point are called: none of the game's
 * static initialisers and none of its start-up run, and no window opens. The C runtime is started by the functions the
 * DLL's entry calls for that (0x11683724, 0x116a2432 with the C initialisers of 0x11739430, all seven the runtime's own,
 * and 0x1168365b, at 0x11683f16, 0x11683f6e and 0x11683f79). Function names are those of work/named_map.tsv.
 */
#define LIVE_TEST_BODY test_body
static int test_body(void);
#include "live_main.c"

enum {
    F_COOKIE = 0x11684a58, F_CRT_INIT = 0x11683724, F_CRT_AFTER_INIT = 0x1168365b, F_INITTERM_E = 0x116a2432, F_SNPRINTF = 0x10c93310, F_ERRNO = 0x11698b16,
    F_FOPEN_S = 0x1168e9b9, F_FWRITE = 0x11688039, F_FREAD = 0x1168ebe6, F_FSEEK = 0x1169a28e, F_FCLOSE = 0x1168ed98,
    F_FGETC = 0x1169ed2a, F_UNGETC = 0x1169ef37, F_FPUTS = 0x1168ef8f, F_FFLUSH = 0x11687dc5, F_FEOF = 0x11687a7a,
    F_FERROR = 0x11687aa6, F_RENAME = 0x116990ef, F_MKDIR = 0x11699e01, F_QSORT = 0x1169da00, F_STRICMP = 0x116d751c,
    F_STRFTIME = 0x1168c92b, F_SETLOCALE = 0x1169c2ac, F_ATOI = 0x1168e679, F_STRTOL = 0x1169de89, F_BEGINTHREADEX = 0x1169b63d,
    F_TOUPPER = 0x1169d972, F_EXIT = 0x1168d37f, F_GETPTD_NOEXIT = 0x116a4789 /* _errno calls it */
};

static uint32_t call(uint32_t fn, uint32_t n, ...) {
    uint32_t args[8], i;
    va_list ap;
    va_start(ap, n);
    for (i = 0u; i < n; ++i) {
        args[i] = va_arg(ap, uint32_t);
    }
    va_end(ap);
    if (guest_call(fn, n, args)) {
        printf("[t] stopped in %08x: %s\n", fn, g_stop);
        report(1);
        fflush(stdout);
        exit(3);
    }
    return g_c->r[LM_EAX];
}

static uint32_t text(const char *s) { return gdup(s, (uint32_t)strlen(s) + 1u); }

static double ms_since(LARGE_INTEGER t0) {
    LARGE_INTEGER now, hz;
    QueryPerformanceCounter(&now);
    QueryPerformanceFrequency(&hz);
    return (double)(now.QuadPart - t0.QuadPart) * 1000.0 / (double)hz.QuadPart;
}

static uint32_t digest(uint32_t at, uint32_t n) {
    uint32_t h = 2166136261u, i;
    for (i = 0u; i < n; ++i) {
        h = (h ^ *(const uint8_t *)PTR(at + i)) * 16777619u;
    }
    return h;
}

static void files(void) {
    char path[MAX_PATH];
    uint32_t a, b, file = galloc(4u, 1), buf = galloc(100000u, 1), back = galloc(100000u, 1), f, i, mode = text("w+b");
    snprintf(path, sizeof path, "%s\\a.bin", g_profile);
    a = text(path);
    snprintf(path, sizeof path, "%s\\b.bin", g_profile);
    b = text(path);
    for (i = 0u; i < 100000u; ++i) {
        *(uint8_t *)PTR(buf + i) = (uint8_t)(i * 7u + (i >> 8));
    }
    printf("[t] fopen_s %u\n", call(F_FOPEN_S, 3u, file, a, mode));
    f = rd32(file);
    printf("[t] fwrite %u\n", call(F_FWRITE, 4u, buf, 1u, 100000u, f));
    printf("[t] fputs %d\n", (int)call(F_FPUTS, 2u, text("end"), f) >= 0);
    printf("[t] fflush %u\n", call(F_FFLUSH, 1u, f));
    printf("[t] fseek %u\n", call(F_FSEEK, 3u, f, 0u, 0u));
    printf("[t] fread %u", call(F_FREAD, 4u, back, 1u, 100000u, f));
    printf(", the same bytes: %s\n", memcmp(PTR(buf), PTR(back), 100000u) == 0 ? "yes" : "NO");
    printf("[t] fgetc %u", call(F_FGETC, 1u, f));
    printf(", ungetc %u", call(F_UNGETC, 2u, 'x', f));
    for (i = 0u; i < 4u; ++i) {
        printf(", fgetc %d", (int)call(F_FGETC, 1u, f));
    }
    printf(", feof %d", call(F_FEOF, 1u, f) != 0u);
    printf(", ferror %u\n", call(F_FERROR, 1u, f));
    printf("[t] fclose %u", call(F_FCLOSE, 1u, f));
    printf(", rename %d", (int)call(F_RENAME, 2u, a, b));
    printf(", again %d", (int)call(F_RENAME, 2u, a, b));
    printf(" errno %u\n", rd32(call(F_ERRNO, 0u)));
    snprintf(path, sizeof path, "%s\\d", g_profile);
    printf("[t] mkdir %d", (int)call(F_MKDIR, 1u, text(path)));
    printf(" %d", (int)call(F_MKDIR, 1u, text(path)));
    printf(" errno %u\n", rd32(call(F_ERRNO, 0u)));
}

static void strings(void) {
    uint32_t buf = galloc(4096u, 1), tm = galloc(64u, 1), all = galloc(16u * 3000u, 1), i, n, seed = 1u;
    const double x[3] = {3.141592653589793, -1.0 / 3.0, 6.02214076e23};
    uint32_t w[6];
    static const uint32_t when[9] = {59u, 58u, 23u, 31u, 11u, 126u, 4u, 364u, 0u};
    static const char *const names[4] = {"C", "English_United States", "de-DE", "C"};
    memcpy(w, x, sizeof w);
    n = call(F_SNPRINTF, 8u, buf, 4096u, text("%.17g|%s|%08x"), w[0], w[1], text("str"), 0xbeefu, 0u);
    printf("[t] _snprintf %u %s\n", n, (const char *)PTR(buf));
    n = call(F_SNPRINTF, 7u, buf, 4096u, text("%.3e|%15.4f"), w[2], w[3], w[4], w[5]);
    printf("[t] _snprintf %u %s\n", n, (const char *)PTR(buf));
    for (i = 0u; i < 9u; ++i) {
        wr32(tm + 4u * i, when[i]);
    }
    n = call(F_STRFTIME, 4u, buf, 4096u, text("%A %d %B %Y %H:%M:%S %j %U"), tm);
    printf("[t] strftime %u %s\n", n, (const char *)PTR(buf));
    for (i = 0u; i < 4u; ++i) {
        n = call(F_SETLOCALE, 2u, 0u, text(names[i]));
        printf("[t] setlocale %s: %s\n", names[i], n != 0u ? (const char *)PTR(n) : "0");
        printf("[t] toupper(0xe4) %x\n", call(F_TOUPPER, 1u, 0xe4u));
        n = call(F_STRFTIME, 4u, buf, 4096u, text("%c|%x|%A|%B"), tm);
        printf("[t] strftime %u %s\n", n, (const char *)PTR(buf));
        printf("[t] strtol %d\n", (int)call(F_STRTOL, 3u, text("  -0x7bz"), 0u, 16u));
    }
    for (i = 0u; i < 16u * 3000u; ++i) {
        seed = seed * 1103515245u + 12345u;
        *(uint8_t *)PTR(all + i) = (uint8_t)(i % 16u == 15u ? 0u : "aAbBcCdDeEfFgG01"[seed >> 16 & 15u]);
    }
    call(F_QSORT, 4u, all, 3000u, 16u, (uint32_t)F_STRICMP);
    printf("[t] qsort of 3000 strings %08x\n", digest(all, 16u * 3000u));
}

/* A second for the profiler to look at (check_x64.py profile): sorting, then calls that are mostly three imports each. */
static void busy(void) {
    uint32_t all = galloc(16u * 3000u, 1), i, seed = 1u, rounds = 0u;
    LARGE_INTEGER t0;
    QueryPerformanceCounter(&t0);
    for (; ms_since(t0) < 1000.0; ++rounds) {
        for (i = 0u; i < 16u * 3000u; ++i) {
            seed = seed * 1103515245u + 12345u;
            *(uint8_t *)PTR(all + i) = (uint8_t)(i % 16u == 15u ? 0u : "aAbBcCdDeEfFgG01"[seed >> 16 & 15u]);
        }
        call(F_QSORT, 4u, all, 3000u, 16u, (uint32_t)F_STRICMP);
        for (i = 0u; i < 20000u; ++i) {
            call(F_ERRNO, 0u);
        }
    }
    printf("[ms] busy: %u rounds in %.1f\n", rounds, ms_since(t0));
}

/* A read of a reserved page whose exception handler has it made again twice before it commits the page. The handler is an
 * import of this test, so no lifted code runs between the faults. */
static uint32_t g_retry_page, g_retry_faults;
SHIM(retry_handler) {
    (void)c, (void)a;
    if (++g_retry_faults == 3u) {
        vm_alloc(g_retry_page, LM_PAGE, MEM_COMMIT);
        memcpy(PTR(g_retry_page), "42", 3u);
    }
    return 0u; /* ExceptionContinueExecution */
}
static void retry(void) {
    static const shim handler_shim = {NULL, "retry_handler", 0u, sh_retry_handler, SH_FREE};
    const uint32_t handler = import_addr("test", "retry_handler", 0u), esp = g_c->r[LM_ESP], record = esp - 0x100u, was = rd32(FS_BASE);
    int value;
    g_imp[(handler - IMPORT_BASE) / IMPORT_STEP].sh = &handler_shim;
    g_retry_page = vm_alloc(0u, LM_PAGE, MEM_RESERVE);
    wr32(record, was);
    wr32(record + 4u, handler);
    wr32(FS_BASE, record);
    g_c->r[LM_ESP] = record;
    g_guest_faults = 1;
    value = (int)call(F_ATOI, 1u, g_retry_page);
    printf("[t] a handler that continues: %d after %u faults\n", value, g_retry_faults);
    wr32(FS_BASE, was);
    g_c->r[LM_ESP] = esp;
}

/* The pointer probe twice in one run, each time with a pointer whose fault ends in its __except block: pop ecx; ret at
 * 0x1168d119 goes on at the probe, and its first run returns to the probe again. */
static void twice(void) {
    const uint32_t args[5] = {EH_PROBE, EH_PROBE, 0u, RET_SENTINEL, 0u}, offers = g_seh_offers;
    const int stopped = guest_call(0x1168d119u, 5u, args);
    printf("[t] two bad pointers in one run: stopped %d, %u faults offered to a handler, the last probe says %u\n", stopped,
           g_seh_offers - offers, g_c->r[LM_EAX]);
}

/* GetLastError with a shim that writes to a page that is not there, called by _errno: the run ends and says where. */
SHIM(crash) {
    (void)c, (void)a;
    *(volatile uint32_t *)(uintptr_t)16u = 1u;
    return 0u;
}
static void crash(void) {
    static const shim crash_shim = {NULL, "crash", 0u, sh_crash, SH_FREE};
    uint32_t k = 0u;
    int stopped;
    while (k < g_nimp && strcmp(g_imp[k].name, "GetLastError") != 0) ++k;
    g_imp[k].sh = &crash_shim;
    g_guest_faults = 1;
    stopped = guest_call(F_ERRNO, 0u, NULL);
    printf("[t] a shim that crashes: stopped %d, at the import %d, called from %08x: %s\n", stopped,
           g_c->eip == IMPORT_BASE + k * IMPORT_STEP, rd32(g_c->r[LM_ESP]), g_stop);
}

/* The shims of the suspicious-pack window's pictures (0x11302d70) on a 2 by 1 bitmap, and InitOnceExecuteOnce, whose
 * function here is an import of this test, run twice for one dword. */
static uint32_t g_once_calls;
SHIM(once_function) {
    (void)c, (void)a;
    ++g_once_calls;
    return 1u;
}
static void shims(void) {
    static const uint8_t bmp[] = {'B', 'M', 62, 0, 0, 0, 0, 0, 0, 0, 54, 0, 0, 0, 40, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 1, 0, 24, 0,
                                  0, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 0, 0};
    static const shim once_shim = {NULL, "once_function", 3u, sh_once_function, SH_FREE};
    const uint32_t function = import_addr("test", "once_function", 0u), block = gdup(bmp, sizeof bmp), out = galloc(4u, 1),
                   iid = gdup(&g_ifaces[5].iid, sizeof(GUID)), info = galloc(24u, 1), once = galloc(4u, 1);
    uint32_t a[5], stream, picture, hr, size, first, second;
    g_imp[(function - IMPORT_BASE) / IMPORT_STEP].sh = &once_shim;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    a[0] = block, a[1] = 1u, a[2] = out;
    hr = sh_CreateStreamOnHGlobal(g_c, a);
    stream = rd32(out);
    a[0] = stream, a[1] = 0u, a[2] = 0u, a[3] = iid, a[4] = out;
    printf("[t] stream %08x, picture %08x", hr, sh_OleLoadPicture(g_c, a));
    picture = rd32(out);
    a[0] = picture, a[1] = out;
    printf(", handle %08x", sh_IPicture_get_Handle(g_c, a));
    a[0] = rd32(out), a[1] = 24u, a[2] = info;
    size = sh_GetObjectW(g_c, a);
    printf(", bitmap %u: %u by %u, pixels %08x", size, rd32(info + 4u), rd32(info + 8u), rd32(info + 20u));
    a[0] = stream;
    printf(", stream released %u\n", sh_com_Release(g_c, a));
    a[0] = once, a[1] = function, a[2] = 0u, a[3] = 0u;
    first = sh_InitOnceExecuteOnce(g_c, a);
    second = sh_InitOnceExecuteOnce(g_c, a);
    printf("[t] InitOnceExecuteOnce %u %u, its function ran %u times\n", first, second, g_once_calls);
}

/* The host crashes of live_main.c: a fault on a thread that runs no guest code, and a stack overflow in a shim. Each
 * ends the process; check_x64.py reads the report it leaves. */
static DWORD WINAPI fault_thread(LPVOID unused) {
    (void)unused;
    *(volatile uint32_t *)(uintptr_t)16u = 1u;
    return 0u;
}
/* Faults while the first fault's files are being written: it must not end the process before they are. */
static DWORD WINAPI second_fault_thread(LPVOID unused) {
    (void)unused;
    while (g_crashed == 0) {
        YieldProcessor();
    }
    *(volatile uint32_t *)(uintptr_t)32u = 1u;
    return 0u;
}
static uint32_t deeper(volatile uint32_t *below) {
    volatile uint32_t frame[1024];
    frame[0] = *below + 1u;
    return frame[0] < 0xffffffffu ? deeper(frame) + frame[1] : 0u;
}
SHIM(overflow) {
    volatile uint32_t zero = 0u;
    (void)c, (void)a;
    return deeper(&zero);
}
static void host_crash(int overflow) {
    static const shim overflow_shim = {NULL, "overflow", 0u, sh_overflow, SH_FREE};
    uint32_t k = 0u;
    fflush(stdout);
    if (overflow) {
        while (k < g_nimp && strcmp(g_imp[k].name, "GetLastError") != 0) ++k;
        g_imp[k].sh = &overflow_shim;
        call(F_ERRNO, 0u);
    } else {
        HANDLE t;
        CloseHandle(CreateThread(NULL, 0u, second_fault_thread, NULL, 0u, NULL));
        t = CreateThread(NULL, 0u, fault_thread, NULL, 0u, NULL);
        WaitForSingleObject(t, 20000u);
    }
    printf("[t] the process went on after a host crash\n");
}

/* With --player 1 a write outside the profile does not end the run (live_main.c write_target): a relative one, made in
 * the game's folder, goes below <profile>\game_folder, and another is refused. */
static void player_writes(void) {
    uint32_t file = galloc(4u, 1), mode = text("wb"), r;
    char path[2 * MAX_PATH];
    int inside, outside;
    g_player = 1;
    r = call(F_FOPEN_S, 3u, file, text("play_test\\relative.txt"), mode);
    if (rd32(file) != 0u) call(F_FCLOSE, 1u, rd32(file));
    snprintf(path, sizeof path, "%s\\game_folder\\play_test\\relative.txt", g_profile);
    inside = GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES;
    snprintf(path, sizeof path, "%s\\play_test", g_game_dir);
    outside = GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES;
    printf("[t] player: a relative write: fopen_s %u, the file in the profile %d, in the game folder %d\n", r, inside, outside);
    snprintf(path, sizeof path, "%s\\..\\outside.txt", g_profile);
    r = call(F_FOPEN_S, 3u, file, text(path), mode);
    printf("[t] player: a write elsewhere: fopen_s %u, the file %d, stopping %ld\n", r,
           GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES, g_stopping);
}

/* Threads by _beginthreadex. A start routine takes one argument; the C runtime's one-argument functions serve: _atoi,
 * and the pointer probe, whose read of address 0 is an access violation caught by its __except. */
static void threads(void) {
    enum { N = 48 };
    uint32_t h[N], round, i, tid = galloc(4u, 1), sum = 0u, good = 0u;
    char s[16];
    LARGE_INTEGER t0;
    QueryPerformanceCounter(&t0);
    g_guest_faults = 1;
    for (round = 0u; round < 6u; ++round) {
        for (i = 0u; i < N; ++i) {
            snprintf(s, sizeof s, " %u", 1000u * round + i);
            h[i] = i % 3u == 2u ? call(F_BEGINTHREADEX, 6u, 0u, 0x20000u, EH_PROBE, i % 2u ? LM_IMAGE_BASE : 0u, 0u, tid)
                                : call(F_BEGINTHREADEX, 6u, 0u, 0x20000u, F_ATOI, text(s), 0u, tid);
        }
        for (i = 0u; i < N; ++i) {
            DWORD code = 0u, want = i % 3u == 2u ? i % 2u : 1000u * round + i;
            if (h[i] == 0u || WaitForSingleObject(H32(HANDLE, h[i]), 20000u) != WAIT_OBJECT_0) {
                printf("[t] thread %u of round %u: %s\n", i, round, h[i] == 0u ? "not made" : "did not end");
                continue;
            }
            GetExitCodeThread(H32(HANDLE, h[i]), &code);
            CloseHandle(H32(HANDLE, h[i]));
            sum += code;
            good += code == want;
        }
    }
    printf("[t] threads: %u of %u ended with their value, sum %u\n", good, 6u * N, sum);
    printf("[ms] threads %.1f\n", ms_since(t0));
}

/* The cost of a guest_call, and of the imports one makes: _errno calls GetLastError, FlsGetValue and SetLastError;
 * 0x100e81a0 returns ecx + 4 (docs/guest32_slice.md). */
static void times(void) {
    LARGE_INTEGER t0;
    uint64_t calls0 = 0u, calls1 = 0u;
    double plain, with;
    uint32_t i, n = 200000u;
    for (i = 0u; i < g_nimp; ++i) calls0 += imp_calls(i);
    QueryPerformanceCounter(&t0);
    for (i = 0u; i < n; ++i) call(0x100e81a0u, 0u);
    plain = ms_since(t0);
    QueryPerformanceCounter(&t0);
    for (i = 0u; i < n; ++i) call(F_ERRNO, 0u);
    with = ms_since(t0);
    for (i = 0u; i < g_nimp; ++i) calls1 += imp_calls(i);
    printf("[t] _errno makes %.2f import calls\n", (double)(calls1 - calls0) / n);
    printf("[ms] guest_call %.1f ns; _errno %.1f ns more\n", plain * 1e6 / n, (with - plain) * 1e6 / n);
}

/* A shim of this test, called as an import: its address, whose calls are counted like any import's. */
static uint32_t test_import(const shim *sh) {
    const uint32_t at = import_addr("test", sh->name, 0u);
    g_imp[(at - IMPORT_BASE) / IMPORT_STEP].sh = sh;
    return at;
}
static uint32_t kernel(const char *name) { return import_addr("KERNEL32.dll", name, 0u); }

/* Calls counted by import: 48 threads in three rounds make one each, this thread 1000 more (--import-fast 1 counts them
 * in blocks that a later thread takes over). */
static volatile long g_counted;
SHIM(counted) {
    (void)c, (void)a;
    _InterlockedIncrement(&g_counted);
    return 0u;
}
static void counts(void) {
    static const shim counted_shim = {NULL, "counted", 1u, sh_counted, SH_FREE};
    const uint32_t at = test_import(&counted_shim), create = kernel("CreateThread"), k = (at - IMPORT_BASE) / IMPORT_STEP;
    const uint64_t created = imp_calls((create - IMPORT_BASE) / IMPORT_STEP);
    uint32_t h[16], round, i;
    for (round = 0u; round < 3u; ++round) {
        for (i = 0u; i < 16u; ++i) {
            h[i] = call(create, 6u, 0u, 0u, at, 0u, 0u, 0u);
        }
        for (i = 0u; i < 16u; ++i) {
            if (WaitForSingleObject(H32(HANDLE, h[i]), 20000u) != WAIT_OBJECT_0) {
                printf("[t] counts: thread %u of round %u did not end\n", i, round);
            }
            call(kernel("CloseHandle"), 1u, h[i]);
        }
    }
    for (i = 0u; i < 1000u; ++i) {
        call(at, 1u, 0u);
    }
    printf("[t] counts: %ld calls made, %llu counted, %llu of CreateThread\n", g_counted, (unsigned long long)imp_calls(k),
           (unsigned long long)(imp_calls((create - IMPORT_BASE) / IMPORT_STEP) - created));
}

/* CloseHandle, which takes the runner's lock only for a mapping pseudo-handle: an event twice, then a mapping twice. */
static void closes(void) {
    const uint32_t close = kernel("CloseHandle"), error = kernel("GetLastError"), set = kernel("SetLastError");
    uint32_t h = call(kernel("CreateEventW"), 4u, 0u, 0u, 0u, 0u), r, i;
    for (i = 0u; i < 2u; ++i) {
        call(set, 1u, 0u);
        r = call(close, 1u, h);
        printf("[t] CloseHandle of an event, call %u: %u, last error %u\n", i + 1u, r, call(error, 0u));
    }
    h = call(kernel("CreateFileMappingA"), 6u, 0xffffffffu, 0u, (uint32_t)PAGE_READWRITE, 0u, 0x1000u, 0u);
    printf("[t] CreateFileMappingA: %08x\n", h);
    for (i = 0u; i < 2u; ++i) {
        call(set, 1u, 0u);
        r = call(close, 1u, h);
        printf("[t] CloseHandle of a mapping, call %u: %u, last error %u\n", i + 1u, r, call(error, 0u));
    }
}

/* One thread blocked in each kind of wait the shims have, for stop_now to end. */
#define BLOCKED 11u
static uint32_t g_block_event, g_block_sem, g_block_two, g_block_cs, g_block_srw, g_block_cv, g_block_cv_cs;
static volatile long g_blocked_in, g_blocked_out;
SHIM(blocked) {
    uint32_t w[4] = {g_block_event, INFINITE, 0u, 0u};
    _InterlockedIncrement(&g_blocked_in);
    switch (a[0]) {
    case 0: sh_WaitForSingleObject(c, w); break;
    case 1: w[0] = g_block_sem; sh_WaitForSingleObject(c, w); break;
    case 2: w[2] = 1u; sh_WaitForSingleObjectEx(c, w); break;
    case 3:
    case 4: w[0] = 2u, w[1] = g_block_two, w[2] = a[0] == 4u, w[3] = INFINITE; sh_WaitForMultipleObjects(c, w); break;
    case 5: w[0] = INFINITE; sh_Sleep(c, w); break;
    case 6: w[0] = INFINITE, w[1] = 1u; sh_SleepEx(c, w); break;
    case 7: sh_EnterCriticalSection(c, &g_block_cs); break;
    case 8: sh_AcquireSRWLock(c, &g_block_srw); break;
    case 9:
        sh_EnterCriticalSection(c, &g_block_cv_cs);
        w[0] = g_block_cv, w[1] = g_block_cv_cs, w[2] = INFINITE;
        sh_SleepConditionVariableCS(c, w);
        break;
    default: w[1] = 60000u; sh_WaitForSingleObject(c, w); break;
    }
    _InterlockedIncrement(&g_blocked_out);
    return 0u;
}
static void block_all(void) {
    static const shim blocked_shim = {NULL, "blocked", 1u, sh_blocked, SH_FREE};
    const uint32_t at = test_import(&blocked_shim), create = kernel("CreateThread");
    uint32_t i, listed = 0u;
    g_block_event = call(kernel("CreateEventW"), 4u, 0u, 1u, 0u, 0u);
    g_block_sem = call(kernel("CreateSemaphoreA"), 4u, 0u, 0u, 1u, 0u);
    g_block_two = galloc(8u, 1);
    wr32(g_block_two, g_block_event);
    wr32(g_block_two + 4u, call(kernel("CreateEventW"), 4u, 0u, 1u, 0u, 0u)); /* no semaphore: live_sync.c, --fast-sem */
    g_block_cs = galloc(24u, 1);
    g_block_cv_cs = galloc(24u, 1);
    g_block_srw = galloc(4u, 1);
    g_block_cv = galloc(4u, 1);
    call(kernel("InitializeCriticalSection"), 1u, g_block_cs);
    call(kernel("InitializeCriticalSection"), 1u, g_block_cv_cs);
    call(kernel("EnterCriticalSection"), 1u, g_block_cs);
    call(kernel("AcquireSRWLockExclusive"), 1u, g_block_srw);
    for (i = 0u; i < BLOCKED; ++i) {
        CloseHandle(H32(HANDLE, call(create, 6u, 0u, 0u, at, i, 0u, 0u)));
    }
    for (i = 0u; g_blocked_in != (long)BLOCKED && i < 5000u; ++i) {
        Sleep(1u);
    }
    Sleep(50u);
    for (i = 0u; i < ONE_WAITERS; ++i) {
        listed += g_waiter[i] != NULL;
    }
    /* --one-wait 1 lists the two INFINITE waits on one object that are not alertable */
    printf("[t] stop: %ld of %u threads in their waits, %ld back, the listed ones as --one-wait says: %d\n", g_blocked_in, BLOCKED,
           g_blocked_out, listed == (g_one_wait ? 2u : 0u));
}

/* Threads blocked in each kind of wait and four that run _atoi over 64 MB of spaces; the guest is stopped 5 ms after
 * the last started. */
static void stop_now(void) {
    uint32_t len = 64u << 20, s = vm_alloc(0u, len + LM_PAGE, MEM_RESERVE | MEM_COMMIT), tid = galloc(4u, 1), i, at_stop, left;
    LARGE_INTEGER t0;
    block_all();
    memset(PTR(s), ' ', len);
    for (i = 0u; i < 4u; ++i) {
        CloseHandle(H32(HANDLE, call(F_BEGINTHREADEX, 6u, 0u, 0x20000u, F_ATOI, s, 0u, tid)));
    }
    Sleep(5u);
    at_stop = g_nworkers;
    QueryPerformanceCounter(&t0);
    guest_interrupt(&g_stopping, 1);
    stop_waits();
    while (g_nworkers != 0u && ms_since(t0) < 5000.0) {
        Sleep(1u);
    }
    left = g_nworkers;
    printf("[t] stop%s: %ld waits ended, %u threads left running, the next guest_call says stopped: %d\n",
           g_blocked_out == (long)BLOCKED && left == 0u ? "" : " FAILED", g_blocked_out, left, guest_call(0x100e81a0u, 0u, NULL));
    printf("[ms] stop: %u of %u threads ran at it, all out after %.1f ms\n", at_stop, BLOCKED + 4u, ms_since(t0));
}

/* A place another thread has taken is refused, as on Windows (measured there: error 487 for each of the three, 1132 for
 * an address that is no multiple of 64 KiB); the game's file views go to one it has just freed (0x10102f90). */
static void places(void) {
    lift_ctx *c = g_c;
    const uint32_t both = MEM_RESERVE | MEM_COMMIT, err = FS_BASE + TEB_LAST_ERROR;
    uint32_t p = sh_VirtualAlloc(c, (uint32_t[]){0u, 0x20000u, MEM_RESERVE | MEM_TOP_DOWN, PAGE_NOACCESS});
    uint32_t h = sh_CreateFileMappingA(c, (uint32_t[]){0xffffffffu, 0u, PAGE_READWRITE, 0u, 0x20000u, 0u}), r[3], e[3], i;
    int ok = p != 0u && h != 0u;
    for (i = 0u; i < 3u; ++i) {
        wr32(err, 0u);
        r[i] = i == 0u ? sh_VirtualAlloc(c, (uint32_t[]){p, 0x10000u, both, PAGE_READWRITE})
             : i == 1u ? sh_VirtualAlloc(c, (uint32_t[]){p, 0x10000u, MEM_RESERVE, PAGE_READWRITE})
                       : sh_MapViewOfFileEx(c, (uint32_t[]){h, FILE_MAP_READ, 0u, 0u, 0x10000u, p});
        e[i] = rd32(err);
        ok &= r[i] == 0u && e[i] == ERROR_INVALID_ADDRESS;
    }
    ok &= sh_VirtualAlloc(c, (uint32_t[]){p, 0x1000u, MEM_COMMIT, PAGE_READWRITE}) == p;
    ok &= sh_VirtualFree(c, (uint32_t[]){p, 0u, MEM_RELEASE}) != 0u;
    ok &= sh_MapViewOfFileEx(c, (uint32_t[]){h, FILE_MAP_READ, 0u, 0u, 0x10000u, p + 0x1000u}) == 0u && rd32(err) == ERROR_MAPPED_ALIGNMENT;
    ok &= sh_MapViewOfFileEx(c, (uint32_t[]){h, FILE_MAP_READ, 0u, 0u, 0x10000u, p}) == p;
    ok &= sh_UnmapViewOfFile(c, &p) != 0u;
    sh_CloseHandle(c, &h);
    printf("[t] a taken place: %s (%x/%u, %x/%u, %x/%u)\n", ok ? "refused" : "FAILED", r[0] != 0u, e[0], r[1] != 0u, e[1],
           r[2] != 0u, e[2]);
}

/* Committing a page again gives it the protection asked for, read-write too, and keeps its bytes. */
static void commit_again(void) {
    lift_ctx *c = g_c;
    const uint32_t mbi = galloc(28u, 1), p = sh_VirtualAlloc(c, (uint32_t[]){0u, 0x1000u, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE});
    int ok = p != 0u;
    wr32(p, 0x600df00du);
    ok &= sh_VirtualAlloc(c, (uint32_t[]){p, 0x1000u, MEM_COMMIT, PAGE_READONLY}) == p && !guest_writable(p, p + 4u);
    ok &= sh_VirtualAlloc(c, (uint32_t[]){p, 0x1000u, MEM_COMMIT, PAGE_READWRITE}) == p && guest_writable(p, p + 4u);
    ok &= sh_VirtualQuery(c, (uint32_t[]){p, mbi, 28u}) == 28u && rd32(mbi + 20u) == PAGE_READWRITE && rd32(p) == 0x600df00du;
    if (ok) {
        wr32(p, 1u); /* the host page too */
    }
    ok &= sh_VirtualFree(c, (uint32_t[]){p, 0u, MEM_RELEASE}) != 0u;
    printf("[t] committing again: %s\n", ok ? "read-write" : "FAILED");
}

/* A walk of the address space, region by region, ends above the highest address GetSystemInfo gives. */
static void query_walk(void) {
    lift_ctx *c = g_c;
    const uint32_t mbi = galloc(28u, 1), si = galloc(36u, 1), err = FS_BASE + TEB_LAST_ERROR;
    uint32_t p = 0u, n = 0u, top;
    int ok = 1;
    sh_GetSystemInfo(c, &si);
    top = rd32(si + 12u);
    wr32(err, 0u);
    while (ok && sh_VirtualQuery(c, (uint32_t[]){p, mbi, 28u}) == 28u) {
        ok &= rd32(mbi) == p && p + rd32(mbi + 12u) > p && ++n < 0x100000u;
        p += rd32(mbi + 12u);
    }
    ok &= p == top + 1u && rd32(err) == ERROR_INVALID_PARAMETER;
    printf("[t] a walk of the address space: %s\n", ok ? "ends" : "FAILED");
}

/* Decommitting past an allocation's end is refused and leaves the allocation after it alone. */
static void decommit_past(void) {
    lift_ctx *c = g_c;
    const uint32_t both = MEM_RESERVE | MEM_COMMIT, p = sh_VirtualAlloc(c, (uint32_t[]){0u, 0x20000u, MEM_RESERVE, PAGE_NOACCESS});
    int ok = p != 0u && sh_VirtualFree(c, (uint32_t[]){p, 0u, MEM_RELEASE}) != 0u;
    ok &= sh_VirtualAlloc(c, (uint32_t[]){p, 0x10000u, both, PAGE_READWRITE}) == p;
    ok &= sh_VirtualAlloc(c, (uint32_t[]){p + 0x10000u, 0x10000u, both, PAGE_READWRITE}) == p + 0x10000u;
    ok &= sh_VirtualFree(c, (uint32_t[]){p + 0xf000u, 0x2000u, MEM_DECOMMIT}) == 0u;
    ok &= sh_VirtualFree(c, (uint32_t[]){p + 0xf000u, 0xfffff000u, MEM_DECOMMIT}) == 0u;
    ok &= guest_writable(p, p + 0x20000u);
    ok &= sh_VirtualFree(c, (uint32_t[]){p + 0xf000u, 0x1000u, MEM_DECOMMIT}) != 0u;
    ok &= guest_writable(p, p + 0xf000u) && !guest_writable(p + 0xf000u, p + 0x10000u) && guest_writable(p + 0x10000u, p + 0x20000u);
    ok &= sh_VirtualFree(c, (uint32_t[]){p, 0u, MEM_RELEASE}) != 0u;
    ok &= sh_VirtualFree(c, (uint32_t[]){p + 0x10000u, 0u, MEM_RELEASE}) != 0u;
    printf("[t] decommitting past an allocation: %s\n", ok ? "refused" : "FAILED");
}

/* Registering a class name again fails and leaves the class its window procedure. */
static void class_again(void) {
    static const wchar_t name[] = L"x64_live_class";
    lift_ctx *c = g_c;
    const uint32_t w = galloc(48u, 1), cls = gdup(name, sizeof name), err = FS_BASE + TEB_LAST_ERROR;
    int ok;
    wr32(w + 4u, 0x11111111u); /* WNDCLASSW: the procedure, which is never called */
    wr32(w + 36u, cls);
    ok = sh_RegisterClassW(c, &w) != 0u && win_find_class(name) == 0x11111111u;
    wr32(w + 4u, 0x22222222u);
    ok &= sh_RegisterClassW(c, &w) == 0u && rd32(err) == ERROR_CLASS_ALREADY_EXISTS && win_find_class(name) == 0x11111111u;
    memset(GP(w), 0, 48u);
    wr32(w, 48u); /* WNDCLASSEXW */
    wr32(w + 8u, 0x33333333u);
    wr32(w + 40u, cls);
    ok &= sh_RegisterClassExW(c, &w) == 0u && win_find_class(name) == 0x11111111u;
    ok &= sh_UnregisterClassW(c, (uint32_t[]){cls, 0u}) != 0u && win_find_class(name) == 0u;
    printf("[t] a class name registered again: %s\n", ok ? "refused" : "FAILED");
}

/* A timer set again without a callback has none: its messages go to the window procedure. */
static void timer_again(void) {
    lift_ctx *c = g_c;
    uint32_t cb = 0u, id = sh_SetTimer(c, (uint32_t[]){0u, 0u, 1000000u, 0x11111111u}); /* never due */
    int ok = id != 0u && timer_find(NULL, id, &cb) && cb == 0x11111111u;
    ok &= sh_SetTimer(c, (uint32_t[]){0u, id, 1000000u, 0u}) == id && !timer_find(NULL, id, &cb);
    ok &= sh_KillTimer(c, (uint32_t[]){0u, id}) != 0u;
    printf("[t] a timer set again: %s\n", ok ? "without its callback" : "FAILED");
}

/* Views of a file, read into guest memory (--view-read 1) and mapped and copied (0): the same bytes, from any offset, up
 * to the file's end, zero after it, also after the guest closed its handle, whose position stays. */
static void file_views(void) {
    static const uint32_t part[][2] = {{0u, 0u}, {0u, 5u}, {0x10000u, 0x10000u}, {0x20000u, 0u}, {0x20000u, 0x1235u}};
    enum { SIZE = 0x21234 };
    lift_ctx *c = g_c;
    const int was = g_view_read;
    static uint8_t bytes[SIZE];
    char dir[MAX_PATH], path[MAX_PATH];
    uint32_t i, k, read = 0u;
    int ok = 1;
    HANDLE f;
    DWORD n = 0u;
    for (i = 0u; i < SIZE; ++i) {
        bytes[i] = (uint8_t)(i * 2654435761u >> 24);
    }
    GetTempPathA(sizeof dir, dir);
    GetTempFileNameA(dir, "x64", 0u, path);
    f = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY, NULL);
    ok &= WriteFile(f, bytes, SIZE, &n, NULL) && n == SIZE;
    CloseHandle(f);
    for (k = 0u; k < 2u; ++k) {
        uint32_t h;
        g_view_read = (int)k;
        f = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0u, NULL);
        SetFilePointer(f, 77, NULL, FILE_BEGIN);
        h = sh_CreateFileMappingA(c, (uint32_t[]){HANDLE32(f), 0u, PAGE_READONLY, 0u, 0u, 0u});
        ok &= h != 0u && (g_maps[(h - 0x00e00000u) >> 2].file != NULL) == (int)k;
        for (i = 0u; i < sizeof part / sizeof part[0]; ++i) {
            const uint32_t off = part[i][0], size = part[i][1] == 0u || off + part[i][1] > SIZE ? SIZE - off : part[i][1];
            const uint32_t v = sh_MapViewOfFile(c, (uint32_t[]){h, FILE_MAP_READ, 0u, off, part[i][1]});
            uint32_t z;
            ok &= v != 0u && memcmp(GP(v), bytes + off, size) == 0;
            for (z = size; v != 0u && (z & 0xfffu) != 0u; ++z) {
                ok &= *(const uint8_t *)GP(v + z) == 0u;
            }
            ok &= sh_UnmapViewOfFile(c, &v) != 0u;
            if (i == 1u) {
                ok &= SetFilePointer(f, 0, NULL, FILE_CURRENT) == 77u;
                CloseHandle(f);
            }
            ++read;
        }
        ok &= sh_CloseHandle(c, &h) != 0u;
        f = CreateFileA(path, GENERIC_READ, 0u, NULL, OPEN_EXISTING, 0u, NULL); /* shares with nobody: no handle is left */
        ok &= f != INVALID_HANDLE_VALUE;
        CloseHandle(f);
    }
    ok &= DeleteFileA(path);
    g_view_read = was;
    printf("[t] file views: %u %s\n", read, ok ? "with the file's bytes" : "FAILED");
}

/* 0x1156d710's texel loop from the resume point after its map call, over made-up texels in runs, to the call after
 * the last row (the object at 0x120f5ccc is made up: its method +0x9c is the return). --x64 1 runs the loop through
 * run() in native code (--x64-native, x64_rt.h). */
static void tiles(void) {
    enum { W = 64, H = 16 };
    const uint32_t obj = galloc(0x14u, 1), grid = galloc(16u, 1), cells = galloc(2u * 16u * 16u, 1), data = galloc(4u * 1024u, 1),
                   tex = galloc(4u * W * H, 1), device = galloc(0x100u, 1), was = rd32(NATIVE_TILES_DEVICE);
    uint32_t args[10] = {0u}, i, t = 0u;
    uint64_t before[2 * LIVE_NATIVE_N], after[2 * LIVE_NATIVE_N];
    int stopped, stood;
    for (i = 0u; i < W * H; ++i) {
        if (i % 23u == 0u) { /* b3 0 or 1; x 0-16 (16 is outside the grid), y 0-7 */
            t = (i % 5u == 0u ? 0u : 1u << 24) | (i / 23u % 17u) | (i / 23u % 8u) << 8;
        }
        wr32(tex + 4u * i, t);
    }
    wr32(grid, cells);
    wr32(grid + 4u, 16u);
    wr32(grid + 8u, 16u);
    wr32(obj, grid);
    wr32(obj + 4u, 1u);
    wr32(obj + 8u, 1024u);
    wr32(obj + 0x10u, data);
    wr32(device, device + 0x10u);
    wr32(device + 0x10u + 0x9cu, RET_SENTINEL);
    wr32(NATIVE_TILES_DEVICE, device);
    args[3] = W;            /* [esp+0x10] texels a row */
    args[6] = W;            /* [esp+0x1c] the pitch in dwords */
    args[7] = RET_SENTINEL; /* [esp+0x20] */
    args[9] = H;            /* [esp+0x28] rows */
    g_c->r[LM_EAX] = tex;
    g_c->r[LM_ESI] = obj;
    stood = live_native_set(0); /* the reference is the lifted function, not the stand-in with the same core */
    live_native_counts(before);
    stopped = guest_call(NATIVE_TILES_MAPPED_A, 10u, args);
    live_native_counts(after);
    live_native_set(stood);
    printf("[t] tiles: stopped %d, %u cells listed, counts %08x, list %08x, edi %u, ebp %u, edx %u\n", stopped,
           rd32(obj + 0xcu), digest(cells, 2u * 16u * 16u), digest(data, 4u * 1024u) ^ digest(tex, 4u * W * H),
           g_c->r[LM_EDI] - tex, g_c->r[LM_EBP], g_c->r[LM_EDX]);
    /* the --x64 0 run is what the others are held to: there the stand-in (k = 2) must not have run */
    printf("[t] tiles: the stand-in ran %llu times\n", after[4] - before[4]);
    if (g_x64) {
        printf("[ms] tiles: the native loop ran %lld times, declined %lld\n", g_x64_native_ran[0], g_x64_native_declined[0]);
    }
    wr32(NATIVE_TILES_DEVICE, was);
}

static int test_body(void) {
    const char *what = getenv("X64_LIVE_BODY");
    LARGE_INTEGER t0;
    uint32_t r, init, after;
    QueryPerformanceCounter(&t0);
    call(F_COOKIE, 0u);
    r = call(F_CRT_INIT, 1u, 0u) & 0xffu;
    init = call(F_INITTERM_E, 2u, 0x11739430u, 0x11739450u);
    after = call(F_CRT_AFTER_INIT, 0u) & 0xffu;
    printf("[t] C runtime: %u %u %u\n", r, init, after);
    if (g_x64) {
        x64_report(); /* check_x64.py live wants entries counted here: every body has run translated code by now */
    }
    if (what != NULL && strcmp(what, "exit") == 0) {
        uint32_t code = 7u;
        int stopped = guest_call(F_EXIT, 1u, &code);
        printf("[t] _exit(7): stopped %d, this thread ends the process: %d\n", stopped, g_exit_tid == (LONG)GetCurrentThreadId());
        fflush(stdout);
        return 0;
    }
    if (what != NULL && strcmp(what, "record") == 0) { /* with --record: ends in record_end, at a call between translated functions */
        files();
        strings();
        record_stop_at(F_GETPTD_NOEXIT);
        call(F_ERRNO, 0u);
        printf("[t] --record-stop: went on past %08x\n", F_GETPTD_NOEXIT);
        return 1;
    }
    if (what != NULL && strcmp(what, "busy") == 0) {
        busy();
        return 0;
    }
    if (what != NULL && (strcmp(what, "hostfault") == 0 || strcmp(what, "overflow") == 0)) {
        files(); /* some imports for the report to name */
        host_crash(what[0] == 'o');
        fflush(stdout);
        return 1;
    }
    if (what != NULL && strcmp(what, "player") == 0) {
        player_writes();
        shims();
        fflush(stdout);
        return 0;
    }
    if (what != NULL && strcmp(what, "crash") == 0) {
        crash();
        fflush(stdout);
        return 0;
    }
    places();
    commit_again();
    query_walk();
    decommit_past();
    class_again();
    timer_again();
    file_views();
    files();
    strings();
    g_eh_test_at = "-"; /* no import's name: import_call makes the second throw inside the first call, and starts nothing itself */
    printf("[t] exceptions: %s\n", eh_selftest(g_c) ? g_stop : "passed");
    retry();
    twice();
    tiles();
    threads();
    counts();
    closes();
    times();
    printf("[ms] all of it %.1f\n", ms_since(t0));
    stop_now();
    if (g_x64) {
        x64_report();
    }
    fflush(stdout);
    return 0;
}
