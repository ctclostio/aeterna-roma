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
    for (i = 0u; i < g_nimp; ++i) calls0 += (uint64_t)g_imp[i].calls;
    QueryPerformanceCounter(&t0);
    for (i = 0u; i < n; ++i) call(0x100e81a0u, 0u);
    plain = ms_since(t0);
    QueryPerformanceCounter(&t0);
    for (i = 0u; i < n; ++i) call(F_ERRNO, 0u);
    with = ms_since(t0);
    for (i = 0u; i < g_nimp; ++i) calls1 += (uint64_t)g_imp[i].calls;
    printf("[t] _errno makes %.2f import calls\n", (double)(calls1 - calls0) / n);
    printf("[ms] guest_call %.1f ns; _errno %.1f ns more\n", plain * 1e6 / n, (with - plain) * 1e6 / n);
}

/* Four threads run _atoi over 64 MB of spaces; the guest is stopped 5 ms after the last started. */
static void stop_now(void) {
    uint32_t len = 64u << 20, s = vm_alloc(0u, len + LM_PAGE, MEM_RESERVE | MEM_COMMIT), tid = galloc(4u, 1), i, at_stop, left;
    LARGE_INTEGER t0;
    memset(PTR(s), ' ', len);
    for (i = 0u; i < 4u; ++i) {
        CloseHandle(H32(HANDLE, call(F_BEGINTHREADEX, 6u, 0u, 0x20000u, F_ATOI, s, 0u, tid)));
    }
    Sleep(5u);
    at_stop = g_nworkers;
    QueryPerformanceCounter(&t0);
    guest_interrupt(&g_stopping, 1);
    while (g_nworkers != 0u && ms_since(t0) < 5000.0) {
        Sleep(1u);
    }
    left = g_nworkers;
    printf("[t] stop: %u threads left running, the next guest_call says stopped: %d\n", left, guest_call(0x100e81a0u, 0u, NULL));
    printf("[ms] stop: %u of 4 threads ran at it, all out after %.1f ms\n", at_stop, ms_since(t0));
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
    files();
    strings();
    g_eh_test_at = "-"; /* no import's name: import_call makes the second throw inside the first call, and starts nothing itself */
    printf("[t] exceptions: %s\n", eh_selftest(g_c) ? g_stop : "passed");
    retry();
    twice();
    threads();
    times();
    printf("[ms] all of it %.1f\n", ms_since(t0));
    stop_now();
    if (g_x64) {
        x64_report();
    }
    fflush(stdout);
    return 0;
}
