/*
 * live_sync.c - the runner's synchronisation shims: thread-local and fiber-local slots, critical sections,
 * interlocked operations, condition variables, slim locks, interlocked singly linked lists, events, mutexes,
 * semaphores and the waits on them.
 *
 * Not a translation unit of its own: live_main.c includes it among its KERNEL32 shims, and
 * test_live_sync.c includes it the same way to run these shims next to the Windows functions they stand for
 * (scripts/lift/check_sync.py builds and runs that test). The includer defines what the shims use:
 *
 *   SHIM(n)                  the shim signature, uint32_t sh_<n>(lift_ctx *c, const uint32_t *a)
 *   GP, PTR, H, HANDLE32     guest address to host pointer, to pointer or NULL, to handle; handle to dword
 *   rd32, wr32               guest dword access
 *   FS_BASE, TEB_LAST_ERROR  the calling guest thread's block and its last-error field
 *   LAST_ERROR()             copies the host's last error to the guest's
 *   TLS_SLOTS, g_tls         slot count, and the calling thread's slot values (thread-local)
 *   g_tls_next               the next slot TlsAlloc hands out
 *   g_stopping, g_stop_event set when the run stops; every wait here ends once stop_waits has followed
 *   stop(fmt, ...)           ends the run with a message: a call the shims cannot answer faithfully
 */

/* The run's stop sets g_stopping and then calls stop_waits. A wait ends by g_stop_event, by looking at g_stopping every
 * 50 ms, or, with --one-wait 1, by an APC: an INFINITE wait on one object that is not alertable then asks Windows for
 * that object alone, alertably, and the thread is listed here for the stop to queue the APC to. An APC that arrives
 * before the wait is delivered as it starts, and g_stopping is set before any is queued, so no stop is missed. Such a
 * wait also runs any other user APC queued to its thread and goes on waiting; the image imports nothing that queues one
 * (QueueUserAPC, ReadFileEx, WriteFileEx, SetWaitableTimer), a host DLL could. */
#define ONE_WAITERS 1024u
static int g_one_wait; /* --one-wait */
static SRWLOCK g_waiters_lock = SRWLOCK_INIT;
static HANDLE g_waiter[ONE_WAITERS];    /* the listed threads; NULL: a free place */
static __declspec(thread) uint32_t t_waiter; /* this thread's place + 1; 0: not listed */

static void CALLBACK stop_apc(ULONG_PTR unused) { (void)unused; }

/* Lists this thread. 0: no place, and it waits with the stop event. */
static int wait_thread_listed(void) {
    uint32_t i;
    if (t_waiter != 0u) {
        return 1;
    }
    AcquireSRWLockExclusive(&g_waiters_lock);
    for (i = 0u; i < ONE_WAITERS && g_waiter[i] != NULL; ++i) {
    }
    if (i < ONE_WAITERS && DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), &g_waiter[i],
                                           THREAD_SET_CONTEXT, FALSE, 0u)) {
        t_waiter = i + 1u;
    }
    ReleaseSRWLockExclusive(&g_waiters_lock);
    return t_waiter != 0u;
}
static void wait_thread_ended(void) {
    if (t_waiter != 0u) {
        AcquireSRWLockExclusive(&g_waiters_lock);
        CloseHandle(g_waiter[t_waiter - 1u]);
        g_waiter[t_waiter - 1u] = NULL;
        ReleaseSRWLockExclusive(&g_waiters_lock);
        t_waiter = 0u;
    }
}
static void stop_waits(void) {
    uint32_t i;
    if (g_stop_event != NULL) {
        SetEvent(g_stop_event);
    }
    AcquireSRWLockExclusive(&g_waiters_lock);
    for (i = 0u; i < ONE_WAITERS; ++i) {
        if (g_waiter[i] != NULL) {
            QueueUserAPC(stop_apc, g_waiter[i], 0u);
        }
    }
    ReleaseSRWLockExclusive(&g_waiters_lock);
}

/* Thread-local and fiber-local slots share one index space; the values are per guest thread. An FLS slot's
 * callback runs when a thread ends with a nonzero value in it (worker_thread_proc). */
static uint32_t g_fls_callback[TLS_SLOTS];
SHIM(TlsAlloc) {
    uint32_t i = (uint32_t)_InterlockedExchangeAdd((volatile long *)&g_tls_next, 1);
    return i < TLS_SLOTS ? i : 0xffffffffu;
}
SHIM(TlsFree) { return 1u; }
SHIM(TlsGetValue) { wr32(FS_BASE + TEB_LAST_ERROR, 0u); return a[0] < TLS_SLOTS ? g_tls[a[0]] : 0u; }
SHIM(TlsSetValue) { if (a[0] >= TLS_SLOTS) { return 0u; } g_tls[a[0]] = a[1]; return 1u; }
SHIM(FlsAlloc) {
    uint32_t i = sh_TlsAlloc(c, a);
    if (i != 0xffffffffu) {
        g_fls_callback[i] = a[0];
    }
    return i;
}
SHIM(FlsSetValue) { if (a[0] >= TLS_SLOTS) { return 0u; } g_tls[a[0]] = a[1]; return 1u; }

/* Locks work on the guest's own fields, so they need no table and cost one interlocked operation when free. A
 * waiter sleeps in WaitOnAddress on a guest dword.
 *
 * Critical sections keep the 32-bit layout: DebugInfo, LockCount, RecursionCount, OwningThread, LockSemaphore,
 * SpinCount. LockCount is -1 when free and counts owners' entries and waiters above that; LockSemaphore counts
 * wake-ups handed to waiters. At rest the fields hold what Windows leaves in an uncontended section. */
#define CS_COUNT(cs) ((volatile long *)GP((cs) + 4u))
#define CS_WAKES(cs) ((volatile long *)GP((cs) + 16u))

/* A thread that finds a section taken by another spins before it sleeps, as Windows does: --cs-spin 1 for the section's
 * own count (the low 24 bits of the dword at +20; 2000 after InitializeCriticalSection, taken here as a fixed number
 * of _mm_pause rounds, not adjusted), 0 never, N > 1 at most N, and N where the section's count is 0. A spinner is not
 * registered. It takes a free section (LockCount -1 to 0), or a wake-up that no waiter has taken yet, which makes it the
 * owner, and only then counts itself in LockCount; if another is first at either, it spins on.
 *
 *   - LockCount is the owner's depth plus the registered waiters, less 1. A free section with waiters is not -1, so
 *     it is taken only by taking the wake-up, and LockCount stays at 0 or more until its new owner has counted itself.
 *   - LockSemaphore is 1 from just after a Leave that leaves waiters until one of them takes it, else 0: only the owner
 *     adds one, once, and only by taking it or by LockCount -1 to 0 does a thread become the owner (a spinner is
 *     one short in LockCount for the instant between taking it and counting itself).
 *   - A thread sleeps only registered and only while it sees LockSemaphore 0, so every release with waiters reaches one:
 *     WaitOnAddress does not sleep on a value that has changed, and the thread woken, or whichever took the wake-up
 *     before it, becomes the owner and adds the next one at its Leave.
 *   - A thread that ends its wait because the run stops takes nothing. */
static int g_cs_spin = 1; /* --cs-spin */

/* Slow path only: entries that found the section taken, those that got it while spinning, and those that slept; the same per section for the first ones seen. */
#define CS_HOT 256u
#define CS_HOT_PROBES 16u
typedef struct cs_hot_row {
    volatile long cs;
    uint32_t spin; /* its SpinCount when first contended */
    volatile LONG64 entries, slept;
} cs_hot_row;
static cs_hot_row g_cs_hot[CS_HOT];
static volatile LONG64 g_cs_contended, g_cs_spun, g_cs_slept, g_cs_untracked;

/* The guest's main thread (sync_main_thread): its sleeps, [0] in semaphore waits and [1] in critical sections, and the
 * time-stamp ticks in them. It alone writes them. */
static __declspec(thread) int t_sync_main;
static struct {
    uint64_t n, ticks;
} g_main_sleep[2];
static uint64_t g_sync_tsc0;
static LARGE_INTEGER g_sync_qpc0;
static void sync_main_thread(void) {
    t_sync_main = 1;
    QueryPerformanceCounter(&g_sync_qpc0);
    g_sync_tsc0 = __rdtsc();
}
static void main_slept(int kind, uint64_t t0) {
    if (t_sync_main) {
        ++g_main_sleep[kind].n;
        g_main_sleep[kind].ticks += __rdtsc() - t0;
    }
}

static uint32_t cs_spins(uint32_t cs) {
    const uint32_t own = rd32(cs + 20u) & 0xffffffu, cap = (uint32_t)g_cs_spin;
    if (cap <= 1u) {
        return cap != 0u ? own : 0u;
    }
    return own != 0u && own < cap ? own : cap;
}
static cs_hot_row *cs_hot_of(uint32_t cs) {
    uint32_t i = (cs * 0x9e3779b1u) >> 24, k;
    for (k = 0u; k < CS_HOT_PROBES; ++k, i = (i + 1u) % CS_HOT) {
        long seen = g_cs_hot[i].cs;
        if (seen == 0) {
            seen = _InterlockedCompareExchange(&g_cs_hot[i].cs, (long)cs, 0);
            if (seen == 0) {
                g_cs_hot[i].spin = rd32(cs + 20u);
                return &g_cs_hot[i];
            }
        }
        if (seen == (long)cs) {
            return &g_cs_hot[i];
        }
    }
    return NULL;
}
/* The section is another thread's, or has waiters. Returns 1 once this thread has it, 0 when the run stops. */
static int cs_contended(uint32_t cs) {
    const uint32_t spins = cs_spins(cs);
    cs_hot_row *hot = cs_hot_of(cs);
    uint32_t i;
    uint64_t slept_at = 0u;
    int slept = 0, got = 1;
    _InterlockedIncrement64(&g_cs_contended);
    _InterlockedIncrement64(hot != NULL ? &hot->entries : &g_cs_untracked);
    for (i = 0u; i < spins; ++i) {
        if (g_stopping != 0) {
            return 0;
        }
        if (*CS_COUNT(cs) == -1 && _InterlockedCompareExchange(CS_COUNT(cs), 0, -1) == -1) {
            _InterlockedIncrement64(&g_cs_spun);
            return 1;
        }
        {
            long wakes = *CS_WAKES(cs);
            if (wakes > 0 && _InterlockedCompareExchange(CS_WAKES(cs), wakes - 1, wakes) == wakes) {
                _InterlockedIncrement(CS_COUNT(cs));
                _InterlockedIncrement64(&g_cs_spun);
                return 1;
            }
        }
        _mm_pause();
    }
    if (_InterlockedIncrement(CS_COUNT(cs)) != 0) {
        for (;;) { /* take one wake-up */
            long wakes = *CS_WAKES(cs);
            if (g_stopping != 0) {
                got = 0;
                break;
            }
            if (wakes <= 0) {
                if (!slept) {
                    slept = 1;
                    slept_at = __rdtsc();
                    _InterlockedIncrement64(&g_cs_slept);
                    if (hot != NULL) {
                        _InterlockedIncrement64(&hot->slept);
                    }
                }
                WaitOnAddress(CS_WAKES(cs), &wakes, sizeof wakes, 50u);
            } else if (_InterlockedCompareExchange(CS_WAKES(cs), wakes - 1, wakes) == wakes) {
                break;
            }
        }
    }
    if (slept) {
        main_slept(1, slept_at); /* once an entry, however many waits */
    }
    return got;
}
static void cs_enter(uint32_t cs) {
    uint32_t self = GetCurrentThreadId();
    if (rd32(cs + 12u) == self) {
        _InterlockedIncrement(CS_COUNT(cs));
        wr32(cs + 8u, rd32(cs + 8u) + 1u);
        return;
    }
    if (_InterlockedCompareExchange(CS_COUNT(cs), 0, -1) != -1 && !cs_contended(cs)) {
        return;
    }
    wr32(cs + 12u, self);
    wr32(cs + 8u, 1u);
}
static void cs_leave(uint32_t cs) {
    uint32_t depth = rd32(cs + 8u) - 1u;
    wr32(cs + 8u, depth);
    if (depth != 0u) {
        _InterlockedDecrement(CS_COUNT(cs));
        return;
    }
    wr32(cs + 12u, 0u);
    if (_InterlockedDecrement(CS_COUNT(cs)) >= 0) { /* somebody waits */
        _InterlockedIncrement(CS_WAKES(cs));
        WakeByAddressSingle((void *)CS_WAKES(cs));
    }
}
SHIM(InitializeCriticalSection) {
    memset(GP(a[0]), 0, 24u);
    wr32(a[0], 0xffffffffu); /* no debug record, as Windows 10 and later leave it */
    wr32(a[0] + 4u, 0xffffffffu);
    wr32(a[0] + 20u, 0x020007d0u); /* the default: 2000 spins, adjusted dynamically */
    return 1u;
}
SHIM(InitializeCriticalSectionAndSpinCount) {
    sh_InitializeCriticalSection(c, a);
    wr32(a[0] + 20u, a[1]);
    return 1u;
}
SHIM(EnterCriticalSection) { cs_enter(a[0]); return 1u; }
SHIM(LeaveCriticalSection) { cs_leave(a[0]); return 0u; }
SHIM(TryEnterCriticalSection) {
    uint32_t self = GetCurrentThreadId();
    if (_InterlockedCompareExchange(CS_COUNT(a[0]), 0, -1) == -1) {
        wr32(a[0] + 12u, self);
        wr32(a[0] + 8u, 1u);
        return 1u;
    }
    if (rd32(a[0] + 12u) == self) {
        _InterlockedIncrement(CS_COUNT(a[0]));
        wr32(a[0] + 8u, rd32(a[0] + 8u) + 1u);
        return 1u;
    }
    return 0u;
}
SHIM(DeleteCriticalSection) { memset(GP(a[0]), 0, 24u); return 0u; }

SHIM(InterlockedIncrement) { return (uint32_t)_InterlockedIncrement((long *)GP(a[0])); }
SHIM(InterlockedDecrement) { return (uint32_t)_InterlockedDecrement((long *)GP(a[0])); }
SHIM(InterlockedExchange) { return (uint32_t)_InterlockedExchange((long *)GP(a[0]), (long)a[1]); }
SHIM(InterlockedExchangeAdd) { return (uint32_t)_InterlockedExchangeAdd((long *)GP(a[0]), (long)a[1]); }
SHIM(InterlockedCompareExchange) {
    return (uint32_t)_InterlockedCompareExchange((long *)GP(a[0]), (long)a[1], (long)a[2]);
}

/* A condition variable is one guest dword: waiters in the low word, a wake sequence in the high word. It is 0
 * whenever nobody waits, as on Windows. Every wake releases all waiters, which the interface allows (a waiter
 * must recheck its condition). */
SHIM(InitializeConditionVariable) { wr32(a[0], 0u); return 0u; }
SHIM(WakeConditionVariable) {
    volatile long *cv = (volatile long *)GP(a[0]);
    long seen = *cv;
    while ((seen & 0xffff) != 0) {
        long was = _InterlockedCompareExchange(cv, seen + 0x10000, seen);
        if (was == seen) {
            WakeByAddressAll((void *)cv);
            break;
        }
        seen = was;
    }
    return 0u;
}
/* The sleep of a thread that has joined cv's waiters (mine: what its increment left) and let go of its lock: until a
 * wake, the time-out ms or the run's stop. Returns whether a wake ended it; leaves the waiters. */
static uint32_t cv_wait(volatile long *cv, long mine, uint32_t ms) {
    long now;
    uint32_t woke = 1u;
    ULONGLONG deadline = ms == INFINITE ? ~0ull : GetTickCount64() + ms;
    while ((((now = *cv) ^ mine) >> 16) == 0) { /* no wake since this thread joined */
        DWORD slice = 50u;
        if (g_stopping != 0) {
            woke = 0u;
            break;
        }
        if (ms != INFINITE) {
            ULONGLONG t = GetTickCount64();
            if (t >= deadline) {
                woke = 0u;
                break;
            }
            if (deadline - t < slice) {
                slice = (DWORD)(deadline - t);
            }
        }
        if (!WaitOnAddress(cv, &now, sizeof now, slice) && GetLastError() != ERROR_TIMEOUT) {
            woke = 0u;
            break;
        }
    }
    do { /* one waiter fewer; the last one clears the sequence */
        now = *cv;
    } while (_InterlockedCompareExchange(cv, ((now - 1) & 0xffff) != 0 ? now - 1 : 0, now) != now);
    return woke;
}
SHIM(SleepConditionVariableCS) {
    volatile long *cv = (volatile long *)GP(a[0]);
    long mine = _InterlockedIncrement(cv);
    uint32_t woke;
    cs_leave(a[1]);
    woke = cv_wait(cv, mine, a[2]);
    cs_enter(a[1]);
    if (!woke) {
        wr32(FS_BASE + TEB_LAST_ERROR, ERROR_TIMEOUT);
    }
    return woke;
}
/* A slim lock held exclusively is 1, as on Windows; shared acquisition has no shim (the image neither imports nor
 * names AcquireSRWLockShared). */
SHIM(AcquireSRWLock) {
    volatile long *lock = (volatile long *)GP(a[0]);
    long seen;
    while ((seen = _InterlockedCompareExchange(lock, 1, 0)) != 0) {
        if (g_stopping != 0) {
            return 0u;
        }
        WaitOnAddress(lock, &seen, sizeof seen, 50u);
    }
    return 1u;
}
SHIM(ReleaseSRWLock) {
    _InterlockedExchange((volatile long *)GP(a[0]), 0);
    WakeByAddressAll(GP(a[0]));
    return 0u;
}
/* TryAcquireSRWLockExclusive: a BOOLEAN, TRUE when the lock was free and is now this thread's, FALSE when it is held,
 * by this thread too (a slim lock is not recursive). */
SHIM(TryAcquireSRWLockExclusive) { return _InterlockedCompareExchange((volatile long *)GP(a[0]), 1, 0) == 0; }
/* SleepConditionVariableSRW(cv, lock, ms, flags) with the lock held exclusively (flags 0): let go of it, sleep as
 * SleepConditionVariableCS does, take it again, FALSE and ERROR_TIMEOUT when no wake came. Flags other than 0 and
 * CONDITION_VARIABLE_LOCKMODE_SHARED are refused as on Windows, before anything else. Shared mode needs a lock held
 * shared, which no shim gives: it stops the run. */
SHIM(SleepConditionVariableSRW) {
    volatile long *cv = (volatile long *)GP(a[0]);
    long mine;
    uint32_t woke;
    if ((a[3] & ~(uint32_t)CONDITION_VARIABLE_LOCKMODE_SHARED) != 0u) {
        wr32(FS_BASE + TEB_LAST_ERROR, ERROR_INVALID_PARAMETER);
        return 0u;
    }
    if (a[3] != 0u) {
        stop("SleepConditionVariableSRW in shared mode (flags %08x): the shims hold slim locks only exclusively", a[3]);
        return 0u;
    }
    mine = _InterlockedIncrement(cv);
    sh_ReleaseSRWLock(c, a + 1);
    woke = cv_wait(cv, mine, a[2]);
    sh_AcquireSRWLock(c, a + 1);
    if (!woke) {
        wr32(FS_BASE + TEB_LAST_ERROR, ERROR_TIMEOUT);
    }
    return woke;
}

/* Interlocked singly linked lists, 32-bit header: Next, Depth (word), Sequence (word); one 64-bit compare and
 * exchange per operation. */
SHIM(InitializeSListHead) { memset(GP(a[0]), 0, 8u); return 0u; }
static uint32_t slist_swap(uint32_t head, uint32_t push, int flush) {
    volatile LONG64 *h = (volatile LONG64 *)GP(head);
    for (;;) {
        LONG64 old = *h;
        uint32_t first = (uint32_t)old, counts = (uint32_t)((uint64_t)old >> 32), next;
        if (push != 0u) {
            wr32(push, first);
            next = push;
            counts += 0x00010001u; /* depth + 1, sequence + 1 */
        } else if (first == 0u) {
            return 0u;
        } else if (flush) {
            next = 0u;
            counts &= 0xffff0000u;
        } else {
            next = rd32(first);
            counts += 0x0000ffffu; /* depth - 1, sequence + 1 */
        }
        if (_InterlockedCompareExchange64(h, (LONG64)((uint64_t)counts << 32 | next), old) == old) {
            return first;
        }
    }
}
SHIM(InterlockedPushEntrySList) { return slist_swap(a[0], a[1], 0); }
SHIM(InterlockedPopEntrySList) { return slist_swap(a[0], 0u, 0); }
SHIM(InterlockedFlushSList) { return slist_swap(a[0], 0u, 1); }
SHIM(QueryDepthSList) { return rd32(a[0] + 4u) & 0xffffu; }

/* A named event, mutex or semaphore of the guest is made private to this live.exe process: the host object is
 * "<name> (live.exe <pid>)". The game's single-instance check (0x100df270 calls CreateMutexW at 0x100df2d7 with
 * "%s instance verification mutex", 0x1173f460; on ERROR_ALREADY_EXISTS the code at 0x100df2ef shows "Mutex
 * error: Another instance of Total War: ROME 2 is running." and ends the process unless byte +0x2c of the
 * launcher's packet is nonzero) would otherwise stop every live.exe that starts while another one runs (shared
 * live-run slots, live_lock.py). Within one process the names behave as on Windows (a second create answers
 * ERROR_ALREADY_EXISTS and opens the same object); no other process sees them, which is what the original gets
 * when it runs alone. */
#define PRIVATE_NAME_CAP 600u
static const wchar_t *private_name_w(const wchar_t *name, wchar_t *buf) {
    if (name == NULL) {
        return NULL;
    }
    _snwprintf_s(buf, PRIVATE_NAME_CAP, _TRUNCATE, L"%ls (live.exe %lu)", name, GetCurrentProcessId());
    return buf;
}
static const char *private_name_a(const char *name, char *buf) {
    if (name == NULL) {
        return NULL;
    }
    _snprintf_s(buf, PRIVATE_NAME_CAP, _TRUNCATE, "%s (live.exe %lu)", name, GetCurrentProcessId());
    return buf;
}

SHIM(CreateEventA) {
    char n[PRIVATE_NAME_CAP];
    uint32_t r = HANDLE32(CreateEventA(NULL, (BOOL)a[1], (BOOL)a[2], private_name_a(PTR(a[3]), n)));
    LAST_ERROR();
    return r;
}
SHIM(CreateEventW) {
    wchar_t n[PRIVATE_NAME_CAP];
    uint32_t r = HANDLE32(CreateEventW(NULL, (BOOL)a[1], (BOOL)a[2], private_name_w(PTR(a[3]), n)));
    LAST_ERROR();
    return r;
}
/* These calls, and the waits below, set the caller's last error only when they fail (WAIT_FAILED for a wait): a
 * wait that is satisfied, abandoned, interrupted by a queued call or timed out leaves it as it was, as on Windows.
 * The host thread's own last error is whatever the runner's last host call left. */
SHIM(SetEvent) { uint32_t r = (uint32_t)SetEvent(H(a[0])); if (r == 0u) { LAST_ERROR(); } return r; }
SHIM(ResetEvent) { uint32_t r = (uint32_t)ResetEvent(H(a[0])); if (r == 0u) { LAST_ERROR(); } return r; }
SHIM(CreateMutexA) {
    char n[PRIVATE_NAME_CAP];
    uint32_t r = HANDLE32(CreateMutexA(NULL, (BOOL)a[1], private_name_a(PTR(a[2]), n)));
    LAST_ERROR();
    return r;
}
SHIM(CreateMutexW) {
    wchar_t n[PRIVATE_NAME_CAP];
    uint32_t r = HANDLE32(CreateMutexW(NULL, (BOOL)a[1], private_name_w(PTR(a[2]), n)));
    LAST_ERROR();
    return r;
}
SHIM(ReleaseMutex) { uint32_t r = (uint32_t)ReleaseMutex(H(a[0])); if (r == 0u) { LAST_ERROR(); } return r; }
/* --fast-sem 1: a semaphore without a name is a place in g_psem, not a kernel object. The battle's jobs
 * (0x1012e5a0 and its like) make and close about a thousand a frame, one in each job, that nothing waits on, and wake
 * every worker thread by a semaphore of its own whether it sleeps or not (0x11386330). Here making, closing and
 * releasing one, and a wait that finds a count, stay in the process; a release calls Windows only for a thread that
 * sleeps.
 *
 * count is what a wait can take; below 0 it is minus the sleepers no release has served. A thread that has to sleep
 * takes 1 from it and waits on the place's host semaphore, and a release that finds it below 0 posts there for as many
 * as it serves: posts and served sleepers are always equally many. A sleeper that gives up (a time-out, a queued call)
 * puts its 1 back while count is below 0; when it is not, a release has served it, so it takes its post instead. A
 * thread that went to sleep since may take that post first; then count is below 0 again, so the one that gives up looks
 * at both in turn. The host semaphore is made at the place's first sleep and stays with the place.
 *
 * state: 1 while the handle is open, and 2 for each thread that sleeps or is about to. A place is used again only when
 * both are gone, so no post meant for one semaphore's sleeper can wake one of the next in the same place.
 *
 * Only this file and CloseHandle know these handles. The image's two WaitForMultipleObjects(Ex) users wait on the
 * standard input and libcurl's socket event (0x10f36900) and on events 0x1167cb10 makes (0x1167c9e0), and its one
 * DuplicateHandle is the CRT's, for files: with a semaphore of this kind they stop the run. With a name, with counts Windows refuses, or with every place taken, the semaphore is Windows'. */
#define PSEM_LO 0x00c00000u /* below live_main.c's other handles of its own; a host handle there would be the three-millionth */
#define PSEM_N 0x10000u
#define PSEM_OPEN 1L
#define PSEM_SLEEPER 2L
typedef struct __declspec(align(64)) psem {
    volatile LONG count, state;
    LONG max;
    uint32_t next; /* a free place: the next one's number + 1 */
    HANDLE volatile host;
} psem;
static int g_fast_sem = 1;             /* --fast-sem */
static uint64_t g_sem_spin;            /* --sem-spin: time-stamp ticks an INFINITE wait looks for a count before it sleeps */
static uint64_t g_sem_spin_main;       /* --sem-spin-main: the main thread's, in place of g_sem_spin when not 0 */
static psem g_psem[PSEM_N];
static volatile LONG g_psem_top;       /* places ever used */
static volatile LONG64 g_psem_free;    /* the first free place's number + 1, and above it a count of the changes */


/* --sem-waker 1: a thread that serves several sleepers in a row (0x11386330 releases the semaphore of each of the pool's
 * 23 threads, one after another, before the dispatcher starts on the loop's jobs itself) makes the first
 * --sem-waker-own posts of the row and hands the others to the waker, a host thread that makes them. A row: posts by
 * one thread less than PSEM_ROW time-stamp ticks apart. The count is given at once, as without it; only the sleeper's
 * wake-up comes from another thread and a little later. A served sleeper keeps its place from being used again until
 * it has its post (state), and the host semaphore stays with the place, so a late post finds the right sleeper.
 *
 * The ring: a producer takes its places by moving g_waker_tail (never more than g_waker_cap ahead of the posts made;
 * a release that finds no room makes its posts itself)
 * and then writes them; the waker empties a place before it counts it as made, and waits for a place taken and not yet
 * written. g_waker_awake is 0 while the waker sleeps or is about to: it clears it and then looks at the ring once
 * more, a producer writes and then looks at it, so one of the two sees the other. */
#define PSEM_ROW 100000u
#define WAKER_RING 4096
static int g_sem_waker = 1;             /* --sem-waker */
static uint32_t g_sem_waker_own = 1u;   /* --sem-waker-own */
static volatile LONG64 g_waker_tail;    /* places taken */
static volatile LONG64 g_waker_head;    /* posts made: the waker alone writes it */
static LONG64 g_waker_cap = WAKER_RING; /* the most posts waiting in the ring (test_live_sync.c sets a small one) */
static HANDLE volatile g_waker_post[WAKER_RING];
static volatile LONG g_waker_awake;
static volatile LONG g_waker_pause;     /* test_live_sync.c: milliseconds the waker stays between an empty ring and its sleep */
static INIT_ONCE g_waker_once = INIT_ONCE_STATIC_INIT;
static volatile LONG64 g_waker_n[3];    /* posts handed over; times the waker was woken; posts made by the thread for a full ring */
static __declspec(thread) uint64_t t_post_at;
static __declspec(thread) uint32_t t_post_row;

static DWORD WINAPI waker_thread(void *unused) {
    LONG64 head = 0;
    (void)unused;
    for (;;) {
        LONG zero = 0;
        while (head != g_waker_tail) {
            void *volatile *place = (void *volatile *)&g_waker_post[head % WAKER_RING];
            HANDLE h;
            while ((h = _InterlockedExchangePointer(place, NULL)) == NULL) {
                _mm_pause();
            }
            ReleaseSemaphore(h, 1, NULL);
            g_waker_head = ++head;
        }
        if (g_waker_pause != 0) {
            Sleep((DWORD)g_waker_pause);
        }
        _InterlockedExchange(&g_waker_awake, 0);
        if (head != g_waker_tail) {
            _InterlockedExchange(&g_waker_awake, 1);
            continue;
        }
        WaitOnAddress(&g_waker_awake, &zero, sizeof zero, INFINITE);
    }
}
static BOOL CALLBACK waker_start(PINIT_ONCE once, PVOID parameter, PVOID *context) {
    HANDLE t = CreateThread(NULL, 0u, waker_thread, NULL, 0u, NULL);
    (void)once; (void)parameter; (void)context;
    if (t == NULL) {
        return FALSE;
    }
    CloseHandle(t);
    return TRUE;
}
/* A post for each of the k sleepers of p that a release has just served. */
static void psem_post(psem *p, LONG k) {
    if (g_sem_waker) {
        const uint64_t now = __rdtsc();
        t_post_row = now - t_post_at < PSEM_ROW ? t_post_row + 1u : 0u;
        t_post_at = now;
        if (t_post_row >= g_sem_waker_own && InitOnceExecuteOnce(&g_waker_once, waker_start, NULL, NULL)) {
            LONG64 at = g_waker_tail, seen;
            LONG i;
            while (at + k - g_waker_head <= g_waker_cap) {
                seen = _InterlockedCompareExchange64(&g_waker_tail, at + k, at);
                if (seen != at) {
                    at = seen;
                    continue;
                }
                for (i = 0; i < k; ++i) {
                    _InterlockedExchangePointer((void *volatile *)&g_waker_post[(at + i) % WAKER_RING], p->host);
                }
                _InterlockedExchangeAdd64(&g_waker_n[0], k);
                if (g_waker_awake == 0 && _InterlockedExchange(&g_waker_awake, 1) == 0) {
                    _InterlockedIncrement64(&g_waker_n[1]);
                    WakeByAddressSingle((void *)&g_waker_awake);
                }
                return;
            }
            _InterlockedExchangeAdd64(&g_waker_n[2], k);
        }
    }
    ReleaseSemaphore(p->host, k, NULL);
}

static int psem_handle(uint32_t h) { return h - PSEM_LO < PSEM_N * 4u; }
static psem *psem_of(uint32_t h) {
    psem *p = &g_psem[(h - PSEM_LO) >> 2];
    if ((p->state & PSEM_OPEN) != 0) {
        return p;
    }
    wr32(FS_BASE + TEB_LAST_ERROR, ERROR_INVALID_HANDLE);
    return NULL;
}
static void psem_give(psem *p) {
    LONG64 head = g_psem_free, seen;
    for (;;) {
        p->next = (uint32_t)head;
        seen = _InterlockedCompareExchange64(&g_psem_free, (LONG64)(((uint64_t)head >> 32) + 1u) << 32 | (uint32_t)(p - g_psem + 1), head);
        if (seen == head) {
            return;
        }
        head = seen;
    }
}
static uint32_t psem_new(LONG initial, LONG max) {
    LONG64 head = g_psem_free, seen;
    psem *p;
    while ((uint32_t)head != 0u) {
        p = &g_psem[(uint32_t)head - 1u];
        seen = _InterlockedCompareExchange64(&g_psem_free, (LONG64)(((uint64_t)head >> 32) + 1u) << 32 | p->next, head);
        if (seen == head) {
            break;
        }
        head = seen;
    }
    if ((uint32_t)head == 0u) {
        LONG i = g_psem_top < (LONG)PSEM_N ? _InterlockedExchangeAdd(&g_psem_top, 1) : (LONG)PSEM_N;
        if (i >= (LONG)PSEM_N) {
            return 0u;
        }
        p = &g_psem[i];
    }
    p->count = initial;
    p->max = max;
    _InterlockedExchange(&p->state, PSEM_OPEN);
    return PSEM_LO + ((uint32_t)(p - g_psem) << 2);
}
static uint32_t psem_close(uint32_t h) {
    psem *p = psem_of(h);
    LONG old;
    if (p == NULL) {
        return 0u;
    }
    old = _InterlockedAnd(&p->state, ~PSEM_OPEN);
    if ((old & PSEM_OPEN) == 0) { /* another thread has closed it since */
        wr32(FS_BASE + TEB_LAST_ERROR, ERROR_INVALID_HANDLE);
        return 0u;
    }
    if (old == PSEM_OPEN) {
        psem_give(p);
    }
    return 1u;
}
static uint32_t psem_release(uint32_t h, LONG n, LONG *previous) {
    psem *p = psem_of(h);
    LONG old, seen;
    if (p == NULL) {
        return 0u;
    }
    if (n <= 0) {
        wr32(FS_BASE + TEB_LAST_ERROR, ERROR_INVALID_PARAMETER);
        return 0u;
    }
    for (old = p->count;; old = seen) {
        if (n > p->max - (old > 0 ? old : 0)) {
            wr32(FS_BASE + TEB_LAST_ERROR, ERROR_TOO_MANY_POSTS);
            return 0u;
        }
        seen = _InterlockedCompareExchange(&p->count, old + n, old);
        if (seen == old) {
            break;
        }
    }
    if (old < 0) {
        psem_post(p, n < -old ? n : -old);
    }
    if (previous != NULL) {
        *previous = old > 0 ? old : 0;
    }
    return 1u;
}
static int psem_take(psem *p) {
    LONG old = p->count, seen;
    while (old > 0) {
        seen = _InterlockedCompareExchange(&p->count, old - 1, old);
        if (seen == old) {
            return 1;
        }
        old = seen;
    }
    return 0;
}
/* The thread sleeps no more on p; the last to leave a closed place frees it. */
static void psem_awake(psem *p) {
    if (_InterlockedExchangeAdd(&p->state, -PSEM_SLEEPER) == PSEM_SLEEPER) {
        psem_give(p);
    }
}
static uint32_t wait_host(HANDLE h, uint32_t ms, uint32_t alertable);
static uint32_t psem_wait(uint32_t h, uint32_t ms, uint32_t alertable) {
    psem *p = psem_of(h);
    LONG old, seen;
    uint32_t r;
    if (p == NULL) {
        return WAIT_FAILED;
    }
    if (psem_take(p)) {
        return WAIT_OBJECT_0;
    }
    if (ms == 0u && !alertable) {
        return WAIT_TIMEOUT;
    }
    if (ms == INFINITE && !alertable) {
        const uint64_t spin = t_sync_main && g_sem_spin_main != 0u ? g_sem_spin_main : g_sem_spin;
        if (spin != 0u) {
            const uint64_t t0 = __rdtsc();
            do {
                _mm_pause();
                if (p->count > 0 && psem_take(p)) {
                    return WAIT_OBJECT_0;
                }
            } while (__rdtsc() - t0 < spin);
        }
    }
    for (old = p->state;; old = seen) {
        if ((old & PSEM_OPEN) == 0) {
            wr32(FS_BASE + TEB_LAST_ERROR, ERROR_INVALID_HANDLE);
            return WAIT_FAILED;
        }
        seen = _InterlockedCompareExchange(&p->state, old + PSEM_SLEEPER, old);
        if (seen == old) {
            break;
        }
    }
    if (p->host == NULL) {
        HANDLE made = CreateSemaphoreA(NULL, 0, 0x7fffffff, NULL);
        if (made == NULL) {
            stop("no host semaphore for a wait (error %lu)", GetLastError());
            psem_awake(p);
            return WAIT_FAILED;
        }
        if (_InterlockedCompareExchangePointer((void *volatile *)&p->host, made, NULL) != NULL) {
            CloseHandle(made);
        }
    }
    if (_InterlockedExchangeAdd(&p->count, -1) > 0) {
        psem_awake(p);
        return WAIT_OBJECT_0;
    }
    {
        const uint64_t t0 = __rdtsc();
        r = wait_host(p->host, ms, alertable);
        if (ms != 0u) {
            main_slept(0, t0);
        }
    }
    if (r == WAIT_TIMEOUT || r == WAIT_IO_COMPLETION) {
        uint32_t post;
        do {
            for (old = p->count; old < 0; old = seen) {
                seen = _InterlockedCompareExchange(&p->count, old + 1, old);
                if (seen == old) {
                    psem_awake(p);
                    return r;
                }
            }
            post = wait_host(p->host, 1u, 0u);
        } while (post == WAIT_TIMEOUT);
        r = post;
    }
    psem_awake(p);
    return r;
}

SHIM(CreateSemaphoreA) {
    char n[PRIVATE_NAME_CAP];
    uint32_t r;
    if (g_fast_sem && a[3] == 0u && (LONG)a[2] > 0 && (LONG)a[1] >= 0 && (LONG)a[1] <= (LONG)a[2] &&
        (r = psem_new((LONG)a[1], (LONG)a[2])) != 0u) {
        wr32(FS_BASE + TEB_LAST_ERROR, 0u);
        return r;
    }
    r = HANDLE32(CreateSemaphoreA(NULL, (LONG)a[1], (LONG)a[2], private_name_a(PTR(a[3]), n)));
    LAST_ERROR();
    return r;
}
SHIM(CreateSemaphoreW) {
    wchar_t n[PRIVATE_NAME_CAP];
    uint32_t r = HANDLE32(CreateSemaphoreW(NULL, (LONG)a[1], (LONG)a[2], private_name_w(PTR(a[3]), n)));
    LAST_ERROR();
    return r;
}
SHIM(ReleaseSemaphore) {
    uint32_t r;
    if (psem_handle(a[0])) {
        return psem_release(a[0], (LONG)a[1], PTR(a[2]));
    }
    r = (uint32_t)ReleaseSemaphore(H(a[0]), (LONG)a[1], PTR(a[2]));
    if (r == 0u) {
        LAST_ERROR();
    }
    return r;
}
static uint32_t wait_host(HANDLE h, uint32_t ms, uint32_t alertable) {
    /* --one-wait 1: no time-out and no alert, so one object will do; a wait of 0 ms never blocks and needs no stop */
    if (g_one_wait && !alertable && (ms == 0u || (ms == INFINITE && wait_thread_listed()))) {
        DWORD r;
        do {
            if (g_stopping != 0) {
                return WAIT_FAILED;
            }
            r = WaitForSingleObjectEx(h, ms, ms == INFINITE);
        } while (r == WAIT_IO_COMPLETION);
        if (r == WAIT_FAILED) {
            LAST_ERROR();
        }
        return r;
    }
    if (g_stop_event != NULL) {
        HANDLE hh[2] = {h, g_stop_event};
        DWORD r = WaitForMultipleObjectsEx(2u, hh, FALSE, ms, (BOOL)alertable);
        if (r == WAIT_OBJECT_0 + 1u) {
            return WAIT_FAILED;
        }
        if (r == WAIT_FAILED) {
            LAST_ERROR();
        }
        return r;
    }
    {
        uint32_t r = WaitForSingleObjectEx(h, ms, (BOOL)alertable);
        if (r == WAIT_FAILED) {
            LAST_ERROR();
        }
        return r;
    }
}
SHIM(WaitForSingleObjectEx) {
    return psem_handle(a[0]) ? psem_wait(a[0], a[1], a[2]) : wait_host(H(a[0]), a[1], a[2]);
}
SHIM(WaitForSingleObject) {
    uint32_t ex_args[3] = {a[0], a[1], 0u};
    return sh_WaitForSingleObjectEx(c, ex_args);
}
SHIM(WaitForMultipleObjectsEx) {
    HANDLE handles[MAXIMUM_WAIT_OBJECTS];
    uint32_t i, n = a[0], r;
    if (n == 0u || n > MAXIMUM_WAIT_OBJECTS) {
        wr32(FS_BASE + TEB_LAST_ERROR, ERROR_INVALID_PARAMETER);
        return WAIT_FAILED;
    }
    for (i = 0u; i < n; ++i) {
        handles[i] = H(rd32(a[1] + 4u * i));
        if (psem_handle(rd32(a[1] + 4u * i))) {
            stop("WaitForMultipleObjects on a semaphore of --fast-sem 1");
            return WAIT_FAILED;
        }
    }
    if (!a[2] && n < MAXIMUM_WAIT_OBJECTS && g_stop_event != NULL) {
        handles[n] = g_stop_event;
        r = WaitForMultipleObjectsEx(n + 1u, handles, FALSE, a[3], (BOOL)a[4]);
        if (r == WAIT_OBJECT_0 + n) {
            return WAIT_FAILED;
        }
        if (r == WAIT_FAILED) {
            LAST_ERROR();
        }
        return r;
    }
    {
        /* Waits for all, and for any of 64, have no room for the stop event: slices, then one look at the
         * objects once the time is up, so a wait of 0 ms tests them as Windows does. */
        ULONGLONG deadline = a[3] == INFINITE ? ~0ull : GetTickCount64() + a[3];
        for (;;) {
            DWORD slice = 50u;
            if (g_stopping != 0) {
                return WAIT_FAILED;
            }
            if (a[3] != INFINITE) {
                ULONGLONG t = GetTickCount64();
                if (t >= deadline) {
                    slice = 0u;
                } else if (deadline - t < slice) {
                    slice = (DWORD)(deadline - t);
                }
            }
            r = WaitForMultipleObjectsEx(n, handles, (BOOL)a[2], slice, (BOOL)a[4]);
            if (r != WAIT_TIMEOUT || slice == 0u) {
                if (r == WAIT_FAILED) {
                    LAST_ERROR();
                }
                return r;
            }
        }
    }
}
SHIM(WaitForMultipleObjects) {
    uint32_t ex_args[5] = {a[0], a[1], a[2], a[3], 0u};
    return sh_WaitForMultipleObjectsEx(c, ex_args);
}

/* The run's report: the critical sections that were contended, and the main thread's sleeps. */
static void sync_report(void) {
    LARGE_INTEGER t, f;
    double per_ms = 0.0;
    uint32_t i, k, top[5], n = 0u;
    QueryPerformanceCounter(&t);
    QueryPerformanceFrequency(&f);
    if (t.QuadPart > g_sync_qpc0.QuadPart) {
        per_ms = (double)(__rdtsc() - g_sync_tsc0) * (double)f.QuadPart / ((double)(t.QuadPart - g_sync_qpc0.QuadPart) * 1000.0);
    }
    printf("critical sections:            %lld entries found the section taken, %lld got it while spinning, "
           "%lld slept (--cs-spin %d)\n", g_cs_contended, g_cs_spun, g_cs_slept, g_cs_spin);
    for (i = 0u; i < CS_HOT; ++i) { /* the five with the most entries */
        if (g_cs_hot[i].cs == 0) {
            continue;
        }
        for (k = n; k > 0u && g_cs_hot[top[k - 1u]].entries < g_cs_hot[i].entries; --k) {
            if (k < 5u) {
                top[k] = top[k - 1u];
            }
        }
        if (k < 5u) {
            top[k] = i;
            n += n < 5u;
        }
    }
    printf("most contended sections:     ");
    for (i = 0u; i < n; ++i) {
        const cs_hot_row *h = &g_cs_hot[top[i]];
        printf("%s %08lx (SpinCount %08x) %lld entries, %lld slept", i != 0u ? ";" : "", (unsigned long)h->cs, h->spin,
               h->entries, h->slept);
    }
    printf("%s; %lld entries of sections not in the table\n", n == 0u ? " none" : "", g_cs_untracked);
    printf("main thread slept:            %llu times, %.1f ms in semaphore waits; %llu times, %.1f ms in critical sections "
           "(--sem-spin-main %llu)\n", (unsigned long long)g_main_sleep[0].n,
           per_ms > 0.0 ? (double)g_main_sleep[0].ticks / per_ms : 0.0, (unsigned long long)g_main_sleep[1].n,
           per_ms > 0.0 ? (double)g_main_sleep[1].ticks / per_ms : 0.0, (unsigned long long)g_sem_spin_main);
}
