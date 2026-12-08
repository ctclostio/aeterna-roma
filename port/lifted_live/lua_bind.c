/*
 * lua_bind.c - live.exe --lua-native 1: the native x64 Lua 5.1 bound at the image's Lua API entries.
 *
 * docs/lua_binding_audit.md section 12, steps 1-4 (and the error boundary of step 5, without which a guest C function
 * that raises a Lua error would leave the runner's dispatch levels behind). Engine code reaches the image's Lua only
 * through 70 API entries (section 3); every lifted call to one leaves through the dispatch loop or a linked call, both
 * of which read the function table. lua_bind_core copies that table (lifted.dll's live_core_get, const) and points the
 * rows of 69 entries at adapters; the 70th, the CA print-hook setter 0x10f460d0, writes the guest's global 0x11fb5b30
 * and stays lifted. With --lua-native 0 none of this runs.
 *
 * --lua-trace PATH (step 7.2, with either --lua-native) wraps the same rows of whichever table live.exe dispatches
 * through and writes each call at an entry, lifted or native, as one line (lua_bind_trace; scripts/lift/lua_trace.py
 * compares two). Without it the rows are untouched.
 *
 * The adapters are generated (lua_bind_gen.h, scripts/lift/gen_lua_bind.py) from section 3's table and the release's
 * prototypes; this file has what they name:
 *   - state, ptr-ret: every native Lua object is allocated through the guest's allocator (step 3), so the lua_State,
 *     userdata and string pointers the guest keeps are below 4 GiB, where guest and host addresses are the same
 *     (live_main.c maps the guest's low 4 GiB at its own addresses).
 *   - static: native static strings (lua_typename's, lua_getinfo's what and namewhat, lua_getlocal's "(*temporary)",
 *     lua_getupvalue's "") are above 4 GiB; the guest gets an interned copy below 4 GiB (lb_low_str).
 *   - x87-ret: lua_tonumber's float is pushed onto the x87 stack, which is the guest's while guest code or an adapter
 *     runs (live_fp_enter; compiled x64 code does not use it), by an executable "fld dword [rcx]; ret" (as
 *     d3d11_bridge.c's b11_live_fld).
 *   - varargs: luaL_error and lua_pushfstring walk the format as 5.1's luaO_pushvfstring does (%s %c %d %f %p %%), read
 *     4-byte guest arguments (8 for %f, a double) and hand lua_pushvfstring an MSVC x64 va_list (8-byte slots).
 *   - cfunc, reg-table, pseudo-indices: a guest lua_CFunction becomes a trampoline closure (lb_tramp) whose upvalue 1
 *     is the guest address as light userdata, below the closure's own upvalues; lb_tramp guest_calls it with L. So a
 *     guest upvalue index k is the native k+1 (LB_INDEX), lua_getupvalue and lua_getinfo's nups shift for a
 *     trampoline, and lua_tocfunction gives the guest address back.
 *   - alloc: lua_newstate(0x10102c60, NULL) (0x112ada49) becomes the native lua_newstate with lb_alloc, which
 *     guest_calls the guest's function with (ud, ptr, osize, nsize). Alignment (the TODO of section 12, step 3): that
 *     allocator returns 8-byte-aligned blocks. Its pools (sizes up to 0x10, 0x18, 0x20, 0x50: 0x10102e30) carve
 *     blocks of 16, 24, 32 and 80 bytes from the start of chunks of 0x32004 or 0x31ffc bytes, whose link is at the
 *     end (0x100f0647: [chunk + 0x32000]; 0x100f073d: [chunk + 0x31ff8]); the chunks come from the CRT's malloc
 *     (0x1168d0c3 -> 0x116a59a1 -> HeapAlloc, 0x116a59d3), whose blocks are 8-byte aligned (the runner's heap:
 *     live_heap.c gives the 32-bit heap's 8). Larger blocks go to 0x100fcc80 -> 0x101254a0, a dlmalloc whose
 *     requests are rounded to 8 ((n + 0xb) & ~7, 0x101254fd-0x10125500) and whose blocks are 8 bytes into 8-aligned
 *     chunks. Native Lua's objects need 8 (pointers, and the 8-byte-aligned TValue). lb_alloc counts any block that is
 *     not 8-aligned all the same (lua_bind_report).
 *   - errors (section 12, step 5): each trampoline records a boundary (the guest registers, EIP, fs:[0], the
 *     dispatch level, its jmp_buf and the coverage pointer) before it guest_calls. luaimg_throw (luaconf.h's
 *     LUAI_THROW) restores the guest state of the outermost boundary the jump skips, sets the jmp_buf's Frame to 0
 *     (no unwind through lifted.dll or run() frames, as run()'s own c->jb) and longjmps.
 *   - print: lbaselib.c is compiled with port/lua_native/luaimg_libs.h forced in, so its fputs(..., stdout) comes to
 *     luaimg_fputs, which does what the image's print does (0x116cfb21-0x116cfb8f): the hook at [0x11fb5b30], called
 *     with the piece, or else the image's fputs (0x1168ef8f) on __acrt_iob_func(1) (0x11699f33); the image's own "\t"
 *     (0x117e3634) and "\n" (0x1173f1f4).
 *   - io and os: liolib.c and loslib.c get the same forced include, so a file they open for writing, remove or rename
 *     passes the runner's rule for writes (write_allowed), and os.execute, io.popen, io.tmpfile and os.exit stop the
 *     run instead of reaching the host.
 *   - random numbers and the clock: lmathlib.c and loslib.c get it too, so math.random and math.randomseed call the
 *     image's rand (0x1169ce21: the LCG on the guest thread's CRT data at +0x18) and srand (0x1169ce42), as the image's
 *     do (0x116d5283, 0x116d542c), and os.clock and os.time its clock (0x116a0850, called at 0x116d2910) and time
 *     (0x1168ca95, called with NULL at 0x116d2b69): the random state is the guest thread's, shared with the engine's
 *     own rand calls, and the clock the guest's. The image's math.random and os.clock multiply by a reciprocal
 *     (0x118f60ac, 1/32767; 0x1173e2b8, 0.001) where the release divides: an ulp of difference is possible there.
 *   - libraries: luaL_openlibs opens upstream's eight; the image's lualibs[] (0x11921f10) has a ninth, "bit"
 *     (luaopen_bit 0x116d7000), opened after them as the image's luaL_openlibs does (0x116cfa86-0x116cfab4): its
 *     functions stay lifted and call the API entries (luaL_checkinteger, lua_pushinteger, luaL_register, ...) and the
 *     lifted luaL_checknumber 0x10f45450, which calls only API entries (0x10f4545f-0x10f454b3).
 *
 *   - numbers and text (section 12, step 6): luaimg_number2str calls the image's sprintf 0x10126cd0 with its
 *     "%.14g" 0x11846f30 and the float widened to a double, as its lua_number2str does (0x10f4be8b-0x10f4bea4,
 *     0x10f4bee9-0x10f4bf02, 0x10f4de85-0x10f4de9e: cvtps2pd, then the double, the format and the buffer pushed),
 *     into a low buffer of the thread's; luaimg_str2number calls its strtod 0x1169f033 as luaO_str2d does
 *     (0x10f46670-0x10f4667d: strtod(s, &end)), whose double comes back in the guest's ST(0) and is popped by an
 *     executable "fstp qword [rcx]; ret". The image's sprintf is UCRT's inline one (0x10126cd0 calls
 *     __local_stdio_printf_options 0x100de0d0, then __stdio_common_vsprintf), statically linked: the host's UCRT
 *     rounds a tie of the last digit to even where an older one may not, so the host's sprintf need not give the
 *     image's text. luaimg_numpow (the ^ operator and math.pow) calls the image's SSE2 powf 0x1169b981 with x in the
 *     guest's xmm0 and y in its xmm1, and reads the result from xmm0, as luai_numpow does (0x10f4ca5d-0x10f4ca6a) and
 *     math.pow (0x116d4fac-0x116d4fc4); XMM registers are the caller's to lose across a call in the 32-bit ABI.
 *
 * Not done here: string.format's sprintf, os.date, os.getenv, os.setlocale,
 * os.difftime and io's reads and writes use the host's; the proof of step 7 (the trace, --lua-trace, is here; its
 * comparison runs are not); and loadlib's program directory (setprogdir reads live.exe's path, where the image's
 * reads Rome2.exe's).
 */
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include <errno.h>
#include <intrin.h>
#include <math.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "lua_bind.h"

#include "lauxlib.h"
#include "lua.h"
#include "lualib.h"
#include "luaimg.h"

/* Guest addresses, all read from the image (see the heading). test_lua_bind.c, which has no image, gives its own. */
#ifndef LB_PRINT_HOOK
#define LB_PRINT_HOOK 0x11fb5b30u /* print's hook; set by 0x10f460d0 */
#define LB_TAB 0x117e3634u        /* "\t" pushed at 0x116cfb2a */
#define LB_NEWLINE 0x1173f1f4u    /* "\n" pushed at 0x116cfb8a */
#define LB_ACRT_IOB 0x11699f33u   /* __acrt_iob_func, called with 1 at 0x116cfb38 */
#define LB_FPUTS 0x1168ef8fu      /* fputs, called at 0x116cfb43 */
#define LB_LUALIBS 0x11921f10u    /* the image's lualibs[]: {name, opener} rows, read at 0x116cfa86 */
#define LB_RAND 0x1169ce21u       /* rand, called by math.random at 0x116d5283 */
#define LB_SRAND 0x1169ce42u      /* srand, called by math.randomseed at 0x116d542c */
#define LB_CLOCK 0x116a0850u      /* clock, called by os.clock at 0x116d2910 */
#define LB_TIME 0x1168ca95u       /* time (64-bit time_t in EDX:EAX), called with NULL by os.time at 0x116d2b69 */
#define LB_SPRINTF 0x10126cd0u    /* sprintf, lua_number2str's at 0x10f4bea4, 0x10f4bf02 and 0x10f4de9e */
#define LB_NUMBER_FMT 0x11846f30u /* "%.14g" (LUA_NUMBER_FMT), pushed at 0x10f4be9e, 0x10f4befc and 0x10f4de98 */
#define LB_STRTOD 0x1169f033u     /* strtod, lua_str2number's at 0x10f4667d; the double in ST(0) */
#define LB_POW 0x1169b981u        /* powf (SSE2): x in xmm0, y in xmm1, the result in xmm0; called at 0x10f4ca65 */
#endif

typedef struct lb_entry {
    uint32_t entry;
    const char *name;
    const char *tags;
    lift_fn fn;
    const char *args; /* --lua-trace's kind of each argument dword (scripts/lift/gen_lua_bind.py KINDS) */
} lb_entry;

static const lua_bind_host *lb_host;

/* Counts for the report: trampolines made and called, allocator calls and blocks not 8-aligned, Lua errors raised and
 * those that skipped guest frames (the first of them kept), static strings interned. */
static volatile LONG64 lb_n_closures, lb_n_calls, lb_n_allocs, lb_n_misaligned, lb_n_throws, lb_n_unwinds, lb_n_interned,
    lb_n_prints;
/* The first distinct messages of the errors raised (a string on the top of the stack at the throw), for the report;
 * whether one restored guest state past a trampoline. */
#define LB_ERRORS_KEPT 12u
static SRWLOCK lb_errors_lock = SRWLOCK_INIT;
static char lb_errors[LB_ERRORS_KEPT][160];
static LONG64 lb_errors_n[LB_ERRORS_KEPT];
static int lb_errors_unwound[LB_ERRORS_KEPT];
static uint32_t lb_n_errors_kept;

/* ---- guest memory: the guest's low 4 GiB is at the same host addresses ------------------------------------------- */
static uint32_t lb_get32(uint32_t g) {
    uint32_t v;
    memcpy(&v, (const void *)(uintptr_t)g, sizeof v);
    return v;
}
static void lb_put32(uint32_t g, uint32_t v) {
    memcpy((void *)(uintptr_t)g, &v, sizeof v);
}
#define LB_GET32(g) lb_get32((uint32_t)(g))
#define LB_PUT32(g, v) lb_put32((uint32_t)(g), (uint32_t)(v))
#define LB_STR(g) ((const char *)(uintptr_t)(uint32_t)(g))
#define LB_STATE(g) ((lua_State *)(uintptr_t)(uint32_t)(g))
/* A guest stack index: an upvalue pseudo-index (below LUA_GLOBALSINDEX) moves down one, past the trampoline's own. */
#define LB_INDEX(v) lb_index(v)
static int lb_index(uint32_t v) {
    const int i = (int)v;
    return i < LUA_GLOBALSINDEX ? i - 1 : i;
}
#define LB_FLOAT(v) lb_float(v)
static float lb_float(uint32_t bits) {
    float f;
    memcpy(&f, &bits, sizeof f);
    return f;
}
/* An adapter stands for the whole lifted function, so it is entered at the entry only (a return into the function's
 * body would mean a lifted frame of the image's Lua is live, and there is none). */
#define LB_ENTER(c, entry) lb_enter((c), (entry))
static void lb_enter(lift_ctx *c, uint32_t entry) {
    if (c->eip != entry) {
        lb_host->stop("lua-native: the adapter of %08x was entered at %08x", entry, c->eip);
        lb_host->leave(c);
    }
}
/* A lifted function's ret: EIP from [ESP], ESP + 4; cdecl, so the caller removes the arguments. */
#define LB_RET(c, esp) lb_ret((c), (esp))
static void lb_ret(lift_ctx *c, uint32_t esp) {
    c->eip = lb_get32(esp);
    c->r[LM_ESP] = esp + 4u;
}

static uint32_t lb_low32(const void *p) {
    return (uint32_t)(uintptr_t)p;
}
static int lb_is_low(const void *p) {
    return (uintptr_t)p <= 0xffffffffu;
}

/* ---- static strings --------------------------------------------------------------------------------------------- */
#define LB_INTERN_MAX 256u
static struct {
    const char *text; /* the guest copy, read as a host pointer */
    uint32_t low;
} lb_interned[LB_INTERN_MAX];
static uint32_t lb_n_intern;
static SRWLOCK lb_intern_lock = SRWLOCK_INIT;

/* s itself when it is below 4 GiB (a Lua string, a guest string), else a copy below 4 GiB, one per text. */
static uint32_t lb_low_str(const char *s) {
    uint32_t i, low = 0u, n;
    if (s == NULL || lb_is_low(s)) {
        return lb_low32(s);
    }
    AcquireSRWLockExclusive(&lb_intern_lock);
    for (i = 0u; i < lb_n_intern; ++i) {
        if (strcmp(lb_interned[i].text, s) == 0) {
            low = lb_interned[i].low;
            break;
        }
    }
    if (low == 0u) {
        n = (uint32_t)strlen(s) + 1u;
        if (lb_n_intern == LB_INTERN_MAX || (low = lb_host->galloc(n)) == 0u) {
            ReleaseSRWLockExclusive(&lb_intern_lock);
            lb_host->stop("lua-native: no room for a copy of the static string \"%s\" below 4 GiB", s);
            return 0u;
        }
        memcpy((void *)(uintptr_t)low, s, n);
        lb_interned[lb_n_intern].text = (const char *)(uintptr_t)low;
        lb_interned[lb_n_intern].low = low;
        ++lb_n_intern;
        _InterlockedIncrement64(&lb_n_interned);
    }
    ReleaseSRWLockExclusive(&lb_intern_lock);
    return low;
}

/* A pointer the guest keeps: it must be below 4 GiB. */
static uint32_t lb_low_ptr(const void *p, const char *what) {
    if (!lb_is_low(p)) {
        lb_host->stop("lua-native: %s gave %p, above 4 GiB", what, p);
    }
    return lb_low32(p);
}

static uint32_t lb_size32(size_t n) {
    if (n > 0xffffffffu) {
        lb_host->stop("lua-native: a size of %zu does not fit the guest's 32-bit size_t", n);
    }
    return (uint32_t)n;
}

/* fld dword ptr [rcx]; ret: the result goes to the guest's ST(0). */
#pragma section(".lbx", read, execute)
__declspec(allocate(".lbx")) static const unsigned char lb_fld_code[] = {0xd9, 0x01, 0xc3};
static void lb_fld(float v) {
    ((void (*)(const float *))(uintptr_t)lb_fld_code)(&v);
}

/* ---- the error boundary ----------------------------------------------------------------------------------------- */
#pragma warning(push)
#pragma warning(disable : 4324) /* jmp_buf is 16-byte aligned; the padding before it is intended (as lift_rt.h's) */
typedef struct lb_boundary {
    struct lb_boundary *outer;
    void *level;
    jmp_buf jb;
    uint32_t r[LM_GPR_COUNT];
    uint32_t eip, fs0;
    uint8_t *cov;
} lb_boundary;
#pragma warning(pop)
static __declspec(thread) lb_boundary *lb_top;

static void lb_boundary_push(lb_boundary *b, lift_ctx *c) {
    b->outer = lb_top;
    b->level = lb_host->level_get();
    memcpy(b->jb, c->jb, sizeof b->jb);
    memcpy(b->r, c->r, sizeof b->r);
    b->eip = c->eip;
    b->fs0 = c->env.fs_base != 0u ? lb_get32(c->env.fs_base) : 0u;
    b->cov = c->cov;
    lb_top = b;
}

static void lb_boundary_restore(const lb_boundary *b, lift_ctx *c) {
    lb_host->level_set(b->level);
    memcpy(c->jb, b->jb, sizeof c->jb);
    memcpy(c->r, b->r, sizeof c->r);
    c->eip = b->eip;
    if (c->env.fs_base != 0u) {
        lb_put32(c->env.fs_base, b->fs0);
    }
    c->cov = b->cov;
}

/* Every boundary at or below the host stack address sp (made after the frame that set the jmp_buf) is skipped by a
 * jump to it; the guest state goes back to the outermost of them. */
static void lb_unwind_to(uintptr_t sp) {
    lb_boundary *outermost = NULL;
    while (lb_top != NULL && (uintptr_t)lb_top < sp) {
        outermost = lb_top;
        lb_top = lb_top->outer;
    }
    if (outermost != NULL) {
        lb_boundary_restore(outermost, lb_host->ctx());
        _InterlockedIncrement64(&lb_n_unwinds);
    }
}

/* The error object is on the top of L's stack at a throw (luaG_errormsg and luaD_throw's other callers); a string is
 * read without a conversion, so nothing is allocated here. */
static void lb_keep_error(lua_State *L, int unwound) {
    char msg[160];
    uint32_t k;
    if (L == NULL || lua_type(L, -1) != LUA_TSTRING) {
        return;
    }
    snprintf(msg, sizeof msg, "%s", lua_tostring(L, -1));
    AcquireSRWLockExclusive(&lb_errors_lock);
    for (k = 0u; k < lb_n_errors_kept && strcmp(lb_errors[k], msg) != 0; ++k) {
    }
    if (k == lb_n_errors_kept && k < LB_ERRORS_KEPT) {
        memcpy(lb_errors[k], msg, sizeof msg);
        ++lb_n_errors_kept;
    }
    if (k < lb_n_errors_kept) {
        ++lb_errors_n[k];
        lb_errors_unwound[k] |= unwound;
    }
    ReleaseSRWLockExclusive(&lb_errors_lock);
}

LIFT_NORETURN void luaimg_throw(struct lua_State *L, jmp_buf b) {
    _JUMP_BUFFER *jb = (_JUMP_BUFFER *)b;
    const LONG64 unwinds = lb_n_unwinds;
    _InterlockedIncrement64(&lb_n_throws);
    lb_unwind_to((uintptr_t)jb->Rsp);
    lb_keep_error(L, lb_n_unwinds != unwinds);
    jb->Frame = 0u; /* restore the registers only: nothing between here and the setjmp is unwound */
    longjmp(b, 1);
}

/* An error with no protected call around it: the image's luaD_throw calls exit(1) there (0x1168d37f; the engine never
 * calls lua_atpanic). Here the run stops and the dispatch loop ends it. */
static int lb_panic(lua_State *L) {
    const char *msg = lua_tostring(L, -1);
    lift_ctx *c = lb_host->ctx();
    lb_host->stop("lua-native: unprotected Lua error (the image calls exit(1) here): %s", msg != NULL ? msg : "?");
    lb_host->leave(c);
    return 0; /* not reached: leave jumps back to the dispatch loop, which ends the run */
}

/* ---- guest C functions ------------------------------------------------------------------------------------------ */
static int lb_tramp(lua_State *L) {
    const uint32_t f = lb_low32(lua_touserdata(L, lua_upvalueindex(1)));
    const uint32_t arg = lb_low32(L);
    lift_ctx *c = lb_host->ctx();
    lb_boundary b;
    int stopped;
    _InterlockedIncrement64(&lb_n_calls);
    lb_boundary_push(&b, c);
    stopped = lb_host->guest_call(f, 1u, &arg);
    lb_top = b.outer;
    if (stopped) {
        lb_boundary_restore(&b, c); /* the run is ending; native Lua unwinds as its callers return */
        return 0;
    }
    return (int)c->r[LM_EAX];
}

static void lb_pushcclosure(lua_State *L, uint32_t f, int n) {
    lua_pushlightuserdata(L, (void *)(uintptr_t)f);
    if (n > 0) {
        lua_insert(L, -(n + 1));
    }
    lua_pushcclosure(L, lb_tramp, n + 1);
    _InterlockedIncrement64(&lb_n_closures);
}

/* The guest address of a trampoline. A native C function (the standard libraries) gives 0: the engine's 16 calls
 * (0x101d12c0, 0x101d1302, 0x10222fe4, 0x10223029, 0x102233e3, 0x10223428, 0x10223a82, 0x10223ac7, 0x102263f3,
 * 0x10226438, 0x10228240, 0x10228285, 0x107eba08, 0x107eba4d, 0x10cb8e30, 0x10cb8e75) follow lua_iscfunction and only
 * compare the result with 0x112be4c0 (cmp eax, 0x112be4c0 after each), which no native function is. */
static uint32_t lb_tocfunction(lua_State *L, int idx) {
    uint32_t f = 0u;
    if (lua_tocfunction(L, idx) == lb_tramp) {
        lua_getupvalue(L, idx, 1);
        f = lb_low32(lua_touserdata(L, -1));
        lua_pop(L, 1);
    }
    return f;
}

static const char *lb_getupvalue(lua_State *L, int funcindex, int n) {
    return lua_getupvalue(L, funcindex, lua_tocfunction(L, funcindex) == lb_tramp ? n + 1 : n);
}

/* lua_getinfo; with 'u' a trampoline's nups leaves out its own upvalue (the function is pushed with 'f' to see it). */
static int lb_getinfo(lua_State *L, const char *what, lua_Debug *ar) {
    char opts[64];
    int r, pushed;
    if (strchr(what, 'u') == NULL || strlen(what) + 2u > sizeof opts) {
        return lua_getinfo(L, what, ar);
    }
    pushed = strchr(what, 'f') == NULL;
    snprintf(opts, sizeof opts, "%s%s", what, pushed ? "f" : "");
    r = lua_getinfo(L, opts, ar);
    if (r != 0 && lua_tocfunction(L, -1) == lb_tramp) {
        --ar->nups;
    }
    if (r != 0 && pushed) {
        lua_pop(L, 1);
    }
    return r;
}

/* A function that luaL_register sets for each row before the trampoline replaces it: never called. */
static int lb_placeholder(lua_State *L) {
    return luaL_error(L, "lua-native: a luaL_register placeholder was called");
}

/* luaL_register with the guest's luaL_Reg rows {u32 name, u32 func}: upstream's luaL_register makes (or finds) the
 * table with each name set, so the table is sized and filled in the release's order, and each name is then set to the
 * guest function's trampoline. */
static void lb_register(lua_State *L, const char *libname, uint32_t reg) {
    uint32_t n = 0u, i;
    luaL_Reg *rows;
    while (lb_get32(reg + 8u * n) != 0u) {
        ++n;
    }
    rows = (luaL_Reg *)calloc(n + 1u, sizeof *rows);
    if (rows == NULL) {
        lb_host->stop("lua-native: out of memory");
        return;
    }
    for (i = 0u; i < n; ++i) {
        rows[i].name = LB_STR(lb_get32(reg + 8u * i));
        rows[i].func = lb_placeholder;
    }
    luaL_register(L, libname, rows);
    for (i = 0u; i < n; ++i) {
        lb_pushcclosure(L, lb_get32(reg + 8u * i + 4u), 0);
        lua_setfield(L, -2, rows[i].name);
    }
    free(rows);
}

/* ---- varargs ---------------------------------------------------------------------------------------------------- */
#define LB_MAX_VA 32u
/* lua_pushvfstring with the guest's arguments at ga, read as 5.1's luaO_pushvfstring reads its va_list. */
static const char *lb_vpush(lua_State *L, const char *fmt, const uint32_t *ga) {
    uint64_t slots[LB_MAX_VA];
    uint32_t k = 0u;
    const char *p = fmt;
    while ((p = strchr(p, '%')) != NULL) {
        const char conv = p[1];
        if (k == LB_MAX_VA) {
            lb_host->stop("lua-native: more than %u arguments for \"%s\"", LB_MAX_VA, fmt);
            break;
        }
        if (conv == 's' || conv == 'p') {
            slots[k++] = (uint64_t)*ga++; /* a guest pointer, zero-extended */
        } else if (conv == 'c' || conv == 'd') {
            slots[k++] = (uint64_t)(int64_t)(int32_t)*ga++;
        } else if (conv == 'f') {
            memcpy(&slots[k++], ga, 8u); /* LUAI_UACNUMBER: a double, two guest dwords */
            ga += 2;
        } /* '%' and any other: no argument */
        if (conv == '\0') {
            break;
        }
        p += 2;
    }
    return lua_pushvfstring(L, fmt, (va_list)(void *)slots);
}

static const char *lb_pushfstring(lua_State *L, const char *fmt, const uint32_t *ga) {
    return lb_vpush(L, fmt, ga);
}

/* luaL_error as the release's: luaL_where(L, 1), the message, lua_concat(L, 2), lua_error. */
static int lb_error(lua_State *L, const char *fmt, const uint32_t *ga) {
    luaL_where(L, 1);
    lb_vpush(L, fmt, ga);
    lua_concat(L, 2);
    return lua_error(L);
}

/* ---- the state and its allocator -------------------------------------------------------------------------------- */
typedef struct lb_alloc_ud {
    uint32_t f, ud; /* the guest's lua_Alloc and its ud */
} lb_alloc_ud;

static void *lb_alloc(void *ud, void *ptr, size_t osize, size_t nsize) {
    const lb_alloc_ud *u = (const lb_alloc_ud *)ud;
    uint32_t args[4];
    uint32_t r;
    if (!lb_is_low(ptr) || osize > 0xffffffffu || nsize > 0xffffffffu) {
        lb_host->stop("lua-native: an allocation the guest's 32-bit allocator cannot take (%p, %zu, %zu)", ptr, osize,
                      nsize);
        return NULL;
    }
    args[0] = u->ud;
    args[1] = lb_low32(ptr);
    args[2] = (uint32_t)osize;
    args[3] = (uint32_t)nsize;
    _InterlockedIncrement64(&lb_n_allocs);
    if (lb_host->guest_call(u->f, 4u, args)) {
        return NULL;
    }
    r = lb_host->ctx()->r[LM_EAX];
    if ((r & 7u) != 0u) {
        _InterlockedIncrement64(&lb_n_misaligned);
    }
    return (void *)(uintptr_t)r;
}

static lua_State *lb_newstate(uint32_t f, uint32_t ud) {
    lb_alloc_ud *u = (lb_alloc_ud *)malloc(sizeof *u);
    lua_State *L;
    if (u == NULL) {
        return NULL;
    }
    u->f = f;
    u->ud = ud;
    L = lua_newstate(lb_alloc, u);
    if (L != NULL) {
        lua_atpanic(L, lb_panic);
    }
    return L;
}

static void lb_close(lua_State *L) {
    void *ud = NULL;
    lua_getallocf(L, &ud);
    lua_close(L);
    free(ud);
}

/* The release's eight libraries, then the image's lualibs[] rows after them (bit), each opened as linit.c and the
 * image's luaL_openlibs do: the opener called with its name. */
static void lb_openlibs(lua_State *L) {
    static const char *const upstream[] = {"",          LUA_LOADLIBNAME, LUA_TABLIBNAME,  LUA_IOLIBNAME,
                                           LUA_OSLIBNAME, LUA_STRLIBNAME,  LUA_MATHLIBNAME, LUA_DBLIBNAME};
    uint32_t row, k;
    luaL_openlibs(L);
    for (row = LB_LUALIBS; lb_get32(row + 4u) != 0u; row += 8u) {
        const char *name = LB_STR(lb_get32(row));
        int native = 0;
        for (k = 0u; k < sizeof upstream / sizeof upstream[0]; ++k) {
            native |= strcmp(name, upstream[k]) == 0;
        }
        if (!native) {
            lb_pushcclosure(L, lb_get32(row + 4u), 0);
            lua_pushstring(L, name);
            lua_call(L, 1, 0);
        }
    }
}

#include "lua_bind_gen.h"

/* ---- luaimg.h hooks --------------------------------------------------------------------------------------------- */
/* A low buffer of LB_SCRATCH bytes for each host thread that converts numbers: guest memory, kept for the run. */
#define LB_SCRATCH 64u
static __declspec(thread) uint32_t lb_scratch;
static LONG64 lb_n_number2str, lb_n_str2number;
static uint32_t lb_scratch_get(void) {
    if (lb_scratch == 0u) {
        lb_scratch = lb_host->galloc(LB_SCRATCH);
    }
    return lb_scratch;
}

/* fstp qword ptr [rcx]; ret: pops the guest's ST(0), where the image's strtod leaves its double. */
__declspec(allocate(".lbx")) static const unsigned char lb_fstp64_code[] = {0xdd, 0x19, 0xc3};

/* lua_number2str (s holds LUAI_MAXNUMBER2STR bytes): the image's sprintf(buf, "%.14g", (double)n), see the heading. */
void luaimg_number2str(char *s, double n) {
    const uint32_t buf = lb_scratch_get();
    uint64_t bits;
    uint32_t args[4];
    size_t len;
    memcpy(&bits, &n, sizeof bits);
    args[0] = buf;
    args[1] = LB_NUMBER_FMT;
    args[2] = (uint32_t)bits;
    args[3] = (uint32_t)(bits >> 32);
    InterlockedIncrement64(&lb_n_number2str);
    if (lb_host->guest_call(LB_SPRINTF, 4u, args)) {
        s[0] = '\0'; /* the run is ending, as lb_alloc's */
        return;
    }
    len = strnlen((const char *)(uintptr_t)buf, LB_SCRATCH);
    if (len >= LUAI_MAXNUMBER2STR) {
        lb_host->stop("lua-native: the image's sprintf gave a number's text of %zu bytes", len);
        lb_host->leave(lb_host->ctx());
    }
    memcpy(s, (const void *)(uintptr_t)buf, len + 1u);
}

/* lua_str2number: the image's strtod(s, &end), see the heading. s is a Lua string or the lexer's buffer, both low
 * (lb_alloc); a text above 4 GiB is copied into the thread's low buffer when it fits. */
double luaimg_str2number(const char *s, char **endptr) {
    const uint32_t scratch = lb_scratch_get();
    uint32_t gs, args[2];
    double r = 0.0;
    if (lb_is_low(s)) {
        gs = lb_low32(s);
    } else {
        const size_t len = strlen(s);
        if (len + 1u > LB_SCRATCH - 4u) {
            lb_host->stop("lua-native: a number's text of %zu bytes above 4 GiB", len);
            lb_host->leave(lb_host->ctx());
        }
        memcpy((void *)(uintptr_t)(scratch + 4u), s, len + 1u);
        gs = scratch + 4u;
    }
    LB_PUT32(scratch, gs);
    args[0] = gs;
    args[1] = scratch; /* the guest's endptr */
    InterlockedIncrement64(&lb_n_str2number);
    if (lb_host->guest_call(LB_STRTOD, 2u, args)) {
        *endptr = (char *)s; /* the run is ending: no number */
        return 0.0;
    }
    ((void (*)(double *))(uintptr_t)lb_fstp64_code)(&r);
    *endptr = (char *)s + (LB_GET32(scratch) - gs);
    return r;
}
/* luai_numpow: the image's powf, see the heading. */
static LONG64 lb_n_pow;
float luaimg_numpow(float a, float b) {
    lift_ctx *c = lb_host->ctx();
    float r;
    memset(c->xmm[0], 0, sizeof c->xmm[0]); /* movss from memory, as 0x10f4ca5d and 0x10f4ca61 load them */
    memset(c->xmm[1], 0, sizeof c->xmm[1]);
    memcpy(c->xmm[0], &a, sizeof a);
    memcpy(c->xmm[1], &b, sizeof b);
    InterlockedIncrement64(&lb_n_pow);
    if (lb_host->guest_call(LB_POW, 0u, NULL)) {
        return 0.0f; /* the run is ending, as lb_alloc's */
    }
    memcpy(&r, lb_host->ctx()->xmm[0], sizeof r);
    return r;
}

/* math.random, math.randomseed, os.clock and os.time: the image's C runtime (see the heading). */
static uint32_t lb_crt_call(uint32_t entry, uint32_t nargs, const uint32_t *args) {
    if (lb_host->guest_call(entry, nargs, args)) {
        return 0u; /* the run is ending, as lb_alloc's */
    }
    return lb_host->ctx()->r[LM_EAX];
}
int luaimg_rand(void) {
    return (int)lb_crt_call(LB_RAND, 0u, NULL);
}
void luaimg_srand(unsigned int seed) {
    const uint32_t arg = seed;
    (void)lb_crt_call(LB_SRAND, 1u, &arg);
}
clock_t luaimg_clock(void) {
    return (clock_t)(int32_t)lb_crt_call(LB_CLOCK, 0u, NULL);
}
time_t luaimg_time(time_t *t) {
    const uint32_t arg = 0u;
    const uint32_t lo = lb_crt_call(LB_TIME, 1u, &arg);
    const time_t r = (time_t)(((uint64_t)lb_host->ctx()->r[LM_EDX] << 32) | lo);
    if (t != NULL) {
        *t = r;
    }
    return r;
}

/* print's pieces (lbaselib.c through luaimg_libs.h): see the heading. */
int luaimg_fputs(const char *s, FILE *f) {
    uint32_t piece, hook, args[2];
    if (f != stdout) {
        return fputs(s, f);
    }
    piece = lb_is_low(s) ? lb_low32(s) : strcmp(s, "\t") == 0 ? LB_TAB : strcmp(s, "\n") == 0 ? LB_NEWLINE : lb_low_str(s);
    hook = lb_get32(LB_PRINT_HOOK);
    _InterlockedIncrement64(&lb_n_prints);
    if (hook != 0u) {
        lb_host->guest_call(hook, 1u, &piece);
        return 0;
    }
    args[0] = 1u;
    if (lb_host->guest_call(LB_ACRT_IOB, 1u, args)) {
        return EOF;
    }
    args[0] = piece;
    args[1] = lb_host->ctx()->r[LM_EAX];
    return lb_host->guest_call(LB_FPUTS, 2u, args) ? EOF : (int)lb_host->ctx()->r[LM_EAX];
}

static int lb_writes(const char *mode) {
    return strpbrk(mode, "wa+") != NULL;
}

FILE *luaimg_fopen(const char *name, const char *mode) {
    if (lb_writes(mode) && !lb_host->write_allowed("Lua io (fopen)", name)) {
        errno = EACCES;
        return NULL;
    }
    return fopen(name, mode);
}

FILE *luaimg_tmpfile(void) {
    lb_host->stop("lua-native: io.tmpfile would make a file outside the run's profile");
    errno = EACCES;
    return NULL;
}

FILE *luaimg_popen(const char *command, const char *mode) {
    lb_host->stop("lua-native: io.popen(\"%s\", \"%s\") would start a host process", command, mode);
    errno = EACCES;
    return NULL;
}

int luaimg_remove(const char *name) {
    if (!lb_host->write_allowed("Lua os.remove", name)) {
        errno = EACCES;
        return -1;
    }
    return remove(name);
}

int luaimg_rename(const char *from, const char *to) {
    if (!lb_host->write_allowed("Lua os.rename", from) || !lb_host->write_allowed("Lua os.rename", to)) {
        errno = EACCES;
        return -1;
    }
    return rename(from, to);
}

int luaimg_system(const char *command) {
    lb_host->stop("lua-native: os.execute(%s%s%s) would start a host process", command != NULL ? "\"" : "",
                  command != NULL ? command : "", command != NULL ? "\"" : "");
    return -1;
}

void luaimg_exit(int code) {
    lb_host->stop("lua-native: os.exit(%d)", code);
}

/* ---- the table ---------------------------------------------------------------------------------------------------- */
/* A copy of core's rows; rows[k] is the row of LB_ENTRIES[k]. NULL, with a message, when an entry has no row. */
static lift_fn_entry *lb_rows(const live_core *core, const char *who, uint32_t rows[LB_N_ENTRIES]) {
    lift_fn_entry *fns = (lift_fn_entry *)malloc((size_t)core->n_fns * sizeof *fns);
    uint32_t k;
    if (fns == NULL) {
        fprintf(stderr, "%s: out of memory\n", who);
        return NULL;
    }
    memcpy(fns, core->fns, (size_t)core->n_fns * sizeof *fns);
    for (k = 0u; k < LB_N_ENTRIES; ++k) {
        uint32_t lo = 0u, hi = core->n_fns;
        while (lo < hi) {
            const uint32_t mid = lo + (hi - lo) / 2u;
            if (fns[mid].entry < LB_ENTRIES[k].entry) {
                lo = mid + 1u;
            } else {
                hi = mid;
            }
        }
        if (lo == core->n_fns || fns[lo].entry != LB_ENTRIES[k].entry) {
            fprintf(stderr, "%s: %s (%08x) has no row in the function table\n", who, LB_ENTRIES[k].name,
                    LB_ENTRIES[k].entry);
            free(fns);
            return NULL;
        }
        rows[k] = lo;
    }
    return fns;
}

const live_core *lua_bind_core(const live_core *core, const lua_bind_host *host) {
    static live_core copy;
    uint32_t rows[LB_N_ENTRIES], k;
    lift_fn_entry *fns = lb_rows(core, "lua-native", rows);
    lb_host = host;
    if (fns == NULL) {
        return NULL;
    }
    for (k = 0u; k < LB_N_ENTRIES; ++k) {
        fns[rows[k]].fn = LB_ENTRIES[k].fn;
    }
    copy = *core;
    copy.fns = fns;
    return &copy;
}

/* ---- --lua-trace (docs/lua_binding_audit.md section 12, step 7.2) ------------------------------------------------ */
/* Each call at an adapted entry from code outside the image's Lua (LB_LUA_BLOCKS: a lifted Lua's calls to its own API,
 * as luaL_checklstring's to lua_tolstring, happen inside a native Lua and never reach the table), lifted or native, is
 * one line: the host thread (an id by first sight), the entry's name, the caller's return address and the arguments
 * by kind (lb_entry.args): lua_States and void* as ids by first sight (their addresses differ between a lifted and a
 * native run; an address freed and used again keeps its first id), strings as their first 64 bytes (a counted one, a
 * string followed by its size_t, as at most that many), numbers as their float bits, guest addresses (C functions,
 * allocators, luaL_Reg rows) as they are. A lifted and a native run with the same input write the same lines up to the
 * first call whose arguments differ. Results are not written: a lifted entry can go back to the dispatch loop before
 * it returns (to a callee that is not linked), so its row's function does not see the result; a result that differs
 * shows in the arguments of the calls after it. */
#define LB_IDS (1u << 20)
typedef struct lb_ids {
    uint32_t key[LB_IDS], id[LB_IDS], n;
} lb_ids;
static lb_ids *lb_state_ids, *lb_ptr_ids, *lb_thread_ids;
static FILE *lb_trace_file;
static uint64_t lb_trace_n, lb_trace_max;
static SRWLOCK lb_trace_lock = SRWLOCK_INIT;
static lift_fn lb_trace_orig[LB_N_ENTRIES];

static uint32_t lb_id(lb_ids *m, uint32_t key) {
    uint32_t h = (key * 0x9e3779b1u) & (LB_IDS - 1u);
    if (key == 0u) {
        return 0u;
    }
    while (m->key[h] != 0u && m->key[h] != key) {
        h = (h + 1u) & (LB_IDS - 1u);
    }
    if (m->key[h] == 0u) {
        if (m->n == LB_IDS / 2u) {
            return 0xffffffffu; /* full: later ones all print as this */
        }
        m->key[h] = key;
        m->id[h] = ++m->n;
    }
    return m->id[h];
}

static void lb_trace_str(FILE *f, uint32_t g, uint32_t counted, uint32_t len) {
    const unsigned char *s = (const unsigned char *)(uintptr_t)g;
    uint32_t k;
    if (g == 0u) {
        fputs(" null", f);
        return;
    }
    fputs(" \"", f);
    for (k = 0u; k < 64u && (counted ? k < len : s[k] != 0u); ++k) {
        if (s[k] == '"' || s[k] == '\\') {
            fprintf(f, "\\%c", s[k]);
        } else if (s[k] < 0x20u || s[k] >= 0x7fu) {
            fprintf(f, "\\x%02x", s[k]);
        } else {
            fputc(s[k], f);
        }
    }
    fputs((counted ? k < len : s[k] != 0u) ? "\"..." : "\"", f);
}

static void lb_trace_call(lift_ctx *c, const lb_entry *e) {
    const uint32_t esp = c->r[LM_ESP];
    const uint32_t *a = (const uint32_t *)(uintptr_t)(esp + 4u);
    FILE *f = lb_trace_file;
    const uint32_t ret = lb_get32(esp);
    uint32_t k;
    for (k = 0u; k < LB_N_LUA_BLOCKS; ++k) {
        if (ret >= LB_LUA_BLOCKS[k][0] && ret < LB_LUA_BLOCKS[k][1]) {
            return;
        }
    }
    AcquireSRWLockExclusive(&lb_trace_lock);
    if (f != NULL && lb_trace_n < lb_trace_max) {
        ++lb_trace_n;
        fprintf(f, "t%u %s @%08x", lb_id(lb_thread_ids, GetCurrentThreadId()), e->name, ret);
        for (k = 0u; e->args[k] != '\0' && e->args[k] != 'v'; ++k) {
            const uint32_t v = a[k];
            switch (e->args[k]) {
            case 'L':
                fprintf(f, " L%u", lb_id(lb_state_ids, v));
                break;
            case 's':
                lb_trace_str(f, v, e->args[k + 1u] == 'z', e->args[k + 1u] == 'z' ? a[k + 1u] : 0u);
                break;
            case 'z':
                fprintf(f, " %u", v);
                break;
            case 'Z':
                fputs(v != 0u ? " &" : " null", f);
                break;
            case 'f':
                fprintf(f, " f%08x", v);
                break;
            case 'p':
                fprintf(f, " p%u", lb_id(lb_ptr_ids, v));
                break;
            case 'D':
                fputs(" ar", f);
                break;
            case 'g':
                fprintf(f, " %08x", v);
                break;
            default: /* x, i */
                fprintf(f, " %d", (int)(int32_t)v);
                break;
            }
        }
        fputc('\n', f);
        if (lb_trace_n == lb_trace_max) {
            fprintf(f, "# --lua-trace: %llu calls written, the most it writes\n", (unsigned long long)lb_trace_n);
            fflush(f);
        }
    }
    ReleaseSRWLockExclusive(&lb_trace_lock);
}

/* The row of adapted entry k (lua_bind_gen.h LB_TRACE_FNS): a call at the entry is written, then the row's own
 * function runs (a lifted function entered again in its body, after a call it left to the dispatch loop, is not
 * written). */
static void lb_trace_row(lift_ctx *c, uint32_t k) {
    if (c->eip == LB_ENTRIES[k].entry) {
        lb_trace_call(c, &LB_ENTRIES[k]);
    }
    lb_trace_orig[k](c);
}

const live_core *lua_bind_trace(const live_core *core, const char *path, uint64_t max_calls) {
    static live_core copy;
    uint32_t rows[LB_N_ENTRIES], k;
    lift_fn_entry *fns = lb_rows(core, "lua-trace", rows);
    if (fns == NULL) {
        return NULL;
    }
    lb_state_ids = (lb_ids *)calloc(1u, sizeof *lb_state_ids);
    lb_ptr_ids = (lb_ids *)calloc(1u, sizeof *lb_ptr_ids);
    lb_thread_ids = (lb_ids *)calloc(1u, sizeof *lb_thread_ids);
    lb_trace_file = fopen(path, "w");
    if (lb_state_ids == NULL || lb_ptr_ids == NULL || lb_thread_ids == NULL || lb_trace_file == NULL) {
        fprintf(stderr, "lua-trace: cannot write %s\n", path);
        free(fns);
        return NULL;
    }
    setvbuf(lb_trace_file, NULL, _IOFBF, 1u << 20);
    lb_trace_max = max_calls;
    for (k = 0u; k < LB_N_ENTRIES; ++k) {
        lb_trace_orig[k] = fns[rows[k]].fn;
        fns[rows[k]].fn = LB_TRACE_FNS[k];
    }
    copy = *core;
    copy.fns = fns;
    return &copy;
}

void lua_bind_trace_end(FILE *report) {
    AcquireSRWLockExclusive(&lb_trace_lock);
    if (lb_trace_file != NULL) {
        fflush(lb_trace_file);
        fprintf(report, "lua-trace:                    %llu calls at the %u entries written%s\n",
                (unsigned long long)lb_trace_n, LB_N_ENTRIES, lb_trace_n == lb_trace_max ? " (the most it writes)" : "");
    }
    ReleaseSRWLockExclusive(&lb_trace_lock);
}

uint32_t lua_bind_entries(void) {
    return LB_N_ENTRIES;
}

void lua_bind_report(FILE *f) {
    fprintf(f,
            "lua-native:                   %u entries bound; %lld guest C functions made trampolines, %lld called; "
            "%lld allocations through the guest's allocator, %lld of them not 8-aligned; %lld Lua errors raised, %lld "
            "of them restored guest state past a trampoline; %lld static strings copied below 4 GiB; %lld print pieces; "
            "%lld numbers to text, %lld texts to numbers and %lld powers by the image's sprintf, strtod and powf\n",
            LB_N_ENTRIES, (long long)lb_n_closures, (long long)lb_n_calls, (long long)lb_n_allocs,
            (long long)lb_n_misaligned, (long long)lb_n_throws, (long long)lb_n_unwinds, (long long)lb_n_interned,
            (long long)lb_n_prints, (long long)lb_n_number2str, (long long)lb_n_str2number, (long long)lb_n_pow);
    for (uint32_t k = 0u; k < lb_n_errors_kept; ++k) {
        fprintf(f, "lua-native error:             %lld x%s: %s\n", (long long)lb_errors_n[k],
                lb_errors_unwound[k] ? " (past a trampoline)" : "", lb_errors[k]);
    }
}
