/*
 * test_lua_bind.c - lua_bind.c's adapters against upstream Lua's own behaviour, one test or more per marshalling tag
 * (docs/lua_binding_audit.md sections 3 and 12), without the game.
 *
 * It includes lua_bind.c, as a shim module's test includes its module, with stand-ins for the runner (lua_bind_host)
 * and for the image's addresses lua_bind.c names (LB_PRINT_HOOK and the rest). Guest memory is a region below 4 GiB at
 * its own address, as live.exe maps the guest. "Guest code" is played by native functions: t_api calls an entry the
 * way a lifted caller does (cdecl arguments on the guest stack, a return address, c->eip at the entry, the row of the
 * bound function table), and the guest_call stand-in runs a token's native function as a guest C function, the guest
 * allocator or the print hook, with a dispatch level of its own as run() makes. Each test compares what the guest gets
 * with what upstream Lua (linked here, lua51img.lib) gives a native caller doing the same.
 *
 *     python scripts/lift/check_lua_bind.py     builds and runs it (x64, the runner's /W4 /WX)
 *
 * Exit code: the number of failed checks.
 */
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>

#include <math.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "../lifted_runtime/lift_rt.h"

/* Guest tokens: addresses guest_call and t_api recognise (no memory there). */
#define T_FN 0x0f000000u
enum {
    K_ALLOC, K_HOOK, K_IOB, K_FPUTS, K_BITOPEN, K_ANSWER, K_UPV, K_ERR, K_OUTER, K_ARG, K_DBG, K_ONE, K_TWO, K_STOCK,
    K_RAND, K_SRAND, K_CLOCK, K_TIME, K_SPRINTF, K_STRTOD, K_POW, K_N
};
#define T_TOKEN(k) (T_FN + 0x10u * (uint32_t)(k))
#define T_RET 0x0effff00u /* the return address guest_call pushes (live_main.c: RET_SENTINEL) */
#define T_RET2 0x0effff10u /* the return address a t_api call pushes */

static uint32_t t_print_hook_addr, t_tab, t_newline, t_lualibs, t_number_fmt;
#define LB_PRINT_HOOK t_print_hook_addr
#define LB_TAB t_tab
#define LB_NEWLINE t_newline
#define LB_ACRT_IOB T_TOKEN(K_IOB)
#define LB_FPUTS T_TOKEN(K_FPUTS)
#define LB_LUALIBS t_lualibs
#define LB_RAND T_TOKEN(K_RAND)
#define LB_SRAND T_TOKEN(K_SRAND)
#define LB_CLOCK T_TOKEN(K_CLOCK)
#define LB_TIME T_TOKEN(K_TIME)
#define LB_SPRINTF T_TOKEN(K_SPRINTF)
#define LB_NUMBER_FMT t_number_fmt
#define LB_STRTOD T_TOKEN(K_STRTOD)
#define LB_POW T_TOKEN(K_POW)

#include "lua_bind.c"

static int t_failed, t_checks;
#define CHECK(cond, ...)                                                    \
    do {                                                                    \
        ++t_checks;                                                         \
        if (!(cond)) {                                                      \
            ++t_failed;                                                     \
            printf("FAIL %s:%d: ", __FILE__, __LINE__);                     \
            printf(__VA_ARGS__);                                            \
            printf("\n");                                                   \
        }                                                                   \
    } while (0)

/* ---- guest memory and the runner's stand-ins ----------------------------------------------------------------------- */
#define LOW_SIZE (64u << 20)
static uint32_t t_low_lo, t_low_hi, t_low_next, t_stack_top;
static lift_ctx *t_c;

static uint32_t t_galloc(uint32_t size) {
    uint32_t p = (t_low_next + 7u) & ~7u;
    if (p + size > t_stack_top - (1u << 20)) {
        printf("FAIL: guest memory exhausted\n");
        exit(100);
    }
    t_low_next = p + size;
    return p;
}

static uint32_t t_str(const char *s) {
    const uint32_t n = (uint32_t)strlen(s) + 1u, p = t_galloc(n);
    memcpy((void *)(uintptr_t)p, s, n);
    return p;
}

static int t_in_low(uint32_t p, uint32_t n) {
    return p >= t_low_lo && p + n <= t_low_hi;
}

/* A dispatch level as run() makes one: guest_call pushes one, a normal return pops it. */
#pragma warning(push)
#pragma warning(disable : 4324) /* jmp_buf is 16-byte aligned; the padding before it is intended (as lift_rt.h's) */
typedef struct t_level {
    struct t_level *outer;
    jmp_buf outer_jb;
} t_level;
#pragma warning(pop)
static t_level t_base_level, *t_cur_level = &t_base_level;
static void *t_level_get(void) {
    return t_cur_level;
}
static void t_level_set(void *level) {
    t_cur_level = (t_level *)level;
}

static char t_stopped[512];
static void t_stop(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    if (t_stopped[0] == '\0') {
        vsnprintf(t_stopped, sizeof t_stopped, fmt, ap);
    }
    va_end(ap);
}
static void t_leave(lift_ctx *c) {
    longjmp(c->jb, 2);
}

static char t_write_asked[256];
static int t_write_answer;
static int t_write_allowed(const char *what, const char *path) {
    snprintf(t_write_asked, sizeof t_write_asked, "%s: %s", what, path);
    if (!t_write_answer) {
        t_stop("%s wants to write %s", what, path);
    }
    return t_write_answer;
}

static lift_ctx *t_ctx(void) {
    return t_c;
}

/* The guest allocator's record: calls, the ud it was given, blocks outside guest memory. */
static uint32_t t_alloc_calls, t_alloc_ud, t_alloc_outside;
/* What the print stand-ins saw. */
static uint32_t t_hook_pieces[16], t_n_hook, t_iob_arg, t_fputs_file[16], t_n_fputs;
static char t_hook_text[256];
static uint32_t t_stock_calls;

static void t_push(uint32_t v) {
    t_c->r[LM_ESP] -= 4u;
    lb_put32(t_c->r[LM_ESP], v);
}

static uint32_t t_run_guest(uint32_t entry, const uint32_t *args);

static int t_guest_call(uint32_t entry, uint32_t nargs, const uint32_t *args) {
    lift_ctx *c = t_c;
    const uint32_t esp = c->r[LM_ESP];
    uint32_t i, saved[4], r;
    t_level level;
    for (i = nargs; i-- > 0u;) {
        t_push(args[i]);
    }
    t_push(T_RET);
    level.outer = t_cur_level;
    memcpy(level.outer_jb, c->jb, sizeof level.outer_jb);
    t_cur_level = &level;
    memset(c->jb, 0x5a, sizeof c->jb); /* the level's own jmp_buf, as run()'s setjmp makes one */
    c->eip = entry;
    /* A guest callee uses the callee-saved registers and puts them back before it returns. */
    saved[0] = c->r[LM_EBX], saved[1] = c->r[LM_EBP], saved[2] = c->r[LM_ESI], saved[3] = c->r[LM_EDI];
    c->r[LM_EBX] = 0xbbbb0000u | (esp & 0xffffu);
    c->r[LM_EBP] = 0xeeee0000u | (esp & 0xffffu);
    c->r[LM_ESI] = 0x55550000u | (esp & 0xffffu);
    c->r[LM_EDI] = 0xdddd0000u | (esp & 0xffffu);
    r = t_run_guest(entry, (const uint32_t *)(uintptr_t)(c->r[LM_ESP] + 4u));
    c->r[LM_EBX] = saved[0], c->r[LM_EBP] = saved[1], c->r[LM_ESI] = saved[2], c->r[LM_EDI] = saved[3];
    c->r[LM_EAX] = r;
    c->r[LM_ESP] = esp;
    memcpy(c->jb, level.outer_jb, sizeof c->jb);
    t_cur_level = level.outer;
    return 0;
}

static const lua_bind_host t_host = {t_guest_call, t_ctx, t_level_get, t_level_set, t_stop, t_leave, t_galloc, t_write_allowed};
static const live_core *t_core;

static uint32_t t_entry(const char *name) {
    uint32_t k;
    for (k = 0u; k < LB_N_ENTRIES; ++k) {
        if (strcmp(LB_ENTRIES[k].name, name) == 0) {
            return LB_ENTRIES[k].entry;
        }
    }
    printf("FAIL: no entry %s\n", name);
    exit(100);
}

/* The guest calls entry with n dword arguments, as a lifted caller does; returns EAX. */
static uint32_t t_ret = T_RET2; /* test_trace sets a return address in the image's Lua for one call */
static uint32_t t_api(const char *name, uint32_t n, ...) {
    lift_ctx *c = t_c;
    const uint32_t entry = t_entry(name), esp = c->r[LM_ESP];
    uint32_t args[16], i;
    va_list ap;
    va_start(ap, n);
    for (i = 0u; i < n; ++i) {
        args[i] = va_arg(ap, uint32_t);
    }
    va_end(ap);
    for (i = n; i-- > 0u;) {
        t_push(args[i]);
    }
    t_push(t_ret);
    c->eip = entry;
    for (i = 0u; i < t_core->n_fns; ++i) {
        if (t_core->fns[i].entry == entry) {
            t_core->fns[i].fn(c);
            break;
        }
    }
    CHECK(c->eip == t_ret && c->r[LM_ESP] == esp - 4u * n, "%s: returned to %08x with ESP %08x (want %08x, %08x)", name,
          c->eip, c->r[LM_ESP], t_ret, esp - 4u * n);
    c->r[LM_ESP] = esp; /* cdecl: the caller removes the arguments */
    return c->r[LM_EAX];
}

#define IDX(i) ((uint32_t)(int32_t)(i))

/* ---- guest functions ------------------------------------------------------------------------------------------- */
static uint32_t t_bit_rows;
static uint32_t t_rand_state = 1u, t_crt_calls, t_sprintf_calls, t_strtod_calls, t_pow_calls, t_number_bad;

/* fld qword ptr [rcx]; ret: the strtod stand-in leaves its double in ST(0), as the image's does. */
#pragma section(".tlx", read, execute)
__declspec(allocate(".tlx")) static const unsigned char t_fld64_code[] = {0xdd, 0x01, 0xc3};

static uint32_t t_run_guest(uint32_t entry, const uint32_t *a) {
    const uint32_t L = a[0];
    if (entry == T_TOKEN(K_ALLOC)) { /* (ud, ptr, osize, nsize), as 0x10102c60 */
        const uint32_t ptr = a[1], osize = a[2], nsize = a[3];
        uint32_t p;
        ++t_alloc_calls;
        t_alloc_ud = a[0];
        if (nsize == 0u) {
            return 0u;
        }
        p = t_galloc(nsize);
        if (ptr != 0u) {
            memcpy((void *)(uintptr_t)p, (const void *)(uintptr_t)ptr, osize < nsize ? osize : nsize);
        }
        t_alloc_outside += !t_in_low(p, nsize);
        return p;
    }
    if (entry == T_TOKEN(K_HOOK)) {
        if (t_n_hook < 16u) {
            t_hook_pieces[t_n_hook++] = a[0];
        }
        strncat(t_hook_text, (const char *)(uintptr_t)a[0], sizeof t_hook_text - strlen(t_hook_text) - 1u);
        return 0u;
    }
    if (entry == T_TOKEN(K_IOB)) {
        t_iob_arg = a[0];
        return 0x00f11e00u; /* a guest FILE* token */
    }
    if (entry == T_TOKEN(K_FPUTS)) {
        if (t_n_fputs < 16u) {
            t_fputs_file[t_n_fputs++] = a[1];
        }
        strncat(t_hook_text, (const char *)(uintptr_t)a[0], sizeof t_hook_text - strlen(t_hook_text) - 1u);
        return 0u;
    }
    if (entry == T_TOKEN(K_RAND)) { /* the image's rand: the LCG of 0x1169ce21 */
        t_rand_state = t_rand_state * 0x343fdu + 0x269ec3u;
        ++t_crt_calls;
        return (t_rand_state >> 16) & 0x7fffu;
    }
    if (entry == T_TOKEN(K_SRAND)) {
        t_rand_state = a[0];
        ++t_crt_calls;
        return 0u;
    }
    if (entry == T_TOKEN(K_CLOCK)) {
        ++t_crt_calls;
        return 1234u;
    }
    if (entry == T_TOKEN(K_TIME)) { /* a 64-bit time_t in EDX:EAX */
        CHECK(a[0] == 0u, "time's argument %08x", a[0]);
        ++t_crt_calls;
        t_c->r[LM_EDX] = 0u;
        return 1700000000u;
    }
    if (entry == T_TOKEN(K_SPRINTF)) { /* (buf, fmt, double): the format is the image's "%.14g", the buffer low */
        double d;
        const uint64_t bits = (uint64_t)a[3] << 32 | a[2];
        memcpy(&d, &bits, sizeof d);
        ++t_sprintf_calls;
        t_number_bad += a[1] != t_number_fmt || !t_in_low(a[0], 32u);
        return (uint32_t)sprintf((char *)(uintptr_t)a[0], (const char *)(uintptr_t)a[1], d);
    }
    if (entry == T_TOKEN(K_STRTOD)) { /* (s, &end): both low; the double in ST(0) */
        char *end = NULL;
        const double d = strtod((const char *)(uintptr_t)a[0], &end);
        ++t_strtod_calls;
        t_number_bad += !t_in_low(a[0], 1u) || !t_in_low(a[1], 4u);
        *(uint32_t *)(uintptr_t)a[1] = (uint32_t)(uintptr_t)end;
        ((void (*)(const double *))(uintptr_t)t_fld64_code)(&d);
        return 0u;
    }
    if (entry == T_TOKEN(K_POW)) { /* x in xmm0, y in xmm1, the result in xmm0 */
        float x, y, r;
        memcpy(&x, t_c->xmm[0], sizeof x);
        memcpy(&y, t_c->xmm[1], sizeof y);
        r = powf(x, y);
        ++t_pow_calls;
        memcpy(t_c->xmm[0], &r, sizeof r);
        return 0u;
    }
    if (entry == T_TOKEN(K_STOCK)) {
        ++t_stock_calls; /* an opener of the eight libraries the release opens itself: never called */
        return 0u;
    }
    if (entry == T_TOKEN(K_BITOPEN)) { /* luaopen_bit as the image's: luaL_register(L, "bit", rows) */
        t_api("luaL_register", 3u, L, t_str("bit"), t_bit_rows);
        return 1u;
    }
    if (entry == T_TOKEN(K_ANSWER)) {
        t_api("lua_pushinteger", 2u, L, 42u);
        return 1u;
    }
    if (entry == T_TOKEN(K_ONE) || entry == T_TOKEN(K_TWO)) {
        t_api("lua_pushinteger", 2u, L, entry == T_TOKEN(K_ONE) ? 1u : 2u);
        return 1u;
    }
    if (entry == T_TOKEN(K_UPV)) { /* returns its two upvalues, then replaces the first with its argument */
        t_api("lua_pushvalue", 2u, L, IDX(lua_upvalueindex(1)));
        t_api("lua_pushvalue", 2u, L, IDX(lua_upvalueindex(2)));
        if (t_api("lua_gettop", 1u, L) == 3u) {
            t_api("lua_pushvalue", 2u, L, 1u);
            t_api("lua_replace", 2u, L, IDX(lua_upvalueindex(1)));
        }
        return 2u;
    }
    if (entry == T_TOKEN(K_ERR)) { /* luaL_error(L, "bad %s", "thing"), with the callee-saved registers in use */
        t_api("luaL_error", 3u, L, t_str("bad %s"), t_str("thing"));
        printf("FAIL: luaL_error returned\n");
        ++t_failed;
        return 0u;
    }
    if (entry == T_TOKEN(K_ARG)) {
        t_api("luaL_argerror", 3u, L, 1u, t_str("msg"));
        return 0u;
    }
    if (entry == T_TOKEN(K_OUTER)) { /* pcall(K_ERR); then raises the message with " again" appended */
        uint32_t r;
        t_api("lua_pushcclosure", 3u, L, T_TOKEN(K_ERR), 0u);
        r = t_api("lua_pcall", 4u, L, 0u, 0u, 0u);
        CHECK(r == LUA_ERRRUN, "nested pcall gave %u", r);
        t_api("lua_pushstring", 2u, L, t_str(" again"));
        t_api("lua_pushfstring", 4u, L, t_str("%s%s"), t_api("lua_tolstring", 3u, L, IDX(-2), 0u),
              t_api("lua_tolstring", 3u, L, IDX(-1), 0u));
        t_api("lua_error", 1u, L);
        return 0u;
    }
    if (entry == T_TOKEN(K_DBG)) { /* lua_getstack(L, 0), lua_getinfo("Slnfu"), lua_getlocal(1): the guest's record */
        const uint32_t ar = t_galloc(LB_AR_SIZE);
        memset((void *)(uintptr_t)ar, 0xcc, LB_AR_SIZE);
        lb_put32(t_low_hi - 8u, ar);
        lb_put32(t_low_hi - 12u, t_api("lua_getstack", 3u, L, 0u, ar));
        lb_put32(t_low_hi - 16u, t_api("lua_getinfo", 3u, L, t_str("Slnfu"), ar));
        lb_put32(t_low_hi - 20u, t_api("lua_getlocal", 3u, L, ar, 1u));
        return 2u; /* the function getinfo pushed ('f') and the local getlocal pushed */
    }
    printf("FAIL: guest_call of an unknown token %08x\n", entry);
    ++t_failed;
    return 0u;
}

/* ---- helpers --------------------------------------------------------------------------------------------------- */
#pragma section(".tlx", read, execute)
__declspec(allocate(".tlx")) static const unsigned char t_fstp_code[] = {0xd9, 0x19, 0xc3}; /* fstp dword [rcx]; ret */
static float t_st0_pop(void) {
    float v = 0.0f;
    ((void (*)(float *))(uintptr_t)t_fstp_code)(&v);
    return v;
}

static uint32_t t_fbits(float f) {
    uint32_t u;
    memcpy(&u, &f, sizeof u);
    return u;
}

static lua_State *t_native_state(void) {
    lua_State *N = luaL_newstate();
    luaL_openlibs(N);
    return N;
}

static int n_upv(lua_State *N) {
    lua_pushvalue(N, lua_upvalueindex(1));
    lua_pushvalue(N, lua_upvalueindex(2));
    if (lua_gettop(N) == 3) {
        lua_pushvalue(N, 1);
        lua_replace(N, lua_upvalueindex(1));
    }
    return 2;
}
static int n_err(lua_State *N) {
    return luaL_error(N, "bad %s", "thing");
}
static int n_arg(lua_State *N) {
    return luaL_argerror(N, 1, "msg");
}
static int n_outer(lua_State *N) {
    lua_pushcfunction(N, n_err);
    lua_pcall(N, 0, 0, 0);
    lua_pushstring(N, " again");
    lua_pushfstring(N, "%s%s", lua_tostring(N, -2), lua_tostring(N, -1));
    return lua_error(N);
}
static lua_Debug n_ar;
static const char *n_local;
static int n_getstack, n_getinfo;
static int n_dbg(lua_State *N) {
    n_getstack = lua_getstack(N, 0, &n_ar);
    n_getinfo = lua_getinfo(N, "Slnfu", &n_ar);
    n_local = lua_getlocal(N, &n_ar, 1);
    return 2;
}
static int n_one(lua_State *N) {
    lua_pushinteger(N, 1);
    return 1;
}
static int n_two(lua_State *N) {
    lua_pushinteger(N, 2);
    return 1;
}

/* lauxlib.h's luaL_dostring is 5.1's, with no results (lua_pcall(L, 0, 0, 0)); the tests want the chunk's. */
static int t_dostring(lua_State *L, const char *s) {
    return luaL_loadstring(L, s) || lua_pcall(L, 0, LUA_MULTRET, 0);
}

static const char *t_gstr(uint32_t p) {
    return (const char *)(uintptr_t)p;
}

/* ---- tests ----------------------------------------------------------------------------------------------------- */
static uint32_t gL; /* the guest's state, made by lua_newstate through the adapter */

static void test_state_alloc(void) {
    uint32_t L;
    L = t_api("lua_newstate", 2u, T_TOKEN(K_ALLOC), 0x1234u);
    CHECK(L != 0u && t_in_low(L, 1u), "lua_newstate gave %08x", L);
    CHECK(t_alloc_calls > 0u && t_alloc_ud == 0x1234u, "the guest allocator: %u calls, ud %08x", t_alloc_calls, t_alloc_ud);
    CHECK(t_alloc_outside == 0u && lb_n_misaligned == 0, "blocks outside guest memory %u, not 8-aligned %lld", t_alloc_outside,
          (long long)lb_n_misaligned);
    gL = L;
}

static void test_openlibs_bit(void) {
    lua_State *L = LB_STATE(gL);
    const char *names[] = {"", "package", "table", "io", "os", "string", "math", "debug"};
    uint32_t k;
    /* The image's lualibs[]: the release's eight, then "bit"; the eight openers are tokens that must not be called. */
    t_lualibs = t_galloc(8u * 10u);
    for (k = 0u; k < 8u; ++k) {
        lb_put32(t_lualibs + 8u * k, t_str(names[k]));
        lb_put32(t_lualibs + 8u * k + 4u, T_TOKEN(K_STOCK));
    }
    lb_put32(t_lualibs + 64u, t_str("bit"));
    lb_put32(t_lualibs + 68u, T_TOKEN(K_BITOPEN));
    lb_put32(t_lualibs + 72u, 0u);
    lb_put32(t_lualibs + 76u, 0u);
    t_bit_rows = t_galloc(16u);
    lb_put32(t_bit_rows, t_str("answer"));
    lb_put32(t_bit_rows + 4u, T_TOKEN(K_ANSWER));
    lb_put32(t_bit_rows + 8u, 0u);
    lb_put32(t_bit_rows + 12u, 0u);
    t_api("luaL_openlibs", 1u, gL);
    CHECK(t_stock_calls == 0u, "the release's openers were called %u times through the guest", t_stock_calls);
    lua_settop(L, 0);
    CHECK(t_dostring(L, "return type(string.format), type(io.open), bit.answer()") == 0 && lua_gettop(L) == 3 &&
              lua_isstring(L, 1) && strcmp(lua_tostring(L, 1), "function") == 0 && lua_isstring(L, 2) &&
              strcmp(lua_tostring(L, 2), "function") == 0 && lua_tointeger(L, 3) == 42,
          "the libraries and bit.answer: %d results, the last %s %s", lua_gettop(L), luaL_typename(L, -1),
          lua_isstring(L, -1) ? lua_tostring(L, -1) : "");
    lua_settop(L, 0);
}

static void test_upvalues_cfunc(void) {
    lua_State *L = LB_STATE(gL), *N = t_native_state();
    const char *chunk = "local a, b = f() local c = f('z') local d, e = f() return a .. b .. c .. d .. e";
    /* guest: f = pushcclosure(K_UPV, 2) over "a", "b" */
    t_api("lua_pushstring", 2u, gL, t_str("a"));
    t_api("lua_pushstring", 2u, gL, t_str("b"));
    t_api("lua_pushcclosure", 3u, gL, T_TOKEN(K_UPV), 2u);
    CHECK(t_api("lua_iscfunction", 2u, gL, IDX(-1)) == 1u, "lua_iscfunction of a guest function");
    CHECK(t_api("lua_tocfunction", 2u, gL, IDX(-1)) == T_TOKEN(K_UPV), "lua_tocfunction: %08x",
          t_api("lua_tocfunction", 2u, gL, IDX(-1)));
    t_api("lua_setfield", 3u, gL, IDX(LUA_GLOBALSINDEX), t_str("f"));
    lua_pushstring(N, "a");
    lua_pushstring(N, "b");
    lua_pushcclosure(N, n_upv, 2);
    lua_setfield(N, LUA_GLOBALSINDEX, "f");
    CHECK(t_dostring(L, chunk) == 0 && t_dostring(N, chunk) == 0 && strcmp(lua_tostring(L, -1), lua_tostring(N, -1)) == 0,
          "upvalues: guest %s, native %s", lua_tostring(L, -1), lua_tostring(N, -1));
    lua_getglobal(L, "print");
    CHECK(t_api("lua_iscfunction", 2u, gL, IDX(-1)) == 1u && t_api("lua_tocfunction", 2u, gL, IDX(-1)) == 0u,
          "lua_tocfunction of a native function");
    lua_getglobal(L, "f");
    CHECK(strcmp(t_gstr(t_api("lua_getupvalue", 3u, gL, IDX(-1), 2u)), "") == 0 && lua_isstring(L, -1) &&
              strcmp(lua_tostring(L, -1), "b") == 0,
          "lua_getupvalue(f, 2) is the guest's second upvalue");
    lua_settop(L, 0);
    lua_close(N);
}

static void test_static_ptr_size(void) {
    lua_State *L = LB_STATE(gL);
    uint32_t p1, p2, len, ud;
    p1 = t_api("lua_typename", 2u, gL, (uint32_t)LUA_TNUMBER);
    p2 = t_api("lua_typename", 2u, gL, (uint32_t)LUA_TNUMBER);
    CHECK(p1 == p2 && t_in_low(p1, 7u) && strcmp(t_gstr(p1), lua_typename(L, LUA_TNUMBER)) == 0,
          "lua_typename: %08x %08x", p1, p2);
    t_api("lua_pushlstring", 3u, gL, t_str("x"), 3u); /* "x", its terminator and the byte after it */
    len = t_galloc(4u);
    lb_put32(len, 0xffffffffu);
    p1 = t_api("lua_tolstring", 3u, gL, IDX(-1), len);
    CHECK(lb_get32(len) == 3u && p1 == lb_low32(lua_tostring(L, -1)) && memcmp(t_gstr(p1), lua_tostring(L, -1), 3u) == 0,
          "lua_tolstring: len %u", lb_get32(len));
    CHECK(t_api("lua_objlen", 2u, gL, IDX(-1)) == 3u, "lua_objlen");
    ud = t_api("lua_newuserdata", 2u, gL, 100u);
    CHECK(t_in_low(ud, 100u) && (ud & 7u) == 0u && ud == lb_low32(lua_touserdata(L, -1)) &&
              t_api("lua_touserdata", 2u, gL, IDX(-1)) == ud && t_api("lua_isuserdata", 2u, gL, IDX(-1)) == 1u &&
              t_api("lua_objlen", 2u, gL, IDX(-1)) == 100u,
          "lua_newuserdata: %08x", ud);
    t_api("lua_pushlightuserdata", 2u, gL, 0x12345678u);
    CHECK(t_api("lua_touserdata", 2u, gL, IDX(-1)) == 0x12345678u, "light userdata");
    CHECK(t_api("luaL_checklstring", 3u, gL, IDX(-3), 0u) == lb_low32(lua_tostring(L, -3)), "luaL_checklstring");
    CHECK(t_api("luaL_optlstring", 4u, gL, 99u, t_str("def"), 0u) != 0u &&
              strcmp(t_gstr(t_api("luaL_optlstring", 4u, gL, 99u, t_str("def"), 0u)), "def") == 0,
          "luaL_optlstring's default");
    p1 = t_api("luaL_gsub", 4u, gL, t_str("a.b.c"), t_str("."), t_str("::"));
    CHECK(strcmp(t_gstr(p1), "a::b::c") == 0 && t_in_low(p1, 8u), "luaL_gsub");
    lua_settop(L, 0);
}

static void test_numbers(void) {
    lua_State *L = LB_STATE(gL);
    float f;
    t_api("lua_pushnumber", 2u, gL, t_fbits(1.25f));
    CHECK(lua_tonumber(L, -1) == 1.25f, "lua_pushnumber: %g", (double)lua_tonumber(L, -1));
    lua_pushnumber(L, 3.75f);
    t_api("lua_tonumber", 2u, gL, IDX(-1));
    f = t_st0_pop();
    CHECK(f == 3.75f, "lua_tonumber: %g in ST(0)", (double)f);
    lua_pushnumber(L, -7.9f);
    CHECK(t_api("lua_tointeger", 2u, gL, IDX(-1)) == (uint32_t)lua_tointeger(L, -1) &&
              t_api("lua_tointeger", 2u, gL, IDX(-1)) == (uint32_t)-7,
          "lua_tointeger(-7.9)");
    lua_pushnumber(L, 3e9f);
    CHECK(t_api("lua_tointeger", 2u, gL, IDX(-1)) == 0x80000000u, "lua_tointeger(3e9) is cvttss2si's 0x80000000");
    t_api("lua_pushinteger", 2u, gL, (uint32_t)-5);
    CHECK(lua_tointeger(L, -1) == -5 && t_api("luaL_checkinteger", 2u, gL, IDX(-1)) == (uint32_t)-5, "lua_pushinteger");
    CHECK(t_api("lua_isnumber", 2u, gL, IDX(-1)) == 1u && t_api("lua_isstring", 2u, gL, IDX(-1)) == 1u, "lua_isnumber");
    lua_settop(L, 0);
}

static void test_varargs(void) {
    lua_State *L = LB_STATE(gL);
    const double d = 2.5;
    uint32_t dw[2], s, p;
    memcpy(dw, &d, sizeof dw);
    s = t_str("str");
    p = t_api("lua_pushfstring", 9u, gL, t_str("%s|%d|%c|%f|%%|%p|%q"), s, (uint32_t)-12, (uint32_t)'Z', dw[0], dw[1], 0x00abcdefu,
              0u);
    lua_pushfstring(L, "%s|%d|%c|%f|%%|%p|%q", "str", -12, 'Z', d, (void *)(uintptr_t)0x00abcdefu);
    CHECK(strcmp(t_gstr(p), lua_tostring(L, -1)) == 0 && p == lb_low32(lua_tostring(L, -2)), "lua_pushfstring: guest '%s', native '%s'",
          t_gstr(p), lua_tostring(L, -1));
    lua_settop(L, 0);
}

static uint32_t t_regs_snapshot(uint32_t out[LM_GPR_COUNT]) {
    memcpy(out, t_c->r, sizeof t_c->r[0] * LM_GPR_COUNT);
    return t_c->eip;
}

static void test_errors(void) {
    lua_State *L = LB_STATE(gL), *N = t_native_state();
    uint32_t before[LM_GPR_COUNT], r, L1;
    void *level = t_cur_level;
    const LONG64 unwinds = lb_n_unwinds;
    /* a guest function's luaL_error under the guest's lua_pcall */
    t_c->r[LM_EBX] = 0x11111111u, t_c->r[LM_ESI] = 0x22222222u, t_c->r[LM_EDI] = 0x33333333u, t_c->r[LM_EBP] = 0x44444444u;
    t_regs_snapshot(before);
    t_api("lua_pushcclosure", 3u, gL, T_TOKEN(K_ERR), 0u);
    r = t_api("lua_pcall", 4u, gL, 0u, 0u, 0u);
    lua_pushcfunction(N, n_err);
    lua_pcall(N, 0, 0, 0);
    CHECK(r == LUA_ERRRUN && strcmp(lua_tostring(L, -1), lua_tostring(N, -1)) == 0, "luaL_error: %u '%s', native '%s'", r,
          lua_tostring(L, -1), lua_tostring(N, -1));
    CHECK(t_c->r[LM_EBX] == before[LM_EBX] && t_c->r[LM_ESI] == before[LM_ESI] && t_c->r[LM_EDI] == before[LM_EDI] &&
              t_c->r[LM_EBP] == before[LM_EBP] && t_c->r[LM_ESP] == before[LM_ESP],
          "the guest registers after the error: ebx %08x esi %08x edi %08x ebp %08x esp %08x", t_c->r[LM_EBX], t_c->r[LM_ESI],
          t_c->r[LM_EDI], t_c->r[LM_EBP], t_c->r[LM_ESP]);
    CHECK(t_cur_level == level && lb_top == NULL && lb_n_unwinds == unwinds + 1, "the dispatch level and the boundaries");
    lua_settop(L, 0);
    lua_settop(N, 0);
    /* an error that crosses two guest functions and a nested pcall */
    t_api("lua_pushcclosure", 3u, gL, T_TOKEN(K_OUTER), 0u);
    r = t_api("lua_pcall", 4u, gL, 0u, 0u, 0u);
    lua_pushcfunction(N, n_outer);
    lua_pcall(N, 0, 0, 0);
    CHECK(r == LUA_ERRRUN && strcmp(lua_tostring(L, -1), lua_tostring(N, -1)) == 0 && t_cur_level == level && lb_top == NULL,
          "nested: '%s', native '%s'", lua_tostring(L, -1), lua_tostring(N, -1));
    lua_settop(L, 0);
    lua_settop(N, 0);
    /* luaL_argerror */
    t_api("lua_pushcclosure", 3u, gL, T_TOKEN(K_ARG), 0u);
    r = t_api("lua_pcall", 4u, gL, 0u, 0u, 0u);
    lua_pushcfunction(N, n_arg);
    lua_pcall(N, 0, 0, 0);
    CHECK(r == LUA_ERRRUN && strcmp(lua_tostring(L, -1), lua_tostring(N, -1)) == 0, "luaL_argerror: '%s', native '%s'",
          lua_tostring(L, -1), lua_tostring(N, -1));
    lua_settop(L, 0);
    lua_settop(N, 0);
    /* a coroutine whose guest function errors, run by lua_resume */
    L1 = t_api("lua_newthread", 1u, gL);
    CHECK(t_in_low(L1, 1u), "lua_newthread: %08x", L1);
    t_api("lua_pushcclosure", 3u, L1, T_TOKEN(K_ERR), 0u);
    r = t_api("lua_resume", 2u, L1, 0u);
    {
        lua_State *N1 = lua_newthread(N);
        lua_pushcfunction(N1, n_err);
        CHECK(r == (uint32_t)lua_resume(N1, 0) && strcmp(lua_tostring(LB_STATE(L1), -1), lua_tostring(N1, -1)) == 0 &&
                  t_cur_level == level && lb_top == NULL,
              "lua_resume: %u '%s'", r, lua_tostring(LB_STATE(L1), -1));
    }
    lua_settop(L, 0);
    lua_close(N);
}

static void test_debug(void) {
    lua_State *L = LB_STATE(gL), *N = t_native_state();
    uint32_t ar;
    t_api("lua_pushstring", 2u, gL, t_str("u1"));
    t_api("lua_pushstring", 2u, gL, t_str("u2"));
    t_api("lua_pushcclosure", 3u, gL, T_TOKEN(K_DBG), 2u);
    t_api("lua_setfield", 3u, gL, IDX(LUA_GLOBALSINDEX), t_str("dbg"));
    lua_pushstring(N, "u1");
    lua_pushstring(N, "u2");
    lua_pushcclosure(N, n_dbg, 2);
    lua_setfield(N, LUA_GLOBALSINDEX, "dbg");
    CHECK(t_dostring(L, "dbg('arg')") == 0 && t_dostring(N, "dbg('arg')") == 0, "dbg ran");
    ar = lb_get32(t_low_hi - 8u);
    CHECK(lb_get32(t_low_hi - 12u) == (uint32_t)n_getstack && lb_get32(t_low_hi - 16u) == (uint32_t)n_getinfo,
          "lua_getstack %u, lua_getinfo %u", lb_get32(t_low_hi - 12u), lb_get32(t_low_hi - 16u));
    CHECK(strcmp(t_gstr(lb_get32(ar + LB_AR_WHAT)), n_ar.what) == 0 && strcmp(t_gstr(lb_get32(ar + LB_AR_SOURCE)), n_ar.source) == 0 &&
              strcmp(t_gstr(lb_get32(ar + LB_AR_NAMEWHAT)), n_ar.namewhat) == 0 &&
              strcmp(t_gstr(lb_get32(ar + LB_AR_NAME)), n_ar.name) == 0 &&
              strcmp(t_gstr(ar + LB_AR_SHORT_SRC), n_ar.short_src) == 0,
          "lua_getinfo's strings: what %s source %s namewhat %s name %s short_src %s", t_gstr(lb_get32(ar + LB_AR_WHAT)),
          t_gstr(lb_get32(ar + LB_AR_SOURCE)), t_gstr(lb_get32(ar + LB_AR_NAMEWHAT)), t_gstr(lb_get32(ar + LB_AR_NAME)),
          t_gstr(ar + LB_AR_SHORT_SRC));
    CHECK(lb_get32(ar + LB_AR_WHAT) != lb_low32(n_ar.what) && t_in_low(lb_get32(ar + LB_AR_WHAT), 2u),
          "lua_getinfo's what is a copy below 4 GiB of the native static string");
    CHECK((int)lb_get32(ar + LB_AR_NUPS) == n_ar.nups && n_ar.nups == 2 &&
              (int)lb_get32(ar + LB_AR_CURRENTLINE) == n_ar.currentline &&
              (int)lb_get32(ar + LB_AR_LINEDEFINED) == n_ar.linedefined &&
              (int)lb_get32(ar + LB_AR_LASTLINEDEFINED) == n_ar.lastlinedefined,
          "lua_getinfo's numbers: nups %d (native %d), currentline %d", (int)lb_get32(ar + LB_AR_NUPS), n_ar.nups,
          (int)lb_get32(ar + LB_AR_CURRENTLINE));
    CHECK(lb_get32(t_low_hi - 20u) != 0u && strcmp(t_gstr(lb_get32(t_low_hi - 20u)), n_local) == 0,
          "lua_getlocal: '%s', native '%s'", t_gstr(lb_get32(t_low_hi - 20u)), n_local);
    lua_settop(L, 0);
    lua_close(N);
}

static void test_register(void) {
    lua_State *L = LB_STATE(gL), *N = t_native_state();
    static const luaL_Reg nrows[] = {{"one", n_one}, {"two", n_two}, {NULL, NULL}};
    const uint32_t rows = t_galloc(24u);
    char gorder[64] = "", norder[64] = "";
    lb_put32(rows, t_str("one"));
    lb_put32(rows + 4u, T_TOKEN(K_ONE));
    lb_put32(rows + 8u, t_str("two"));
    lb_put32(rows + 12u, T_TOKEN(K_TWO));
    lb_put32(rows + 16u, 0u);
    lb_put32(rows + 20u, 0u);
    t_api("luaL_register", 3u, gL, t_str("mylib"), rows);
    luaL_register(N, "mylib", nrows);
    CHECK(lua_gettop(L) == 1 && lua_istable(L, 1), "luaL_register leaves the table");
    lua_pushnil(L);
    while (t_api("lua_next", 2u, gL, 1u) != 0u) {
        strcat(gorder, lua_tostring(L, -2));
        lua_pop(L, 1);
    }
    lua_pushnil(N);
    while (lua_next(N, 1) != 0) {
        strcat(norder, lua_tostring(N, -2));
        lua_pop(N, 1);
    }
    CHECK(strcmp(gorder, norder) == 0, "the table's order: guest %s, native %s", gorder, norder);
    CHECK(t_dostring(L, "return mylib.one() + 10 * mylib.two()") == 0 && lua_tointeger(L, -1) == 21, "mylib's functions: %s",
          lua_tostring(L, -1));
    lua_settop(L, 0);
    lua_close(N);
}

static void test_print(void) {
    lua_State *L = LB_STATE(gL);
    t_print_hook_addr = t_galloc(4u);
    t_tab = t_str("\t");
    t_newline = t_str("\n");
    lb_put32(t_print_hook_addr, T_TOKEN(K_HOOK));
    t_n_hook = 0u;
    t_hook_text[0] = '\0';
    CHECK(t_dostring(L, "print('a', 1)") == 0, "print ran");
    CHECK(t_n_hook == 4u && strcmp(t_gstr(t_hook_pieces[0]), "a") == 0 && t_hook_pieces[1] == t_tab &&
              strcmp(t_gstr(t_hook_pieces[2]), "1") == 0 && t_hook_pieces[3] == t_newline,
          "print's hook: %u pieces '%s'", t_n_hook, t_hook_text);
    lb_put32(t_print_hook_addr, 0u);
    t_hook_text[0] = '\0';
    t_n_fputs = 0u;
    CHECK(t_dostring(L, "print('b', 'c')") == 0, "print ran");
    CHECK(t_iob_arg == 1u && t_n_fputs == 4u && t_fputs_file[0] == 0x00f11e00u && strcmp(t_hook_text, "b\tc\n") == 0,
          "print without a hook: __acrt_iob_func(%u), %u fputs, '%s'", t_iob_arg, t_n_fputs, t_hook_text);
    lua_settop(L, 0);
}

/* math.random, math.randomseed, os.clock and os.time call the image's C runtime (the guest's rand state). */
static void test_crt(void) {
    lua_State *L = LB_STATE(gL);
    uint32_t s = 7u, r1, r2;
    float f1;
    int i2;
    lua_settop(L, 0);
    CHECK(t_dostring(L, "math.randomseed(7) return math.random(), math.random(1, 100), os.clock(), os.time()") == 0 &&
              lua_gettop(L) == 4,
          "math and os ran: %s", lua_tostring(L, -1));
    s = s * 0x343fdu + 0x269ec3u, r1 = (s >> 16) & 0x7fffu;
    s = s * 0x343fdu + 0x269ec3u, r2 = (s >> 16) & 0x7fffu;
    f1 = (float)(r1 % 32767u) / 32767.0f;                                /* lmathlib.c's math_random */
    i2 = (int)floorf(((float)(r2 % 32767u) / 32767.0f) * 100.0f) + 1;
    CHECK(t_crt_calls == 5u && lua_tonumber(L, 1) == f1 && lua_tointeger(L, 2) == i2 && lua_tonumber(L, 3) == 1.234f &&
              lua_tonumber(L, 4) == 1700000000.0f,
          "the image's CRT: %u calls, random %g (want %g), %d (want %d), clock %g, time %g", t_crt_calls,
          (double)lua_tonumber(L, 1), (double)f1, (int)lua_tointeger(L, 2), i2, (double)lua_tonumber(L, 3),
          (double)lua_tonumber(L, 4));
    lua_settop(L, 0);
}

/* Numbers and text through the image's sprintf and strtod (stand-ins here): tostring, concatenation, tonumber, the
 * lexer's numerals, a string's arithmetic coercion; the results as the release's own conversions give them. */
static void test_numbers_crt(void) {
    lua_State *L = LB_STATE(gL);
    const uint32_t s0 = t_sprintf_calls, d0 = t_strtod_calls;
    lua_settop(L, 0);
    CHECK(t_dostring(L, "return tostring(0.1), 1.5 .. '', tonumber('  2.25  '), '3' + 4, tonumber('0x10'), "
                        "tonumber('1e'), 4.76837158203125e-07") == 0 && lua_gettop(L) == 7,
          "numbers and text ran: %s", lua_tostring(L, -1));
    CHECK(strcmp(lua_tostring(L, 1), "0.10000000149012") == 0 && strcmp(lua_tostring(L, 2), "1.5") == 0,
          "number to text: '%s', '%s'", lua_tostring(L, 1), lua_tostring(L, 2));
    CHECK(lua_tonumber(L, 3) == 2.25f && lua_tonumber(L, 4) == 7.0f && lua_tonumber(L, 5) == 16.0f && lua_isnil(L, 6) &&
              lua_tonumber(L, 7) == 4.76837158203125e-07f,
          "text to number: %g %g %g %s %g", (double)lua_tonumber(L, 3), (double)lua_tonumber(L, 4),
          (double)lua_tonumber(L, 5), lua_typename(L, lua_type(L, 6)), (double)lua_tonumber(L, 7));
    lua_settop(L, 0);
    CHECK(t_dostring(L, "local b = 3 return 2 ^ b, math.pow(9, 0.5)") == 0 && lua_gettop(L) == 2 &&
              lua_tonumber(L, 1) == 8.0f && lua_tonumber(L, 2) == 3.0f && t_pow_calls == 2u,
          "powers through the image's powf: %g %g, %u calls", (double)lua_tonumber(L, 1), (double)lua_tonumber(L, 2),
          t_pow_calls);
    CHECK(t_sprintf_calls - s0 >= 2u && t_strtod_calls - d0 >= 4u && t_number_bad == 0u,
          "through the image's functions: %u sprintf, %u strtod, %u with a wrong argument", t_sprintf_calls - s0,
          t_strtod_calls - d0, t_number_bad);
    lua_settop(L, 0);
}

static void test_files(void) {
    lua_State *L = LB_STATE(gL);
    t_write_answer = 0;
    t_stopped[0] = '\0';
    lua_settop(L, 0);
    CHECK(t_dostring(L, "return io.open('test_lua_bind_out.txt', 'w')") == 0 && lua_isnil(L, 1) &&
              strstr(t_write_asked, "test_lua_bind_out.txt") != NULL && GetFileAttributesA("test_lua_bind_out.txt") == INVALID_FILE_ATTRIBUTES,
          "io.open for writing outside the rule: %s", t_write_asked);
    CHECK(strstr(t_stopped, "wants to write") != NULL, "the run would stop: %s", t_stopped);
    t_stopped[0] = '\0';
    CHECK(t_dostring(L, "return os.execute('echo hi')") == 0 && strstr(t_stopped, "os.execute") != NULL,
          "os.execute stops the run: %s", t_stopped);
    lua_settop(L, 0);
    t_stopped[0] = '\0';
}

/* The entries no tag marks: a sequence through the adapters on the guest's state and through the API on a native one,
 * then each state's stack and tables compared as text. */
static void test_plain(void) {
    lua_State *L = LB_STATE(gL), *N = t_native_state();
    char gs[512], ns[512];
    const char *chunk = "return function(t) local k = {} for i, v in ipairs(t) do k[#k + 1] = tostring(v) end return table.concat(k, ',') end";
    uint32_t r1, r2, ref;
    int k;
    lua_State *S[2] = {L, N};
    char *out[2] = {gs, ns};
    for (k = 0; k < 2; ++k) {
        lua_State *X = S[k];
        const int g = k == 0;
        if (g) {
            t_api("lua_createtable", 3u, gL, 4u, 0u);
            t_api("lua_pushinteger", 2u, gL, 7u);
            t_api("lua_rawseti", 3u, gL, IDX(-2), 1u);
            t_api("lua_pushstring", 2u, gL, t_str("two"));
            t_api("lua_rawseti", 3u, gL, IDX(-2), 2u);
            t_api("lua_pushboolean", 2u, gL, 1u);
            t_api("lua_rawseti", 3u, gL, IDX(-2), 3u);
            t_api("lua_pushstring", 2u, gL, t_str("k"));
            t_api("lua_pushstring", 2u, gL, t_str("v"));
            t_api("lua_settable", 2u, gL, IDX(-3));
            t_api("lua_pushvalue", 2u, gL, IDX(-1));
            t_api("lua_insert", 2u, gL, 1u);
            t_api("lua_remove", 2u, gL, 1u);
            t_api("lua_pushnil", 1u, gL);
            t_api("lua_replace", 2u, gL, IDX(-1));
            t_api("lua_settop", 2u, gL, 1u);
            t_api("lua_getfield", 3u, gL, 1u, t_str("k"));
            t_api("lua_pushstring", 2u, gL, t_str("k"));
            t_api("lua_gettable", 2u, gL, 1u);
            t_api("lua_pushstring", 2u, gL, t_str("k"));
            t_api("lua_rawget", 2u, gL, 1u);
            t_api("lua_rawgeti", 3u, gL, 1u, 2u);
            r1 = t_api("lua_rawequal", 3u, gL, IDX(-2), IDX(-3));
            r2 = t_api("lua_toboolean", 2u, gL, IDX(-1));
            t_api("lua_pushinteger", 2u, gL, r1 * 10u + r2);
            t_api("lua_checkstack", 2u, gL, 100u);
            t_api("luaL_newmetatable", 2u, gL, t_str("mt"));
            t_api("lua_pushstring", 2u, gL, t_str("meta"));
            t_api("lua_setfield", 3u, gL, IDX(-2), t_str("__name"));
            t_api("lua_setmetatable", 2u, gL, 1u);
            t_api("luaL_getmetafield", 3u, gL, 1u, t_str("__name"));
            t_api("lua_getmetatable", 2u, gL, 1u);
            t_api("lua_remove", 2u, gL, IDX(-1));
            t_api("lua_pushvalue", 2u, gL, 1u);
            ref = t_api("luaL_ref", 2u, gL, IDX(LUA_REGISTRYINDEX));
            t_api("lua_rawgeti", 3u, gL, IDX(LUA_REGISTRYINDEX), ref);
            t_api("luaL_unref", 3u, gL, IDX(LUA_REGISTRYINDEX), ref);
            t_api("lua_type", 2u, gL, IDX(-1));
            t_api("luaL_loadbuffer", 4u, gL, t_str(chunk), (uint32_t)strlen(chunk), t_str("=chunk"));
            t_api("lua_call", 3u, gL, 0u, 1u);
            t_api("lua_pushvalue", 2u, gL, 1u);
            t_api("lua_call", 3u, gL, 1u, 1u);
            t_api("lua_newthread", 1u, gL);
            t_api("lua_pushvalue", 2u, gL, IDX(LUA_GLOBALSINDEX));
            t_api("lua_setfenv", 2u, gL, IDX(-2));
            t_api("lua_settop", 2u, gL, IDX(-2));
        } else {
            lua_createtable(X, 4, 0);
            lua_pushinteger(X, 7);
            lua_rawseti(X, -2, 1);
            lua_pushstring(X, "two");
            lua_rawseti(X, -2, 2);
            lua_pushboolean(X, 1);
            lua_rawseti(X, -2, 3);
            lua_pushstring(X, "k");
            lua_pushstring(X, "v");
            lua_settable(X, -3);
            lua_pushvalue(X, -1);
            lua_insert(X, 1);
            lua_remove(X, 1);
            lua_pushnil(X);
            lua_replace(X, -1);
            lua_settop(X, 1);
            lua_getfield(X, 1, "k");
            lua_pushstring(X, "k");
            lua_gettable(X, 1);
            lua_pushstring(X, "k");
            lua_rawget(X, 1);
            lua_rawgeti(X, 1, 2);
            r1 = (uint32_t)lua_rawequal(X, -2, -3);
            r2 = (uint32_t)lua_toboolean(X, -1);
            lua_pushinteger(X, (lua_Integer)(r1 * 10u + r2));
            lua_checkstack(X, 100);
            luaL_newmetatable(X, "mt");
            lua_pushstring(X, "meta");
            lua_setfield(X, -2, "__name");
            lua_setmetatable(X, 1);
            luaL_getmetafield(X, 1, "__name");
            lua_getmetatable(X, 1);
            lua_remove(X, -1);
            lua_pushvalue(X, 1);
            ref = (uint32_t)luaL_ref(X, LUA_REGISTRYINDEX);
            lua_rawgeti(X, LUA_REGISTRYINDEX, (int)ref);
            luaL_unref(X, LUA_REGISTRYINDEX, (int)ref);
            luaL_loadbuffer(X, chunk, strlen(chunk), "=chunk");
            lua_call(X, 0, 1);
            lua_pushvalue(X, 1);
            lua_call(X, 1, 1);
            lua_newthread(X);
            lua_pushvalue(X, LUA_GLOBALSINDEX);
            lua_setfenv(X, -2);
            lua_settop(X, -2);
        }
        {
            int i, n = lua_gettop(X);
            char *o = out[k];
            o[0] = '\0';
            for (i = 1; i <= n; ++i) {
                const char *s = lua_type(X, i) == LUA_TTABLE ? "table" : lua_tostring(X, i);
                snprintf(o + strlen(o), 512u - strlen(o), "%s%s:%s", i > 1 ? " " : "", lua_typename(X, lua_type(X, i)),
                         s != NULL ? s : "-");
            }
        }
    }
    CHECK(strcmp(gs, ns) == 0, "the untagged entries: guest '%s', native '%s'", gs, ns);
    lua_settop(L, 0);
    lua_close(N);
}

/* --lua-trace: the calls through the traced table, written by kind, at most max_calls. */
static void test_trace(void) {
    static const char *const want[] = {
        "t1 lua_pushlstring @0effff10 L1 \"ab\\\"\" 3",
        "t1 lua_getfield @0effff10 L1 -10002 \"print\"",
        "t1 lua_pushnumber @0effff10 L1 f3fc00000",
        "# --lua-trace: 3 calls written, the most it writes",
    };
    const char *path = "test_lua_bind_trace.txt";
    const live_core *traced = lua_bind_trace(t_core, path, 3u);
    char line[512];
    FILE *f;
    uint32_t n = 0u;
    CHECK(traced != NULL, "lua_bind_trace");
    if (traced == NULL) {
        return;
    }
    t_core = traced;
    t_api("lua_pushlstring", 3u, gL, t_str("ab\"c"), 3u);
    t_ret = 0x10f45000u; /* in lauxlib's run (section 2): a Lua-internal call, not written */
    t_api("lua_gettop", 1u, gL);
    t_ret = 0x116d703bu; /* the last byte of the libraries' block */
    t_api("lua_gettop", 1u, gL);
    t_ret = T_RET2;
    t_api("lua_getfield", 3u, gL, IDX(LUA_GLOBALSINDEX), t_str("print"));
    t_api("lua_pushnumber", 2u, gL, t_fbits(1.5f));
    t_api("lua_settop", 2u, gL, 0u); /* the fourth: not written */
    lua_bind_trace_end(stdout);
    f = fopen(path, "r");
    CHECK(f != NULL, "the trace file");
    while (f != NULL && fgets(line, sizeof line, f) != NULL) {
        line[strcspn(line, "\n")] = '\0';
        CHECK(n < 4u && strcmp(line, want[n]) == 0, "trace line %u: '%s', want '%s'", n, line, n < 4u ? want[n] : "none");
        ++n;
    }
    CHECK(n == 4u, "trace lines: %u", n);
    if (f != NULL) {
        fclose(f);
    }
}

static void test_close(void) {
    const uint32_t calls = t_alloc_calls;
    t_api("lua_close", 1u, gL);
    CHECK(t_alloc_calls > calls, "lua_close frees through the guest's allocator");
}

/* A crash prints its code, its address and the stack's return addresses as offsets in this executable, for a reading
 * against the .pdb (scripts/lift/check_lua_bind.py prints the functions they fall in). */
static LONG WINAPI t_crash(EXCEPTION_POINTERS *ep) {
    void *frames[48];
    const USHORT n = RtlCaptureStackBackTrace(0, 48, frames, NULL);
    const uintptr_t base = (uintptr_t)GetModuleHandleA(NULL);
    USHORT i;
    if (ep->ExceptionRecord->ExceptionCode < 0xc0000000u) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    printf("CRASH %08lx at +%llx (reading %llx)\n", ep->ExceptionRecord->ExceptionCode,
           (unsigned long long)((uintptr_t)ep->ExceptionRecord->ExceptionAddress - base),
           (unsigned long long)(ep->ExceptionRecord->NumberParameters > 1 ? ep->ExceptionRecord->ExceptionInformation[1] : 0u));
    for (i = 0; i < n; ++i) {
        printf("CRASH frame +%llx\n", (unsigned long long)((uintptr_t)frames[i] - base));
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

int main(void) {
    static const uint32_t bases[] = {0x20000000u, 0x30000000u, 0x40000000u, 0x50000000u};
    live_core core;
    lift_fn_entry *fns;
    uint32_t k;
    void *p = NULL;
    setvbuf(stdout, NULL, _IONBF, 0); /* a crash keeps what was printed */
    AddVectoredExceptionHandler(1, t_crash);
    for (k = 0u; k < sizeof bases / sizeof bases[0] && p == NULL; ++k) {
        p = VirtualAlloc((void *)(uintptr_t)bases[k], LOW_SIZE, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    }
    if (p == NULL) {
        printf("FAIL: no guest memory below 4 GiB\n");
        return 100;
    }
    t_low_lo = t_low_next = lb_low32(p);
    t_low_hi = t_low_lo + LOW_SIZE;
    t_stack_top = t_low_hi - 64u;
    t_number_fmt = t_str("%.14g"); /* the image's LUA_NUMBER_FMT, 0x11846f30 */
    t_c = (lift_ctx *)_aligned_malloc(sizeof *t_c, 64u);
    memset(t_c, 0, sizeof *t_c);
    t_c->r[LM_ESP] = t_stack_top - 0x1000u;
    /* The bound table: a row of a lifted stand-in for every entry, as lifted.dll's, then the copy lua_bind makes. */
    fns = (lift_fn_entry *)calloc(LB_N_ENTRIES, sizeof *fns);
    for (k = 0u; k < LB_N_ENTRIES; ++k) {
        fns[k].entry = LB_ENTRIES[k].entry;
        fns[k].fn = NULL;
        fns[k].n_insn = 1u;
    }
    memset(&core, 0, sizeof core);
    core.fns = fns;
    core.n_fns = LB_N_ENTRIES;
    t_core = lua_bind_core(&core, &t_host);
    if (t_core == NULL) {
        printf("FAIL: lua_bind_core\n");
        return 100;
    }
    for (k = 0u; k < t_core->n_fns; ++k) {
        CHECK(t_core->fns[k].fn == LB_ENTRIES[k].fn && core.fns[k].fn == NULL, "row %u", k);
    }
    printf("test_state_alloc\n");
    test_state_alloc();
    printf("test_openlibs_bit\n");
    test_openlibs_bit();
    printf("test_upvalues_cfunc\n");
    test_upvalues_cfunc();
    printf("test_static_ptr_size\n");
    test_static_ptr_size();
    printf("test_numbers\n");
    test_numbers();
    printf("test_varargs\n");
    test_varargs();
    printf("test_errors\n");
    test_errors();
    printf("test_debug\n");
    test_debug();
    printf("test_register\n");
    test_register();
    printf("test_print\n");
    test_print();
    printf("test_files\n");
    printf("test_crt\n");
    test_crt();
    printf("test_numbers_crt\n");
    test_numbers_crt();
    test_files();
    printf("test_plain\n");
    test_plain();
    printf("test_trace\n");
    test_trace();
    printf("test_close\n");
    test_close();
    CHECK(t_stopped[0] == '\0', "a stop: %s", t_stopped);
    printf("%d checks, %d failed; %u entries bound\n", t_checks, t_failed, LB_N_ENTRIES);
    lua_bind_report(stdout);
    return t_failed;
}
