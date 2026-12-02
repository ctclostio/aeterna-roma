/*
 * test_lua_native.c - the native x64 Lua 5.1 build (scripts/lift/build_lua.py) has the image's configuration.
 *
 * Each expectation is a fact of the image (docs/lua_binding_audit.md sections 2 and 5) or of the C float type the image
 * uses for lua_Number, computed here with the same C operations; none is a value copied from a run.
 * Linked with luaimg_host.c (the host's C runtime for the luaimg.h hooks). Exit 0 when every check holds.
 */
#include <stdio.h>
#include <string.h>

#include "lua.h"
#include "lauxlib.h"
#include "lualib.h"
#include "lstate.h" /* G(L)->strt.size: MINSTRTABSIZE */

extern const char lua_ident[]; /* lapi.c; no header declares it */

static int g_failed, g_checks;

static void check(int ok, const char *what) {
    ++g_checks;
    if (!ok) {
        ++g_failed;
        printf("FAIL: %s\n", what);
    }
}

static int collect(lua_State *L, const void *p, size_t sz, void *ud) {
    unsigned char *head = (unsigned char *)ud;
    size_t have = head[64];
    (void)L;
    while (sz > 0u && have < 12u) {
        head[have++] = *(const unsigned char *)p;
        p = (const unsigned char *)p + 1;
        --sz;
    }
    head[64] = (unsigned char)have;
    return 0;
}

/* Runs chunk in L; its results stay on the stack. 0 on success. */
static int run(lua_State *L, const char *chunk) {
    if (luaL_loadbuffer(L, chunk, strlen(chunk), "=test") != 0 || lua_pcall(L, 0, LUA_MULTRET, 0) != 0) {
        printf("chunk failed: %s\n", lua_tostring(L, -1));
        return 1;
    }
    return 0;
}

int main(void) {
    lua_State *L = luaL_newstate();
    lua_Debug ar;
    unsigned char head[65] = {0};
    char buf[64];
    float third = 1.0f / 3.0f;

    check(L != NULL, "luaL_newstate");
    luaL_openlibs(L);

    /* the release: lua_ident is the image's string at 0x11846a78, byte for byte */
    check(strcmp(lua_ident, "$Lua: Lua 5.1 Copyright (C) 1994-2006 Lua.org, PUC-Rio $\n"
                            "$Authors: R. Ierusalimschy, L. H. de Figueiredo & W. Celes $\n"
                            "$URL: www.lua.org $\n") == 0,
          "lua_ident is the image's (0x11846a78)");

    /* the types and limits of section 5 */
    check(sizeof(lua_Number) == 4u && (lua_Number)0.1 == 0.1f, "lua_Number is float");
    check(sizeof(lua_Integer) == 4u, "lua_Integer is a 32-bit int");
    check(sizeof ar.short_src == 255u, "LUA_IDSIZE is 255");
    check(G(L)->strt.size == 0x800, "the string table starts at 0x800 (MINSTRTABSIZE)");
    lua_settop(L, 0);
    check(lua_checkstack(L, 0x800) == 1 && lua_checkstack(L, 0x801) == 0, "LUAI_MAXCSTACK is 0x800");

    /* luaU_header: the image's (0x10f52950) is 1b 4c 75 61 51 00 01 04 04 04 04 00; here size_t is 8 bytes */
    check(luaL_loadbuffer(L, "return 1", 8u, "=dump") == 0 && lua_dump(L, collect, head) == 0 && head[64] == 12u,
          "lua_dump writes a header");
    check(memcmp(head, "\x1bLuaQ\x00\x01\x04", 8u) == 0 && head[9] == 4u && head[10] == 4u && head[11] == 0u,
          "the header's int, Instruction and lua_Number sizes and its float flag are the image's");
    check(head[8] == sizeof(size_t), "the header's size_t is this build's (8; the image's 4)");
    lua_settop(L, 0);

    /* float arithmetic and its conversions */
    check(run(L, "return 1/3, 16777217, 7 % 3, -7 % 3, 2.9, -2.9, 3e9") == 0 && lua_gettop(L) == 7, "numbers chunk");
    check(lua_tonumber(L, 1) == third, "1/3 is the float quotient");
    sprintf(buf, "%.14g", (double)third);
    check(strcmp(lua_tostring(L, 1), buf) == 0, "a number prints with %.14g of its float value");
    check(lua_tonumber(L, 2) == 16777216.0f && strcmp(lua_tostring(L, 2), "16777216") == 0, "16777217 parses to the float 16777216");
    check(lua_tonumber(L, 3) == 1.0f && lua_tonumber(L, 4) == 2.0f, "% floors");
    check(lua_tointeger(L, 5) == 2 && lua_tointeger(L, 6) == -2, "lua_tointeger truncates (cvttss2si at 0x10f44d5e)");
    check(lua_tointeger(L, 7) == (lua_Integer)(int)0x80000000u, "lua_tointeger of 3e9 is cvttss2si's indefinite integer");
    lua_settop(L, 0);

    /* errors go through the LUAI_THROW hook */
    check(run(L, "return pcall(error, 'x')") == 0 && lua_toboolean(L, 1) == 0 && strcmp(lua_tostring(L, 2), "x") == 0,
          "pcall catches an error");
    lua_settop(L, 0);
    check(luaL_loadbuffer(L, "error('y', 0)", 13u, "=err") == 0 && lua_pcall(L, 0, 0, 0) == LUA_ERRRUN
              && strcmp(lua_tostring(L, -1), "y") == 0,
          "lua_pcall returns LUA_ERRRUN with the message");
    lua_settop(L, 0);

    /* 5.1's own messages: str_format's (the image's 0x11922af8) */
    check(run(L, "return pcall(string.format, '%y', 1)") == 0 && lua_toboolean(L, 1) == 0
              && strstr(lua_tostring(L, 2), "invalid option to 'format'") != NULL,
          "string.format's bad option message is 5.1's");
    lua_settop(L, 0);

    lua_close(L);
    printf("%d checks, %d failed\n", g_checks, g_failed);
    return g_failed != 0;
}
