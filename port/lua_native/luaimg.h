/*
 * luaimg.h - the hooks port/lua_native/luaconf.h gives the native Lua 5.1 build, where the image's Lua calls its
 * own C runtime (docs/lua_binding_audit.md section 5).
 *
 * The native Lua calls them; whoever links it defines them once. luaimg_host.c defines them with the host's C
 * runtime (the standalone build and its test, test_lua_native.c). A binding inside the live runner can define them
 * with the image's own functions instead, so that numbers print, parse and raise to powers as the image's do, and can
 * put the runner's state back before a Lua error jumps out of guest code it called.
 */
#ifndef LUAIMG_H
#define LUAIMG_H

#include <setjmp.h>

struct lua_State;

/* lua_number2str: s has LUAI_MAXNUMBER2STR (32) bytes; n is a lua_Number. The image: sprintf (0x10126cd0) with
 * LUA_NUMBER_FMT, "%.14g", at 0x10f4de98 in luaV_tostring. */
void luaimg_number2str(char *s, double n);
/* lua_str2number: the image's luaO_str2d calls strtod and stores the double as a float (fstp dword at 0x10f4668d). */
double luaimg_str2number(const char *s, char **endptr);
/* luai_numpow: the image's OP_POW and math.pow call a float pow (0x1169b981, operands in xmm0 and xmm1). */
float luaimg_numpow(float a, float b);
/* LUAI_THROW: jumps to b (setjmp in luaD_rawrunprotected) and does not come back. The image: longjmp (0x116bf467). */
__declspec(noreturn) void luaimg_throw(struct lua_State *L, jmp_buf b);

#endif /* LUAIMG_H */
