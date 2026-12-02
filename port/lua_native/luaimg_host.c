/*
 * luaimg_host.c - the hooks of luaimg.h with the host's C runtime: the standalone native Lua build and its test.
 * Whether they give the image's results bit for bit (its sprintf, strtod and float pow are those of its own CRT) is not
 * established; a binding in the live runner can call the image's functions instead.
 */
#include <math.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>

#include "luaimg.h"

void luaimg_number2str(char *s, double n) {
    sprintf(s, "%.14g", n);
}

double luaimg_str2number(const char *s, char **endptr) {
    return strtod(s, endptr);
}

float luaimg_numpow(float a, float b) {
    return powf(a, b);
}

void luaimg_throw(struct lua_State *L, jmp_buf b) {
    (void)L;
    longjmp(b, 1);
}
