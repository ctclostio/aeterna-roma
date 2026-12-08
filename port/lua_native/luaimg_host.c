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

/* luaimg_libs.h's hooks: the host's own functions, so the standalone build does what the release does. */
int luaimg_fputs(const char *s, FILE *f) {
    return fputs(s, f);
}

FILE *luaimg_fopen(const char *name, const char *mode) {
    return fopen(name, mode);
}

FILE *luaimg_tmpfile(void) {
    return tmpfile();
}

FILE *luaimg_popen(const char *command, const char *mode) {
    return _popen(command, mode);
}

int luaimg_remove(const char *name) {
    return remove(name);
}

int luaimg_rename(const char *from, const char *to) {
    return rename(from, to);
}

int luaimg_system(const char *command) {
    return system(command);
}

void luaimg_exit(int code) {
    exit(code);
}

int luaimg_rand(void) {
    return rand();
}

void luaimg_srand(unsigned int seed) {
    srand(seed);
}

clock_t luaimg_clock(void) {
    return clock();
}

time_t luaimg_time(time_t *t) {
    return time(t);
}
