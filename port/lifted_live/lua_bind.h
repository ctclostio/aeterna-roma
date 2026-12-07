/*
 * lua_bind.h - live.exe --lua-native 1: the native x64 Lua 5.1 bound at the image's Lua API entries (lua_bind.c).
 *
 * live_main.c includes this header only; the Lua headers stay out of it. With --lua-native 0 (the default) nothing
 * here is called and the function table live.exe dispatches through is lifted.dll's own.
 */
#ifndef ROME2_LUA_BIND_H
#define ROME2_LUA_BIND_H

#include <stdint.h>
#include <stdio.h>

#include "live.h"

/* What lua_bind.c needs of the runner. live_main.c fills it from its own functions; test_lua_bind.c from stand-ins. */
typedef struct lua_bind_host {
    /* Calls the guest function at entry (cdecl, nargs dwords) on the calling guest thread; its EAX is left in that
     * thread's context. 1 when the run stopped (live_main.c guest_call). */
    int (*guest_call)(uint32_t entry, uint32_t nargs, const uint32_t *args);
    lift_ctx *(*ctx)(void);          /* the calling guest thread's context (live_main.c g_c) */
    void *(*level_get)(void);        /* the calling thread's innermost dispatch level (live_main.c g_level) */
    void (*level_set)(void *level);
    void (*stop)(const char *fmt, ...); /* ends the run with this STOP line (live_main.c stop) */
    void (*leave)(lift_ctx *c);       /* back to the innermost dispatch level, never returns (lift_leave) */
    uint32_t (*galloc)(uint32_t size); /* guest memory below 4 GiB, never freed here */
    int (*write_allowed)(const char *what, const char *path); /* the runner's rule for files; 0 stops the run */
} lua_bind_host;

/* A copy of core whose rows for the adapted entries (lua_bind_gen.h LB_ENTRIES) call the adapters. NULL, with a
 * message on stderr, when an entry has no row in core. */
const live_core *lua_bind_core(const live_core *core, const lua_bind_host *host);
/* --lua-trace PATH: a copy of core (lifted.dll's or lua_bind_core's) whose rows for the adapted entries write each
 * call at the entry to PATH, at most max_calls of them, before the row's own function runs (lua_bind.c). NULL, with a
 * message on stderr, when PATH cannot be written or an entry has no row. lua_bind_trace_end flushes it and writes a
 * line for the report. */
const live_core *lua_bind_trace(const live_core *core, const char *path, uint64_t max_calls);
void lua_bind_trace_end(FILE *report);
/* The adapted entries' number, and the binding's counts for live.exe's report. */
uint32_t lua_bind_entries(void);
void lua_bind_report(FILE *f);

#endif /* ROME2_LUA_BIND_H */
