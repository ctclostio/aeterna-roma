/*
 * luaimg_libs.h - forced (/FI) into the release's lbaselib.c, liolib.c, lmathlib.c and loslib.c by
 * scripts/lift/build_lua.py, and into no other source. It sends the C runtime calls through which those libraries
 * print, create or change files, start or end processes, or read a random number or the clock to the hooks of
 * luaimg.h, so that whoever links the library decides what they do:
 *   lbaselib.c  print's fputs(..., stdout): the image's print calls the CA hook at [0x11fb5b30] with each piece
 *               instead, or the image's own fputs when it is NULL (docs/lua_binding_audit.md section 5)
 *   liolib.c    fopen, tmpfile and _popen (luaconf.h's lua_popen on Windows)
 *   lmathlib.c  rand and srand (math.random, math.randomseed): the image's call its C runtime's, whose state is per
 *               guest thread and shared with the engine's own rand calls; pow (math.pow): the image's calls its
 *               float powf 0x1169b981 (0x116d4fac-0x116d4fc4), the hook the ^ operator takes (luaconf.h luai_numpow)
 *   loslib.c    remove, rename, system and exit; clock and time (os.clock, os.time), the image's C runtime's
 * luaimg_host.c's hooks call the host's functions themselves, so the standalone build behaves as the release; the live
 * runner's (port/lifted_live/lua_bind.c) print as the image does and hold file writes to the runner's rule.
 * The C headers come first, so that their declarations keep their own names.
 */
#ifndef LUAIMG_LIBS_H
#define LUAIMG_LIBS_H

#include <stdio.h>
#include <stdlib.h>
#include <math.h>
#include <time.h>

#include "luaimg.h"

#define fputs(s, f) luaimg_fputs((s), (f))
#define fopen(name, mode) luaimg_fopen((name), (mode))
#define tmpfile() luaimg_tmpfile()
#define _popen(command, mode) luaimg_popen((command), (mode))
#define remove(name) luaimg_remove(name)
#define rename(from, to) luaimg_rename((from), (to))
#define system(command) luaimg_system(command)
#define exit(code) luaimg_exit(code)
#define rand() luaimg_rand()
#define srand(seed) luaimg_srand(seed)
#define clock() luaimg_clock()
#define time(t) luaimg_time(t)
#define pow(x, y) ((double)luaimg_numpow((float)(x), (float)(y)))

#endif /* LUAIMG_LIBS_H */
