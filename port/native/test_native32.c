/*
 * test_native32.c - differential test of the native cores in port/native/ against the original bytes.
 *
 * A 32-bit process maps the original code of 0x1156a650 (dxt1_strip.h) and 0x1018ce70 (grid_cells.h) at their
 * own addresses, copied from the flat image (guest address A at file offset A - 0x10000000), runs it on
 * randomised structured inputs, then runs the native core on the same memory at the same addresses and
 * compares every guest-visible effect that the stand-ins in live_native.c reproduce:
 *   memory: every byte of the case's buffers and the bytes between and around them, the image page
 *           0x1173e000, and the stack above the final ESP;
 *   EAX..EDI, ESP, CF PF AF ZF SF OF, XMM0-7, MXCSR (sticky flags included), x87 FCW FSW tag word ST0-7.
 * The native side's registers, flags and XMM registers are derived the way live_native.c derives them.
 * Not compared, as in live_native.c: the dead frame below the final ESP, and guest instruction counts.
 *
 *   build (x86): cl /nologo /W4 /O2 /TC /I<port/native> test_native32.c /link /LARGEADDRESSAWARE
 *   run:         test_native32.exe <image.bin> [iterations per function, default 20000]
 *                test_native32.exe <image.bin> cases <file>    the calls live.exe --native-capture recorded (below)
 * One summary line per function; up to 10 detailed mismatch reports; exit status 0 only without mismatches.
 */
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#if !defined(_M_IX86)
#error "test_native32.c runs 32-bit guest code: build it with the x86 compiler"
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>

#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cbuffer_binds.h"
#include "cell_pairs.h"
#include "db_find_row.h"
#include "dxt1_strip.h"
#include "frustum_aabb.h"
#include "frustum_classify.h"
#include "grid_cells.h"
#include "layer_blend.h"
#include "matrix_inverses.h"
#include "name_insert.h"
#include "native_cases.h"
#include "ray_vertices.h"
#include "spatial_insert.h"
#include "resource_binds.h"
#include "steer_blend.h"
#include "string_alloc.h"
#include "string_equals.h"
#include "string_find.h"
#include "terrain_sample.h"
#include "tile_feedback.h"
#include "unit_attribute.h"
#include "vfs_name_find.h"
#include "vfs_refresh.h"
#include "wstring_alloc.h"

/* grid_cells.h declares this and leaves the x87 instructions to the includer (live_native.c: byte thunks). */
static int32_t native_x87_round2(const uint32_t *v, const uint32_t *m) {
    int32_t r;
    __asm {
        mov eax, v
        mov edx, m
        fld dword ptr [eax]
        fadd st(0), st(0)
        fadd dword ptr [edx]
        fistp dword ptr [r]
    }
    return r;
}

#define IMAGE_BASE 0x10000000u
#define DXT_ENTRY 0x1156a650u
#define DXT_END 0x1156aca8u   /* one past `ret 4` at 0x1156aca5 */
#define CELLS_ENTRY 0x1018ce70u
#define CELLS_END 0x1018d19bu /* one past `ret 0xc` at 0x1018d198 */
#define DXT_NINSN 521u        /* instructions in 0x1156a650..0x1156aca5 (linear disassembly) */
#define CELLS_NINSN 240u      /* instructions in 0x1018ce70..0x1018d198 */
#define ALLOC_ENTRY 0x100fcc80u
#define FREE_ENTRY 0x100fcc50u
#define TABLE_PAGE 0x1173e000u
#define TABLE_ADDR 0x1173e300u
#define GUARD 32u
#define FLAGS_MASK 0x8d5u /* CF PF AF ZF SF OF */

/* ---- small helpers ---------------------------------------------------------------------------------------- */
static uint32_t g_rng = 0x2545f491u;
static uint32_t rnd(void) { /* xorshift32, fixed seed */
    uint32_t x = g_rng;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    g_rng = x;
    return x;
}
static uint32_t rn(uint32_t n) { return n != 0u ? rnd() % n : 0u; }
static float frand(void) { return (float)(rnd() >> 8) * (1.0f / 16777216.0f); }
static float fbits(uint32_t b) { float f; memcpy(&f, &b, 4u); return f; }
static uint32_t bitsf(float f) { uint32_t b; memcpy(&b, &f, 4u); return b; }
static uint32_t nan_bits(void) { return (0x7f800001u + rn(0x7fffffu)) | (rn(2) << 31); }

static void fatal(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    fputs("test_native32: ", stderr);
    vfprintf(stderr, fmt, ap);
    va_end(ap);
    fputc('\n', stderr);
    exit(2);
}

static int ovl(uint32_t a, uint64_t alen, uint32_t b, uint64_t blen) { /* [a,a+alen) and [b,b+blen) share a byte */
    return alen != 0u && blen != 0u && (uint64_t)a < (uint64_t)b + blen && (uint64_t)b < (uint64_t)a + alen;
}

static uint32_t parity_flag(uint32_t r) { /* PF: even number of set bits in the low byte */
    r &= 0xffu;
    r ^= r >> 4;
    r ^= r >> 2;
    r ^= r >> 1;
    return (r & 1u) != 0u ? 0u : 4u;
}
static uint32_t add_flags(uint32_t a, uint32_t b) {
    uint32_t r = a + b;
    return (r < a ? 1u : 0u) | parity_flag(r) | ((a ^ b ^ r) & 0x10u) | (r == 0u ? 0x40u : 0u) |
           ((r >> 24) & 0x80u) | ((((a ^ r) & (b ^ r)) >> 20) & 0x800u);
}
static uint32_t sub_flags(uint32_t a, uint32_t b) {
    uint32_t r = a - b;
    return (a < b ? 1u : 0u) | parity_flag(r) | ((a ^ b ^ r) & 0x10u) | (r == 0u ? 0x40u : 0u) |
           ((r >> 24) & 0x80u) | ((((a ^ b) & (a ^ r)) >> 20) & 0x800u);
}

/* ---- mismatch reports --------------------------------------------------------------------------------- */
static char g_rep[8192];
static size_t g_rep_len;
static int g_details;

static void rep(const char *fmt, ...) {
    va_list ap;
    int n;
    if (g_rep_len + 1u >= sizeof g_rep) {
        return;
    }
    va_start(ap, fmt);
    n = vsnprintf(g_rep + g_rep_len, sizeof g_rep - g_rep_len, fmt, ap);
    va_end(ap);
    if (n > 0) {
        g_rep_len += (size_t)n < sizeof g_rep - g_rep_len ? (size_t)n : sizeof g_rep - g_rep_len - 1u;
    }
}
static void rep_clear(void) {
    g_rep_len = 0u;
    g_rep[0] = '\0';
}
static void rep_print(const char *head) {
    if (g_details < 10) {
        printf("mismatch %d: %s\n%s", g_details + 1, head, g_rep);
        ++g_details;
    }
    rep_clear();
}
static int cmp_u32(const char *what, uint32_t orig, uint32_t nat) {
    if (orig == nat) {
        return 0;
    }
    rep("  %s: original 0x%08x, native 0x%08x\n", what, orig, nat);
    return 1;
}
static int cmp_bytes(const char *what, uint32_t addr, const uint8_t *orig, const uint8_t *nat, uint32_t len) {
    uint32_t i, n = 0u, first = 0u;
    for (i = 0u; i < len; ++i) {
        if (orig[i] != nat[i]) {
            if (n == 0u) {
                first = i;
            }
            ++n;
        }
    }
    if (n != 0u) {
        rep("  %s: %u bytes differ, first at 0x%08x: original %02x, native %02x\n", what, n, addr + first,
            orig[first], nat[first]);
    }
    return n != 0u;
}

/* ---- the CPU state around a call ---------------------------------------------------------------------
 * call_guest runs the original: FP state from fp_setup, registers from g_in, ESP = g_esp0 at entry with the
 * return address that `call` pushes at [g_esp0]; afterwards it stores the registers, EFLAGS and (fp_capture)
 * XMM0-7, MXCSR and an fxsave image. The native side brackets the core with fp_setup / fp_capture. */
static uint32_t g_target, g_esp0, g_host_esp;
static uint32_t g_in[8]; /* eax ecx edx ebx (esp) ebp esi edi */
static uint32_t g_out[8];
static uint32_t g_out_fl;
static __declspec(align(16)) uint8_t g_xmm_in[128];
static __declspec(align(16)) uint8_t g_xmm_out[128];
static __declspec(align(16)) uint8_t g_fx_out[512];
static __declspec(align(16)) uint64_t g_x87_vals[8];
static uint32_t g_x87_npop, g_mx_in, g_mx_out, g_mx_default = 0x1f80u;
static uint16_t g_fcw_in, g_fcw_default = 0x027fu;

/* Instruction coverage of the original: on sampled cases an extra, uncompared run single-steps it (TF) and
 * marks every EIP inside the function; stepping stops when EIP reaches the return address. */
static volatile uint32_t g_step_on, g_step_ret, g_step_lo, g_step_hi;
static uint8_t *g_cov;
static uint8_t g_cov_dxt[0x1156aca8u - 0x1156a650u], g_cov_cells[0x1018d19bu - 0x1018ce70u];

static LONG CALLBACK step_veh(EXCEPTION_POINTERS *ep) {
    uint32_t eip;
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_SINGLE_STEP || !g_step_on) {
        return EXCEPTION_CONTINUE_SEARCH;
    }
    eip = (uint32_t)ep->ContextRecord->Eip;
    if (g_step_ret == 0u) {
        g_step_ret = *(const uint32_t *)(uintptr_t)ep->ContextRecord->Esp; /* first trap: at the entry */
    }
    if (eip == g_step_ret) {
        ep->ContextRecord->EFlags &= ~0x100ul;
        g_step_on = 0u;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (eip - g_step_lo < g_step_hi - g_step_lo) {
        g_cov[eip - g_step_lo] = 1u;
    }
    ep->ContextRecord->EFlags |= 0x100ul;
    return EXCEPTION_CONTINUE_EXECUTION;
}
static uint32_t cov_count(const uint8_t *cov, uint32_t len) {
    uint32_t i, n = 0u;
    for (i = 0u; i < len; ++i) {
        n += cov[i];
    }
    return n;
}

/* A recorded call (cases mode): fp_setup loads its x87 state, MXCSR and XMM0-7 with one fxrstor of g_fx_in. */
static uint32_t g_fx_mode;
static __declspec(align(16)) uint8_t g_fx_in[512];

/* fninit, ST7..ST0 <- g_x87_vals (so every physical register holds a known value), pop g_x87_npop of them,
 * FCW under test, fnclex, MXCSR, XMM0-7. Clobbers EAX and EFLAGS. */
static __declspec(naked) void fp_setup(void) {
    __asm {
        cmp g_fx_mode, 0
        je random_case
        fxrstor g_fx_in
        ret
    random_case:
        fninit
        fld qword ptr [g_x87_vals]
        fld qword ptr [g_x87_vals+8]
        fld qword ptr [g_x87_vals+16]
        fld qword ptr [g_x87_vals+24]
        fld qword ptr [g_x87_vals+32]
        fld qword ptr [g_x87_vals+40]
        fld qword ptr [g_x87_vals+48]
        fld qword ptr [g_x87_vals+56]
        mov eax, g_x87_npop
    pop_more:
        test eax, eax
        jz popped
        fstp st(0)
        dec eax
        jmp pop_more
    popped:
        fldcw g_fcw_in
        fnclex
        ldmxcsr g_mx_in
        movups xmm0, xmmword ptr [g_xmm_in]
        movups xmm1, xmmword ptr [g_xmm_in+16]
        movups xmm2, xmmword ptr [g_xmm_in+32]
        movups xmm3, xmmword ptr [g_xmm_in+48]
        movups xmm4, xmmword ptr [g_xmm_in+64]
        movups xmm5, xmmword ptr [g_xmm_in+80]
        movups xmm6, xmmword ptr [g_xmm_in+96]
        movups xmm7, xmmword ptr [g_xmm_in+112]
        ret
    }
}

/* MXCSR, XMM0-7, fxsave; then the harness's own FP defaults again. Clobbers EAX. */
static __declspec(naked) void fp_capture(void) {
    __asm {
        stmxcsr g_mx_out
        movups xmmword ptr [g_xmm_out], xmm0
        movups xmmword ptr [g_xmm_out+16], xmm1
        movups xmmword ptr [g_xmm_out+32], xmm2
        movups xmmword ptr [g_xmm_out+48], xmm3
        movups xmmword ptr [g_xmm_out+64], xmm4
        movups xmmword ptr [g_xmm_out+80], xmm5
        movups xmmword ptr [g_xmm_out+96], xmm6
        movups xmmword ptr [g_xmm_out+112], xmm7
        lea eax, g_fx_out
        fxsave [eax]
        fninit
        fldcw g_fcw_default
        ldmxcsr g_mx_default
        ret
    }
}

static __declspec(naked) void fp_reset(void) {
    __asm {
        fninit
        fldcw g_fcw_default
        ldmxcsr g_mx_default
        ret
    }
}

static __declspec(naked) void call_guest(void) {
    __asm {
        pushad
        pushfd
        cld
        call fp_setup
        mov g_host_esp, esp
        mov esp, g_esp0
        add esp, 4
        mov eax, dword ptr [g_in]
        mov ecx, dword ptr [g_in+4]
        mov edx, dword ptr [g_in+8]
        mov ebx, dword ptr [g_in+12]
        mov ebp, dword ptr [g_in+20]
        mov esi, dword ptr [g_in+24]
        mov edi, dword ptr [g_in+28]
        cmp g_step_on, 0
        je no_trap
        pushfd
        or dword ptr [esp], 0x100 ; TF: the first trap comes after the call, at the entry
        popfd
    no_trap:
        call dword ptr [g_target]
        mov dword ptr [g_out+16], esp
        mov dword ptr [g_out], eax
        mov dword ptr [g_out+4], ecx
        mov dword ptr [g_out+8], edx
        mov dword ptr [g_out+12], ebx
        mov dword ptr [g_out+20], ebp
        mov dword ptr [g_out+24], esi
        mov dword ptr [g_out+28], edi
        pushfd
        pop dword ptr [g_out_fl]
        mov esp, g_host_esp
        call fp_capture
        popfd
        popad
        ret
    }
}

static DWORD g_exc_code;
static uint32_t g_exc_eip, g_exc_addr;

static int orig_filter(EXCEPTION_POINTERS *ep) {
    g_exc_code = ep->ExceptionRecord->ExceptionCode;
    g_exc_eip = (uint32_t)ep->ContextRecord->Eip;
    g_exc_addr = ep->ExceptionRecord->NumberParameters >= 2u ? (uint32_t)ep->ExceptionRecord->ExceptionInformation[1] : 0u;
    return EXCEPTION_EXECUTE_HANDLER;
}

/* Runs the original once; 0 when it raised (the guest stack lies inside this thread's stack, so SEH works). */
static __declspec(noinline) int run_orig(void) {
    int ok = 1;
    __try {
        call_guest();
    } __except (orig_filter(GetExceptionInformation())) {
        ok = 0;
    }
    if (!ok) {
        fp_reset();
    }
    return ok;
}

static void run_orig_stepped(uint32_t lo, uint32_t hi, uint8_t *cov) {
    g_step_lo = lo;
    g_step_hi = hi;
    g_cov = cov;
    g_step_ret = 0u;
    g_step_on = 1u;
    (void)run_orig();
    g_step_on = 0u;
}

typedef struct cpu_state {
    uint32_t r[8]; /* eax ecx edx ebx esp ebp esi edi */
    uint32_t fl;
    uint8_t xmm[8][16];
    uint32_t mxcsr;
    uint8_t fx[512];
} cpu_state;

static void save_state(cpu_state *s) {
    memcpy(s->r, g_out, sizeof s->r);
    s->fl = g_out_fl;
    memcpy(s->xmm, g_xmm_out, sizeof s->xmm);
    s->mxcsr = g_mx_out;
    memcpy(s->fx, g_fx_out, sizeof s->fx);
}

/* x87 part of two fxsave images: FCW, FSW (TOP included), abridged tag word, ST0-7. FOP/FIP/FDP hold
 * instruction and data addresses of the harness or the core and are not guest state. */
static int cmp_fp(const cpu_state *o, const cpu_state *n) {
    int bad = 0, i;
    char what[32];
    bad |= cmp_u32("MXCSR", o->mxcsr, n->mxcsr);
    bad |= cmp_u32("x87 FCW", (uint32_t)o->fx[0] | (uint32_t)o->fx[1] << 8, (uint32_t)n->fx[0] | (uint32_t)n->fx[1] << 8);
    bad |= cmp_u32("x87 FSW", (uint32_t)o->fx[2] | (uint32_t)o->fx[3] << 8, (uint32_t)n->fx[2] | (uint32_t)n->fx[3] << 8);
    bad |= cmp_u32("x87 tag (abridged)", o->fx[4], n->fx[4]);
    for (i = 0; i < 8; ++i) {
        sprintf(what, "x87 ST%d", i);
        bad |= cmp_bytes(what, 0u, o->fx + 32 + 16 * i, n->fx + 32 + 16 * i, 10u);
    }
    return bad;
}

static int cmp_xmm(int i, const uint8_t orig[16], const uint8_t want[16]) {
    uint32_t a[4], b[4];
    if (memcmp(orig, want, 16u) == 0) {
        return 0;
    }
    memcpy(a, orig, 16u);
    memcpy(b, want, 16u);
    rep("  XMM%d: original %08x %08x %08x %08x, native %08x %08x %08x %08x (lanes 3..0)\n", i, a[3], a[2], a[1], a[0],
        b[3], b[2], b[1], b[0]);
    return 1;
}

/* x87 stack depth at entry: mostly 0..3, sometimes nearly or completely full (8: the first fld overflows). */
static uint32_t pick_depth(void) {
    uint32_t r = rn(100);
    return r < 85u ? rn(4) : r < 90u ? 4u + rn(3) : r < 95u ? 7u : 8u;
}

/* Per-case FP state: random XMM0-7 (all lanes), random finite x87 values, stack depth, FCW, MXCSR. */
static void fp_case_setup(uint16_t fcw, uint32_t depth) {
    uint32_t i;
    for (i = 0u; i < 128u; i += 4u) {
        uint32_t v = rnd();
        memcpy(g_xmm_in + i, &v, 4u);
    }
    for (i = 0u; i < 8u; ++i) {
        uint64_t m = ((uint64_t)rnd() << 32 | rnd()) & 0x800fffffffffffffull;
        g_x87_vals[i] = m | (uint64_t)(0x3ffu - 40u + rn(80)) << 52;
    }
    g_x87_npop = 8u - depth;
    g_fcw_in = fcw;
    g_mx_in = rn(10) == 0u ? 0x1f80u | rn(64) : 0x1f80u;
}

/* ---- guest stack: inside this thread's stack, below every harness frame ------------------------------- */
#define STK_LO 0x100u /* pattern bytes below esp0 */
#define STK_HI 0x40u  /* pattern bytes from esp0 up */
static uint32_t g_stack_top;
static uint8_t g_stk_pat[STK_LO + STK_HI], g_stk_ready[STK_LO + STK_HI];

static __declspec(noinline) uint32_t commit_stack(void) {
    volatile uint8_t buf[0x60000]; /* __chkstk commits every page of it */
    uint32_t a;
    buf[0] = 1u;
    buf[sizeof buf - 1u] = 1u;
    a = (uint32_t)(uintptr_t)buf;
    return (a + 0x20000u) & ~0xfu;
}

static void stack_prep(uint32_t esp0, const uint32_t *args, uint32_t nargs) {
    uint32_t i;
    memcpy(NATIVE_GP(esp0 - STK_LO), g_stk_pat, sizeof g_stk_pat);
    native_wr32(esp0, 0xdeadc0deu); /* the original's `call` overwrites it with the return address */
    for (i = 0u; i < nargs; ++i) {
        native_wr32(esp0 + 4u + 4u * i, args[i]);
    }
}
static void stack_pattern(void) {
    uint32_t i;
    for (i = 0u; i < sizeof g_stk_pat; ++i) {
        g_stk_pat[i] = (uint8_t)rnd();
    }
}
/* The stack from `from` (above the final ESP) up to esp0 + STK_HI is as stack_prep left it. */
static int stack_above_same(uint32_t esp0, uint32_t from) {
    return memcmp(NATIVE_GP(from), g_stk_ready + (from - (esp0 - STK_LO)), esp0 + STK_HI - from) == 0;
}

/* ---- case memory ---------------------------------------------------------------------------------------
 * Each case lays its buffers out in one arena with random gaps; every byte of the used part is compared. */
#define ARENA_SIZE 0x200000u
#define HEAP_SIZE 0x400000u
static uint8_t *g_arena, *g_snap, *g_res;
static uint32_t g_ar, g_ar_used;
static uint8_t g_table_pristine[4096], g_img_snap[4096], g_img_res[4096];

static void ar_reset(void) { g_ar_used = 0u; }
static uint32_t ar_take(uint32_t size) {
    uint32_t gap = rn(24), a, i;
    if (size > ARENA_SIZE || g_ar_used + gap + size > ARENA_SIZE) {
        fatal("case arena full (%u + %u + %u)", g_ar_used, gap, size);
    }
    for (i = g_ar_used; i < g_ar_used + gap + size; i += 4u) {
        uint32_t v = rnd();
        memcpy(g_arena + i, &v, 4u); /* the arena has slack past ARENA_SIZE for this */
    }
    a = g_ar + g_ar_used + gap;
    g_ar_used += gap + size;
    return a;
}

/* ---- 0x100fcc80 / 0x100fcc50: `push target; ret` stubs into these cdecl functions -------------------- */
static uint8_t *g_heap;
static uint32_t g_heap_used, g_alloc_n, g_free_n, g_alloc_size[4], g_alloc_heap[4], g_free_ptr[4];

static void heap_reset(void) {
    g_heap_used = 0u;
    g_alloc_n = 0u;
    g_free_n = 0u;
}
static uint32_t __cdecl h_alloc(uint32_t size, uint32_t heap) {
    uint32_t p;
    if (g_alloc_n < 4u) {
        g_alloc_size[g_alloc_n] = size;
        g_alloc_heap[g_alloc_n] = heap;
    }
    ++g_alloc_n;
    if (size > HEAP_SIZE / 2u || g_heap_used + size + 64u > HEAP_SIZE / 2u) {
        return 0u; /* the original then faults on its store through it; SEH ends the run */
    }
    p = (uint32_t)(uintptr_t)g_heap + g_heap_used;
    g_heap_used += ((size + 15u) & ~15u) + 64u;
    return p;
}
static void __cdecl h_free(uint32_t ptr) {
    if (g_free_n < 4u) {
        g_free_ptr[g_free_n] = ptr;
    }
    ++g_free_n;
}

/* ---- mapping the original ------------------------------------------------------------------------------ */
static void map_fixed(uint32_t lo, uint32_t hi, const char *what) {
    uint32_t base = lo & ~0xffffu, end = (hi + 0xfffu) & ~0xfffu, a;
    void *p;
    for (a = base; a < end; a += 0x1000u) {
        MEMORY_BASIC_INFORMATION mbi;
        if (VirtualQuery((void *)(uintptr_t)a, &mbi, sizeof mbi) == 0u) {
            fatal("%s: VirtualQuery(0x%08x) failed (%lu)", what, a, (unsigned long)GetLastError());
        }
        if (mbi.State != MEM_FREE) {
            fatal("%s: guest page 0x%08x is in use in this process (state 0x%lx)", what, a, (unsigned long)mbi.State);
        }
    }
    p = VirtualAlloc((void *)(uintptr_t)base, end - base, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    if (p != (void *)(uintptr_t)base) {
        fatal("%s: VirtualAlloc(0x%08x, 0x%x) returned %p (%lu)", what, base, end - base, p, (unsigned long)GetLastError());
    }
    memset(p, 0xcc, end - base); /* int3 around the copied bytes */
}
static void read_image(FILE *f, uint32_t addr, uint32_t len) {
    if (fseek(f, (long)(addr - IMAGE_BASE), SEEK_SET) != 0 || fread(NATIVE_GP(addr), 1u, len, f) != len) {
        fatal("cannot read 0x%x bytes at guest 0x%08x from the image", len, addr);
    }
}
static void expect_bytes(uint32_t addr, const uint8_t *want, uint32_t len) {
    if (memcmp(NATIVE_GP(addr), want, len) != 0) {
        fatal("the image bytes at 0x%08x are not the expected ones; wrong image.bin?", addr);
    }
}
static void put_stub(uint32_t at, uint32_t target) {
    uint8_t *p = NATIVE_GP(at);
    p[0] = 0x68u; /* push imm32 */
    memcpy(p + 1, &target, 4u);
    p[5] = 0xc3u; /* ret */
}

/* ==== 0x1156a650: DXT1 strip ============================================================================ */
enum { DX_NORMAL, DX_OVERLAP, DX_EMPTY_HUGE, DX_DST_CTX, DX_DST_RANGE, DX_SRC_FRAME, DX_DST_FRAME, DX_PLAN_END, DX_PLAN_WIDTH };
static const char *const k_dx_cat[] = {"normal", "src/dst overlap", "begin>=end, huge", "dst over ctx",
                                       "dst over range", "src rows in frame", "dst in frame", "end > 0xfffffffc",
                                       "width > 0xfffffffc"};
static const uint16_t k_fcw[5] = {0x027fu, 0x007fu, 0x037fu, 0x0e7fu, 0x067fu};

typedef struct dxt_stats {
    int cases, mismatches, compared, with_blocks, overlap, zero_width, empty, odd_width, odd_begin, odd_rows,
        neg_pitch, short_pitch, deleg_plan, deleg_check, deleg_unexpected, stepped;
    unsigned long long blocks, transparent_blocks, opaque_idx3;
} dxt_stats;

/* Pixel classes: 0 uniform, 1 two colours, 2 gradient, 3 0x00/0xff extremes, 4 random, 5 mostly transparent,
 * 6 small palette (ties). Pixels are 4 bytes (b0, b1, b2, a). */
static void fill_pixels(uint32_t addr, uint32_t len, uint32_t cls) {
    static const uint8_t pal[8] = {0u, 1u, 2u, 3u, 85u, 170u, 254u, 255u};
    uint8_t *p = NATIVE_GP(addr);
    uint32_t c0 = rnd(), c1 = rnd(), step = 1u + rn(17), i;
    if (cls == 0u && rn(4) == 0u) {
        c0 = rn(2) ? 0xff000000u : rnd() & 0x00ffffffu; /* opaque black, or all transparent */
    }
    for (i = 0u; i + 4u <= len; i += 4u) {
        uint32_t px = i >> 2, v, g;
        switch (cls) {
        case 0u: v = c0; break;
        case 1u: v = rn(2) ? c1 : c0; break;
        case 2u:
            g = px * step;
            v = (g & 0xffu) | (g * 3u & 0xffu) << 8 | (g >> 2 & 0xffu) << 16 | 0xff000000u;
            break;
        case 3u:
            v = (rn(2) ? 0xffu : 0u) | (rn(2) ? 0xff00u : 0u) | (rn(2) ? 0xff0000u : 0u) |
                (rn(2) ? 0xff000000u : 0x01000000u * rn(2));
            break;
        case 4u: v = rnd(); break;
        case 5u:
            v = rnd();
            if (rn(10) < 7u) {
                v &= 0x00ffffffu;
            }
            break;
        default:
            v = (uint32_t)pal[rn(8)] | (uint32_t)pal[rn(8)] << 8 | (uint32_t)pal[rn(8)] << 16 | (1u + rn(255)) << 24;
            break;
        }
        if (cls >= 1u && cls <= 4u && rn(12) == 0u) {
            v &= 0x00ffffffu;
        }
        memcpy(p + i, &v, 4u);
    }
    for (; i < len; ++i) {
        p[i] = (uint8_t)rnd();
    }
}

/* The core as live_native_1156a650 calls it: 0 plan_make refused, 1 check refused, 2 ran, -1 it raised. */
static __declspec(noinline) int run_native_dxt(uint32_t ctx, uint32_t range, uint32_t esp0, native_dxt1_plan *p,
                                               uint8_t row3[16], int *ran) {
    int st = 2;
    __try {
        fp_setup();
        if (!native_dxt1_plan_make(ctx, range, p)) {
            st = 0;
        } else if (!native_dxt1_check(NULL, p, ctx, range, esp0)) {
            st = 1;
        } else {
            *ran = native_dxt1_run(p, row3);
        }
        fp_capture();
    } __except (orig_filter(GetExceptionInformation())) {
        st = -1;
        fp_reset();
    }
    return st;
}

/* Block statistics from the source as it was before the call and the native output (non-overlap cases). */
static void dxt_block_stats(const native_dxt1_plan *p, dxt_stats *st) {
    uint32_t s, b, i, n = 0u;
    for (s = 0u; s < p->strips; ++s) {
        for (b = 0u; b < p->blocks; ++b, ++n) {
            uint32_t sp = p->pitch * (p->begin + 4u * s) + p->src + 16u * b, bits = native_rd32(p->dst + 8u * n + 4u);
            uint32_t opaque = 0u;
            for (i = 0u; i < 16u; ++i) {
                if (g_snap[sp + (i >> 2) * p->pitch + 4u * (i & 3u) + 3u - g_ar] != 0u) {
                    ++opaque;
                    if ((bits >> (2u * i) & 3u) == 3u) {
                        ++st->opaque_idx3;
                    }
                }
            }
            if (opaque == 0u) {
                ++st->transparent_blocks;
            }
            ++st->blocks;
        }
    }
}

static void dxt_case(int it, dxt_stats *st) {
    uint32_t r = rn(1000), cat, width, begin, end, pitch, blocks, strips, row_len, wlen, dst_off;
    uint32_t esp0 = g_stack_top - 4u * rn(4), src, src_region = 0u, src_size, dst_w, ctx, range, cls = rn(7);
    int64_t lo = 0, hi = 16;
    native_dxt1_plan p;
    uint8_t row3[16], want[16];
    int ok, nst, ran = 0, bad = 0, stk_orig, stk_nat, i;
    cpu_state so, sn;
    char head[512];

    cat = r < 800u ? DX_NORMAL : r < 880u ? DX_OVERLAP : r < 900u ? DX_EMPTY_HUGE : r < 920u ? DX_DST_CTX
        : r < 940u ? DX_DST_RANGE : r < 960u ? DX_SRC_FRAME : r < 980u ? DX_DST_FRAME : r < 990u ? DX_PLAN_END
        : DX_PLAN_WIDTH;
    r = rn(100);
    width = r < 5u ? 0u : r < 40u ? 4u * rn(17) : rn(65);
    begin = rn(2) ? 4u * rn(11) : rn(41);
    end = rn(10) == 0u ? rn(begin + 1u) : begin + 1u + rn(64);
    if (cat >= DX_DST_CTX && cat <= DX_DST_FRAME) {
        if (width == 0u) {
            width = 1u + rn(64);
        }
        if (end <= begin) {
            end = begin + 1u + rn(64);
        }
    } else if (cat == DX_EMPTY_HUGE) {
        begin = 0xffffffffu - rn(16);
        end = rn(2) ? begin - rn(1000) : rn(64);
        width = rn(2) ? rnd() : rn(65);
    } else if (cat == DX_PLAN_END) {
        end = 0xfffffffdu + rn(3);
    } else if (cat == DX_PLAN_WIDTH) {
        width = 0xfffffffdu + rn(3);
        if (end <= begin) {
            end = begin + 1u;
        }
    }
    strips = begin < end && cat != DX_PLAN_END ? (end - begin + 3u) / 4u : 0u;
    blocks = width <= 64u ? (width + 3u) / 4u : 0u;
    row_len = 16u * blocks;
    r = rn(20);
    if (r == 0u) {
        pitch = row_len;
    } else if (r < 10u) {
        pitch = row_len + 4u * rn(5);
    } else if (r < 14u) {
        pitch = row_len + rn(64);
    } else if (r == 14u) {
        pitch = 4u * rn(4); /* rows overlap */
    } else if (r < 17u) {
        pitch = 0u - (row_len + 4u * rn(8)); /* bottom-up */
    } else if (r == 17u) {
        pitch = 0u;
    } else {
        pitch = row_len + 16u * rn(4);
    }
    if (strips != 0u && blocks != 0u) {
        int64_t a = (int64_t)(int32_t)pitch * begin, b = (int64_t)(int32_t)pitch * (begin + 4u * strips - 1u);
        lo = a < b ? a : b;
        hi = (a < b ? b : a) + row_len;
    }
    wlen = 8u * blocks * strips;
    dst_off = (begin * width) >> 1;

    ar_reset();
    ctx = ar_take(0x18u);
    range = ar_take(0xcu);
    if (cat == DX_SRC_FRAME) {
        src = esp0 - 0xa8u + rn(0xa8u) - (uint32_t)lo; /* the first row read starts in the frame */
    } else {
        src_size = (uint32_t)(hi - lo) + 2u * GUARD + (cat == DX_OVERLAP ? wlen + GUARD : 0u);
        src_region = ar_take(src_size);
        fill_pixels(src_region, src_size, cls);
        src = src_region + GUARD - (uint32_t)lo;
    }
    if (cat == DX_OVERLAP) {
        dst_w = src_region + GUARD + rn((uint32_t)(hi - lo) + 1u);
    } else if (cat == DX_DST_FRAME) {
        dst_w = esp0 - 0xa8u + rn(0xb0u);
    } else {
        dst_w = ar_take(wlen + 2u * GUARD) + GUARD;
    }
    if (cat == DX_DST_CTX) {
        ctx = dst_w + rn(wlen);
    } else if (cat == DX_DST_RANGE) {
        range = dst_w + rn(wlen);
    }
    (void)ar_take(GUARD);
    native_wr32(ctx, src);
    native_wr32(ctx + 4u, dst_w - dst_off);
    native_wr32(ctx + 8u, width);
    native_wr32(ctx + 0xcu, rnd());
    native_wr32(ctx + 0x10u, pitch);
    native_wr32(range, begin);
    native_wr32(range + 4u, end);
    native_wr32(range + 8u, 4u);
    sprintf(head, "0x1156a650 iteration %d (%s): width=%u begin=%u end=%u pitch=0x%08x class=%u src=0x%08x "
                  "dst=0x%08x ctx=0x%08x range=0x%08x esp0=0x%08x",
            it, k_dx_cat[cat], width, begin, end, pitch, cls, src, dst_w - dst_off, ctx, range, esp0);
    ++st->cases;

    if (cat >= DX_DST_CTX) { /* must be handed to the lifted code; the original is not run */
        int pm = native_dxt1_plan_make(ctx, range, &p), ck = pm ? native_dxt1_check(NULL, &p, ctx, range, esp0) : 0;
        int want_pm = cat < DX_PLAN_END;
        if (pm != want_pm || ck != 0) {
            rep("  plan_make %d, check %d; expected plan_make %d and no accepted plan\n", pm, ck, want_pm);
            ++st->mismatches;
            rep_print(head);
        } else if (pm == 0) {
            ++st->deleg_plan;
        } else {
            ++st->deleg_check;
        }
        return;
    }

    fp_case_setup(k_fcw[rn(5)], pick_depth());
    g_in[0] = rnd();
    g_in[1] = ctx;
    g_in[2] = rnd();
    g_in[3] = rnd();
    g_in[4] = 0u;
    g_in[5] = rnd();
    g_in[6] = rnd();
    g_in[7] = rnd();
    g_target = DXT_ENTRY;
    g_esp0 = esp0;
    stack_pattern();
    memcpy(g_snap, g_arena, g_ar_used);
    stack_prep(esp0, &range, 1u);
    memcpy(g_stk_ready, NATIVE_GP(esp0 - STK_LO), sizeof g_stk_ready);
    ok = run_orig();
    save_state(&so);
    stk_orig = stack_above_same(esp0, esp0 + 8u);
    memcpy(g_res, g_arena, g_ar_used);

    memcpy(g_arena, g_snap, g_ar_used);
    stack_prep(esp0, &range, 1u);
    nst = run_native_dxt(ctx, range, esp0, &p, row3, &ran);
    save_state(&sn);
    stk_nat = stack_above_same(esp0, esp0 + 8u);

    if (nst < 0) {
        rep("  the core raised 0x%08lx at eip 0x%08x (address 0x%08x)\n", (unsigned long)g_exc_code, g_exc_eip,
            g_exc_addr);
        ++st->mismatches;
        rep_print(head);
        return;
    }
    if (nst != 2) { /* accepted inputs the core hands back: allowed, counted */
        ++st->deleg_unexpected;
        if (nst == 0) {
            ++st->deleg_plan;
        } else {
            ++st->deleg_check;
        }
        if (memcmp(g_arena, g_snap, g_ar_used) != 0) {
            rep("  the core wrote memory before handing the call back\n");
            ++st->mismatches;
            rep_print(head);
        }
        return;
    }
    ++st->compared;
    st->with_blocks += ran;
    st->overlap += cat == DX_OVERLAP;
    st->zero_width += width == 0u && begin < end;
    st->empty += begin >= end;
    st->odd_width += (width & 3u) != 0u && strips != 0u;
    st->odd_begin += (begin & 3u) != 0u && strips != 0u;
    st->odd_rows += strips != 0u && ((end - begin) & 3u) != 0u;
    st->neg_pitch += (int32_t)pitch < 0 && wlen != 0u;
    st->short_pitch += pitch < row_len && (int32_t)pitch >= 0 && wlen != 0u;

    if (!ok) {
        rep("  the original raised 0x%08lx at eip 0x%08x (address 0x%08x)\n", (unsigned long)g_exc_code, g_exc_eip,
            g_exc_addr);
        bad = 1;
    } else {
        bad |= cmp_bytes("case memory", g_ar, g_res, g_arena, g_ar_used);
        if (!stk_orig || !stk_nat) {
            rep("  stack above the final ESP changed (original %s, native %s)\n", stk_orig ? "kept" : "changed",
                stk_nat ? "kept" : "changed");
            bad = 1;
        }
        bad |= cmp_u32("EAX", so.r[0], range);
        bad |= cmp_u32("ECX", so.r[1], ctx);
        bad |= cmp_u32("EDX", so.r[2], p.width);
        bad |= cmp_u32("EBX", so.r[3], g_in[3]);
        bad |= cmp_u32("ESP", so.r[4], esp0 + 8u);
        bad |= cmp_u32("EBP", so.r[5], g_in[5]);
        bad |= cmp_u32("ESI", so.r[6], g_in[6]);
        bad |= cmp_u32("EDI", so.r[7], g_in[7]);
        bad |= cmp_u32("EFLAGS & 0x8d5", so.fl & FLAGS_MASK, add_flags(esp0 - 0x98u, 0x98u));
        for (i = 0; i < 8; ++i) {
            memcpy(want, i == 0 && ran ? row3 : g_xmm_in + 16 * i, 16u);
            bad |= cmp_xmm(i, so.xmm[i], want);
        }
        bad |= cmp_fp(&so, &sn);
    }
    if (bad) {
        ++st->mismatches;
        rep_print(head);
        return;
    }
    if (cat == DX_NORMAL) {
        dxt_block_stats(&p, st);
    }
    if ((it & 3) == 0 && p.strips * p.blocks <= 2u) { /* coverage sample: the same input once more, stepped */
        memcpy(g_arena, g_snap, g_ar_used);
        stack_prep(esp0, &range, 1u);
        run_orig_stepped(DXT_ENTRY, DXT_END, g_cov_dxt);
        ++st->stepped;
    }
}

/* ==== 0x1018ce70: grid cells within a circle ============================================================== */
enum { CL_NORMAL, CL_H, CL_C, CL_G, CL_T, CL_A1A, CL_A1B, CL_A2A, CL_A2B, CL_A3, CL_A4 };
static const char *const k_cl_cat[] = {"normal", "slot over the array header", "slot over the centre",
                                       "slot over grid+0x10..0x27", "slot over the 0x1173e300 table", "count = grid+0x1c",
                                       "count = grid+0x20", "count = centre.x", "count = centre.y",
                                       "count in the 0x1173e300 table", "centre in the frame"};
#define CELLS_LIMIT 2500u

typedef struct cells_case {
    uint32_t cat, fcw, depth;
    uint32_t bias, maxidx, b_off, b_cs, b_scale, b_cx, b_cy, b_r; /* field values, floats as bits */
    uint32_t grid, centre, arr, esp0, count, cap, data;
    uint64_t cells; /* cells the loops visit */
} cells_case;

typedef struct cells_stats {
    int cases, mismatches, compared, rows0, nocells, with_hits, deleg, d_alloc, d_fault, d_upfront, d_slot, partial,
        alias, alias_deleg, x87_full, fcw_n[5], stepped, d_st7;
    unsigned long long cells, hits;
} cells_stats;

/* The original's rounding (1018cebf..cec9) under a given FCW, for sizing the case only. */
static int32_t est_round2(uint32_t vbits, uint32_t fcw32) {
    uint32_t half = 0xbf000000u;
    uint16_t cw = (uint16_t)fcw32, old = 0u;
    int32_t r;
    __asm {
        fnstcw old
        fldcw cw
        fld dword ptr vbits
        fadd st(0), st(0)
        fadd dword ptr half
        fistp dword ptr r
        fnclex
        fldcw old
    }
    return r;
}
static uint32_t floor_raw(float v, uint32_t fcw) { /* + sar 1 (1018cecd) */
    uint32_t r = (uint32_t)est_round2(bitsf(v), fcw);
    return (r >> 1) | (r & 0x80000000u);
}
static uint32_t umin32(uint32_t raw, uint32_t lim) { return lim >= raw ? raw : lim; } /* cmp lim, raw; cmovae */

/* Cells the loops of the original visit: the bounds of 1018ce98..1018cf98. Used to size the case's buffers
 * and for the statistics, never as an expected value. With all 8 x87 registers in use at entry the first
 * fld (1018cebf) overflows: masked, it loads the indefinite QNaN, so fistp stores 0x80000000 (sar: 0xc0000000);
 * its fistp frees that register again, so the other three roundings are normal. */
static uint64_t cells_count(uint32_t bcx, uint32_t bcy, uint32_t br, uint32_t bs, uint32_t bias, uint32_t maxi,
                            uint32_t fcw, uint32_t depth, uint32_t *rows) {
    float cx = fbits(bcx), cy = fbits(bcy), r = fbits(br), s = fbits(bs);
    uint32_t y0 = umin32(bias + (depth >= 8u ? 0xc0000000u : floor_raw((cy - r) * s, fcw)), maxi);
    uint32_t x0 = umin32(floor_raw((cx - r) * s, fcw) + bias, maxi);
    uint32_t y1 = umin32(floor_raw(s * (cy + r), fcw) + bias, maxi);
    uint32_t x1 = umin32(floor_raw((cx + r) * s, fcw) + bias, maxi);
    uint32_t yend = y1 + 1u, xend = x1 + 1u, nr = y0 < yend ? yend - y0 : 0u, nc = x0 < xend ? xend - x0 : 0u;
    *rows = nr;
    return (uint64_t)nr * nc;
}

static float pick_cs(void) {
    static const float t[8] = {1.0f, 0.5f, 2.0f, 4.0f, 0.25f, 8.0f, 3.7f, 1.5f};
    uint32_t r = rn(10);
    return r < 8u ? t[r] : 0.1f + 20.0f * frand();
}
static int scale_usable(float s) {
    float a = fbits(bitsf(s) & 0x7fffffffu);
    return a >= 1e-3f && a <= 1e3f;
}
static float frac_pick(void) {
    switch (rn(6)) {
    case 0u: return 0.0f;
    case 1u: return 0.5f;
    case 2u: return 0.25f;
    case 3u: return 0.75f;
    default: return frand();
    }
}
static const uint32_t k_extreme[14] = {
    0x7fc00000u, 0xffc00000u, 0x7f800001u, /* NaNs (one signalling) */
    0x7f800000u, 0xff800000u,              /* +-inf */
    0x7149f2cau, 0xf149f2cau,              /* +-1e30 */
    0x4f32d05eu, 0xcf32d05eu,              /* +-3e9 */
    0x00000000u, 0x80000000u, 0x00000001u, /* +-0, smallest denormal */
    0x4b800001u, 0x4b189680u};             /* 16777218, 1e7 */

static void pick_centre(cells_case *k, float cs) {
    float s = fbits(k->b_scale), u, v;
    float bf = (int32_t)k->bias >= -64 && (int32_t)k->bias <= 64 ? (float)(int32_t)k->bias : 0.0f;
    uint32_t lim = k->maxidx < 64u ? k->maxidx : 64u, r = rn(100);
    if (r < 65u) { /* inside the grid, often on .0 / .5 / .25 */
        u = (float)((int32_t)rn(lim + 9u) - 4) + frac_pick();
        v = (float)((int32_t)rn(lim + 9u) - 4) + frac_pick();
    } else if (r < 75u) { /* exact .5 boundaries after scaling */
        u = (float)rn(lim + 1u) + 0.5f;
        v = (float)rn(lim + 1u) + (rn(2) ? 0.5f : 0.0f);
    } else if (r < 82u) {
        k->b_cx = rn(3) ? k_extreme[rn(14)] : bitsf(frand() * 50.0f);
        k->b_cy = rn(3) ? k_extreme[rn(14)] : bitsf(frand() * 50.0f);
        return;
    } else if (r < 90u) {
        u = -frand() * 100.0f;
        v = -frand() * 100.0f;
    } else {
        u = frand() * 2000.0f - 1000.0f;
        v = frand() * 2000.0f - 1000.0f;
    }
    if (scale_usable(s)) {
        k->b_cx = bitsf((u - bf) / s);
        k->b_cy = bitsf((v - bf) / s);
    } else {
        k->b_cx = bitsf(u * cs);
        k->b_cy = bitsf(v * cs);
    }
}

static uint32_t pick_radius(float cs, uint32_t bs) {
    float s = fbits(bs);
    uint32_t r = rn(100);
    if (r < 30u) return bitsf(frand() * 4.0f * cs);
    if (r < 55u) return bitsf((1.0f + frand() * 7.0f) * cs);
    if (r < 60u) return 0u;
    if (r < 62u) return 0x80000000u;
    if (r < 67u) return bitsf(-frand() * 4.0f * cs);
    if (r < 70u) return bitsf(1e-6f * cs);
    if (r < 73u) return 1u + rn(0x7fffffu); /* denormal */
    if (r < 77u) return nan_bits();
    if (r < 80u) return 0x7f800000u;
    if (r < 82u) return 0xff800000u;
    if (r < 88u) return bitsf(10.0f + frand() * 1e6f);
    if (r < 92u) return 0x7149f2cau; /* 1e30 */
    return scale_usable(s) ? bitsf((float)rn(9) * 0.5f / s) : bitsf(0.5f * (float)rn(9));
}

static void cells_params(cells_case *k) {
    float cs = pick_cs();
    uint32_t r, tries, rows;
    k->fcw = rn(2) ? k_fcw[0] : k_fcw[rn(5)];
    k->b_cs = bitsf(cs);
    r = rn(100);
    if (r < 72u) k->b_scale = bitsf(1.0f / cs);
    else if (r < 82u) k->b_scale = bitsf(frand() * 8.0f - 4.0f);
    else if (r < 85u) k->b_scale = rn(2) ? 0u : 0x80000000u;
    else if (r < 88u) k->b_scale = bitsf(-1.0f / cs);
    else if (r < 91u) k->b_scale = nan_bits();
    else if (r < 94u) k->b_scale = rn(2) ? 0x7f800000u : 0xff800000u;
    else if (r < 97u) k->b_scale = rnd();
    else k->b_scale = bitsf(1.0f / cs * (float)(1u << rn(4)) / (float)(1u << rn(4)));
    r = rn(100);
    k->bias = r < 70u ? (uint32_t)((int32_t)rn(17) - 8) : r < 85u ? 0u : r < 90u ? 0x7fffffffu - rn(4)
            : r < 95u ? 0x80000000u + rn(4) : rnd();
    r = rn(5); /* 0, 1: offset = bias cells, so that cell (x, y) of the loops lies at the circle's coordinates */
    k->b_off = r < 2u ? bitsf((int32_t)k->bias >= -64 && (int32_t)k->bias <= 64 ? (float)(int32_t)k->bias * cs : 0.0f)
             : r == 2u ? bitsf(cs * (float)((int32_t)rn(9) - 4) * 0.5f)
             : r == 3u ? bitsf(frand() * 100.0f - 50.0f) : rn(2) ? 0x80000000u : 1u + rn(0x7fffffu);
    r = rn(100);
    k->maxidx = r < 70u ? rn(65) : r < 85u ? rn(8) : r < 90u ? 0xffffffffu - rn(2) : r < 95u ? 0x7fffffffu + rn(2) : rnd();
    pick_centre(k, cs);
    k->b_r = pick_radius(cs, k->b_scale);
    for (tries = 0u;; ++tries) { /* bound the work: rows (each costs a pass even without cells) and cells */
        k->cells = cells_count(k->b_cx, k->b_cy, k->b_r, k->b_scale, k->bias, k->maxidx, k->fcw, k->depth, &rows);
        if (k->cells + rows <= CELLS_LIMIT) {
            break;
        }
        if (tries < 8u) {
            k->b_r = bitsf(frand() * 2.0f * cs);
        } else {
            k->maxidx = rn(33); /* at most 33 * 33 cells */
        }
    }
}

/* Alias cases: few cells, hits likely (radius NaN for the table-header case, so that it never appends). */
static void cells_alias_params(cells_case *k) {
    float cs = fbits(k->b_cs), u, v;
    k->maxidx = k->cat == CL_T ? rn(4) : rn(17);
    k->bias = (uint32_t)((int32_t)rn(9) - 4);
    k->b_scale = bitsf(1.0f / cs);
    u = (float)rn(k->maxidx + 1u) + frand();
    v = (float)rn(k->maxidx + 1u) + frand();
    k->b_cx = bitsf((u - (float)(int32_t)k->bias) * cs);
    k->b_cy = bitsf((v - (float)(int32_t)k->bias) * cs);
    k->b_off = bitsf((float)(int32_t)k->bias * cs);
    k->b_r = k->cat == CL_A3 ? nan_bits() : bitsf((0.5f + 2.5f * frand()) * cs);
}

/* A data buffer of nslots elements; [count, nslots) hold 0xee bytes (no element value the cores store). */
static uint32_t data_region(const cells_case *k, uint32_t nslots) {
    uint32_t region = ar_take(0x40u + 8u * nslots + 0x40u), data = region + 0x40u;
    if (nslots > k->count) {
        memset(NATIVE_GP(data + 8u * k->count), 0xee, 8u * (nslots - k->count));
    }
    return data;
}
static void put_grid(const cells_case *k) {
    native_wr32(k->grid + 0x10u, k->bias);
    native_wr32(k->grid + 0x14u, k->maxidx);
    native_wr32(k->grid + 0x1cu, k->b_off);
    native_wr32(k->grid + 0x20u, k->b_cs);
    native_wr32(k->grid + 0x24u, k->b_scale);
}
static void put_centre(const cells_case *k) {
    native_wr32(k->centre, k->b_cx);
    native_wr32(k->centre + 4u, k->b_cy);
}
static void put_arr(const cells_case *k) {
    native_wr32(k->arr, k->cap);
    native_wr32(k->arr + 4u, k->count);
    native_wr32(k->arr + 8u, k->data);
}

static void cells_layout(cells_case *k) {
    uint32_t bound = (uint32_t)k->cells, kk, m, s, region;
    ar_reset();
    memcpy(NATIVE_GP(TABLE_PAGE), g_table_pristine, 4096u);
    k->esp0 = g_stack_top - 4u * rn(4);
    switch (k->cat) {
    case CL_NORMAL:
        k->grid = ar_take(0x28u);
        k->centre = ar_take(8u);
        k->arr = ar_take(12u);
        m = rn(100);
        k->count = rn(8);
        if (m < 45u) {
            k->cap = k->count + bound + rn(16); /* room for every hit */
        } else if (m < 60u) {
            k->cap = k->count + rn(bound + 1u); /* fills up part way */
        } else if (m < 72u) {
            k->cap = k->count; /* exactly full */
        } else if (m < 82u) {
            k->cap = 0u;
            k->count = rn(4) == 0u ? rn(3) : 0u;
        } else if (m < 92u) {
            k->cap = 1u + rn(4);
            k->count = k->cap + 1u + rn(4); /* count > capacity */
        } else {
            k->cap = 0x80000000u + rn(0x7fffffffu);
        }
        k->data = data_region(k, k->count + bound + 140u);
        if (k->cap == 0u && rn(2)) {
            k->data = 0u;
        }
        put_grid(k);
        put_centre(k);
        put_arr(k);
        break;
    case CL_H: /* data slot [count] covers [arr-4, arr+4) or [arr, arr+8) */
        k->grid = ar_take(0x28u);
        k->centre = ar_take(8u);
        k->count = k->maxidx + 2u + rn(4); /* every later slot index (<= maxidx + 1) stays below the header */
        k->cap = k->count + 300u + rn(100);
        region = ar_take(0x20u + 8u * k->count + 0x40u);
        k->data = region + 0x20u;
        s = k->data + 8u * k->count;
        k->arr = rn(2) ? s + 4u : s;
        put_grid(k);
        put_centre(k);
        put_arr(k);
        break;
    case CL_C:
    case CL_G:
    case CL_T: /* data slot [count + kk] overlaps the centre, grid+0x1c..0x24 or the table */
        kk = k->cat == CL_T ? rn(3) : rn(4);
        k->count = k->cat == CL_T ? rn(8) : rn(6);
        k->cap = k->count + (k->cat == CL_T ? 100u : 300u + rn(100));
        if (k->cat != CL_G) {
            k->grid = ar_take(0x28u);
        }
        if (k->cat != CL_C) {
            k->centre = ar_take(8u);
        }
        k->arr = ar_take(12u);
        k->data = k->cat == CL_T ? TABLE_ADDR + rn(23) - 7u - 8u * (k->count + kk) : data_region(k, k->count + 300u);
        s = k->data + 8u * (k->count + kk);
        if (k->cat == CL_C) {
            k->centre = s + rn(15) - 7u;
        } else if (k->cat == CL_G) {
            k->grid = s + rn(15) - 7u - 0x1cu;
        }
        put_grid(k);
        put_centre(k);
        put_arr(k);
        break;
    case CL_A1A:
    case CL_A1B: /* the array header inside the grid: count = offset (+0x1c) or cell size (+0x20) */
        k->centre = ar_take(8u);
        k->count = rn(6);
        k->cap = k->count + 300u + rn(100);
        k->data = data_region(k, k->count + 300u);
        k->grid = ar_take(0x28u);
        if (k->cat == CL_A1A) {
            k->arr = k->grid + 0x18u;
            k->b_off = k->count;
            k->b_cs = k->data;
        } else {
            k->arr = k->grid + 0x1cu;
            k->cap = 0x3f800000u + rn(0x800000u);
            k->b_off = k->cap;
            k->b_cs = k->count;
            k->b_scale = k->data;
        }
        put_grid(k);
        put_centre(k);
        put_arr(k);
        break;
    case CL_A2A:
    case CL_A2B: /* the array header over the centre: count = centre.x or centre.y */
        k->grid = ar_take(0x28u);
        k->count = rn(6);
        k->cap = k->count + 300u + rn(100);
        k->data = data_region(k, k->count + 300u);
        region = ar_take(12u);
        k->arr = region;
        if (k->cat == CL_A2A) {
            k->centre = region + 4u;
            k->b_cx = k->count;
            k->b_cy = k->data;
        } else {
            k->centre = region;
            k->cap = 0x3f800000u + rn(0x800000u);
            k->b_cx = k->cap;
            k->b_cy = k->count;
        }
        put_grid(k);
        put_arr(k);
        put_centre(k);
        break;
    case CL_A3: /* the count field inside the table (radius NaN: no append) */
        k->grid = ar_take(0x28u);
        k->centre = ar_take(8u);
        k->arr = 0x1173e2fcu + 4u * rn(4);
        k->cap = native_rd32(k->arr);
        k->count = native_rd32(k->arr + 4u);
        k->data = native_rd32(k->arr + 8u);
        put_grid(k);
        put_centre(k);
        break;
    default: /* CL_A4: the centre inside the original's frame; cells_stack puts it there */
        k->grid = ar_take(0x28u);
        k->arr = ar_take(12u);
        k->count = rn(6);
        k->cap = k->count + 300u + rn(100);
        k->data = data_region(k, k->count + 300u);
        k->centre = k->esp0 - 0x48u + 4u * rn(17);
        put_grid(k);
        put_arr(k);
        break;
    }
    (void)ar_take(GUARD);
}

/* [esp0] return address, [esp0+4] centre, [esp0+8] radius, [esp0+0xc] array. */
static void cells_stack(const cells_case *k) {
    uint32_t args[3];
    args[0] = k->centre;
    args[1] = k->b_r;
    args[2] = k->arr;
    stack_prep(k->esp0, args, 3u);
    if (k->cat == CL_A4) {
        put_centre(k);
    }
}

/* The core as live_native_1018ce70 calls it (native_fp_default holds for every FCW and MXCSR used here). */
static __declspec(noinline) int run_native_cells(uint32_t grid, uint32_t esp0, native_cells_out *o) {
    int r = -1;
    __try {
        fp_setup();
        r = native_cells(NULL, grid, esp0, o);
        fp_capture();
    } __except (orig_filter(GetExceptionInformation())) {
        r = -1;
        fp_reset();
    }
    return r;
}

/* What the original reads again after a store (disassembly): the array header at every append (1018d079,
 * d07c, d08a, d160), grid+0x1c and +0x20 at every cell (cfeb, cff0), the centre at every cell (d013, d024),
 * the table at every row and cell (cfcb, d007), and its own frame [esp0-0x48, esp0+0x10). Also what a run from
 * the entry reads before the loop, since a hand-back re-runs the function: grid+0x10, +0x14 and +0x24 (1018ceb0,
 * ced6, cedd and the reads after them). */
static int slot_alias(const cells_case *k, uint32_t slot) {
    uint32_t stk = k->esp0 - 0x48u;
    return (uint64_t)slot + 8u > 0x100000000ull || ovl(slot, 8u, stk, 0x58u) || ovl(slot, 8u, k->arr, 12u) ||
           ovl(slot, 8u, k->grid + 0x10u, 0x18u) || ovl(slot, 8u, k->centre, 8u) || ovl(slot, 8u, TABLE_ADDR, 16u);
}
/* The count store (inc [edi+4], 1018d160) changes something re-read, or an input lies in the frame. */
static int upfront_alias(const cells_case *k) {
    uint32_t stk = k->esp0 - 0x48u;
    return ovl(k->arr + 4u, 4u, k->grid + 0x1cu, 8u) || ovl(k->arr + 4u, 4u, k->centre, 8u) ||
           ovl(k->arr + 4u, 4u, TABLE_ADDR, 16u) || ovl(k->grid + 0x10u, 0x18u, stk, 0x58u) ||
           ovl(k->centre, 8u, stk, 0x58u) || ovl(k->arr, 12u, stk, 0x58u);
}
static uint32_t res32(uint32_t addr) { /* the original's final dword in the case arena or the image page */
    uint32_t v = 0u;
    if (addr - g_ar <= g_ar_used - 4u) {
        memcpy(&v, g_res + (addr - g_ar), 4u);
    } else if (addr - TABLE_PAGE <= 0x1000u - 4u) {
        memcpy(&v, g_img_res + (addr - TABLE_PAGE), 4u);
    }
    return v;
}
/* After a delegation: the core changed only data slots in [count, cap), each to the original's value there. */
static int check_partial(const cells_case *k, uint32_t *nwritten) {
    uint64_t lo = (uint64_t)k->data + 8ull * k->count, hi = (uint64_t)k->data + 8ull * k->cap;
    uint32_t i, n = 0u;
    int bad = 0, pass;
    for (pass = 0; pass < 2; ++pass) {
        const uint8_t *now = pass == 0 ? g_arena : NATIVE_GP(TABLE_PAGE);
        const uint8_t *was = pass == 0 ? g_snap : g_img_snap, *orig = pass == 0 ? g_res : g_img_res;
        uint32_t base = pass == 0 ? g_ar : TABLE_PAGE, len = pass == 0 ? g_ar_used : 4096u;
        for (i = 0u; i < len; ++i) {
            uint64_t a = (uint64_t)base + i;
            if (now[i] == was[i]) {
                continue;
            }
            ++n;
            if (k->cap <= k->count || a < lo || a >= hi || now[i] != orig[i]) {
                if (!bad) {
                    rep("  delegated, but the core changed 0x%08x to %02x (before %02x, the original left %02x)\n",
                        (uint32_t)a, now[i], was[i], orig[i]);
                }
                bad = 1;
            }
        }
    }
    *nwritten = n;
    return bad;
}

static void cells_case_run(int it, cells_stats *st) {
    cells_case k;
    cpu_state so, sn;
    native_cells_out o;
    uint32_t r = rn(1000), rows = 0u, j, j0 = 0u, n_alloc, n_free, nw = 0u, hits = 0u, fi;
    int ok, nat, bad = 0, upfront, r_alloc, have_j0 = 0, reached, deleg_ok, stk_orig, stk_nat, stk_all, i;
    char head[768];

    memset(&k, 0, sizeof k);
    k.cat = r < 880u ? CL_NORMAL : r < 900u ? CL_H : r < 920u ? CL_C : r < 940u ? CL_G : r < 955u ? CL_T
          : r < 965u ? CL_A1A : r < 975u ? CL_A1B : r < 980u ? CL_A2A : r < 985u ? CL_A2B : r < 990u ? CL_A3 : CL_A4;
    k.depth = pick_depth();
    cells_params(&k);
    if (k.cat != CL_NORMAL) {
        cells_alias_params(&k);
    }
    cells_layout(&k);
    if (k.cat != CL_A4) { /* the bounds from the values in memory (the A4 original reads its own frame) */
        k.cells = cells_count(native_rd32(k.centre), native_rd32(k.centre + 4u), k.b_r, native_rd32(k.grid + 0x24u),
                              native_rd32(k.grid + 0x10u), native_rd32(k.grid + 0x14u), k.fcw, k.depth, &rows);
    }
    fp_case_setup((uint16_t)k.fcw, k.depth);
    g_in[0] = rnd();
    g_in[1] = k.grid;
    g_in[2] = rnd();
    g_in[3] = rnd();
    g_in[4] = 0u;
    g_in[5] = rnd();
    g_in[6] = rnd();
    g_in[7] = rnd();
    g_target = CELLS_ENTRY;
    g_esp0 = k.esp0;
    stack_pattern();
    cells_stack(&k);
    memcpy(g_stk_ready, NATIVE_GP(k.esp0 - STK_LO), sizeof g_stk_ready);
    memcpy(g_snap, g_arena, g_ar_used);
    memcpy(g_img_snap, NATIVE_GP(TABLE_PAGE), 4096u);
    sprintf(head, "0x1018ce70 iteration %d (%s): fcw=%04x x87 depth=%u mxcsr=%04x bias=0x%08x maxidx=0x%08x "
                  "offset=%08x cell=%08x scale=%08x centre=(%08x, %08x) radius=%08x cap=%u count=%u data=0x%08x "
                  "grid=0x%08x centre@0x%08x array@0x%08x esp0=0x%08x cells=%llu",
            it, k_cl_cat[k.cat], k.fcw, k.depth, g_mx_in, native_rd32(k.grid + 0x10u), native_rd32(k.grid + 0x14u),
            native_rd32(k.grid + 0x1cu), native_rd32(k.grid + 0x20u), native_rd32(k.grid + 0x24u),
            native_rd32(k.centre), native_rd32(k.centre + 4u), k.b_r, k.cap, k.count, k.data, k.grid, k.centre,
            k.arr, k.esp0, (unsigned long long)k.cells);

    heap_reset();
    ok = run_orig();
    save_state(&so);
    n_alloc = g_alloc_n;
    n_free = g_free_n;
    stk_orig = stack_above_same(k.esp0, k.esp0 + 0x10u);
    memcpy(g_res, g_arena, g_ar_used);
    memcpy(g_img_res, NATIVE_GP(TABLE_PAGE), 4096u);

    memcpy(g_arena, g_snap, g_ar_used);
    memcpy(NATIVE_GP(TABLE_PAGE), g_img_snap, 4096u);
    cells_stack(&k);
    heap_reset();
    memset(&o, 0, sizeof o);
    /* live_native.c native_fp_default: with ST7 in use (all 8 registers) the glue hands back before the core */
    nat = k.depth >= 8u ? 0 : run_native_cells(k.grid, k.esp0, &o);
    save_state(&sn);
    stk_nat = stack_above_same(k.esp0, k.esp0 + 0x10u);
    stk_all = memcmp(NATIVE_GP(k.esp0 - STK_LO), g_stk_ready, sizeof g_stk_ready) == 0;

    ++st->cases;
    for (fi = 0u; fi < 5u; ++fi) {
        st->fcw_n[fi] += k.fcw == k_fcw[fi];
    }
    st->x87_full += k.depth >= 7u;
    if (g_alloc_n != 0u || g_free_n != 0u) {
        rep("  the core called the allocator or free\n");
        bad = 1;
    }
    upfront = upfront_alias(&k);
    r_alloc = n_alloc != 0u || n_free != 0u;
    if (k.cap > k.count) {
        uint64_t lim = (uint64_t)k.count + k.cells + 1u; /* slots the loops can reach */
        for (j = k.count; j < k.cap && j < lim; ++j) {
            if (slot_alias(&k, k.data + 8u * j)) {
                j0 = j;
                have_j0 = 1;
                break;
            }
        }
    }
    if (k.cat == CL_H) { /* the first append stores into the header */
        reached = have_j0 && memcmp(g_res + (k.arr - g_ar), g_snap + (k.arr - g_ar), 12u) != 0;
    } else if (ok && !r_alloc && !upfront) {
        hits = res32(k.arr + 4u) - k.count;
        reached = have_j0 && hits > j0 - k.count;
    } else {
        reached = have_j0;
    }
    deleg_ok = r_alloc || !ok || upfront || reached || k.depth >= 8u;
    if (k.cat != CL_NORMAL) {
        ++st->alias;
        st->alias_deleg += nat == 0;
    }

    if (nat < 0) {
        rep("  the core raised 0x%08lx at eip 0x%08x (address 0x%08x); the original %s\n", (unsigned long)g_exc_code,
            g_exc_eip, g_exc_addr, ok ? "returned" : "raised too");
        bad = 1;
    } else if (nat == 0) {
        ++st->deleg;
        if (!deleg_ok) {
            rep("  the core delegated, but the original called no allocator, raised nothing and stored into no "
                "aliasing slot (%u appends)\n", hits);
            bad = 1;
        }
        bad |= check_partial(&k, &nw);
        if (!stk_all) {
            rep("  delegated, but the core changed the stack\n");
            bad = 1;
        }
        if (k.depth >= 8u) {
            ++st->d_st7;
        } else if (r_alloc) {
            ++st->d_alloc;
        } else if (!ok) {
            ++st->d_fault;
        } else if (upfront) {
            ++st->d_upfront;
        } else if (reached) {
            ++st->d_slot;
        }
        st->partial += nw != 0u;
    } else {
        ++st->compared;
        if (deleg_ok) {
            rep("  the core returned 1, but the original %s\n",
                r_alloc ? "called the allocator or free" : !ok ? "raised"
                : upfront ? "has an alias that only it handles" : "stored into a slot that aliases what it re-reads");
            bad = 1;
        }
        if (!ok) {
            rep("  the original raised 0x%08lx at eip 0x%08x (address 0x%08x)\n", (unsigned long)g_exc_code,
                g_exc_eip, g_exc_addr);
            bad = 1;
        } else {
            bad |= cmp_bytes("case memory", g_ar, g_res, g_arena, g_ar_used);
            bad |= cmp_bytes("image page 0x1173e000", TABLE_PAGE, g_img_res, NATIVE_GP(TABLE_PAGE), 4096u);
            if (!stk_orig || !stk_nat) {
                rep("  stack above the final ESP changed (original %s, native %s)\n", stk_orig ? "kept" : "changed",
                    stk_nat ? "kept" : "changed");
                bad = 1;
            }
            bad |= cmp_u32("EAX", so.r[0], o.eax);
            bad |= cmp_u32("ECX", so.r[1], o.ecx);
            bad |= cmp_u32("EDX", so.r[2], o.edx);
            bad |= cmp_u32("EBX", so.r[3], g_in[3]);
            bad |= cmp_u32("ESP", so.r[4], k.esp0 + 0x10u);
            bad |= cmp_u32("EBP", so.r[5], g_in[5]);
            bad |= cmp_u32("ESI", so.r[6], g_in[6]);
            bad |= cmp_u32("EDI", so.r[7], g_in[7]);
            bad |= cmp_u32("EFLAGS & 0x8d5", so.fl & FLAGS_MASK, sub_flags(o.cmp_a, o.cmp_b));
            for (i = 0; i < 8; ++i) {
                bad |= cmp_xmm(i, so.xmm[i], i < 7 && (o.xmm_mask >> i & 1u) != 0u ? o.xmm[i] : g_xmm_in + 16 * i);
            }
            bad |= cmp_fp(&so, &sn);
        }
        st->rows0 += k.cat != CL_A4 && rows == 0u;
        st->nocells += k.cat != CL_A4 && rows != 0u && k.cells == 0u;
        st->cells += k.cells;
        st->hits += hits;
        st->with_hits += hits != 0u;
    }
    if (bad) {
        ++st->mismatches;
        rep_print(head);
    } else {
        rep_clear();
    }
    if ((it & 7) == 0 && k.cat != CL_A4 && k.cells + rows <= 40u) { /* coverage sample, stepped, not compared */
        memcpy(g_arena, g_snap, g_ar_used);
        memcpy(NATIVE_GP(TABLE_PAGE), g_img_snap, 4096u);
        cells_stack(&k);
        heap_reset();
        run_orig_stepped(CELLS_ENTRY, CELLS_END, g_cov_cells);
        ++st->stepped;
    }
}

/* ==== recorded calls (cases mode) ==========================================================================
 * test_native32.exe <image.bin> cases <file>: every call of a NATIVE function that live.exe --native-capture
 * recorded (native_cases.h) runs twice, as the original bytes and as the native core, from the recorded
 * registers, XMM0-7, MXCSR, x87 state and guest bytes, and is judged as a random case of its function is. The
 * recorded ranges go to their own addresses when this process has them free, else all of them one offset away
 * (the frame, ESP and every recorded pointer to them moved with them): one offset keeps every distance and
 * overlap between them. An image range (NATIVE_RANGE_IMAGE: the table 0x1173e300) is never moved; its recorded
 * bytes must be this image's. Memory compared: every byte of the mapped 64 KiB blocks (the ranges, filled
 * around with a pattern) except the stack below the final ESP. */
#define REC_MARGIN 0x4000u /* stack below the recorded ESP: the original's frame, its calls of the stubs, an exception */
#define BLOCK 0x10000u

typedef struct rec_run {
    uint32_t lo, hi; /* mapped [lo, hi), 64 KiB aligned */
    uint8_t *snap, *res;
} rec_run;

typedef struct rec_stats {
    int cases, own, moved, unmapped, image_differs, mismatches, compared, handed_back, with_blocks, grows, appends;
    unsigned long long blocks;
} rec_stats;

static rec_run *g_runs;
static uint32_t g_nruns, g_runs_cap;

static void rec_unmap(void) {
    uint32_t i;
    for (i = 0u; i < g_nruns; ++i) {
        VirtualFree(NATIVE_GP(g_runs[i].lo), 0u, MEM_RELEASE);
        free(g_runs[i].snap);
        free(g_runs[i].res);
    }
    g_nruns = 0u;
}

static int block_free(uint32_t b) {
    MEMORY_BASIC_INFORMATION mbi;
    uint32_t a = b * BLOCK;
    if (b == 0u || b >= 0xffffu || VirtualQuery((void *)(uintptr_t)a, &mbi, sizeof mbi) == 0u) {
        return 0;
    }
    return mbi.State == MEM_FREE && (uint64_t)(uintptr_t)mbi.BaseAddress + mbi.RegionSize >= (uint64_t)a + BLOCK;
}

/* The 64 KiB blocks [lo, hi) of the case moved by delta, as an ascending list of block numbers; 0 when a range
 * would leave the 32-bit space. */
static uint32_t *g_blocks;
static uint32_t g_nblocks, g_blocks_cap;

static void add_blocks(uint64_t lo, uint64_t hi) {
    uint32_t b;
    for (b = (uint32_t)(lo / BLOCK); (uint64_t)b * BLOCK < hi; ++b) {
        if (g_nblocks == g_blocks_cap) {
            g_blocks_cap = g_blocks_cap != 0u ? 2u * g_blocks_cap : 256u;
            g_blocks = realloc(g_blocks, g_blocks_cap * sizeof *g_blocks);
            if (g_blocks == NULL) fatal("out of memory");
        }
        g_blocks[g_nblocks++] = b;
    }
}

static int u32_order(const void *a, const void *b) {
    uint32_t x = *(const uint32_t *)a, y = *(const uint32_t *)b;
    return x < y ? -1 : x > y ? 1 : 0;
}

static int case_blocks(const native_case_head *h, const native_case_range *const *rg, uint32_t delta) {
    uint32_t i, n = 0u;
    uint64_t esp = (uint64_t)((h->r[4] + delta) & 0xffffffffu);
    g_nblocks = 0u;
    for (i = 0u; i < h->n_ranges; ++i) {
        uint64_t lo;
        if (rg[i]->flags & (NATIVE_RANGE_IMAGE | NATIVE_RANGE_FIXED)) continue;
        lo = (uint64_t)rg[i]->addr + delta;
        if (lo >= 0x100000000ull) lo -= 0x100000000ull;
        if (lo + rg[i]->len > 0xffff0000ull || lo < BLOCK) return 0;
        add_blocks(lo, lo + rg[i]->len);
    }
    if (esp < BLOCK + REC_MARGIN || esp > 0xffff0000ull) return 0;
    add_blocks(esp - REC_MARGIN, esp + 4u);
    qsort(g_blocks, g_nblocks, sizeof *g_blocks, u32_order);
    for (i = 0u; i < g_nblocks; ++i) {
        if (n == 0u || g_blocks[n - 1u] != g_blocks[i]) g_blocks[n++] = g_blocks[i];
    }
    g_nblocks = n;
    for (i = 0u; i < n; ++i) {
        if (!block_free(g_blocks[i])) return 0;
    }
    return 1;
}

static int map_blocks(void) {
    uint32_t i = 0u;
    while (i < g_nblocks) {
        uint32_t j = i + 1u, lo = g_blocks[i] * BLOCK, size;
        while (j < g_nblocks && g_blocks[j] == g_blocks[j - 1u] + 1u) ++j;
        size = (g_blocks[j - 1u] - g_blocks[i] + 1u) * BLOCK;
        if (VirtualAlloc(NATIVE_GP(lo), size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) != NATIVE_GP(lo)) {
            rec_unmap();
            return 0;
        }
        if (g_nruns == g_runs_cap) {
            g_runs_cap = g_runs_cap != 0u ? 2u * g_runs_cap : 16u;
            g_runs = realloc(g_runs, g_runs_cap * sizeof *g_runs);
            if (g_runs == NULL) fatal("out of memory");
        }
        g_runs[g_nruns].lo = lo;
        g_runs[g_nruns].hi = lo + size;
        g_runs[g_nruns].snap = malloc(size);
        g_runs[g_nruns].res = malloc(size);
        if (g_runs[g_nruns].snap == NULL || g_runs[g_nruns].res == NULL) fatal("out of memory");
        ++g_nruns;
        i = j;
    }
    return 1;
}

static void runs_copy(int what) { /* 0: snapshot, 1: result, 2: restore the snapshot */
    uint32_t i;
    for (i = 0u; i < g_nruns; ++i) {
        uint8_t *mem = NATIVE_GP(g_runs[i].lo);
        uint32_t len = g_runs[i].hi - g_runs[i].lo;
        if (what == 0) memcpy(g_runs[i].snap, mem, len);
        else if (what == 1) memcpy(g_runs[i].res, mem, len);
        else memcpy(mem, g_runs[i].snap, len);
    }
}

/* The original's final dword at addr (0 outside the mapped blocks; the image page is not written by a compared run). */
static uint32_t rec_res32(uint32_t addr) {
    uint32_t i, v = 0u;
    for (i = 0u; i < g_nruns; ++i) {
        if (addr >= g_runs[i].lo && (uint64_t)addr + 4u <= g_runs[i].hi) {
            memcpy(&v, g_runs[i].res + (addr - g_runs[i].lo), 4u);
        }
    }
    return v;
}

/* Bytes of the blocks where `against` (0 the snapshot, 1 the original's result) and memory now differ: outside
 * [lo, hi), or with `inside` set only in it; reports the first. */
static int rec_cmp(const char *what, int against, uint32_t lo, uint32_t hi, int inside) {
    uint32_t i, n = 0u, first = 0u;
    uint8_t was = 0u, now = 0u;
    for (i = 0u; i < g_nruns; ++i) {
        const uint8_t *ref = against == 0 ? g_runs[i].snap : g_runs[i].res, *mem = NATIVE_GP(g_runs[i].lo);
        uint32_t k, len = g_runs[i].hi - g_runs[i].lo;
        for (k = 0u; k < len; ++k) {
            uint32_t a = g_runs[i].lo + k;
            if ((a >= lo && a < hi) != (inside != 0)) continue;
            if (ref[k] != mem[k]) {
                if (n++ == 0u) {
                    first = a;
                    was = ref[k];
                    now = mem[k];
                }
            }
        }
    }
    if (n != 0u) {
        rep("  %s: %u bytes differ, first at 0x%08x: %s %02x, native %02x\n", what, n, first,
            against == 0 ? "before" : "original", was, now);
    }
    return n != 0u;
}

/* After a hand-back: the core changed only data slots in [count, cap), each to the original's value there. */
static int rec_partial(const cells_case *k) {
    uint64_t lo = (uint64_t)k->data + 8ull * k->count, hi = (uint64_t)k->data + 8ull * k->cap;
    uint32_t i;
    for (i = 0u; i < g_nruns; ++i) {
        const uint8_t *mem = NATIVE_GP(g_runs[i].lo);
        uint32_t j, len = g_runs[i].hi - g_runs[i].lo;
        for (j = 0u; j < len; ++j) {
            uint64_t a = (uint64_t)g_runs[i].lo + j;
            if (mem[j] != g_runs[i].snap[j] && (k->cap <= k->count || a < lo || a >= hi || mem[j] != g_runs[i].res[j])) {
                rep("  handed back, but the core changed 0x%08x to %02x (before %02x, the original left %02x)\n",
                    (uint32_t)a, mem[j], g_runs[i].snap[j], g_runs[i].res[j]);
                return 1;
            }
        }
    }
    return 0;
}

static void rec_dxt(const native_case_head *h, const char *head, rec_stats *st) {
    native_dxt1_plan p;
    uint8_t row3[16], want[16];
    uint32_t esp0 = g_esp0, ctx = g_in[1], range = native_rd32(g_esp0 + 4u), dead = esp0 - REC_MARGIN;
    int ok, nst, ran = 0, bad = 0, i;
    cpu_state so, sn;
    heap_reset();
    ok = run_orig();
    save_state(&so);
    runs_copy(1);
    runs_copy(2);
    nst = run_native_dxt(ctx, range, esp0, &p, row3, &ran);
    save_state(&sn);
    if (nst < 0) {
        rep("  the core raised 0x%08lx at eip 0x%08x (address 0x%08x)\n", (unsigned long)g_exc_code, g_exc_eip, g_exc_addr);
        bad = 1;
    } else if (nst != 2) {
        ++st->handed_back;
        bad |= rec_cmp("handed back, but the core wrote memory", 0, 0u, 0u, 0);
    } else if (!ok) {
        rep("  the original raised 0x%08lx at eip 0x%08x (address 0x%08x)\n", (unsigned long)g_exc_code, g_exc_eip,
            g_exc_addr);
        bad = 1;
    } else {
        ++st->compared;
        st->with_blocks += ran;
        st->blocks += (unsigned long long)p.strips * p.blocks;
        bad |= rec_cmp("memory", 1, dead, esp0 + 8u, 0);
        bad |= rec_cmp("the stack below the final ESP, which the core never writes", 0, dead, esp0 + 8u, 1);
        bad |= cmp_u32("EAX", so.r[0], range);
        bad |= cmp_u32("ECX", so.r[1], ctx);
        bad |= cmp_u32("EDX", so.r[2], p.width);
        bad |= cmp_u32("EBX", so.r[3], g_in[3]);
        bad |= cmp_u32("ESP", so.r[4], esp0 + 8u);
        bad |= cmp_u32("EBP", so.r[5], g_in[5]);
        bad |= cmp_u32("ESI", so.r[6], g_in[6]);
        bad |= cmp_u32("EDI", so.r[7], g_in[7]);
        bad |= cmp_u32("EFLAGS & 0x8d5", so.fl & FLAGS_MASK, add_flags(esp0 - 0x98u, 0x98u));
        for (i = 0; i < 8; ++i) {
            memcpy(want, i == 0 && ran ? row3 : h->xmm[i], 16u);
            bad |= cmp_xmm(i, so.xmm[i], want);
        }
        bad |= cmp_fp(&so, &sn);
    }
    if (bad) {
        ++st->mismatches;
        rep_print(head);
    } else {
        rep_clear();
    }
}

static void rec_cells(const native_case_head *h, const char *head, rec_stats *st) {
    cells_case k;
    cpu_state so, sn;
    native_cells_out o;
    uint32_t fcw = (uint32_t)h->fx[0] | (uint32_t)h->fx[1] << 8, top = ((uint32_t)h->fx[3] >> 3) & 7u;
    uint32_t rows = 0u, j, j0 = 0u, n_alloc, n_free, hits = 0u, dead;
    int st7 = (h->fx[4] >> ((top + 7u) & 7u)) & 1, fp_default, ok, nat, bad = 0, upfront, r_alloc, have_j0 = 0;
    int reached, deleg_ok, i;
    memset(&k, 0, sizeof k);
    k.esp0 = g_esp0;
    k.grid = g_in[1];
    k.centre = native_rd32(k.esp0 + 4u);
    k.b_r = native_rd32(k.esp0 + 8u);
    k.arr = native_rd32(k.esp0 + 0xcu);
    k.cap = native_rd32(k.arr);
    k.count = native_rd32(k.arr + 4u);
    k.data = native_rd32(k.arr + 8u);
    k.fcw = fcw;
    k.depth = st7 ? 8u : 0u;
    k.cells = cells_count(native_rd32(k.centre), native_rd32(k.centre + 4u), k.b_r, native_rd32(k.grid + 0x24u),
                          native_rd32(k.grid + 0x10u), native_rd32(k.grid + 0x14u), fcw, k.depth, &rows);
    dead = k.esp0 - REC_MARGIN;
    /* live_native.c native_fp_default */
    fp_default = (h->mxcsr & ~0x3fu) == 0x1f80u && (fcw & 0x3fu) == 0x3fu && !st7;
    heap_reset();
    ok = run_orig();
    save_state(&so);
    n_alloc = g_alloc_n;
    n_free = g_free_n;
    runs_copy(1);
    runs_copy(2);
    heap_reset();
    memset(&o, 0, sizeof o);
    nat = fp_default ? run_native_cells(k.grid, k.esp0, &o) : 0;
    save_state(&sn);
    if (g_alloc_n != 0u || g_free_n != 0u) {
        rep("  the core called the allocator or free\n");
        bad = 1;
    }
    upfront = upfront_alias(&k);
    r_alloc = n_alloc != 0u || n_free != 0u;
    st->grows += r_alloc;
    if (k.cap > k.count) {
        uint64_t lim = (uint64_t)k.count + k.cells + 1u;
        for (j = k.count; j < k.cap && j < lim; ++j) {
            if (slot_alias(&k, k.data + 8u * j)) {
                j0 = j;
                have_j0 = 1;
                break;
            }
        }
    }
    if (ok && !r_alloc && !upfront) {
        hits = rec_res32(k.arr + 4u) - k.count;
        reached = have_j0 && hits > j0 - k.count;
    } else {
        reached = have_j0;
    }
    deleg_ok = r_alloc || !ok || upfront || reached || !fp_default;
    if (nat < 0) {
        rep("  the core raised 0x%08lx at eip 0x%08x (address 0x%08x); the original %s\n", (unsigned long)g_exc_code,
            g_exc_eip, g_exc_addr, ok ? "returned" : "raised too");
        bad = 1;
    } else if (nat == 0) {
        ++st->handed_back;
        if (!deleg_ok) {
            rep("  handed back, but the original called no allocator, raised nothing and stored into no aliasing slot "
                "(%u appends)\n", hits);
            bad = 1;
        }
        bad |= rec_partial(&k);
    } else {
        ++st->compared;
        if (deleg_ok) {
            rep("  the core returned 1, but the original %s\n", r_alloc ? "called the allocator or free" : !ok ? "raised"
                : upfront ? "has an alias that only it handles" : "stored into a slot that aliases what it re-reads");
            bad = 1;
        }
        if (!ok) {
            rep("  the original raised 0x%08lx at eip 0x%08x (address 0x%08x)\n", (unsigned long)g_exc_code, g_exc_eip,
                g_exc_addr);
            bad = 1;
        } else {
            bad |= rec_cmp("memory", 1, dead, k.esp0 + 0x10u, 0);
            bad |= rec_cmp("the stack below the final ESP, which the core never writes", 0, dead, k.esp0 + 0x10u, 1);
            bad |= cmp_u32("EAX", so.r[0], o.eax);
            bad |= cmp_u32("ECX", so.r[1], o.ecx);
            bad |= cmp_u32("EDX", so.r[2], o.edx);
            bad |= cmp_u32("EBX", so.r[3], g_in[3]);
            bad |= cmp_u32("ESP", so.r[4], k.esp0 + 0x10u);
            bad |= cmp_u32("EBP", so.r[5], g_in[5]);
            bad |= cmp_u32("ESI", so.r[6], g_in[6]);
            bad |= cmp_u32("EDI", so.r[7], g_in[7]);
            bad |= cmp_u32("EFLAGS & 0x8d5", so.fl & FLAGS_MASK, sub_flags(o.cmp_a, o.cmp_b));
            for (i = 0; i < 8; ++i) {
                bad |= cmp_xmm(i, so.xmm[i], i < 7 && (o.xmm_mask >> i & 1u) != 0u ? o.xmm[i] : h->xmm[i]);
            }
            bad |= cmp_fp(&so, &sn);
        }
        st->appends += (int)hits;
    }
    if (bad) {
        ++st->mismatches;
        rep_print(head);
    } else {
        rep_clear();
    }
}

/* ==== 0x1156d710: the read-back texels' grid counts (tile_feedback.h) ====================================
 * The core runs from one of the function's four resume points to where it hands back (DONE, PUSH or COUNT); the
 * original bytes then run on from there to the call that follows DONE, `call [eax+0x9c]` through the object at
 * 0x120f5ccc, whose method +0x9c this harness makes seg_stop: native, then original, as live.exe runs the stand-in
 * and then the lifted function. That is compared with the original bytes run from the resume point to the same
 * call: every byte of the case's blocks except the stack below the final ESP (S - 4), the harness heap the
 * allocator stub hands out and the allocator and free calls, EAX..EDI, ESP, CF PF AF ZF SF OF, XMM0-7, MXCSR and the
 * x87 state. 0x100eaf40 (the array's push) runs from its original bytes; its grow calls the stubs. A resume point
 * the core declines must leave memory as it was. [S+0x20], the function's return address, is made seg_stop's
 * address, so that the path for no mapped texture (0x1156d74f: the epilogue and `ret 8`) ends there too. */
#define TILES_LO 0x1156d710u
#define TILES_HI 0x1156d9b2u /* one past `ret 8` at 0x1156d9af */
#define PUSH_LO 0x100eaf40u
#define PUSH_HI 0x100eb017u /* one past `ret 4` at 0x100eb014 */
#define DEVICE_PAGE 0x120f5000u
#define DEVICE_OBJ 0x120f5d00u /* [0x120f5ccc] = DEVICE_OBJ, [DEVICE_OBJ] = DEVICE_VT, [DEVICE_VT + 0x9c] = seg_stop */
#define DEVICE_VT 0x120f5d10u

static uint32_t g_in_fl;

/* Runs the guest from g_target with ESP = g_esp0, registers g_in (ESP aside), EFLAGS g_in_fl and the FP state
 * fp_setup loads, without a call: the run ends when the guest reaches seg_stop. */
static __declspec(naked) void jump_guest(void) {
    __asm {
        pushad
        pushfd
        cld
        call fp_setup
        mov g_host_esp, esp
        push g_in_fl
        popfd
        mov esp, g_esp0
        mov eax, dword ptr [g_in]
        mov ecx, dword ptr [g_in+4]
        mov edx, dword ptr [g_in+8]
        mov ebx, dword ptr [g_in+12]
        mov ebp, dword ptr [g_in+20]
        mov esi, dword ptr [g_in+24]
        mov edi, dword ptr [g_in+28]
        jmp dword ptr [g_target]
    }
}

/* The guest's call [eax+0x9c] (or its ret 8) lands here: the registers and EFLAGS as the guest has them. */
static __declspec(naked) void seg_stop(void) {
    __asm {
        mov dword ptr [g_out+16], esp
        mov dword ptr [g_out], eax
        mov dword ptr [g_out+4], ecx
        mov dword ptr [g_out+8], edx
        mov dword ptr [g_out+12], ebx
        mov dword ptr [g_out+20], ebp
        mov dword ptr [g_out+24], esi
        mov dword ptr [g_out+28], edi
        pushfd
        pop dword ptr [g_out_fl]
        mov esp, g_host_esp
        call fp_capture
        popfd
        popad
        ret
    }
}

static __declspec(noinline) int run_seg(uint32_t eip, const uint32_t r[8], uint32_t fl) {
    int ok = 1;
    memcpy(g_in, r, sizeof g_in);
    g_esp0 = r[4];
    g_target = eip;
    g_in_fl = 0x202u | (fl & FLAGS_MASK);
    __try {
        jump_guest();
    } __except (orig_filter(GetExceptionInformation())) {
        ok = 0;
    }
    if (!ok) {
        fp_reset();
    }
    return ok;
}

static __declspec(noinline) int run_native_tiles(uint32_t eip, const uint32_t r[8], native_tiles_out *o) {
    int st = 1;
    __try {
        if (!native_tiles_run(NULL, eip, r, o)) {
            st = 0;
        }
    } __except (orig_filter(GetExceptionInformation())) {
        st = -1;
    }
    return st;
}

typedef struct tiles_stats {
    int cases, mismatches, compared, raised, handed_back, at[4], stop[3], own, moved, unmapped, image_differs, grows, kinds[24];
    unsigned long long texels, pushes;
} tiles_stats;

static uint8_t g_heap_res[0x10000];
static uint32_t g_heap_res_used, g_res_alloc_n, g_res_free_n, g_res_alloc_size[4], g_res_free_ptr[4];

/* The case: memory in g_runs (snapshot taken), registers r at the resume point `entry` (ESP = S), flags fl. */
static void tiles_compare(uint32_t entry, const uint32_t r[8], uint32_t fl, const char *head, tiles_stats *st) {
    native_tiles_out o;
    cpu_state so, sn;
    DWORD oc = 0u;
    uint32_t S = r[4], ofl, i, oe = 0u, oa = 0u;
    int nat, ok, ok2, bad = 0, k = native_tiles_entry(entry);
    ++st->at[k < 0 ? 0 : k];
    heap_reset();
    nat = run_native_tiles(entry, r, &o);
    if (nat < 0) {
        rep("  the core raised 0x%08lx at eip 0x%08x (address 0x%08x)\n", (unsigned long)g_exc_code, g_exc_eip, g_exc_addr);
        bad = 1;
    } else if (nat == 0) {
        ++st->handed_back;
        bad |= rec_cmp("declined, but the core wrote memory", 0, 0u, 0u, 0);
    } else {
        runs_copy(2);
        heap_reset();
        ok = run_seg(entry, r, fl);
        save_state(&so);
        oc = g_exc_code;
        oe = g_exc_eip;
        oa = g_exc_addr;
        runs_copy(1);
        g_heap_res_used = g_heap_used < sizeof g_heap_res ? g_heap_used : (uint32_t)sizeof g_heap_res;
        memcpy(g_heap_res, g_heap, g_heap_res_used);
        g_res_alloc_n = g_alloc_n;
        g_res_free_n = g_free_n;
        memcpy(g_res_alloc_size, g_alloc_size, sizeof g_alloc_size);
        memcpy(g_res_free_ptr, g_free_ptr, sizeof g_free_ptr);
        st->grows += g_alloc_n != 0u;
        runs_copy(2);
        heap_reset();
        (void)run_native_tiles(entry, r, &o);
        ofl = o.fl_add ? add_flags(o.fl_a, o.fl_b) : sub_flags(o.fl_a, o.fl_b);
        ok2 = run_seg(o.eip, o.r, ofl);
        save_state(&sn);
        if (!ok && !ok2 && oc == g_exc_code && oe == g_exc_eip && oa == g_exc_addr) {
            /* the case's input makes the original fault: the composition must fault at the same instruction and
             * address, with memory as the original left it (registers at the fault are not compared) */
            ++st->raised;
            bad |= rec_cmp("memory at the fault", 1, S - REC_MARGIN, S - 4u, 0);
            bad |= cmp_u32("allocator calls", g_res_alloc_n, g_alloc_n);
            bad |= cmp_u32("free calls", g_res_free_n, g_free_n);
        } else if (!ok) {
            rep("  the original raised 0x%08lx at eip 0x%08x (address 0x%08x)\n", (unsigned long)oc, oe, oa);
            if (!ok2) {
                rep("  the composition raised 0x%08lx at eip 0x%08x (address 0x%08x)\n", (unsigned long)g_exc_code,
                    g_exc_eip, g_exc_addr);
            }
            bad = 1;
        } else if (!ok2) {
            rep("  the original, run on from the core's 0x%08x, raised 0x%08lx at eip 0x%08x (address 0x%08x)\n", o.eip,
                (unsigned long)g_exc_code, g_exc_eip, g_exc_addr);
            bad = 1;
        } else {
            ++st->compared;
            ++st->stop[o.eip == NATIVE_TILES_DONE_A || o.eip == NATIVE_TILES_DONE_B ? 0 :
                       o.eip == NATIVE_TILES_PUSH_A || o.eip == NATIVE_TILES_PUSH_B ? 1 : 2];
            st->texels += o.texels;
            st->pushes += o.pushes;
            bad |= rec_cmp("memory", 1, S - REC_MARGIN, S - 4u, 0);
            for (i = 0u; i < 8u; ++i) {
                static const char *const names[8] = {"EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI"};
                bad |= cmp_u32(names[i], so.r[i], sn.r[i]);
            }
            bad |= cmp_u32("EFLAGS & 0x8d5", so.fl & FLAGS_MASK, sn.fl & FLAGS_MASK);
            for (i = 0u; i < 8u; ++i) {
                bad |= cmp_xmm((int)i, so.xmm[i], sn.xmm[i]);
            }
            bad |= cmp_fp(&so, &sn);
            bad |= cmp_u32("allocator calls", g_res_alloc_n, g_alloc_n);
            bad |= cmp_u32("free calls", g_res_free_n, g_free_n);
            for (i = 0u; i < 4u && i < g_alloc_n; ++i) {
                bad |= cmp_u32("allocator size", g_res_alloc_size[i], g_alloc_size[i]);
            }
            for (i = 0u; i < 4u && i < g_free_n; ++i) {
                bad |= cmp_u32("freed pointer", g_res_free_ptr[i], g_free_ptr[i]);
            }
            bad |= cmp_u32("heap bytes handed out", g_heap_res_used,
                           g_heap_used < sizeof g_heap_res ? g_heap_used : (uint32_t)sizeof g_heap_res);
            if (g_heap_res_used == (g_heap_used < sizeof g_heap_res ? g_heap_used : (uint32_t)sizeof g_heap_res)) {
                bad |= cmp_bytes("heap", (uint32_t)(uintptr_t)g_heap, g_heap_res, g_heap, g_heap_res_used);
            }
        }
    }
    if (bad) {
        ++st->mismatches;
        rep("  core: %s at 0x%08x, %u texels, %u pushes; registers in", nat > 0 ? "handed back" : "declined", o.eip,
            nat > 0 ? o.texels : 0u, nat > 0 ? o.pushes : 0u);
        for (i = 0u; i < 8u; ++i) rep(" %08x", r[i]);
        rep("\n");
        rep_print(head);
    } else {
        rep_clear();
    }
}

/* ---- randomised cases: the frame in this thread's stack (as for the other functions' cases, so that a fault of
 * the guest unwinds), the case's buffers in one 128 KiB block; both are compared. Aliases only put cells or slots
 * over kept fields whose change the walk survives (the saved registers, the scratch dword, the object's count,
 * capacity, size and data's low half, the low halves of the table's fields and its padding, the texels). */
#define TREG_SIZE 0x20000u
#define TSTK_BELOW (REC_MARGIN + 0x200u)
#define TSTK_ABOVE 0x40u
static uint32_t g_treg, g_thp;
static rec_run g_trun[2];

static uint32_t t_take(uint32_t n, uint32_t align) {
    uint32_t a = (g_thp + 4u * rn(4) + align - 1u) & ~(align - 1u);
    if ((uint64_t)a + n > (uint64_t)g_treg + TREG_SIZE - 64u) {
        fatal("0x1156d710 case block full (%u bytes more)", n);
    }
    g_thp = a + n;
    return a;
}

static uint16_t t_count(void) {
    static const uint16_t k[] = {0u, 0u, 0u, 0u, 0u, 1u, 2u, 3u, 0xfffdu, 0xfffeu, 0xffffu, 0x7fffu};
    return rn(4) == 0u ? (uint16_t)rnd() : k[rn(sizeof k / sizeof k[0])];
}

/* A texel naming cell (x, y) of grid b3 - 1 in byte order A (swap 0) or B. */
static uint32_t t_texel(uint32_t b3, uint32_t x, uint32_t y, int swap) {
    uint32_t lo = x & 0xffu, mid = (y & 0xffu), hi = ((x >> 8) & 0xfu) | ((y >> 8) & 0xfu) << 4;
    return swap ? (hi | mid << 8 | lo << 16 | b3 << 24) : (lo | mid << 8 | hi << 16 | b3 << 24);
}

/* Runs of equal texels, which the core applies in one step: in every second case a texel repeats the one before it
 * in its row 7 times in 8. From a sequence of its own, so that every other draw stays. */
static void t_runs(uint32_t tex, uint32_t width, uint32_t rows, uint32_t pitchd, uint32_t n) {
    uint32_t q = n * 2654435761u, i, c;
    for (i = 0u; (n & 1u) != 0u && i < rows; ++i) {
        for (c = 1u; c < width; ++c) {
            const uint32_t a = tex + 4u * (i * pitchd + c);
            q = q * 1664525u + 1013904223u;
            if ((q >> 29) != 0u) {
                native_wr32(a, native_rd32(a - 4u));
            }
        }
    }
}

static void tiles_case(int it, tiles_stats *st) {
    uint32_t at = rn(4), swap = at >= 2u, kind = rn(24), S, obj, grids, count, reach, i, tex, width, rows, pitchd;
    uint32_t cap, size, data, gw[256], gh[256], gc[256], r[8], fl, rows_at = swap ? 0x10u : 0x18u, width_at = swap ? 0x18u : 0x10u;
    char head[256];
    ++st->cases;
    ++st->kinds[kind];
    for (i = 0u; i < TREG_SIZE; i += 4u) native_wr32(g_treg + i, rnd());
    for (i = g_trun[1].lo; i < g_trun[1].hi; i += 4u) native_wr32(i, rnd());
    S = g_stack_top - 4u * rn(64);
    g_thp = g_treg + 0x40u;
    width = rn(8) == 0u ? 0u : 1u + rn(20);
    if ((at & 1u) != 0u && width == 0u) width = 1u + rn(4);
    rows = 1u + rn(6);
    pitchd = width + rn(3);
    if (kind == 14u && width > 1u) pitchd = rn(width); /* rows that overlap */
    count = rn(10) == 0u ? 255u + rn(40) : rn(7);
    reach = count < 255u ? count : 255u;
    grids = t_take(16u * reach + 4u, 4u);
    for (i = 0u; i < reach; ++i) {
        uint32_t e = grids + 16u * i, n, j;
        if (i >= 8u) { /* many grids: the texels name only the first 8, the others hold no cells */
            gw[i] = gh[i] = gc[i] = 0u;
            native_wr32(e, rnd());
            native_wr32(e + 4u, rn(2) ? 0u : rnd());
            native_wr32(e + 8u, 0u);
            continue;
        }
        gw[i] = rn(6) == 0u ? 0u : 1u + rn(10);
        gh[i] = rn(6) == 0u ? 0u : 1u + rn(10);
        if (i == 0u && rn(20) == 0u) { /* x reaches 0xfff */
            gw[i] = 0xffeu + rn(4);
            gh[i] = 1u + rn(2);
        }
        n = gw[i] * gh[i];
        gc[i] = t_take(2u * n + 2u, rn(4) == 0u ? 1u : 2u);
        for (j = 0u; j < n; ++j) native_wr16(gc[i] + 2u * j, t_count());
        native_wr32(e, gc[i]);
        native_wr32(e + 4u, gw[i]);
        native_wr32(e + 8u, gh[i]);
    }
    tex = t_take(4u * (pitchd * (rows - 1u) + width) + 16u, 4u);
    for (i = 0u; i < rows; ++i) {
        uint32_t c;
        for (c = 0u; c < width; ++c) {
            uint32_t a = tex + 4u * (i * pitchd + c), b3, x, y, q = rn(10);
            b3 = q < 3u ? 0u : q < 9u && reach != 0u ? 1u + rn(reach < 8u ? reach : 8u) : rn(256);
            if (b3 != 0u && b3 - 1u < reach && gw[b3 - 1u] != 0u && gh[b3 - 1u] != 0u && rn(5) != 0u) {
                x = rn(gw[b3 - 1u] < 0x1000u ? gw[b3 - 1u] : 0x1000u);
                y = rn(gh[b3 - 1u]);
                if (rn(10) == 0u) x = gw[b3 - 1u] + rn(3);
                if (rn(10) == 0u) y = gh[b3 - 1u] + rn(3);
            } else {
                x = rn(0x1000u);
                y = rn(0x1000u);
            }
            native_wr32(a, t_texel(b3, x & 0xfffu, y & 0xfffu, (int)swap));
        }
    }
    t_runs(tex, width, rows, pitchd, (uint32_t)it);
    cap = rn(5) == 0u ? 0u : rn(8);
    size = cap != 0u ? rn(cap + 1u) : 0u;
    if (rn(16) == 0u) size = cap + rn(3);
    data = cap != 0u || size != 0u ? t_take(4u * (cap > size ? cap : size) + 8u, 4u) : (rn(2) ? 0u : t_take(8u, 4u));
    obj = t_take(0x14u, 4u);
    if (reach != 0u && gw[0] != 0u && gh[0] != 0u && gw[0] < 0x1000u) {
        uint32_t len = 2u * gw[0] * gh[0], to = 0u;
        static const uint32_t at_s[5] = {0u, 4u, 8u, 0xcu, 0x28u}, at_o[3] = {8u, 0xcu, 0x10u}, at_t[5] = {0u, 4u, 8u, 0xcu, 0xeu};
        if (kind == 1u) to = tex + 2u * rn(2u * width * rows + 1u);   /* cells over the texels: COUNT */
        if (kind == 2u) to = obj + at_o[rn(3)];                       /* over the object */
        if (kind == 3u) to = S + at_s[rn(5)];                         /* over the frame */
        if (kind == 4u) { /* over the grid table: a field of grid k's entry, k one of grids 1-7, which hold cells (k 0:
                           * no cell). Over grid 0's own width or height its cells grow onto the field's high half,
                           * and a grid past the 8th gains cells at its random pointer: counts outside the case block,
                           * in whatever this process has mapped there, which differs from run to run (with the heap
                           * 0x40000 above the block, case 14275's original and composition counted in heap bytes the
                           * other had left, 2026-12-02). Two draws, as before, so that every other case stays. */
            uint32_t k = rn(reach < 8u ? reach : 8u), f = at_t[rn(5)];
            if (k != 0u) to = grids + 16u * k + f;
        }
        if (kind == 6u && data != 0u) { to = 0u; data = gc[0] + 2u * rn(gw[0] * gh[0]); } /* slots over cells */
        if (kind == 7u && reach > 1u && gw[1] * gh[1] <= gw[0] * gh[0]) native_wr32(grids + 16u, gc[0]); /* shared cells */
        (void)len;
        if (to != 0u) { /* one cell, put over what it is put over */
            native_wr32(grids, to);
            native_wr32(grids + 4u, 1u);
            native_wr32(grids + 8u, 1u);
            gw[0] = gh[0] = 1u;
        }
    }
    if (kind == 5u) { /* the one free slot lies over what the loop keeps (PUSH), in places whose change the walk survives */
        static const uint32_t at_s[5] = {0u, 4u, 8u, 0xcu, 0x28u};
        uint32_t q = rn(3), to = q == 0u ? tex + 4u * rn(width * rows + 1u) : q == 1u ? S + at_s[rn(5)] : obj + 0x10u;
        size = rn(4);
        cap = size + 1u;
        data = to - 4u * size;
    }
    if (kind == 9u && reach != 0u) obj = grids + 4u * rn(4u * reach - 4u);       /* object over the table: declined */
    if (kind == 10u) tex = S + 4u * rn(10);                                       /* texels over the frame: declined */
    if (kind == 11u) { cap = 0u; size = 0u; data = 0u; }                          /* the first push allocates */
    native_wr32(obj, grids);
    native_wr32(obj + 4u, count);
    native_wr32(obj + 8u, cap);
    native_wr32(obj + 0xcu, size);
    native_wr32(obj + 0x10u, data);
    for (i = 0u; i < 8u; ++i) r[i] = rnd();
    r[4] = S;
    r[6] = obj;
    native_wr32(S + 0x20u, (uint32_t)(uintptr_t)&seg_stop);
    native_wr32(S + width_at, width);
    if ((at & 1u) == 0u) {
        r[0] = kind == 12u ? 0u : tex;
        native_wr32(S + 0x28u, kind == 13u ? 0u : rows);
        native_wr32(S + 0x1cu, pitchd);
    } else {
        uint32_t r0 = rn(rows), c = 1u + rn(width);
        r[3] = tex + 4u * (r0 * pitchd + c);
        r[5] = width - c + 1u;
        native_wr32(S + 0x14u, tex + 4u * r0 * pitchd);
        native_wr32(S + rows_at, rows - r0);
        native_wr32(S + 0x1cu, 4u * pitchd);
        if (kind == 15u) r[5] = 0u; /* 4 billion texels: declined */
    }
    fl = rnd() & FLAGS_MASK;
    fp_case_setup(0x027fu, rn(4));
    g_fx_mode = 0u;
    g_nruns = 2u;
    g_runs = g_trun;
    runs_copy(0);
    sprintf(head, "0x1156d710 case %d: at 0x%08x, kind %u, %u x %u texels (pitch %u dwords), %u grids, capacity %u, count %u",
            it, at == 0u ? NATIVE_TILES_MAPPED_A : at == 1u ? NATIVE_TILES_PUSHED_A : at == 2u ? NATIVE_TILES_MAPPED_B
            : NATIVE_TILES_PUSHED_B, kind, width, rows, pitchd, count, cap, size);
    tiles_compare(at == 0u ? NATIVE_TILES_MAPPED_A : at == 1u ? NATIVE_TILES_PUSHED_A : at == 2u ? NATIVE_TILES_MAPPED_B
                  : NATIVE_TILES_PUSHED_B, r, fl, head, st);
    g_runs = NULL;
    g_nruns = 0u;
}

/* A recorded call at a resume point: run_cases has mapped its blocks, written its bytes and moved its pointers. */
static void rec_tiles(const native_case_head *h, const char *head, tiles_stats *st) {
    uint32_t r[8], i, fl = 0u;
    static const uint32_t bits[6] = {0x1u, 0x4u, 0x10u, 0x40u, 0x80u, 0x800u}; /* CF PF AF ZF SF OF */
    for (i = 0u; i < 8u; ++i) r[i] = g_in[i];
    r[4] = g_esp0;
    for (i = 0u; i < 6u; ++i) fl |= h->flags[i] ? bits[i] : 0u;
    native_wr32(g_esp0 + 0x20u, (uint32_t)(uintptr_t)&seg_stop); /* the return address */
    runs_copy(0);
    tiles_compare(h->entry, r, fl, head, st);
}

/* ==== 0x11357e10: rows of two layers blended into packed u16 pairs (layer_blend.h) ==========================
 * A case starts at the resume point 0x11357e22 (after 0x101150a0) with ESP = S and runs the original from there
 * (jump_guest); [S+0x28], its return address, is seg_stop, so its `ret 4` ends the run with ESP = S + 0x30. The core
 * runs on the same memory under the case's MXCSR; its registers, flags and XMM registers are derived as live_native.c
 * derives them, its MXCSR is the processor's after it ran, and its x87 state is the case's (the function does not
 * touch the x87 unit: fp_setup then fp_capture with nothing between). Compared: every byte of the case's memory
 * outside the dead frame [S - REC_MARGIN, S + 0x30), EAX..EDI, ESP, CF PF AF ZF SF OF, XMM0-7, MXCSR and the x87
 * state; a case the core declines must leave memory as it was. */
#define BLEND_LO 0x11357e10u
#define BLEND_HI 0x11357fb0u /* one past `ret 4` at 0x11357fad */

static __declspec(naked) void fp_roundtrip(void) {
    __asm {
        pushad
        call fp_setup
        call fp_capture
        popad
        ret
    }
}

static __declspec(noinline) int blend_core(const uint32_t r[8], native_blend_out *o) {
    return native_blend_run(NULL, r, o);
}

static __declspec(noinline) int run_native_blend(const uint32_t r[8], native_blend_out *o, uint32_t mx_in, uint32_t *mx_out) {
    int st = 1;
    __try {
        _mm_setcsr(mx_in);
        st = blend_core(r, o);
        *mx_out = _mm_getcsr();
        _mm_setcsr(0x1f80u);
    } __except (orig_filter(GetExceptionInformation())) {
        _mm_setcsr(0x1f80u);
        st = -1;
    }
    return st;
}

typedef struct blend_stats {
    int cases, mismatches, compared, handed_back, no_rows, no_elements, own, moved, unmapped, image_differs, kinds[20];
    unsigned long long rows, elements;
} blend_stats;

/* The case: memory in g_runs (snapshot taken), registers r at the resume point (ESP = S), flags fl, MXCSR mx (the
 * recorded cases: g_fx_mode, whose fxrstor loads it). */
static void blend_compare(const uint32_t r[8], uint32_t fl, uint32_t mx, const char *head, blend_stats *st) {
    native_blend_out o;
    cpu_state so, sn;
    uint32_t S = r[4], i, mx_out = 0u;
    int nat, ok, bad = 0;
    memset(&o, 0, sizeof o);
    nat = run_native_blend(r, &o, mx, &mx_out);
    if (nat < 0) {
        rep("  the core raised 0x%08lx at eip 0x%08x (address 0x%08x)\n", (unsigned long)g_exc_code, g_exc_eip, g_exc_addr);
        bad = 1;
    } else if (nat == 0) {
        ++st->handed_back;
        bad |= rec_cmp("declined, but the core wrote memory", 0, 0u, 0u, 0);
    } else {
        runs_copy(2);
        ok = run_seg(NATIVE_BLEND_RESUME, r, fl);
        save_state(&so);
        runs_copy(1);
        runs_copy(2);
        fp_roundtrip(); /* the case's FP state, as fp_setup loads it */
        save_state(&sn);
        (void)run_native_blend(r, &o, mx, &mx_out);
        if (!ok) {
            rep("  the original raised 0x%08lx at eip 0x%08x (address 0x%08x)\n", (unsigned long)g_exc_code, g_exc_eip, g_exc_addr);
            bad = 1;
        } else {
            ++st->compared;
            st->no_rows += o.rows == 0u;
            st->no_elements += o.rows != 0u && o.elements == 0u;
            st->rows += o.rows;
            st->elements += o.elements;
            memcpy(sn.r, o.r, sizeof sn.r);
            sn.fl = add_flags(o.fl_a, 0x1cu);
            if (o.xmm_set) {
                for (i = 0u; i < 5u; ++i) {
                    memset(sn.xmm[i], 0, 16u);
                    memcpy(sn.xmm[i], &o.xmm[i], 4u);
                }
            }
            sn.mxcsr = mx_out;
            bad |= rec_cmp("memory", 1, S - REC_MARGIN, S + 0x30u, 0);
            for (i = 0u; i < 8u; ++i) {
                static const char *const names[8] = {"EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI"};
                bad |= cmp_u32(names[i], so.r[i], sn.r[i]);
            }
            bad |= cmp_u32("EIP (the return address)", (uint32_t)(uintptr_t)&seg_stop, o.eip);
            bad |= cmp_u32("EFLAGS & 0x8d5", so.fl & FLAGS_MASK, sn.fl & FLAGS_MASK);
            for (i = 0u; i < 8u; ++i) {
                bad |= cmp_xmm((int)i, so.xmm[i], sn.xmm[i]);
            }
            bad |= cmp_fp(&so, &sn);
        }
    }
    if (bad) {
        ++st->mismatches;
        rep("  core: %s, %u rows, %u elements; registers in", nat > 0 ? "ran" : nat == 0 ? "declined" : "raised", o.rows,
            o.elements);
        for (i = 0u; i < 8u; ++i) rep(" %08x", r[i]);
        rep("\n");
        rep_print(head);
    } else {
        rep_clear();
    }
}

static uint32_t b_float(void) { /* a scale: mostly ordinary, sometimes what cvttss2si turns into 0x80000000 or 0 */
    static const uint32_t odd[] = {0x7fc00000u, 0xffc00001u, 0x7f800000u, 0xff800000u, 0x4f000000u, 0xcf000001u,
                                   0x00000001u, 0x80000000u, 0x00000000u, 0x7f7fffffu, 0x3f800000u, 0x43808000u};
    uint32_t q = rn(10);
    if (q == 0u) return odd[rn(sizeof odd / sizeof odd[0])];
    if (q == 1u) return rnd();
    return bitsf((float)(int)rn(600) * 0.5f - (rn(4) == 0u ? 100.0f : 0.0f) + frand());
}

static uint16_t b_word(void) {
    static const uint16_t k[] = {0u, 1u, 0x7fffu, 0x8000u, 0xfffeu, 0xffffu};
    return rn(4) == 0u ? k[rn(sizeof k / sizeof k[0])] : (uint16_t)rnd();
}

static uint32_t b_factor(void) {
    static const uint32_t k[] = {0u, 1u, 0x80u, 0xffu, 0x100u, 0x101u, 0xffffffffu, 0x80000000u, 0x7fffffffu, 0x10000u};
    uint32_t q = rn(8);
    return q == 0u ? k[rn(sizeof k / sizeof k[0])] : q == 1u ? rnd() : rn(257);
}

/* Kinds: 0-7 ordinary; 8 no rows; 9 no elements; 10 the target over the frame, 11 over this, 12 over the
 * parameters, 13 over the blend, 14 over a layer entry, 15 over the layer bytes, 16 over the rows argument (all
 * declined); 17 ESI is not the frame's this (declined); 18 an MXCSR the core declines; 19 end below first (declined). */
static void blend_case(int it, blend_stats *st) {
    uint32_t kind = rn(20), S, self, rows_at, first, n, width, stride, target, data, params, table, nl, i, blend;
    uint32_t ia, ib, shift[4], pairs[4], r[8], fl, mx, last;
    char head[256];
    ++st->cases;
    ++st->kinds[kind];
    for (i = 0u; i < TREG_SIZE; i += 4u) native_wr32(g_treg + i, rnd());
    for (i = g_trun[1].lo; i < g_trun[1].hi; i += 4u) native_wr32(i, rnd());
    S = g_stack_top - 4u * rn(64);
    g_thp = g_treg + 0x40u;
    first = rn(4) == 0u ? rn(6) : rn(3);
    n = kind == 8u ? 0u : 1u + rn(6);
    width = kind == 9u ? 0u : rn(10) == 0u ? 0u : 1u + rn(24);
    stride = rn(6) == 0u ? rn(width + 1u) : width + rn(3); /* stride < width: the rows overlap, written in order */
    last = first + (n != 0u ? n - 1u : 0u);
    self = t_take(0x10u, 4u);
    rows_at = rn(3) == 0u ? S + 0x30u + 4u * rn(4) : t_take(8u, 4u); /* the caller's stack copy, or elsewhere */
    target = t_take(0x14u, 4u);
    data = t_take(4u * (stride * last + width) + 8u, 4u);
    params = t_take(0x50u, 4u);
    nl = 1u + rn(4);
    table = t_take(0x48u * nl, 4u);
    for (i = 0u; i < nl; ++i) {
        uint32_t s = 0u, len;
        while ((1u << s) < width && s < 8u) ++s;
        s += rn(3) == 0u ? rn(2) : 0u;
        if (rn(8) == 0u) s = rn(3);                  /* rows of the layer overlap */
        shift[i] = s | (rn(4) == 0u ? rnd() & ~31u : 0u); /* shl takes the count's low 5 bits */
        len = 2u * ((last << s) + width) + 4u;
        pairs[i] = t_take(len, rn(3) == 0u ? 1u : 2u);
        native_wr32(table + 0x48u * i + 0x10u, pairs[i]);
        native_wr32(table + 0x48u * i + 0x18u, shift[i]);
    }
    ia = rn(nl);
    ib = rn(3) == 0u ? ia : rn(nl);
    blend = t_take(0x10u, 4u);
    native_wr32(blend, ia);
    native_wr32(blend + 4u, ib);
    native_wr32(blend + 0xcu, b_factor());
    native_wr16(params + 8u, b_word());
    native_wr16(params + 0xau, b_word());
    native_wr32(params + 0x30u, b_float());
    native_wr32(params + 0x34u, b_float());
    native_wr32(params + 0x48u, table);
    if (n != 0u && width != 0u) {
        uint32_t span = 4u * (stride * (n - 1u) + width), at = 0u;
        if (kind == 10u) at = S - 4u + 4u * rn(13);
        if (kind == 11u) at = self + 4u * rn(4);
        if (kind == 12u) at = params + (rn(2) ? 8u : 0x30u + 4u * rn(2));
        if (kind == 13u) at = blend + 4u * rn(4);
        if (kind == 14u) at = table + 0x48u * ia + 0x10u + 4u * rn(3);
        if (kind == 15u) at = pairs[ib] + 2u * ((first << (shift[ib] & 31u)) + rn(width)); /* a byte pair the loop reads */
        if (kind == 16u) at = rows_at + 4u * rn(2);
        if (at != 0u) { /* one target dword on what the loop reads */
            data = at - 4u * stride * first - 4u * rn(span / 4u);
        }
    }
    native_wr32(target + 4u, stride);
    native_wr32(target + 0x10u, data);
    native_wr32(self, target);
    native_wr32(self + 4u, width);
    native_wr32(self + 8u, params);
    native_wr32(self + 0xcu, blend);
    for (i = 0u; i < 8u; ++i) r[i] = rnd();
    r[4] = S;
    r[6] = self;
    native_wr32(S + 0x24u, kind == 17u ? self + 4u : self);
    native_wr32(S + 0x28u, (uint32_t)(uintptr_t)&seg_stop);
    native_wr32(S + 0x2cu, rows_at);
    native_wr32(rows_at, first);
    native_wr32(rows_at + 4u, kind == 19u ? first - 1u - rn(3) : first + n);
    fl = rnd() & FLAGS_MASK;
    mx = kind == 18u ? (rn(2) ? 0x9f80u : 0x1f00u | rn(64)) : 0x1f80u | (rn(4) == 0u ? rn(64) : 0u);
    fp_case_setup(0x027fu, rn(4));
    g_mx_in = mx;
    g_fx_mode = 0u;
    g_nruns = 2u;
    g_runs = g_trun;
    runs_copy(0);
    sprintf(head, "0x11357e10 case %d: kind %u, rows %u from %u, %u elements a row, stride %u, layers %u/%u of %u, mxcsr %04x",
            it, kind, n, first, width, stride, ia, ib, nl, mx);
    blend_compare(r, fl, mx, head, st);
    g_runs = NULL;
    g_nruns = 0u;
}

/* A recorded call at the resume point: run_cases has mapped its blocks, written its bytes and moved its pointers. */
static void rec_blend(const native_case_head *h, const char *head, blend_stats *st) {
    uint32_t r[8], i, fl = 0u;
    static const uint32_t bits[6] = {0x1u, 0x4u, 0x10u, 0x40u, 0x80u, 0x800u}; /* CF PF AF ZF SF OF */
    for (i = 0u; i < 8u; ++i) r[i] = g_in[i];
    r[4] = g_esp0;
    for (i = 0u; i < 6u; ++i) fl |= h->flags[i] ? bits[i] : 0u;
    native_wr32(g_esp0 + 0x28u, (uint32_t)(uintptr_t)&seg_stop); /* the return address */
    runs_copy(0);
    blend_compare(r, fl, h->mxcsr, head, st);
}

/* ==== 0x11448aa0: a swept sphere classified against each frustum's six planes (frustum_classify.h) ===========
 * A case starts at the resume point 0x11448b61 (after the virtual call) with ESP = F and runs the original from
 * there; [F+0x3c], its return address, is seg_stop, so its `ret 0x14` ends the run with ESP = F + 0x54. The core runs
 * on the same memory under the case's MXCSR; its registers, flags and XMM registers are derived as live_native.c
 * derives them, its MXCSR is the processor's after it ran, and its x87 state is the case's. Compared: every byte of
 * the case's memory outside the dead frame [F - REC_MARGIN, F + 0x54), EAX..EDI, ESP, CF PF AF ZF SF OF, XMM0-7,
 * MXCSR and the x87 state; a case the core declines must leave memory as it was. The xorps operand's page of the
 * image (FRUSTUM_SIGN_PAGE) is mapped with the image's bytes. */
#define FRUSTUM_LO 0x11448aa0u
#define FRUSTUM_HI 0x11448d47u /* one past `jmp 0x11448cc2` at 0x11448d42 */
#define FRUSTUM_SIGN_PAGE (NATIVE_FRUSTUM_SIGN & ~0xfffu)

static __declspec(noinline) int frustum_core(const uint32_t r[8], native_frustum_out *o) {
    return native_frustum_run(NULL, r, o);
}

static __declspec(noinline) int run_native_frustum(const uint32_t r[8], native_frustum_out *o, uint32_t mx_in, uint32_t *mx_out) {
    int st = 1;
    __try {
        _mm_setcsr(mx_in);
        st = frustum_core(r, o);
        *mx_out = _mm_getcsr();
        _mm_setcsr(0x1f80u);
    } __except (orig_filter(GetExceptionInformation())) {
        _mm_setcsr(0x1f80u);
        st = -1;
    }
    return st;
}

typedef struct frustum_stats {
    int cases, mismatches, compared, handed_back, no_frustums, own, moved, unmapped, image_differs, kinds[20];
    unsigned long long frustums, tested, planes;
} frustum_stats;

static void frustum_compare(const uint32_t r[8], uint32_t fl, uint32_t mx, const char *head, frustum_stats *st) {
    native_frustum_out o;
    cpu_state so, sn;
    uint32_t F = r[4], i, mx_out = 0u;
    int nat, ok, bad = 0;
    memset(&o, 0, sizeof o);
    nat = run_native_frustum(r, &o, mx, &mx_out);
    if (nat < 0) {
        rep("  the core raised 0x%08lx at eip 0x%08x (address 0x%08x)\n", (unsigned long)g_exc_code, g_exc_eip, g_exc_addr);
        bad = 1;
    } else if (nat == 0) {
        ++st->handed_back;
        bad |= rec_cmp("declined, but the core wrote memory", 0, 0u, 0u, 0);
    } else {
        runs_copy(2);
        ok = run_seg(NATIVE_FRUSTUM_RESUME, r, fl);
        save_state(&so);
        runs_copy(1);
        runs_copy(2);
        fp_roundtrip(); /* the case's FP state, as fp_setup loads it */
        save_state(&sn);
        (void)run_native_frustum(r, &o, mx, &mx_out);
        if (!ok) {
            rep("  the original raised 0x%08lx at eip 0x%08x (address 0x%08x)\n", (unsigned long)g_exc_code, g_exc_eip, g_exc_addr);
            bad = 1;
        } else {
            ++st->compared;
            st->no_frustums += o.frustums == 0u;
            st->frustums += o.frustums;
            st->tested += o.tested;
            st->planes += o.planes;
            memcpy(sn.r, o.r, sizeof sn.r);
            sn.fl = add_flags(o.fl_a, 0x34u);
            for (i = 0u; i < 8u; ++i) {
                if (o.xmm_set & (1u << i)) memcpy(sn.xmm[i], o.xmm[i], 16u);
            }
            sn.mxcsr = mx_out;
            bad |= rec_cmp("memory", 1, F - REC_MARGIN, F + 0x54u, 0);
            for (i = 0u; i < 8u; ++i) {
                static const char *const names[8] = {"EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI"};
                bad |= cmp_u32(names[i], so.r[i], sn.r[i]);
            }
            bad |= cmp_u32("EIP (the return address)", (uint32_t)(uintptr_t)&seg_stop, o.eip);
            bad |= cmp_u32("EFLAGS & 0x8d5", so.fl & FLAGS_MASK, sn.fl & FLAGS_MASK);
            for (i = 0u; i < 8u; ++i) {
                bad |= cmp_xmm((int)i, so.xmm[i], sn.xmm[i]);
            }
            bad |= cmp_fp(&so, &sn);
        }
    }
    if (bad) {
        ++st->mismatches;
        rep("  core: %s, %u frustums, %u tested, %u planes; registers in", nat > 0 ? "ran" : nat == 0 ? "declined" : "raised",
            o.frustums, o.tested, o.planes);
        for (i = 0u; i < 8u; ++i) rep(" %08x", r[i]);
        rep("\n");
        rep_print(head);
    } else {
        rep_clear();
    }
}

static uint32_t f_odd(void) { /* a float that is NaN, infinite, denormal, zero or huge */
    static const uint32_t odd[] = {0x7fc00000u, 0xffc00001u, 0x7fa00000u, 0x7f800000u, 0xff800000u, 0x00000001u, 0x80000001u,
                                   0x007fffffu, 0x80000000u, 0x00000000u, 0x7f7fffffu, 0xff7fffffu};
    return odd[rn(sizeof odd / sizeof odd[0])];
}
static uint32_t f_val(float lo, float hi, int odd) { /* mostly in [lo, hi), sometimes odd */
    if (odd && rn(12) == 0u) return f_odd();
    return bitsf(lo + (hi - lo) * frand());
}
static uint32_t f_class(void) {
    static const uint32_t k[] = {0u, 1u, 2u, 2u, 3u, 3u, 3u, 4u, 0xffffffffu, 0x80000000u, 7u};
    return k[rn(sizeof k / sizeof k[0])];
}

/* Kinds: 0-7 ordinary; 8 no frustums; 9 more than 8 frustums (classes 6 and 7 land on arg3's dwords at +0x20); 10
 * odd floats in many places; 11 arg5 with every bit and classes of 2 or 3; 12 arg3 in the caller's stack above the
 * frame; 13 a result dword over the frame, 14 over this +0x38 or +0x88, 15 over arg5's dwords, 16 over the planes
 * (all declined); 17 EDI is not the frame's arg3 (declined); 18 an MXCSR the core declines; 19 a sweep that crosses
 * the planes (the sphere starts behind one plane). */
static void frustum_case(int it, frustum_stats *st) {
    uint32_t kind = rn(20), F, self, n, base, arg3, arg4, arg5, i, j, r[8], fl, mx, odd = kind == 10u;
    char head[256];
    ++st->cases;
    ++st->kinds[kind];
    for (i = 0u; i < TREG_SIZE; i += 4u) native_wr32(g_treg + i, rnd());
    for (i = g_trun[1].lo; i < g_trun[1].hi; i += 4u) native_wr32(i, rnd());
    F = g_stack_top - 0x58u - 4u * rn(48);
    g_thp = g_treg + 0x40u;
    n = kind == 8u ? 0u : kind == 9u ? 9u + rn(12) : rn(9);
    base = rn(4) == 0u ? rn(80) : rn(4) == 0u ? rnd() : rn(8);
    self = t_take(0x780u + 0x60u * (n != 0u ? n : 1u), 4u);
    native_wr32(self + 0x38u, base);
    native_wr32(self + 0x88u, n);
    for (i = 0u; i < 6u * n; ++i) { /* plane {a, b, c, d} */
        const uint32_t q = self + 0x780u + 0x10u * i;
        native_wr32(q, f_val(-1.0f, 1.0f, odd));
        native_wr32(q + 4u, f_val(-1.0f, 1.0f, odd));
        native_wr32(q + 8u, f_val(-1.0f, 1.0f, odd));
        native_wr32(q + 0xcu, f_val(-8.0f, 8.0f, odd));
    }
    arg3 = kind == 12u ? F + 0x54u + 4u * rn(3) : t_take(0x28u + 4u * n, 4u);
    if (kind == 12u && n > 6u) n = 6u, native_wr32(self + 0x88u, n);
    arg4 = rn(2) ? rnd() : rnd() & ~4u;
    arg5 = rn(3) == 0u ? 0u : t_take(0x28u + 4u * n, 4u);
    if (kind == 11u && arg5 == 0u) arg5 = t_take(0x28u + 4u * n, 4u);
    native_wr32(arg3, f_class());
    native_wr32(arg3 + 0x20u, rnd());
    native_wr32(arg3 + 0x24u, rnd());
    for (i = 0u; i < n; ++i) native_wr32(arg3 + 8u + 4u * i, rnd());
    if (arg5 != 0u) {
        native_wr32(arg5 + 0x20u, kind == 11u ? 0xffffffffu : rn(3) == 0u ? 0u : rnd());
        native_wr32(arg5 + 0x24u, kind == 11u ? 0xffffffffu : rnd());
        for (i = 0u; i < n; ++i) native_wr32(arg5 + 8u + 4u * i, kind == 11u ? 2u + rn(2) : f_class());
    }
    if (n != 0u) { /* a result dword over something the loop reads */
        uint32_t over = 0u, wat;
        if (kind == 13u) over = F + 4u * rn(21);
        if (kind == 14u) over = self + (rn(2) ? 0x38u : 0x88u);
        if (kind == 15u && arg5 != 0u) over = arg5 + (rn(2) ? 0x20u + 4u * rn(2) : 8u + 4u * rn(n));
        if (kind == 16u) over = self + 0x780u + 4u * rn(24u * n);
        if (over != 0u) {
            wat = rn(3); /* +0, +0x20 or a class */
            arg3 = over - (wat == 0u ? 0u : wat == 1u ? 0x20u + 4u * rn(2) : 8u + 4u * rn(n));
        }
    }
    /* the frame at the resume point */
    native_wr32(F + 8u, f_val(-4.0f, 4.0f, odd));
    native_wr32(F + 0xcu, f_val(-4.0f, 4.0f, odd));
    native_wr32(F + 0x10u, f_val(-4.0f, 4.0f, odd));
    native_wr32(F + 0x20u, f_val(0.0f, 3.0f, odd));
    native_wr32(F + 0x28u, f_val(-6.0f, 6.0f, odd));
    native_wr32(F + 0x2cu, f_val(-6.0f, 6.0f, odd));
    native_wr32(F + 0x30u, f_val(-6.0f, 6.0f, odd));
    if (kind == 19u && n != 0u) { /* behind plane 0 of frustum 0 by more than r, swept across it */
        const uint32_t q = self + 0x780u;
        native_wr32(q, bitsf(1.0f)), native_wr32(q + 4u, 0u), native_wr32(q + 8u, 0u), native_wr32(q + 0xcu, 0u);
        native_wr32(F + 0x30u, bitsf(-5.0f)), native_wr32(F + 0x20u, bitsf(1.0f)), native_wr32(F + 8u, bitsf(rn(2) ? 8.0f : 1.0f));
    }
    native_wr32(F + 0x34u, self);
    native_wr32(F + 0x3cu, (uint32_t)(uintptr_t)&seg_stop);
    native_wr32(F + 0x44u, f_val(0.0f, 2.0f, odd));
    native_wr32(F + 0x48u, arg3);
    native_wr32(F + 0x4cu, arg4);
    native_wr32(F + 0x50u, arg5);
    for (i = 0u; i < 8u; ++i) r[i] = rnd();
    r[4] = F;
    r[7] = kind == 17u ? arg3 + 4u : arg3;
    fl = rnd() & FLAGS_MASK;
    mx = kind == 18u ? (rn(2) ? 0x9f80u : 0x1f00u | rn(64)) : 0x1f80u | (rn(4) == 0u ? rn(64) : 0u);
    fp_case_setup(0x027fu, rn(4));
    g_mx_in = mx;
    g_fx_mode = 0u;
    g_nruns = 2u;
    g_runs = g_trun;
    runs_copy(0);
    sprintf(head, "0x11448aa0 case %d: kind %u, %u frustums from bit %u, arg3 %08x, arg4 %08x, arg5 %08x, F %08x, mxcsr %04x",
            it, kind, n, base, arg3, arg4, arg5, F, mx);
    (void)j;
    frustum_compare(r, fl, mx, head, st);
    g_runs = NULL;
    g_nruns = 0u;
}

/* A recorded call at the resume point: run_cases has mapped its blocks, written its bytes and moved its pointers. */
static void rec_frustum(const native_case_head *h, const char *head, frustum_stats *st) {
    uint32_t r[8], i, fl = 0u;
    static const uint32_t bits[6] = {0x1u, 0x4u, 0x10u, 0x40u, 0x80u, 0x800u}; /* CF PF AF ZF SF OF */
    for (i = 0u; i < 8u; ++i) r[i] = g_in[i];
    r[4] = g_esp0;
    for (i = 0u; i < 6u; ++i) fl |= h->flags[i] ? bits[i] : 0u;
    native_wr32(g_esp0 + 0x3cu, (uint32_t)(uintptr_t)&seg_stop); /* the return address */
    runs_copy(0);
    frustum_compare(r, fl, h->mxcsr, head, st);
}

/* ==== 0x1038a6a0: an object's grid cells walked, each other object met once (cell_pairs.h) ======================
 * A case starts at the entry or at one of the three resume points (the returns of 0x101a2d50, 0x1038a450 and the
 * virtual call of a kind-8 entry) and runs the original bytes to the `ret 4`, whose return address is seg_stop:
 * 0x1038a6a0, 0x101a2d50 (whose grow calls the allocator and free stubs), 0x1038a450 and 0x11366550 from the image, and
 * the virtual call into pairs_vcall (a thiscall stub that pops its argument). The composition runs the core from the
 * same state under the case's MXCSR and, when it hands back, the original from there with the XMM registers and MXCSR
 * the core left. Compared: every byte of the case block and of the stack outside the dead stack below the final ESP,
 * the heap the stubs hand out and their calls, EAX..EDI, ESP, CF PF AF ZF SF OF, XMM0-7, MXCSR and the x87 state. The
 * image's pages of the constants the code reads are mapped with its bytes; the .data variables 0x11bd17f8..0x11bd1800
 * and 0x11bd2484..0x11bd248c and the float pairs at 0x120351f0 (8 bytes per u16 id) hold the case's random values. */
#define PAIRS_LO 0x1038a450u /* 0x1038a450, then 0x1038a6a0 */
#define PAIRS_HI 0x1038adc2u /* one past `ret 4` at 0x1038adbf */
#define VPUSH_LO 0x101a2d50u
#define VPUSH_HI 0x101a2e28u /* one past `ret 4` at 0x101a2e25 */
#define SEGS_LO 0x11366550u
#define SEGS_HI 0x1136686du       /* one past `ret` at 0x1136686c */
#define PAIRS_RDATA_A 0x11750000u /* the page of 0x117506a0, 0x117506e8 and 0x1175076c */
#define PAIRS_RDATA_B 0x1176b000u /* the page of 0x1176b2e8 and 0x1176b35c */
#define PAIRS_GLOBALS 0x11bd1000u /* two pages: 0x11bd17f8.. and 0x11bd2484.. */
#define PAIRS_T_LO 0x12035000u
#define PAIRS_T_HI 0x120b6000u /* past 0x120351f0 + 8 * 0x10000 */

typedef struct pairs_stats {
    int cases, mismatches, compared, raised, declined, at[4], stop[5], grows, own, moved, unmapped, image_differs, kinds[16];
    unsigned long long entries, appended, pairs;
} pairs_stats;

/* The virtual call of a kind-8 entry: thiscall with one argument. */
static __declspec(naked) void pairs_vcall(void) {
    __asm {
        mov eax, 0x5eed0001
        mov ecx, 0x5eed0002
        mov edx, 0x5eed0003
        ret 4
    }
}

static uint32_t logic_flags(uint32_t r) {
    return parity_flag(r) | (r == 0u ? 0x40u : 0u) | ((r >> 24) & 0x80u);
}

/* EFLAGS (CF PF AF ZF SF OF) of the core's hand-back. */
static uint32_t pairs_flags(const native_pairs_out *o) {
    switch (o->fl_kind) {
    case NATIVE_PAIRS_FL_ADD: return add_flags(o->fl_a, o->fl_b);
    case NATIVE_PAIRS_FL_SUB: return sub_flags(o->fl_a, o->fl_b);
    case NATIVE_PAIRS_FL_LOGIC: return logic_flags(o->fl_a);
    case NATIVE_PAIRS_FL_BTS: return logic_flags(o->fl_a); /* CF: the bit, clear */
    default: return ((o->fl_a >> 8) & 0xd5u) | ((o->fl_a & 1u) != 0u ? 0x800u : 0u);
    }
}

static __declspec(noinline) int pairs_core(uint32_t eip, const uint32_t r[8], const uint8_t x[8][16], native_pairs_out *o) {
    return native_pairs_run(NULL, eip, r, x, o);
}

static __declspec(noinline) int run_native_pairs(uint32_t eip, const uint32_t r[8], const uint8_t x[8][16], uint32_t mx_in,
                                                 native_pairs_out *o, uint32_t *mx_out) {
    int st = 1;
    __try {
        _mm_setcsr(mx_in);
        st = pairs_core(eip, r, x, o);
        *mx_out = _mm_getcsr();
        _mm_setcsr(0x1f80u);
    } __except (orig_filter(GetExceptionInformation())) {
        _mm_setcsr(0x1f80u);
        st = -1;
    }
    return st;
}

/* The case: memory in g_runs (snapshot taken), the start eip, registers r (ESP r[4]), flags fl, XMM0-7 x and MXCSR mx
 * as fp_setup loads them (g_xmm_in and g_mx_in, or g_fx_in for a recorded call). S: the frame. */
static void pairs_compare(uint32_t eip, const uint32_t r[8], uint32_t fl, const uint8_t x[8][16], uint32_t mx, uint32_t S,
                          const char *head, pairs_stats *st) {
    native_pairs_out o;
    cpu_state so, sn;
    DWORD oc = 0u;
    uint32_t i, oe = 0u, oa = 0u, mxo = 0u;
    int nat, ok, ok2 = 1, bad = 0;
    ++st->at[eip == NATIVE_PAIRS_ENTRY ? 0 : eip == NATIVE_PAIRS_RESUME_PUSH ? 1 : eip == NATIVE_PAIRS_RESUME_PAIR ? 2 : 3];
    memset(&o, 0, sizeof o);
    heap_reset();
    nat = run_native_pairs(eip, r, x, mx, &o, &mxo);
    if (nat < 0) {
        rep("  the core raised 0x%08lx at eip 0x%08x (address 0x%08x)\n", (unsigned long)g_exc_code, g_exc_eip, g_exc_addr);
        bad = 1;
    } else if (nat == 0) {
        ++st->declined;
        bad |= rec_cmp("declined, but the core wrote memory", 0, 0u, 0u, 0);
    } else {
        runs_copy(2);
        heap_reset();
        ok = run_seg(eip, r, fl);
        save_state(&so);
        oc = g_exc_code;
        oe = g_exc_eip;
        oa = g_exc_addr;
        runs_copy(1);
        g_heap_res_used = g_heap_used < sizeof g_heap_res ? g_heap_used : (uint32_t)sizeof g_heap_res;
        memcpy(g_heap_res, g_heap, g_heap_res_used);
        g_res_alloc_n = g_alloc_n;
        g_res_free_n = g_free_n;
        memcpy(g_res_alloc_size, g_alloc_size, sizeof g_alloc_size);
        memcpy(g_res_free_ptr, g_free_ptr, sizeof g_free_ptr);
        st->grows += g_alloc_n != 0u;
        runs_copy(2);
        heap_reset();
        (void)run_native_pairs(eip, r, x, mx, &o, &mxo);
        if (o.done) {
            fp_roundtrip(); /* the case's x87 state, as fp_setup loads it */
            save_state(&sn);
            memcpy(sn.r, o.r, sizeof sn.r);
            sn.fl = pairs_flags(&o);
            memcpy(sn.xmm, o.xmm, sizeof sn.xmm);
            sn.mxcsr = mxo;
            if (o.eip != (uint32_t)(uintptr_t)&seg_stop) {
                rep("  the core returned to 0x%08x\n", o.eip);
                bad = 1;
            }
        } else { /* the original on from the core's hand-back, with the core's XMM registers and MXCSR */
            uint8_t keep_x[128], keep_fx[32];
            uint32_t keep_mx = g_mx_in;
            memcpy(keep_x, g_xmm_in, 128u);
            memcpy(keep_fx, g_fx_in + 24, 4u);
            if (g_fx_mode) {
                static uint8_t keep_fxx[128];
                memcpy(keep_fxx, g_fx_in + 160, 128u);
                memcpy(g_fx_in + 160, o.xmm, 128u);
                memcpy(g_fx_in + 24, &mxo, 4u);
                ok2 = run_seg(o.eip, o.r, pairs_flags(&o));
                memcpy(g_fx_in + 160, keep_fxx, 128u);
                memcpy(g_fx_in + 24, keep_fx, 4u);
            } else {
                memcpy(g_xmm_in, o.xmm, 128u);
                g_mx_in = mxo;
                ok2 = run_seg(o.eip, o.r, pairs_flags(&o));
                memcpy(g_xmm_in, keep_x, 128u);
                g_mx_in = keep_mx;
            }
            save_state(&sn);
        }
        if (!ok && !ok2 && oc == g_exc_code && oe == g_exc_eip && oa == g_exc_addr) {
            ++st->raised; /* both fault at the same instruction and address: memory as the original left it */
            bad |= rec_cmp("memory at the fault", 1, S - REC_MARGIN, S, 0);
            bad |= cmp_u32("allocator calls", g_res_alloc_n, g_alloc_n);
            bad |= cmp_u32("free calls", g_res_free_n, g_free_n);
        } else if (!ok) {
            rep("  the original raised 0x%08lx at eip 0x%08x (address 0x%08x)\n", (unsigned long)oc, oe, oa);
            if (!ok2) {
                rep("  the composition raised 0x%08lx at eip 0x%08x (address 0x%08x)\n", (unsigned long)g_exc_code, g_exc_eip,
                    g_exc_addr);
            }
            bad = 1;
        } else if (!ok2) {
            rep("  the original, run on from the core's 0x%08x, raised 0x%08lx at eip 0x%08x (address 0x%08x)\n", o.eip,
                (unsigned long)g_exc_code, g_exc_eip, g_exc_addr);
            bad = 1;
        } else {
            ++st->compared;
            ++st->stop[o.done ? 0 : o.eip == NATIVE_PAIRS_AT_PAIR ? 1 : o.eip == NATIVE_PAIRS_AT_PUSH ? 2 : o.eip == NATIVE_PAIRS_AT_KIND8 ? 3 : 4];
            st->entries += o.entries;
            st->appended += o.appended;
            st->pairs += o.pairs;
            bad |= rec_cmp("memory", 1, S - REC_MARGIN, S + 0x44u, 0);
            for (i = 0u; i < 8u; ++i) {
                static const char *const names[8] = {"EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI"};
                bad |= cmp_u32(names[i], so.r[i], sn.r[i]);
            }
            bad |= cmp_u32("EFLAGS & 0x8d5", so.fl & FLAGS_MASK, sn.fl & FLAGS_MASK);
            for (i = 0u; i < 8u; ++i) {
                bad |= cmp_xmm((int)i, so.xmm[i], sn.xmm[i]);
            }
            bad |= cmp_fp(&so, &sn);
            bad |= cmp_u32("allocator calls", g_res_alloc_n, g_alloc_n);
            bad |= cmp_u32("free calls", g_res_free_n, g_free_n);
            for (i = 0u; i < 4u && i < g_alloc_n; ++i) {
                bad |= cmp_u32("allocator size", g_res_alloc_size[i], g_alloc_size[i]);
            }
            for (i = 0u; i < 4u && i < g_free_n; ++i) {
                bad |= cmp_u32("freed pointer", g_res_free_ptr[i], g_free_ptr[i]);
            }
            bad |= cmp_u32("heap bytes handed out", g_heap_res_used,
                           g_heap_used < sizeof g_heap_res ? g_heap_used : (uint32_t)sizeof g_heap_res);
            if (g_heap_res_used == (g_heap_used < sizeof g_heap_res ? g_heap_used : (uint32_t)sizeof g_heap_res)) {
                bad |= cmp_bytes("heap", (uint32_t)(uintptr_t)g_heap, g_heap_res, g_heap, g_heap_res_used);
            }
        }
    }
    if (bad) {
        ++st->mismatches;
        rep("  core: %s at 0x%08x (%s), %u entries, %u appended, %u pairs; registers in",
            nat > 0 ? "stopped" : nat == 0 ? "declined" : "raised", o.eip, o.done ? "ret" : "handed back", o.entries,
            o.appended, o.pairs);
        for (i = 0u; i < 8u; ++i) rep(" %08x", r[i]);
        rep("\n");
        rep_print(head);
    } else {
        rep_clear();
    }
}

static uint32_t p_float(float lo, float hi, int odd) {
    static const uint32_t k[] = {0x7fc00000u, 0xffc00001u, 0x7fa00000u, 0x7f800000u, 0xff800000u,
                                 0x00000001u, 0x80000001u, 0x007fffffu, 0x80000000u, 0x00000000u};
    if (odd && rn(12) == 0u) return k[rn(sizeof k / sizeof k[0])];
    return bitsf(lo + (hi - lo) * frand());
}

/* A position or reach on a coarse grid (ties between distances and reaches), or anywhere in [lo, hi). */
static uint32_t p_pos(float lo, float hi, int odd, int grid) {
    if (grid) return bitsf(lo < 0.0f ? (float)((int)rn(5) - 2) : 0.5f * (float)rn(5));
    return p_float(lo, hi, odd);
}

/* The masks tested against the other's flags and the counts compared with 0x800 and 0x2000 (none of p_flags's bits). */
static uint32_t p_mask(void) {
    static const uint32_t k[] = {0u, 0u, 0u, 0x400u, 0x800u, 0xc00u, 0x1000u, 0x1800u, 0x2000u, 0x2800u, 0x3000u, 0x40000000u,
                                 0x80000000u, 0x7ffe0000u};
    return rn(8) == 0u ? rnd() : k[rn(sizeof k / sizeof k[0])];
}

static uint32_t p_flags(void) { /* the bits the walk tests, mostly */
    static const uint32_t bits[] = {1u, 2u, 4u, 0x20u, 0x80u, 0x200u, 0x8000u, 0x10000u};
    uint32_t f = 0u, i;
    if (rn(10) == 0u) return rnd();
    for (i = 0u; i < 8u; ++i) { /* 1, 2, 4 mostly set; 0x80 and 0x8000 mostly clear */
        if (i < 3u ? rn(4) != 0u : rn(i == 4u || i == 6u ? 5u : 2u) == 0u) f |= bits[i];
    }
    return f;
}

/* The object 0x1038a450 reads, at [at]: none, kind 1 (0x11366550 when both are there) or another kind; its 256 floats. */
static void p_obj450(uint32_t at, int odd) {
    uint32_t q = rn(4), obj, tab, i;
    if (q == 0u) {
        native_wr32(at, 0u);
        return;
    }
    obj = t_take(0x18u, 4u);
    tab = t_take(0x400u, 4u);
    native_wr32(obj, q == 1u ? rn(3) : 1u);
    native_wr32(obj + 4u, p_float(-2.0f, 2.0f, odd));
    native_wr32(obj + 8u, p_float(-2.0f, 2.0f, odd));
    native_wr32(obj + 0x14u, tab);
    for (i = 0u; i < 0x100u; ++i) native_wr32(tab + 4u * i, p_float(0.0f, 4.0f, odd));
    native_wr32(at, obj);
}

static void p_tentry(uint32_t id, int odd) {
    native_wr32(NATIVE_PAIRS_TABLE + 8u * id, p_float(-1.0f, 1.0f, odd));
    native_wr32(NATIVE_PAIRS_TABLE + 8u * id + 4u, p_float(-1.0f, 1.0f, odd));
}

/* Kinds: 0-7 ordinary; 8 the vector's data over the bit set; 9 an other object is this; 10 two other objects overlap;
 * 11 an other object's pushed fields over its own entry; 12 the vector's free slot over its count (ids 8-95, one free
 * slot); 13 odd floats; 14 an
 * MXCSR the core declines; 15 a full vector (0x101a2d50 grows it). */
static void pairs_case(int it, pairs_stats *st) {
    uint32_t kind = rn(16), S, self, arg, cells, count, i, j, nothers, others[8], ids[8], start, r[8], fl, mx, esp, eip;
    uint32_t cur_cell = 0u, cur_e = 0u, cur_i = 0u, vcap, vcount, data, ncand = 0u, cand_e[64], cand_c[64], cand_i[64];
    int odd = kind == 13u, over_used = 0, grid = rn(2) == 0u;
    char head[256];
    ++st->cases;
    ++st->kinds[kind];
    for (i = 0u; i < TREG_SIZE; i += 4u) native_wr32(g_treg + i, rnd());
    for (i = g_trun[1].lo; i < g_trun[1].hi; i += 4u) native_wr32(i, rnd());
    g_thp = g_treg + 0x40u;
    S = g_stack_top - 0x40u - 4u * rn(64);
    /* this */
    self = t_take(0xd0u, 4u);
    native_pairs_wr8(self + 0x38u, rn(10) == 0u ? 0u : 1u + rn(255));
    native_wr32(self + 0x40u, rn(10) == 0u ? p_flags() & ~0x287u : p_flags());
    native_wr32(self + 0x34u, rnd());
    native_pairs_wr8(self + 0x3bu, rn(2));
    native_wr32(self + 0x44u, p_mask());
    native_wr32(self + 0x4cu, rn(3) == 0u ? 0u : 1u + rn(3));
    for (i = 0x50u; i <= 0x58u; i += 4u) native_wr32(self + i, p_pos(-3.0f, 3.0f, odd, grid));
    native_wr32(self + 0x5cu, p_pos(0.0f, 4.0f, odd, grid));
    native_wr32(self + 0x60u, p_pos(0.0f, 4.0f, odd, grid));
    p_obj450(self + 0x64u, odd);
    native_wr16(self + 0x68u, (uint16_t)(rn(4) == 0u ? rnd() : rn(96)));
    p_tentry(native_pairs_rd16(self + 0x68u), odd);
    for (i = 0x6cu; i <= 0xa0u; i += 4u) native_wr32(self + i, p_float(-2.0f, 2.0f, odd));
    native_wr32(self + 0x94u, rn(3) == 0u ? 0u : rn(5));
    native_wr32(self + 0xb4u, rn(3));
    /* the other objects */
    nothers = 1u + rn(6);
    for (j = 0u; j < nothers; ++j) {
        uint32_t o = t_take(0x80u, 4u);
        if (kind == 9u && j == 0u) o = self;
        if (kind == 10u && j == 1u) o = others[0] + 4u * (1u + rn(8));
        others[j] = o;
        ids[j] = kind == 12u ? 8u + rn(88) : rn(4) == 0u ? rnd() & 0xffffu : rn(96);
        if (o == self) continue;
        native_pairs_wr8(o, rn(6) == 0u ? rn(3) : 1u);
        native_pairs_wr8(o + 1u, rn(6) == 0u ? 1u : 0u);
        native_pairs_wr8(o + 2u, rn(3) == 0u ? 1u : rn(4) == 0u ? 2u : 0u);
        native_pairs_wr8(o + 3u, rn(2));
        native_wr32(o + 8u, p_flags());
        native_wr32(o + 0xcu, rn(3) == 0u ? native_rd32(self + 0x44u) : p_mask());
        native_wr32(o + 0x10u, rn(8) == 0u ? native_rd32(self + 0x34u) : rnd());
        native_wr32(o + 0x14u, rn(3) == 0u ? 0u : 1u + rn(3));
        for (i = 0x18u; i <= 0x20u; i += 4u) native_wr32(o + i, p_pos(-3.0f, 3.0f, odd, grid));
        native_wr32(o + 0x24u, p_pos(0.0f, 4.0f, odd, grid));
        native_wr32(o + 0x28u, p_pos(0.0f, 4.0f, odd, grid));
        p_obj450(o + 0x2cu, odd);
        native_wr16(o + 0x30u, (uint16_t)(rn(4) == 0u ? rnd() : rn(96)));
        p_tentry(native_pairs_rd16(o + 0x30u), odd);
        for (i = 0x34u; i <= 0x68u; i += 4u) native_wr32(o + i, p_float(-2.0f, 2.0f, odd));
        native_wr32(o + 0x5cu, rn(3) == 0u ? 0u : rn(5));
        native_wr32(o + 0x7cu, rn(3));
    }
    if (rn(8) == 0u) native_wr32(self + 0x48u, ids[0] | (rnd() << 16)); else native_wr32(self + 0x48u, rnd());
    /* the bit set and vector */
    arg = t_take(0x2010u, 4u);
    memset(NATIVE_GP(arg), 0, 0x2000u);
    for (j = 0u; j < nothers; ++j) {
        if (rn(4) == 0u) native_wr32(arg + 4u * (ids[j] >> 5), native_rd32(arg + 4u * (ids[j] >> 5)) | 1u << (ids[j] & 31u));
    }
    vcap = rn(6) == 0u ? 0u : 1u + rn(64);
    vcount = vcap == 0u ? 0u : kind == 15u ? vcap : rn(vcap);
    if (kind == 12u) { /* the append over the count makes it id + 1 (>= 9): the next append grows the vector */
        vcount = rn(8);
        vcap = vcount + 1u;
    }
    data = vcap != 0u ? t_take(2u * vcap, 2u) : rn(2) ? t_take(4u, 2u) : 0u;
    if (kind == 8u && vcap != 0u) data = arg + 4u * rn(0x7f0u) - 2u * vcount;
    if (kind == 12u && vcap != 0u) data = arg + 0x2008u - 2u * vcount;
    native_wr32(arg + 0x2004u, vcap);
    native_wr32(arg + 0x2008u, vcount);
    native_wr32(arg + 0x200cu, data);
    native_wr32(0x11bd17f8u, p_float(0.0f, 2.0f, odd));
    native_wr16(0x11bd17fcu, (uint16_t)rnd());
    native_wr32(0x11bd2484u, rnd());
    native_wr32(0x11bd2488u, rnd());
    /* the cells and their entries */
    count = rn(8) == 0u ? 0u : 1u + rn(4);
    cells = t_take(0x1cu * (count != 0u ? count : 1u), 4u);
    native_wr32(self + 0xc8u, cells);
    native_wr32(self + 0xccu, count);
    for (i = 0u; i < count; ++i) {
        uint32_t cell = cells + 0x1cu * i, slot = t_take(4u, 4u), n = rn(5), prev = slot;
        int cell_in = 0;
        native_wr32(cell + 0x18u, slot);
        native_wr32(slot, 0u);
        for (j = 0u; j < n; ++j) {
            uint32_t e, k = rn(nothers);
            if (!cell_in && rn(10) == 0u) {
                e = cell; /* the cell itself in its list: skipped */
                cell_in = 1;
            } else {
                e = t_take(0x18u, 4u);
                if (kind == 11u && !over_used && others[k] != self && (kind != 10u || k != 1u)) {
                    e = others[k] + 0x54u; /* the pushes to [o+0x54], [o+0x58] and [o+0x5c] land on its +0, +4, +8 */
                    over_used = 1;
                }
                native_wr32(e, rn(6) == 0u ? 8u : rn(3));
                native_wr32(e + 4u, ids[k] | (rnd() << 16));
                native_wr32(e + 8u, others[k]);
                if (native_rd32(e) == 8u) {
                    uint32_t obj = t_take(4u, 4u), vt = t_take(0x4cu, 4u);
                    native_wr32(e + 0xcu, obj);
                    native_wr32(obj, vt);
                    native_wr32(vt + 0x48u, (uint32_t)(uintptr_t)&pairs_vcall);
                }
            }
            native_wr32(prev == slot ? slot : prev + 0x14u, e);
            prev = e;
            if (e != cell && ncand < 64u) {
                cand_e[ncand] = e;
                cand_c[ncand] = cell;
                cand_i[ncand] = i;
                ++ncand;
            }
        }
        native_wr32(prev == slot ? slot : prev + 0x14u, 0u);
    }
    /* where it starts */
    start = ncand != 0u ? rn(4) : 0u;
    for (i = 0u; i < 8u; ++i) r[i] = rnd();
    fp_case_setup(0x027fu, pick_depth());
    mx = kind == 14u ? (rn(2) ? 0x9f80u : 0x1f00u | rn(64)) : 0x1f80u | (rn(4) == 0u ? rn(64) : 0u);
    g_mx_in = mx;
    g_fx_mode = 0u;
    if (start != 0u) {
        j = rn(ncand);
        cur_e = cand_e[j];
        cur_cell = cand_c[j];
        cur_i = cand_i[j];
        native_wr32(S + 0x18u, native_rd32(self + 0x34u));
        native_wr32(S + 0x1cu, cur_i);
        native_wr32(S + 0x30u, cur_cell);
        native_wr32(S + 0x34u, cur_e);
        native_pairs_wr8(S + 0x3au, rn(2));
        r[6] = native_rd32(cur_e + 8u);
        r[7] = self;
        if (start == 2u) { /* after 0x1038a450: the frame's floats, AL its answer */
            for (i = 0x20u; i <= 0x2cu; i += 4u) native_wr32(S + i, p_float(-4.0f, 16.0f, odd));
            r[0] = (rnd() & ~0xffu) | (rn(3) == 0u ? 0u : 1u);
        } else if (start == 1u) {
            native_wr32(S + 0x2cu, native_rd32(cur_e + 4u));
        }
    }
    eip = start == 0u ? NATIVE_PAIRS_ENTRY : start == 1u ? NATIVE_PAIRS_RESUME_PUSH : start == 2u ? NATIVE_PAIRS_RESUME_PAIR
                                                                                                  : NATIVE_PAIRS_RESUME_KIND8;
    esp = start == 0u ? S + 0x3cu : start == 2u ? S - 0x28u : S;
    native_wr32(S + 0x3cu, (uint32_t)(uintptr_t)&seg_stop);
    native_wr32(S + 0x40u, arg);
    if (start == 0u) r[1] = self;
    r[4] = esp;
    fl = rnd() & FLAGS_MASK;
    g_nruns = 2u;
    g_runs = g_trun;
    runs_copy(0);
    sprintf(head, "0x1038a6a0 case %d: kind %u, from 0x%08x, %u cells, %u others, vector %u/%u at 0x%08x, mxcsr %04x", it, kind,
            eip, count, nothers, vcount, vcap, data, mx);
    pairs_compare(eip, r, fl, (const uint8_t(*)[16])g_xmm_in, mx, S, head, st);
    g_runs = NULL;
    g_nruns = 0u;
}

/* A recorded call: run_cases has mapped its blocks, written its bytes and moved its pointers. */
static void rec_pairs(const native_case_head *h, const char *head, pairs_stats *st) {
    uint32_t r[8], i, fl = 0u, S;
    static const uint32_t bits[6] = {0x1u, 0x4u, 0x10u, 0x40u, 0x80u, 0x800u}; /* CF PF AF ZF SF OF */
    for (i = 0u; i < 8u; ++i) r[i] = g_in[i];
    r[4] = g_esp0;
    for (i = 0u; i < 6u; ++i) fl |= h->flags[i] ? bits[i] : 0u;
    S = h->entry == NATIVE_PAIRS_ENTRY ? g_esp0 - 0x3cu : h->entry == NATIVE_PAIRS_RESUME_PAIR ? g_esp0 + 0x28u : g_esp0;
    native_wr32(S + 0x3cu, (uint32_t)(uintptr_t)&seg_stop); /* the return address */
    runs_copy(0);
    pairs_compare(h->entry, r, fl, (const uint8_t(*)[16])h->xmm, h->mxcsr, S, head, st);
}

/* ==== 0x100ff8f0: the first place a counted byte string holds another (string_find.h) ======================
 * A case calls the original at its entry (thiscall: ECX the string searched, [esp0+4] the string looked for,
 * [esp0+8] the position) and runs the core on the same memory. Compared: the case's memory, the stack above the
 * final ESP (esp0 + 12), EAX..EDI, ESP, CF PF AF ZF SF OF, XMM0-7, MXCSR and the x87 state; the core's registers and
 * flags are derived as live_native.c derives them (EDX 0xffffffff, EBX EBP ESI EDI as at the entry, the flags of
 * add esp0 - 8, 8). A case the core must decline (a length of 0x80000000 or more, kinds FK_HUGE_*) is not run on the
 * original, which would read far past the strings. */
#define FIND_LO NATIVE_FIND_ENTRY
#define FIND_HI 0x100ffa0bu /* one past `ret 8` at 0x100ffa08 */
#define FIND_NINSN 114u     /* instructions in 0x100ff8f0..0x100ffa08 (linear disassembly) */
static uint8_t g_cov_find[FIND_HI - FIND_LO];
enum { FK_SUB, FK_RANDOM, FK_ALIAS, FK_SELF, FK_EMPTY, FK_LONGER, FK_POS_PAST, FK_LONG, FK_HUGE_HAY, FK_HUGE_LEN, FK_N };
static const char *const k_fk[FK_N] = {"needle from the string", "random needle", "needle inside the string's bytes",
                                       "the string itself", "empty needle", "needle longer", "position past the end",
                                       "long strings", "string length 2^31 or more", "needle length 2^31 or more"};

typedef struct find_stats {
    int cases, mismatches, compared, handed_back, own, moved, unmapped, image_differs, raised;
    int found, not_found, early, kinds[FK_N];
} find_stats;

static __declspec(noinline) int run_native_find(uint32_t ecx, uint32_t esp0, native_find_out *o) {
    int st;
    __try {
        fp_setup();
        st = native_find_run(NULL, ecx, esp0, o);
        fp_capture();
    } __except (orig_filter(GetExceptionInformation())) {
        st = -1;
        fp_reset();
    }
    return st;
}

/* The registers, flags and FP checks a run that returned shares (random and recorded cases). */
static int find_check_regs(const cpu_state *so, const cpu_state *sn, const native_find_out *o, const uint32_t in[8],
                           uint32_t esp0, const uint8_t *xmm_in) {
    int bad = 0, i;
    bad |= cmp_u32("EAX", so->r[0], o->eax);
    bad |= cmp_u32("ECX", so->r[1], o->ecx);
    bad |= cmp_u32("EDX", so->r[2], 0xffffffffu);
    bad |= cmp_u32("EBX", so->r[3], in[3]);
    bad |= cmp_u32("ESP", so->r[4], esp0 + 12u);
    bad |= cmp_u32("EBP", so->r[5], in[5]);
    bad |= cmp_u32("ESI", so->r[6], in[6]);
    bad |= cmp_u32("EDI", so->r[7], in[7]);
    bad |= cmp_u32("EFLAGS & 0x8d5", so->fl & FLAGS_MASK, add_flags(esp0 - 8u, 8u));
    for (i = 0; i < 8; ++i) {
        bad |= cmp_xmm(i, so->xmm[i], xmm_in + 16 * i);
    }
    bad |= cmp_fp(so, sn);
    return bad;
}

static void find_fill(uint32_t at, uint32_t len, uint32_t alphabet) {
    uint32_t i;
    for (i = 0u; i < len; ++i) {
        NATIVE_GP(at)[i] = (uint8_t)(alphabet == 256u ? rnd() : 'a' + rn(alphabet));
    }
}

static void find_case(int it, find_stats *st) {
    static const uint32_t alphabets[4] = {2u, 4u, 26u, 256u};
    uint32_t r = rn(1000), kind, esp0 = g_stack_top - 4u * rn(4), alphabet = alphabets[rn(4)];
    uint32_t hay_len, len, pos, hay_obj, nd_obj, hay, needle, args[2], at;
    native_find_out o;
    cpu_state so, sn;
    int ok, nat, bad = 0, stk_orig, stk_nat;
    char head[512];
    kind = r < 400u ? FK_SUB : r < 600u ? FK_RANDOM : r < 680u ? FK_ALIAS : r < 700u ? FK_SELF : r < 740u ? FK_EMPTY
         : r < 800u ? FK_LONGER : r < 860u ? FK_POS_PAST : r < 960u ? FK_LONG : r < 980u ? FK_HUGE_HAY : FK_HUGE_LEN;
    hay_len = kind == FK_LONG ? 64u + rn(4000) : rn(10) == 0u ? 0u : rn(80);
    len = kind == FK_EMPTY ? 0u : kind == FK_LONGER ? hay_len + 1u + rn(8) : kind == FK_LONG ? 1u + rn(64) : rn(13);
    if (kind == FK_SUB || kind == FK_ALIAS) {
        len = hay_len != 0u ? rn(hay_len + 1u) : 0u;
        if (len > 24u && rn(4) != 0u) len = rn(25);
    }
    pos = rn(10) < 6u ? 0u : rn(hay_len + 4u);
    if (kind == FK_POS_PAST) pos = rn(2) ? hay_len + rn(16) : 0xffffffffu - rn(4);
    ar_reset();
    hay_obj = ar_take(12u);
    nd_obj = kind == FK_SELF ? hay_obj : ar_take(12u);
    hay = ar_take(hay_len + GUARD);
    find_fill(hay, hay_len, alphabet);
    needle = kind == FK_SELF ? hay : 0u;
    if (kind == FK_SELF) {
        len = hay_len;
    } else if (kind == FK_ALIAS) {
        needle = hay + rn(hay_len - len + 1u);
    } else {
        needle = ar_take(len + GUARD);
        if (kind == FK_SUB && len != 0u) {
            memcpy(NATIVE_GP(needle), NATIVE_GP(hay + rn(hay_len - len + 1u)), len);
            if (rn(4) == 0u) NATIVE_GP(needle)[rn(len)] ^= (uint8_t)(1u + rn(255)); /* a near miss */
        } else {
            find_fill(needle, len, alphabet);
        }
    }
    if (kind == FK_SUB && hay_len >= 2u * len && len != 0u && rn(2)) { /* the needle twice, the second after pos */
        at = hay + hay_len - len - rn(hay_len - 2u * len + 1u);
        memcpy(NATIVE_GP(at), NATIVE_GP(needle), len);
    }
    (void)ar_take(GUARD);
    if (kind == FK_HUGE_HAY) hay_len = 0x80000000u + rnd() % 0x7fffffffu;
    if (kind == FK_HUGE_LEN) len = 0x80000000u + rnd() % 0x7fffffffu;
    native_wr32(hay_obj, hay_len);
    native_wr32(hay_obj + 4u, rnd());
    native_wr32(hay_obj + 8u, hay);
    if (kind != FK_SELF) {
        native_wr32(nd_obj, len);
        native_wr32(nd_obj + 4u, rnd());
        native_wr32(nd_obj + 8u, needle);
    }
    sprintf(head, "0x100ff8f0 iteration %d (%s): string 0x%08x [%u at 0x%08x], needle 0x%08x [%u at 0x%08x], pos %u, "
                  "alphabet %u, esp0=0x%08x", it, k_fk[kind], hay_obj, hay_len, hay, nd_obj, len, needle, pos, alphabet, esp0);
    ++st->cases;
    ++st->kinds[kind];
    args[0] = nd_obj;
    args[1] = pos;
    fp_case_setup(k_fcw[rn(5)], pick_depth());
    g_in[0] = rnd();
    g_in[1] = hay_obj;
    g_in[2] = rnd();
    g_in[3] = rnd();
    g_in[4] = 0u;
    g_in[5] = rnd();
    g_in[6] = rnd();
    g_in[7] = rnd();
    g_target = FIND_LO;
    g_esp0 = esp0;
    stack_pattern();
    memcpy(g_snap, g_arena, g_ar_used);
    stack_prep(esp0, args, 2u);
    memcpy(g_stk_ready, NATIVE_GP(esp0 - STK_LO), sizeof g_stk_ready);
    if (kind == FK_HUGE_HAY || kind == FK_HUGE_LEN) { /* must be declined; the original is not run */
        memset(&o, 0, sizeof o);
        nat = run_native_find(hay_obj, esp0, &o);
        if (nat != 0) {
            rep("  the core %s a call it must decline\n", nat > 0 ? "ran" : "raised on");
            bad = 1;
        } else if (memcmp(g_arena, g_snap, g_ar_used) != 0 || !stack_above_same(esp0, esp0 - STK_LO)) {
            rep("  the core wrote memory before declining\n");
            bad = 1;
        }
        st->handed_back += nat == 0;
        if (bad) {
            ++st->mismatches;
            rep_print(head);
        } else {
            rep_clear();
        }
        return;
    }
    if (it % 64 == 0) {
        run_orig_stepped(FIND_LO, FIND_HI, g_cov_find);
        memcpy(g_arena, g_snap, g_ar_used);
        stack_prep(esp0, args, 2u);
    }
    ok = run_orig();
    save_state(&so);
    stk_orig = stack_above_same(esp0, esp0 + 12u);
    memcpy(g_res, g_arena, g_ar_used);
    memcpy(g_arena, g_snap, g_ar_used);
    stack_prep(esp0, args, 2u);
    memset(&o, 0, sizeof o);
    nat = run_native_find(hay_obj, esp0, &o);
    save_state(&sn);
    stk_nat = stack_above_same(esp0, esp0 - STK_LO);
    if (nat < 0) {
        rep("  the core raised 0x%08lx at eip 0x%08x (address 0x%08x)\n", (unsigned long)g_exc_code, g_exc_eip, g_exc_addr);
        bad = 1;
    } else if (nat == 0) {
        rep("  the core declined a call it takes\n");
        ++st->handed_back;
        bad = 1;
    } else if (!ok) {
        rep("  the original raised 0x%08lx at eip 0x%08x (address 0x%08x)\n", (unsigned long)g_exc_code, g_exc_eip, g_exc_addr);
        bad = 1;
    } else {
        ++st->compared;
        st->found += o.eax != 0xffffffffu;
        st->not_found += o.eax == 0xffffffffu;
        st->early += hay_len - (pos < hay_len ? pos : hay_len) < len;
        bad |= cmp_bytes("case memory", g_ar, g_res, g_arena, g_ar_used);
        if (!stk_orig || !stk_nat) {
            rep("  stack: original %s above the final ESP, native %s the whole frame\n", stk_orig ? "kept" : "changed",
                stk_nat ? "kept" : "changed");
            bad = 1;
        }
        bad |= find_check_regs(&so, &sn, &o, g_in, esp0, g_xmm_in);
    }
    if (bad) {
        ++st->mismatches;
        rep_print(head);
    } else {
        rep_clear();
    }
}

/* A recorded call: the original from the record's state, then the core on the record's memory. */
static void rec_find(const native_case_head *h, const char *head, find_stats *st) {
    native_find_out o;
    cpu_state so, sn;
    uint32_t esp0 = g_esp0, dead = esp0 - REC_MARGIN;
    int ok, nat, bad = 0;
    ok = run_orig();
    save_state(&so);
    runs_copy(1);
    runs_copy(2);
    memset(&o, 0, sizeof o);
    nat = run_native_find(g_in[1], esp0, &o);
    save_state(&sn);
    if (nat < 0) {
        rep("  the core raised 0x%08lx at eip 0x%08x (address 0x%08x)\n", (unsigned long)g_exc_code, g_exc_eip, g_exc_addr);
        ++st->raised;
        bad = 1;
    } else if (nat == 0) {
        ++st->handed_back;
        bad |= rec_cmp("declined, but the core wrote memory", 0, 0u, 0u, 0);
    } else if (!ok) {
        rep("  the original raised 0x%08lx at eip 0x%08x (address 0x%08x)\n", (unsigned long)g_exc_code, g_exc_eip, g_exc_addr);
        bad = 1;
    } else {
        ++st->compared;
        st->found += o.eax != 0xffffffffu;
        st->not_found += o.eax == 0xffffffffu;
        bad |= rec_cmp("memory", 1, dead, esp0 + 12u, 0);
        bad |= rec_cmp("the stack below the final ESP, which the core never writes", 0, dead, esp0 + 12u, 1);
        bad |= find_check_regs(&so, &sn, &o, g_in, esp0, (const uint8_t *)h->xmm);
    }
    if (bad) {
        ++st->mismatches;
        rep_print(head);
    } else {
        rep_clear();
    }
}

/* ==== 0x100f28a0: whether two counted byte strings hold the same bytes (string_equals.h) ======================
 * A case calls the original at its entry (cdecl: [esp0+4] and [esp0+8] the two strings) and runs the core on the same
 * memory. Compared: the case's memory, the stack above the final ESP (esp0 + 4), EAX..EDI, ESP, CF PF AF ZF SF OF,
 * XMM0-7, MXCSR and the x87 state; the core's flags are derived as live_native.c derives them (those of a 32-bit
 * subtraction that is 0 when the strings are equal, of `xor al, al` when they are not). A case the core must decline
 * (equal lengths of 0x80000000 or more, kind EK_HUGE) is not run on the original, which would read far past them. */
#define EQ_LO NATIVE_EQ_ENTRY
#define EQ_HI 0x100f28d5u /* one past the `ret` at 0x100f28d4 */
#define EQ_NINSN 26u      /* instructions in 0x100f28a0..0x100f28d4 (linear disassembly) */
static uint8_t g_cov_eq[EQ_HI - EQ_LO];
enum { EK_EQUAL, EK_DIFF, EK_LEN, EK_RANDOM, EK_SAME_OBJ, EK_SAME_DATA, EK_OVERLAP, EK_EMPTY, EK_LONG, EK_HUGE, EK_N };
static const char *const k_ek[EK_N] = {"equal bytes", "one byte differs", "lengths differ", "random bytes",
                                       "the same string twice", "the same bytes twice", "overlapping bytes", "both empty",
                                       "long strings", "length 2^31 or more"};

typedef struct eq_stats {
    int cases, mismatches, compared, handed_back, own, moved, unmapped, image_differs, raised;
    int equal, differ, kinds[EK_N];
} eq_stats;

static __declspec(noinline) int run_native_eq(uint32_t esp0, native_eq_out *o) {
    int st;
    __try {
        fp_setup();
        st = native_eq_run(NULL, esp0, o);
        fp_capture();
    } __except (orig_filter(GetExceptionInformation())) {
        st = -1;
        fp_reset();
    }
    return st;
}

static int eq_check_regs(const cpu_state *so, const cpu_state *sn, const native_eq_out *o, const uint32_t in[8],
                         uint32_t esp0, const uint8_t *xmm_in) {
    int bad = 0, i;
    bad |= cmp_u32("EAX", so->r[0], o->eax);
    bad |= cmp_u32("ECX", so->r[1], o->ecx);
    bad |= cmp_u32("EDX", so->r[2], o->edx);
    bad |= cmp_u32("EBX", so->r[3], in[3]);
    bad |= cmp_u32("ESP", so->r[4], esp0 + 4u);
    bad |= cmp_u32("EBP", so->r[5], in[5]);
    bad |= cmp_u32("ESI", so->r[6], in[6]);
    bad |= cmp_u32("EDI", so->r[7], in[7]);
    bad |= cmp_u32("EFLAGS & 0x8d5", so->fl & FLAGS_MASK, o->equal ? sub_flags(o->eax, o->eax) : logic_flags(0u));
    for (i = 0; i < 8; ++i) {
        bad |= cmp_xmm(i, so->xmm[i], xmm_in + 16 * i);
    }
    bad |= cmp_fp(so, sn);
    return bad;
}

static void eq_case(int it, eq_stats *st) {
    static const uint32_t alphabets[4] = {2u, 4u, 26u, 256u};
    uint32_t r = rn(1000), kind, esp0 = g_stack_top - 4u * rn(4), alphabet = alphabets[rn(4)];
    uint32_t len, lenb, a_obj, b_obj, pa, pb, args[2];
    native_eq_out o;
    cpu_state so, sn;
    int ok, nat, bad = 0, stk_orig, stk_nat;
    char head[512];
    kind = r < 250u ? EK_EQUAL : r < 450u ? EK_DIFF : r < 600u ? EK_LEN : r < 700u ? EK_RANDOM : r < 740u ? EK_SAME_OBJ
         : r < 780u ? EK_SAME_DATA : r < 840u ? EK_OVERLAP : r < 880u ? EK_EMPTY : r < 980u ? EK_LONG : EK_HUGE;
    len = kind == EK_EMPTY ? 0u : kind == EK_LONG ? 64u + rn(4000) : rn(10) == 0u ? 0u : rn(80);
    lenb = len;
    if (kind == EK_LEN) {
        while (lenb == len) lenb = rn(10) == 0u ? rnd() : rn(90);
    }
    ar_reset();
    (void)ar_take(rn(256)); /* the strings' bytes at any address mod 256: EAX keeps their upper 24 bits */
    a_obj = ar_take(12u);
    b_obj = kind == EK_SAME_OBJ ? a_obj : ar_take(12u);
    pa = ar_take(len + 8u + GUARD);
    find_fill(pa, len + 8u, alphabet);
    pb = pa;
    if (kind == EK_OVERLAP) {
        pb = pa + rn(9);
    } else if (kind != EK_SAME_OBJ && kind != EK_SAME_DATA) {
        uint32_t lb = kind == EK_LEN && lenb > 100u ? 100u : lenb; /* different lengths: the bytes are not read */
        pb = ar_take(lb + GUARD);
        if (kind == EK_RANDOM || kind == EK_LEN) {
            find_fill(pb, lb, alphabet);
        } else {
            memcpy(NATIVE_GP(pb), NATIVE_GP(pa), len);
        }
        if (kind == EK_DIFF && len != 0u) {
            uint32_t at = rn(3) == 0u ? (rn(2) ? 0u : len - 1u) : rn(len);
            NATIVE_GP(pb)[at] ^= (uint8_t)(1u + rn(255));
        }
        if (kind == EK_LONG && rn(2)) NATIVE_GP(pb)[rn(len)] ^= (uint8_t)(1u + rn(255));
    }
    (void)ar_take(GUARD);
    if (kind == EK_HUGE) len = lenb = 0x80000000u + rnd() % 0x7fffffffu;
    native_wr32(a_obj, len);
    native_wr32(a_obj + 4u, rnd());
    native_wr32(a_obj + 8u, pa);
    if (b_obj != a_obj) {
        native_wr32(b_obj, lenb);
        native_wr32(b_obj + 4u, rnd());
        native_wr32(b_obj + 8u, pb);
    }
    sprintf(head, "0x100f28a0 iteration %d (%s): a 0x%08x [%u at 0x%08x], b 0x%08x [%u at 0x%08x], alphabet %u, esp0=0x%08x",
            it, k_ek[kind], a_obj, len, pa, b_obj, lenb, pb, alphabet, esp0);
    ++st->cases;
    ++st->kinds[kind];
    args[0] = a_obj;
    args[1] = b_obj;
    fp_case_setup(k_fcw[rn(5)], pick_depth());
    g_in[0] = rnd();
    g_in[1] = rnd();
    g_in[2] = rnd();
    g_in[3] = rnd();
    g_in[4] = 0u;
    g_in[5] = rnd();
    g_in[6] = rnd();
    g_in[7] = rnd();
    g_target = EQ_LO;
    g_esp0 = esp0;
    stack_pattern();
    memcpy(g_snap, g_arena, g_ar_used);
    stack_prep(esp0, args, 2u);
    memcpy(g_stk_ready, NATIVE_GP(esp0 - STK_LO), sizeof g_stk_ready);
    if (kind == EK_HUGE) { /* must be declined; the original is not run */
        memset(&o, 0, sizeof o);
        nat = run_native_eq(esp0, &o);
        if (nat != 0) {
            rep("  the core %s a call it must decline\n", nat > 0 ? "ran" : "raised on");
            bad = 1;
        } else if (memcmp(g_arena, g_snap, g_ar_used) != 0 || !stack_above_same(esp0, esp0 - STK_LO)) {
            rep("  the core wrote memory before declining\n");
            bad = 1;
        }
        st->handed_back += nat == 0;
        if (bad) {
            ++st->mismatches;
            rep_print(head);
        } else {
            rep_clear();
        }
        return;
    }
    if (it % 64 == 0) {
        run_orig_stepped(EQ_LO, EQ_HI, g_cov_eq);
        memcpy(g_arena, g_snap, g_ar_used);
        stack_prep(esp0, args, 2u);
    }
    ok = run_orig();
    save_state(&so);
    stk_orig = stack_above_same(esp0, esp0 + 4u);
    memcpy(g_res, g_arena, g_ar_used);
    memcpy(g_arena, g_snap, g_ar_used);
    stack_prep(esp0, args, 2u);
    memset(&o, 0, sizeof o);
    nat = run_native_eq(esp0, &o);
    save_state(&sn);
    stk_nat = stack_above_same(esp0, esp0 - STK_LO);
    if (nat < 0) {
        rep("  the core raised 0x%08lx at eip 0x%08x (address 0x%08x)\n", (unsigned long)g_exc_code, g_exc_eip, g_exc_addr);
        bad = 1;
    } else if (nat == 0) {
        rep("  the core declined a call it takes\n");
        ++st->handed_back;
        bad = 1;
    } else if (!ok) {
        rep("  the original raised 0x%08lx at eip 0x%08x (address 0x%08x)\n", (unsigned long)g_exc_code, g_exc_eip, g_exc_addr);
        bad = 1;
    } else {
        ++st->compared;
        st->equal += o.equal != 0u;
        st->differ += o.equal == 0u;
        bad |= cmp_bytes("case memory", g_ar, g_res, g_arena, g_ar_used);
        if (!stk_orig || !stk_nat) {
            rep("  stack: original %s above the final ESP, native %s the whole frame\n", stk_orig ? "kept" : "changed",
                stk_nat ? "kept" : "changed");
            bad = 1;
        }
        bad |= eq_check_regs(&so, &sn, &o, g_in, esp0, g_xmm_in);
    }
    if (bad) {
        ++st->mismatches;
        rep_print(head);
    } else {
        rep_clear();
    }
}

/* A recorded call: the original from the record's state, then the core on the record's memory. */
static void rec_eq(const native_case_head *h, const char *head, eq_stats *st) {
    native_eq_out o;
    cpu_state so, sn;
    uint32_t esp0 = g_esp0, dead = esp0 - REC_MARGIN;
    int ok, nat, bad = 0;
    ok = run_orig();
    save_state(&so);
    runs_copy(1);
    runs_copy(2);
    memset(&o, 0, sizeof o);
    nat = run_native_eq(esp0, &o);
    save_state(&sn);
    if (nat < 0) {
        rep("  the core raised 0x%08lx at eip 0x%08x (address 0x%08x)\n", (unsigned long)g_exc_code, g_exc_eip, g_exc_addr);
        ++st->raised;
        bad = 1;
    } else if (nat == 0) {
        ++st->handed_back;
        bad |= rec_cmp("declined, but the core wrote memory", 0, 0u, 0u, 0);
    } else if (!ok) {
        rep("  the original raised 0x%08lx at eip 0x%08x (address 0x%08x)\n", (unsigned long)g_exc_code, g_exc_eip, g_exc_addr);
        bad = 1;
    } else {
        ++st->compared;
        st->equal += o.equal != 0u;
        st->differ += o.equal == 0u;
        bad |= rec_cmp("memory", 1, dead, esp0 + 4u, 0);
        bad |= rec_cmp("the stack below the final ESP, which the core never writes", 0, dead, esp0 + 4u, 1);
        bad |= eq_check_regs(&so, &sn, &o, g_in, esp0, (const uint8_t *)h->xmm);
    }
    if (bad) {
        ++st->mismatches;
        rep_print(head);
    } else {
        rep_clear();
    }
}

/* Delta 0 when every block is free here, else the first base address (from 0x80000000 up, then from 0x01000000)
 * that takes the lowest block of the case and leaves every block free. Returns 0 and sets *found when one fits. */
static uint32_t pick_delta(const native_case_head *h, const native_case_range *const *rg, int *found) {
    uint32_t i, lo = h->r[4] - REC_MARGIN, base;
    *found = 1;
    if (case_blocks(h, rg, 0u)) return 0u;
    for (i = 0u; i < h->n_ranges; ++i) {
        if (!(rg[i]->flags & (NATIVE_RANGE_IMAGE | NATIVE_RANGE_FIXED)) && rg[i]->addr < lo) lo = rg[i]->addr;
    }
    lo &= ~(BLOCK - 1u);
    for (base = 0x80000000u; base < 0xfe000000u; base += 0x01000000u) {
        if (case_blocks(h, rg, base - lo)) return base - lo;
    }
    for (base = 0x01000000u; base < 0x80000000u; base += 0x01000000u) {
        if (case_blocks(h, rg, base - lo)) return base - lo;
    }
    *found = 0;
    return 0u;
}

/* ==== 0x103c0230: a float grid sampled at a point, bilinear (terrain_sample.h) ===========================
 * thiscall, the point the one stack argument; a leaf. The original runs from its entry to `ret 4` (ESP esp0 + 8),
 * the core from the same state followed by the stand-in's fld of its result (0x103c03ba, as live_native.c runs it).
 * Compared as 0x1018ce70's cases are: every byte of the case arena and of the stack above the final ESP, EAX..EDI,
 * ESP, CF PF AF ZF SF OF (of 0x103c03be add esp, 0xc), XMM0-7 (the core leaves XMM0-5), MXCSR and the x87 state. The
 * core writes no guest byte, so the stack and the arena are also checked unchanged by it in every case. A case it
 * declines must have its point or grid over the frame [esp0 - 0x1c, esp0 + 8) (declined before any operation) or a
 * cell over it (after the roundings; its last cell address must be the original's [grid] + 8 * EAX). With ST7 in
 * use live_native.c hands back before the core (native_fp_default), so such a case runs the original only. Kinds:
 * odd floats in the point or in the grid's offset, cell size and scale; indices that wrap (a bias of -2..2, a shift
 * with its high bits set, the largest index 0xfffffffe or 0xffffffff: a negative index is kept and q + 1 wraps);
 * cells in the unmapped first 64 KiB (both fault); the point, the grid or the cells over the frame. */
#define BILIN_LO NATIVE_BILIN_ENTRY
#define BILIN_HI 0x103c03c4u /* one past `ret 4` at 0x103c03c1 */
#define BILIN_NINSN 115u     /* instructions in 0x103c0230..0x103c03c1 (linear disassembly) */
enum { BL_NORMAL, BL_ODD_POINT, BL_ODD_GRID, BL_WRAP, BL_FAULT, BL_POINT_FRAME, BL_GRID_FRAME, BL_CELL_FRAME, BL_N };
static uint8_t g_cov_bilin[BILIN_HI - BILIN_LO];

typedef struct bilin_stats {
    int cases, mismatches, compared, declined, st7, raised, stepped, kinds[BL_N];
    int own, moved, unmapped, image_differs; /* recorded calls */
} bilin_stats;

static uint32_t bl_odd(void) {
    static const uint32_t k[] = {0x7fc00000u, 0xffc00000u, 0x7f800000u, 0xff800000u, 0x00000001u, 0x80000001u,
                                 0x007fffffu, 0x80000000u, 0x00000000u, 0x7f7fffffu, 0xff7fffffu, 0x4f000000u, 0xcf000001u};
    return rn(4) == 0u ? nan_bits() : k[rn(sizeof k / sizeof k[0])];
}

static int bl_over_frame(uint32_t a, uint32_t len, uint32_t esp0) {
    return ovl(a, len, esp0 - NATIVE_BILIN_BELOW, NATIVE_BILIN_FRAME);
}

static void bilin_fld(const uint32_t *v) { /* 0x103c03ba fld dword [esp+0x10], of the core's result */
    __asm {
        mov eax, v
        fld dword ptr [eax]
    }
}

/* The core as live_native_103c0230 runs it (native_fp_default holds for every FCW and MXCSR used here but ST7 in use). */
static __declspec(noinline) int run_native_bilin(uint32_t grid, uint32_t esp0, native_bilin_out *o) {
    int r = -1;
    __try {
        fp_setup();
        r = native_bilin(NULL, grid, esp0, o);
        if (r == 1) {
            bilin_fld(&o->result);
        }
        fp_capture();
    } __except (orig_filter(GetExceptionInformation())) {
        r = -1;
        fp_reset();
    }
    return r;
}

/* The rules both kinds of case share. point and data: [esp0 + 4] and [grid] before the runs; ok: the original
 * returned; nat: run_native_bilin's result, 0 when the glue hands back first (fp_default 0); xmm_in: XMM0-7 at entry. */
static int bilin_judge(int ok, int nat, int fp_default, uint32_t point, uint32_t grid, uint32_t data, uint32_t esp0,
                       const cpu_state *so, const cpu_state *sn, const native_bilin_out *o, const uint8_t *xmm_in,
                       bilin_stats *st) {
    int bad = 0, pre = bl_over_frame(point, 8u, esp0) || bl_over_frame(grid, 0x28u, esp0), cells = 0, i;
    for (i = 0; i < 4; ++i) {
        cells |= bl_over_frame(o->cell[i], 4u, esp0);
    }
    if (nat < 0) {
        if (ok) {
            rep("  the core raised 0x%08lx at eip 0x%08x (address 0x%08x); the original returned\n",
                (unsigned long)g_exc_code, g_exc_eip, g_exc_addr);
            bad = 1;
        } else {
            ++st->raised;
        }
    } else if (nat == 0) {
        ++st->declined;
        if (!fp_default) {
            ++st->st7;
        } else if (!pre && !cells) {
            rep("  the core declined, but neither the point, the grid nor a cell (%08x %08x %08x %08x) lies over the frame\n",
                o->cell[0], o->cell[1], o->cell[2], o->cell[3]);
            bad = 1;
        } else if (!pre && ok && o->cell[3] != data + 8u * so->r[0]) {
            rep("  the core declined at the cells, but its last cell 0x%08x is not the original's 0x%08x\n", o->cell[3],
                data + 8u * so->r[0]);
            bad = 1;
        }
    } else {
        ++st->compared;
        if (pre || cells || !fp_default) {
            rep("  the core ran a case it must decline (%s)\n", !fp_default ? "ST7 in use" : pre ? "point or grid over the frame"
                                                                                               : "a cell over the frame");
            bad = 1;
        }
        if (!ok) {
            rep("  the original raised 0x%08lx at eip 0x%08x (address 0x%08x); the core returned\n", (unsigned long)g_exc_code,
                g_exc_eip, g_exc_addr);
            bad = 1;
        } else {
            bad |= cmp_u32("EAX", so->r[0], o->eax);
            bad |= cmp_u32("ECX", so->r[1], o->ecx);
            bad |= cmp_u32("EDX", so->r[2], o->edx);
            bad |= cmp_u32("EBX", so->r[3], g_in[3]);
            bad |= cmp_u32("ESP", so->r[4], esp0 + 8u);
            bad |= cmp_u32("EBP", so->r[5], g_in[5]);
            bad |= cmp_u32("ESI", so->r[6], g_in[6]);
            bad |= cmp_u32("EDI", so->r[7], g_in[7]);
            bad |= cmp_u32("EFLAGS & 0x8d5", so->fl & FLAGS_MASK, add_flags(esp0 - 0xcu, 0xcu));
            for (i = 0; i < 8; ++i) {
                bad |= cmp_xmm(i, so->xmm[i], i < 6 ? o->xmm[i] : xmm_in + 16 * i);
            }
            bad |= cmp_fp(so, sn);
        }
    }
    return bad;
}

static void bilin_stack(uint32_t esp0, uint32_t point) {
    stack_prep(esp0, &point, 1u);
}

static void bilin_case(int it, bilin_stats *st) {
    cpu_state so, sn;
    native_bilin_out o;
    uint32_t r = rn(1000), kind, esp0 = g_stack_top - 4u * rn(4), grid, point, data, largest, shift, ncells, i, depth;
    uint32_t fcw, lo = esp0 - NATIVE_BILIN_BELOW, span;
    float cs = (float)(1u + rn(8)) * 0.5f, off = (float)(int)rn(64) - 32.0f;
    int ok, nat, bad = 0, stk_orig, stk_nat, fp_default;
    DWORD exc_code;
    uint32_t exc_eip, exc_addr;
    char head[512];

    kind = r < 750u ? BL_NORMAL : r < 800u ? BL_ODD_POINT : r < 850u ? BL_ODD_GRID : r < 900u ? BL_WRAP : r < 920u ? BL_FAULT
         : r < 950u ? BL_POINT_FRAME : r < 975u ? BL_GRID_FRAME : BL_CELL_FRAME;
    ++st->kinds[kind];
    ++st->cases;
    ar_reset();
    largest = kind == BL_CELL_FRAME ? rn(2) : rn(40);
    for (shift = 0u; (1u << shift) <= largest; ++shift) {
    }
    shift += rn(2);
    ncells = (largest << shift) + largest + 1u;
    grid = ar_take(0x28u);
    data = ar_take(8u * ncells + 8u * 80u) + 8u * 40u; /* 40 cells of slack each side (BL_WRAP) */
    for (i = 0u; i < ncells; ++i) {
        native_wr32(data + 8u * i, rn(16) != 0u ? bitsf((float)(int)rn(2001) * 0.05f - 50.0f) : bl_odd());
    }
    native_wr32(grid, kind == BL_FAULT ? rn(0x1000) & ~3u : data);
    native_wr32(grid + 8u, shift);
    native_wr32(grid + 0x10u, rn(4) != 0u ? 0u : rn(9) - 4u);
    native_wr32(grid + 0x14u, largest);
    native_wr32(grid + 0x1cu, bitsf(off));
    native_wr32(grid + 0x20u, bitsf(cs));
    native_wr32(grid + 0x24u, bitsf(1.0f / cs));
    point = ar_take(8u);
    span = largest + 6u;
    native_wr32(point, bitsf(off + ((float)rn(span) - 2.0f + (float)rn(64) * (1.0f / 64.0f)) * cs));
    native_wr32(point + 4u, bitsf(off + ((float)rn(span) - 2.0f + (float)rn(64) * (1.0f / 64.0f)) * cs));
    if (kind == BL_ODD_POINT) {
        native_wr32(point + 4u * rn(2), bl_odd());
        if (rn(4) == 0u) native_wr32(point + 4u * rn(2), bl_odd());
    }
    if (kind == BL_ODD_GRID) {
        native_wr32(grid + 0x1cu + 4u * rn(3), bl_odd());
    }
    if (kind == BL_WRAP) {
        native_wr32(grid + 8u, (rnd() & ~31u) | rn(3));
        native_wr32(grid + 0x10u, rn(5) - 2u);
        native_wr32(grid + 0x14u, 0xfffffffeu | rn(2));
        native_wr32(grid + 0x1cu, bitsf(0.0f));
        native_wr32(grid + 0x20u, bitsf(1.0f));
        native_wr32(grid + 0x24u, bitsf(1.0f));
        native_wr32(point, bitsf((float)(int)rn(7) - 3.0f + (float)rn(4) * 0.25f));
        native_wr32(point + 4u, bitsf((float)(int)rn(7) - 3.0f + (float)rn(4) * 0.25f));
    }
    if (kind == BL_CELL_FRAME) {
        native_wr32(grid, lo - 4u + 4u * rn(10));
    }
    if (kind == BL_POINT_FRAME) {
        point = lo - 4u + 4u * rn(10);
    }
    if (kind == BL_GRID_FRAME) {
        grid = lo - 0x24u + 4u * rn(17);
    }
    depth = pick_depth();
    fcw = rn(4) == 0u ? k_fcw[rn(5)] : k_fcw[0];
    fp_default = depth < 8u;
    fp_case_setup((uint16_t)fcw, depth);
    g_in[0] = rnd();
    g_in[1] = grid;
    g_in[2] = rnd();
    g_in[3] = rnd();
    g_in[4] = 0u;
    g_in[5] = rnd();
    g_in[6] = rnd();
    g_in[7] = rnd();
    g_target = BILIN_LO;
    g_esp0 = esp0;
    stack_pattern();
    bilin_stack(esp0, point);
    memcpy(g_stk_ready, NATIVE_GP(esp0 - STK_LO), sizeof g_stk_ready);
    memcpy(g_snap, g_arena, g_ar_used);
    memcpy(g_img_snap, NATIVE_GP(TABLE_PAGE), 4096u);
    data = native_rd32(grid);
    sprintf(head, "0x103c0230 iteration %d (kind %u): fcw=%04x x87 depth=%u mxcsr=%04x point@0x%08x (%08x, %08x) "
                  "grid@0x%08x data=0x%08x shift=%08x bias=%08x largest=%08x offset=%08x size=%08x scale=%08x esp0=0x%08x",
            it, kind, fcw, depth, g_mx_in, point, native_rd32(point), native_rd32(point + 4u), grid, data,
            native_rd32(grid + 8u), native_rd32(grid + 0x10u), native_rd32(grid + 0x14u), native_rd32(grid + 0x1cu),
            native_rd32(grid + 0x20u), native_rd32(grid + 0x24u), esp0);

    ok = run_orig();
    save_state(&so);
    exc_code = g_exc_code;
    exc_eip = g_exc_eip;
    exc_addr = g_exc_addr;
    stk_orig = stack_above_same(esp0, esp0 + 8u);
    memcpy(g_res, g_arena, g_ar_used);
    memcpy(g_img_res, NATIVE_GP(TABLE_PAGE), 4096u);

    memcpy(g_arena, g_snap, g_ar_used);
    memcpy(NATIVE_GP(TABLE_PAGE), g_img_snap, 4096u);
    bilin_stack(esp0, point);
    memset(&o, 0, sizeof o);
    nat = fp_default ? run_native_bilin(grid, esp0, &o) : 0;
    save_state(&sn);
    stk_nat = memcmp(NATIVE_GP(esp0 - STK_LO), g_stk_ready, sizeof g_stk_ready) == 0;
    if (!stk_nat) {
        rep("  the core changed the stack\n");
        bad = 1;
    }
    bad |= cmp_bytes("case memory (the core writes none)", g_ar, g_snap, g_arena, g_ar_used);
    bad |= cmp_bytes("image page 0x1173e000 (the core writes none)", TABLE_PAGE, g_img_snap, NATIVE_GP(TABLE_PAGE), 4096u);
    if (nat == 1 && ok) {
        bad |= cmp_bytes("case memory", g_ar, g_res, g_arena, g_ar_used);
        bad |= cmp_bytes("image page 0x1173e000", TABLE_PAGE, g_img_res, NATIVE_GP(TABLE_PAGE), 4096u);
        if (!stk_orig) {
            rep("  the original changed the stack above the final ESP\n");
            bad = 1;
        }
    }
    if (!ok && nat >= 0) { /* the report names the original's exception */
        g_exc_code = exc_code;
        g_exc_eip = exc_eip;
        g_exc_addr = exc_addr;
    }
    bad |= bilin_judge(ok, nat, fp_default, point, grid, data, esp0, &so, &sn, &o, g_xmm_in, st);
    if (bad) {
        ++st->mismatches;
        rep_print(head);
    } else {
        rep_clear();
    }
    if ((it & 15) == 0 && ok) { /* coverage sample, stepped, not compared */
        memcpy(g_arena, g_snap, g_ar_used);
        bilin_stack(esp0, point);
        run_orig_stepped(BILIN_LO, BILIN_HI, g_cov_bilin);
        ++st->stepped;
    }
    memcpy(g_arena, g_snap, g_ar_used);
    memcpy(NATIVE_GP(TABLE_PAGE), g_img_snap, 4096u);
}

/* A recorded call of 0x103c0230 (run_cases has mapped it and set g_in, g_esp0 and the FP state). */
static void rec_bilin(const native_case_head *h, const char *head, bilin_stats *st) {
    cpu_state so, sn;
    native_bilin_out o;
    uint32_t fcw = (uint32_t)h->fx[0] | (uint32_t)h->fx[1] << 8, top = ((uint32_t)h->fx[3] >> 3) & 7u;
    uint32_t esp0 = g_esp0, grid = g_in[1], point = native_rd32(esp0 + 4u), data, dead = esp0 - REC_MARGIN;
    int st7 = (h->fx[4] >> ((top + 7u) & 7u)) & 1, fp_default, ok, nat, bad = 0;
    DWORD exc_code;
    uint32_t exc_eip, exc_addr;
    /* live_native.c native_fp_default */
    fp_default = (h->mxcsr & ~0x3fu) == 0x1f80u && (fcw & 0x3fu) == 0x3fu && !st7;
    data = bl_over_frame(grid, 0x28u, esp0) ? 0u : native_rd32(grid);
    ok = run_orig();
    save_state(&so);
    exc_code = g_exc_code;
    exc_eip = g_exc_eip;
    exc_addr = g_exc_addr;
    runs_copy(1);
    runs_copy(2);
    memset(&o, 0, sizeof o);
    nat = fp_default ? run_native_bilin(grid, esp0, &o) : 0;
    save_state(&sn);
    bad |= rec_cmp("memory the core wrote (it writes none)", 0, 0u, 0u, 0);
    if (nat == 1 && ok) {
        bad |= rec_cmp("memory", 1, dead, esp0 + 8u, 0);
    }
    if (!ok && nat >= 0) {
        g_exc_code = exc_code;
        g_exc_eip = exc_eip;
        g_exc_addr = exc_addr;
    }
    bad |= bilin_judge(ok, nat, fp_default, point, grid, data, esp0, &so, &sn, &o, (const uint8_t *)h->xmm, st);
    if (bad) {
        ++st->mismatches;
        rep_print(head);
    } else {
        rep_clear();
    }
}

/* ==== 0x10d99350: whether a land unit has an attribute bit set (unit_attribute.h) ============================
 * A case calls the original at its entry (thiscall: ECX the unit, [esp0+4] attr_id) and runs the core on the same
 * memory. Compared: the case's memory, the stack above the final ESP (esp0 + 8), EAX..EDI, ESP, CF PF AF ZF SF OF,
 * XMM0-7, MXCSR and the x87 state; the core's flags are derived as live_native.c derives them (those of the 32-bit
 * logic result fl_val). Whether the core must decline comes from the case's memory before either run (attr_must):
 * a qword the original reads after its pushes lies over them, [esp0 - 12, esp0). */
#define ATTR_LO NATIVE_ATTR_ENTRY
#define ATTR_HI 0x10d993bdu /* one past `ret 4` at 0x10d993ba */
#define ATTR_NINSN 43u      /* instructions in 0x10d99350..0x10d993ba (linear disassembly) */
static uint8_t g_cov_attr[ATTR_HI - ATTR_LO];
enum { AK_EARLY, AK_HIT1, AK_HIT2, AK_HIT_BOTH, AK_MISS, AK_NEG, AK_OVER_FRAME, AK_UNMAPPED, AK_N };

typedef struct attr_stats {
    int cases, mismatches, compared, handed_back, raised, own, moved, unmapped, image_differs;
    int hits, early, stepped, kinds[AK_N];
} attr_stats;

static __declspec(noinline) int run_native_attr(uint32_t self, uint32_t eax0, uint32_t esp0, native_attr_out *o) {
    int st;
    __try {
        fp_setup();
        st = native_attr_run(NULL, self, eax0, esp0, o);
        fp_capture();
    } __except (orig_filter(GetExceptionInformation())) {
        st = -1;
        fp_reset();
    }
    return st;
}

/* From memory as the call finds it: 1 when the core must decline (a qword read after the pushes lies over them, or runs
 * past 4 GiB), 0 when it must run, -1 when reading a qword faults (both must fault, or the core decline). */
static __declspec(noinline) int attr_must(uint32_t self, uint32_t esp0) {
    uint32_t attr_id = native_rd32(esp0 + 4u), bit = attr_id & 63u, base, k;
    int r = 0;
    if ((int32_t)attr_id >= 0x22) {
        return 0;
    }
    __try {
        for (k = 0u; k < 2u; ++k) {
            base = self + ((attr_id >> 6) << 3) + 0xe8u + 8u * k;
            if ((uint64_t)base + 8u > 0x100000000ull || ovl(base, 8u, esp0 - 12u, 12u)) {
                r = 1;
                break;
            }
            if (((native_rd32(base + 4u * (bit >> 5)) >> (bit & 31u)) & 1u) != 0u) {
                break;
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        r = -1;
    }
    return r;
}

/* The verdict on one call, random or recorded: ok the original returned, nat the core's result, must attr_must's. */
static int attr_judge(int ok, int nat, int must, const cpu_state *so, const cpu_state *sn, const native_attr_out *o,
                      const uint32_t in[8], uint32_t esp0, const uint8_t *xmm_in, attr_stats *st) {
    int bad = 0, i;
    if (nat < 0) {
        if (ok || must == 0) {
            rep("  the core raised 0x%08lx at eip 0x%08x (address 0x%08x); the original %s\n", (unsigned long)g_exc_code,
                g_exc_eip, g_exc_addr, ok ? "returned" : "raised too, but no read of the unit faults before it");
            bad = 1;
        }
        ++st->raised;
    } else if (nat == 0) {
        ++st->handed_back;
        if (must == 0) {
            rep("  the core declined a call it takes\n");
            bad = 1;
        }
    } else if (must != 0) {
        rep("  the core ran a call it must decline (%s)\n", must > 0 ? "a qword over the pushed registers" : "a qword unmapped");
        bad = 1;
    } else if (!ok) {
        rep("  the original raised 0x%08lx at eip 0x%08x (address 0x%08x); the core returned\n", (unsigned long)g_exc_code,
            g_exc_eip, g_exc_addr);
        bad = 1;
    } else {
        ++st->compared;
        st->hits += (o->eax & 0xffu) != 0u;
        bad |= cmp_u32("EAX", so->r[0], o->eax);
        bad |= cmp_u32("ECX", so->r[1], o->ecx);
        bad |= cmp_u32("EDX", so->r[2], o->edx);
        bad |= cmp_u32("EBX", so->r[3], in[3]);
        bad |= cmp_u32("ESP", so->r[4], esp0 + 8u);
        bad |= cmp_u32("EBP", so->r[5], in[5]);
        bad |= cmp_u32("ESI", so->r[6], in[6]);
        bad |= cmp_u32("EDI", so->r[7], in[7]);
        bad |= cmp_u32("EFLAGS & 0x8d5", so->fl & FLAGS_MASK, logic_flags(o->fl_val));
        for (i = 0; i < 8; ++i) {
            bad |= cmp_xmm(i, so->xmm[i], xmm_in + 16 * i);
        }
        bad |= cmp_fp(so, sn);
    }
    return bad;
}

static void attr_case(int it, attr_stats *st) {
    static const char *const names[AK_N] = {"early (attr_id >= 0x22)", "bit in the first qword", "bit in the second qword",
                                            "bit in both", "bit in neither", "negative attr_id", "a qword over the frame",
                                            "the unit unmapped"};
    uint32_t r = rn(1000), kind, esp0 = g_stack_top - 4u * rn(4), self, attr_id, bit, base, w[4], k;
    native_attr_out o;
    cpu_state so, sn;
    int ok, nat, must, bad = 0, stk_orig, stk_nat;
    char head[512];
    kind = r < 150u ? AK_EARLY : r < 330u ? AK_HIT1 : r < 510u ? AK_HIT2 : r < 570u ? AK_HIT_BOTH : r < 770u ? AK_MISS
         : r < 880u ? AK_NEG : r < 960u ? AK_OVER_FRAME : AK_UNMAPPED;
    ar_reset();
    (void)ar_take(rn(64));
    if (kind == AK_EARLY) {
        attr_id = rn(3) == 0u ? 0x22u : rn(2) ? 0x22u + rn(100) : 0x7fffffffu - rn(16);
        self = rn(2) ? ar_take(0x100u) : rn(0x1000u) & ~3u; /* an unmapped unit: the early return reads none of it */
    } else if (kind == AK_NEG) {
        attr_id = 0xffffffffu - rn(64); /* signed < 0x22; word_idx 0x3ffffff: the address wraps */
        self = ar_take(0x110u) - ((attr_id >> 6) << 3);
    } else if (kind == AK_OVER_FRAME) {
        attr_id = rn(0x22u);
        self = esp0 - 0xe8u - 24u + 4u * rn(6); /* the first qword at esp0 - 24 .. esp0 - 4: never over [esp0, esp0 + 4),
                                                   whose value differs between the two runs here (stack_prep) */
    } else if (kind == AK_UNMAPPED) {
        attr_id = rn(0x22u);
        self = rn(0x1000u) & ~3u;
    } else {
        attr_id = rn(0x22u);
        self = ar_take(0x110u);
    }
    bit = attr_id & 63u;
    if (kind != AK_EARLY && kind != AK_OVER_FRAME && kind != AK_UNMAPPED) {
        base = self + ((attr_id >> 6) << 3) + 0xe8u;
        for (k = 0u; k < 4u; ++k) {
            w[k] = rn(4) == 0u ? 0u : rnd();
        }
        w[bit >> 5] &= ~(1u << (bit & 31u)); /* neither qword has the bit, unless the kind sets it */
        w[2u + (bit >> 5)] &= ~(1u << (bit & 31u));
        k = kind == AK_NEG ? rn(4) : kind == AK_HIT1 ? 1u : kind == AK_HIT2 ? 2u : kind == AK_HIT_BOTH ? 3u : 0u;
        if (k & 1u) w[bit >> 5] |= 1u << (bit & 31u);
        if (k & 2u) w[2u + (bit >> 5)] |= 1u << (bit & 31u);
        for (k = 0u; k < 4u; ++k) {
            native_wr32(base + 4u * k, w[k]);
        }
    }
    sprintf(head, "0x10d99350 iteration %d (%s): unit 0x%08x, attr_id 0x%08x, esp0=0x%08x", it, names[kind], self, attr_id,
            esp0);
    ++st->cases;
    ++st->kinds[kind];
    st->early += kind == AK_EARLY;
    fp_case_setup(k_fcw[rn(5)], pick_depth());
    g_in[0] = rnd();
    g_in[1] = self;
    g_in[2] = rnd();
    g_in[3] = rnd();
    g_in[4] = 0u;
    g_in[5] = rnd();
    g_in[6] = rnd();
    g_in[7] = rnd();
    g_target = ATTR_LO;
    g_esp0 = esp0;
    stack_pattern();
    memcpy(g_snap, g_arena, g_ar_used);
    stack_prep(esp0, &attr_id, 1u);
    memcpy(g_stk_ready, NATIVE_GP(esp0 - STK_LO), sizeof g_stk_ready);
    must = attr_must(self, esp0);
    if (it % 16 == 0 && kind != AK_UNMAPPED && kind != AK_OVER_FRAME) {
        run_orig_stepped(ATTR_LO, ATTR_HI, g_cov_attr);
        ++st->stepped;
        memcpy(g_arena, g_snap, g_ar_used);
        stack_prep(esp0, &attr_id, 1u);
    }
    ok = run_orig();
    save_state(&so);
    stk_orig = stack_above_same(esp0, esp0 + 8u);
    memcpy(g_res, g_arena, g_ar_used);
    memcpy(g_arena, g_snap, g_ar_used);
    stack_prep(esp0, &attr_id, 1u);
    memset(&o, 0, sizeof o);
    nat = run_native_attr(self, g_in[0], esp0, &o);
    save_state(&sn);
    stk_nat = stack_above_same(esp0, esp0 - STK_LO);
    bad |= cmp_bytes("case memory (the core writes none)", g_ar, g_snap, g_arena, g_ar_used);
    if (!stk_nat) {
        rep("  the core changed the stack\n");
        bad = 1;
    }
    if (nat == 1 && ok) {
        bad |= cmp_bytes("case memory", g_ar, g_res, g_arena, g_ar_used);
        if (!stk_orig) {
            rep("  the original changed the stack above the final ESP\n");
            bad = 1;
        }
    }
    bad |= attr_judge(ok, nat, must, &so, &sn, &o, g_in, esp0, g_xmm_in, st);
    if (bad) {
        ++st->mismatches;
        rep_print(head);
    } else {
        rep_clear();
    }
}

/* A recorded call: the original from the record's state, then the core on the record's memory. */
static void rec_attr(const native_case_head *h, const char *head, attr_stats *st) {
    native_attr_out o;
    cpu_state so, sn;
    uint32_t esp0 = g_esp0, dead = esp0 - REC_MARGIN;
    int ok, nat, must, bad = 0;
    must = attr_must(g_in[1], esp0);
    ok = run_orig();
    save_state(&so);
    runs_copy(1);
    runs_copy(2);
    memset(&o, 0, sizeof o);
    nat = run_native_attr(g_in[1], g_in[0], esp0, &o);
    save_state(&sn);
    bad |= rec_cmp("memory the core wrote (it writes none)", 0, 0u, 0u, 0);
    if (nat == 1 && ok) {
        bad |= rec_cmp("memory", 1, dead, esp0 + 8u, 0);
    }
    bad |= attr_judge(ok, nat, must, &so, &sn, &o, g_in, esp0, (const uint8_t *)h->xmm, st);
    if (bad) {
        ++st->mismatches;
        rep_print(head);
    } else {
        rep_clear();
    }
}

/* ==== 0x10d9a080: the first row of a table's pointer array with two fields equal to the keys (db_find_row.h) ====
 * A case calls the original at its entry (thiscall: ECX the table, [esp0+4] key_c, [esp0+8] key_4) and runs the core
 * on the same memory. Compared: the case's memory, the stack above the final ESP (esp0 + 12), EAX..EDI, ESP, CF PF AF
 * ZF SF OF, XMM0-7, MXCSR and the x87 state; the core's flags are those of a 32-bit logic result 0, as live_native.c
 * sets them. Whether the core must decline comes from the case's memory before either run (dbfind_must). */
#define DBFIND_LO NATIVE_DBFIND_ENTRY
#define DBFIND_HI 0x10d9a0b8u /* one past `ret 8` at 0x10d9a0b5 */
#define DBFIND_NINSN 25u      /* instructions in 0x10d9a080..0x10d9a0b5 (linear disassembly) */
static uint8_t g_cov_dbfind[DBFIND_HI - DBFIND_LO];
enum { DK_EMPTY, DK_HIT_FIRST, DK_HIT_MID, DK_HIT_LAST, DK_MISS, DK_NEAR, DK_DUP, DK_SHARED, DK_OVER_FRAME, DK_ROW_OVER_FRAME,
       DK_WRAP_COUNT, DK_UNMAPPED, DK_N };

typedef struct dbfind_stats {
    int cases, mismatches, compared, handed_back, raised, own, moved, unmapped, image_differs;
    int hits, stepped, kinds[DK_N];
} dbfind_stats;

static __declspec(noinline) int run_native_dbfind(uint32_t self, uint32_t esp0, native_dbfind_out *o) {
    int st;
    __try {
        fp_setup();
        st = native_dbfind_run(NULL, self, esp0, o);
        fp_capture();
    } __except (orig_filter(GetExceptionInformation())) {
        st = -1;
        fp_reset();
    }
    return st;
}

/* From memory as the call finds it: 1 when the core must decline (a count of 0x40000000 or more with a non-empty array,
 * a read past 4 GiB, or the array or a row field read after the pushes over them), 0 when it must run, -1 when a read
 * the original makes faults (both must fault, or the core decline). */
static __declspec(noinline) int dbfind_must(uint32_t self, uint32_t esp0) {
    uint32_t arr, count, end, key_c = native_rd32(esp0 + 4u), key_4 = native_rd32(esp0 + 8u), i, row, pc, p4;
    int r = 0;
    __try {
        if ((uint64_t)self + 0x18u > 0x100000000ull) {
            r = 1;
            __leave;
        }
        arr = native_rd32(self + 0x14u);
        count = native_rd32(self + 0x10u);
        end = arr + (count << 2);
        if (arr == end) {
            __leave;
        }
        if (count >= 0x40000000u || (uint64_t)arr + 4ull * count > 0x100000000ull || ovl(arr, 4ull * count, esp0 - 8u, 8u)) {
            r = 1;
            __leave;
        }
        for (i = 0u; i < count; ++i) {
            row = native_rd32(arr + 4u * i);
            pc = row + 0xcu;
            if ((uint64_t)pc + 4u > 0x100000000ull || ovl(pc, 4u, esp0 - 8u, 8u)) {
                r = 1;
                break;
            }
            if (native_rd32(pc) == key_c) {
                p4 = row + 4u;
                if ((uint64_t)p4 + 4u > 0x100000000ull || ovl(p4, 4u, esp0 - 8u, 8u)) {
                    r = 1;
                    break;
                }
                if (native_rd32(p4) == key_4) {
                    break;
                }
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        r = -1;
    }
    return r;
}

static int dbfind_judge(int ok, int nat, int must, const cpu_state *so, const cpu_state *sn, const native_dbfind_out *o,
                        const uint32_t in[8], uint32_t esp0, const uint8_t *xmm_in, dbfind_stats *st) {
    int bad = 0, i;
    if (nat < 0) {
        if (ok || must == 0) {
            rep("  the core raised 0x%08lx at eip 0x%08x (address 0x%08x); the original %s\n", (unsigned long)g_exc_code,
                g_exc_eip, g_exc_addr, ok ? "returned" : "raised too, but no read the original makes faults before it");
            bad = 1;
        }
        ++st->raised;
    } else if (nat == 0) {
        ++st->handed_back;
        if (must == 0) {
            rep("  the core declined a call it takes\n");
            bad = 1;
        }
    } else if (must != 0) {
        rep("  the core ran a call it must decline (%s)\n", must > 0 ? "a count, a wrap or an overlap" : "a read faults");
        bad = 1;
    } else if (!ok) {
        rep("  the original raised 0x%08lx at eip 0x%08x (address 0x%08x); the core returned\n", (unsigned long)g_exc_code,
            g_exc_eip, g_exc_addr);
        bad = 1;
    } else {
        ++st->compared;
        st->hits += o->eax != 0u;
        bad |= cmp_u32("EAX", so->r[0], o->eax);
        bad |= cmp_u32("ECX", so->r[1], o->ecx);
        bad |= cmp_u32("EDX", so->r[2], o->edx);
        bad |= cmp_u32("EBX", so->r[3], in[3]);
        bad |= cmp_u32("ESP", so->r[4], esp0 + 12u);
        bad |= cmp_u32("EBP", so->r[5], in[5]);
        bad |= cmp_u32("ESI", so->r[6], in[6]);
        bad |= cmp_u32("EDI", so->r[7], in[7]);
        bad |= cmp_u32("EFLAGS & 0x8d5", so->fl & FLAGS_MASK, logic_flags(0u));
        for (i = 0; i < 8; ++i) {
            bad |= cmp_xmm(i, so->xmm[i], xmm_in + 16 * i);
        }
        bad |= cmp_fp(so, sn);
    }
    return bad;
}

static void dbfind_case(int it, dbfind_stats *st) {
    static const char *const names[DK_N] = {"empty array", "match first", "match inside", "match last", "no match",
                                            "rows with key_c only", "two matches", "rows shared by elements",
                                            "array over the frame", "a row field over the frame",
                                            "count 0x40000000 or more", "a row unmapped"};
    uint32_t r = rn(1000), kind, esp0 = g_stack_top - 4u * rn(4), self, arr, count, n_el, i, hit, args[2];
    uint32_t key_c = rnd(), key_4 = rnd();
    native_dbfind_out o;
    cpu_state so, sn;
    int ok, nat, must, bad = 0, stk_orig, stk_nat;
    char head[512];
    kind = r < 100u ? DK_EMPTY : r < 240u ? DK_HIT_FIRST : r < 420u ? DK_HIT_MID : r < 540u ? DK_HIT_LAST : r < 660u ? DK_MISS
         : r < 740u ? DK_NEAR : r < 790u ? DK_DUP : r < 830u ? DK_SHARED : r < 880u ? DK_OVER_FRAME
         : r < 920u ? DK_ROW_OVER_FRAME : r < 960u ? DK_WRAP_COUNT : DK_UNMAPPED;
    ar_reset();
    (void)ar_take(rn(64));
    self = ar_take(0x20u);
    n_el = kind == DK_EMPTY ? 0u : kind == DK_DUP ? 2u + rn(23) : 1u + rn(24);
    count = kind == DK_EMPTY && rn(3) == 0u ? 0x40000000u * (1u + rn(3)) : kind == DK_WRAP_COUNT ? 0x40000000u * (1u + rn(3)) + n_el : n_el;
    hit = kind == DK_HIT_FIRST ? 0u : kind == DK_HIT_LAST ? n_el - 1u : n_el != 0u ? rn(n_el) : 0u;
    if (kind == DK_DUP) hit = rn(n_el - 1u);
    arr = n_el != 0u ? ar_take(4u * n_el) : count != 0u ? rnd() : rn(2) ? 0u : ar_take(4u); /* an empty array is not read */
    for (i = 0u; i < n_el; ++i) {
        uint32_t row = kind == DK_SHARED && i != 0u && rn(2) ? native_rd32(arr + 4u * rn(i)) : ar_take(0x14u), rc, r4;
        if (kind == DK_UNMAPPED && i == hit) {
            row = rn(0x1000u) & ~3u;
        } else if (kind == DK_ROW_OVER_FRAME && i == hit) {
            row = rn(2) ? esp0 - 8u - 0xcu + 4u * rn(2) : esp0 - 8u; /* +0xc over [esp0 - 8, esp0); or +0xc = key_c, +4 over it */
        }
        native_wr32(arr + 4u * i, row);
        if (row < g_ar || row >= g_ar + g_ar_used) {
            continue;
        }
        rc = rnd();
        r4 = rnd();
        if (rc == key_c && r4 == key_4) rc ^= 1u;
        if ((kind == DK_HIT_FIRST || kind == DK_HIT_MID || kind == DK_HIT_LAST || kind == DK_DUP || kind == DK_SHARED) && i == hit) {
            rc = key_c;
            r4 = key_4;
        } else if (kind == DK_DUP && i == n_el - 1u) { /* the second match: the first one wins */
            rc = key_c;
            r4 = key_4;
        } else if (kind == DK_NEAR && rn(2) == 0u) {
            rc = key_c;
            r4 = key_4 ^ (1u + rn(255));
        }
        native_wr32(row + 4u, r4);
        native_wr32(row + 0xcu, rc);
    }
    if (kind == DK_OVER_FRAME) {
        arr = esp0 - 4u - 4u * rn(n_el + 1u); /* [arr, arr + 4 * n_el) meets [esp0 - 8, esp0) */
    }
    native_wr32(self + 0x10u, count);
    native_wr32(self + 0x14u, arr);
    args[0] = key_c;
    args[1] = key_4;
    sprintf(head, "0x10d9a080 iteration %d (%s): table 0x%08x, array 0x%08x, count 0x%08x, keys 0x%08x 0x%08x, esp0=0x%08x",
            it, names[kind], self, arr, count, key_c, key_4, esp0);
    ++st->cases;
    ++st->kinds[kind];
    fp_case_setup(k_fcw[rn(5)], pick_depth());
    g_in[0] = rnd();
    g_in[1] = self;
    g_in[2] = rnd();
    g_in[3] = rnd();
    g_in[4] = 0u;
    g_in[5] = rnd();
    g_in[6] = rnd();
    g_in[7] = rnd();
    g_target = DBFIND_LO;
    g_esp0 = esp0;
    stack_pattern();
    memcpy(g_snap, g_arena, g_ar_used);
    stack_prep(esp0, args, 2u);
    memcpy(g_stk_ready, NATIVE_GP(esp0 - STK_LO), sizeof g_stk_ready);
    must = dbfind_must(self, esp0);
    if (kind == DK_OVER_FRAME) { /* must be declined; the original is not run (it would follow the stack's bytes as rows) */
        memset(&o, 0, sizeof o);
        nat = run_native_dbfind(self, esp0, &o);
        if (nat != 0 || must != 1) {
            rep("  the core %s a call it must decline (dbfind_must %d)\n", nat > 0 ? "ran" : nat < 0 ? "raised on" : "declined", must);
            bad = 1;
        } else if (memcmp(g_arena, g_snap, g_ar_used) != 0 || !stack_above_same(esp0, esp0 - STK_LO)) {
            rep("  the core wrote memory before declining\n");
            bad = 1;
        }
        st->handed_back += nat == 0;
        if (bad) {
            ++st->mismatches;
            rep_print(head);
        } else {
            rep_clear();
        }
        return;
    }
    if (it % 16 == 0 && kind != DK_UNMAPPED && kind != DK_OVER_FRAME && kind != DK_ROW_OVER_FRAME) {
        run_orig_stepped(DBFIND_LO, DBFIND_HI, g_cov_dbfind);
        ++st->stepped;
        memcpy(g_arena, g_snap, g_ar_used);
        stack_prep(esp0, args, 2u);
    }
    ok = run_orig();
    save_state(&so);
    stk_orig = stack_above_same(esp0, esp0 + 12u);
    memcpy(g_res, g_arena, g_ar_used);
    memcpy(g_arena, g_snap, g_ar_used);
    stack_prep(esp0, args, 2u);
    memset(&o, 0, sizeof o);
    nat = run_native_dbfind(self, esp0, &o);
    save_state(&sn);
    stk_nat = stack_above_same(esp0, esp0 - STK_LO);
    bad |= cmp_bytes("case memory (the core writes none)", g_ar, g_snap, g_arena, g_ar_used);
    if (!stk_nat) {
        rep("  the core changed the stack\n");
        bad = 1;
    }
    if (nat == 1 && ok) {
        bad |= cmp_bytes("case memory", g_ar, g_res, g_arena, g_ar_used);
        if (!stk_orig) {
            rep("  the original changed the stack above the final ESP\n");
            bad = 1;
        }
    }
    bad |= dbfind_judge(ok, nat, must, &so, &sn, &o, g_in, esp0, g_xmm_in, st);
    if (bad) {
        ++st->mismatches;
        rep_print(head);
    } else {
        rep_clear();
    }
}

/* A recorded call: the original from the record's state, then the core on the record's memory. */
static void rec_dbfind(const native_case_head *h, const char *head, dbfind_stats *st) {
    native_dbfind_out o;
    cpu_state so, sn;
    uint32_t esp0 = g_esp0, dead = esp0 - REC_MARGIN;
    int ok, nat, must, bad = 0;
    must = dbfind_must(g_in[1], esp0);
    ok = run_orig();
    save_state(&so);
    runs_copy(1);
    runs_copy(2);
    memset(&o, 0, sizeof o);
    nat = run_native_dbfind(g_in[1], esp0, &o);
    save_state(&sn);
    bad |= rec_cmp("memory the core wrote (it writes none)", 0, 0u, 0u, 0);
    if (nat == 1 && ok) {
        bad |= rec_cmp("memory", 1, dead, esp0 + 12u, 0);
    }
    bad |= dbfind_judge(ok, nat, must, &so, &sn, &o, g_in, esp0, (const uint8_t *)h->xmm, st);
    if (bad) {
        ++st->mismatches;
        rep_print(head);
    } else {
        rep_clear();
    }
}

/* ==== 0x11450ea0: a matrix product, its determinants and inverses, stored to shader constants (matrix_inverses.h) ====
 * A case starts at the resume point 0x114510e9 (the return of the virtual call 0x114510e3) with ESP = E and runs the
 * original bytes 0x11450ea0-0x11452ff2 (and the leaf 0x115b4c90 from the image) to the first call of 0x113e0990, where
 * this process has a stub that goes to seg_stop: the original stops with ESP = E - 8 and the call's return address at
 * [E-8]. The composition runs the core from the same state under the case's MXCSR. Compared: every byte of the case
 * block and of the stack except the dead stack below the final ESP (E - 4), EAX..EDI, ESP (the original's + 4, the
 * call's push), the call's address (the original's return address - 5), CF PF AF ZF SF OF, XMM0-7, MXCSR and the x87
 * state. The image's pages of the constants the region reads are mapped with its bytes. */
#define MINV_LO 0x11450ea0u
#define MINV_HI 0x11452ff3u                              /* one past `ret 0xc` at 0x11452ff0 */
#define MINV_LEAF_HI (NATIVE_MINV_LEAF + 10u)            /* one past the leaf's `ret` */
#define MINV_MONE_PAGE (NATIVE_MINV_MONE & ~0xfffu)      /* 0x11740000: in the 64 KiB block of FRUSTUM_SIGN_PAGE */
#define MINV_EPS_PAGE (NATIVE_MINV_EPS & ~0xfffu)        /* 0x11758000: in the 64 KiB block of PAIRS_RDATA_A */

static __declspec(noinline) int minv_core(const uint32_t r[8], native_minv_out *o) {
    return native_minv_run(NULL, r, o);
}

static __declspec(noinline) int run_native_minv(const uint32_t r[8], native_minv_out *o, uint32_t mx_in, uint32_t *mx_out) {
    int st = 1;
    __try {
        _mm_setcsr(mx_in);
        st = minv_core(r, o);
        *mx_out = _mm_getcsr();
        _mm_setcsr(0x1f80u);
    } __except (orig_filter(GetExceptionInformation())) {
        _mm_setcsr(0x1f80u);
        st = -1;
    }
    return st;
}

typedef struct minv_stats {
    int cases, mismatches, compared, handed_back, own, moved, unmapped, image_differs, kinds[16], path[3], inverses[3], stored[2];
} minv_stats;

static uint32_t minv_eflags(const native_minv_out *o) {
    static const uint32_t bits[6] = {0x1u, 0x4u, 0x10u, 0x40u, 0x80u, 0x800u}; /* CF PF AF ZF SF OF */
    uint32_t i, fl = 0u;
    for (i = 0u; i < 6u; ++i) fl |= o->fl[i] ? bits[i] : 0u;
    return fl;
}

static void minv_compare(const uint32_t r[8], uint32_t fl, uint32_t mx, const char *head, minv_stats *st) {
    static const char *const names[8] = {"EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI"};
    native_minv_out o;
    cpu_state so, sn;
    uint32_t E = r[4], i, mx_out = 0u;
    int nat, ok, bad = 0;
    memset(&o, 0, sizeof o);
    nat = run_native_minv(r, &o, mx, &mx_out);
    if (nat < 0) {
        rep("  the core raised 0x%08lx at eip 0x%08x (address 0x%08x)\n", (unsigned long)g_exc_code, g_exc_eip, g_exc_addr);
        bad = 1;
    } else if (nat == 0) {
        ++st->handed_back;
        bad |= rec_cmp("declined, but the core wrote memory", 0, 0u, 0u, 0);
    } else {
        runs_copy(2);
        ok = run_seg(NATIVE_MINV_RESUME, r, fl);
        save_state(&so);
        runs_copy(1);
        runs_copy(2);
        fp_roundtrip(); /* the case's FP state, as fp_setup loads it */
        save_state(&sn);
        (void)run_native_minv(r, &o, mx, &mx_out);
        if (!ok) {
            rep("  the original raised 0x%08lx at eip 0x%08x (address 0x%08x)\n", (unsigned long)g_exc_code, g_exc_eip, g_exc_addr);
            bad = 1;
        } else {
            ++st->compared;
            ++st->path[o.path < 3u ? o.path : 0u];
            for (i = 0u; i < 3u; ++i) st->inverses[i] += (o.inverses >> i) & 1u;
            for (i = 0u; i < 2u; ++i) st->stored[i] += (o.stored >> i) & 1u;
            memcpy(sn.r, o.r, sizeof sn.r);
            sn.fl = minv_eflags(&o);
            for (i = 0u; i < 8u; ++i) memcpy(sn.xmm[i], o.xmm[i], 16u);
            sn.mxcsr = mx_out;
            bad |= rec_cmp("memory", 1, E - 4u - REC_MARGIN, E - 4u, 0);
            for (i = 0u; i < 8u; ++i) {
                bad |= cmp_u32(names[i], i == 4u ? so.r[4] + 4u : so.r[i], sn.r[i]);
            }
            bad |= cmp_u32("the call's address (the original's return address at E - 8, less 5)", rec_res32(E - 8u) - 5u, o.eip);
            bad |= cmp_u32("EFLAGS & 0x8d5", so.fl & FLAGS_MASK, sn.fl & FLAGS_MASK);
            for (i = 0u; i < 8u; ++i) {
                bad |= cmp_xmm((int)i, so.xmm[i], sn.xmm[i]);
            }
            bad |= cmp_fp(&so, &sn);
        }
    }
    if (bad) {
        ++st->mismatches;
        rep("  core: %s, path %u, inverses %x, stored %x; registers in", nat > 0 ? "ran" : nat == 0 ? "declined" : "raised", o.path,
            o.inverses, o.stored);
        for (i = 0u; i < 8u; ++i) rep(" %08x", r[i]);
        rep("\n");
        rep_print(head);
    } else {
        rep_clear();
    }
}

/* A 4x4 matrix of floats at a, rows of 16 bytes. */
static void minv_put(uint32_t a, const float m[16]) {
    uint32_t i;
    for (i = 0u; i < 16u; ++i) native_wr32(a + 4u * i, bitsf(m[i]));
}
static void minv_rand(float m[16], float lo, float hi) {
    uint32_t i;
    for (i = 0u; i < 16u; ++i) m[i] = lo + (hi - lo) * frand();
}
static void minv_diag(float m[16], float a, float b, float c, float d) {
    memset(m, 0, 16u * sizeof m[0]);
    m[0] = a, m[5] = b, m[10] = c, m[15] = d;
}
static float minv_unit(float v[3]) { /* v made unit length; 0 when it was too short */
    float n = v[0] * v[0] + v[1] * v[1] + v[2] * v[2], w;
    if (n < 1e-6f) return 0.0f;
    w = 1.0f / _mm_cvtss_f32(_mm_sqrt_ss(_mm_set_ss(n)));
    v[0] *= w, v[1] *= w, v[2] *= w;
    return 1.0f;
}
/* Three orthonormal rows (Gram-Schmidt of random vectors) with a translation in row 3 (a view-like matrix), and a
 * perspective projection. */
static void minv_view(float m[16]) {
    float a[3], b[3], d;
    uint32_t i;
    do {
        for (i = 0u; i < 3u; ++i) a[i] = frand() - 0.5f, b[i] = frand() - 0.5f;
        d = a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
        for (i = 0u; i < 3u; ++i) b[i] -= d * a[i] / (a[0] * a[0] + a[1] * a[1] + a[2] * a[2] + 1e-30f);
    } while (minv_unit(a) == 0.0f || minv_unit(b) == 0.0f);
    m[0] = a[0], m[1] = a[1], m[2] = a[2], m[3] = 0.0f;
    m[4] = b[0], m[5] = b[1], m[6] = b[2], m[7] = 0.0f;
    m[8] = a[1] * b[2] - a[2] * b[1], m[9] = a[2] * b[0] - a[0] * b[2], m[10] = a[0] * b[1] - a[1] * b[0], m[11] = 0.0f;
    for (i = 12u; i < 15u; ++i) m[i] = 2000.0f * frand() - 1000.0f;
    m[15] = 1.0f;
}
static void minv_proj(float m[16]) {
    float xs = 0.5f + 2.0f * frand(), ys = 0.5f + 2.0f * frand(), zn = 0.05f + frand(), zf = zn + 10.0f + 5000.0f * frand();
    memset(m, 0, 16u * sizeof m[0]);
    m[0] = xs, m[5] = ys, m[10] = zf / (zf - zn), m[11] = 1.0f, m[14] = -zn * zf / (zf - zn);
}
static float minv_pow10(int e) {
    double v = 1.0;
    for (; e > 0; --e) v *= 10.0;
    for (; e < 0; ++e) v /= 10.0;
    return (float)v;
}

/* Kinds: 0-3 ordinary (a view-like V, a perspective P: three inverses); 4 random floats in [-2, 2); 5 odd floats in
 * many places (NaN, infinity, denormal: the identity path); 6 a singular product (P's column 3 zero); 7 |det M| at the
 * threshold 0.001 (equal: the identity path) or just above; 8 V and P scaled by large and small powers of ten that the
 * product cancels (overflowing determinants, 1/inf, NaN cofactors); 9 P's det below FLT_MIN with M's det 1 (P stored
 * itself), or V's; 10 det P exactly FLT_MIN (equal: the inverse); 11 a store block's rows or count over the frame
 * (V, P, M, R or E-8), over the other's rows, or both counts one dword (allowed: the core writes them in the original's
 * order); 12 V tiny and V's rows stored over M, so that the second det M is tiny; 13 a written range over [ebp+0xc],
 * the other constant's +0x14, +0xc or +0x60, or [ebp+0xc] inside the frame (declined); 14 an MXCSR the core declines
 * (half of them with odd floats, as 5); 15 as 0 with sticky MXCSR flags. */
static void minv_case(int it, minv_stats *st) {
    static const uint32_t csrs[] = {0x9f80u, 0x1fc0u, 0x1f00u, 0x1d80u, 0x3f80u, 0x5f80u};
    uint32_t kind = rn(16), E, ebp, arg2, o1, o2, dst1, dst2, cnt1, cnt2, f1, f2, i, r[8], fl, mx, sub = rn(8);
    float V[16], P[16], A[16], B[16], S[4];
    char head[320];
    ++st->cases;
    ++st->kinds[kind];
    for (i = 0u; i < TREG_SIZE; i += 4u) native_wr32(g_treg + i, rnd());
    for (i = g_trun[1].lo; i < g_trun[1].hi; i += 4u) native_wr32(i, rnd());
    g_thp = g_treg + 0x40u;
    E = g_stack_top - 0x220u - 4u * rn(32);
    ebp = E + 0x1b0u + 4u * rn(8);
    switch (kind) {
    case 4:
        minv_rand(V, -2.0f, 2.0f), minv_rand(P, -2.0f, 2.0f);
        break;
    case 5:
        minv_view(V), minv_proj(P); /* odd bits put in below */
        break;
    case 6:
        minv_view(V), minv_proj(P);
        P[3] = P[7] = P[11] = P[15] = 0.0f;
        break;
    case 7:
        minv_diag(V, 1.0f, 1.0f, 1.0f, 1.0f);
        minv_diag(P, sub & 1u ? 0.001f : 0.0011f, 1.0f, 1.0f, 1.0f);
        break;
    case 8:
        minv_rand(A, -2.0f, 2.0f), minv_rand(B, -2.0f, 2.0f);
        for (i = 0u; i < 4u; ++i) S[i] = minv_pow10((int)rn(71) - 35);
        for (i = 0u; i < 16u; ++i) V[i] = A[i] * S[i & 3u], P[i] = B[i] / S[i >> 2];
        break;
    case 9:
    case 12: {
        const float a = minv_pow10(-9 - (int)rn(2)) * (1.0f + frand()), b = minv_pow10(-11 - (int)rn(2)) * (1.0f + frand());
        if (kind == 12u || sub & 1u) {
            minv_diag(V, a, a, a, b), minv_diag(P, 1.0f / a, 1.0f / a, 1.0f / a, 1.0f / b);
        } else {
            minv_diag(P, a, a, a, b), minv_diag(V, 1.0f / a, 1.0f / a, 1.0f / a, 1.0f / b);
        }
        break;
    }
    case 10:
        minv_diag(V, 1e35f, 1.0f, 1.0f, 1.0f), minv_diag(P, 1.17549435e-38f, 1.0f, 1.0f, 1.0f);
        if (sub & 1u) P[1] = 0.5f; /* still det P = FLT_MIN */
        break;
    default:
        minv_view(V), minv_proj(P);
        break;
    }
    minv_put(E + 0x38u, V);
    minv_put(E + 0x100u, P);
    if (kind == 5u || (kind == 14u && (sub & 1u) != 0u)) { /* 14: odd floats under an MXCSR with exceptions unmasked */
        for (i = 0u; i < 32u; ++i) {
            if (rn(6) == 0u) native_wr32(E + (i < 16u ? 0x38u + 4u * i : 0x100u + 4u * (i - 16u)), f_odd());
        }
        if (rn(2)) native_wr32(E + 0x38u + 4u * rn(16), nan_bits());
    }
    arg2 = t_take(0x340u, 4u);
    o1 = arg2 + NATIVE_MINV_C1, o2 = arg2 + NATIVE_MINV_C2;
    dst1 = t_take(0x40u, rn(2) ? 4u : 16u), dst2 = t_take(0x40u, 4u);
    cnt1 = t_take(0x28u, 4u), cnt2 = t_take(0x28u, 4u);
    f1 = rn(4) == 0u ? 0u : rn(2) ? 1u : rnd() | 1u;
    f2 = rn(4) == 0u ? 0u : rn(2) ? 1u : rnd() | 1u;
    if (kind == 11u) {
        static const uint32_t at[] = {0x38u, 0x100u, 0x140u, 0x78u, 0x14cu, 0xbcu, 0x180u};
        f1 = f2 = 1u;
        switch (sub) {
        case 0: dst1 = E + at[rn(7)] + 4u * rn(4); break;
        case 1: dst2 = E + at[rn(7)] + 4u * rn(4); break;
        case 2: dst1 = E - 8u - 4u * rn(4); break; /* over the dead stack, E-4 and the frame */
        case 3: cnt1 = E + 0x140u + 4u * rn(16) - 0x24u; break;
        case 4: cnt2 = o1 + 0x10u - 0x24u; cnt1 = cnt2; break; /* both counts the first constant's +0x10 */
        case 5: dst2 = dst1 + 4u * rn(8); break;
        case 6: cnt1 = dst2 + 4u * rn(16) - 0x24u; break;
        default: cnt1 = o1 + 0x10u - 0x24u; break;
        }
    } else if (kind == 12u) {
        f2 = 1u;
        dst2 = E + 0x140u;
    } else if (kind == 13u) {
        f1 = f2 = 1u;
        switch (sub) {
        case 0: dst1 = ebp + 0xcu - 4u * rn(16); break;
        case 1: dst1 = o2 + 0x14u - 4u * rn(16); break;
        case 2: dst1 = o1 + 0xcu - 4u * rn(4); break;
        case 3: cnt1 = o2 + 0x60u - 0x24u; break;
        case 4: cnt2 = ebp + 0xcu - 0x24u; break;
        case 5: dst2 = o2 + 0x60u - 4u * rn(16); break;
        case 6: ebp = E - 0x10u + 4u * rn(0x64); break; /* [ebp+0xc] inside [E-4, E+0x190) */
        default: dst1 = o2 + 0xcu - 4u * rn(16); break;
        }
    }
    native_wr32(o1 + 0x14u, f1), native_wr32(o1 + 0x60u, dst1), native_wr32(o1 + 0xcu, cnt1);
    native_wr32(o2 + 0x14u, f2), native_wr32(o2 + 0x60u, dst2), native_wr32(o2 + 0xcu, cnt2);
    native_wr32(ebp + 0xcu, arg2);
    for (i = 0u; i < 8u; ++i) r[i] = rnd();
    r[4] = E;
    r[5] = ebp;
    fl = rnd() & FLAGS_MASK;
    fp_case_setup(0x027fu, rn(4));
    mx = kind == 14u ? csrs[rn(sizeof csrs / sizeof csrs[0])] : kind == 15u ? 0x1f80u | rn(64) : 0x1f80u | (rn(4) == 0u ? rn(64) : 0u);
    g_mx_in = mx;
    g_fx_mode = 0u;
    g_nruns = 2u;
    g_runs = g_trun;
    runs_copy(0);
    sprintf(head, "0x11450ea0 case %d: kind %u/%u, E %08x, ebp %08x, arg2 %08x, flags %x/%x, rows %08x/%08x, counts %08x/%08x, "
            "mxcsr %04x", it, kind, sub, E, ebp, arg2, f1, f2, dst1, dst2, cnt1, cnt2, mx);
    minv_compare(r, fl, mx, head, st);
    g_runs = NULL;
    g_nruns = 0u;
}

/* A recorded call at the resume point: run_cases has mapped its blocks, written its bytes and moved its pointers. */
static void rec_minv(const native_case_head *h, const char *head, minv_stats *st) {
    uint32_t r[8], i, fl = 0u;
    static const uint32_t bits[6] = {0x1u, 0x4u, 0x10u, 0x40u, 0x80u, 0x800u}; /* CF PF AF ZF SF OF */
    for (i = 0u; i < 8u; ++i) r[i] = g_in[i];
    r[4] = g_esp0;
    for (i = 0u; i < 6u; ++i) fl |= h->flags[i] ? bits[i] : 0u;
    runs_copy(0);
    minv_compare(r, fl, h->mxcsr, head, st);
}

/* ==== 0x113e1550: points along the float pairs of a range, each a 28-byte record (ray_vertices.h) ================
 * A case lays out this, its object, the pairs, the byte array, the records, Q, P and (mostly) the range in the case
 * block, the frame in this thread's stack, and starts at the entry or at a return of one of the two calls (RESUME_H:
 * ST0 the call's float; RESUME_W: EAX the three floats it wrote) with the frame the original has there. The original
 * runs from there to its ret (run_seg; its calls reach this harness's stubs at 0x11368fd0 and 0x11359a80); the core
 * runs on the same memory and, when it hands back, the original runs on from the core's hand-back with its state.
 * Both take their FP state from one fxsave image (g_fx_mode). Compared: the case block and the stack (the frame
 * included) but [S - REC_MARGIN, S - 0x10) (the stubs' frames) and EBP+8 (where seg_stop's pushfd writes), EAX..EDI,
 * ESP, CF PF AF ZF SF OF, XMM0-7, MXCSR and the x87 state (FCW, FSW, tags, ST0-7). The glue declines RESUME_H when the
 * x87 control word unmasks an exception: every FCW here masks them all. */
#define RAYS_LO NATIVE_RAYS_ENTRY
#define RAYS_HI 0x113e1a51u      /* one past `ret 4` at 0x113e1a4e */
#define RAYS_RDATA 0x11758000u   /* the page of 0x1175810c and 0x117580f4 */
#define RAYS_GLOBALS 0x120fb000u /* the page of 0x120fb7b8 and 0x120fb808 (.data) */

typedef struct rays_stats {
    int cases, mismatches, compared, raised, declined, at[3], stop[4], own, moved, unmapped, image_differs, kinds[16];
    unsigned long long rows, near_pts, far_pts, simple_pts;
} rays_stats;

/* The stubs: the float 0x11368fd0 returns and the floats 0x11359a80 writes are made from what they were passed
 * (masked by g_rays_mix) and, for the first, g_rays_h[its call count & 63], so a wrong argument shows. */
static uint32_t g_rays_hn, g_rays_h[64], g_rays_mix, g_rays_tmp;

/* A page table for the core (native_guest.h): the pages of the case block and the stack (or of a recorded call's
 * blocks) and the image's pages the core reads, so that it hands back before a read of an unmapped page as it does in
 * live.exe, where the original faults. */
static uint8_t *g_rays_pt[1u << 20];

static void rays_pt_mark(uint32_t lo, uint32_t hi, int on) {
    uint32_t page;
    for (page = lo >> 12; page < ((uint64_t)hi + 0xfffu) >> 12; ++page) {
        g_rays_pt[page] = on ? (uint8_t *)(uintptr_t)(page << 12 | 1u) : NULL;
    }
}

static void rays_pt_image(int on) {
    rays_pt_mark(TABLE_PAGE, TABLE_PAGE + 0x1000u, on);
    rays_pt_mark(RAYS_RDATA, RAYS_RDATA + 0x1000u, on);
    rays_pt_mark(PAIRS_RDATA_B, PAIRS_RDATA_B + 0x1000u, on);
    rays_pt_mark(RAYS_GLOBALS, RAYS_GLOBALS + 0x1000u, on);
}

/* The original's result at [addr, addr + 4) becomes memory's (seg_stop's pushfd wrote the original's there). */
static void rays_res_patch(uint32_t addr) {
    uint32_t i;
    for (i = 0u; i < g_nruns; ++i) {
        if (addr >= g_runs[i].lo && (uint64_t)addr + 4u <= g_runs[i].hi) {
            memcpy(g_runs[i].res + (addr - g_runs[i].lo), NATIVE_GP(addr), 4u);
        }
    }
}

/* 0x11368fd0: thiscall, four arguments (`ret 0x10`), a float in ST0. */
static __declspec(naked) void rays_height_stub(void) {
    __asm {
        mov eax, [esp+0xc]
        mov edx, [eax]
        xor edx, [eax+4]
        xor edx, [esp+4]
        xor edx, [esp+8]
        xor edx, [esp+0x10]
        xor edx, ecx
        and edx, g_rays_mix
        mov eax, g_rays_hn
        inc g_rays_hn
        and eax, 63
        xor edx, dword ptr [g_rays_h + eax*4]
        mov g_rays_tmp, edx
        fld dword ptr [g_rays_tmp]
        mov eax, 0x5eed0101
        mov ecx, 0x5eed0102
        mov edx, 0x5eed0103
        pcmpeqd xmm4, xmm4
        xorps xmm6, xmm6
        ret 0x10
    }
}

/* 0x11359a80: thiscall, four arguments (`ret 0x10`): three floats to its first argument, which it returns in EAX. */
static __declspec(naked) void rays_displace_stub(void) {
    __asm {
        push esi
        push edi
        mov edi, [esp+0xc]
        mov esi, [esp+0x14]
        mov edx, [esp+0x10]
        xor edx, [esp+0x18]
        xor edx, ecx
        and edx, g_rays_mix
        mov eax, [esi]
        xor eax, edx
        mov [edi], eax
        mov eax, [esi+4]
        xor eax, edx
        mov [edi+4], eax
        mov eax, [esi+8]
        xor eax, edx
        mov [edi+8], eax
        mov eax, edi
        mov ecx, 0x5eed0202
        mov edx, 0x5eed0203
        pop edi
        pop esi
        pcmpeqd xmm5, xmm5
        ret 0x10
    }
}

/* ray_vertices.h leaves 0x113e17ff's fstp to the includer (live_native.c: a byte thunk). */
static void native_rays_fstp(uint32_t addr) {
    __asm {
        mov eax, addr
        fstp dword ptr [eax]
    }
}

/* The case's FP state, as fp_setup loads it in a randomised case, into g_fx_in (x87, MXCSR, XMM0-7). */
static __declspec(naked) void rays_fx_image(void) {
    __asm {
        pushad
        call fp_setup
        lea eax, g_fx_in
        fxsave [eax]
        fninit
        fldcw g_fcw_default
        ldmxcsr g_mx_default
        popad
        ret
    }
}

static uint32_t rays_flags(const native_rays_out *o) {
    switch (o->fl_kind) {
    case NATIVE_RAYS_FL_SUB: return sub_flags(o->fl_a, o->fl_b);
    case NATIVE_RAYS_FL_LOGIC: return logic_flags(o->fl_a);
    case NATIVE_RAYS_FL_ADD: return add_flags(o->fl_a, o->fl_b);
    default: return ((o->fl_a >> 8) & 0xd5u) | ((o->fl_a & 1u) != 0u ? 0x800u : 0u);
    }
}

static __declspec(noinline) int rays_core(uint32_t eip, const uint32_t r[8], const uint8_t x[8][16], uint32_t budget,
                                          native_rays_out *o) {
    return native_rays_run(g_rays_pt, eip, r, x, budget, o);
}

/* The core under the case's FP state (g_fx_in); its MXCSR, XMM and x87 state after it in g_mx_out and g_fx_out. */
static __declspec(noinline) int run_native_rays(uint32_t eip, const uint32_t r[8], const uint8_t x[8][16], uint32_t budget,
                                                native_rays_out *o) {
    int st = -1;
    __try {
        fp_setup();
        st = rays_core(eip, r, x, budget, o);
        fp_capture();
    } __except (orig_filter(GetExceptionInformation())) {
        st = -1;
        fp_reset();
    }
    return st;
}

/* The case: memory in g_runs (snapshot taken), the FP state in g_fx_in (g_fx_mode set), the start eip, registers r
 * (ESP r[4]), flags fl. S: the frame; ebp: EBP after the prologue. */
static void rays_compare(uint32_t eip, const uint32_t r[8], uint32_t fl, uint32_t budget, uint32_t S, uint32_t ebp,
                         const char *head, rays_stats *st) {
    native_rays_out o;
    cpu_state so, sn;
    DWORD oc = 0u;
    uint32_t i, oe = 0u, oa = 0u, nmx;
    static __declspec(align(16)) uint8_t fx_case[512], fx_nat[512];
    uint8_t x[8][16];
    int nat, ok, ok2 = 1, bad = 0;
    ++st->at[eip == NATIVE_RAYS_ENTRY ? 0 : eip == NATIVE_RAYS_RESUME_H ? 1 : 2];
    memcpy(fx_case, g_fx_in, sizeof fx_case);
    memcpy(x, g_fx_in + 160, sizeof x);
    memset(&o, 0, sizeof o);
    nat = run_native_rays(eip, r, (const uint8_t(*)[16])x, budget, &o);
    if (nat < 0) {
        rep("  the core raised 0x%08lx at eip 0x%08x (address 0x%08x)\n", (unsigned long)g_exc_code, g_exc_eip, g_exc_addr);
        bad = 1;
    } else if (nat == 0) {
        ++st->declined;
        bad |= rec_cmp("declined, but the core wrote memory", 0, 0u, 0u, 0);
        memcpy(sn.fx, g_fx_out, sizeof sn.fx);
        memcpy(so.fx, fx_case, sizeof so.fx);
        memcpy(&so.mxcsr, fx_case + 24, 4u);
        sn.mxcsr = g_mx_out;
        bad |= cmp_fp(&so, &sn); /* the FP state as the case's (the fstp not run) */
    } else {
        runs_copy(2);
        g_rays_hn = 0u;
        ok = run_seg(eip, r, fl);
        save_state(&so);
        oc = g_exc_code;
        oe = g_exc_eip;
        oa = g_exc_addr;
        runs_copy(1);
        runs_copy(2);
        g_rays_hn = 0u;
        (void)run_native_rays(eip, r, (const uint8_t(*)[16])x, budget, &o);
        memcpy(fx_nat, g_fx_out, sizeof fx_nat);
        nmx = g_mx_out;
        if (o.done) {
            memcpy(sn.r, o.r, sizeof sn.r);
            sn.fl = rays_flags(&o);
            memcpy(sn.xmm, o.xmm, sizeof sn.xmm);
            sn.mxcsr = nmx;
            memcpy(sn.fx, fx_nat, sizeof sn.fx);
            if (o.eip != (uint32_t)(uintptr_t)&seg_stop) {
                rep("  the core returned to 0x%08x\n", o.eip);
                bad = 1;
            }
        } else { /* the original on from the core's hand-back, with the core's XMM registers, MXCSR and x87 state */
            memcpy(g_fx_in, fx_nat, sizeof fx_nat);
            memcpy(g_fx_in + 24, &nmx, 4u);
            memset(g_fx_in + 28, 0, 4u);
            memcpy(g_fx_in + 160, o.xmm, 128u);
            ok2 = run_seg(o.eip, o.r, rays_flags(&o));
            memcpy(g_fx_in, fx_case, sizeof fx_case);
            save_state(&sn);
        }
        if (!ok && !ok2 && oc == g_exc_code && oe == g_exc_eip && oa == g_exc_addr) {
            ++st->raised; /* both fault at the same instruction and address: memory as the original left it */
            bad |= rec_cmp("memory at the fault", 1, S - REC_MARGIN, S - 0x10u, 0);
        } else if (!ok) {
            rep("  the original raised 0x%08lx at eip 0x%08x (address 0x%08x)\n", (unsigned long)oc, oe, oa);
            if (!ok2) {
                rep("  the composition raised 0x%08lx at eip 0x%08x (address 0x%08x)\n", (unsigned long)g_exc_code, g_exc_eip,
                    g_exc_addr);
            }
            bad = 1;
        } else if (!ok2) {
            rep("  the original, run on from the core's 0x%08x, raised 0x%08lx at eip 0x%08x (address 0x%08x)\n", o.eip,
                (unsigned long)g_exc_code, g_exc_eip, g_exc_addr);
            bad = 1;
        } else {
            ++st->compared;
            ++st->stop[o.done ? 0 : o.eip == NATIVE_RAYS_AT_HEIGHT ? 1 : o.eip == NATIVE_RAYS_AT_DISPLACE ? 2 : 3];
            st->rows += o.rows;
            st->near_pts += o.near_pts;
            st->far_pts += o.far_pts;
            st->simple_pts += o.simple_pts;
            rays_res_patch(ebp + 8u);
            bad |= rec_cmp("memory", 1, S - REC_MARGIN, S - 0x10u, 0);
            for (i = 0u; i < 8u; ++i) {
                static const char *const names[8] = {"EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI"};
                bad |= cmp_u32(names[i], so.r[i], sn.r[i]);
            }
            bad |= cmp_u32("EFLAGS & 0x8d5", so.fl & FLAGS_MASK, sn.fl & FLAGS_MASK);
            for (i = 0u; i < 8u; ++i) {
                bad |= cmp_xmm((int)i, so.xmm[i], sn.xmm[i]);
            }
            bad |= cmp_fp(&so, &sn);
        }
    }
    if (bad) {
        ++st->mismatches;
        rep("  core: %s at 0x%08x (%s), %u rows, %u/%u/%u points; registers in", nat > 0 ? "stopped" : nat == 0 ? "declined" : "raised",
            o.eip, o.done ? "ret" : "handed back", o.rows, o.near_pts, o.far_pts, o.simple_pts);
        for (i = 0u; i < 8u; ++i) rep(" %08x", r[i]);
        rep("\n");
        rep_print(head);
    } else {
        rep_clear();
    }
}

/* A float: mostly in [lo, hi), sometimes NaN, infinite, denormal, zero or huge. */
static uint32_t r_float(float lo, float hi, int odd) {
    static const uint32_t k[] = {0x7fc00000u, 0xffc00001u, 0x7fa00000u, 0x7f800000u, 0xff800000u, 0x00000001u,
                                 0x80000001u, 0x007fffffu, 0x80000000u, 0x00000000u, 0x7f7fffffu, 0x5f000000u,
                                 0x7fc12345u, 0xffd00000u};
    if (odd && rn(3) == 0u) return k[rn(sizeof k / sizeof k[0])];
    return bitsf(lo + (hi - lo) * frand());
}

/* Kinds: 0-4 from the entry; 5 RESUME_H; 6 RESUME_W; 7 odd floats; 8 a record over this's floats (+0x18..0x30), the
 * pairs, the byte array or the range (its end: i then runs on); 9 a record over the frame's copies of a record
 * (S+0x34..0x80); 10 the object, the pointer to the pairs, the pairs or the records unmapped; 11 an MXCSR the core
 * declines; 12 this over the frame (declined); 13 a large n; 14 first > end (i runs on to unmapped pairs or records);
 * 15 a small budget of steps (the core hands back where the budget ends). The pages past the case block are reserved,
 * not committed: a read or write there faults. Resume frames have a weight of 0 or -0 at times (no call of 0x11359a80). Aliases are only those whose writes stay in the case block or the frame's copies: a record over a
 * pointer, m or the frame's counters would have the original write wherever a float points in this process. So kinds
 * 8 and 9 have one i and one or two points (the records are contiguous: one or two, 0x1c bytes each). */
static void rays_case(int it, rays_stats *st) {
    static const uint16_t fcws[5] = {0x027fu, 0x007fu, 0x037fu, 0x0e7fu, 0x067fu};
    uint32_t kind = rn(16), S, E, ebp, self, obj, holder, arr, bytes, base, arg, Q, P, first, end, count, n, m, i, j, r[8], fl;
    uint32_t eip, budget = NATIVE_RAYS_MAX, nrec;
    int odd = kind == 7u;
    char head[256];
    ++st->cases;
    ++st->kinds[kind];
    for (i = 0u; i < TREG_SIZE; i += 4u) native_wr32(g_treg + i, rnd());
    for (i = g_trun[1].lo; i < g_trun[1].hi; i += 4u) native_wr32(i, rnd());
    g_thp = g_treg + 0x40u;
    E = g_stack_top - 0x40u - 4u * rn(16);
    ebp = E - 4u;
    S = (ebp & ~0xfu) - 0xb0u;
    /* this and what it points to */
    self = kind == 12u ? S + 4u * rn(0x30u) : t_take(0x60u, 4u); /* +0x34..0x60: room for a record over +0x18..0x30 */
    first = kind == 14u ? 3u + rn(3) : rn(4);
    end = kind == 14u ? rn(3) : kind == 8u || kind == 9u ? first + 1u : first + (rn(10) == 0u ? 0u : 1u + rn(5));
    count = kind == 14u ? 8u : end - first;
    n = kind == 13u ? 0x400u + rn(0x4000u) : rn(8) == 0u ? rn(2) : 2u + rn(300);
    /* m up to 100 at times: from the entry, c meets k (and k halves to 4) only after tens of points */
    m = kind == 8u || kind == 9u ? 1u + rn(2) : rn(10) == 0u ? 0u : rn(6) == 0u ? 24u + rn(137) : 1u + rn(24);
    obj = t_take(0xcu, 4u);
    holder = t_take(4u, 4u);
    arr = t_take(8u * (first + count) + 0x40u, 4u);
    bytes = t_take(first + count + 0x40u, 4u);
    nrec = m * (first + count);
    base = rn(12) == 0u ? 0u : t_take(0x1cu * nrec + 4u, 4u);
    Q = t_take(0x10u, 4u);
    P = t_take(0x74u, 4u);
    arg = rn(4) == 0u ? E + 8u + 4u * rn(4) : t_take(0x40u, 4u);
    native_wr32(arg, first);
    native_wr32(arg + 4u, end);
    native_wr32(self, obj);
    native_wr32(self + 4u, n);
    native_wr32(self + 8u, holder);
    native_wr32(self + 0xcu, bytes);
    /* the bounds sometimes on the values t and d2 take (t: multiples of 0.5; d2 = t*t with a pair {1, 0}): comiss's
     * "equal" */
    native_wr32(self + 0x10u, rn(3) == 0u   ? bitsf(0.5f * (float)rn(97))
                              : rn(4) == 0u ? r_float(0.0f, 4000.0f, odd) /* near points for tens of points: c meets k */
                                            : r_float(0.0f, 48.0f, odd));
    native_wr32(self + 0x14u, m);
    native_wr32(self + 0x18u, r_float(-1000.0f, 1000.0f, odd));
    native_wr32(self + 0x1cu, r_float(-1000.0f, 1000.0f, odd));
    {
        const float r1 = 4000.0f * frand(), r2 = r1 + (rn(4) == 0u ? 0.0f : 60000.0f * frand());
        const float q1 = 0.5f * (float)rn(80), q2 = q1 + 0.5f * (float)rn(40);
        const int sq = rn(4) == 0u;
        native_wr32(self + 0x20u, odd && rn(4) == 0u ? r_float(0.0f, 1.0f, 1) : bitsf(sq ? q1 * q1 : r1));
        native_wr32(self + 0x24u, odd && rn(4) == 0u ? r_float(0.0f, 1.0f, 1) : bitsf(sq ? q2 * q2 : r2));
    }
    native_wr32(self + 0x28u, rnd());
    native_wr32(self + 0x2cu, rnd());
    native_wr32(self + 0x30u, Q);
    native_wr32(Q + 0xcu, P);
    native_wr32(P + 0x10u, r_float(-4.0f, 4.0f, odd));
    native_wr32(P + 0x70u, rnd());
    native_wr32(obj + 8u, base);
    native_wr32(holder, arr);
    for (i = 0u; i < first + count + 1u; ++i) {
        const int unit = rn(4) == 0u; /* {1, 0} or {0, 1}: d2 = t*t */
        const uint32_t which = rn(2);
        native_wr32(arr + 8u * i, unit ? (which ? 0x3f800000u : 0u) : r_float(-1.0f, 1.0f, odd));
        native_wr32(arr + 8u * i + 4u, unit ? (which ? 0u : 0x3f800000u) : r_float(-1.0f, 1.0f, odd));
    }
    for (i = 0u; i < first + count + 0x40u; ++i) *NATIVE_GP(bytes + i) = (uint8_t)(rn(3) == 0u ? 0u : rn(3) == 0u ? 1u + rn(255) : 1u);
    *NATIVE_GP(NATIVE_RAYS_FLAG_A) = (uint8_t)(rn(5) == 0u ? 1u + rn(255) : 0u);
    *NATIVE_GP(NATIVE_RAYS_FLAG_B) = (uint8_t)(rn(2) == 0u ? 0u : 1u);
    if (kind == 8u && base != 0u) { /* the run's records (at most 0x38 bytes) over another structure */
        const uint32_t w = rn(4);
        uint32_t at;
        if (w == 0u) {
            at = self + 0x18u + 4u * rn(3); /* inside this +0x18..0x58 */
        } else if (w == 1u) {
            at = arr + 8u * first + 4u * rn(3); /* the pairs and the 0x40 bytes after them */
        } else if (w == 2u) {
            at = bytes + first + rn(4u);
        } else {
            at = arg < g_treg || arg >= g_treg + TREG_SIZE ? self + 0x18u : arg + 4u * rn(2u); /* its end (or first) */
        }
        base = at - 0x1cu * m * first;
        native_wr32(obj + 8u, base);
    }
    if (kind == 9u && base != 0u) { /* the run's records (at most 0x38 bytes) over the frame's copies of a record */
        base = S + 0x34u + 4u * rn(6) - 0x1cu * m * first;
        native_wr32(obj + 8u, base);
    }
    if (kind == 10u) { /* the object, the pointer to the pairs, the pairs or the records unmapped */
        const uint32_t w = rn(4);
        if (w == 0u) {
            native_wr32(self, g_treg + TREG_SIZE + 0x100u);
        } else if (w == 1u) {
            native_wr32(self + 8u, g_treg + TREG_SIZE + 0x800u);
        } else if (w == 2u) {
            native_wr32(holder, g_treg + TREG_SIZE + 0x1000u);
        } else {
            native_wr32(obj + 8u, g_treg + TREG_SIZE + 0x2000u);
        }
    }
    if (odd && rn(2) == 0u) { /* NaNs of different payloads on both sides of an addss or mulss */
        static const uint32_t nans[] = {0x7fc00000u, 0xffc00001u, 0x7fa00000u, 0x7fc12345u, 0xffd00000u, 0xff800001u};
        native_wr32(self + 0x18u, nans[rn(6)]);
        native_wr32(self + 0x1cu, nans[rn(6)]);
        for (i = 0u; i < first + count + 1u; ++i) {
            if (rn(2) == 0u) native_wr32(arr + 8u * i, nans[rn(6)]);
            if (rn(2) == 0u) native_wr32(arr + 8u * i + 4u, nans[rn(6)]);
        }
    }
    for (i = 0u; i < 64u; ++i) g_rays_h[i] = r_float(-200.0f, 200.0f, odd);
    g_rays_mix = rn(3) == 0u ? 0u : rn(2) == 0u ? 0x0000ffffu : 0x807fffffu;
    for (i = 0u; i < 8u; ++i) r[i] = rnd();
    fp_case_setup(fcws[rn(5)], pick_depth());
    g_mx_in = kind == 11u ? (rn(2) ? 0x9f80u : 0x1f00u | rn(64)) : 0x1f80u | (rn(4) == 0u ? rn(64) : 0u);
    if (kind == 15u) budget = rn(40);
    /* where it starts */
    eip = kind == 5u ? NATIVE_RAYS_RESUME_H : kind == 6u ? NATIVE_RAYS_RESUME_W : NATIVE_RAYS_ENTRY;
    if (eip != NATIVE_RAYS_ENTRY && (count == 0u || m == 0u)) eip = NATIVE_RAYS_ENTRY;
    native_wr32(ebp + 4u, (uint32_t)(uintptr_t)&seg_stop);
    native_wr32(ebp + 8u, arg);
    if (eip == NATIVE_RAYS_ENTRY) {
        r[1] = self;
        r[4] = E;
    } else { /* the frame at a return of a call (0x113e17ef or 0x113e1878), of point j of i */
        const uint32_t ci = first + rn(count), cj = rn(m), k = 4u << rn(5);
        const uint32_t x = r_float(-1000.0f, 1000.0f, odd), y = r_float(-1000.0f, 1000.0f, odd);
        const uint32_t w = rn(3) == 0u ? 0x3f800000u : rn(4) == 0u ? (rn(2) ? 0x80000000u : 0u) : r_float(-0.5f, 1.0f, odd);
        native_wr32(ebp, rnd());
        native_wr32(S + 0x10u, w);
        native_wr32(S + 0x14u, ci);
        native_wr32(S + 0x18u, rn(4) == 0u ? k - rn(2) : rn(70)); /* c: k at 0x113e18ed, k - 1 at the next point */
        native_wr32(S + 0x1cu, bitsf(0.5f * (float)(1u << rn(14))));
        native_wr32(S + 0x20u, r_float(0.0f, 4000.0f, odd));
        native_wr32(S + 0x24u, cj);
        native_wr32(S + 0x28u, native_rd32(arr + 8u * ci));
        native_wr32(S + 0x2cu, native_rd32(arr + 8u * ci + 4u));
        native_wr32(S + 0x30u, rn(16) == 0u ? g_treg + TREG_SIZE + 0x2000u : P);
        native_wr32(S + 0x4cu, w);
        native_wr32(S + 0x50u, x);
        native_wr32(S + 0x54u, y);
        native_wr32(S + 0x60u, x);
        native_wr32(S + 0x64u, 0u);
        native_wr32(S + 0x68u, 0u);
        native_wr32(S + 0x6cu, 0u);
        r[3] = self;
        r[4] = S;
        r[5] = ebp;
        r[6] = k;
        r[7] = m * ci + cj;
        if (eip == NATIVE_RAYS_RESUME_H) {
            if (g_x87_npop < 8u && rn(3) == 0u) { /* ST0: a value the fstp rounds, overflows or makes a NaN of */
                static const uint64_t odd87[] = {0x7ff8000000000000ull, 0x7ff0000000000001ull, 0x47f0000000000000ull,
                                                 0x3690000000000000ull, 0x0000000000000001ull, 0x3ff0000000000001ull,
                                                 0xfff0000000000000ull, 0x8000000000000000ull};
                g_x87_vals[7u - g_x87_npop] = odd87[rn(8)];
            }
        } else {
            const uint32_t h = r_float(-200.0f, 200.0f, odd);
            native_wr32(S + 0x40u, x);
            native_wr32(S + 0x44u, h);
            native_wr32(S + 0x48u, y);
            native_wr32(S + 0x8cu, x);
            native_wr32(S + 0x90u, h);
            native_wr32(S + 0x94u, y);
            r[0] = rn(8) == 0u ? t_take(12u, 4u) : S + 0xa4u;
            for (i = 0u; i < 3u; ++i) native_wr32(r[0] + 4u * i, r_float(-1000.0f, 1000.0f, odd));
            if (rn(16) == 0u) r[0] = g_treg + TREG_SIZE + 0x3000u; /* unmapped: declined, the original faults */
        }
    }
    fl = rnd() & FLAGS_MASK;
    g_fx_mode = 0u;
    rays_fx_image();
    g_fx_mode = 1u;
    g_nruns = 2u;
    g_runs = g_trun;
    runs_copy(0);
    sprintf(head, "0x113e1550 case %d: kind %u, from 0x%08x, range %u..%u, n %u, m %u, records at 0x%08x, flags %u/%u, "
                  "mxcsr %04x, budget %u", it, kind, eip, first, end, n, m, native_rd32(obj + 8u),
            *NATIVE_GP(NATIVE_RAYS_FLAG_A), *NATIVE_GP(NATIVE_RAYS_FLAG_B), g_mx_in, budget);
    rays_compare(eip, r, fl, budget, S, ebp, head, st);
    g_fx_mode = 0u;
    g_runs = NULL;
    g_nruns = 0u;
}

/* A recorded call: run_cases has mapped its blocks, written its bytes and moved its pointers. */
static void rec_rays(const native_case_head *h, const char *head, rays_stats *st) {
    uint32_t r[8], i, fl = 0u, ebp, S;
    static const uint32_t bits[6] = {0x1u, 0x4u, 0x10u, 0x40u, 0x80u, 0x800u}; /* CF PF AF ZF SF OF */
    for (i = 0u; i < 8u; ++i) r[i] = g_in[i];
    r[4] = g_esp0;
    for (i = 0u; i < 6u; ++i) fl |= h->flags[i] ? bits[i] : 0u;
    ebp = h->entry == NATIVE_RAYS_ENTRY ? g_esp0 - 4u : r[5];
    S = (ebp & ~0xfu) - 0xb0u;
    native_wr32(ebp + 4u, (uint32_t)(uintptr_t)&seg_stop); /* the return address */
    for (i = 0u; i < 64u; ++i) g_rays_h[i] = bitsf((float)i - 32.0f);
    g_rays_mix = 0x0000ffffu;
    for (i = 0u; i < g_nruns; ++i) rays_pt_mark(g_runs[i].lo, g_runs[i].hi, 1);
    rays_pt_image(1);
    runs_copy(0);
    rays_compare(h->entry, r, fl, NATIVE_RAYS_MAX, S, ebp, head, st);
    for (i = 0u; i < g_nruns; ++i) rays_pt_mark(g_runs[i].lo, g_runs[i].hi, 0);
}

/* ==== 0x1033fd90: an object pushed onto the lists of the grid cells its box covers (spatial_insert.h) ================
 * A case runs the original bytes from the entry (jump_guest, ESP = E) to the `ret`, whose return address [E] is
 * seg_stop. The composition runs the core from the same state under the case's FP state (fp_setup) and, when it hands
 * back at 0x1033fef0, the original bytes on from there with the frame the core wrote, the XMM registers it computed (XMM6
 * and XMM7 the case's), its MXCSR and the x87 state its four roundings left, as live_native_1033fd90 and then the lifted
 * function run. Compared: every byte of the case block and of the stack outside the dead stack below the final ESP
 * (E + 4), EAX..EDI, ESP, CF PF AF ZF SF OF (of 0x1033ff53 add esp, 0x14), XMM0-7, MXCSR and the x87 state; when both
 * fault, at the same instruction and address, memory outside the stack below the frame. A case the core declines must
 * leave memory and the FP state as they were, and must have a field read before the loop unmapped (in the page table
 * the random cases give it: the case block, the stack and the .data pages) or over the frame [E - 0x24, E + 4); a case
 * whose FP state live_native.c declines (native_fp_default: ST7 in use, an x87 exception or an MXCSR bit unmasked, DAZ
 * or FTZ) runs the original only. The case block's filler and the saved registers are small aligned values: a list's
 * first record the original reads from memory a case does not lay out is an unmapped address (the first 64 KiB), so
 * the original's write through it faults instead of landing in harness memory. */
#define SINS_LO NATIVE_SINS_ENTRY
#define SINS_HI 0x1033ff57u /* one past `ret` at 0x1033ff56 */
#define SINS_NINSN 131u     /* instructions in 0x1033fd90..0x1033ff56 (linear disassembly) */
enum { SK_ODD = 6, SK_WRAP, SK_NODES_OVER_CELLS, SK_HEADS_INTO, SK_COUNT_GRID, SK_PRE_FRAME, SK_LOOP_FRAME, SK_UNMAPPED, SK_FP,
       SK_MANY, SK_N };
static uint8_t g_cov_sins[SINS_HI - SINS_LO];
static uint8_t *g_sins_pt[0x100000]; /* the random cases' page table: non-NULL for a page the case may use */

typedef struct sins_stats {
    int cases, mismatches, compared, raised, declined, fp, handed_back, done, stepped, kinds[SK_N];
    int own, moved, unmapped, image_differs; /* recorded calls */
    unsigned long long cells;
} sins_stats;

static void sins_mark(uint32_t lo, uint32_t hi) {
    uint32_t p;
    for (p = lo >> 12; p <= (hi - 1u) >> 12; ++p) g_sins_pt[p] = NATIVE_GP(p << 12);
}

static uint32_t s_small(void) { return rn(0x4000u) << 2; } /* an aligned address in the first 64 KiB, never mapped */

static uint32_t s_float(float lo, float hi) { return bitsf(lo + (hi - lo) * frand()); }

static uint32_t s_odd(void) {
    static const uint32_t k[] = {0x7fc00000u, 0xffc00001u, 0x7fa00000u, 0x7f800000u, 0xff800000u, 0x00000001u, 0x80000001u,
                                 0x007fffffu, 0x80000000u, 0x00000000u, 0x7f7fffffu, 0xff7fffffu, 0x4f000000u, 0xcf000001u};
    return rn(4) == 0u ? nan_bits() : k[rn(sizeof k / sizeof k[0])];
}

/* What the core must check before it does anything (spatial_insert.h): 1 when every field read before the loop is
 * mapped in pt and none lies over the frame [E - 0x24, E + 4). Read from the bytes' order of reads: 0x1033fd99..fdce. */
static int sins_pre_ok(uint8_t *const *pt, uint32_t self, uint32_t E) {
    const uint32_t lo = E - 0x24u;
    uint32_t a, gp, grid;
#define S_OK(at, n) (native_mapped(pt, (at), (n)) && !ovl((at), (n), lo, 0x28u))
    if (!native_mapped(pt, lo, 0x28u) || !S_OK(self + 0x30u, 0xa0u)) return 0;
    a = native_rd32(self + 0x30u);
    if (!S_OK(a + 0x68u, 4u)) return 0;
    gp = native_rd32(a + 0x68u) + ((NATIVE_GP(self + 0xc1u)[0] & 0x20u) != 0u ? 0xbcu : 0xb0u);
    if (!S_OK(gp, 4u)) return 0;
    grid = native_rd32(gp);
    if (!S_OK(grid, 0x28u)) return 0;
    if (NATIVE_GP(self + 0x3bu)[0] == 1u && !S_OK(NATIVE_SINS_PAD, 4u)) return 0;
#undef S_OK
    return 1;
}

static __declspec(noinline) int sins_core(uint8_t *const *pt, const uint32_t r[8], native_sins_out *o) {
    return native_sins_run(pt, r, o);
}

/* The core under the case's FP state (fp_setup), then fp_capture: -1 when it raised. */
static __declspec(noinline) int run_native_sins(uint8_t *const *pt, const uint32_t r[8], native_sins_out *o) {
    int st = 1;
    __try {
        fp_setup();
        st = sins_core(pt, r, o);
        fp_capture();
    } __except (orig_filter(GetExceptionInformation())) {
        st = -1;
        fp_reset();
    }
    return st;
}

/* The range a state gives (the core's plan, under the case's FP state): only to aim a case's aliases. */
static __declspec(noinline) int sins_aim(uint32_t self, uint32_t E, native_sins_range *p) {
    int ok;
    fp_setup();
    ok = native_sins_plan(NULL, self, E, p);
    fp_capture();
    return ok;
}

/* The case: memory in g_runs (snapshot taken, [E] = seg_stop), registers r at the entry (ESP r[4] = E), flags fl,
 * XMM0-7 x as fp_setup loads them, pt the page table given to the core, fp_default native_fp_default's answer. 1 when
 * the original ran from the entry and returned. */
static int sins_compare(uint8_t *const *pt, const uint32_t r[8], uint32_t fl, const uint8_t *x, int fp_default,
                         const char *head, sins_stats *st) {
    native_sins_out o;
    cpu_state so, sn;
    DWORD oc = 0u;
    uint32_t i, E = r[4], S = E - 0x24u, oe = 0u, oa = 0u;
    int nat, ok = 0, ok2 = 1, bad = 0, pre = sins_pre_ok(pt, r[1], E);
    memset(&o, 0, sizeof o);
    if (!fp_default) {
        ++st->fp; /* live_native_1033fd90 hands the call to the lifted function before the core */
        rep_clear();
        return 0;
    }
    nat = run_native_sins(pt, r, &o);
    save_state(&sn);
    if (nat < 0) {
        rep("  the core raised 0x%08lx at eip 0x%08x (address 0x%08x)\n", (unsigned long)g_exc_code, g_exc_eip, g_exc_addr);
        bad = 1;
    } else if (nat == 0) {
        ++st->declined;
        bad |= rec_cmp("declined, but the core wrote memory", 0, 0u, 0u, 0);
        fp_roundtrip();
        save_state(&so);
        bad |= cmp_fp(&so, &sn);
        if (pre) {
            rep("  the core declined, but every field read before the loop is mapped and off the frame\n");
            bad = 1;
        }
    } else {
        if (!pre) {
            rep("  the core ran a state whose fields read before the loop are unmapped or over the frame\n");
            bad = 1;
        }
        runs_copy(2);
        ok = run_seg(NATIVE_SINS_ENTRY, r, fl);
        save_state(&so);
        oc = g_exc_code;
        oe = g_exc_eip;
        oa = g_exc_addr;
        runs_copy(1);
        runs_copy(2);
        memset(&o, 0, sizeof o);
        (void)run_native_sins(pt, r, &o);
        save_state(&sn);
        if (o.done) {
            sn.r[0] = o.r[0];
            sn.r[1] = o.r[1];
            sn.r[2] = o.r[2];
            sn.r[3] = r[3];
            sn.r[4] = E + 4u;
            sn.r[5] = r[5];
            sn.r[6] = r[6];
            sn.r[7] = r[7];
            sn.fl = add_flags(o.fl_a, o.fl_b);
            for (i = 0u; i < 8u; ++i) memcpy(sn.xmm[i], i < 6u ? o.xmm[i] : x + 16u * i, 16u);
        } else { /* the original on from 0x1033fef0, with the FP state the core left and the XMM registers it computed */
            static __declspec(align(16)) uint8_t keep[512];
            uint32_t keep_mode = g_fx_mode;
            memcpy(keep, g_fx_in, sizeof keep);
            memcpy(g_fx_in, sn.fx, sizeof g_fx_in);
            for (i = 0u; i < 8u; ++i) memcpy(g_fx_in + 160u + 16u * i, i < 6u ? o.xmm[i] : x + 16u * i, 16u);
            g_fx_mode = 1u;
            ok2 = run_seg(NATIVE_SINS_LOOP, o.r, sub_flags(o.fl_a, o.fl_b));
            g_fx_mode = keep_mode;
            memcpy(g_fx_in, keep, sizeof keep);
            save_state(&sn);
        }
        if (!ok && !ok2 && oc == g_exc_code && oe == g_exc_eip && oa == g_exc_addr) {
            ++st->raised; /* both fault at the same instruction and address */
            bad |= rec_cmp("memory at the fault", 1, S - REC_MARGIN, S, 0);
        } else if (!ok) {
            rep("  the original raised 0x%08lx at eip 0x%08x (address 0x%08x)\n", (unsigned long)oc, oe, oa);
            if (!ok2) {
                rep("  the composition raised 0x%08lx at eip 0x%08x (address 0x%08x)\n", (unsigned long)g_exc_code, g_exc_eip,
                    g_exc_addr);
            }
            bad = 1;
        } else if (!ok2) {
            rep("  the original, run on from the core's hand-back, raised 0x%08lx at eip 0x%08x (address 0x%08x)\n",
                (unsigned long)g_exc_code, g_exc_eip, g_exc_addr);
            bad = 1;
        } else {
            ++st->compared;
            bad |= rec_cmp("memory", 1, E + 4u - REC_MARGIN, E + 4u, 0);
            for (i = 0u; i < 8u; ++i) {
                static const char *const names[8] = {"EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI"};
                bad |= cmp_u32(names[i], so.r[i], sn.r[i]);
            }
            bad |= cmp_u32("EFLAGS & 0x8d5", so.fl & FLAGS_MASK, sn.fl & FLAGS_MASK);
            for (i = 0u; i < 8u; ++i) {
                bad |= cmp_xmm((int)i, so.xmm[i], sn.xmm[i]);
            }
            bad |= cmp_fp(&so, &sn);
        }
        st->handed_back += !o.done;
        st->done += o.done != 0u;
        st->cells += o.cells;
    }
    if (bad) {
        ++st->mismatches;
        rep("  core: %s, %u cells; registers in", nat > 0 ? (o.done ? "ran to the ret" : "handed back at 0x1033fef0") : nat == 0 ? "declined" : "raised",
            o.cells);
        for (i = 0u; i < 8u; ++i) rep(" %08x", r[i]);
        rep("\n");
        rep_print(head);
    } else {
        rep_clear();
    }
    return nat == 1 && ok;
}

/* Kinds: 0-5 ordinary; SK_ODD odd floats (NaN, infinities, denormals, huge) in the position, radius, pad or scale;
 * SK_WRAP the largest index 0xfffffffe or 0xffffffff, a bias of -2..2 and a shift with high bits (indices that wrap,
 * an end of 0); SK_NODES_OVER_CELLS the records written over the cells; SK_HEADS_INTO lists whose first record lies so
 * that its +0x10 is a cell or a record; SK_COUNT_GRID the one cell over this+0xcc, or the first record's +0x14 over the
 * grid's cells pointer or over this+0xcc (empty lists); SK_PRE_FRAME the object, the grid pointer's holder or the grid
 * over the frame (declined); SK_LOOP_FRAME the last cell, the last record or the last cell's first record's +0x10 over
 * the saved registers (a hand-back; half of them with the saved registers 0 and the frame 0 before the call); SK_UNMAPPED the object or the grid unmapped (declined), or the last cell, the last record or a first
 * record's +0x10 unmapped (handed back; both fault); SK_FP an FCW rounding mode or precision, ST7 in use, an MXCSR
 * the glue declines; SK_MANY up to 41 x 41 cells. */
static int sins_case(int it, sins_stats *st) {
    uint32_t kind = rn(SK_N), sub = rn(3), E, S, self, self0, A, own, gp, grid, data, base, count0, largest, shift, bias, ncells;
    uint32_t i, r[8], fl, depth, fcw, total, slack = 64u, pick = 0u, pool, nodes;
    float cs = (float)(1u + rn(8)) * 0.5f;
    native_sins_range p;
    int fp_default, ok;
    char head[384];
    ++st->cases;
    ++st->kinds[kind];
    for (i = 0u; i < TREG_SIZE; i += 4u) native_wr32(g_treg + i, s_small());
    for (i = g_trun[1].lo; i < g_trun[1].hi; i += 4u) native_wr32(i, s_small());
    g_thp = g_treg + 0x40u;
    E = g_stack_top - 0x10u - 4u * rn(64);
    S = E - 0x24u;
    /* the grid, the owner, its holder, the object and 64 records lists may start at; then the cells and the records the
     * call fills, last, so that records written past the cells (SK_NODES_OVER_CELLS) land on nothing the call reads */
    largest = kind == SK_MANY ? 20u + rn(21) : kind == SK_COUNT_GRID && sub == 0u ? rn(4) : rn(12);
    for (shift = 0u; (1u << shift) <= largest; ++shift) {
    }
    shift += rn(2);
    bias = rn(4) != 0u ? 0u : rn(9) - 4u;
    ncells = (largest << shift) + largest + 1u;
    total = ncells + 2u * slack;
    grid = t_take(0x28u, 4u);
    own = t_take(0xc0u, 4u);
    A = t_take(0x6cu, 4u);
    self = self0 = t_take(0xd0u, 4u);
    pool = t_take(0x14u * 64u, 4u);
    data = t_take(4u * total, 4u) + 4u * slack;
    nodes = (largest + 1u) * (largest + 1u) < 256u ? 256u : (largest + 1u) * (largest + 1u);
    for (i = 0u; i < total; ++i) { /* a third of the lists empty; the others start at one of the 64 records */
        native_wr32(data - 4u * slack + 4u * i, rn(3) == 0u ? 0u : pool + 0x14u * rn(64));
    }
    native_wr32(grid, data);
    native_wr32(grid + 8u, shift);
    native_wr32(grid + 0x10u, bias);
    native_wr32(grid + 0x14u, largest);
    native_wr32(grid + 0x24u, bitsf(1.0f / cs));
    native_wr32(A + 0x68u, own);
    native_wr32(self + 0x30u, A);
    NATIVE_GP(self + 0x3bu)[0] = (uint8_t)(rn(3) == 0u ? 1u : rn(4));
    NATIVE_GP(self + 0xc1u)[0] = (uint8_t)rnd();
    gp = own + ((NATIVE_GP(self + 0xc1u)[0] & 0x20u) != 0u ? 0xbcu : 0xb0u);
    native_wr32(gp, grid);
    native_wr32(self + 0x50u, s_float(-2.0f * cs, ((float)largest + 3.0f) * cs));
    native_wr32(self + 0x58u, s_float(-2.0f * cs, ((float)largest + 3.0f) * cs));
    native_wr32(self + 0x60u, kind == SK_MANY ? s_float(0.0f, 24.0f * cs) : rn(6) == 0u ? 0u : s_float(0.0f, 3.0f * cs));
    native_wr32(NATIVE_SINS_PAD, rn(4) == 0u ? 0u : s_float(0.0f, cs));
    /* the records: the first the call fills is base + 0x1c * count0 (32-bit), at the block's +0x1c */
    count0 = rn(8) == 0u ? 0u : rn(4) == 0u ? 0xffffffffu : rn(16);
    base = t_take(0x1cu * (nodes + 2u) + 0x20u, 4u) + 0x1cu - 0x1cu * count0;
    native_wr32(self + 0xc8u, base);
    native_wr32(self + 0xccu, count0);
    if (kind == SK_ODD && sub != 0u) {
        static const uint32_t at[3] = {0x50u, 0x58u, 0x60u};
        uint32_t n = 1u + rn(2), k;
        for (i = 0u; i < n; ++i) {
            k = rn(5);
            if (k < 3u) native_wr32(self + at[k], s_odd());
            else if (k == 3u) native_wr32(NATIVE_SINS_PAD, s_odd());
            else native_wr32(grid + 0x24u, s_odd());
        }
    }
    if (kind == SK_ODD && sub == 0u) { /* NaNs of different payloads in both operands (which one an SSE operation keeps) */
        native_wr32(grid + 0x24u, nan_bits());
        if (rn(2)) native_wr32(self + 0x50u, nan_bits());
        if (rn(2)) native_wr32(self + 0x58u, nan_bits());
        if (rn(2)) native_wr32(self + 0x60u, nan_bits());
        if (rn(2)) native_wr32(NATIVE_SINS_PAD, nan_bits());
    }
    if (kind == SK_WRAP) {
        native_wr32(grid + 8u, (rnd() & ~31u) | rn(3));
        native_wr32(grid + 0x10u, rn(5) - 2u);
        native_wr32(grid + 0x14u, 0xfffffffeu | rn(2));
        native_wr32(grid + 0x24u, bitsf(1.0f));
        native_wr32(self + 0x50u, bitsf((float)(int)rn(7) - 3.0f + (float)rn(4) * 0.25f));
        native_wr32(self + 0x58u, bitsf((float)(int)rn(7) - 3.0f + (float)rn(4) * 0.25f));
        native_wr32(self + 0x60u, bitsf((float)rn(7) * 0.25f));
        NATIVE_GP(self + 0x3bu)[0] = 0u;
    }
    if (kind == SK_NODES_OVER_CELLS) {
        native_wr32(self + 0xc8u, data + 4u * rn(ncells) - 0x1cu * count0);
    }
    if (kind == SK_HEADS_INTO) { /* some lists start where the +0x10 is a cell, or a record the call writes */
        for (i = 0u; i < ncells; ++i) {
            if (rn(3) == 0u) {
                native_wr32(data + 4u * i, rn(2) ? data + 4u * rn(ncells) - 0x10u : base + 0x1cu * (count0 + rn(nodes)));
            }
        }
    }
    if (kind == SK_COUNT_GRID && sub == 0u) { /* one cell (radius 0, no pad), aimed below at this+0xcc */
        native_wr32(self + 0x60u, 0u);
        NATIVE_GP(self + 0x3bu)[0] = 0u;
    }
    if (kind == SK_COUNT_GRID && sub != 0u) { /* the first record's +0x14 over the grid's cells pointer or this+0xcc */
        for (i = 0u; i < total; ++i) native_wr32(data - 4u * slack + 4u * i, 0u); /* empty lists: it stores 0 there */
        if (sub == 2u) {
            count0 = rn(4);
            native_wr32(self + 0xccu, count0);
        }
        native_wr32(self + 0xc8u, (sub == 1u ? grid : self + 0xccu) - 0x14u - 0x1cu * count0);
    }
    if (kind == SK_PRE_FRAME) {
        uint32_t at = S - 0x40u + 4u * rn(0x20u);
        if (sub == 0u) { /* the object over the frame: its fields copied there */
            uint32_t to = S - 0xd0u + 4u + 4u * rn(0x2au);
            for (i = 0x30u; i < 0xd0u; i += 4u) native_wr32(to + i, native_rd32(self + i));
            self = to;
        } else if (sub == 1u) { /* the grid pointer's holder */
            native_wr32(at, grid);
            native_wr32(A + 0x68u, at - ((NATIVE_GP(self + 0xc1u)[0] & 0x20u) != 0u ? 0xbcu : 0xb0u));
        } else { /* the grid */
            for (i = 0u; i < 0x28u; i += 4u) native_wr32(at + i, native_rd32(grid + i));
            native_wr32(gp, at);
        }
    }
    if (kind == SK_UNMAPPED && sub == 0u) { /* the object or the grid in the reserved, uncommitted space after the block */
        if (rn(2)) self = g_treg + TREG_SIZE - 0xd0u + 4u * (1u + rn(0x40u));
        else native_wr32(gp, g_treg + TREG_SIZE - 0x28u + 4u * (1u + rn(0x20u)));
    }
    /* the FP state */
    depth = kind == SK_FP ? pick_depth() : rn(4);
    fcw = kind == SK_FP || rn(8) == 0u ? k_fcw[rn(5)] : k_fcw[0];
    fp_case_setup((uint16_t)fcw, depth);
    if (kind == SK_FP && rn(3) == 0u) {
        static const uint32_t csrs[] = {0x9f80u, 0x3f80u, 0x1fc0u, 0x1f00u, 0x1e80u, 0x1d80u, 0x1b80u, 0x1780u, 0x0f80u};
        g_mx_in = csrs[rn(sizeof csrs / sizeof csrs[0])];
    }
    g_fx_mode = 0u;
    fp_default = depth < 8u && (g_mx_in & ~0x3fu) == 0x1f80u;
    /* aliases aimed at the last cell the call visits: over the saved registers (a hand-back), unmapped (a hand-back; both
     * fault) or over this+0xcc (one cell); the other cells it visits get lists of their own */
    if ((kind == SK_LOOP_FRAME || (kind == SK_UNMAPPED && sub != 0u) || (kind == SK_COUNT_GRID && sub == 0u)) &&
        sins_aim(self, E, &p) && p.y0 < p.y_end && p.x0 < p.x_end && (uint64_t)(p.y_end - p.y0) * (p.x_end - p.x0) <= 128u) {
        const uint32_t s = native_rd32(grid + 8u) & 31u, idx = ((p.y_end - 1u) << s) + (p.x_end - 1u);
        const uint32_t n = (p.y_end - p.y0) * (p.x_end - p.x0);
        const uint32_t to = kind == SK_LOOP_FRAME ? S + 4u * rn(5) : kind == SK_UNMAPPED ? g_treg + TREG_SIZE + 4u * rn(4)
                                                                                        : self + 0xccu;
        uint32_t y, x, cells;
        if (kind == SK_COUNT_GRID || sub == 0u || (sub == 1u && rn(2))) { /* the last cell */
            native_wr32(grid, to - 4u * idx);
            pick = 1u;
        } else if (sub == 1u) { /* the last record's +0x14 (SK_LOOP_FRAME: or +0x18) */
            native_wr32(self + 0xc8u, to - (kind == SK_LOOP_FRAME ? 4u * rn(2) : 0u) - 0x14u - 0x1cu * (count0 + n - 1u));
            pick = 2u;
        } else {
            pick = 3u;
        }
        cells = native_rd32(grid);
        for (y = p.y0; y < p.y_end; ++y) {
            for (x = p.x0; x < p.x_end; ++x) {
                const uint32_t c = cells + 4u * ((y << s) + x);
                if (g_sins_pt[c >> 12] != NULL && !ovl(c, 4u, S, 0x28u) && !ovl(c, 4u, self + 0x30u, 0xa0u)) {
                    native_wr32(c, rn(3) == 0u ? 0u : pool + 0x14u * rn(64));
                }
            }
        }
        if (pick == 3u) { /* the last cell's first record's +0x10 */
            native_wr32(cells + 4u * idx, to - 0x10u);
        }
    }
    r[0] = rnd();
    r[1] = self;
    r[2] = rnd();
    r[3] = rn(4) == 0u ? 0u : s_small();
    r[4] = E;
    r[5] = s_small();
    r[6] = s_small();
    r[7] = s_small();
    if (kind == SK_LOOP_FRAME && rn(2)) { /* a list's first record read from the frame is 0 before the call and after */
        r[3] = r[5] = r[6] = r[7] = 0u;
        for (i = S; i < E; i += 4u) native_wr32(i, 0u);
    }
    fl = rnd() & FLAGS_MASK;
    native_wr32(E, (uint32_t)(uintptr_t)&seg_stop);
    g_nruns = 2u;
    g_runs = g_trun;
    runs_copy(0);
    sprintf(head, "0x1033fd90 case %d: kind %u/%u (aimed %u), fcw %04x depth %u mxcsr %04x, this 0x%08x (fields from 0x%08x) grid "
                  "0x%08x (cells 0x%08x shift %08x bias %08x largest %08x scale %08x), x %08x y %08x r %08x pad byte %u %08x, records "
                  "0x%08x count %08x, E 0x%08x",
            it, kind, sub, pick, fcw, depth, g_mx_in, self, self0, native_rd32(gp), native_rd32(grid), native_rd32(grid + 8u),
            native_rd32(grid + 0x10u), native_rd32(grid + 0x14u), native_rd32(grid + 0x24u), native_rd32(self0 + 0x50u),
            native_rd32(self0 + 0x58u), native_rd32(self0 + 0x60u), NATIVE_GP(self0 + 0x3bu)[0], native_rd32(NATIVE_SINS_PAD),
            native_rd32(self0 + 0xc8u), native_rd32(self0 + 0xccu), E);
    ok = sins_compare((uint8_t *const *)g_sins_pt, r, fl, g_xmm_in, fp_default, head, st);
    if ((it & 15) == 0 && ok) { /* coverage sample: the original returned; single-stepped, not compared */
        runs_copy(2);
        memcpy(g_in, r, sizeof g_in);
        g_esp0 = E;
        g_target = SINS_LO;
        run_orig_stepped(SINS_LO, SINS_HI, g_cov_sins);
        ++st->stepped;
    }
    g_runs = NULL;
    g_nruns = 0u;
    return ok;
}

/* A recorded call: run_cases has mapped its blocks, written its bytes and moved its pointers. */
static void rec_sins(const native_case_head *h, const char *head, sins_stats *st) {
    uint32_t r[8], i, fl = 0u, fcw = (uint32_t)h->fx[0] | (uint32_t)h->fx[1] << 8, top = ((uint32_t)h->fx[3] >> 3) & 7u;
    static const uint32_t bits[6] = {0x1u, 0x4u, 0x10u, 0x40u, 0x80u, 0x800u}; /* CF PF AF ZF SF OF */
    int st7 = (h->fx[4] >> ((top + 7u) & 7u)) & 1;
    for (i = 0u; i < 8u; ++i) r[i] = g_in[i];
    r[4] = g_esp0;
    for (i = 0u; i < 6u; ++i) fl |= h->flags[i] ? bits[i] : 0u;
    native_wr32(g_esp0, (uint32_t)(uintptr_t)&seg_stop); /* the return address */
    runs_copy(0);
    /* live_native.c native_fp_default */
    (void)sins_compare(NULL, r, fl, (const uint8_t *)h->xmm, (h->mxcsr & ~0x3fu) == 0x1f80u && (fcw & 0x3fu) == 0x3fu && !st7, head, st);
}

/* ==== 0x11464310 and 0x11464040: a shader's bindings against the ones bound before (resource_binds.h, cbuffer_binds.h)
 * A case runs the original bytes from the entry (or 0x11464040's resume point 0x11464133, ESP = E - 0x20) with jump_guest;
 * [E], the return address, is seg_stop, and so is the device page's method +0x9c (0x11464040's update calls it first),
 * so a run ends at the `ret` (ESP E + 0x10 or E + 0x18) or at an update's first call (ESP E - 0x24). The core runs on the
 * same memory; when it ran to the ret its registers and flags are derived as live_native.c derives them, else the
 * original bytes run on from where it handed back (TOP, TAIL or UPDATE) with its registers and flags, to the same stop.
 * Compared: every byte of the case's memory outside the dead stack [S - REC_MARGIN, the original's final ESP), EAX..EDI,
 * ESP, CF PF AF ZF SF OF, XMM0-7, MXCSR and the x87 state (neither function touches them). A case the core declines must
 * leave memory as it was. Every pointer of a case is mapped here (the core has no page table in this process: the
 * unmapped cases are test_native64.c's), and so is the byte 0x120ffa30 (FORCE_PAGE, set by each case). */
#define BINDS_LO NATIVE_CBIND_ENTRY
#define BINDS_HI 0x1146450cu   /* one past the jump table 0x1146442c (0x38 dwords) after 0x11464310's `ret 0xc` */
#define BINDS_PAGE 0x11464000u /* the image page of the jump table */
#define FORCE_PAGE (NATIVE_CBIND_FORCE & ~0xfffu)
#define CBIND_END 0x1146419cu  /* one past 0x11464040's second `ret 0x14` at 0x11464199 */
#define RBIND_END 0x1146442bu  /* one past 0x11464310's `ret 0xc` at 0x11464428 */
#define CBIND_NINSN 116u       /* instructions in 0x11464040..0x11464199 (linear disassembly) */
#define RBIND_NINSN 94u        /* instructions in 0x11464310..0x11464428 */
static uint8_t g_cov_binds[BINDS_HI - BINDS_LO];

/* Coverage: the original single-stepped from the case's state (TF set by the popfd of jump_guest), every EIP inside
 * BINDS_LO..BINDS_HI marked, until EIP reaches seg_stop (the ret, or an update's first call); memory is restored by
 * the caller. An uncompared run. */
static void binds_step(uint32_t eip, const uint32_t r[8], uint32_t fl) {
    int ok = 1;
    memcpy(g_in, r, sizeof g_in);
    g_esp0 = r[4];
    g_target = eip;
    g_in_fl = 0x302u | (fl & FLAGS_MASK);
    g_step_lo = BINDS_LO;
    g_step_hi = BINDS_HI;
    g_cov = g_cov_binds;
    g_step_ret = (uint32_t)(uintptr_t)&seg_stop;
    g_step_on = 1u;
    __try {
        jump_guest();
    } __except (orig_filter(GetExceptionInformation())) {
        ok = 0;
    }
    g_step_on = 0u;
    if (!ok) {
        fp_reset();
    }
}

typedef struct binds_stats {
    int cases, mismatches, compared, handed_back, raised, own, moved, unmapped, image_differs, stepped;
    int at_ret, at_top, at_other, from_resume, kinds[24];
    unsigned long long units; /* bindings or slots the core finished */
} binds_stats;

typedef struct binds_res {
    uint32_t r[8], eip, fl, done, units;
} binds_res;

static __declspec(noinline) int binds_core(uint32_t eip, const uint32_t r[8], binds_res *b) {
    if (eip == NATIVE_RBIND_ENTRY) {
        native_rbind_out o;
        if (!native_rbind_run(NULL, r, &o)) return 0;
        memcpy(b->r, o.r, sizeof b->r);
        b->eip = o.eip;
        b->done = o.done;
        b->units = o.bindings;
        b->fl = o.fl_kind == NATIVE_RBIND_FL_SUB ? sub_flags(o.fl_a, o.fl_b) : logic_flags(o.fl_a);
    } else {
        native_cbind_out o;
        if (!native_cbind_run(NULL, eip, r, &o)) return 0;
        memcpy(b->r, o.r, sizeof b->r);
        b->eip = o.eip;
        b->done = o.done;
        b->units = o.slots;
        b->fl = o.fl_kind == NATIVE_CBIND_FL_ADD ? add_flags(o.fl_a, o.fl_b) : sub_flags(o.fl_a, o.fl_b);
    }
    return 1;
}

static __declspec(noinline) int run_native_binds(uint32_t eip, const uint32_t r[8], binds_res *b) {
    int st;
    __try {
        st = binds_core(eip, r, b);
    } __except (orig_filter(GetExceptionInformation())) {
        st = -1;
    }
    return st;
}

/* The case: memory in g_runs (snapshot taken), registers r at eip (ESP = S), flags fl; [E] is seg_stop. */
static void binds_compare(uint32_t eip, const uint32_t r[8], uint32_t fl, const char *head, binds_stats *st) {
    binds_res b;
    cpu_state so, sn;
    DWORD oc = 0u;
    /* lo: the lowest ESP either function has before a fault (the exception's records go below it) */
    uint32_t S = r[4], i, oe = 0u, oa = 0u,
             lo = eip == NATIVE_RBIND_ENTRY ? S - NATIVE_RBIND_BELOW : eip == NATIVE_CBIND_ENTRY ? S - NATIVE_CBIND_BELOW : S;
    int nat, ok, ok2 = 1, bad = 0;
    st->from_resume += eip == NATIVE_CBIND_RESUME;
    memset(&b, 0, sizeof b);
    nat = run_native_binds(eip, r, &b);
    if (nat < 0) {
        rep("  the core raised 0x%08lx at eip 0x%08x (address 0x%08x)\n", (unsigned long)g_exc_code, g_exc_eip, g_exc_addr);
        bad = 1;
    } else if (nat == 0) {
        ++st->handed_back;
        bad |= rec_cmp("declined, but the core wrote memory", 0, 0u, 0u, 0);
    } else {
        runs_copy(2);
        ok = run_seg(eip, r, fl);
        save_state(&so);
        oc = g_exc_code;
        oe = g_exc_eip;
        oa = g_exc_addr;
        runs_copy(1);
        runs_copy(2);
        memset(&b, 0, sizeof b);
        (void)run_native_binds(eip, r, &b);
        if (b.done) {
            fp_roundtrip(); /* the case's FP state, as fp_setup loads it */
            save_state(&sn);
            memcpy(sn.r, b.r, sizeof sn.r);
            sn.fl = b.fl;
            if (b.eip != (uint32_t)(uintptr_t)&seg_stop) {
                rep("  the core returned to 0x%08x\n", b.eip);
                bad = 1;
            }
        } else {
            ok2 = run_seg(b.eip, b.r, b.fl);
            save_state(&sn);
        }
        if (!ok && !ok2 && oc == g_exc_code && oe == g_exc_eip && oa == g_exc_addr) {
            ++st->raised; /* both fault at the same instruction and address: memory as the original left it */
            bad |= rec_cmp("memory at the fault", 1, S - REC_MARGIN, lo, 0);
        } else if (!ok) {
            rep("  the original raised 0x%08lx at eip 0x%08x (address 0x%08x)\n", (unsigned long)oc, oe, oa);
            bad = 1;
        } else if (!ok2) {
            rep("  the original, run on from the core's 0x%08x, raised 0x%08lx at eip 0x%08x (address 0x%08x)\n", b.eip,
                (unsigned long)g_exc_code, g_exc_eip, g_exc_addr);
            bad = 1;
        } else {
            ++st->compared;
            st->at_ret += b.done != 0u;
            st->at_top += !b.done && (b.eip == NATIVE_RBIND_TOP || b.eip == NATIVE_CBIND_TOP);
            st->at_other += !b.done && b.eip != NATIVE_RBIND_TOP && b.eip != NATIVE_CBIND_TOP;
            st->units += b.units;
            bad |= rec_cmp("memory", 1, S - REC_MARGIN, so.r[4], 0);
            for (i = 0u; i < 8u; ++i) {
                static const char *const names[8] = {"EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI"};
                bad |= cmp_u32(names[i], so.r[i], sn.r[i]);
            }
            bad |= cmp_u32("EFLAGS & 0x8d5", so.fl & FLAGS_MASK, sn.fl & FLAGS_MASK);
            for (i = 0u; i < 8u; ++i) {
                bad |= cmp_xmm((int)i, so.xmm[i], sn.xmm[i]);
            }
            bad |= cmp_fp(&so, &sn);
        }
    }
    if (bad) {
        ++st->mismatches;
        rep("  core: %s at 0x%08x; registers in", nat > 0 ? (b.done ? "ran to the ret" : "handed back") : nat == 0 ? "declined" : "raised",
            b.eip);
        for (i = 0u; i < 8u; ++i) rep(" %08x", r[i]);
        rep("\n");
        rep_print(head);
    } else {
        rep_clear();
    }
}

/* Where a case puts nothing the case block holds 0 or a pointer into the block (0x40 bytes of room after it): a dword
 * that a case's own writes turn into a pointer (0x11464310's kind 19 writes an r over a later binding's p, whose +8 is
 * then read as an r) points at mapped bytes, as the core needs here, with no page table to hand such a case back. The
 * values the functions append are below 0x10000: one written over the return address makes the `ret` fault in both runs. */
static uint32_t binds_fill(void) {
    return rn(4) == 0u ? 0u : g_treg + 0x40u + 4u * rn((TREG_SIZE - 0x100u) / 4u);
}

static void binds_case_start(void) {
    uint32_t i;
    for (i = 0u; i < TREG_SIZE; i += 4u) native_wr32(g_treg + i, binds_fill());
    for (i = g_trun[1].lo; i < g_trun[1].hi; i += 4u) native_wr32(i, rnd());
    g_thp = g_treg + 0x40u;
    fp_case_setup(0x027fu, rn(4));
    g_fx_mode = 0u;
    g_nruns = 2u;
    g_runs = g_trun;
}

/* 0x11464310's cases, as test_native64.c's make_rbind draws them, every pointer mapped. Kinds (rn(20)): 0-9 ordinary;
 * 10 a binding with p = 0; 11 more bindings than 0x80; 12 none; 13 arg1, arg2 or this's count over the frame
 * [E-0x14, E+0x10) (declined); 14 a p+8 or a slot of arg3 over the frame (handed back), or an r inside the frame (its +4
 * read for the jump only); 15 the list's data so that an append lands in the frame; 16 arg1 = arg2; 17 the list over
 * arg3's slots; 18 the tail's slots running into the frame; 19 a slot of arg3 over a binding's +8 (its r, half of them,
 * at the case block's end, so that the q the slot's write makes it faults at +0x3c: the block's next 64 KiB are
 * reserved, never committed) or an r+0x30. (arg1 over a slot or under the list, whose writes make the count a pointer,
 * is test_native64.c's.) */
static void rbind_case(int it, binds_stats *st) {
    uint32_t kind = rn(20), E, lo, self, count, arr, list, a1, a2, a3, nslots, i, prefix, stop, tail_end, r[8], fl;
    uint32_t rs[0x80u + 24u], ps[0x80u + 24u];
    char head[320];
    ++st->cases;
    ++st->kinds[kind];
    binds_case_start();
    E = g_stack_top - 0x10u - 4u * rn(48);
    lo = E - NATIVE_RBIND_BELOW;
    count = kind == 12u ? 0u : kind == 11u ? 0x81u + rn(20) : rn(20);
    self = t_take(0x60u, 4u);
    arr = t_take(12u * count + 16u, 4u);
    nslots = (count > 0x80u ? count : 0x80u) + 4u;
    a3 = t_take(4u * nslots, 4u);
    list = t_take(4u * (count + 0x80u) + 16u, 4u);
    a1 = t_take(4u, 4u);
    a2 = t_take(4u, 4u);
    prefix = rn(3) == 0u ? count : rn(count + 1u);
    stop = kind == 10u && count != 0u ? rn(count) : count;
    for (i = 0u; i < count; ++i) {
        uint32_t e = arr + 12u * i, p = 0u, rr = 0u, q = 0u;
        if (i != stop) {
            p = t_take(0x10u, 4u);
            rr = rn(6) != 0u ? t_take(0x40u, 4u) : 0u;
            if (rr != 0u) {
                native_wr32(rr + 4u, rn(8) == 0u ? rnd() : rn(0x40));
                native_wr32(rr + 0x30u, rn(0x10000));
            }
            q = rn(3) == 0u ? 0u : t_take(0x40u, 4u);
            if (q != 0u) NATIVE_GP(q + 0x3cu)[0] = (uint8_t)rn(2);
            native_wr32(p + 8u, rr);
        }
        native_wr32(e, p);
        native_wr32(e + 8u, q);
        rs[i] = rr;
        ps[i] = p;
    }
    tail_end = count + (rn(4) == 0u ? 0x80u : rn(12));
    for (i = 0u; i < nslots; ++i) {
        uint32_t v;
        if (i < count) {
            v = i < prefix ? rs[i] : rn(3) == 0u ? 0u : rn(2) ? rs[i] : rnd();
            if (i >= prefix && v == rs[i] && rn(2)) v = rs[i] + 0x40u;
        } else {
            v = i < tail_end ? rnd() | 1u : 0u;
        }
        native_wr32(a3 + 4u * i, v);
    }
    native_wr32(self + 0x38u, count);
    native_wr32(self + 0x3cu, arr);
    native_wr32(self + 0x54u, list);
    switch (kind) {
    case 13:
        if (rn(3) == 0u) a1 = lo + 4u * rn(9);
        else if (rn(2)) a2 = lo + rn(0x22);
        else self = lo + rn(0x20) - 0x38u;
        break;
    case 14:
        if (count != 0u && ps[i = rn(count)] != 0u) {
            if (rn(2)) native_wr32(arr + 12u * i, lo - 8u + 4u * rn(8)); /* p+8 in the frame */
            else native_wr32(ps[i] + 8u, lo - 4u + 4u * rn(4));        /* r inside the frame */
        } else {
            a3 = lo - 4u * rn(count + 1u);
        }
        break;
    case 15:
        list = lo - 4u * rn(6);
        native_wr32(self + 0x54u, list);
        break;
    case 16:
        a2 = a1;
        break;
    case 17:
        list = a3 + 4u * rn(8);
        native_wr32(self + 0x54u, list);
        break;
    case 18: {
        const uint32_t k = count + 1u + rn(6);
        for (i = 0u; i < k; ++i) native_wr32(lo - 4u * k + 4u * i, i < count ? native_rd32(a3 + 4u * i) : rnd() | 1u);
        a3 = lo - 4u * k;
        break;
    }
    case 19:
        if (count != 0u) {
            i = rn(count);
            if (rs[i] != 0u && rn(2)) {
                a3 = rs[i] + 0x30u - 4u * i;
            } else {
                a3 = arr + 12u * i + 8u - 4u * i;
                if (ps[i] != 0u && rn(2)) { /* r at the block's end: the q the slot's write makes it, +0x3c, faults */
                    const uint32_t rr = g_treg + TREG_SIZE - 0x34u;
                    native_wr32(rr + 4u, rn(0x40));
                    native_wr32(rr + 0x30u, rn(0x10000));
                    native_wr32(ps[i] + 8u, rr);
                }
            }
        }
        break;
    default:
        break;
    }
    for (i = 0u; i < 8u; ++i) r[i] = rnd();
    r[1] = self;
    r[4] = E;
    native_wr32(E + 0x10u + 4u * rn(8), 0u); /* a tail walk that reaches the stack ends here, inside the compared run */
    native_wr32(E, (uint32_t)(uintptr_t)&seg_stop);
    native_wr32(E + 4u, a1);
    native_wr32(E + 8u, a2);
    native_wr32(E + 0xcu, a3);
    fl = rnd() & FLAGS_MASK;
    runs_copy(0);
    if (it % 64 == 0) {
        ++st->stepped;
        binds_step(NATIVE_RBIND_ENTRY, r, fl);
        runs_copy(2);
    }
    sprintf(head, "0x11464310 case %d: kind %u, %u bindings (p = 0 at %u), prefix %u, tail to %u; this %08x arg1 %08x arg2 %08x "
                  "arg3 %08x list %08x, E %08x", it, kind, count, stop, prefix, tail_end, self, a1, a2, a3, list, E);
    binds_compare(NATIVE_RBIND_ENTRY, r, fl, head, st);
    g_runs = NULL;
    g_nruns = 0u;
}

/* 0x11464040's cases, as test_native64.c's make_cbind draws them, every pointer mapped: from the entry, or (a third) from
 * the resume point 0x11464133 with the frame as the original leaves it there. Kinds (rn(20)): 0-9 ordinary; 10 a key of
 * 0; 11 every buffer bound before and up to date (to the ret); 12 no slots; 13 arg2, arg3 or this's count over the frame
 * [E-0x20, E+0x18) (declined); 14 the list's data so that an append lands in the frame; 15 arg2 = arg3; 16 the list
 * over arg5; 17 a buffer's +0x14 object over its own +0x24; 18 arg5's slot (the first, or one of the first four) over a
 * buffer's +0x24, every object with a buffer, and half the time b in that slot (b+0x24's write then changes it); 19
 * every buffer to update. (arg5's slot over arg2, whose write makes the count a pointer, and arg5's slots over this or a
 * buffer's +0x14, where its writes make an index or a 0 pointer, are test_native64.c's: here the core has no page table
 * to hand them back.) */
static void cbind_case(int it, binds_stats *st) {
    uint32_t kind = rn(20), E, lo, self, count, arr, list, a2, a3, a4, a5, nobj, nb, i, stop, prefix, r[8], fl, eip;
    uint32_t bufs[8], objs[8], slot_cb[24];
    const int resume = rn(3) == 0u;
    char head[320];
    ++st->cases;
    ++st->kinds[kind];
    binds_case_start();
    E = g_stack_top - 0x18u - 4u * rn(40);
    lo = E - NATIVE_CBIND_BELOW;
    count = kind == 12u ? 0u : 1u + rn(20);
    self = t_take(0x20u, 4u);
    nb = 1u + rn(8);
    for (i = 0u; i < nb; ++i) {
        const uint32_t b = t_take(0x40u, 4u), vt = t_take(0x20u, 4u), t = t_take(0x20u, 4u);
        native_wr32(b, vt);
        native_wr32(b + 0x14u, kind == 17u && rn(2) ? b + 0x14u : t);
        NATIVE_GP(t + 0x10u)[0] = (uint8_t)(kind == 11u ? 1u : kind == 19u ? 0u : rn(3) != 0u);
        native_wr32(b + 0x1cu, rn(0x10000));
        native_wr32(b + 0x24u, rn(4));
        native_wr32(b + 0x2cu, rn(0x100));
        bufs[i] = b;
    }
    nobj = 1u + rn(8);
    a4 = t_take(4u * nobj, 4u);
    for (i = 0u; i < nobj; ++i) {
        const uint32_t o = t_take(0x30u, 4u), b = rn(5) == 0u && kind != 11u && kind != 18u ? 0u : bufs[rn(nb)];
        native_wr32(o + 0x20u, b);
        native_wr32(o + 0x24u, b != 0u && (kind == 11u || rn(3) != 0u) ? native_rd32(b + 0x24u) : rn(4));
        native_wr32(a4 + 4u * i, o);
        objs[i] = o;
    }
    arr = t_take(8u * count + 8u, 4u);
    stop = kind == 10u ? rn(count) : count;
    for (i = 0u; i < count; ++i) {
        const uint32_t idx = rn(nobj);
        native_wr32(arr + 8u * i, i == stop ? 0u : 1u + rn(0xffff));
        native_wr32(arr + 8u * i + 4u, idx);
        slot_cb[i] = native_rd32(objs[idx] + 0x20u);
    }
    a5 = t_take(8u * count + 48u, 4u); /* room for kind 16's list: its appends stay off arg2 (an append there makes the
                                         * count a value below 0x10000, and the next append unmapped) */
    prefix = kind == 11u ? count : rn(2) ? rn(count + 1u) : count;
    for (i = 0u; i < count + 4u; ++i) {
        native_wr32(a5 + 4u * i, i < count && i < prefix ? slot_cb[i] : rn(3) == 0u ? 0u : rn(2) ? bufs[rn(nb)] : rnd());
    }
    a2 = t_take(4u, 4u);
    a3 = t_take(4u, 4u);
    native_wr32(a2, rn(4));
    list = t_take(4u * count + 32u, 4u);
    native_wr32(self + 4u, count);
    native_wr32(self + 8u, arr);
    native_wr32(self + 0x14u, list);
    NATIVE_GP(NATIVE_CBIND_FORCE)[0] = (uint8_t)(kind == 11u ? 0u : rn(4) == 0u);
    switch (kind) {
    case 13:
        if (rn(3) == 0u) a2 = lo + 4u * rn(14);
        else if (rn(2)) a3 = lo + rn(0x36);
        else self = lo + 4u * rn(8);
        break;
    case 14:
        list = lo - 4u * rn(6) - (resume ? 4u * native_rd32(a2) : 0u);
        native_wr32(self + 0x14u, list);
        break;
    case 15:
        a3 = a2;
        break;
    case 16:
        list = a5 + 4u * rn(4);
        native_wr32(self + 0x14u, list);
        break;
    case 18:
        if (count != 0u && slot_cb[i = rn(2) ? 0u : rn(count < 4u ? count : 4u)] != 0u) {
            a5 = slot_cb[i] + 0x24u - 4u * i;
            if (rn(2)) native_wr32(slot_cb[i] + 0x24u, slot_cb[i]); /* arg5's slot holds b: b+0x24's write changes it */
        }
        break;
    default:
        break;
    }
    for (i = 0u; i < 8u; ++i) r[i] = rnd();
    r[1] = self;
    r[4] = E;
    eip = NATIVE_CBIND_ENTRY;
    native_wr32(E, (uint32_t)(uintptr_t)&seg_stop);
    native_wr32(E + 4u, rnd());
    native_wr32(E + 8u, a2);
    native_wr32(E + 0xcu, a3);
    native_wr32(E + 0x10u, a4);
    native_wr32(E + 0x14u, a5);
    if (resume) { /* the state at 0x11464133 */
        const uint32_t at = count != 0u && rn(6) != 0u ? rn(count) : count + rn(2);
        eip = NATIVE_CBIND_RESUME;
        r[4] = lo;
        native_wr32(E - 4u, self);
        native_wr32(E - 0xcu, self + 0xcu);
        NATIVE_GP(E - 0xdu)[0] = (uint8_t)rn(2);
        r[5] = at;
        r[6] = at < count && slot_cb[at] != 0u && rn(4) != 0u ? slot_cb[at] : bufs[rn(nb)];
    }
    fl = rnd() & FLAGS_MASK;
    runs_copy(0);
    if (it % 64 == 0 || (resume && it % 64 == 1)) {
        ++st->stepped;
        binds_step(eip, r, fl);
        runs_copy(2);
    }
    sprintf(head, "0x11464040 case %d: kind %u, %s, %u slots (key 0 at %u), prefix %u, %u buffers, %u objects, force %u; this "
                  "%08x arg2 %08x arg3 %08x arg4 %08x arg5 %08x list %08x, E %08x", it, kind, resume ? "resume" : "entry", count,
            stop, prefix, nb, nobj, NATIVE_GP(NATIVE_CBIND_FORCE)[0], self, a2, a3, a4, a5, list, E);
    binds_compare(eip, r, fl, head, st);
    g_runs = NULL;
    g_nruns = 0u;
}

/* A recorded call at 0x11464310's entry or 0x11464040's entry or resume point: run_cases has mapped its blocks, written
 * its bytes and moved its pointers. */
static void rec_binds(const native_case_head *h, const char *head, binds_stats *st) {
    uint32_t r[8], i, fl = 0u, E = h->entry == NATIVE_CBIND_RESUME ? g_esp0 + NATIVE_CBIND_BELOW : g_esp0;
    static const uint32_t bits[6] = {0x1u, 0x4u, 0x10u, 0x40u, 0x80u, 0x800u}; /* CF PF AF ZF SF OF */
    for (i = 0u; i < 8u; ++i) r[i] = g_in[i];
    r[4] = g_esp0;
    for (i = 0u; i < 6u; ++i) fl |= h->flags[i] ? bits[i] : 0u;
    native_wr32(E, (uint32_t)(uintptr_t)&seg_stop); /* the return address */
    runs_copy(0);
    binds_compare(h->entry, r, fl, head, st);
}

/* ==== 0x11456d10: an axis-aligned box classified against six planes (frustum_aabb.h) ============================
 * thiscall, ECX the six planes, the box the one stack argument; a leaf. The original runs from its entry to `ret 4`
 * (ESP esp0 + 8), the core from the same state. Compared: every byte of the case arena and of the stack above the
 * final ESP, EAX..EDI, ESP, CF PF AF ZF SF OF (of `add esp, 0x10`), XMM0-7 (the core's where it names them, else the
 * entry's), MXCSR and the x87 state. The core writes no guest byte, so the stack and the arena are also checked
 * unchanged by it in every case. A case it declines must have its box or planes over the frame [esp0 - 0x18, esp0 + 8)
 * or an MXCSR other than 0x1f80 (sticky flags aside); a case it runs must have neither. The image's pages of the three
 * constants (TABLE_PAGE: 0x1173e2c0 and 0x1173e2c4; FRUSTUM_SIGN_PAGE: 0x117453c0) are mapped with its bytes. Kinds:
 * random boxes and planes, three in four of the planes near the box (so that pass 2 runs); odd floats in them (NaNs of
 * either sign and other payloads, infinities, denormals, zeros); NaNs of random payloads in half the planes' values and
 * in a box corner (which of two NaNs an operation keeps); signed zeros and denormals in boxes that straddle 0 and in
 * planes of halves, the last plane all zeros in half of them (the sign of a zero sum); a box whose low corner is above
 * its high one on some axes, or of no extent; planes and boxes of halves from -4 to 4 and -0.0 (sums that meet the
 * comparisons' bounds exactly); the box or the planes over the frame and an MXCSR the core declines (declined); the box
 * or the planes in the unmapped first 64 KiB (both fault). */
#define AABB_LO NATIVE_AABB_ENTRY
#define AABB_HI 0x11456f18u /* one past `ret 4` at 0x11456f15 */
#define AABB_NINSN 141u     /* instructions in 0x11456d10..0x11456f15 (linear disassembly) */
enum { ABK_NORMAL, ABK_ODD, ABK_NANS, ABK_ZEROS, ABK_FLIPPED, ABK_HALVES, ABK_BOX_FRAME, ABK_PLANES_FRAME, ABK_MXCSR, ABK_FAULT, ABK_N };
static uint8_t g_cov_aabb[AABB_HI - AABB_LO];

typedef struct aabb_stats {
    int cases, mismatches, compared, declined, raised, stepped, kinds[ABK_N], exits[4];
    int own, moved, unmapped, image_differs; /* recorded calls */
    unsigned long long planes;
} aabb_stats;

static uint32_t ak_odd(void) {
    static const uint32_t k[] = {0x7fc00000u, 0xffc00001u, 0x7fa00000u, 0xffa00003u, 0x7f800000u, 0xff800000u, 0x00000001u,
                                 0x80000001u, 0x007fffffu, 0x80000000u, 0x00000000u, 0x7f7fffffu, 0xff7fffffu};
    return rn(4) == 0u ? nan_bits() : k[rn(sizeof k / sizeof k[0])];
}

static uint32_t ak_half(void) { /* -4..4 in halves, or -0.0 */
    return rn(8) == 0u ? 0x80000000u : bitsf((float)((int)rn(17) - 8) * 0.5f);
}

static __declspec(noinline) int run_native_aabb(uint32_t self, uint32_t esp0, native_aabb_out *o) {
    int r = -1;
    __try {
        fp_setup();
        r = native_aabb_run(NULL, self, esp0, o);
        fp_capture();
    } __except (orig_filter(GetExceptionInformation())) {
        r = -1;
        fp_reset();
    }
    return r;
}

/* The rules both kinds of case share. box: [esp0 + 4] before the runs; mx: the MXCSR at entry; ok: the original
 * returned; nat: run_native_aabb's result; xmm_in: XMM0-7 at entry. */
static int aabb_judge(int ok, int nat, uint32_t self, uint32_t box, uint32_t esp0, uint32_t mx, const cpu_state *so,
                      const cpu_state *sn, const native_aabb_out *o, const uint8_t *xmm_in, aabb_stats *st) {
    const uint32_t lo = esp0 - NATIVE_AABB_BELOW;
    int bad = 0, i, must = (mx & ~0x3fu) != 0x1f80u || ovl(box, NATIVE_AABB_BOX, lo, NATIVE_AABB_FRAME) ||
                          ovl(self, NATIVE_AABB_PLANES, lo, NATIVE_AABB_FRAME) ||
                          (uint64_t)box + NATIVE_AABB_BOX > 0x100000000ull || (uint64_t)self + NATIVE_AABB_PLANES > 0x100000000ull;
    if (nat < 0) {
        if (ok) {
            rep("  the core raised 0x%08lx at eip 0x%08x (address 0x%08x); the original returned\n",
                (unsigned long)g_exc_code, g_exc_eip, g_exc_addr);
            bad = 1;
        } else {
            ++st->raised;
        }
    } else if (nat == 0) {
        ++st->declined;
        if (!must) {
            rep("  the core declined, but neither the box nor the planes lie over the frame and the MXCSR is 0x%04x\n", mx);
            bad = 1;
        }
    } else {
        ++st->compared;
        ++st->exits[o->exit & 3u];
        st->planes += o->planes;
        if (must) {
            rep("  the core ran a case it must decline (MXCSR 0x%04x, or the box or the planes over the frame)\n", mx);
            bad = 1;
        }
        if (!ok) {
            rep("  the original raised 0x%08lx at eip 0x%08x (address 0x%08x); the core returned\n", (unsigned long)g_exc_code,
                g_exc_eip, g_exc_addr);
            bad = 1;
        } else {
            bad |= cmp_u32("EAX", so->r[0], o->eax);
            bad |= cmp_u32("ECX", so->r[1], o->ecx);
            bad |= cmp_u32("EDX", so->r[2], o->edx);
            bad |= cmp_u32("EBX", so->r[3], g_in[3]);
            bad |= cmp_u32("ESP", so->r[4], esp0 + 8u);
            bad |= cmp_u32("EBP", so->r[5], g_in[5]);
            bad |= cmp_u32("ESI", so->r[6], g_in[6]);
            bad |= cmp_u32("EDI", so->r[7], g_in[7]);
            bad |= cmp_u32("EFLAGS & 0x8d5", so->fl & FLAGS_MASK, add_flags(esp0 - 0x10u, 0x10u));
            for (i = 0; i < 8; ++i) {
                bad |= cmp_xmm(i, so->xmm[i], (o->xmm_set >> i) & 1u ? o->xmm[i] : xmm_in + 16 * i);
            }
            bad |= cmp_fp(so, sn);
        }
    }
    return bad;
}

static void aabb_case(int it, aabb_stats *st) {
    static const uint32_t csrs[] = {0x9f80u, 0x1fc0u, 0x1f00u, 0x1d80u, 0x3f80u, 0x5f80u, 0x7f80u};
    cpu_state so, sn;
    native_aabb_out o;
    static const uint32_t z_low[4] = {0x80000000u, 0x00000000u, 0x80000001u, 0x807fffffu};
    static const uint32_t z_high[4] = {0x00000000u, 0x80000000u, 0x00000001u, 0x007fffffu};
    uint32_t r = rn(1000), kind, esp0 = g_stack_top - 4u * rn(4), lo = esp0 - NATIVE_AABB_BELOW, self, box, i, j, zero5;
    float c[3], e[3], rad;
    int ok, nat, bad = 0, stk_orig, stk_nat;
    DWORD exc_code;
    uint32_t exc_eip, exc_addr;
    char head[512];

    kind = r < 500u ? ABK_NORMAL : r < 600u ? ABK_ODD : r < 650u ? ABK_NANS : r < 720u ? ABK_ZEROS : r < 770u ? ABK_FLIPPED
         : r < 860u ? ABK_HALVES : r < 900u ? ABK_BOX_FRAME : r < 940u ? ABK_PLANES_FRAME : r < 980u ? ABK_MXCSR : ABK_FAULT;
    ++st->kinds[kind];
    ++st->cases;
    ar_reset();
    self = ar_take(NATIVE_AABB_PLANES);
    box = ar_take(NATIVE_AABB_BOX);
    for (i = 0u; i < 3u; ++i) {
        c[i] = -6.0f + 12.0f * frand();
        e[i] = 3.0f * frand();
    }
    rad = 0.7f * (e[0] + e[1] + e[2]);
    zero5 = rn(2); /* ABK_ZEROS: the last plane all signed zeros */
    for (j = 0u; j < 6u; ++j) { /* plane {a, b, c, d}; three in four with d putting the box's centre within about the
                                   sphere's radius of it, so that pass 1 finds it crossed and pass 2 runs */
        const uint32_t q = self + 0x10u * j;
        const float a = -1.0f + 2.0f * frand(), b = -1.0f + 2.0f * frand(), cc = -1.0f + 2.0f * frand();
        const float d = rn(4) != 0u ? -(a * c[0] + b * c[1] + cc * c[2]) + rad * (2.4f * frand() - 1.2f) : -8.0f + 16.0f * frand();
        const float v[4] = {a, b, cc, d};
        for (i = 0u; i < 4u; ++i) {
            native_wr32(q + 4u * i, kind == ABK_HALVES ? ak_half()
                                    : kind == ABK_ODD && rn(6) == 0u ? ak_odd()
                                    : kind == ABK_NANS && rn(2) ? nan_bits()
                                    : kind == ABK_ZEROS ? ((j == 5u && zero5) || rn(3) == 0u ? rn(2) << 31 : ak_half())
                                    : bitsf(v[i]));
        }
    }
    for (i = 0u; i < 3u; ++i) {
        native_wr32(box + 4u * i, kind == ABK_HALVES ? ak_half()
                                  : kind == ABK_ZEROS ? (rn(2) ? bitsf(-0.5f * (float)(1u + rn(4))) : z_low[rn(4)])
                                  : bitsf(c[i] - e[i]));
        native_wr32(box + 0xcu + 4u * i, kind == ABK_HALVES ? ak_half()
                                         : kind == ABK_ZEROS ? (rn(2) ? bitsf(0.5f * (float)(1u + rn(4))) : z_high[rn(4)])
                                         : bitsf(c[i] + e[i]));
        if (kind == ABK_ODD && rn(4) == 0u) native_wr32(box + 4u * i + 0xcu * rn(2), ak_odd());
        if (kind == ABK_NANS && rn(4) == 0u) native_wr32(box + 4u * i + 0xcu * rn(2), nan_bits());
        if (kind == ABK_FLIPPED && rn(2)) { /* the high corner's value as the low one: swapped, or both the same */
            const uint32_t t = native_rd32(box + 4u * i);
            native_wr32(box + 4u * i, native_rd32(box + 0xcu + 4u * i));
            if (rn(3) != 0u) native_wr32(box + 0xcu + 4u * i, t);
        }
    }
    if (kind == ABK_BOX_FRAME) box = lo - 0x14u + 4u * rn(13);
    if (kind == ABK_PLANES_FRAME) self = lo - 0x5cu + 4u * rn(22); /* inside the stack pattern [esp0 - 0x100, esp0 + 0x40) */
    if (kind == ABK_FAULT) {
        if (rn(2)) box = rn(0x1000) & ~3u; else self = rn(0x1000) & ~3u;
    }
    fp_case_setup(k_fcw[rn(5)], pick_depth());
    if (kind == ABK_MXCSR) g_mx_in = csrs[rn(sizeof csrs / sizeof csrs[0])] | rn(64);
    g_in[0] = rnd();
    g_in[1] = self;
    g_in[2] = rnd();
    g_in[3] = rnd();
    g_in[4] = 0u;
    g_in[5] = rnd();
    g_in[6] = rnd();
    g_in[7] = rnd();
    g_target = AABB_LO;
    g_esp0 = esp0;
    stack_pattern();
    stack_prep(esp0, &box, 1u);
    memcpy(g_stk_ready, NATIVE_GP(esp0 - STK_LO), sizeof g_stk_ready);
    memcpy(g_snap, g_arena, g_ar_used);
    sprintf(head, "0x11456d10 iteration %d (kind %u): mxcsr=%04x planes@0x%08x box@0x%08x esp0=0x%08x", it, kind, g_mx_in,
            self, box, esp0);

    ok = run_orig();
    save_state(&so);
    exc_code = g_exc_code;
    exc_eip = g_exc_eip;
    exc_addr = g_exc_addr;
    stk_orig = stack_above_same(esp0, esp0 + 8u);
    memcpy(g_res, g_arena, g_ar_used);

    memcpy(g_arena, g_snap, g_ar_used);
    stack_prep(esp0, &box, 1u);
    memset(&o, 0, sizeof o);
    nat = run_native_aabb(self, esp0, &o);
    save_state(&sn);
    stk_nat = memcmp(NATIVE_GP(esp0 - STK_LO), g_stk_ready, sizeof g_stk_ready) == 0;
    if (!stk_nat) {
        rep("  the core changed the stack\n");
        bad = 1;
    }
    bad |= cmp_bytes("case memory (the core writes none)", g_ar, g_snap, g_arena, g_ar_used);
    if (nat == 1 && ok) {
        bad |= cmp_bytes("case memory", g_ar, g_res, g_arena, g_ar_used);
        if (!stk_orig) {
            rep("  the original changed the stack above the final ESP\n");
            bad = 1;
        }
    }
    if (!ok && nat >= 0) { /* the report names the original's exception */
        g_exc_code = exc_code;
        g_exc_eip = exc_eip;
        g_exc_addr = exc_addr;
    }
    bad |= aabb_judge(ok, nat, self, box, esp0, g_mx_in, &so, &sn, &o, g_xmm_in, st);
    if (bad) {
        ++st->mismatches;
        rep_print(head);
    } else {
        rep_clear();
    }
    if ((it & 15) == 0 && ok) { /* coverage sample, stepped, not compared */
        memcpy(g_arena, g_snap, g_ar_used);
        stack_prep(esp0, &box, 1u);
        run_orig_stepped(AABB_LO, AABB_HI, g_cov_aabb);
        ++st->stepped;
    }
    memcpy(g_arena, g_snap, g_ar_used);
}

/* A recorded call of 0x11456d10 (run_cases has mapped it and set g_in, g_esp0 and the FP state). */
static void rec_aabb(const native_case_head *h, const char *head, aabb_stats *st) {
    cpu_state so, sn;
    native_aabb_out o;
    uint32_t esp0 = g_esp0, self = g_in[1], box = native_rd32(esp0 + 4u), dead = esp0 - REC_MARGIN;
    int ok, nat, bad = 0;
    DWORD exc_code;
    uint32_t exc_eip, exc_addr;
    ok = run_orig();
    save_state(&so);
    exc_code = g_exc_code;
    exc_eip = g_exc_eip;
    exc_addr = g_exc_addr;
    runs_copy(1);
    runs_copy(2);
    memset(&o, 0, sizeof o);
    nat = run_native_aabb(self, esp0, &o);
    save_state(&sn);
    bad |= rec_cmp("memory the core wrote (it writes none)", 0, 0u, 0u, 0);
    if (nat == 1 && ok) {
        bad |= rec_cmp("memory", 1, dead, esp0 + 8u, 0);
    }
    if (!ok && nat >= 0) {
        g_exc_code = exc_code;
        g_exc_eip = exc_eip;
        g_exc_addr = exc_addr;
    }
    bad |= aabb_judge(ok, nat, self, box, esp0, h->mxcsr, &so, &sn, &o, (const uint8_t *)h->xmm, st);
    if (bad) {
        ++st->mismatches;
        rep_print(head);
    } else {
        rep_clear();
    }
}

/* ==== 0x112da500: a segment from the entry or a return to the next call or the ret (vfs_refresh.h) =================
 * As 0x10340da0 below: seg_stop ends the original's run at each callee that ends a segment of the core. The two leaves the
 * core runs itself, 0x1011fe30 and 0x101206e0, are not among them: both sides run them, the original its own bytes (loaded
 * for 0x112c1130, VFS_COPY_LO and VFS_KEY_EQ_LO). */
#define VFS_N_CALLEES 24u
static const uint32_t vfs_callees[VFS_N_CALLEES] = {
    0x112d2910u, 0x112c01f0u, 0x100fcc80u, 0x100fcc50u, 0x112e3c60u, 0x112b5450u, 0x112c1130u, 0x101028f0u,
    0x10101a40u, 0x100f3040u, 0x112dc030u, 0x112ddd70u, 0x100ff8c0u, 0x112d7dc0u, 0x100f1bb0u, 0x1011fdd0u,
    0x100f1aa0u, 0x112d7f50u, 0x100f1cc0u, 0x112ac2d0u, 0x11683a32u, 0x112a7550u, 0x116838eau, 0x116839e8u,
};
static uint8_t g_vfs_callee_orig[VFS_N_CALLEES][6];
static const uint32_t vfs_direct_targets[53] = { /* 0: a virtual call (27, 29, 31) or a leaf, where no segment ends */
    0x112d2910u, 0x112d2910u, 0x112c01f0u, 0x100fcc80u, 0u,          0x100fcc50u, 0x112e3c60u,
    0x112b5450u, 0x112c01f0u, 0u,          0x112c1130u, 0x112e3c60u, 0u,          0x101028f0u,
    0x10101a40u, 0x100f3040u, 0u,          0u,          0u,          0u,          0u,
    0u,          0u,          0u,          0x112dc030u, 0x112ddd70u, 0x100ff8c0u, 0u,
    0x112d7dc0u, 0u,          0x100f1bb0u, 0u,          0x1011fdd0u, 0u,          0u,
    0x100f1aa0u, 0u,          0x112d7f50u, 0x100f1cc0u, 0x100f1cc0u, 0x112ac2d0u, 0u,
    0x11683a32u, 0x112a7550u, 0x116838eau, 0x116839e8u, 0x11683a32u, 0x100fcc80u, 0x116838eau,
    0x116839e8u, 0x11683a32u, 0x116838eau, 0x116839e8u,
};

#define VFS_LO NATIVE_VFS_ENTRY
#define VFS_HI 0x112da9ecu
#define VFS_BSS_VEC 0x119e1000u
#define VFS_BSS_TLS 0x12125000u
#define VFS_BSS_LO 0x12031000u
#define VFS_BSS_HI 0x12033000u
#define VFS_STK 0x140u
#define VFS_STK_HI 0xc0u

typedef struct vfs_stats {
    int cases, mismatches, compared, declined, raised, from[54], ends[4], calls[53];
    int own, moved, unmapped, image_differs;
    int probes[5];    /* the probes from 0x112da672, by vfs_probe */
    uint32_t longest; /* the most slots one of them passed over */
} vfs_stats;

/* How a probe that starts at 0x112da672 ends: 0 at the key, 1 at the empty key, 2 and 3 at them after the wrap to slot 0, 4
 * at neither (a full table), by the slots as they are before the run. *passed: the slots before that one. For the counts only. */
static int vfs_probe(uint32_t tbl, uint32_t key, uint32_t hash, uint32_t *passed) {
    const uint32_t slots = native_rd32(tbl), n = native_rd32(tbl + 4u), empty = native_rd32(tbl + 8u);
    for (*passed = 0u; *passed < n; ++*passed) {
        const uint32_t i = (uint32_t)(((uint64_t)(hash % n) + *passed) % n), v = native_rd32(slots + 8u * i);
        if (v == key || v == empty) return (v == key ? 0 : 1) + (i < hash % n ? 2 : 0);
    }
    return 4;
}

static int vfs_start_index(uint32_t eip) {
    uint32_t k;
    if (eip == NATIVE_VFS_ENTRY) return 0;
    for (k = 0u; k < NATIVE_VFS_N_SITES; ++k) {
        if (native_vfs_resume[k] == eip) return (int)k + 1;
    }
    return -1;
}

static uint32_t vfs_shl_flags(uint32_t a, uint32_t n) {
    uint32_t r = a << (n & 31u);
    uint32_t cf = (a >> (32u - (n & 31u))) & 1u;
    uint32_t of = ((a >> 31) ^ (a >> 30)) & 1u;
    return cf | parity_flag(r) | (r == 0u ? 0x40u : 0u) | ((r >> 24) & 0x80u) | (of << 11);
}

static uint32_t vfs_inc_flags(uint32_t a, uint32_t fl_in) {
    uint32_t r = a + 1u;
    return (fl_in & 1u) | parity_flag(r) | ((r & 15u) == 0u ? 0x10u : 0u) | (r == 0u ? 0x40u : 0u) |
           ((r >> 24) & 0x80u) | (r == 0x80000000u ? 0x800u : 0u);
}

static uint32_t sub_flags_n(uint32_t a, uint32_t b, uint32_t bits);

static uint32_t vfs_eflags(const native_vfs_out *o, uint32_t fl_in) {
    switch (o->fl_kind) {
    case NATIVE_VFS_FL_KEEP: return fl_in & FLAGS_MASK;
    case NATIVE_VFS_FL_LOGIC8: return parity_flag(o->fl_a) | ((o->fl_a & 0xffu) == 0u ? 0x40u : 0u) | (o->fl_a & 0x80u);
    case NATIVE_VFS_FL_LOGIC32: return logic_flags(o->fl_a);
    case NATIVE_VFS_FL_SUB8: return sub_flags_n(o->fl_a, o->fl_b, 8u);
    case NATIVE_VFS_FL_SUB32: return sub_flags(o->fl_a, o->fl_b);
    case NATIVE_VFS_FL_ADD32: return add_flags(o->fl_a, o->fl_b);
    case NATIVE_VFS_FL_SHL32: return vfs_shl_flags(o->fl_a, o->fl_b);
    default: return vfs_inc_flags(o->fl_a, fl_in);
    }
}

static void vfs_stubs(int seg) {
    uint32_t vi;
    put_stub(ALLOC_ENTRY, seg ? (uint32_t)(uintptr_t)&seg_stop : (uint32_t)(uintptr_t)&h_alloc);
    put_stub(FREE_ENTRY, seg ? (uint32_t)(uintptr_t)&seg_stop : (uint32_t)(uintptr_t)&h_free);
    for (vi = 0u; vi < VFS_N_CALLEES; ++vi) {
        if (vfs_callees[vi] != ALLOC_ENTRY && vfs_callees[vi] != FREE_ENTRY) {
            if (seg) put_stub(vfs_callees[vi], (uint32_t)(uintptr_t)&seg_stop);
            else memcpy(NATIVE_GP(vfs_callees[vi]), g_vfs_callee_orig[vi], 6u);
        }
    }
    FlushInstructionCache(GetCurrentProcess(), NULL, 0u);
}

static uint8_t g_vfs_stk[3][VFS_STK + VFS_STK_HI], g_vfs_bss[3][0x2000], g_vfs_vec[3][0x1000], g_vfs_tls[3][0x1000];
static uint32_t g_vfs_esp0;

static void vfs_mem(int what) {
    uint8_t *stk = NATIVE_GP(g_vfs_esp0 - VFS_STK);
    if (what == 0) {
        memcpy(g_snap, g_arena, g_ar_used);
        memcpy(g_vfs_stk[0], stk, sizeof g_vfs_stk[0]);
        memcpy(g_vfs_bss[0], NATIVE_GP(VFS_BSS_LO), 0x2000u);
        memcpy(g_vfs_vec[0], NATIVE_GP(VFS_BSS_VEC), 0x1000u);
        memcpy(g_vfs_tls[0], NATIVE_GP(VFS_BSS_TLS), 0x1000u);
    } else if (what == 1) {
        memcpy(g_res, g_arena, g_ar_used);
        memcpy(g_vfs_stk[1], stk, sizeof g_vfs_stk[1]);
        memcpy(g_vfs_bss[1], NATIVE_GP(VFS_BSS_LO), 0x2000u);
        memcpy(g_vfs_vec[1], NATIVE_GP(VFS_BSS_VEC), 0x1000u);
        memcpy(g_vfs_tls[1], NATIVE_GP(VFS_BSS_TLS), 0x1000u);
    } else {
        memcpy(g_arena, g_snap, g_ar_used);
        memcpy(stk, g_vfs_stk[0], sizeof g_vfs_stk[0]);
        memcpy(NATIVE_GP(VFS_BSS_LO), g_vfs_bss[0], 0x2000u);
        memcpy(NATIVE_GP(VFS_BSS_VEC), g_vfs_vec[0], 0x1000u);
        memcpy(NATIVE_GP(VFS_BSS_TLS), g_vfs_tls[0], 0x1000u);
    }
}

static int vfs_mem_cmp(const char *what, uint32_t final_esp) {
    const uint32_t lo = g_vfs_esp0 - VFS_STK;
    uint8_t *stk = NATIVE_GP(lo);
    uint32_t a;
    int bad = 0;
    bad |= cmp_bytes(what, g_ar, g_res, g_arena, g_ar_used);
    memcpy(g_vfs_stk[2], stk, sizeof g_vfs_stk[2]);
    for (a = final_esp - 4u; a < final_esp; ++a) {
        if (a >= lo && a < lo + sizeof g_vfs_stk[2]) g_vfs_stk[2][a - lo] = g_vfs_stk[1][a - lo];
    }
    bad |= cmp_bytes(what, lo, g_vfs_stk[1], g_vfs_stk[2], sizeof g_vfs_stk[2]);
    bad |= cmp_bytes(what, VFS_BSS_LO, g_vfs_bss[1], NATIVE_GP(VFS_BSS_LO), 0x2000u);
    bad |= cmp_bytes(what, VFS_BSS_VEC, g_vfs_vec[1], NATIVE_GP(VFS_BSS_VEC), 0x1000u);
    bad |= cmp_bytes(what, VFS_BSS_TLS, g_vfs_tls[1], NATIVE_GP(VFS_BSS_TLS), 0x1000u);
    return bad;
}

static __declspec(noinline) int run_native_vfs(uint32_t fs_base, uint32_t eip, const uint32_t r[8], native_vfs_out *o) {
    int st = -1;
    __try {
        st = native_vfs_run(NULL, fs_base, eip, r, o);
    } __except (orig_filter(GetExceptionInformation())) {
        st = -1;
    }
    return st;
}

static __declspec(noinline) int vfs_try_rd32(uint32_t addr, uint32_t *out) {
    __try {
        *out = native_rd32(addr);
        return 1;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return 0;
    }
}

static void vfs_compare(uint32_t eip, uint32_t fs_base, const uint32_t r[8], uint32_t fl, int rec, const char *head,
                        vfs_stats *st) {
    native_vfs_out o;
    cpu_state so, sn;
    uint32_t i, want, teb = __readfsdword(0x18u), saved_tls = *(volatile uint32_t *)(uintptr_t)(teb + 0x2cu);
    int ok, nat, bad = 0;
    ++st->from[vfs_start_index(eip)];
    if (eip == 0x112da672u) {
        uint32_t passed;
        ++st->probes[vfs_probe(r[6], native_rd32(r[4] + 0x10u), r[0], &passed)];
        if (passed > st->longest) st->longest = passed;
    }
    vfs_stubs(1);
    if (fs_base != 0u) {
        uint32_t tls_ptr = 0u;
        *(volatile uint32_t *)(uintptr_t)(teb + 0x2cu) = vfs_try_rd32(fs_base + 0x2cu, &tls_ptr) ? tls_ptr : 0u;
    }
    ok = run_seg(eip, r, fl);
    *(volatile uint32_t *)(uintptr_t)(teb + 0x2cu) = saved_tls;
    vfs_stubs(0);
    save_state(&so);
    if (rec) {
        runs_copy(1);
        runs_copy(2);
        memcpy(g_vfs_bss[1], NATIVE_GP(VFS_BSS_LO), 0x2000u);
        memcpy(g_vfs_vec[1], NATIVE_GP(VFS_BSS_VEC), 0x1000u);
        memcpy(g_vfs_tls[1], NATIVE_GP(VFS_BSS_TLS), 0x1000u);
        memcpy(NATIVE_GP(VFS_BSS_LO), g_vfs_bss[0], 0x2000u);
        memcpy(NATIVE_GP(VFS_BSS_VEC), g_vfs_vec[0], 0x1000u);
        memcpy(NATIVE_GP(VFS_BSS_TLS), g_vfs_tls[0], 0x1000u);
    } else {
        vfs_mem(1);
        vfs_mem(2);
    }
    memset(&o, 0, sizeof o);
    nat = run_native_vfs(fs_base, eip, r, &o);
    save_state(&sn);
    if (!ok && nat < 0) {
        ++st->raised;
    } else if (nat < 0) {
        rep("  the core raised 0x%08lx at eip 0x%08x (address 0x%08x)\n", (unsigned long)g_exc_code, g_exc_eip, g_exc_addr);
        ++st->raised;
        bad = 1;
    } else if (nat == 0) {
        ++st->declined;
        rep("  the core declined a start it must run\n");
        bad = 1;
    } else if (!ok) {
        rep("  the original raised 0x%08lx at eip 0x%08x (address 0x%08x)\n", (unsigned long)g_exc_code, g_exc_eip, g_exc_addr);
        bad = 1;
    } else {
        uint32_t mask = o.fl_kind == NATIVE_VFS_FL_SHL32 ? 0xd5u : FLAGS_MASK; /* multi-bit shl leaves OF undefined on x86 */
        ++st->compared;
        ++st->ends[o.end <= 3u ? o.end : 0u];
        memcpy(sn.r, o.r, sizeof sn.r);
        sn.fl = vfs_eflags(&o, fl);
        if (o.end == NATIVE_VFS_END_CALL) {
            ++st->calls[o.site];
            want = o.direct ? vfs_direct_targets[o.site] : (uint32_t)(uintptr_t)&seg_stop;
            bad |= cmp_u32("the call's target", want, o.eip);
            bad |= cmp_u32("the return address pushed", native_vfs_resume[o.site], native_rd32(o.r[4]));
        } else if (o.end == NATIVE_VFS_END_RET) {
            bad |= cmp_u32("EIP (the return address)", (uint32_t)(uintptr_t)&seg_stop, o.eip);
        } else {
            rep("  the core handed back at 0x%08x with every page mapped\n", o.eip);
            bad = 1;
        }
        for (i = 0u; i < 8u; ++i) {
            static const char *const names[8] = {"EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI"};
            bad |= cmp_u32(names[i], so.r[i], sn.r[i]);
        }
        bad |= cmp_u32("EFLAGS", so.fl & mask, sn.fl & mask);
        if (rec) {
            bad |= rec_cmp("memory", 1, so.r[4] - 4u, so.r[4], 0);
            bad |= cmp_bytes("memory", VFS_BSS_LO, g_vfs_bss[1], NATIVE_GP(VFS_BSS_LO), 0x2000u);
            bad |= cmp_bytes("memory", VFS_BSS_VEC, g_vfs_vec[1], NATIVE_GP(VFS_BSS_VEC), 0x1000u);
            bad |= cmp_bytes("memory", VFS_BSS_TLS, g_vfs_tls[1], NATIVE_GP(VFS_BSS_TLS), 0x1000u);
        } else {
            bad |= vfs_mem_cmp("memory", so.r[4]);
        }
    }
    if (bad) {
        ++st->mismatches;
        rep("  core: start 0x%08x, end %u at 0x%08x (site %u), flags kind %u; registers in", eip, o.end, o.eip, o.site, o.fl_kind);
        for (i = 0u; i < 8u; ++i) rep(" %08x", r[i]);
        rep("\n");
        rep_print(head);
    } else {
        rep_clear();
    }
}

static void vfs_case(int it, vfs_stats *st) {
    uint32_t r[8], fl, start = (it / 54) % 4 == 3 ? 16u : (uint32_t)(it % 54), eip, esp0, S, i; /* 16: the probe's, 0x112da672 */
    uint32_t fake_teb, tls_arr, tls_blk, tls_idx, old_buf, new_buf, arr_hdr, hash_tbl, hash_arr, cap;
    uint32_t node, n14, n14_4, n14_0, obj24, obj_vt, s18_hdr, key, empty, fills;
    char head[512];
    ++st->cases;
    eip = start == 0u ? NATIVE_VFS_ENTRY : native_vfs_resume[start - 1u];
    ar_reset();
    fake_teb = ar_take(0x40u);
    tls_idx = rn(8);
    tls_arr = ar_take(32u);
    tls_blk = ar_take(16u);
    native_wr32(0x12125644u, tls_idx);
    native_wr32(fake_teb + 0x2cu, tls_arr);
    native_wr32(tls_arr + tls_idx * 4u, tls_blk);
    native_wr32(tls_blk + 4u, rn(2) ? 0x7fffffffu : (uint32_t)(int32_t)-10);
    native_wr32(0x12032a3cu, rn(3) == 0u ? 0xffffffffu : 0u);
    native_wr32(0x12032b00u, rn(3) == 0u ? 0xffffffffu : 0u);
    native_wr32(0x12032940u, rn(3) == 0u ? 0xffffffffu : 0u);
    *NATIVE_GP(0x12031f14u) = (uint8_t)(rn(2));

    cap = 1u + rn(8); /* of the arrays; the table's is set below */
    old_buf = rn(3) == 0u ? 0u : ar_take(16u * cap + 16u);
    if (old_buf != 0u) {
        for (i = 0u; i < 4u * cap; ++i) native_wr32(old_buf + i * 4u, rnd());
    }
    new_buf = ar_take(16u * (cap + 8u));
    arr_hdr = ar_take(16u);
    native_wr32(arr_hdr + 0u, rn(8));
    native_wr32(arr_hdr + 4u, rn(2) ? 0u : 1u + rn(cap));
    native_wr32(arr_hdr + 8u, old_buf);

    /* The table: the key in no slot, in one or in a quarter of them (fills / 3), the empty key likewise (fills % 3). One in
     * eight has up to 1600 slots, so that a probe goes over pages; in one in sixteen the key is the empty key; one in eight
     * keeps slots off a dword boundary, which the core does not skip over. */
    if (eip >= 0x112da672u && eip <= 0x112da8d8u) cap = 1u + rn(rn(8) == 0u ? 1600u : 8u);
    hash_tbl = ar_take(16u);
    hash_arr = ar_take(8u * cap + 8u);
    if (rn(8) != 0u) hash_arr = (hash_arr + 3u) & ~3u;
    key = rnd();
    empty = rn(16) == 0u ? key : rnd();
    fills = rn(9);
    for (i = 0u; i < 2u * cap; ++i) native_wr32(hash_arr + i * 4u, rnd());
    for (i = 0u; i < cap; ++i) {
        if (fills / 3u == 2u && rn(4) == 0u) native_wr32(hash_arr + i * 8u, key);
        if (fills % 3u == 2u && rn(4) == 0u) native_wr32(hash_arr + i * 8u, empty);
    }
    native_wr32(hash_tbl + 0u, hash_arr);
    native_wr32(hash_tbl + 4u, rn(4) == 0u && eip == 0x112da672u ? cap : 1u + rn(cap));
    native_wr32(hash_tbl + 8u, empty);
    if (fills / 3u == 1u) native_wr32(hash_arr + rn(native_rd32(hash_tbl + 4u)) * 8u, key);
    if (fills % 3u == 1u) native_wr32(hash_arr + rn(native_rd32(hash_tbl + 4u)) * 8u, empty);

    node = ar_take(0x20u);
    n14 = ar_take(16u);
    n14_4 = ar_take(16u);
    n14_0 = ar_take(32u);
    native_wr32(node + 0x10u, rnd());
    native_wr32(node + 0x14u, n14);
    native_wr32(n14 + 4u, n14_4);
    native_wr32(n14_4 + 0u, n14_0);
    native_wr32(n14_0 + 0x10u, 0u); /* patched below */

    s18_hdr = ar_take(32u);
    {
        uint32_t s18_sub = ar_take(32u);
        native_wr32(s18_hdr + 0u, s18_sub);
        native_wr32(s18_sub + 0x1cu, rnd());
    }
    native_wr32(n14_0 + 0x10u, s18_hdr);

    obj24 = ar_take(0x20u);
    obj_vt = ar_take(0x20u);
    native_wr32(obj24 + 0u, obj_vt);
    native_wr32(obj24 + 0x10u, rnd());
    native_wr32(obj24 + 0x14u, rnd());
    native_wr32(obj_vt + 4u, (uint32_t)(uintptr_t)&seg_stop);
    native_wr32(obj_vt + 0xcu, (uint32_t)(uintptr_t)&seg_stop);
    native_wr32(obj_vt + 0x10u, (uint32_t)(uintptr_t)&seg_stop);
    {
        uint32_t s24_ptr = ar_take(8u);
        native_wr32(s24_ptr, obj24);
        native_wr32(0x12032a34u, rn(3) == 0u ? node : ar_take(8u));

        esp0 = (g_stack_top - 0x400u - 4u * rn(64)) & ~3u;
        S = start == 0u ? esp0 - 0x8cu : esp0 - (uint32_t)native_vfs_s_off[start - 1u];
        stack_pattern();
        memcpy(NATIVE_GP(esp0 - VFS_STK), g_stk_pat, sizeof g_stk_pat < VFS_STK + STK_HI ? sizeof g_stk_pat : VFS_STK + STK_HI);
        for (i = 0u; i < 0x8cu; i += 4u) native_wr32(S + i, rnd());
        native_wr32(S + 0x8cu, (uint32_t)(uintptr_t)&seg_stop);
        native_wr32(S + 0x10u, key);
        native_wr32(S + 0x18u, s18_hdr);
        native_wr32(S + 0x1cu, tls_idx * 4u);
        native_wr32(S + 0x20u, rn(cap));
        native_wr32(S + 0x24u, (eip == 0x112da54au || eip == 0x112da581u) ? old_buf : s24_ptr);
        native_wr32(S + 0x28u, (eip == 0x112da54au || eip == 0x112da581u) ? (0xfffffff8u - old_buf) : node);

        for (i = 0u; i < 8u; ++i) r[i] = rnd();
        r[4] = esp0;
        switch (eip) {
        case 0x112da50eu:
            r[0] = ar_take(16u);
            break;
        case 0x112da521u:
            r[0] = ar_take(16u);
            native_wr32(r[0] + 4u, rn(2) ? (native_rd32(arr_hdr) + 1u + rn(4)) : (rn(2) ? 0u : native_rd32(arr_hdr)));
            if (rn(8) == 0u) native_wr32(r[0] + 4u, 0x80000001u); /* cmovs negative */
            r[3] = arr_hdr;
            break;
        case 0x112da54au:
            r[0] = new_buf;
            r[3] = arr_hdr;
            r[6] = old_buf;
            native_wr32(arr_hdr + 4u, old_buf != 0u ? rn(cap + 1u) : 0u);
            break;
        case 0x112da581u:
            if (old_buf == 0u) {
                old_buf = ar_take(16u * cap + 16u);
                for (i = 0u; i < 4u * cap; ++i) native_wr32(old_buf + i * 4u, rnd());
                native_wr32(S + 0x24u, old_buf);
                native_wr32(S + 0x28u, 0xfffffff8u - old_buf);
            }
            r[3] = arr_hdr;
            native_wr32(arr_hdr + 4u, 1u + rn(cap));
            native_wr32(arr_hdr + 8u, new_buf);
            i = rn(native_rd32(arr_hdr + 4u));
            native_wr32(S + 0x1cu, i);
            r[7] = old_buf + 8u + i * 16u;
            r[6] = new_buf + i * 16u;
            break;
        case 0x112da5d2u: {
            uint32_t p0 = ar_take(8u), p1 = ar_take(8u);
            native_wr32(p0, p1);
            native_wr32(p1, node);
            r[0] = p0;
            break;
        }
        case 0x112da623u:
        case 0x112da7f7u:
        case 0x112da80fu:
        case 0x112da9a2u:
        case 0x112da9dau:
        case 0x112da9e4u:
            r[6] = eip == 0x112da623u ? node : obj24;
            break;
        case 0x112da672u:
            r[6] = hash_tbl;
            r[0] = rnd();
            if (rn(16) == 0u) { /* the last slot at [S - 4], [S - 8] or [S - 0xc], where the loops push and call */
                const uint32_t n = 1u + rn(12u);
                native_wr32(hash_tbl + 0u, S + 4u - 4u * rn(3u) - 8u * n);
                native_wr32(hash_tbl + 4u, n);
                switch (rn(8)) { /* the key or the empty key a word they store: it is in the slot only once a loop gets there */
                case 0u: native_wr32(S + 0x10u, native_rd32(hash_tbl + 4u)); break;
                case 1u: native_wr32(S + 0x10u, S - 8u); break;
                case 2u: native_wr32(S + 0x10u, native_vfs_resume[16]); break;
                case 3u: native_wr32(S + 0x10u, native_vfs_resume[20]); break;
                case 4u: native_wr32(hash_tbl + 8u, S + 0x10u); break;
                case 5u: native_wr32(hash_tbl + 8u, native_vfs_resume[18]); break;
                case 6u: native_wr32(hash_tbl + 8u, native_vfs_resume[22]); break;
                default: break;
                }
            }
            break;
        case 0x112da699u: /* a leaf has just copied the slot's key to [S - 4] */
        case 0x112da6b7u:
        case 0x112da6f4u:
        case 0x112da712u:
            r[6] = hash_tbl;
            r[3] = rn(cap);
            r[7] = r[3] * 8u;
            if (rn(8) != 0u) native_wr32(S - 4u, native_rd32(hash_arr + r[7]));
            break;
        case 0x112da6a2u:
        case 0x112da6fdu:
            r[6] = hash_tbl;
            r[0] = rn(2) ? 1u : 0u;
            r[3] = rn(cap);
            r[7] = r[3] * 8u;
            break;
        case 0x112da6bfu:
        case 0x112da71au:
            r[6] = hash_tbl;
            r[0] = rn(2) ? 1u : 0u;
            r[3] = rn(native_rd32(S + 0x20u) > 0u ? native_rd32(S + 0x20u) : 1u);
            if (eip == 0x112da6bfu) r[3] = rn(cap);
            break;
        case 0x112da73bu:
        case 0x112da8d8u:
            r[6] = hash_tbl;
            r[7] = rn(cap) * 8u;
            break;
        case 0x112da74cu:
        case 0x112da7b2u:
        case 0x112da8b2u:
        case 0x112da907u:
        case 0x112da935u:
        case 0x112da947u:
        case 0x112da990u:
            r[6] = node;
            r[1] = tls_idx * 4u;
            break;
        default:
            break;
        }
    }
    fl = rnd() & FLAGS_MASK;
    g_fx_mode = 0u;
    g_vfs_esp0 = esp0;
    vfs_mem(0);
    sprintf(head, "0x112da500 iteration %d: start 0x%08x (site %u), esp0 0x%08x, flags %03x", it, eip, start, esp0, fl);
    vfs_compare(eip, fake_teb, r, fl, 0, head, st);
}

static void vfs_print_probes(const vfs_stats *st) {
    printf("  0x112da500's probes from 0x112da672: %d ended at the key, %d at the empty key, %d and %d at them after the wrap, %d "
           "found the table full; the longest passed over %u slots\n", st->probes[0], st->probes[1], st->probes[2], st->probes[3],
           st->probes[4], st->longest);
}

static void rec_vfs(const native_case_head *h, uint32_t delta, const char *head, vfs_stats *st) {
    static const uint32_t bits[6] = {0x1u, 0x4u, 0x10u, 0x40u, 0x80u, 0x800u};
    uint32_t r[8], i, fl = 0u, fs_base = 0u;
    int idx = vfs_start_index(h->entry);
    uint32_t S;
    for (i = 0u; i < 8u; ++i) r[i] = g_in[i];
    r[4] = g_esp0;
    for (i = 0u; i < 6u; ++i) fl |= h->flags[i] ? bits[i] : 0u;
    S = idx == 0 ? g_esp0 - 0x8cu : g_esp0 - (uint32_t)native_vfs_s_off[idx - 1];
    native_wr32(S + 0x8cu, (uint32_t)(uintptr_t)&seg_stop);
    if (h->fs_base != 0u) fs_base = h->fs_base + delta;
    /* a moved record: the list's end is in a variable that stays, and 0x112da56c stores -8 less a pointer */
    if (native_rd32(0x12032a34u) != 0u) native_wr32(0x12032a34u, native_rd32(0x12032a34u) + delta);
    if (h->entry == 0x112da581u) native_wr32(S + 0x28u, native_rd32(S + 0x28u) - delta);
    runs_copy(0);
    memcpy(g_vfs_bss[0], NATIVE_GP(VFS_BSS_LO), 0x2000u);
    memcpy(g_vfs_vec[0], NATIVE_GP(VFS_BSS_VEC), 0x1000u);
    memcpy(g_vfs_tls[0], NATIVE_GP(VFS_BSS_TLS), 0x1000u);
    vfs_compare(h->entry, fs_base, r, fl, 1, head, st);
}

/* ==== 0x10340da0: a segment from the entry or a return to the next call or the ret (steer_blend.h) ===============
 * A case starts at the entry or at the return of one of the ten calls and runs the original bytes (jump_guest) until
 * the next call or the `ret` reaches seg_stop: the virtual calls' slots (+0x50, +0x10 of the object's vtable, +0x2c of
 * the one at [[+0x18]+0x44]) hold seg_stop, 0x10341c30 and 0x103751a0 are `push seg_stop; ret` stubs, and the return
 * address ([E] at the entry, [S+0x28] at a return) is seg_stop. The core runs one segment from the same state, under
 * the case's MXCSR and x87 state (fp_setup, fp_capture: the x87 instructions of G run there). Compared: EAX..EDI, ESP,
 * CF PF AF ZF SF OF (from the core's fl_kind, as live_native.c sets them), XMM0-7, MXCSR, the x87 state, the target the
 * core stopped at (the stub's address, or seg_stop for a virtual call and the ret), every byte of the case arena, of the
 * stack window but the dword seg_stop's pushfd writes below the final ESP, and of the .data pages 0x11bd1000-0x11bd2fff;
 * a recorded call's blocks likewise. With ST7 in use live_native.c hands back before the core (native_fp_default): such
 * a case runs the original only. The harness passes no page table, so the core never hands back here (test_native64.c
 * has its unmapped cases). Kinds of state: the entry's paths A and B (bit 0x10 of [+0x1b0], [+0x18]); at the return of
 * the second +0x50 call ax - [S+4] of 0x8000, [+0x18] nonzero (C), bits 8 of [+0x139] and [+0x1b0], 0x2000 and 0x40 of
 * [+0x130], 6 of [+0x1b0], 4 of [+0x138] and the byte [0x11bd1b20] (D, F, G); EAX of a +0x50 call a word in the frame
 * (S+4, S+8, as 0x1026ce40 returns its argument) or the arena, of 0x103751a0 S+0x1c (its argument) or the arena; equal
 * differences and lengths (comiss equal), odd floats (NaNs, infinities, denormals, zeros) in the floats read. */
#define STEER_LO NATIVE_STEER_ENTRY
#define STEER_HI 0x10341220u     /* one past the `ret` at 0x1034121f */
#define STEER_CALL_A 0x10341c30u /* 0x10340e08 / 0x10340e57 call 0x10341c30 */
#define STEER_CALL_G 0x103751a0u /* 0x10340f8c call 0x103751a0 */
#define STEER_STK 0x100u         /* the stack window: [esp0 - STEER_STK, esp0 + STK_HI) */

typedef struct steer_stats {
    int cases, mismatches, compared, declined, raised, from[11], ends[4], sites[10], paths[16];
    int own, moved, unmapped, image_differs; /* recorded calls */
} steer_stats;

/* steer_blend.h leaves these to the includer (live_native.c: byte thunks). */
static void native_steer_x87_atan(uint32_t y, uint32_t x, uint32_t out) {
    __asm {
        mov eax, y
        fld dword ptr [eax]
        mov eax, x
        fld dword ptr [eax]
        fpatan
        mov eax, out
        fstp dword ptr [eax]
    }
}

static void native_steer_x87_fistp(uint32_t src, uint32_t dst) {
    __asm {
        mov eax, src
        fld dword ptr [eax]
        mov eax, dst
        fistp dword ptr [eax]
    }
}

static int steer_start_index(uint32_t eip) { /* 0 the entry, 1 + k the return of call k; -1 neither */
    uint32_t k;
    if (eip == NATIVE_STEER_ENTRY) return 0;
    for (k = 0u; k < NATIVE_STEER_N_SITES; ++k) {
        if (native_steer_resume[k] == eip) return (int)k + 1;
    }
    return -1;
}

static uint32_t sub_flags_n(uint32_t a, uint32_t b, uint32_t bits) {
    const uint32_t m = bits == 32u ? 0xffffffffu : (1u << bits) - 1u;
    uint32_t r;
    a &= m;
    b &= m;
    r = (a - b) & m;
    return (a < b ? 1u : 0u) | parity_flag(r) | ((a ^ b ^ r) & 0x10u) | (r == 0u ? 0x40u : 0u) |
           (((r >> (bits - 1u)) & 1u) << 7) | (((((a ^ b) & (a ^ r)) >> (bits - 1u)) & 1u) << 11);
}

/* EFLAGS (CF PF AF ZF SF OF) at the core's stop: fl_in when no instruction of the segment set them. */
static uint32_t steer_eflags(const native_steer_out *o, uint32_t fl_in) {
    switch (o->fl_kind) {
    case NATIVE_STEER_FL_KEEP: return fl_in & FLAGS_MASK;
    case NATIVE_STEER_FL_LOGIC8: return parity_flag(o->fl_a) | ((o->fl_a & 0xffu) == 0u ? 0x40u : 0u) | (o->fl_a & 0x80u);
    case NATIVE_STEER_FL_LOGIC32: return logic_flags(o->fl_a);
    case NATIVE_STEER_FL_SUB8: return sub_flags_n(o->fl_a, o->fl_b, 8u);
    case NATIVE_STEER_FL_SUB16: return sub_flags_n(o->fl_a, o->fl_b, 16u);
    case NATIVE_STEER_FL_SUB32: return sub_flags(o->fl_a, o->fl_b);
    case NATIVE_STEER_FL_ADD32: return add_flags(o->fl_a, o->fl_b);
    default: return ((o->fl_a >> 8) & 0xd5u) | ((o->fl_a & 1u) != 0u ? 0x800u : 0u);
    }
}

/* The core as live_native_10340da0 runs it, with the case's FP state on the unit. */
static __declspec(noinline) int run_native_steer(uint32_t eip, const uint32_t r[8], const uint8_t x[8][16],
                                                 native_steer_out *o) {
    int st = -1;
    __try {
        fp_setup();
        st = native_steer_run(NULL, eip, r, x, o);
        fp_capture();
    } __except (orig_filter(GetExceptionInformation())) {
        st = -1;
        fp_reset();
    }
    return st;
}

/* Random cases' memory beyond the arena: the stack window and the .data pages. what 0: snapshot, 1: result,
 * 2: restore the snapshot. */
static uint8_t g_steer_stk[3][STEER_STK + STK_HI], g_steer_glob[3][0x2000];
static uint32_t g_steer_esp0;

static void steer_mem(int what) {
    uint8_t *stk = NATIVE_GP(g_steer_esp0 - STEER_STK), *glob = NATIVE_GP(PAIRS_GLOBALS);
    if (what == 0) {
        memcpy(g_snap, g_arena, g_ar_used);
        memcpy(g_steer_stk[0], stk, sizeof g_steer_stk[0]);
        memcpy(g_steer_glob[0], glob, sizeof g_steer_glob[0]);
    } else if (what == 1) {
        memcpy(g_res, g_arena, g_ar_used);
        memcpy(g_steer_stk[1], stk, sizeof g_steer_stk[1]);
        memcpy(g_steer_glob[1], glob, sizeof g_steer_glob[1]);
    } else {
        memcpy(g_arena, g_snap, g_ar_used);
        memcpy(stk, g_steer_stk[0], sizeof g_steer_stk[0]);
        memcpy(glob, g_steer_glob[0], sizeof g_steer_glob[0]);
    }
}

/* The native run's memory against the original's (ref 1) or the snapshot (ref 0); the dword below final_esp (the
 * stub's push, seg_stop's pushfd) is left out. */
static int steer_mem_cmp(const char *what, int ref, uint32_t final_esp) {
    const uint32_t lo = g_steer_esp0 - STEER_STK;
    uint8_t *stk = NATIVE_GP(lo);
    uint32_t a;
    int bad = 0;
    bad |= cmp_bytes(what, g_ar, ref ? g_res : g_snap, g_arena, g_ar_used);
    memcpy(g_steer_stk[2], stk, sizeof g_steer_stk[2]);
    for (a = final_esp - 4u; a < final_esp; ++a) {
        if (a >= lo && a < lo + sizeof g_steer_stk[2]) g_steer_stk[2][a - lo] = g_steer_stk[ref ? 1 : 0][a - lo];
    }
    bad |= cmp_bytes(what, lo, g_steer_stk[ref ? 1 : 0], g_steer_stk[2], sizeof g_steer_stk[2]);
    bad |= cmp_bytes(what, PAIRS_GLOBALS, g_steer_glob[ref ? 1 : 0], NATIVE_GP(PAIRS_GLOBALS), sizeof g_steer_glob[0]);
    return bad;
}

/* The case: memory snapshot taken (random: steer_mem(0); recorded: runs_copy(0)); the start eip, registers r (ESP r[4]),
 * flags fl, XMM0-7 x as fp_setup loads them; fp_default: native_fp_default would hold. */
static void steer_compare(uint32_t eip, const uint32_t r[8], uint32_t fl, const uint8_t x[8][16], int rec, int fp_default,
                          const char *head, steer_stats *st) {
    native_steer_out o;
    cpu_state so, sn;
    uint32_t i, want;
    int ok, nat, bad = 0;
    ++st->from[steer_start_index(eip)];
    ok = run_seg(eip, r, fl);
    save_state(&so);
    if (rec) {
        runs_copy(1);
        runs_copy(2);
    } else {
        steer_mem(1);
        steer_mem(2);
    }
    if (!fp_default) {
        ++st->declined;
        rep_clear();
        return;
    }
    memset(&o, 0, sizeof o);
    nat = run_native_steer(eip, r, x, &o);
    save_state(&sn);
    if (!ok && nat < 0) {
        ++st->raised;
    } else if (nat < 0) {
        rep("  the core raised 0x%08lx at eip 0x%08x (address 0x%08x)\n", (unsigned long)g_exc_code, g_exc_eip, g_exc_addr);
        ++st->raised;
        bad = 1;
    } else if (nat == 0) {
        ++st->declined;
        rep("  the core declined a start it must run\n");
        bad = 1;
    } else if (!ok) {
        rep("  the original raised 0x%08lx at eip 0x%08x (address 0x%08x)\n", (unsigned long)g_exc_code, g_exc_eip, g_exc_addr);
        bad = 1;
    } else {
        ++st->compared;
        ++st->ends[o.end <= 3u ? o.end : 0u];
        for (i = 0u; i < 16u; ++i) st->paths[i] += (o.path >> i) & 1u;
        memcpy(sn.r, o.r, sizeof sn.r);
        sn.fl = steer_eflags(&o, fl);
        memcpy(sn.xmm, o.xmm, sizeof sn.xmm);
        if (o.end == NATIVE_STEER_END_CALL) {
            ++st->sites[o.site];
            want = !o.direct ? (uint32_t)(uintptr_t)&seg_stop : o.site == 5u ? STEER_CALL_G : STEER_CALL_A;
            bad |= cmp_u32("the call's target", want, o.eip);
            bad |= cmp_u32("the return address pushed", native_steer_resume[o.site], native_rd32(o.r[4]));
        } else if (o.end == NATIVE_STEER_END_RET) {
            bad |= cmp_u32("EIP (the return address)", (uint32_t)(uintptr_t)&seg_stop, o.eip);
        } else {
            rep("  the core handed back at 0x%08x with every page mapped\n", o.eip);
            bad = 1;
        }
        for (i = 0u; i < 8u; ++i) {
            static const char *const names[8] = {"EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI"};
            bad |= cmp_u32(names[i], so.r[i], sn.r[i]);
        }
        bad |= cmp_u32("EFLAGS & 0x8d5", so.fl & FLAGS_MASK, sn.fl & FLAGS_MASK);
        for (i = 0u; i < 8u; ++i) {
            bad |= cmp_xmm((int)i, so.xmm[i], sn.xmm[i]);
        }
        bad |= cmp_fp(&so, &sn);
        if (rec) {
            bad |= rec_cmp("memory", 1, so.r[4] - 4u, so.r[4], 0);
        } else {
            bad |= steer_mem_cmp("memory", 1, so.r[4]);
        }
    }
    if (bad) {
        ++st->mismatches;
        rep("  core: start 0x%08x, end %u at 0x%08x (site %u), flags kind %u, path 0x%04x; registers in", eip, o.end, o.eip,
            o.site, o.fl_kind, o.path);
        for (i = 0u; i < 8u; ++i) rep(" %08x", r[i]);
        rep("\n");
        rep_print(head);
    } else {
        rep_clear();
    }
}

static uint32_t st_nan(void) { /* a NaN of any sign and payload, quiet or signalling */
    uint32_t m = rnd() & 0x7fffffu;
    return (rnd() & 0x80000000u) | 0x7f800000u | (m != 0u ? m : 1u);
}

/* odd 2: NaNs half the time (which operand's payload an SSE instruction keeps) */
static uint32_t st_f(int odd) {
    return odd == 2 && rn(2) ? st_nan() : p_float(-4.0f, 4.0f, odd != 0);
}

static void steer_case(int it, steer_stats *st) {
    static int filled;
    uint32_t r[8], fl, kind = rn(13), eip, esp0, S, obj, vt, i, w, fcw, depth;
    int odd = rn(8) == 0u ? 2 : rn(4) == 0u;
    char head[512];
    if (!filled) { /* the pairs at 0x120351f0: whatever index the rounding of G picks */
        for (i = PAIRS_T_LO; i < PAIRS_T_HI; i += 4u) native_wr32(i, rn(16) == 0u ? st_nan() : st_f(rn(64) == 0u));
        filled = 1;
    }
    ++st->cases;
    eip = kind < 3u ? NATIVE_STEER_ENTRY : native_steer_resume[kind - 3u];
    ar_reset();
    obj = ar_take(NATIVE_STEER_OBJ);
    vt = ar_take(0x60u);
    native_wr32(obj, vt);
    native_wr32(vt + 0x10u, (uint32_t)(uintptr_t)&seg_stop);
    native_wr32(vt + 0x50u, (uint32_t)(uintptr_t)&seg_stop);
    if (rn(2) == 0u) {
        native_wr32(obj + 0x18u, 0u);
    } else {
        const uint32_t o18 = ar_take(0x48u), o44 = ar_take(8u), vt44 = ar_take(0x30u);
        native_wr32(obj + 0x18u, o18);
        native_wr32(o18 + 0x44u, o44);
        native_wr32(o44, vt44);
        native_wr32(vt44 + 0x2cu, (uint32_t)(uintptr_t)&seg_stop);
    }
    {
        static const uint32_t fo[] = {0x20u, 0x50u, 0x58u, 0x98u, 0x9cu, 0xa0u, 0x14cu, 0x168u, 0x16cu, 0x17cu, 0x180u,
                                      0x184u, 0x1a0u, 0x1a4u, 0x1a8u, 0x1b8u, 0x1bcu, 0x1c4u};
        for (i = 0u; i < sizeof fo / sizeof fo[0]; ++i) native_wr32(obj + fo[i], st_f(odd));
    }
    if (rn(3) == 0u) native_wr32(obj + 0x9cu, 0u);
    NATIVE_GP(obj + 0x139u)[0] = (uint8_t)(rn(4) == 0u ? rnd() | 8u : rnd() & ~8u);
    NATIVE_GP(obj + 0x1b0u)[0] = (uint8_t)(rn(3) == 0u ? rnd() & ~0xeu : rnd());
    NATIVE_GP(0x11bd1b20u)[0] = (uint8_t)(rn(3) == 0u ? 1u + rn(255) : 0u);
    switch (rn(4)) { /* the choice after B: D, F or G, or as drawn */
    case 0u: NATIVE_GP(obj + 0x1b0u)[0] |= 8u; break;
    case 1u:
        NATIVE_GP(obj + 0x1b0u)[0] &= (uint8_t)~0xeu;
        NATIVE_GP(0x11bd1b20u)[0] = 0u;
        native_wr32(obj + 0x130u, native_rd32(obj + 0x130u) & ~0x40u);
        NATIVE_GP(obj + 0x138u)[0] &= (uint8_t)~4u;
        break;
    case 2u:
        NATIVE_GP(obj + 0x1b0u)[0] &= (uint8_t)~0xeu;
        NATIVE_GP(0x11bd1b20u)[0] = 1u;
        break;
    default: break;
    }
    native_wr32(0x11bd16dcu, rnd());
    for (i = 0u; i < 0xcu; i += 4u) native_wr32(0x11bd193cu + i, st_f(odd));

    esp0 = (g_stack_top - 0x400u - 4u * rn(64)) & ~3u;
    S = eip == NATIVE_STEER_ENTRY ? esp0 - 0x28u : esp0;
    stack_pattern();
    memcpy(NATIVE_GP(esp0 - STEER_STK), g_stk_pat, sizeof g_stk_pat < STEER_STK + STK_HI ? sizeof g_stk_pat : STEER_STK + STK_HI);
    for (i = 8u; i <= 0x24u; i += 4u) native_wr32(S + i, st_f(odd));
    native_wr32(S + 4u, rnd());
    if (rn(3) == 0u) native_wr32(S + 0x14u, 0u);
    native_wr32(S + 0x28u, (uint32_t)(uintptr_t)&seg_stop); /* the return address ([E] at the entry) */
    for (i = 0u; i < 8u; ++i) r[i] = rnd();
    r[4] = esp0;
    if (eip == NATIVE_STEER_ENTRY) r[1] = obj; else r[6] = obj;
    switch (eip) {
    case 0x10340e68u: /* after the second +0x50: a word, ax - [S+4] */
    case 0x10340f31u: /* F, D, E: a word, its pair */
    case 0x10341094u:
    case 0x10341053u:
        r[0] = rn(3) == 0u ? ar_take(2u) : rn(2) ? S + 8u : S + 4u;
        w = rn(4) == 0u ? rnd() & 0xffffu : rn(64);
        NATIVE_GP(r[0])[0] = (uint8_t)w;
        NATIVE_GP(r[0])[1] = (uint8_t)(w >> 8);
        if (eip == 0x10340e68u && rn(8) == 0u && r[0] != S + 4u) { /* ax - [S+4] = 0x8000 */
            NATIVE_GP(S + 4u)[0] = (uint8_t)(w - 0x8000u);
            NATIVE_GP(S + 4u)[1] = (uint8_t)((w - 0x8000u) >> 8);
        }
        w = (uint32_t)*(const uint16_t *)NATIVE_GP(r[0]);
        native_wr32(NATIVE_STEER_PAIRS + 8u * w, st_f(odd));
        native_wr32(NATIVE_STEER_PAIRS + 8u * w + 4u, st_f(odd));
        break;
    case 0x103410d9u: /* after +0x2c (C): its block */
        r[0] = ar_take(0x3cu);
        for (i = 0x24u; i < 0x3cu; i += 4u) native_wr32(r[0] + i, st_f(odd));
        if (rn(4) == 0u) {
            for (i = 0x24u; i < 0x30u; i += 4u) native_wr32(r[0] + i + 0xcu, native_rd32(r[0] + i)); /* d = 0 */
        }
        break;
    case 0x10340f91u: /* after 0x103751a0 (G): its argument S+0x1c, or the arena */
        r[0] = rn(4) == 0u ? ar_take(0xcu) : S + 0x1cu;
        for (i = 0u; i < 0xcu; i += 4u) native_wr32(r[0] + i, st_f(odd));
        if (rn(6) == 0u) { /* no difference: the sum is 0, compared with [S+0x14] */
            native_wr32(r[0], native_rd32(S + 8u));
            native_wr32(r[0] + 8u, native_rd32(S + 0x18u));
        }
        break;
    case 0x103411b4u: /* after +0x10: its +0x1d4 */
        r[0] = ar_take(0x1d8u);
        if (rn(4) == 0u) native_wr32(S + 0x14u, native_rd32(obj + (rn(2) ? 0x1bcu : 0x168u)));
        break;
    default:
        break;
    }
    if (eip == NATIVE_STEER_ENTRY && rn(2)) NATIVE_GP(obj + 0x1b0u)[0] |= 0x10u; /* A, with [+0x18] zero */
    fl = rnd() & FLAGS_MASK;
    depth = pick_depth();
    fcw = rn(4) == 0u ? k_fcw[rn(5)] : k_fcw[0];
    fp_case_setup((uint16_t)fcw, depth);
    g_fx_mode = 0u;
    g_steer_esp0 = esp0;
    steer_mem(0);
    sprintf(head, "0x10340da0 iteration %d: start 0x%08x, object 0x%08x ([+0x18] %08x, [+0x1b0] %02x, [+0x139] %02x, "
                  "[+0x130] %08x, [+0x138] %02x), eax 0x%08x, esp0 0x%08x, fcw %04x, x87 depth %u, mxcsr %04x, flags %03x",
            it, eip, obj, native_rd32(obj + 0x18u), NATIVE_GP(obj + 0x1b0u)[0], NATIVE_GP(obj + 0x139u)[0],
            native_rd32(obj + 0x130u), NATIVE_GP(obj + 0x138u)[0], r[0], esp0, fcw, depth, g_mx_in, fl);
    steer_compare(eip, r, fl, (const uint8_t(*)[16])g_xmm_in, 0, depth < 8u, head, st);
}

/* A recorded call: the registers g_in (ESP g_esp0), its blocks mapped and snapshot taken by run_cases (the virtual
 * calls' slots there hold seg_stop). */
static void rec_steer(const native_case_head *h, const char *head, steer_stats *st) {
    static const uint32_t bits[6] = {0x1u, 0x4u, 0x10u, 0x40u, 0x80u, 0x800u}; /* CF PF AF ZF SF OF */
    uint32_t r[8], i, fl = 0u, tw = h->fx[4], top = ((uint32_t)h->fx[3] >> 3) & 7u;
    const uint32_t fcw = (uint32_t)h->fx[0] | (uint32_t)h->fx[1] << 8;
    for (i = 0u; i < 8u; ++i) r[i] = g_in[i];
    r[4] = g_esp0;
    for (i = 0u; i < 6u; ++i) fl |= h->flags[i] ? bits[i] : 0u;
    native_wr32(h->entry == NATIVE_STEER_ENTRY ? g_esp0 : g_esp0 + 0x28u, (uint32_t)(uintptr_t)&seg_stop); /* the return address */
    runs_copy(0);
    steer_compare(h->entry, r, fl, (const uint8_t(*)[16])h->xmm, 1,
                  (h->mxcsr & ~0x3fu) == 0x1f80u && (fcw & 0x3fu) == 0x3fu && ((tw >> ((top + 7u) & 7u)) & 1u) == 0u, head, st);
}

/* ==== 0x112c1130: VFS name table lookup (vfs_name_find.h) ================================================
 * The original bytes 0x112c1130..0x112c120d and its five direct callees (0x1011fe30, 0x101028f0, 0x10101a40,
 * 0x100f3040, 0x101206e0) are mapped at their own addresses. */
#define VFS_FIND_LO NATIVE_VFS_FIND_ENTRY
#define VFS_FIND_HI 0x112c120eu /* one past `ret 4` at 0x112c120b */
#define VFS_FIND_NINSN 89u
#define VFS_HASH_LO 0x100f3040u
#define VFS_HASH_HI 0x100f3090u
#define VFS_GET_ACTOR_LO 0x10101a40u
#define VFS_GET_ACTOR_HI 0x10101a44u
#define VFS_GET_NAME_LO 0x101028f0u
#define VFS_GET_NAME_HI 0x101028f3u
#define VFS_COPY_LO 0x1011fe30u
#define VFS_COPY_HI 0x1011fe3du
#define VFS_KEY_EQ_LO 0x101206e0u
#define VFS_KEY_EQ_HI 0x101206ecu

static uint8_t g_cov_vfs_find[VFS_FIND_HI - VFS_FIND_LO];
enum { VK_HIT_FIRST, VK_HIT_WRAP, VK_MISS_EMPTY_L1, VK_MISS_EMPTY_L2, VK_MISS_FULL, VK_KEY_EQ_EMPTY,
       VK_STR_EDGE, VK_ZERO_BUCKETS, VK_OVER_FRAME, VK_UNMAPPED, VK_HUGE_BUCKETS, VK_N };

typedef struct vfs_find_stats {
    int cases, mismatches, compared, handed_back, raised, own, moved, unmapped, image_differs;
    int hits, stepped, kinds[VK_N];
} vfs_find_stats;

static __declspec(noinline) int run_native_vfs_find(uint32_t self, uint32_t esp0, native_vfs_find_out *o) {
    int st;
    __try {
        fp_setup();
        st = native_vfs_find_run(NULL, self, esp0, o);
        fp_capture();
    } __except (orig_filter(GetExceptionInformation())) {
        st = -1;
        fp_reset();
    }
    return st;
}

static __declspec(noinline) int vfs_find_must(uint32_t self, uint32_t esp0) {
    uint32_t stk_lo = esp0 - NATIVE_VFS_FIND_BELOW, arg1, key, str_slot, str, p, idx = 0u;
    uint32_t items, bucket_count, empty_name, start, i, slot, slot_name;
    uint16_t lo16 = 0u, hi16 = 0u;
    int r = 0;
    __try {
        if (esp0 < NATIVE_VFS_FIND_BELOW || (uint64_t)stk_lo + NATIVE_VFS_FIND_FRAME > 0x100000000ull) {
            r = 1;
            __leave;
        }
        arg1 = native_rd32(esp0 + 4u);
        if ((uint64_t)arg1 + 4u > 0x100000000ull || ovl(arg1, 4u, stk_lo, NATIVE_VFS_FIND_BELOW)) {
            r = 1;
            __leave;
        }
        key = native_rd32(arg1);
        str_slot = (uint32_t)(key + 8u);
        if ((uint64_t)str_slot + 4u > 0x100000000ull || ovl(str_slot, 4u, stk_lo, NATIVE_VFS_FIND_BELOW)) {
            r = 1;
            __leave;
        }
        str = native_rd32(str_slot);
        p = str;
        for (;;) {
            uint8_t b;
            if (p >= stk_lo && p < esp0) {
                r = 1;
                __leave;
            }
            b = *NATIVE_GP(p);
            if (b == 0u) {
                break;
            }
            {
                uint16_t ext = (uint16_t)((b & 0x80u) ? (b | 0xff00u) : b);
                if ((idx & 1u) == 0u) lo16 = (uint16_t)(lo16 + ext);
                else hi16 = (uint16_t)(hi16 + ext);
            }
            ++idx;
            if (p == 0xffffffffu) {
                r = 1;
                __leave;
            }
            ++p;
        }
        if ((uint64_t)self + 12u > 0x100000000ull || ovl(self, 12u, stk_lo, NATIVE_VFS_FIND_BELOW)) {
            r = 1;
            __leave;
        }
        items = native_rd32(self);
        bucket_count = native_rd32(self + 4u);
        empty_name = native_rd32(self + 8u);
        if (bucket_count == 0u || bucket_count >= 0x20000000u) {
            r = 1;
            __leave;
        }
        start = (((uint32_t)hi16 << 16) | (uint32_t)lo16) % bucket_count;
        for (i = 0u; i < bucket_count; ++i) {
            uint32_t j = start + i;
            if (j >= bucket_count) j -= bucket_count;
            slot = (uint32_t)(items + (j << 3));
            if ((uint64_t)slot + 4u > 0x100000000ull || ovl(slot, 4u, stk_lo, NATIVE_VFS_FIND_BELOW)) {
                r = 1;
                __leave;
            }
            slot_name = native_rd32(slot);
            if (slot_name == key || slot_name == empty_name) {
                break;
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        r = -1;
    }
    return r;
}

static int vfs_find_judge(int ok, int nat, int must, const cpu_state *so, const cpu_state *sn, const native_vfs_find_out *o,
                          const uint32_t in[8], uint32_t esp0, const uint8_t *xmm_in, vfs_find_stats *st) {
    int bad = 0, i;
    if (nat < 0) {
        if (ok || must == 0) {
            rep("  the core raised 0x%08lx at eip 0x%08x (address 0x%08x); the original %s\n", (unsigned long)g_exc_code,
                g_exc_eip, g_exc_addr, ok ? "returned" : "raised too, but no read the original makes faults before it");
            bad = 1;
        }
        ++st->raised;
    } else if (nat == 0) {
        ++st->handed_back;
        if (must == 0) {
            rep("  the core declined a call it takes\n");
            bad = 1;
        }
    } else if (must != 0) {
        rep("  the core ran a call it must decline (%s)\n", must > 0 ? "zero/huge buckets, wrap or overlap" : "a read faults");
        bad = 1;
    } else if (!ok) {
        rep("  the original raised 0x%08lx at eip 0x%08x (address 0x%08x); the core returned\n", (unsigned long)g_exc_code,
            g_exc_eip, g_exc_addr);
        bad = 1;
    } else {
        ++st->compared;
        st->hits += o->eax != 0u;
        bad |= cmp_u32("EAX", so->r[0], o->eax);
        bad |= cmp_u32("ECX", so->r[1], o->ecx);
        bad |= cmp_u32("EDX", so->r[2], o->edx);
        bad |= cmp_u32("EBX", so->r[3], in[3]);
        bad |= cmp_u32("ESP", so->r[4], esp0 + 8u);
        bad |= cmp_u32("EBP", so->r[5], in[5]);
        bad |= cmp_u32("ESI", so->r[6], in[6]);
        bad |= cmp_u32("EDI", so->r[7], in[7]);
        bad |= cmp_u32("EFLAGS & 0x8d5", so->fl & FLAGS_MASK, add_flags(esp0 - 8u, 8u));
        for (i = 0; i < 8; ++i) {
            bad |= cmp_xmm(i, so->xmm[i], xmm_in + 16 * i);
        }
        bad |= cmp_fp(so, sn);
    }
    return bad;
}

static uint32_t vfs_hash_ref(uint32_t str_addr) {
    uint16_t lo16 = 0u, hi16 = 0u;
    uint32_t idx = 0u;
    const uint8_t *p = NATIVE_GP(str_addr);
    while (p[idx] != 0u) {
        uint8_t b = p[idx];
        uint16_t ext = (uint16_t)((b & 0x80u) ? (b | 0xff00u) : b);
        if ((idx & 1u) == 0u) lo16 = (uint16_t)(lo16 + ext);
        else hi16 = (uint16_t)(hi16 + ext);
        ++idx;
    }
    return ((uint32_t)hi16 << 16) | (uint32_t)lo16;
}

static void vfs_find_case(int it, vfs_find_stats *st) {
    static const char *const names[VK_N] = {"match first", "match wrap", "miss empty L1", "miss empty L2", "miss full",
                                            "key == empty", "string edge", "zero buckets", "over frame", "unmapped",
                                            "huge buckets"};
    uint32_t r = rn(1000), kind, esp0 = g_stack_top - 4u * rn(4), self, arg1, key, str, items, bucket_count, empty_name;
    uint32_t str_len, i, hash, start, stop_at, arg;
    native_vfs_find_out o;
    cpu_state so, sn;
    int ok, nat, must, bad = 0, stk_orig, stk_nat;
    char head[512];
    kind = r < 140u ? VK_HIT_FIRST : r < 270u ? VK_HIT_WRAP : r < 400u ? VK_MISS_EMPTY_L1 : r < 520u ? VK_MISS_EMPTY_L2
         : r < 630u ? VK_MISS_FULL : r < 700u ? VK_KEY_EQ_EMPTY : r < 800u ? VK_STR_EDGE : r < 840u ? VK_ZERO_BUCKETS
         : r < 890u ? VK_OVER_FRAME : r < 950u ? VK_UNMAPPED : VK_HUGE_BUCKETS;
    ar_reset();
    (void)ar_take(rn(64));
    self = ar_take(12u);
    arg1 = ar_take(4u);
    key = ar_take(16u);
    if (kind == VK_STR_EDGE) {
        uint32_t sub = rn(5);
        str_len = sub == 0u ? 0u : sub == 1u ? 1u : sub == 2u ? 2u : sub == 3u ? 300u + rn(400) : 4100u + rn(200);
    } else {
        str_len = 1u + rn(48);
    }
    if (kind == VK_STR_EDGE && str_len >= 4096u) { /* cross a 4 KiB page boundary */
        uint32_t cur = g_ar + g_ar_used;
        uint32_t next_pg = (cur + 0xfffu) & ~0xfffu;
        if (next_pg > cur && next_pg - cur < str_len) {
            (void)ar_take(next_pg - cur - (1u + rn(16)));
        }
    }
    str = ar_take(str_len + 1u);
    for (i = 0u; i < str_len; ++i) {
        uint8_t ch = (uint8_t)(kind == VK_STR_EDGE ? (rn(2) ? 0x80u + rn(128) : 1u + rn(127)) : 1u + rn(255));
        NATIVE_GP(str)[i] = ch;
    }
    NATIVE_GP(str)[str_len] = 0u;
    if (kind == VK_MISS_FULL && rn(2) == 0u) { /* exercise start == 0 (0x112c11b4 je) */
        NATIVE_GP(str)[0] = 0u;
    }
    native_wr32(arg1, key);
    native_wr32(key + 8u, str);
    hash = vfs_hash_ref(str);
    bucket_count = kind == VK_ZERO_BUCKETS ? 0u
                 : kind == VK_HUGE_BUCKETS ? 0x20000000u + rn(0x100000u)
                 : kind == VK_HIT_WRAP || kind == VK_MISS_EMPTY_L2 ? 3u + rn(29)
                                                                   : 1u + rn(32);
    if ((kind == VK_HIT_WRAP || kind == VK_MISS_EMPTY_L2) && hash % bucket_count == 0u) {
        bucket_count = (hash % 31u != 0u) ? 31u : 29u;
        if (hash % bucket_count == 0u) { /* hash == 0 */
            NATIVE_GP(str)[0] = (uint8_t)(1u + rn(126));
            NATIVE_GP(str)[1] = 0u;
            hash = vfs_hash_ref(str);
        }
    }
    empty_name = kind == VK_KEY_EQ_EMPTY ? key : (key ^ (1u + rn(255)));
    {
        uint32_t n_slots = kind == VK_ZERO_BUCKETS ? 0u : kind == VK_HUGE_BUCKETS ? 4u : bucket_count;
        items = n_slots != 0u ? ar_take(8u * n_slots) : ar_take(8u);
        start = bucket_count != 0u && kind != VK_HUGE_BUCKETS ? hash % bucket_count : 0u;
        if (kind == VK_HIT_FIRST || kind == VK_KEY_EQ_EMPTY) {
            stop_at = start;
        } else if (kind == VK_HIT_WRAP || kind == VK_MISS_EMPTY_L2) {
            stop_at = rn(start);
        } else if (kind == VK_MISS_EMPTY_L1) {
            stop_at = start + rn(bucket_count - start);
        } else if (kind == VK_STR_EDGE) {
            stop_at = rn(bucket_count);
        } else {
            stop_at = bucket_count; /* VK_MISS_FULL */
        }
        for (i = 0u; i < n_slots; ++i) {
            uint32_t kword = rnd();
            if (kword == key || kword == empty_name) kword ^= 2u;
            native_wr32(items + i * 8u, kword);
            native_wr32(items + i * 8u + 4u, rnd());
        }
        if (kind == VK_HIT_FIRST || kind == VK_HIT_WRAP || kind == VK_KEY_EQ_EMPTY || (kind == VK_STR_EDGE && rn(2))) {
            native_wr32(items + stop_at * 8u, key);
        } else if (kind == VK_MISS_EMPTY_L1 || kind == VK_MISS_EMPTY_L2 || kind == VK_STR_EDGE) {
            native_wr32(items + stop_at * 8u, empty_name);
        }
    }
    if (kind == VK_OVER_FRAME) {
        uint32_t which = rn(5);
        if (which == 0u) {
            arg1 = esp0 - 4u - 4u * rn(10);
        } else if (which == 1u) {
            key = esp0 - 12u - 4u * rn(8);
            native_wr32(arg1, key);
        } else if (which == 2u) {
            str = esp0 - 1u - rn(40);
            native_wr32(key + 8u, str);
        } else if (which == 3u) {
            self = esp0 - 12u - 4u * rn(8);
        } else {
            uint32_t bad_slot = esp0 - 4u - 4u * rn(10);
            items = bad_slot - (start << 3);
        }
    } else if (kind == VK_UNMAPPED) {
        uint32_t bad_addr = rn(0x1000u) & ~3u;
        uint32_t which = rn(5);
        if (which == 0u) arg1 = bad_addr;
        else if (which == 1u) native_wr32(arg1, bad_addr);
        else if (which == 2u) native_wr32(key + 8u, bad_addr);
        else if (which == 3u) self = bad_addr;
        else items = bad_addr - (start << 3);
    }
    if (kind != VK_OVER_FRAME || self >= g_ar) {
        if (kind != VK_UNMAPPED || self >= g_ar) {
            native_wr32(self, items);
            native_wr32(self + 4u, bucket_count);
            native_wr32(self + 8u, empty_name);
        }
    }
    arg = arg1;
    sprintf(head, "0x112c1130 iteration %d (%s): table 0x%08x, items 0x%08x, buckets 0x%08x, arg1 0x%08x, esp0=0x%08x",
            it, names[kind], self, items, bucket_count, arg1, esp0);
    ++st->cases;
    ++st->kinds[kind];
    fp_case_setup(k_fcw[rn(5)], pick_depth());
    g_in[0] = rnd();
    g_in[1] = self;
    g_in[2] = rnd();
    g_in[3] = rnd();
    g_in[4] = 0u;
    g_in[5] = rnd();
    g_in[6] = rnd();
    g_in[7] = rnd();
    g_target = VFS_FIND_LO;
    g_esp0 = esp0;
    stack_pattern();
    memcpy(g_snap, g_arena, g_ar_used);
    stack_prep(esp0, &arg, 1u);
    memcpy(g_stk_ready, NATIVE_GP(esp0 - STK_LO), sizeof g_stk_ready);
    must = vfs_find_must(self, esp0);
    if (kind == VK_OVER_FRAME || kind == VK_HUGE_BUCKETS) { /* must be declined; original not run */
        memset(&o, 0, sizeof o);
        nat = run_native_vfs_find(self, esp0, &o);
        if (nat != 0 || must != 1) {
            rep("  the core %s a call it must decline (vfs_find_must %d)\n", nat > 0 ? "ran" : nat < 0 ? "raised on" : "declined", must);
            bad = 1;
        } else if (memcmp(g_arena, g_snap, g_ar_used) != 0 || !stack_above_same(esp0, esp0 - STK_LO)) {
            rep("  the core wrote memory before declining\n");
            bad = 1;
        }
        st->handed_back += nat == 0;
        if (bad) {
            ++st->mismatches;
            rep_print(head);
        } else {
            rep_clear();
        }
        return;
    }
    if (it % 16 == 0 && kind != VK_UNMAPPED && kind != VK_ZERO_BUCKETS) {
        run_orig_stepped(VFS_FIND_LO, VFS_FIND_HI, g_cov_vfs_find);
        ++st->stepped;
        memcpy(g_arena, g_snap, g_ar_used);
        stack_prep(esp0, &arg, 1u);
    }
    ok = run_orig();
    save_state(&so);
    stk_orig = stack_above_same(esp0, esp0 + 8u);
    memcpy(g_res, g_arena, g_ar_used);
    memcpy(g_arena, g_snap, g_ar_used);
    stack_prep(esp0, &arg, 1u);
    memset(&o, 0, sizeof o);
    nat = run_native_vfs_find(self, esp0, &o);
    save_state(&sn);
    stk_nat = stack_above_same(esp0, esp0 - STK_LO);
    bad |= cmp_bytes("case memory (the core writes none)", g_ar, g_snap, g_arena, g_ar_used);
    if (!stk_nat) {
        rep("  the core changed the stack\n");
        bad = 1;
    }
    if (nat == 1 && ok) {
        bad |= cmp_bytes("case memory", g_ar, g_res, g_arena, g_ar_used);
        if (!stk_orig) {
            rep("  the original changed the stack above the final ESP\n");
            bad = 1;
        }
    }
    bad |= vfs_find_judge(ok, nat, must, &so, &sn, &o, g_in, esp0, g_xmm_in, st);
    if (bad) {
        ++st->mismatches;
        rep_print(head);
    } else {
        rep_clear();
    }
}

static void rec_vfs_find(const native_case_head *h, const char *head, vfs_find_stats *st) {
    native_vfs_find_out o;
    cpu_state so, sn;
    uint32_t esp0 = g_esp0, dead = esp0 - REC_MARGIN;
    int ok, nat, must, bad = 0;
    must = vfs_find_must(g_in[1], esp0);
    ok = run_orig();
    save_state(&so);
    runs_copy(1);
    runs_copy(2);
    memset(&o, 0, sizeof o);
    nat = run_native_vfs_find(g_in[1], esp0, &o);
    save_state(&sn);
    bad |= rec_cmp("memory the core wrote (it writes none)", 0, 0u, 0u, 0);
    if (nat == 1 && ok) {
        bad |= rec_cmp("memory", 1, dead, esp0 + 8u, 0);
    }
    bad |= vfs_find_judge(ok, nat, must, &so, &sn, &o, g_in, esp0, (const uint8_t *)h->xmm, st);
    if (bad) {
        ++st->mismatches;
        rep_print(head);
    } else {
        rep_clear();
    }
}

/* ==== 0x112ddee0: VFS name-table insert-or-assign (name_insert.h) ========================================
 * thiscall, ECX this (12 bytes: +0 buckets, +4 count, +8 empty_key), two stack args ([E+4] &key, [E+8] &val), `ret 8`.
 * Original runs from entry 0x112ddee0 to `ret 8` (0x112de09d / 0x112de0b8), calling 0x100f3040 (leaf hash) and
 * 0x1011fe30 / 0x101028f0 / 0x10101a40 / 0x101206e0 (and 0x10102f50 / 0x100fcc50 on rehash). Core runs the fast path
 * inline and declines on frame/aliasing/unmapped/count==0/full-table rehash. */
#define NINS_LO NATIVE_NINS_ENTRY
#define NINS_HI 0x112de0bbu /* one past `ret 8` at 0x112de0b8 */
#define NINS_NINSN 164u     /* instructions in 0x112ddee0..0x112de0b8 */
#define NINS_HASH_LO 0x100f3040u
#define NINS_HASH_HI 0x100f3090u
#define NINS_K1_LO 0x10101a40u
#define NINS_K1_HI 0x10101a44u
#define NINS_K2_LO 0x101028f0u
#define NINS_K2_HI 0x101028f3u
#define NINS_ALLOC_LO 0x10102f50u
#define NINS_ALLOC_HI 0x10102f8du
#define NINS_CPY_LO 0x1011fe30u
#define NINS_CPY_HI 0x1011fe3du
#define NINS_CMP_LO 0x101206e0u
#define NINS_CMP_HI 0x101206ecu
static uint8_t g_cov_nins[NINS_HI - NINS_LO];
enum { NK_MATCH_FIRST, NK_MATCH_COLLIDE, NK_MATCH_WRAP, NK_EMPTY_FIRST, NK_EMPTY_COLLIDE, NK_EMPTY_WRAP,
       NK_KEY_IS_EMPTY, NK_EMPTY_STR, NK_SIGNED_STR, NK_FULL, NK_COUNT0, NK_OVER_FRAME, NK_OVER_THIS, NK_UNMAPPED, NK_N };

typedef struct nins_stats {
    int cases, mismatches, compared, hits, inserts, handed_back, raised, stepped, kinds[NK_N];
    int own, moved, unmapped, image_differs;
} nins_stats;

static __declspec(noinline) int run_native_nins(uint32_t self, uint32_t esp0, native_nins_out *o) {
    int st;
    __try {
        fp_setup();
        st = native_nins_run(NULL, self, esp0, o);
        fp_capture();
    } __except (orig_filter(GetExceptionInformation())) {
        st = -1;
        fp_reset();
    }
    return st;
}

static __declspec(noinline) int nins_must(uint32_t self, uint32_t esp0) {
    uint32_t lo, arg1, arg2, key_val, s, count, buckets, empty_key, start_idx, step, len, hash;
    uint16_t di = 0u, si = 0u;
    int r = 0;
    if (esp0 < NATIVE_NINS_BELOW) return 1;
    lo = esp0 - NATIVE_NINS_BELOW;
    __try {
        arg1 = native_rd32(esp0 + 4u);
        arg2 = native_rd32(esp0 + 8u);
        if ((uint64_t)arg1 + 4ull > 0x100000000ull || ovl(arg1, 4ull, lo, NATIVE_NINS_FRAME)) {
            r = 1;
            __leave;
        }
        key_val = native_rd32(arg1);
        if (key_val > 0xfffffff4u || ovl(key_val + 8u, 4ull, lo, NATIVE_NINS_FRAME)) {
            r = 1;
            __leave;
        }
        s = native_rd32(key_val + 8u);
        for (len = 0u;; ++len) {
            uint8_t ch;
            if (len >= NATIVE_NINS_MAX_STR || (uint64_t)s + len >= 0x100000000ull || ovl(s + len, 1ull, lo, NATIVE_NINS_FRAME)) {
                r = 1;
                __leave;
            }
            ch = NATIVE_GP(s + len)[0];
            if (ch == 0u) break;
            if ((len & 1u) == 0u) di = (uint16_t)(di + (uint16_t)(int16_t)(int8_t)ch);
            else si = (uint16_t)(si + (uint16_t)(int16_t)(int8_t)ch);
        }
        hash = ((uint32_t)si << 16) | (uint32_t)di;
        if ((uint64_t)self + 12ull > 0x100000000ull || ovl(self, 12ull, lo, NATIVE_NINS_FRAME)) {
            r = 1;
            __leave;
        }
        count = native_rd32(self + 4u);
        if (count == 0u || count >= 0x20000000u) {
            r = 1;
            __leave;
        }
        buckets = native_rd32(self);
        empty_key = native_rd32(self + 8u);
        start_idx = hash % count;
        for (step = 0u; step < count; ++step) {
            uint32_t idx = start_idx + step, slot, bkey;
            uint64_t slot64;
            if (idx >= count) idx -= count;
            slot64 = (uint64_t)buckets + (uint64_t)idx * 8u;
            if (slot64 + 4ull > 0x100000000ull || ovl((uint32_t)slot64, 4ull, lo, NATIVE_NINS_FRAME)) {
                r = 1;
                __leave;
            }
            slot = (uint32_t)slot64;
            bkey = native_rd32(slot);
            if (bkey == key_val) {
                if (slot64 + 8ull > 0x100000000ull || ovl(slot + 4u, 4ull, lo, NATIVE_NINS_FRAME) ||
                    ovl(slot + 4u, 4ull, self, 12ull) || (uint64_t)arg2 + 4ull > 0x100000000ull ||
                    ovl(arg2, 4ull, lo, NATIVE_NINS_FRAME)) {
                    r = 1;
                    __leave;
                }
                (void)native_rd32(slot + 4u);
                (void)native_rd32(arg2);
                __leave;
            }
            if (bkey == empty_key) {
                if (slot64 + 8ull > 0x100000000ull || ovl(slot, 8ull, lo, NATIVE_NINS_FRAME) ||
                    ovl(slot, 8ull, self, 12ull) || (uint64_t)arg2 + 4ull > 0x100000000ull ||
                    ovl(arg2, 4ull, lo, NATIVE_NINS_FRAME) || ovl(slot, 4ull, arg2, 4ull)) {
                    r = 1;
                    __leave;
                }
                (void)native_rd32(slot + 4u);
                (void)native_rd32(arg2);
                __leave;
            }
        }
        r = 1;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        r = -1;
    }
    return r;
}

static uint32_t nins_hash_local(const uint8_t *s) {
    uint16_t di = 0u, si = 0u;
    uint32_t i;
    for (i = 0u; s[i] != 0u; ++i) {
        if ((i & 1u) == 0u) di = (uint16_t)(di + (uint16_t)(int16_t)(int8_t)s[i]);
        else si = (uint16_t)(si + (uint16_t)(int16_t)(int8_t)s[i]);
    }
    return ((uint32_t)si << 16) | (uint32_t)di;
}

static int nins_judge(int ok, int nat, int must, const cpu_state *so, const cpu_state *sn, const native_nins_out *o,
                      const uint32_t in[8], uint32_t esp0, const uint8_t *xmm_in, nins_stats *st) {
    int bad = 0, i;
    if (nat < 0) {
        if (ok || must == 0) {
            rep("  the core raised 0x%08lx at eip 0x%08x (address 0x%08x); the original %s\n", (unsigned long)g_exc_code,
                g_exc_eip, g_exc_addr, ok ? "returned" : "raised too, but no read the original makes faults before it");
            bad = 1;
        }
        ++st->raised;
    } else if (nat == 0) {
        ++st->handed_back;
        if (must == 0) {
            rep("  the core declined a call it takes\n");
            bad = 1;
        }
    } else if (must != 0) {
        rep("  the core ran a call it must decline (%s)\n", must > 0 ? "overlap, count, or full table" : "a read faults");
        bad = 1;
    } else if (!ok) {
        rep("  the original raised 0x%08lx at eip 0x%08x (address 0x%08x); the core returned\n", (unsigned long)g_exc_code,
            g_exc_eip, g_exc_addr);
        bad = 1;
    } else {
        ++st->compared;
        if (o->hit) ++st->hits; else ++st->inserts;
        bad |= cmp_u32("EAX", so->r[0], o->eax);
        bad |= cmp_u32("ECX", so->r[1], o->ecx);
        bad |= cmp_u32("EDX", so->r[2], o->edx);
        bad |= cmp_u32("EBX", so->r[3], in[3]);
        bad |= cmp_u32("ESP", so->r[4], esp0 + 12u);
        bad |= cmp_u32("EBP", so->r[5], in[5]);
        bad |= cmp_u32("ESI", so->r[6], in[6]);
        bad |= cmp_u32("EDI", so->r[7], in[7]);
        bad |= cmp_u32("EFLAGS & 0x8d5", so->fl & FLAGS_MASK, add_flags(esp0 - 0x10u, 0x10u));
        for (i = 0; i < 8; ++i) {
            bad |= cmp_xmm(i, so->xmm[i], xmm_in + 16 * i);
        }
        bad |= cmp_fp(so, sn);
    }
    return bad;
}

static void nins_case(int it, nins_stats *st) {
    static const char *const names[NK_N] = {"match first", "match collide", "match wrap", "empty first", "empty collide",
                                            "empty wrap", "key == empty_key", "empty string", "signed/long string",
                                            "full table (rehash)", "count == 0", "over frame", "over this/arg2", "unmapped"};
    uint32_t r = rn(1000), kind, esp0 = g_stack_top - 4u * rn(4), lo = esp0 - NATIVE_NINS_BELOW;
    uint32_t self, buckets, count, empty_key, arg1, arg2, key_val, str_addr, val, hash, start_idx, target_idx, i, args[2];
    uint32_t s_len;
    native_nins_out o;
    cpu_state so, sn;
    int ok, nat, must, bad = 0, stk_orig, stk_nat;
    char head[512];
    kind = r < 150u ? NK_MATCH_FIRST : r < 270u ? NK_MATCH_COLLIDE : r < 370u ? NK_MATCH_WRAP
         : r < 520u ? NK_EMPTY_FIRST : r < 630u ? NK_EMPTY_COLLIDE : r < 720u ? NK_EMPTY_WRAP
         : r < 770u ? NK_KEY_IS_EMPTY : r < 810u ? NK_EMPTY_STR : r < 860u ? NK_SIGNED_STR
         : r < 900u ? NK_FULL : r < 925u ? NK_COUNT0 : r < 950u ? NK_OVER_FRAME
         : r < 975u ? NK_OVER_THIS : NK_UNMAPPED;
    ar_reset();
    (void)ar_take(rn(64));
    self = ar_take(12u);
    arg1 = ar_take(4u);
    arg2 = ar_take(4u);
    key_val = ar_take(12u);
    s_len = kind == NK_EMPTY_STR ? 0u : kind == NK_SIGNED_STR ? (40u + rn(260)) : (1u + rn(32));
    str_addr = ar_take(s_len + 1u);
    for (i = 0u; i < s_len; ++i) {
        uint8_t ch = kind == NK_SIGNED_STR ? (uint8_t)(0x80u + rn(127)) : (uint8_t)('a' + rn(26));
        if (kind == NK_SIGNED_STR && rn(3) == 0u) ch = (uint8_t)(1u + rn(127));
        NATIVE_GP(str_addr)[i] = ch;
    }
    NATIVE_GP(str_addr)[s_len] = 0u;
    native_wr32(key_val + 8u, str_addr);
    native_wr32(arg1, key_val);
    val = rnd();
    native_wr32(arg2, val);
    hash = nins_hash_local(NATIVE_GP(str_addr));
    count = kind == NK_COUNT0 ? 0u
          : (kind == NK_MATCH_WRAP || kind == NK_EMPTY_WRAP) ? (3u + rn(12))
          : kind == NK_FULL ? (1u + rn(10))
          : (1u + rn(20));
    if ((kind == NK_MATCH_WRAP || kind == NK_EMPTY_WRAP) && count >= 2u && (hash % count) == 0u) {
        NATIVE_GP(str_addr)[0] = (uint8_t)('b' + rn(20));
        if (s_len == 0u) { NATIVE_GP(str_addr)[0] = 'x'; NATIVE_GP(str_addr)[1] = 0u; }
        hash = nins_hash_local(NATIVE_GP(str_addr));
        if ((hash % count) == 0u) count += (hash % (count + 1u)) != 0u ? 1u : 2u;
    }
    empty_key = kind == NK_KEY_IS_EMPTY ? key_val : (rn(2) ? 0u : (rnd() | 1u));
    if (empty_key == key_val && kind != NK_KEY_IS_EMPTY) empty_key ^= 1u;
    buckets = count != 0u ? ar_take(4u + count * 8u) + 4u : ar_take(16u);
    if (count != 0u) native_wr32(buckets - 4u, buckets - 4u);
    start_idx = count != 0u ? (hash % count) : 0u;
    if (kind == NK_MATCH_WRAP || kind == NK_EMPTY_WRAP) {
        target_idx = start_idx != 0u ? rn(start_idx) : 0u;
    } else if (kind == NK_MATCH_COLLIDE || kind == NK_EMPTY_COLLIDE) {
        uint32_t span = 1u + rn(count);
        target_idx = (start_idx + span) % count;
    } else {
        target_idx = start_idx;
    }
    for (i = 0u; i < count; ++i) {
        uint32_t kobj = ar_take(12u), ks = ar_take(8u), c;
        NATIVE_GP(ks)[0] = (uint8_t)('k' + (i % 15u));
        NATIVE_GP(ks)[1] = 0u;
        native_wr32(kobj + 8u, ks);
        c = kobj;
        if (c == key_val || c == empty_key) c ^= 0x100u;
        if (kind == NK_FULL) {
            native_wr32(buckets + i * 8u, c);
        } else {
            uint32_t step = (i + count - start_idx) % count, tstep = (target_idx + count - start_idx) % count;
            if (step < tstep) {
                native_wr32(buckets + i * 8u, c);
            } else if (step == tstep) {
                if (kind == NK_MATCH_FIRST || kind == NK_MATCH_COLLIDE || kind == NK_MATCH_WRAP || kind == NK_KEY_IS_EMPTY) {
                    native_wr32(buckets + i * 8u, key_val);
                } else {
                    native_wr32(buckets + i * 8u, empty_key);
                }
            } else {
                native_wr32(buckets + i * 8u, rn(3) == 0u ? c : empty_key);
            }
        }
        native_wr32(buckets + i * 8u + 4u, rnd());
    }
    native_wr32(self, buckets);
    native_wr32(self + 4u, count);
    native_wr32(self + 8u, empty_key);
    if (kind == NK_OVER_FRAME) {
        uint32_t which = rn(5);
        if (which == 0u) self = lo + 4u * rn(14);
        else if (which == 1u) arg1 = lo + 4u * rn(14);
        else if (which == 2u) arg2 = lo + 4u * rn(14);
        else if (which == 3u) native_wr32(key_val + 8u, lo + rn(0x38));
        else {
            buckets = lo + 4u * rn(14) - start_idx * 8u;
            native_wr32(self, buckets);
        }
    } else if (kind == NK_OVER_THIS && count != 0u) {
        if (rn(2)) {
            buckets = self - target_idx * 8u + 4u * rn(2);
            native_wr32(self, buckets);
        } else {
            arg2 = buckets + target_idx * 8u;
        }
    } else if (kind == NK_UNMAPPED) {
        uint32_t which = rn(5);
        if (which == 0u) arg1 = rn(0x1000u) & ~3u;
        else if (which == 1u) native_wr32(arg1, rn(0x1000u) & ~3u);
        else if (which == 2u) native_wr32(key_val + 8u, rn(0x1000u) & ~3u);
        else if (which == 3u) self = rn(0x1000u) & ~3u;
        else {
            buckets = (rn(0x1000u) & ~7u) - target_idx * 8u;
            native_wr32(self, buckets);
        }
    }
    args[0] = arg1;
    args[1] = arg2;
    sprintf(head, "0x112ddee0 iteration %d (%s): this 0x%08x buckets 0x%08x count %u start %u target %u esp0 0x%08x",
            it, names[kind], self, buckets, count, start_idx, target_idx, esp0);
    ++st->cases;
    ++st->kinds[kind];
    fp_case_setup(k_fcw[rn(5)], pick_depth());
    g_in[0] = rnd();
    g_in[1] = self;
    g_in[2] = rnd();
    g_in[3] = rnd();
    g_in[4] = 0u;
    g_in[5] = rnd();
    g_in[6] = rnd();
    g_in[7] = rnd();
    g_target = NINS_LO;
    g_esp0 = esp0;
    stack_pattern();
    memcpy(g_snap, g_arena, g_ar_used);
    stack_prep(esp0, args, 2u);
    memcpy(g_stk_ready, NATIVE_GP(esp0 - STK_LO), sizeof g_stk_ready);
    must = nins_must(self, esp0);
    if (kind == NK_OVER_FRAME) {
        memset(&o, 0, sizeof o);
        nat = run_native_nins(self, esp0, &o);
        if (nat != 0 || must != 1) {
            rep("  the core %s a call it must decline (nins_must %d)\n", nat > 0 ? "ran" : nat < 0 ? "raised on" : "declined", must);
            bad = 1;
        } else if (memcmp(g_arena, g_snap, g_ar_used) != 0 || !stack_above_same(esp0, esp0 - STK_LO)) {
            rep("  the core wrote memory before declining\n");
            bad = 1;
        }
        st->handed_back += nat == 0;
        if (bad) { ++st->mismatches; rep_print(head); } else { rep_clear(); }
        return;
    }
    heap_reset();
    if (it % 16 == 0 && kind != NK_UNMAPPED && kind != NK_COUNT0 && kind != NK_OVER_FRAME) {
        run_orig_stepped(NINS_LO, NINS_HI, g_cov_nins);
        ++st->stepped;
        memcpy(g_arena, g_snap, g_ar_used);
        stack_prep(esp0, args, 2u);
        heap_reset();
    }
    ok = run_orig();
    save_state(&so);
    stk_orig = stack_above_same(esp0, esp0 + 12u);
    memcpy(g_res, g_arena, g_ar_used);
    memcpy(g_arena, g_snap, g_ar_used);
    stack_prep(esp0, args, 2u);
    memset(&o, 0, sizeof o);
    nat = run_native_nins(self, esp0, &o);
    save_state(&sn);
    stk_nat = stack_above_same(esp0, esp0 - STK_LO);
    if (!stk_nat) {
        rep("  the core changed the stack\n");
        bad = 1;
    }
    if (nat == 0) {
        bad |= cmp_bytes("case memory (declined)", g_ar, g_snap, g_arena, g_ar_used);
    } else if (ok) {
        bad |= cmp_bytes("case memory", g_ar, g_res, g_arena, g_ar_used);
        if (!stk_orig) {
            rep("  the original changed the stack above the final ESP\n");
            bad = 1;
        }
    }
    bad |= nins_judge(ok, nat, must, &so, &sn, &o, g_in, esp0, g_xmm_in, st);
    if (bad) {
        ++st->mismatches;
        rep_print(head);
    } else {
        rep_clear();
    }
}

static void rec_nins(const native_case_head *h, const char *head, nins_stats *st) {
    native_nins_out o;
    uint32_t esp0 = g_esp0, dead = esp0 - REC_MARGIN;
    cpu_state so, sn;
    int ok, nat, must, bad = 0;
    must = nins_must(g_in[1], esp0);
    ok = run_orig();
    save_state(&so);
    runs_copy(1);
    runs_copy(2);
    memset(&o, 0, sizeof o);
    nat = run_native_nins(g_in[1], esp0, &o);
    save_state(&sn);
    if (nat == 0) bad |= rec_cmp("memory (declined)", 0, 0u, 0u, 0);
    else if (nat == 1 && ok) bad |= rec_cmp("memory", 1, dead, esp0 + 12u, 0);
    bad |= nins_judge(ok, nat, must, &so, &sn, &o, g_in, esp0, (const uint8_t *)h->xmm, st);
    if (bad) { ++st->mismatches; rep_print(head); } else { rep_clear(); }
}

/* ==== 0x100ef2c0 (string_alloc.h) and 0x100ef330 (wstring_alloc.h) =======================================
 * Segment-by-segment differential checks against the original bytes (ALLOC_ENTRY = seg_stop for entry
 * segments, [S+0x18] = seg_stop for resume segments), plus whole-call single-stepping (ALLOC_ENTRY = h_alloc)
 * to verify full instruction coverage (45/45 and 48/48). */
#define STR8_LO NATIVE_STR8_ENTRY
#define STR8_HI 0x100ef32fu
#define STR8_NINSN 45u
#define WSTR_LO NATIVE_WSTR_ENTRY
#define WSTR_HI 0x100ef3acu
#define WSTR_NINSN 48u
#define STR_TERM_PAGE 0x11af4000u
#define STR_STK 0x100u

static uint8_t g_cov_str8[STR8_HI - STR8_LO];
static uint8_t g_cov_wstr[WSTR_HI - WSTR_LO];

typedef struct str_alloc_stats {
    int cases, mismatches, compared, declined, raised, from[2], ends[4], stepped, paths[6];
    int own, moved, unmapped, image_differs;
} str_alloc_stats;

static uint32_t inc_flags(uint32_t a, uint32_t cf) {
    uint32_t r = a + 1u;
    return (cf ? 1u : 0u) | parity_flag(r) | ((r & 15u) == 0u ? 0x10u : 0u) | (r == 0u ? 0x40u : 0u) |
           ((r >> 24) & 0x80u) | (r == 0x80000000u ? 0x800u : 0u);
}

static uint32_t str8_eflags(const native_str8_out *o, uint32_t fl_in) {
    switch (o->fl_kind) {
    case NATIVE_STR8_FL_KEEP: return fl_in & FLAGS_MASK;
    case NATIVE_STR8_FL_LOGIC32: return logic_flags(o->fl_a);
    case NATIVE_STR8_FL_ADD32: return add_flags(o->fl_a, o->fl_b);
    default: return sub_flags(o->fl_a, o->fl_b);
    }
}

static uint32_t wstr_eflags(const native_wstr_out *o, uint32_t fl_in) {
    switch (o->fl_kind) {
    case NATIVE_WSTR_FL_KEEP: return fl_in & FLAGS_MASK;
    case NATIVE_WSTR_FL_LOGIC32: return logic_flags(o->fl_a);
    case NATIVE_WSTR_FL_ADD32: return add_flags(o->fl_a, o->fl_b);
    case NATIVE_WSTR_FL_INC32: return inc_flags(o->fl_a, o->fl_b);
    default: return sub_flags(o->fl_a, o->fl_b);
    }
}

static __declspec(noinline) int run_native_str8(uint32_t eip, const uint32_t r[8], native_str8_out *o) {
    int st = -1;
    __try {
        st = native_str8_run(NULL, eip, r, o);
    } __except (orig_filter(GetExceptionInformation())) {
        st = -1;
    }
    return st;
}

static __declspec(noinline) int run_native_wstr(uint32_t eip, const uint32_t r[8], native_wstr_out *o) {
    int st = -1;
    __try {
        st = native_wstr_run(NULL, eip, r, o);
    } __except (orig_filter(GetExceptionInformation())) {
        st = -1;
    }
    return st;
}

static uint8_t g_str_stk[3][STR_STK + STK_HI], g_str_term[3][0x1000];
static uint32_t g_str_esp0;

static void str_mem(int what) {
    uint8_t *stk = NATIVE_GP(g_str_esp0 - STR_STK), *term = NATIVE_GP(STR_TERM_PAGE);
    if (what == 0) {
        memcpy(g_snap, g_arena, g_ar_used);
        memcpy(g_str_stk[0], stk, sizeof g_str_stk[0]);
        memcpy(g_str_term[0], term, sizeof g_str_term[0]);
    } else if (what == 1) {
        memcpy(g_res, g_arena, g_ar_used);
        memcpy(g_str_stk[1], stk, sizeof g_str_stk[1]);
        memcpy(g_str_term[1], term, sizeof g_str_term[1]);
    } else {
        memcpy(g_arena, g_snap, g_ar_used);
        memcpy(stk, g_str_stk[0], sizeof g_str_stk[0]);
        memcpy(term, g_str_term[0], sizeof g_str_term[0]);
    }
}

static int str_mem_cmp(const char *what, uint32_t final_esp) {
    const uint32_t lo = g_str_esp0 - STR_STK;
    uint8_t *stk = NATIVE_GP(lo);
    uint32_t a;
    int bad = 0;
    bad |= cmp_bytes(what, g_ar, g_res, g_arena, g_ar_used);
    memcpy(g_str_stk[2], stk, sizeof g_str_stk[2]);
    for (a = final_esp - 4u; a < final_esp; ++a) {
        if (a >= lo && a < lo + sizeof g_str_stk[2]) {
            g_str_stk[2][a - lo] = g_str_stk[1][a - lo];
        }
    }
    bad |= cmp_bytes(what, lo, g_str_stk[1], g_str_stk[2], sizeof g_str_stk[2]);
    bad |= cmp_bytes(what, STR_TERM_PAGE, g_str_term[1], NATIVE_GP(STR_TERM_PAGE), sizeof g_str_term[0]);
    return bad;
}

static void str8_compare(uint32_t eip, const uint32_t r[8], uint32_t fl, int rec, const char *head, str_alloc_stats *st) {
    native_str8_out o;
    cpu_state so, sn;
    uint32_t i, want;
    int ok, nat, bad = 0;
    ++st->from[eip != NATIVE_STR8_ENTRY];
    if (eip == NATIVE_STR8_ENTRY) {
        put_stub(ALLOC_ENTRY, (uint32_t)(uintptr_t)&seg_stop);
        FlushInstructionCache(GetCurrentProcess(), NATIVE_GP(ALLOC_ENTRY), 6u);
    }
    ok = run_seg(eip, r, fl);
    save_state(&so);
    if (eip == NATIVE_STR8_ENTRY) {
        put_stub(ALLOC_ENTRY, (uint32_t)(uintptr_t)&h_alloc);
        FlushInstructionCache(GetCurrentProcess(), NATIVE_GP(ALLOC_ENTRY), 6u);
    }
    if (rec) {
        runs_copy(1);
        runs_copy(2);
    } else {
        str_mem(1);
        str_mem(2);
    }
    memset(&o, 0, sizeof o);
    nat = run_native_str8(eip, r, &o);
    if (nat < 0) {
        rep("  the core raised 0x%08lx at eip 0x%08x\n", (unsigned long)g_exc_code, g_exc_eip);
        ++st->raised;
        bad = 1;
    } else if (nat == 0) {
        ++st->declined;
        rep("  the core declined a start it must run\n");
        bad = 1;
    } else if (!ok) {
        rep("  the original raised 0x%08lx at eip 0x%08x (addr 0x%08x)\n", (unsigned long)g_exc_code, g_exc_eip, g_exc_addr);
        bad = 1;
    } else {
        ++st->compared;
        ++st->ends[o.end <= 3u ? o.end : 0u];
        for (i = 0u; i < 6u; ++i) st->paths[i] += (o.path >> i) & 1u;
        memcpy(sn.r, o.r, sizeof sn.r);
        sn.fl = str8_eflags(&o, fl);
        if (o.end == NATIVE_STR8_END_CALL) {
            bad |= cmp_u32("the call target", NATIVE_STR8_ALLOC, o.eip);
            bad |= cmp_u32("the return address pushed", NATIVE_STR8_RESUME, native_rd32(o.r[4]));
        } else if (o.end == NATIVE_STR8_END_RET) {
            want = (uint32_t)(uintptr_t)&seg_stop;
            bad |= cmp_u32("EIP (the return address)", want, o.eip);
        } else {
            rep("  the core handed back at 0x%08x\n", o.eip);
            bad = 1;
        }
        for (i = 0u; i < 8u; ++i) {
            static const char *const names[8] = {"EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI"};
            bad |= cmp_u32(names[i], so.r[i], sn.r[i]);
        }
        bad |= cmp_u32("EFLAGS & 0x8d5", so.fl & FLAGS_MASK, sn.fl & FLAGS_MASK);
        if (rec) {
            bad |= rec_cmp("memory", 1, so.r[4] - 4u, so.r[4], 0);
        } else {
            bad |= str_mem_cmp("memory", so.r[4]);
        }
    }
    if (bad) {
        ++st->mismatches;
        rep_print(head);
    } else {
        rep_clear();
    }
}

static void wstr_compare(uint32_t eip, const uint32_t r[8], uint32_t fl, int rec, const char *head, str_alloc_stats *st) {
    native_wstr_out o;
    cpu_state so, sn;
    uint32_t i, want;
    int ok, nat, bad = 0;
    ++st->from[eip != NATIVE_WSTR_ENTRY];
    if (eip == NATIVE_WSTR_ENTRY) {
        put_stub(ALLOC_ENTRY, (uint32_t)(uintptr_t)&seg_stop);
        FlushInstructionCache(GetCurrentProcess(), NATIVE_GP(ALLOC_ENTRY), 6u);
    }
    ok = run_seg(eip, r, fl);
    save_state(&so);
    if (eip == NATIVE_WSTR_ENTRY) {
        put_stub(ALLOC_ENTRY, (uint32_t)(uintptr_t)&h_alloc);
        FlushInstructionCache(GetCurrentProcess(), NATIVE_GP(ALLOC_ENTRY), 6u);
    }
    if (rec) {
        runs_copy(1);
        runs_copy(2);
    } else {
        str_mem(1);
        str_mem(2);
    }
    memset(&o, 0, sizeof o);
    nat = run_native_wstr(eip, r, &o);
    if (nat < 0) {
        rep("  the core raised 0x%08lx at eip 0x%08x\n", (unsigned long)g_exc_code, g_exc_eip);
        ++st->raised;
        bad = 1;
    } else if (nat == 0) {
        ++st->declined;
        rep("  the core declined a start it must run\n");
        bad = 1;
    } else if (!ok) {
        rep("  the original raised 0x%08lx at eip 0x%08x (addr 0x%08x)\n", (unsigned long)g_exc_code, g_exc_eip, g_exc_addr);
        bad = 1;
    } else {
        ++st->compared;
        ++st->ends[o.end <= 3u ? o.end : 0u];
        for (i = 0u; i < 6u; ++i) st->paths[i] += (o.path >> i) & 1u;
        memcpy(sn.r, o.r, sizeof sn.r);
        sn.fl = wstr_eflags(&o, fl);
        if (o.end == NATIVE_WSTR_END_CALL) {
            bad |= cmp_u32("the call target", NATIVE_WSTR_ALLOC, o.eip);
            bad |= cmp_u32("the return address pushed", NATIVE_WSTR_RESUME, native_rd32(o.r[4]));
        } else if (o.end == NATIVE_WSTR_END_RET) {
            want = (uint32_t)(uintptr_t)&seg_stop;
            bad |= cmp_u32("EIP (the return address)", want, o.eip);
        } else {
            rep("  the core handed back at 0x%08x\n", o.eip);
            bad = 1;
        }
        for (i = 0u; i < 8u; ++i) {
            static const char *const names[8] = {"EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI"};
            bad |= cmp_u32(names[i], so.r[i], sn.r[i]);
        }
        bad |= cmp_u32("EFLAGS & 0x8d5", so.fl & FLAGS_MASK, sn.fl & FLAGS_MASK);
        if (rec) {
            bad |= rec_cmp("memory", 1, so.r[4] - 4u, so.r[4], 0);
        } else {
            bad |= str_mem_cmp("memory", so.r[4]);
        }
    }
    if (bad) {
        ++st->mismatches;
        rep_print(head);
    } else {
        rep_clear();
    }
}

static void str8_case(int it, str_alloc_stats *st) {
    uint32_t r[8], fl, eip, esp0, S, obj, buf, src, cap, len, begin, end, i, kind = rn(8);
    char head[256];
    ++st->cases;
    eip = (kind < 3u) ? NATIVE_STR8_ENTRY : NATIVE_STR8_RESUME;
    ar_reset();
    esp0 = (g_stack_top - 0x400u - 4u * rn(64)) & ~3u;
    S = eip == NATIVE_STR8_ENTRY ? esp0 - 0x18u : esp0;
    stack_pattern();
    memcpy(NATIVE_GP(esp0 - STR_STK), g_stk_pat, sizeof g_stk_pat < STR_STK + STK_HI ? sizeof g_stk_pat : STR_STK + STK_HI);
    cap = kind == 0u ? 0u : rn(80) + 1u;
    len = kind == 4u ? 0u : rn(80);
    if (kind == 7u && eip == NATIVE_STR8_RESUME) {
        if (cap < 12u) cap = 12u;
        if (len < 12u) len = 12u;
    }
    src = ar_take(len + 16u);
    for (i = 0u; i < len + 16u; ++i) NATIVE_GP(src)[i] = (uint8_t)rnd();
    buf = ar_take(cap + 96u);
    if (kind == 6u && len > 0u) { /* src and dst overlap */
        uint32_t off = rn(len < 16u ? len : 16u);
        buf = src + off;
        if (cap + 16u > len + 16u - off) cap = len > off ? len - off : 0u;
    }
    if (kind == 7u && eip == NATIVE_STR8_RESUME) {
        buf = (buf + 15u) & ~3u;
        obj = buf; /* obj aliases dst buffer: copy loop overwrites [obj] and [obj+8] */
        native_wr32(src, rn(40) + 1u); /* keep reloaded [esi] inside buf */
        native_wr32(src + 8u, buf + rn(8)); /* keep reloaded [esi+8] inside buf */
    } else {
        obj = ar_take(12u);
    }
    native_wr32(obj, cap);
    native_wr32(obj + 4u, rnd());
    native_wr32(obj + 8u, rnd());
    begin = src;
    end = kind == 5u ? begin - (1u + rn(16)) : begin + len;
    native_wr32(S + 0x18u, (uint32_t)(uintptr_t)&seg_stop);
    native_wr32(S + 0x1cu, begin);
    native_wr32(S + 0x20u, end);
    NATIVE_GP(NATIVE_STR8_TERM)[0] = (uint8_t)rnd();
    for (i = 0u; i < 8u; ++i) r[i] = rnd();
    r[4] = esp0;
    if (eip == NATIVE_STR8_ENTRY) {
        r[1] = obj;
    } else {
        r[6] = obj;
        r[0] = (kind == 7u) ? (buf - 8u + rn(4)) : (buf + rn(4)); /* raw ptr with arbitrary low 2 bits */
    }
    fl = rnd() & FLAGS_MASK;
    fp_case_setup(0x027fu, 0u);
    g_fx_mode = 0u;
    g_str_esp0 = esp0;
    str_mem(0);
    sprintf(head, "0x100ef2c0 iteration %d: kind %u, eip 0x%08x, cap %u, len %u, obj 0x%08x, buf 0x%08x", it, kind, eip, cap, len, obj, buf);
    str8_compare(eip, r, fl, 0, head, st);
    if (it % 64 == 0) {
        uint32_t args[2] = {begin, end};
        str_mem(2);
        heap_reset();
        stack_prep(esp0, args, 2u);
        memcpy(g_in, r, sizeof g_in);
        g_in[1] = obj;
        g_esp0 = esp0;
        g_target = NATIVE_STR8_ENTRY;
        g_in_fl = 0x202u | (fl & FLAGS_MASK);
        run_orig_stepped(STR8_LO, STR8_HI, g_cov_str8);
        ++st->stepped;
        str_mem(2);
    }
}

static void wstr_case(int it, str_alloc_stats *st) {
    uint32_t r[8], fl, eip, esp0, S, obj, buf, src, cap, nbytes, begin, end, i, kind = rn(8);
    char head[256];
    ++st->cases;
    eip = (kind < 3u) ? NATIVE_WSTR_ENTRY : NATIVE_WSTR_RESUME;
    ar_reset();
    esp0 = (g_stack_top - 0x400u - 4u * rn(64)) & ~3u;
    S = eip == NATIVE_WSTR_ENTRY ? esp0 - 0x18u : esp0;
    stack_pattern();
    memcpy(NATIVE_GP(esp0 - STR_STK), g_stk_pat, sizeof g_stk_pat < STR_STK + STK_HI ? sizeof g_stk_pat : STR_STK + STK_HI);
    cap = kind == 0u ? 0u : rn(60) + 1u;
    nbytes = kind == 4u ? 0u : rn(120); /* includes odd byte deltas! */
    if (kind == 7u && eip == NATIVE_WSTR_RESUME) {
        if (cap < 6u) cap = 6u;
        if (nbytes < 12u) nbytes = 12u;
    }
    src = ar_take(nbytes + 16u);
    for (i = 0u; i < nbytes + 16u; ++i) NATIVE_GP(src)[i] = (uint8_t)rnd();
    buf = ar_take(cap * 2u + 160u);
    if (kind == 6u && nbytes > 2u) { /* src and dst overlap */
        uint32_t off = rn(nbytes < 16u ? nbytes : 16u);
        buf = src + off;
        if (cap * 2u + 16u > nbytes + 16u - off) cap = (nbytes > off ? (nbytes - off) / 2u : 0u);
    }
    if (kind == 7u && eip == NATIVE_WSTR_RESUME) {
        buf = (buf + 15u) & ~3u;
        obj = buf; /* obj aliases dst buffer: copy loop overwrites [obj] and [obj+8] */
        native_wr32(src, rn(30) + 1u);
        native_wr32(src + 8u, buf + rn(8));
    } else {
        obj = ar_take(12u);
    }
    native_wr32(obj, cap);
    native_wr32(obj + 4u, rnd());
    native_wr32(obj + 8u, rnd());
    begin = src;
    end = kind == 5u ? begin - (1u + rn(16)) : begin + nbytes;
    native_wr32(S + 0x18u, (uint32_t)(uintptr_t)&seg_stop);
    native_wr32(S + 0x1cu, begin);
    native_wr32(S + 0x20u, end);
    native_wr32(NATIVE_WSTR_TERM, (uint16_t)rnd());
    for (i = 0u; i < 8u; ++i) r[i] = rnd();
    r[4] = esp0;
    if (eip == NATIVE_WSTR_ENTRY) {
        r[1] = obj;
    } else {
        r[7] = obj;
        r[0] = (kind == 7u) ? (buf - 8u + rn(4)) : (buf + rn(4));
    }
    fl = rnd() & FLAGS_MASK;
    fp_case_setup(0x027fu, 0u);
    g_fx_mode = 0u;
    g_str_esp0 = esp0;
    str_mem(0);
    sprintf(head, "0x100ef330 iteration %d: kind %u, eip 0x%08x, cap %u, nbytes %u, obj 0x%08x, buf 0x%08x", it, kind, eip, cap, nbytes, obj, buf);
    wstr_compare(eip, r, fl, 0, head, st);
    if (it % 64 == 0) {
        uint32_t args[2] = {begin, end};
        str_mem(2);
        heap_reset();
        stack_prep(esp0, args, 2u);
        memcpy(g_in, r, sizeof g_in);
        g_in[1] = obj;
        g_esp0 = esp0;
        g_target = NATIVE_WSTR_ENTRY;
        g_in_fl = 0x202u | (fl & FLAGS_MASK);
        run_orig_stepped(WSTR_LO, WSTR_HI, g_cov_wstr);
        ++st->stepped;
        str_mem(2);
    }
}

static void rec_str8(const native_case_head *h, const char *head, str_alloc_stats *st) {
    static const uint32_t bits[6] = {0x1u, 0x4u, 0x10u, 0x40u, 0x80u, 0x800u};
    uint32_t r[8], i, fl = 0u;
    for (i = 0u; i < 8u; ++i) r[i] = g_in[i];
    r[4] = g_esp0;
    for (i = 0u; i < 6u; ++i) fl |= h->flags[i] ? bits[i] : 0u;
    native_wr32(h->entry == NATIVE_STR8_ENTRY ? g_esp0 : g_esp0 + 0x18u, (uint32_t)(uintptr_t)&seg_stop);
    runs_copy(0);
    str8_compare(h->entry, r, fl, 1, head, st);
}

static void rec_wstr(const native_case_head *h, const char *head, str_alloc_stats *st) {
    static const uint32_t bits[6] = {0x1u, 0x4u, 0x10u, 0x40u, 0x80u, 0x800u};
    uint32_t r[8], i, fl = 0u;
    for (i = 0u; i < 8u; ++i) r[i] = g_in[i];
    r[4] = g_esp0;
    for (i = 0u; i < 6u; ++i) fl |= h->flags[i] ? bits[i] : 0u;
    native_wr32(h->entry == NATIVE_WSTR_ENTRY ? g_esp0 : g_esp0 + 0x18u, (uint32_t)(uintptr_t)&seg_stop);
    runs_copy(0);
    wstr_compare(h->entry, r, fl, 1, head, st);
}

static int run_cases(const char *path) {
    native_cases_file fh;
    rec_stats st[2];
    tiles_stats tst;
    blend_stats bst;
    frustum_stats fst;
    pairs_stats pst;
    bilin_stats lst;
    find_stats fist;
    eq_stats eqst;
    attr_stats ast;
    dbfind_stats dst;
    minv_stats mst;
    rays_stats ryst;
    sins_stats sst;
    binds_stats rbst, cbst;
    aabb_stats abst;
    steer_stats stst;
    vfs_find_stats vfst;
    vfs_stats vrst;
    nins_stats nist;
    str_alloc_stats s8st, wsst;
    FILE *f = fopen(path, "rb");
    uint8_t *buf = NULL;
    size_t cap = 0u;
    uint32_t partial = 0u, other = 0u, n;
    int fi;
    if (f == NULL || fread(&fh, sizeof fh, 1u, f) != 1u || fh.magic != NATIVE_CASES_MAGIC || fh.version != NATIVE_CASES_VERSION ||
        fh.head_size != sizeof(native_case_head)) {
        fatal("%s: not a native cases file of version %u", path, NATIVE_CASES_VERSION);
    }
    memset(st, 0, sizeof st);
    memset(&tst, 0, sizeof tst);
    memset(&bst, 0, sizeof bst);
    memset(&fst, 0, sizeof fst);
    memset(&pst, 0, sizeof pst);
    memset(&lst, 0, sizeof lst);
    memset(&fist, 0, sizeof fist);
    memset(&eqst, 0, sizeof eqst);
    memset(&ast, 0, sizeof ast);
    memset(&dst, 0, sizeof dst);
    memset(&mst, 0, sizeof mst);
    memset(&ryst, 0, sizeof ryst);
    memset(&sst, 0, sizeof sst);
    memset(&rbst, 0, sizeof rbst);
    memset(&cbst, 0, sizeof cbst);
    memset(&abst, 0, sizeof abst);
    memset(&stst, 0, sizeof stst);
    memset(&vfst, 0, sizeof vfst);
    memset(&vrst, 0, sizeof vrst);
    memset(&nist, 0, sizeof nist);
    memset(&s8st, 0, sizeof s8st);
    memset(&wsst, 0, sizeof wsst);
    for (n = 0u;; ++n) {
        native_case_head h;
        const native_case_ptr *ptr;
        const native_case_range **rg;
        const uint8_t **bytes;
        const uint8_t *q, *end;
        uint32_t i, delta;
        int found, image_ok = 1;
        rec_stats *s, tiles_dummy;
        int tiles, blend, frus, pairs, bilin, fnd, eqs, attr, dbf, minv, rays, sins, rb, cb, aabbs, steer, vfsf, vfs, nins, str8, wstr;
        binds_stats *bs;
        char head[256];
        if (fread(&h, sizeof h, 1u, f) != 1u) break;
        if (h.magic != NATIVE_CASE_MAGIC || h.size < sizeof h) fatal("%s: record %u: bad header", path, n);
        if (h.size > cap) {
            cap = h.size;
            buf = realloc(buf, cap);
            if (buf == NULL) fatal("out of memory");
        }
        memcpy(buf, &h, sizeof h);
        if (fread(buf + sizeof h, 1u, h.size - sizeof h, f) != h.size - sizeof h) {
            ++partial; /* the run ended in the middle of the record */
            break;
        }
        tiles = native_tiles_entry(h.entry) >= 0;
        blend = h.entry == NATIVE_BLEND_RESUME;
        frus = h.entry == NATIVE_FRUSTUM_RESUME;
        pairs = h.entry == NATIVE_PAIRS_ENTRY || h.entry == NATIVE_PAIRS_RESUME_PUSH || h.entry == NATIVE_PAIRS_RESUME_PAIR ||
                h.entry == NATIVE_PAIRS_RESUME_KIND8;
        bilin = h.entry == NATIVE_BILIN_ENTRY;
        fnd = h.entry == FIND_LO;
        eqs = h.entry == EQ_LO;
        attr = h.entry == ATTR_LO;
        dbf = h.entry == DBFIND_LO;
        minv = h.entry == NATIVE_MINV_RESUME;
        rays = h.entry == NATIVE_RAYS_ENTRY || h.entry == NATIVE_RAYS_RESUME_H || h.entry == NATIVE_RAYS_RESUME_W;
        sins = h.entry == NATIVE_SINS_ENTRY;
        rb = h.entry == NATIVE_RBIND_ENTRY;
        cb = h.entry == NATIVE_CBIND_ENTRY || h.entry == NATIVE_CBIND_RESUME;
        bs = rb ? &rbst : cb ? &cbst : NULL;
        aabbs = h.entry == AABB_LO;
        steer = steer_start_index(h.entry) >= 0;
        vfsf = h.entry == VFS_FIND_LO;
        vfs = vfs_start_index(h.entry) >= 0;
        nins = h.entry == NINS_LO;
        str8 = h.entry == NATIVE_STR8_ENTRY || h.entry == NATIVE_STR8_RESUME;
        wstr = h.entry == NATIVE_WSTR_ENTRY || h.entry == NATIVE_WSTR_RESUME;
        if (h.entry != DXT_ENTRY && h.entry != CELLS_ENTRY && !tiles && !blend && !frus && !pairs && !bilin && !fnd && !eqs && !attr &&
            !dbf && !minv && !rays && !sins && bs == NULL && !aabbs && !steer && !vfsf && !vfs && !nins && !str8 && !wstr) {
            ++other;
            continue;
        }
        memset(&tiles_dummy, 0, sizeof tiles_dummy);
        s = tiles || blend || frus || pairs || bilin || fnd || eqs || attr || dbf || minv || rays || sins || bs != NULL || aabbs ||
                    steer || vfsf || vfs || nins || str8 || wstr
                ? &tiles_dummy
                : &st[h.entry == CELLS_ENTRY];
        ++s->cases;
        tst.cases += tiles;
        bst.cases += blend;
        fst.cases += frus;
        pst.cases += pairs;
        lst.cases += bilin;
        fist.cases += fnd;
        eqst.cases += eqs;
        ast.cases += attr;
        dst.cases += dbf;
        mst.cases += minv;
        ryst.cases += rays;
        sst.cases += sins;
        if (bs != NULL) ++bs->cases;
        abst.cases += aabbs;
        stst.cases += steer;
        vfst.cases += vfsf;
        vrst.cases += vfs;
        nist.cases += nins;
        s8st.cases += str8;
        wsst.cases += wstr;
        ptr = (const native_case_ptr *)(buf + sizeof h);
        rg = malloc((h.n_ranges + 1u) * sizeof *rg);
        bytes = malloc((h.n_ranges + 1u) * sizeof *bytes);
        if (rg == NULL || bytes == NULL) fatal("out of memory");
        q = (const uint8_t *)(ptr + h.n_ptrs);
        end = buf + h.size;
        for (i = 0u; i < h.n_ranges; ++i) {
            if (q + sizeof(native_case_range) > end) fatal("%s: record %u: ranges past its end", path, n);
            rg[i] = (const native_case_range *)q;
            bytes[i] = q + sizeof(native_case_range);
            q = bytes[i] + ((rg[i]->len + 3u) & ~3u);
            if (q > end) fatal("%s: record %u: range bytes past its end", path, n);
        }
        delta = pick_delta(&h, rg, &found);
        if (!found || !map_blocks()) {
            ++s->unmapped;
            tst.unmapped += tiles;
            bst.unmapped += blend;
            fst.unmapped += frus;
            pst.unmapped += pairs;
            lst.unmapped += bilin;
            fist.unmapped += fnd;
            eqst.unmapped += eqs;
            ast.unmapped += attr;
            dst.unmapped += dbf;
            mst.unmapped += minv;
            ryst.unmapped += rays;
            sst.unmapped += sins;
            if (bs != NULL) ++bs->unmapped;
            abst.unmapped += aabbs;
            stst.unmapped += steer;
            vfst.unmapped += vfsf;
            vrst.unmapped += vfs;
            nist.unmapped += nins;
            s8st.unmapped += str8;
            wsst.unmapped += wstr;
            printf("NOT MAPPED %08x call %u: no offset gives its %u ranges free blocks in this process\n", h.entry, h.call,
                   h.n_ranges);
            free(rg);
            free((void *)bytes);
            continue;
        }
        if (delta == 0u) ++s->own; else ++s->moved;
        if (tiles) {
            if (delta == 0u) ++tst.own; else ++tst.moved;
        }
        if (blend) {
            if (delta == 0u) ++bst.own; else ++bst.moved;
        }
        if (frus) {
            if (delta == 0u) ++fst.own; else ++fst.moved;
        }
        if (pairs) {
            if (delta == 0u) ++pst.own; else ++pst.moved;
        }
        if (bilin) {
            if (delta == 0u) ++lst.own; else ++lst.moved;
        }
        if (fnd) {
            if (delta == 0u) ++fist.own; else ++fist.moved;
        }
        if (eqs) {
            if (delta == 0u) ++eqst.own; else ++eqst.moved;
        }
        if (attr) {
            if (delta == 0u) ++ast.own; else ++ast.moved;
        }
        if (dbf) {
            if (delta == 0u) ++dst.own; else ++dst.moved;
        }
        if (minv) {
            if (delta == 0u) ++mst.own; else ++mst.moved;
        }
        if (rays) {
            if (delta == 0u) ++ryst.own; else ++ryst.moved;
        }
        if (sins) {
            if (delta == 0u) ++sst.own; else ++sst.moved;
        }
        if (bs != NULL) {
            if (delta == 0u) ++bs->own; else ++bs->moved;
        }
        if (aabbs) {
            if (delta == 0u) ++abst.own; else ++abst.moved;
        }
        if (steer) {
            if (delta == 0u) ++stst.own; else ++stst.moved;
        }
        if (vfsf) {
            if (delta == 0u) ++vfst.own; else ++vfst.moved;
        }
        if (vfs) {
            if (delta == 0u) ++vrst.own; else ++vrst.moved;
        }
        if (nins) {
            if (delta == 0u) ++nist.own; else ++nist.moved;
        }
        if (str8) {
            if (delta == 0u) ++s8st.own; else ++s8st.moved;
        }
        if (wstr) {
            if (delta == 0u) ++wsst.own; else ++wsst.moved;
        }
        for (i = 0u; i < g_nruns; ++i) { /* a pattern around the ranges */
            uint32_t a;
            for (a = g_runs[i].lo; a < g_runs[i].hi; a += 4u) native_wr32(a, rnd());
        }
        for (i = 0u; i < h.n_ranges; ++i) {
            if (rg[i]->flags & NATIVE_RANGE_IMAGE) { /* a page of the image this process has mapped with its bytes */
                const uint32_t page = rg[i]->addr & ~0xfffu;
                if ((page != TABLE_PAGE && page != FRUSTUM_SIGN_PAGE && page != PAIRS_RDATA_A && page != PAIRS_RDATA_B &&
                     page != MINV_MONE_PAGE && page != MINV_EPS_PAGE && page != RAYS_RDATA && page != BINDS_PAGE) ||
                    (uint64_t)rg[i]->addr + rg[i]->len > page + 0x1000u || memcmp(NATIVE_GP(rg[i]->addr), bytes[i], rg[i]->len) != 0) {
                    image_ok = 0;
                }
            } else if (rg[i]->flags & NATIVE_RANGE_FIXED) { /* .data variables, at their own addresses in this process's pages */
                const uint64_t a = rg[i]->addr, e = a + rg[i]->len;
                if ((a >= PAIRS_GLOBALS && e <= PAIRS_GLOBALS + 0x2000u) || (a >= PAIRS_T_LO && e <= PAIRS_T_HI) ||
                    (a >= RAYS_GLOBALS && e <= RAYS_GLOBALS + 0x1000u) || (a >= FORCE_PAGE && e <= FORCE_PAGE + 0x1000u) ||
                    (a >= VFS_BSS_VEC && e <= VFS_BSS_VEC + 0x1000u) || (a >= VFS_BSS_TLS && e <= VFS_BSS_TLS + 0x1000u) ||
                    (a >= VFS_BSS_LO && e <= VFS_BSS_HI) || (a >= STR_TERM_PAGE && e <= STR_TERM_PAGE + 0x1000u)) {
                    memcpy(NATIVE_GP(rg[i]->addr), bytes[i], rg[i]->len);
                } else {
                    image_ok = 0;
                }
            } else {
                memcpy(NATIVE_GP(rg[i]->addr + delta), bytes[i], rg[i]->len);
            }
        }
        memset(g_in, 0, sizeof g_in);
        for (i = 0u; i < 8u; ++i) g_in[i] = h.r[i];
        g_esp0 = h.r[4] + delta;
        for (i = 0u; i < h.n_ptrs; ++i) {
            if (ptr[i].kind == NATIVE_PTR_REG && ptr[i].where < 8u && ptr[i].where != 4u && g_in[ptr[i].where] != 0u) {
                g_in[ptr[i].where] += delta;
            } else if (ptr[i].kind == NATIVE_PTR_MEM) {
                uint32_t at = ptr[i].where + delta, v = native_rd32(at);
                if (v != 0u) native_wr32(at, v + delta);
            }
        }
        for (i = 0u; i < h.n_ranges; ++i) { /* a slot the function calls through: this process's stub */
            if ((rg[i]->flags & NATIVE_RANGE_VCALL) && rg[i]->len == 4u) {
                native_wr32(rg[i]->addr + delta, (steer || vfs) ? (uint32_t)(uintptr_t)&seg_stop : (uint32_t)(uintptr_t)&pairs_vcall);
            }
        }
        g_in[4] = 0u;
        memset(g_fx_in, 0, sizeof g_fx_in);
        memcpy(g_fx_in, h.fx, 160u);
        memcpy(g_fx_in + 24, &h.mxcsr, 4u);
        memset(g_fx_in + 28, 0, 4u);
        memcpy(g_fx_in + 160, h.xmm, 128u);
        g_fx_mode = 1u;
        g_target = h.entry;
        runs_copy(0);
        sprintf(head, "%08x recorded call %u (thread %u): esp0=0x%08x ecx=0x%08x, %u ranges, %s by 0x%08x, fcw %04x mxcsr %04x",
                h.entry, h.call, h.thread, h.r[4], h.r[1], h.n_ranges, delta == 0u ? "at its own addresses" : "moved",
                delta, (uint32_t)h.fx[0] | (uint32_t)h.fx[1] << 8, h.mxcsr);
        if (!image_ok) {
            ++s->image_differs;
            ++s->mismatches;
            tst.image_differs += tiles;
            tst.mismatches += tiles;
            bst.image_differs += blend;
            bst.mismatches += blend;
            fst.image_differs += frus;
            fst.mismatches += frus;
            pst.image_differs += pairs;
            pst.mismatches += pairs;
            lst.image_differs += bilin;
            lst.mismatches += bilin;
            fist.image_differs += fnd;
            fist.mismatches += fnd;
            eqst.image_differs += eqs;
            eqst.mismatches += eqs;
            ast.image_differs += attr;
            ast.mismatches += attr;
            dst.image_differs += dbf;
            dst.mismatches += dbf;
            mst.image_differs += minv;
            mst.mismatches += minv;
            ryst.image_differs += rays;
            ryst.mismatches += rays;
            sst.image_differs += sins;
            sst.mismatches += sins;
            if (bs != NULL) {
                ++bs->image_differs;
                ++bs->mismatches;
            }
            abst.image_differs += aabbs;
            abst.mismatches += aabbs;
            stst.image_differs += steer;
            stst.mismatches += steer;
            vfst.image_differs += vfsf;
            vfst.mismatches += vfsf;
            vrst.image_differs += vfs;
            vrst.mismatches += vfs;
            nist.image_differs += nins;
            nist.mismatches += nins;
            s8st.image_differs += str8;
            s8st.mismatches += str8;
            wsst.image_differs += wstr;
            wsst.mismatches += wstr;
            rep("  its recorded bytes of the image are not this image's\n");
            rep_print(head);
        } else if (tiles) {
            rec_tiles(&h, head, &tst);
        } else if (blend) {
            rec_blend(&h, head, &bst);
        } else if (frus) {
            rec_frustum(&h, head, &fst);
        } else if (pairs) {
            rec_pairs(&h, head, &pst);
        } else if (bilin) {
            rec_bilin(&h, head, &lst);
        } else if (fnd) {
            rec_find(&h, head, &fist);
        } else if (eqs) {
            rec_eq(&h, head, &eqst);
        } else if (attr) {
            rec_attr(&h, head, &ast);
        } else if (dbf) {
            rec_dbfind(&h, head, &dst);
        } else if (minv) {
            rec_minv(&h, head, &mst);
        } else if (rays) {
            rec_rays(&h, head, &ryst);
        } else if (sins) {
            rec_sins(&h, head, &sst);
        } else if (bs != NULL) {
            rec_binds(&h, head, bs);
        } else if (aabbs) {
            rec_aabb(&h, head, &abst);
        } else if (steer) {
            rec_steer(&h, head, &stst);
        } else if (vfsf) {
            rec_vfs_find(&h, head, &vfst);
        } else if (vfs) {
            rec_vfs(&h, delta, head, &vrst);
        } else if (nins) {
            rec_nins(&h, head, &nist);
        } else if (str8) {
            rec_str8(&h, head, &s8st);
        } else if (wstr) {
            rec_wstr(&h, head, &wsst);
        } else if (h.entry == DXT_ENTRY) {
            rec_dxt(&h, head, s);
        } else {
            rec_cells(&h, head, s);
        }
        g_fx_mode = 0u;
        memcpy(NATIVE_GP(TABLE_PAGE), g_table_pristine, 4096u);
        rec_unmap();
        free(rg);
        free((void *)bytes);
    }
    fclose(f);
    free(buf);
    for (fi = 0; fi < 2; ++fi) {
        const rec_stats *s = &st[fi];
        printf("recorded %s: %d cases, %d mismatches, %d compared, %d handed back to the lifted body, %d at their own "
               "addresses, %d moved, %d not mapped\n", fi == 0 ? "0x1156a650" : "0x1018ce70", s->cases, s->mismatches,
               s->compared, s->handed_back, s->own, s->moved, s->unmapped);
        printf("RESULT original recorded %s cases=%d mismatches=%d compared=%d handed_back=%d own=%d moved=%d unmapped=%d "
               "image_differs=%d with_blocks=%d blocks=%llu grows=%d appends=%d\n", fi == 0 ? "1156a650" : "1018ce70",
               s->cases, s->mismatches, s->compared, s->handed_back, s->own, s->moved, s->unmapped, s->image_differs,
               s->with_blocks, s->blocks, s->grows, s->appends);
    }
    printf("recorded 0x1156d710: %d cases, %d mismatches, %d compared, %d faulted alike, %d handed back to the lifted body, %d at their own "
           "addresses, %d moved, %d not mapped\n", tst.cases, tst.mismatches, tst.compared, tst.raised, tst.handed_back, tst.own, tst.moved,
           tst.unmapped);
    printf("RESULT original recorded 1156d710 cases=%d mismatches=%d compared=%d raised=%d handed_back=%d own=%d moved=%d unmapped=%d "
           "image_differs=%d at_mapped_a=%d at_pushed_a=%d at_mapped_b=%d at_pushed_b=%d done=%d push=%d count=%d grows=%d "
           "texels=%llu pushes=%llu\n", tst.cases, tst.mismatches, tst.compared, tst.raised, tst.handed_back, tst.own, tst.moved, tst.unmapped,
           tst.image_differs, tst.at[0], tst.at[1], tst.at[2], tst.at[3], tst.stop[0], tst.stop[1], tst.stop[2], tst.grows,
           tst.texels, tst.pushes);
    printf("recorded 0x11357e10: %d cases, %d mismatches, %d compared, %d handed back to the lifted body, %d at their own "
           "addresses, %d moved, %d not mapped\n", bst.cases, bst.mismatches, bst.compared, bst.handed_back, bst.own, bst.moved,
           bst.unmapped);
    printf("RESULT original recorded 11357e10 cases=%d mismatches=%d compared=%d handed_back=%d own=%d moved=%d unmapped=%d "
           "image_differs=%d no_rows=%d no_elements=%d rows=%llu elements=%llu\n", bst.cases, bst.mismatches, bst.compared,
           bst.handed_back, bst.own, bst.moved, bst.unmapped, bst.image_differs, bst.no_rows, bst.no_elements, bst.rows,
           bst.elements);
    printf("recorded 0x11448aa0: %d cases, %d mismatches, %d compared, %d handed back to the lifted body, %d at their own "
           "addresses, %d moved, %d not mapped\n", fst.cases, fst.mismatches, fst.compared, fst.handed_back, fst.own, fst.moved,
           fst.unmapped);
    printf("RESULT original recorded 11448aa0 cases=%d mismatches=%d compared=%d handed_back=%d own=%d moved=%d unmapped=%d "
           "image_differs=%d no_frustums=%d frustums=%llu tested=%llu planes=%llu\n", fst.cases, fst.mismatches, fst.compared,
           fst.handed_back, fst.own, fst.moved, fst.unmapped, fst.image_differs, fst.no_frustums, fst.frustums, fst.tested,
           fst.planes);
    printf("recorded 0x1038a6a0: %d cases, %d mismatches, %d compared, %d faulted alike, %d declined, %d at their own "
           "addresses, %d moved, %d not mapped\n", pst.cases, pst.mismatches, pst.compared, pst.raised, pst.declined, pst.own,
           pst.moved, pst.unmapped);
    printf("RESULT original recorded 1038a6a0 cases=%d mismatches=%d compared=%d raised=%d handed_back=%d own=%d moved=%d "
           "unmapped=%d image_differs=%d from_entry=%d from_push=%d from_pair=%d from_kind8=%d ret=%d at_pair=%d at_push=%d "
           "at_kind8=%d at_other=%d grows=%d entries=%llu appended=%llu pairs=%llu\n", pst.cases, pst.mismatches, pst.compared,
           pst.raised, pst.declined, pst.own, pst.moved, pst.unmapped, pst.image_differs, pst.at[0], pst.at[1], pst.at[2],
           pst.at[3], pst.stop[0], pst.stop[1], pst.stop[2], pst.stop[3], pst.stop[4], pst.grows, pst.entries, pst.appended,
           pst.pairs);
    printf("recorded 0x103c0230: %d cases, %d mismatches, %d compared, %d handed back to the lifted body (%d ST7 in use), "
           "%d faulted alike, %d at their own addresses, %d moved, %d not mapped\n", lst.cases, lst.mismatches, lst.compared,
           lst.declined, lst.st7, lst.raised, lst.own, lst.moved, lst.unmapped);
    printf("RESULT original recorded 103c0230 cases=%d mismatches=%d compared=%d raised=%d handed_back=%d own=%d moved=%d "
           "unmapped=%d image_differs=%d st7=%d\n", lst.cases, lst.mismatches, lst.compared, lst.raised, lst.declined,
           lst.own, lst.moved, lst.unmapped, lst.image_differs, lst.st7);
    printf("recorded 0x100ff8f0: %d cases, %d mismatches, %d compared (%d found, %d not found), %d handed back to the "
           "lifted body, %d at their own addresses, %d moved, %d not mapped\n", fist.cases, fist.mismatches, fist.compared,
           fist.found, fist.not_found, fist.handed_back, fist.own, fist.moved, fist.unmapped);
    printf("RESULT original recorded 100ff8f0 cases=%d mismatches=%d compared=%d raised=%d handed_back=%d own=%d moved=%d "
           "unmapped=%d image_differs=%d found=%d not_found=%d\n", fist.cases, fist.mismatches, fist.compared, fist.raised,
           fist.handed_back, fist.own, fist.moved, fist.unmapped, fist.image_differs, fist.found, fist.not_found);
    printf("recorded 0x100f28a0: %d cases, %d mismatches, %d compared (%d equal, %d not), %d handed back to the lifted body, "
           "%d at their own addresses, %d moved, %d not mapped\n", eqst.cases, eqst.mismatches, eqst.compared, eqst.equal,
           eqst.differ, eqst.handed_back, eqst.own, eqst.moved, eqst.unmapped);
    printf("RESULT original recorded 100f28a0 cases=%d mismatches=%d compared=%d raised=%d handed_back=%d own=%d moved=%d "
           "unmapped=%d image_differs=%d equal=%d differ=%d\n", eqst.cases, eqst.mismatches, eqst.compared, eqst.raised,
           eqst.handed_back, eqst.own, eqst.moved, eqst.unmapped, eqst.image_differs, eqst.equal, eqst.differ);
    printf("recorded 0x10d99350: %d cases, %d mismatches, %d compared (%d with the bit), %d handed back to the lifted body, "
           "%d faulted alike, %d at their own addresses, %d moved, %d not mapped\n", ast.cases, ast.mismatches, ast.compared,
           ast.hits, ast.handed_back, ast.raised, ast.own, ast.moved, ast.unmapped);
    printf("RESULT original recorded 10d99350 cases=%d mismatches=%d compared=%d raised=%d handed_back=%d own=%d moved=%d "
           "unmapped=%d image_differs=%d hits=%d\n", ast.cases, ast.mismatches, ast.compared, ast.raised, ast.handed_back,
           ast.own, ast.moved, ast.unmapped, ast.image_differs, ast.hits);
    printf("recorded 0x10d9a080: %d cases, %d mismatches, %d compared (%d found), %d handed back to the lifted body, "
           "%d faulted alike, %d at their own addresses, %d moved, %d not mapped\n", dst.cases, dst.mismatches, dst.compared,
           dst.hits, dst.handed_back, dst.raised, dst.own, dst.moved, dst.unmapped);
    printf("RESULT original recorded 10d9a080 cases=%d mismatches=%d compared=%d raised=%d handed_back=%d own=%d moved=%d "
           "unmapped=%d image_differs=%d found=%d\n", dst.cases, dst.mismatches, dst.compared, dst.raised, dst.handed_back,
           dst.own, dst.moved, dst.unmapped, dst.image_differs, dst.hits);
    printf("recorded 0x11450ea0: %d cases, %d mismatches, %d compared, %d handed back to the lifted body, %d at their own "
           "addresses, %d moved, %d not mapped\n", mst.cases, mst.mismatches, mst.compared, mst.handed_back, mst.own, mst.moved,
           mst.unmapped);
    printf("RESULT original recorded 11450ea0 cases=%d mismatches=%d compared=%d handed_back=%d own=%d moved=%d unmapped=%d "
           "image_differs=%d identity=%d inverse=%d tiny=%d inv_p=%d inv_v=%d inv_m=%d stored1=%d stored2=%d\n", mst.cases,
           mst.mismatches, mst.compared, mst.handed_back, mst.own, mst.moved, mst.unmapped, mst.image_differs, mst.path[0],
           mst.path[1], mst.path[2], mst.inverses[0], mst.inverses[1], mst.inverses[2], mst.stored[0], mst.stored[1]);
    printf("recorded 0x113e1550: %d cases, %d mismatches, %d compared, %d faulted alike, %d declined, %d at their own "
           "addresses, %d moved, %d not mapped\n", ryst.cases, ryst.mismatches, ryst.compared, ryst.raised, ryst.declined,
           ryst.own, ryst.moved, ryst.unmapped);
    printf("RESULT original recorded 113e1550 cases=%d mismatches=%d compared=%d raised=%d handed_back=%d own=%d moved=%d "
           "unmapped=%d image_differs=%d from_entry=%d from_height=%d from_displace=%d ret=%d at_height=%d at_displace=%d "
           "at_other=%d rows=%llu near=%llu far=%llu simple=%llu\n", ryst.cases, ryst.mismatches, ryst.compared, ryst.raised,
           ryst.declined, ryst.own, ryst.moved, ryst.unmapped, ryst.image_differs, ryst.at[0], ryst.at[1], ryst.at[2],
           ryst.stop[0], ryst.stop[1], ryst.stop[2], ryst.stop[3], ryst.rows, ryst.near_pts, ryst.far_pts, ryst.simple_pts);
    printf("recorded 0x1033fd90: %d cases, %d mismatches, %d compared (%d ran to the ret, %d handed back at 0x1033fef0; %llu "
           "cells), %d faulted alike, %d declined by the core, %d by the FP state, %d at their own addresses, %d moved, %d not "
           "mapped\n", sst.cases, sst.mismatches, sst.compared, sst.done, sst.handed_back, sst.cells, sst.raised, sst.declined,
           sst.fp, sst.own, sst.moved, sst.unmapped);
    printf("RESULT original recorded 1033fd90 cases=%d mismatches=%d compared=%d raised=%d handed_back=%d own=%d moved=%d "
           "unmapped=%d image_differs=%d declined=%d fp=%d done=%d cells=%llu\n", sst.cases, sst.mismatches, sst.compared,
           sst.raised, sst.handed_back, sst.own, sst.moved, sst.unmapped, sst.image_differs, sst.declined, sst.fp, sst.done,
           sst.cells);
    for (fi = 0; fi < 2; ++fi) {
        const binds_stats *b = fi == 0 ? &rbst : &cbst;
        printf("recorded 0x%s: %d cases, %d mismatches, %d compared (%d to the ret, %d handed back at a %s, %d at %s), %d faulted "
               "alike, %d handed back to the lifted body, %d at their own addresses, %d moved, %d not mapped\n",
               fi == 0 ? "11464310" : "11464040", b->cases, b->mismatches, b->compared, b->at_ret, b->at_top,
               fi == 0 ? "binding" : "slot", b->at_other, fi == 0 ? "a tail slot" : "an update", b->raised, b->handed_back,
               b->own, b->moved, b->unmapped);
        printf("RESULT original recorded %s cases=%d mismatches=%d compared=%d raised=%d handed_back=%d own=%d moved=%d "
               "unmapped=%d image_differs=%d ret=%d at_top=%d at_other=%d from_resume=%d units=%llu\n",
               fi == 0 ? "11464310" : "11464040", b->cases, b->mismatches, b->compared, b->raised, b->handed_back, b->own,
               b->moved, b->unmapped, b->image_differs, b->at_ret, b->at_top, b->at_other, b->from_resume, b->units);
    }
    printf("recorded 0x11456d10: %d cases, %d mismatches, %d compared (returned at 0x11456df0/0x11456dff/0x11456f15/0x11456f08 "
           "%d/%d/%d/%d), %d handed back to the lifted body, %d faulted alike, %d at their own addresses, %d moved, %d not "
           "mapped\n", abst.cases, abst.mismatches, abst.compared, abst.exits[0], abst.exits[1], abst.exits[2], abst.exits[3],
           abst.declined, abst.raised, abst.own, abst.moved, abst.unmapped);
    printf("RESULT original recorded 11456d10 cases=%d mismatches=%d compared=%d raised=%d handed_back=%d own=%d moved=%d "
           "unmapped=%d image_differs=%d exit_df0=%d exit_dff=%d exit_f15=%d exit_f08=%d planes=%llu\n", abst.cases,
           abst.mismatches, abst.compared, abst.raised, abst.declined, abst.own, abst.moved, abst.unmapped, abst.image_differs,
           abst.exits[0], abst.exits[1], abst.exits[2], abst.exits[3], abst.planes);
    printf("recorded 0x10340da0: %d cases, %d mismatches, %d compared (from the entry %d, from a return %d; ended at a call "
           "%d, at the ret %d), %d handed back to the lifted body (ST7 in use), %d raised, %d at their own addresses, %d "
           "moved, %d not mapped\n", stst.cases, stst.mismatches, stst.compared, stst.from[0], stst.cases - stst.unmapped - stst.from[0],
           stst.ends[NATIVE_STEER_END_CALL], stst.ends[NATIVE_STEER_END_RET], stst.declined, stst.raised, stst.own, stst.moved,
           stst.unmapped);
    printf("RESULT original recorded 10340da0 cases=%d mismatches=%d compared=%d raised=%d handed_back=%d own=%d moved=%d "
           "unmapped=%d image_differs=%d from_entry=%d ret=%d\n", stst.cases, stst.mismatches, stst.compared, stst.raised,
           stst.declined, stst.own, stst.moved, stst.unmapped, stst.image_differs, stst.from[0], stst.ends[NATIVE_STEER_END_RET]);
    printf("recorded 0x112c1130: %d cases, %d mismatches, %d compared (%d found), %d handed back to the lifted body, "
           "%d faulted alike, %d at their own addresses, %d moved, %d not mapped\n", vfst.cases, vfst.mismatches, vfst.compared,
           vfst.hits, vfst.handed_back, vfst.raised, vfst.own, vfst.moved, vfst.unmapped);
    printf("RESULT original recorded 112c1130 cases=%d mismatches=%d compared=%d raised=%d handed_back=%d own=%d moved=%d "
           "unmapped=%d image_differs=%d found=%d\n", vfst.cases, vfst.mismatches, vfst.compared, vfst.raised, vfst.handed_back,
           vfst.own, vfst.moved, vfst.unmapped, vfst.image_differs, vfst.hits);
    printf("recorded 0x112da500: %d cases, %d mismatches, %d compared (from the entry %d, from a return %d; ended at a call "
           "%d, at the ret %d), %d declined, %d raised, %d at their own addresses, %d moved, %d not mapped\n", vrst.cases,
           vrst.mismatches, vrst.compared, vrst.from[0], vrst.cases - vrst.unmapped - vrst.from[0],
           vrst.ends[NATIVE_VFS_END_CALL], vrst.ends[NATIVE_VFS_END_RET], vrst.declined, vrst.raised, vrst.own, vrst.moved,
           vrst.unmapped);
    vfs_print_probes(&vrst);
    printf("RESULT original recorded 112da500 cases=%d mismatches=%d compared=%d raised=%d handed_back=%d own=%d moved=%d "
           "unmapped=%d image_differs=%d from_entry=%d ret=%d probe_key=%d probe_empty=%d probe_wrapped=%d probe_full=%d\n",
           vrst.cases, vrst.mismatches, vrst.compared, vrst.raised, vrst.declined, vrst.own, vrst.moved, vrst.unmapped,
           vrst.image_differs, vrst.from[0], vrst.ends[NATIVE_VFS_END_RET], vrst.probes[0] + vrst.probes[2],
           vrst.probes[1] + vrst.probes[3], vrst.probes[2] + vrst.probes[3], vrst.probes[4]);
    printf("recorded 0x112ddee0: %d cases, %d mismatches, %d compared (%d hits, %d inserts), %d handed back, %d faulted "
           "alike, %d at their own addresses, %d moved, %d not mapped\n", nist.cases, nist.mismatches, nist.compared,
           nist.hits, nist.inserts, nist.handed_back, nist.raised, nist.own, nist.moved, nist.unmapped);
    printf("RESULT original recorded 112ddee0 cases=%d mismatches=%d compared=%d raised=%d handed_back=%d own=%d moved=%d "
           "unmapped=%d image_differs=%d hits=%d inserts=%d\n", nist.cases, nist.mismatches, nist.compared, nist.raised,
           nist.handed_back, nist.own, nist.moved, nist.unmapped, nist.image_differs, nist.hits, nist.inserts);
    printf("recorded 0x100ef2c0: %d cases, %d mismatches, %d compared (from entry %d, from resume %d), %d declined, %d raised, "
           "%d own, %d moved, %d not mapped\n", s8st.cases, s8st.mismatches, s8st.compared, s8st.from[0], s8st.from[1],
           s8st.declined, s8st.raised, s8st.own, s8st.moved, s8st.unmapped);
    printf("RESULT original recorded 100ef2c0 cases=%d mismatches=%d compared=%d raised=%d handed_back=%d own=%d moved=%d "
           "unmapped=%d image_differs=%d\n", s8st.cases, s8st.mismatches, s8st.compared, s8st.raised, s8st.declined,
           s8st.own, s8st.moved, s8st.unmapped, s8st.image_differs);
    printf("recorded 0x100ef330: %d cases, %d mismatches, %d compared (from entry %d, from resume %d), %d declined, %d raised, "
           "%d own, %d moved, %d not mapped\n", wsst.cases, wsst.mismatches, wsst.compared, wsst.from[0], wsst.from[1],
           wsst.declined, wsst.raised, wsst.own, wsst.moved, wsst.unmapped);
    printf("RESULT original recorded 100ef330 cases=%d mismatches=%d compared=%d raised=%d handed_back=%d own=%d moved=%d "
           "unmapped=%d image_differs=%d\n", wsst.cases, wsst.mismatches, wsst.compared, wsst.raised, wsst.declined,
           wsst.own, wsst.moved, wsst.unmapped, wsst.image_differs);
    printf("recorded file %s: %u records read, %u of other functions, %u cut short at the end\n", path, n, other, partial);
    return st[0].mismatches == 0 && st[1].mismatches == 0 && st[0].unmapped == 0 && st[1].unmapped == 0 &&
           tst.mismatches == 0 && tst.unmapped == 0 && bst.mismatches == 0 && bst.unmapped == 0 && fst.mismatches == 0 &&
                   fst.unmapped == 0 && pst.mismatches == 0 && pst.unmapped == 0 && lst.mismatches == 0 && lst.unmapped == 0 &&
                   fist.mismatches == 0 && fist.unmapped == 0 && eqst.mismatches == 0 && eqst.unmapped == 0 &&
                   ast.mismatches == 0 && ast.unmapped == 0 && dst.mismatches == 0 && dst.unmapped == 0 &&
                   mst.mismatches == 0 && mst.unmapped == 0 && ryst.mismatches == 0 && ryst.unmapped == 0 &&
                   sst.mismatches == 0 && sst.unmapped == 0 && rbst.mismatches == 0 && rbst.unmapped == 0 &&
                   cbst.mismatches == 0 && cbst.unmapped == 0 && abst.mismatches == 0 && abst.unmapped == 0 &&
                   stst.mismatches == 0 && stst.unmapped == 0 && vfst.mismatches == 0 && vfst.unmapped == 0 &&
                   vrst.mismatches == 0 && vrst.unmapped == 0 && nist.mismatches == 0 && nist.unmapped == 0 &&
                   s8st.mismatches == 0 && s8st.unmapped == 0 && wsst.mismatches == 0 && wsst.unmapped == 0
               ? 0
               : 1;
}

/* ==== main ============================================================================================= */
int main(int argc, char **argv) {
    static const uint8_t dxt_head[6] = {0x81u, 0xecu, 0x98u, 0x00u, 0x00u, 0x00u}; /* sub esp, 0x98 */
    static const uint8_t cells_head[6] = {0x55u, 0x8bu, 0xecu, 0x83u, 0xe4u, 0xf8u}; /* push ebp; mov ebp, esp; and esp, -8 */
    static const uint8_t ret4[3] = {0xc2u, 0x04u, 0x00u}, retc[3] = {0xc2u, 0x0cu, 0x00u}, ret8[3] = {0xc2u, 0x08u, 0x00u};
    static const uint8_t tiles_head[8] = {0x83u, 0xecu, 0x10u, 0x53u, 0x8bu, 0x5cu, 0x24u, 0x18u}; /* sub esp, 0x10; push ebx; mov ebx, [esp+0x18] */
    static const uint8_t push_head[4] = {0x56u, 0x8bu, 0xf1u, 0x57u};                              /* push esi; mov esi, ecx; push edi */
    static const uint8_t blend_head[7] = {0x83u, 0xecu, 0x1cu, 0x53u, 0x56u, 0x8bu, 0xf1u}; /* sub esp, 0x1c; push ebx; push esi; mov esi, ecx */
    static const uint8_t blend_call[5] = {0xe8u, 0x7eu, 0xd2u, 0xdbu, 0xfeu};             /* 0x11357e1d call 0x101150a0 */
    static const uint8_t frustum_head[6] = {0x83u, 0xecu, 0x34u, 0x83u, 0xb9u, 0x88u}; /* sub esp, 0x34; cmp dword [ecx+0x88], */
    static const uint8_t frustum_call[3] = {0xffu, 0x50u, 0x58u};                     /* 0x11448b5e call [eax+0x58] */
    static const uint8_t ret14[3] = {0xc2u, 0x14u, 0x00u};
    static const uint8_t pairs_head[7] = {0x83u, 0xecu, 0x34u, 0x56u, 0x57u, 0x8bu, 0xf9u}; /* sub esp, 0x34; push esi; push edi; mov edi, ecx */
    static const uint8_t a450_head[6] = {0x83u, 0xecu, 0x10u, 0x53u, 0x55u, 0x56u}; /* sub esp, 0x10; push ebx; push ebp; push esi */
    static const uint8_t segs_head[3] = {0x83u, 0xecu, 0x08u};                       /* sub esp, 8 */
    static const uint8_t ret1[1] = {0xc3u};
    static const uint8_t bilin_head[7] = {0x83u, 0xecu, 0x0cu, 0x8bu, 0x54u, 0x24u, 0x10u}; /* sub esp, 0xc; mov edx, [esp+0x10] */
    static const uint8_t one[4] = {0x00u, 0x00u, 0x80u, 0x3fu};                              /* 1.0f at 0x1173e2d0 */
    static const uint8_t minv_head[6] = {0x55u, 0x8bu, 0xecu, 0x83u, 0xe4u, 0xf0u}; /* push ebp; mov ebp, esp; and esp, -16 */
    static const uint8_t minv_vcall[6] = {0xffu, 0x90u, 0xecu, 0x00u, 0x00u, 0x00u}; /* 0x114510e3 call [eax+0xec] */
    static const uint8_t minv_call_a[5] = {0xe8u, 0xbbu, 0xe2u, 0xf8u, 0xffu};       /* 0x114526d0 call 0x113e0990 */
    static const uint8_t minv_call_b[5] = {0xe8u, 0x9bu, 0xe2u, 0xf8u, 0xffu};       /* 0x114526f0 call 0x113e0990 */
    static const uint8_t retc_[3] = {0xc2u, 0x0cu, 0x00u};
    static const uint8_t minv_leaf[10] = {0x8bu, 0x41u, 0x0cu, 0xffu, 0x41u, 0x10u, 0xffu, 0x40u, 0x24u, 0xc3u}; /* 0x115b4c90 */
    static const uint8_t minv_sign[4] = {0x00u, 0x00u, 0x00u, 0x80u}, minv_thr[4] = {0x6fu, 0x12u, 0x83u, 0x3au};
    static const uint8_t minv_eps[4] = {0x00u, 0x00u, 0x80u, 0x00u}, minv_mone[4] = {0x00u, 0x00u, 0x80u, 0xbfu};
    static const uint8_t minv_abs[16] = {0xffu, 0xffu, 0xffu, 0x7fu, 0xffu, 0xffu, 0xffu, 0x7fu,
                                         0xffu, 0xffu, 0xffu, 0x7fu, 0xffu, 0xffu, 0xffu, 0x7fu};
    minv_stats mst;
    static const uint8_t rays_head[8] = {0x55u, 0x8bu, 0xecu, 0x83u, 0xe4u, 0xf0u, 0x81u, 0xecu}; /* push ebp; mov ebp, esp; and esp, -16; sub esp, */
    static const uint8_t rays_call_h[5] = {0xe8u, 0xdcu, 0x77u, 0xf8u, 0xffu}; /* 0x113e17ef call 0x11368fd0 */
    static const uint8_t rays_call_w[5] = {0xe8u, 0x03u, 0x82u, 0xf7u, 0xffu}; /* 0x113e1878 call 0x11359a80 */
    static const uint8_t rays_limit[4] = {0x00u, 0x00u, 0x00u, 0x45u};          /* 2048.0f at 0x1175810c */
    rays_stats ryst;
    blend_stats bst;
    bilin_stats lst;
    frustum_stats fst;
    pairs_stats pst;
    find_stats fist;
    eq_stats eqst;
    attr_stats ast;
    dbfind_stats dst;
    static const uint8_t attr_head[7] = {0x8bu, 0x54u, 0x24u, 0x04u, 0x56u, 0x8bu, 0xf1u}; /* mov edx, [esp+4]; push esi; mov esi, ecx */
    static const uint8_t dbfind_head[8] = {0x8bu, 0x41u, 0x14u, 0x8bu, 0x49u, 0x10u, 0x56u, 0x57u}; /* mov eax, [ecx+0x14]; mov ecx, [ecx+0x10]; push esi; push edi */
    binds_stats rbst, cbst;
    static const uint8_t rbind_head[7] = {0x51u, 0x53u, 0x55u, 0x8bu, 0x6cu, 0x24u, 0x18u}; /* push ecx; push ebx; push ebp; mov ebp, [esp+0x18] */
    static const uint8_t cbind_head[7] = {0x83u, 0xecu, 0x10u, 0x8bu, 0x54u, 0x24u, 0x1cu}; /* sub esp, 0x10; mov edx, [esp+0x1c] */
    static const uint8_t cbind_call[2] = {0xffu, 0xd7u}; /* 0x11464131 call edi */
    aabb_stats abst;
    static const uint8_t aabb_head[7] = {0x8bu, 0x44u, 0x24u, 0x04u, 0x83u, 0xecu, 0x10u}; /* mov eax, [esp+4]; sub esp, 0x10 */
    static const uint8_t aabb_k[8] = {0x00u, 0x00u, 0x80u, 0x3eu, 0x00u, 0x00u, 0x00u, 0x3fu}; /* 0.25f, 0.5f at 0x1173e2c0 */
    static const uint8_t aabb_sign[4] = {0x00u, 0x00u, 0x00u, 0x80u};                          /* at 0x117453c0 */
    steer_stats stst;
    vfs_stats vrst;
    static const uint8_t steer_head[6] = {0x83u, 0xecu, 0x24u, 0x56u, 0x8bu, 0xf1u}; /* sub esp, 0x24; push esi; mov esi, ecx */
    vfs_find_stats vfst;
    static const uint8_t vfs_find_head[8] = {0x83u, 0xecu, 0x08u, 0x53u, 0x55u, 0x56u, 0x57u, 0xffu};
    static const uint8_t vfs_hash_head[8] = {0x51u, 0x8bu, 0x4cu, 0x24u, 0x08u, 0x33u, 0xc0u, 0x89u};
    static const uint8_t vfs_actor_bytes[4] = {0x8bu, 0x41u, 0x08u, 0xc3u};
    static const uint8_t vfs_name_bytes[3] = {0x8bu, 0x01u, 0xc3u};
    static const uint8_t vfs_copy_head[8] = {0x8bu, 0x44u, 0x24u, 0x04u, 0x8bu, 0x00u, 0x89u, 0x01u};
    static const uint8_t vfs_key_eq_head[8] = {0x8bu, 0x01u, 0x3bu, 0x44u, 0x24u, 0x04u, 0x0fu, 0x94u};
    static const uint8_t vfs_head[6] = {0x81u, 0xecu, 0x80u, 0x00u, 0x00u, 0x00u};   /* sub esp, 0x80 */
    nins_stats nist;
    static const uint8_t nins_head[7] = {0x83u, 0xecu, 0x10u, 0x53u, 0x55u, 0x56u, 0x57u}; /* sub esp, 0x10; push ebx; push ebp; push esi; push edi */
    static const uint8_t nins_hash_head[5] = {0x51u, 0x8bu, 0x4cu, 0x24u, 0x08u}; /* push ecx; mov ecx, [esp+8] */
    str_alloc_stats s8st, wsst;
    static const uint8_t str8_head[6] = {0x56u, 0x8bu, 0xf1u, 0x8bu, 0x06u, 0x89u}; /* push esi; mov esi, ecx; mov eax, [esi]; mov ... */
    static const uint8_t wstr_head[6] = {0x57u, 0x8bu, 0xf9u, 0x8bu, 0x07u, 0x89u}; /* push edi; mov edi, ecx; mov eax, [edi]; mov ... */
    static const uint8_t eq_head[8] = {0x8bu, 0x44u, 0x24u, 0x04u, 0x8bu, 0x54u, 0x24u, 0x08u}; /* mov eax, [esp+4]; mov edx, [esp+8] */
    static const uint8_t find_head[7] = {0x83u, 0xecu, 0x08u, 0x8bu, 0x44u, 0x24u, 0x0cu}; /* sub esp, 8; mov eax, [esp+0xc] */
    static const uint8_t table[16] = {0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0u, 0xf0u, 0x41u};
    static const uint8_t sins_head[9] = {0x83u, 0xecu, 0x14u, 0x53u, 0x8bu, 0xd9u, 0x55u, 0x56u, 0x57u}; /* sub esp, 0x14; push ebx; mov ebx, ecx; push ebp; push esi; push edi */
    sins_stats sst;
    dxt_stats ds;
    cells_stats cst;
    tiles_stats tst;
    FILE *f;
    const char *cov, *cases = NULL;
    int iters = 20000, it, tiles_only = 0;

    if (argc >= 3 && argc <= 4 && strcmp(argv[2], "tiles") == 0) { /* 0x1156d710's randomised cases alone */
        tiles_only = 1;
        iters = argc == 4 ? atoi(argv[3]) : iters;
    } else if (argc == 4 && strcmp(argv[2], "cases") == 0) {
        cases = argv[3];
    } else if (argc < 2 || argc > 3) {
        fprintf(stderr, "usage: %s <image.bin> [iterations per function]\n       %s <image.bin> cases <file>\n", argv[0],
                argv[0]);
        return 2;
    }
    if (argc == 3 && !tiles_only) {
        iters = atoi(argv[2]);
        if (iters <= 0) {
            fatal("bad iteration count '%s'", argv[2]);
        }
    }
    g_stack_top = commit_stack();
    f = fopen(argv[1], "rb");
    if (f == NULL) {
        fatal("cannot open %s", argv[1]);
    }
    map_fixed(DXT_ENTRY, TILES_HI, "0x1156a650 and 0x1156d710");
    map_fixed(CELLS_ENTRY, CELLS_END, "0x1018ce70");
    map_fixed(PUSH_LO, WSTR_HI, "0x100eaf40, 0x100ef2c0 and 0x100ef330");
    map_fixed(STR_TERM_PAGE, STR_TERM_PAGE + 0x1000u, "image page 0x11af4000 (.data)");
    map_fixed(DEVICE_PAGE, FORCE_PAGE + 0x1000u, "the pages of 0x120f5ccc, 0x120fb7b8 and 0x120ffa30"); /* one 64 KiB block */
    map_fixed(FREE_ENTRY, FIND_HI, "0x100f28a0, the 0x100fcc50/0x100fcc80 stubs and 0x100ff8f0"); /* from 0x100f0000 */
    map_fixed(TABLE_PAGE, TABLE_PAGE + 0x1000u, "image page 0x1173e000");
    map_fixed(BLEND_LO, NATIVE_RAYS_DISPLACE_FN + 6u, "0x11357e10 and the stub at 0x11359a80");
    map_fixed(FRUSTUM_LO, FRUSTUM_HI, "0x11448aa0");
    map_fixed(FRUSTUM_SIGN_PAGE, FRUSTUM_SIGN_PAGE + 0x1000u, "image page 0x11745000");
    map_fixed(PAIRS_LO, PAIRS_HI, "0x1038a450 and 0x1038a6a0");
    map_fixed(VPUSH_LO, VPUSH_HI, "0x101a2d50");
    map_fixed(SEGS_LO, NATIVE_RAYS_HEIGHT_FN + 6u, "0x11366550 and the stub at 0x11368fd0");
    map_fixed(BILIN_LO, BILIN_HI, "0x103c0230");
    map_fixed(ATTR_LO, DBFIND_HI, "0x10d99350 and 0x10d9a080");
    map_fixed(SINS_LO, SINS_HI, "0x1033fd90");
    map_fixed(BINDS_LO, BINDS_HI, "0x11464040, 0x11464310 and the jump table 0x1146442c");
    map_fixed(PAIRS_RDATA_A, MINV_EPS_PAGE + 0x1000u, "image pages 0x11750000-0x11758fff"); /* MINV_EPS_PAGE is RAYS_RDATA */
    map_fixed(PAIRS_RDATA_B, PAIRS_RDATA_B + 0x1000u, "image page 0x1176b000");
    map_fixed(PAIRS_GLOBALS, PAIRS_GLOBALS + 0x2000u, "image pages 0x11bd1000-0x11bd2fff (.data)");
    map_fixed(PAIRS_T_LO, PAIRS_T_HI, "image pages of 0x120351f0 (.data)");
    map_fixed(STEER_LO, STEER_CALL_A + 6u, "0x10340da0 and the stub at 0x10341c30");
    map_fixed(STEER_CALL_G, STEER_CALL_G + 6u, "the stub at 0x103751a0");
    map_fixed(0x10101a40u, NINS_CMP_HI, "0x112c1130, 0x112da500 and 0x112ddee0 callees/stubs in 0x10100000-0x10120fff");
    map_fixed(0x112a7550u, 0x112e3c60u + 6u, "0x112c1130, 0x112da500, 0x112ddee0 and 0x112a-0x112e stubs");
    map_fixed(0x116838eau, 0x11683a32u + 6u, "0x112da500 stubs in 0x11683000");
    map_fixed(VFS_BSS_VEC, VFS_BSS_VEC + 0x1000u, "image page 0x119e1000 (.bss)");
    map_fixed(VFS_BSS_TLS, VFS_BSS_TLS + 0x1000u, "image page 0x12125000 (.bss)");
    read_image(f, DXT_ENTRY, DXT_END - DXT_ENTRY);
    read_image(f, CELLS_ENTRY, CELLS_END - CELLS_ENTRY);
    read_image(f, FIND_LO, FIND_HI - FIND_LO);
    read_image(f, EQ_LO, EQ_HI - EQ_LO);
    read_image(f, TABLE_PAGE, 0x1000u);
    read_image(f, TILES_LO, TILES_HI - TILES_LO);
    read_image(f, PUSH_LO, PUSH_HI - PUSH_LO);
    read_image(f, STR8_LO, WSTR_HI - STR8_LO);
    read_image(f, BLEND_LO, BLEND_HI - BLEND_LO);
    read_image(f, FRUSTUM_LO, FRUSTUM_HI - FRUSTUM_LO);
    read_image(f, FRUSTUM_SIGN_PAGE, 0x1000u);
    read_image(f, PAIRS_LO, PAIRS_HI - PAIRS_LO);
    read_image(f, VPUSH_LO, VPUSH_HI - VPUSH_LO);
    read_image(f, SEGS_LO, SEGS_HI - SEGS_LO);
    read_image(f, BILIN_LO, BILIN_HI - BILIN_LO);
    read_image(f, ATTR_LO, ATTR_HI - ATTR_LO);
    read_image(f, DBFIND_LO, DBFIND_HI - DBFIND_LO);
    read_image(f, SINS_LO, SINS_HI - SINS_LO);
    read_image(f, BINDS_LO, BINDS_HI - BINDS_LO);
    read_image(f, PAIRS_RDATA_A, 0x1000u);
    read_image(f, PAIRS_RDATA_B, 0x1000u);
    map_fixed(MINV_LO, AABB_HI, "0x11450ea0 and 0x11456d10"); /* one 64 KiB block */
    map_fixed(NATIVE_MINV_LEAF, MINV_LEAF_HI, "0x115b4c90");
    map_fixed(NATIVE_MINV_EXIT, RAYS_HI, "the 0x113e0990 stub and 0x113e1550"); /* one 64 KiB block */
    read_image(f, MINV_LO, MINV_HI - MINV_LO);
    read_image(f, AABB_LO, AABB_HI - AABB_LO);
    read_image(f, NATIVE_MINV_LEAF, MINV_LEAF_HI - NATIVE_MINV_LEAF);
    read_image(f, MINV_MONE_PAGE, 0x1000u);
    read_image(f, MINV_EPS_PAGE, 0x1000u);
    read_image(f, RAYS_LO, RAYS_HI - RAYS_LO);
    read_image(f, RAYS_RDATA, 0x1000u);
    read_image(f, STEER_LO, STEER_HI - STEER_LO);
    read_image(f, VFS_FIND_LO, VFS_FIND_HI - VFS_FIND_LO);
    read_image(f, VFS_HASH_LO, VFS_HASH_HI - VFS_HASH_LO);
    read_image(f, VFS_GET_ACTOR_LO, VFS_GET_ACTOR_HI - VFS_GET_ACTOR_LO);
    read_image(f, VFS_GET_NAME_LO, VFS_GET_NAME_HI - VFS_GET_NAME_LO);
    read_image(f, VFS_COPY_LO, VFS_COPY_HI - VFS_COPY_LO);
    read_image(f, VFS_KEY_EQ_LO, VFS_KEY_EQ_HI - VFS_KEY_EQ_LO);
    read_image(f, VFS_LO, VFS_HI - VFS_LO);
    read_image(f, NINS_ALLOC_LO, NINS_ALLOC_HI - NINS_ALLOC_LO);
    read_image(f, NINS_LO, NINS_HI - NINS_LO);
    fclose(f);
    expect_bytes(DXT_ENTRY, dxt_head, 6u);
    expect_bytes(DXT_END - 3u, ret4, 3u);
    expect_bytes(CELLS_ENTRY, cells_head, 6u);
    expect_bytes(CELLS_END - 3u, retc, 3u);
    expect_bytes(FIND_LO, find_head, 7u);
    expect_bytes(FIND_HI - 3u, ret8, 3u);
    expect_bytes(EQ_LO, eq_head, 8u);
    expect_bytes(EQ_HI - 1u, ret1, 1u);
    expect_bytes(TABLE_ADDR, table, 16u);
    expect_bytes(TILES_LO, tiles_head, 8u);
    expect_bytes(TILES_HI - 3u, ret8, 3u);
    expect_bytes(PUSH_LO, push_head, 4u);
    expect_bytes(PUSH_HI - 3u, ret4, 3u);
    expect_bytes(BLEND_LO, blend_head, 7u);
    expect_bytes(NATIVE_BLEND_RESUME - 5u, blend_call, 5u);
    expect_bytes(BLEND_HI - 3u, ret4, 3u);
    expect_bytes(FRUSTUM_LO, frustum_head, 6u);
    expect_bytes(NATIVE_FRUSTUM_RESUME - 3u, frustum_call, 3u);
    expect_bytes(0x11448d23u, ret14, 3u);
    expect_bytes(NATIVE_PAIRS_ENTRY, pairs_head, 7u);
    expect_bytes(PAIRS_HI - 3u, ret4, 3u);
    expect_bytes(PAIRS_LO, a450_head, 6u);
    expect_bytes(VPUSH_LO, push_head, 4u);
    expect_bytes(VPUSH_HI - 3u, ret4, 3u);
    expect_bytes(SEGS_LO, segs_head, 3u);
    expect_bytes(SEGS_HI - 1u, ret1, 1u);
    expect_bytes(BILIN_LO, bilin_head, 7u);
    expect_bytes(BILIN_HI - 3u, ret4, 3u);
    expect_bytes(NATIVE_BILIN_ONE, one, 4u);
    expect_bytes(ATTR_LO, attr_head, 7u);
    expect_bytes(ATTR_HI - 3u, ret4, 3u);
    expect_bytes(DBFIND_LO, dbfind_head, 8u);
    expect_bytes(DBFIND_HI - 3u, ret8, 3u);
    expect_bytes(MINV_LO, minv_head, 6u);
    expect_bytes(NATIVE_MINV_RESUME - 6u, minv_vcall, 6u);
    expect_bytes(NATIVE_MINV_AT_A, minv_call_a, 5u);
    expect_bytes(NATIVE_MINV_AT_B, minv_call_b, 5u);
    expect_bytes(MINV_HI - 3u, retc_, 3u);
    expect_bytes(NATIVE_MINV_LEAF, minv_leaf, 10u);
    expect_bytes(NATIVE_MINV_SIGN, minv_sign, 4u);
    expect_bytes(NATIVE_MINV_ABS, minv_abs, 16u);
    expect_bytes(NATIVE_MINV_THR, minv_thr, 4u);
    expect_bytes(NATIVE_MINV_EPS, minv_eps, 4u);
    expect_bytes(NATIVE_MINV_ONE, one, 4u);
    expect_bytes(NATIVE_MINV_MONE, minv_mone, 4u);
    expect_bytes(RAYS_LO, rays_head, 8u);
    expect_bytes(RAYS_HI - 3u, ret4, 3u);
    expect_bytes(NATIVE_RAYS_AT_HEIGHT, rays_call_h, 5u);
    expect_bytes(0x113e1878u, rays_call_w, 5u);
    expect_bytes(NATIVE_RAYS_LIMIT, rays_limit, 4u);
    expect_bytes(SINS_LO, sins_head, 9u);
    expect_bytes(SINS_HI - 1u, ret1, 1u);
    expect_bytes(NATIVE_RBIND_ENTRY, rbind_head, 7u);
    expect_bytes(0x11464428u, retc, 3u);
    expect_bytes(NATIVE_CBIND_ENTRY, cbind_head, 7u);
    expect_bytes(NATIVE_CBIND_RESUME - 2u, cbind_call, 2u);
    expect_bytes(0x1146418eu, ret14, 3u);
    expect_bytes(0x11464199u, ret14, 3u);
    expect_bytes(AABB_LO, aabb_head, 7u);
    expect_bytes(AABB_HI - 3u, ret4, 3u);
    expect_bytes(NATIVE_AABB_QUARTER, aabb_k, 8u);
    expect_bytes(NATIVE_AABB_SIGN, aabb_sign, 4u);
    expect_bytes(STEER_LO, steer_head, 6u);
    expect_bytes(STEER_HI - 1u, ret1, 1u);
    expect_bytes(STR8_LO, str8_head, 6u);
    expect_bytes(STR8_HI - 3u, ret8, 3u);
    expect_bytes(WSTR_LO, wstr_head, 6u);
    expect_bytes(WSTR_HI - 3u, ret8, 3u);
    expect_bytes(VFS_FIND_LO, vfs_find_head, 8u);
    expect_bytes(VFS_FIND_HI - 3u, ret4, 3u);
    expect_bytes(VFS_HASH_LO, vfs_hash_head, 8u);
    expect_bytes(VFS_HASH_HI - 3u, ret4, 3u);
    expect_bytes(VFS_GET_ACTOR_LO, vfs_actor_bytes, 4u);
    expect_bytes(VFS_GET_NAME_LO, vfs_name_bytes, 3u);
    expect_bytes(VFS_COPY_LO, vfs_copy_head, 8u);
    expect_bytes(VFS_COPY_HI - 3u, ret4, 3u);
    expect_bytes(VFS_KEY_EQ_LO, vfs_key_eq_head, 8u);
    expect_bytes(VFS_KEY_EQ_HI - 3u, ret4, 3u);
    expect_bytes(VFS_LO, vfs_head, 6u);
    expect_bytes(0x112da8fcu, ret1, 1u);
    expect_bytes(NINS_LO, nins_head, 7u);
    expect_bytes(0x112de09du, ret8, 3u);
    expect_bytes(NINS_HI - 3u, ret8, 3u);
    expect_bytes(NINS_HASH_LO, nins_hash_head, 5u);
    memset(NATIVE_GP(DEVICE_PAGE), 0, 0x1000u);
    native_wr32(NATIVE_TILES_DEVICE, DEVICE_OBJ);
    native_wr32(DEVICE_OBJ, DEVICE_VT);
    native_wr32(DEVICE_VT + 0x9cu, (uint32_t)(uintptr_t)&seg_stop);
    put_stub(ALLOC_ENTRY, (uint32_t)(uintptr_t)&h_alloc);
    put_stub(FREE_ENTRY, (uint32_t)(uintptr_t)&h_free);
    put_stub(NATIVE_MINV_EXIT, (uint32_t)(uintptr_t)&seg_stop); /* 0x113e0990: the run ends at its call */
    put_stub(NATIVE_RAYS_HEIGHT_FN, (uint32_t)(uintptr_t)&rays_height_stub);
    put_stub(NATIVE_RAYS_DISPLACE_FN, (uint32_t)(uintptr_t)&rays_displace_stub);
    put_stub(STEER_CALL_A, (uint32_t)(uintptr_t)&seg_stop);
    put_stub(STEER_CALL_G, (uint32_t)(uintptr_t)&seg_stop);
    {
        uint32_t vi;
        for (vi = 0u; vi < VFS_N_CALLEES; ++vi) {
            if (vfs_callees[vi] != ALLOC_ENTRY && vfs_callees[vi] != FREE_ENTRY) {
                memcpy(g_vfs_callee_orig[vi], NATIVE_GP(vfs_callees[vi]), 6u);
            }
        }
    }
    FlushInstructionCache(GetCurrentProcess(), NULL, 0u);
    memcpy(g_table_pristine, NATIVE_GP(TABLE_PAGE), 4096u);

    /* Reserved, uncommitted space after the arena and the heap: a run-away store faults instead of landing in
     * harness memory. */
    g_arena = (uint8_t *)VirtualAlloc(NULL, ARENA_SIZE + 0x100000u, MEM_RESERVE, PAGE_NOACCESS);
    g_heap = (uint8_t *)VirtualAlloc(NULL, HEAP_SIZE + 0x100000u, MEM_RESERVE, PAGE_NOACCESS);
    if (g_arena == NULL || g_heap == NULL ||
        VirtualAlloc(g_arena, ARENA_SIZE + 0x1000u, MEM_COMMIT, PAGE_READWRITE) == NULL ||
        VirtualAlloc(g_heap, HEAP_SIZE, MEM_COMMIT, PAGE_READWRITE) == NULL) {
        fatal("cannot allocate the case arena");
    }
    g_snap = (uint8_t *)malloc(ARENA_SIZE);
    g_res = (uint8_t *)malloc(ARENA_SIZE);
    if (g_arena == NULL || g_heap == NULL || g_snap == NULL || g_res == NULL) {
        fatal("out of memory");
    }
    g_ar = (uint32_t)(uintptr_t)g_arena;

    if (AddVectoredExceptionHandler(1u, step_veh) == NULL) {
        fatal("AddVectoredExceptionHandler failed");
    }
    if (cases != NULL) {
        return run_cases(cases);
    }
    memset(&ds, 0, sizeof ds);
    memset(&cst, 0, sizeof cst);
    for (it = 0; it < iters && !tiles_only; ++it) {
        dxt_case(it, &ds);
    }
    for (it = 0; it < iters && !tiles_only; ++it) {
        cells_case_run(it, &cst);
    }
    memset(&tst, 0, sizeof tst);
    g_treg = (uint32_t)(uintptr_t)VirtualAlloc(NULL, TREG_SIZE + 0x10000u, MEM_RESERVE, PAGE_NOACCESS);
    if (g_treg == 0u || VirtualAlloc(NATIVE_GP(g_treg), TREG_SIZE, MEM_COMMIT, PAGE_READWRITE) == NULL) {
        fatal("cannot allocate the 0x1156d710 case block");
    }
    g_trun[0].lo = g_treg;
    g_trun[0].hi = g_treg + TREG_SIZE;
    g_trun[1].lo = (g_stack_top - 0x100u - TSTK_BELOW) & ~0xfu;
    g_trun[1].hi = g_stack_top + TSTK_ABOVE;
    for (it = 0; it < 2; ++it) {
        g_trun[it].snap = (uint8_t *)malloc(g_trun[it].hi - g_trun[it].lo);
        g_trun[it].res = (uint8_t *)malloc(g_trun[it].hi - g_trun[it].lo);
    }
    sins_mark(g_trun[0].lo, g_trun[0].hi);
    sins_mark(g_trun[1].lo, g_trun[1].hi);
    sins_mark(PAIRS_GLOBALS, PAIRS_GLOBALS + 0x2000u);
    if (g_trun[0].snap == NULL || g_trun[0].res == NULL || g_trun[1].snap == NULL || g_trun[1].res == NULL) {
        fatal("out of memory");
    }
    for (it = 0; it < iters; ++it) {
        tiles_case(it, &tst);
    }
    if (tiles_only) {
        printf("0x1156d710: %d cases, %d mismatches, %d compared, %d fault alike, ended %d at the last row, %d at a push, %d at a count, "
               "%d grew the array, %llu texels, %llu pushes, %d declined\n", tst.cases, tst.mismatches, tst.compared, tst.raised,
               tst.stop[0], tst.stop[1], tst.stop[2], tst.grows, tst.texels, tst.pushes, tst.handed_back);
        return tst.mismatches != 0;
    }
    memset(&bst, 0, sizeof bst);
    for (it = 0; it < iters; ++it) {
        blend_case(it, &bst);
    }
    memset(&fst, 0, sizeof fst);
    for (it = 0; it < iters; ++it) {
        frustum_case(it, &fst);
    }
    memset(&pst, 0, sizeof pst);
    for (it = 0; it < iters; ++it) {
        pairs_case(it, &pst);
    }
    memset(&lst, 0, sizeof lst);
    for (it = 0; it < iters; ++it) {
        bilin_case(it, &lst);
    }
    memset(&fist, 0, sizeof fist);
    for (it = 0; it < iters; ++it) {
        find_case(it, &fist);
    }
    memset(&eqst, 0, sizeof eqst);
    for (it = 0; it < iters; ++it) {
        eq_case(it, &eqst);
    }
    memset(&ast, 0, sizeof ast);
    for (it = 0; it < iters; ++it) {
        attr_case(it, &ast);
    }
    memset(&dst, 0, sizeof dst);
    for (it = 0; it < iters; ++it) {
        dbfind_case(it, &dst);
    }
    memset(&mst, 0, sizeof mst);
    for (it = 0; it < iters; ++it) {
        minv_case(it, &mst);
    }
    memset(&ryst, 0, sizeof ryst);
    rays_pt_mark(g_treg, g_treg + TREG_SIZE, 1);
    rays_pt_mark(g_trun[1].lo, g_trun[1].hi, 1);
    rays_pt_image(1);
    for (it = 0; it < iters; ++it) {
        rays_case(it, &ryst);
    }
    memset(&sst, 0, sizeof sst);
    for (it = 0; it < iters; ++it) {
        (void)sins_case(it, &sst);
    }
    memset(&rbst, 0, sizeof rbst);
    for (it = 0; it < iters; ++it) {
        rbind_case(it, &rbst);
    }
    memset(&cbst, 0, sizeof cbst);
    for (it = 0; it < iters; ++it) {
        cbind_case(it, &cbst);
    }
    memset(&abst, 0, sizeof abst);
    for (it = 0; it < iters; ++it) {
        aabb_case(it, &abst);
    }
    memset(&stst, 0, sizeof stst);
    for (it = 0; it < iters; ++it) {
        steer_case(it, &stst);
    }
    memset(&vfst, 0, sizeof vfst);
    memset(&vrst, 0, sizeof vrst);
    for (it = 0; it < iters; ++it) {
        vfs_find_case(it, &vfst);
        vfs_case(it, &vrst);
    }
    memset(&nist, 0, sizeof nist);
    for (it = 0; it < iters; ++it) {
        nins_case(it, &nist);
    }
    memset(&s8st, 0, sizeof s8st);
    for (it = 0; it < iters; ++it) {
        str8_case(it, &s8st);
    }
    memset(&wsst, 0, sizeof wsst);
    for (it = 0; it < iters; ++it) {
        wstr_case(it, &wsst);
    }
    printf("0x1156a650: %d cases, %d mismatches, %d compared (%d ran blocks: %llu blocks, %llu all transparent, "
           "%llu opaque pixels given index 3; %d src/dst overlap, %d zero width, %d begin>=end, %d width%%4!=0, "
           "%d begin%%4!=0, %d rows%%4!=0, %d bottom-up pitch, %d pitch<row), %d delegated (%d plan_make=0, "
           "%d check=0; %d of them from runnable inputs), single-stepped %d cases: %u of %u instructions reached\n",
           ds.cases, ds.mismatches, ds.compared, ds.with_blocks, ds.blocks, ds.transparent_blocks, ds.opaque_idx3,
           ds.overlap, ds.zero_width, ds.empty, ds.odd_width, ds.odd_begin, ds.odd_rows, ds.neg_pitch, ds.short_pitch,
           ds.deleg_plan + ds.deleg_check, ds.deleg_plan, ds.deleg_check, ds.deleg_unexpected, ds.stepped,
           cov_count(g_cov_dxt, sizeof g_cov_dxt), DXT_NINSN);
    printf("0x1018ce70: %d cases, %d mismatches, %d compared (%d no rows, %d no cells, %llu cells, %llu appends, "
           "%d with appends), %d delegated (%d ST7 in use, %d allocator, %d alias before the loop, %d aliasing slot, "
           "%d original raised; %d after writing slots), %d alias cases (%d delegated), %d x87 stack depth>=7, "
           "FCW 027f/007f/037f/0e7f/067f %d/%d/%d/%d/%d, single-stepped %d cases: %u of %u instructions reached\n",
           cst.cases, cst.mismatches, cst.compared, cst.rows0, cst.nocells, cst.cells, cst.hits, cst.with_hits,
           cst.deleg, cst.d_st7, cst.d_alloc, cst.d_upfront, cst.d_slot, cst.d_fault, cst.partial, cst.alias, cst.alias_deleg,
           cst.x87_full, cst.fcw_n[0], cst.fcw_n[1], cst.fcw_n[2], cst.fcw_n[3], cst.fcw_n[4], cst.stepped,
           cov_count(g_cov_cells, sizeof g_cov_cells), CELLS_NINSN);
    printf("0x1156d710: %d cases, %d mismatches, %d compared, %d where the original and the composition fault alike (from 0x1156d749/7fd/87c/93d %d/%d/%d/%d; ended at the last "
           "row %d, at a push %d, at a count %d; %d grew the array; %llu texels, %llu pushes made by the core), "
           "%d handed to the lifted body (declined at the resume point)\n", tst.cases, tst.mismatches, tst.compared, tst.raised,
           tst.at[0], tst.at[1], tst.at[2], tst.at[3], tst.stop[0], tst.stop[1], tst.stop[2], tst.grows, tst.texels,
           tst.pushes, tst.handed_back);
    printf("0x11357e10: %d cases, %d mismatches, %d compared (%d with no rows, %d with rows of no elements; %llu rows, %llu "
           "elements), %d handed to the lifted body (declined at the resume point; kinds 10-19 are cases it must decline: "
           "%d/%d/%d/%d/%d/%d/%d/%d/%d/%d)\n", bst.cases, bst.mismatches, bst.compared, bst.no_rows, bst.no_elements, bst.rows,
           bst.elements, bst.handed_back, bst.kinds[10], bst.kinds[11], bst.kinds[12], bst.kinds[13], bst.kinds[14],
           bst.kinds[15], bst.kinds[16], bst.kinds[17], bst.kinds[18], bst.kinds[19]);
    printf("0x11448aa0: %d cases, %d mismatches, %d compared (%d with no frustums; %llu frustums, %llu tested against %llu "
           "planes), %d handed to the lifted body (declined at the resume point; kinds 13-18 are cases it must decline: "
           "%d/%d/%d/%d/%d/%d)\n", fst.cases, fst.mismatches, fst.compared, fst.no_frustums, fst.frustums, fst.tested, fst.planes,
           fst.handed_back, fst.kinds[13], fst.kinds[14], fst.kinds[15], fst.kinds[16], fst.kinds[17], fst.kinds[18]);
    printf("0x1038a6a0: %d cases, %d mismatches, %d compared (from the entry %d, the returns of 0x101a2d50 %d, 0x1038a450 %d, the "
           "virtual call %d; ended at the ret %d, handed back at the call of 0x1038a450 %d, an append to grow %d, a kind-8 "
           "entry %d, elsewhere %d; %d grew the vector; %llu entries walked, %llu ids appended, %llu pairs resumed), %d "
           "declined (kind 14 is a case it must decline: %d), %d faulted alike\n", pst.cases, pst.mismatches, pst.compared,
           pst.at[0], pst.at[1], pst.at[2], pst.at[3], pst.stop[0], pst.stop[1], pst.stop[2], pst.stop[3], pst.stop[4],
           pst.grows, pst.entries, pst.appended, pst.pairs, pst.declined, pst.kinds[14], pst.raised);
    printf("0x103c0230: %d cases, %d mismatches, %d compared, %d handed to the lifted body (declined: %d with ST7 in use, the "
           "rest a point, grid or cell over the frame), %d faulted alike (kinds normal/odd point/odd grid/wrapping "
           "indices/cells unmapped/point over the frame/grid over the frame/cells over the frame %d/%d/%d/%d/%d/%d/%d/%d), "
           "single-stepped %d cases: %u of %u instructions reached\n", lst.cases, lst.mismatches, lst.compared, lst.declined,
           lst.st7, lst.raised, lst.kinds[0], lst.kinds[1], lst.kinds[2], lst.kinds[3], lst.kinds[4], lst.kinds[5],
           lst.kinds[6], lst.kinds[7], lst.stepped, cov_count(g_cov_bilin, sizeof g_cov_bilin), BILIN_NINSN);
    printf("0x100ff8f0: %d cases, %d mismatches, %d compared (%d found, %d not found, %d without a search; kinds %d/%d/%d/%d/%d/%d/"
           "%d/%d), %d handed to the lifted body (declined: kinds 8-9 are cases it must decline: %d/%d), single-stepped every 64th: "
           "%u of %u instructions reached\n", fist.cases, fist.mismatches, fist.compared, fist.found, fist.not_found,
           fist.early, fist.kinds[0], fist.kinds[1], fist.kinds[2], fist.kinds[3], fist.kinds[4], fist.kinds[5],
           fist.kinds[6], fist.kinds[7], fist.handed_back, fist.kinds[FK_HUGE_HAY], fist.kinds[FK_HUGE_LEN],
           cov_count(g_cov_find, sizeof g_cov_find), FIND_NINSN);
    printf("0x100f28a0: %d cases, %d mismatches, %d compared (%d equal, %d not; kinds %d/%d/%d/%d/%d/%d/%d/%d/%d), %d handed to "
           "the lifted body (declined: kind 9 is cases it must decline: %d), single-stepped every 64th: %u of %u instructions "
           "reached\n", eqst.cases, eqst.mismatches, eqst.compared, eqst.equal, eqst.differ, eqst.kinds[0], eqst.kinds[1],
           eqst.kinds[2], eqst.kinds[3], eqst.kinds[4], eqst.kinds[5], eqst.kinds[6], eqst.kinds[7], eqst.kinds[8],
           eqst.handed_back, eqst.kinds[EK_HUGE], cov_count(g_cov_eq, sizeof g_cov_eq), EQ_NINSN);
    printf("0x10d99350: %d cases, %d mismatches, %d compared (%d with the bit, %d early; kinds %d/%d/%d/%d/%d/%d/%d/%d), %d handed "
           "to the lifted body (declined: kind 6 holds the cases that may be), %d faulted alike, single-stepped %d cases: %u of %u "
           "instructions reached\n", ast.cases, ast.mismatches, ast.compared, ast.hits, ast.early, ast.kinds[0], ast.kinds[1],
           ast.kinds[2], ast.kinds[3], ast.kinds[4], ast.kinds[5], ast.kinds[6], ast.kinds[7], ast.handed_back, ast.raised,
           ast.stepped, cov_count(g_cov_attr, sizeof g_cov_attr), ATTR_NINSN);
    printf("0x10d9a080: %d cases, %d mismatches, %d compared (%d found; kinds %d/%d/%d/%d/%d/%d/%d/%d/%d/%d/%d/%d), %d handed to "
           "the lifted body (declined: kinds 8-10 hold the cases that may be), %d faulted alike, single-stepped %d cases: %u of %u "
           "instructions reached\n", dst.cases, dst.mismatches, dst.compared, dst.hits, dst.kinds[0], dst.kinds[1], dst.kinds[2],
           dst.kinds[3], dst.kinds[4], dst.kinds[5], dst.kinds[6], dst.kinds[7], dst.kinds[8], dst.kinds[9], dst.kinds[10],
           dst.kinds[11], dst.handed_back, dst.raised, dst.stepped, cov_count(g_cov_dbfind, sizeof g_cov_dbfind), DBFIND_NINSN);
    printf("0x11450ea0: %d cases, %d mismatches, %d compared (identity path %d, M's inverse %d, M tiny %d; inverses of P %d, "
           "V %d, M %d; rows stored %d and %d), %d handed to the lifted body (declined: kinds 13-14 are cases it must decline: "
           "%d/%d; kinds 0-15 %d/%d/%d/%d/%d/%d/%d/%d/%d/%d/%d/%d/%d/%d/%d/%d)\n", mst.cases, mst.mismatches, mst.compared,
           mst.path[0], mst.path[1], mst.path[2], mst.inverses[0], mst.inverses[1], mst.inverses[2], mst.stored[0],
           mst.stored[1], mst.handed_back, mst.kinds[13], mst.kinds[14], mst.kinds[0], mst.kinds[1], mst.kinds[2],
           mst.kinds[3], mst.kinds[4], mst.kinds[5], mst.kinds[6], mst.kinds[7], mst.kinds[8], mst.kinds[9], mst.kinds[10],
           mst.kinds[11], mst.kinds[12], mst.kinds[13], mst.kinds[14], mst.kinds[15]);
    printf("0x113e1550: %d cases, %d mismatches, %d compared (from the entry %d, the return of 0x11368fd0 %d, of 0x11359a80 "
           "%d; ended at the ret %d, handed back at the call of 0x11368fd0 %d, before the call of 0x11359a80 %d, elsewhere "
           "%d; %llu i walked, %llu full points below the bound, %llu at or past it, %llu simple points), %d declined "
           "(kinds 11-12 are cases it must decline: %d/%d), %d faulted alike\n", ryst.cases, ryst.mismatches, ryst.compared,
           ryst.at[0], ryst.at[1], ryst.at[2], ryst.stop[0], ryst.stop[1], ryst.stop[2], ryst.stop[3], ryst.rows,
           ryst.near_pts, ryst.far_pts, ryst.simple_pts, ryst.declined, ryst.kinds[11], ryst.kinds[12], ryst.raised);
    printf("0x1033fd90: %d cases, %d mismatches, %d compared (%d ran to the ret, %d handed back at 0x1033fef0; %llu cells), "
           "%d faulted alike, %d declined by the core, %d handed to the lifted body for their FP state (kinds ordinary 0-5 "
           "%d/%d/%d/%d/%d/%d, odd floats %d, wrapping indices %d, records over the cells %d, lists into cells or records %d, "
           "a cell over the count, a record over the grid or the count %d, a field over the frame %d, a cell, record or list over the "
           "frame %d, unmapped %d, FP control %d, many cells %d), single-stepped %d cases: %u of %u instructions reached\n",
           sst.cases, sst.mismatches, sst.compared, sst.done, sst.handed_back, sst.cells, sst.raised, sst.declined, sst.fp,
           sst.kinds[0], sst.kinds[1], sst.kinds[2], sst.kinds[3], sst.kinds[4], sst.kinds[5], sst.kinds[SK_ODD],
           sst.kinds[SK_WRAP], sst.kinds[SK_NODES_OVER_CELLS], sst.kinds[SK_HEADS_INTO], sst.kinds[SK_COUNT_GRID],
           sst.kinds[SK_PRE_FRAME], sst.kinds[SK_LOOP_FRAME], sst.kinds[SK_UNMAPPED], sst.kinds[SK_FP], sst.kinds[SK_MANY],
           sst.stepped, cov_count(g_cov_sins, sizeof g_cov_sins), SINS_NINSN);
    printf("0x11464310: %d cases, %d mismatches, %d compared (%d to the ret, %d handed back at a binding, %d at a tail slot; "
           "%llu bindings; kinds 10-19 %d/%d/%d/%d/%d/%d/%d/%d/%d/%d), %d faulted alike, %d handed to the lifted body "
           "(declined: kind 13 is cases it must decline: %d), single-stepped %d cases: %u of %u instructions reached\n",
           rbst.cases, rbst.mismatches, rbst.compared, rbst.at_ret, rbst.at_top, rbst.at_other, rbst.units, rbst.kinds[10],
           rbst.kinds[11], rbst.kinds[12], rbst.kinds[13], rbst.kinds[14], rbst.kinds[15], rbst.kinds[16], rbst.kinds[17],
           rbst.kinds[18], rbst.kinds[19], rbst.raised, rbst.handed_back, rbst.kinds[13], rbst.stepped,
           cov_count(g_cov_binds + (NATIVE_RBIND_ENTRY - BINDS_LO), RBIND_END - NATIVE_RBIND_ENTRY), RBIND_NINSN);
    printf("0x11464040: %d cases, %d mismatches, %d compared (%d to the ret, %d handed back at a slot, %d at an update; %d "
           "from the resume point; %llu slots; kinds 10-19 %d/%d/%d/%d/%d/%d/%d/%d/%d/%d), %d faulted alike, %d handed to the "
           "lifted body (declined: kind 13 is cases it must decline: %d), single-stepped %d cases: %u of %u instructions "
           "reached (the 24 from 0x114640f4 to 0x11464131, after an update's first call, are past the harness's stop)\n", cbst.cases,
           cbst.mismatches, cbst.compared, cbst.at_ret, cbst.at_top, cbst.at_other, cbst.from_resume, cbst.units,
           cbst.kinds[10], cbst.kinds[11], cbst.kinds[12], cbst.kinds[13], cbst.kinds[14], cbst.kinds[15], cbst.kinds[16],
           cbst.kinds[17], cbst.kinds[18], cbst.kinds[19], cbst.raised, cbst.handed_back, cbst.kinds[13], cbst.stepped,
           cov_count(g_cov_binds, CBIND_END - BINDS_LO), CBIND_NINSN);
    printf("0x11456d10: %d cases, %d mismatches, %d compared (returned at 0x11456df0/0x11456dff/0x11456f15/0x11456f08 "
           "%d/%d/%d/%d; %llu planes tested; kinds normal/odd floats/NaNs/signed zeros/flipped corners/halves/box over the "
           "frame/planes over the frame/MXCSR/unmapped %d/%d/%d/%d/%d/%d/%d/%d/%d/%d), %d handed to the lifted body (declined: "
           "kinds 6-8 are cases it must decline), %d faulted alike, single-stepped every 16th: %u of %u instructions "
           "reached\n", abst.cases, abst.mismatches, abst.compared, abst.exits[0], abst.exits[1], abst.exits[2], abst.exits[3],
           abst.planes, abst.kinds[0], abst.kinds[1], abst.kinds[2], abst.kinds[3], abst.kinds[4], abst.kinds[5], abst.kinds[6],
           abst.kinds[7], abst.kinds[8], abst.kinds[9], abst.declined, abst.raised, cov_count(g_cov_aabb, sizeof g_cov_aabb),
           AABB_NINSN);
    printf("0x10340da0: %d cases, %d mismatches, %d compared (from the entry %d, from the returns of calls 0-9 "
           "%d/%d/%d/%d/%d/%d/%d/%d/%d/%d; ended at a call %d (calls 0-9 %d/%d/%d/%d/%d/%d/%d/%d/%d/%d), at the ret %d; blocks "
           "A %d, B %d, 0x8000 %d, C %d, [+0x139] %d, D %d, F %d, G %d, C unit %d, C length %d, G atan %d, G sqrt %d, end set "
           "%d, end clear %d, clamped %d/%d), %d handed to the lifted body (declined: ST7 in use), %d raised\n", stst.cases,
           stst.mismatches, stst.compared, stst.from[0], stst.from[1], stst.from[2], stst.from[3], stst.from[4], stst.from[5],
           stst.from[6], stst.from[7], stst.from[8], stst.from[9], stst.from[10], stst.ends[NATIVE_STEER_END_CALL], stst.sites[0],
           stst.sites[1], stst.sites[2], stst.sites[3], stst.sites[4], stst.sites[5], stst.sites[6], stst.sites[7], stst.sites[8],
           stst.sites[9], stst.ends[NATIVE_STEER_END_RET], stst.paths[0], stst.paths[1], stst.paths[2], stst.paths[3],
           stst.paths[4], stst.paths[5], stst.paths[6], stst.paths[7], stst.paths[8], stst.paths[9], stst.paths[10], stst.paths[11],
           stst.paths[12], stst.paths[13], stst.paths[14], stst.paths[15], stst.declined, stst.raised);
    printf("0x112c1130: %d cases, %d mismatches, %d compared (%d found; kinds %d/%d/%d/%d/%d/%d/%d/%d/%d/%d/%d), %d handed to "
           "the lifted body (declined: kinds 7-8, 10 hold the cases that may be), %d faulted alike, single-stepped %d cases: %u of %u "
           "instructions reached\n", vfst.cases, vfst.mismatches, vfst.compared, vfst.hits, vfst.kinds[0], vfst.kinds[1], vfst.kinds[2],
           vfst.kinds[3], vfst.kinds[4], vfst.kinds[5], vfst.kinds[6], vfst.kinds[7], vfst.kinds[8], vfst.kinds[9], vfst.kinds[10],
           vfst.handed_back, vfst.raised, vfst.stepped, cov_count(g_cov_vfs_find, sizeof g_cov_vfs_find), VFS_FIND_NINSN);
    printf("0x112da500: %d cases, %d mismatches, %d compared (from the entry %d, from the returns of sites 0-52 %d; ended at a "
           "call %d, at the ret %d), %d declined, %d raised\n", vrst.cases, vrst.mismatches, vrst.compared, vrst.from[0],
           vrst.compared - vrst.from[0], vrst.ends[NATIVE_VFS_END_CALL], vrst.ends[NATIVE_VFS_END_RET], vrst.declined,
           vrst.raised);
    vfs_print_probes(&vrst);
    printf("0x112ddee0: %d cases, %d mismatches, %d compared (%d hits, %d inserts; kinds %d/%d/%d/%d/%d/%d/%d/%d/%d/%d/%d/%d/%d/%d), "
           "%d handed to the lifted body (declined), %d faulted alike, single-stepped %d cases: %u of %u instructions reached\n",
           nist.cases, nist.mismatches, nist.compared, nist.hits, nist.inserts, nist.kinds[0], nist.kinds[1], nist.kinds[2],
           nist.kinds[3], nist.kinds[4], nist.kinds[5], nist.kinds[6], nist.kinds[7], nist.kinds[8], nist.kinds[9],
           nist.kinds[10], nist.kinds[11], nist.kinds[12], nist.kinds[13], nist.handed_back, nist.raised, nist.stepped,
           cov_count(g_cov_nins, sizeof g_cov_nins), NINS_NINSN);
    printf("0x100ef2c0: %d cases, %d mismatches, %d compared (from entry %d, from resume %d; early %d, alloc %d, cmova %d, zero %d, "
           "copy %d, slow %d), %d declined, %d raised, single-stepped %d cases: %u of %u instructions reached\n",
           s8st.cases, s8st.mismatches, s8st.compared, s8st.from[0], s8st.from[1], s8st.paths[0], s8st.paths[1], s8st.paths[2],
           s8st.paths[3], s8st.paths[4], s8st.paths[5], s8st.declined, s8st.raised, s8st.stepped,
           cov_count(g_cov_str8, sizeof g_cov_str8), STR8_NINSN);
    printf("0x100ef330: %d cases, %d mismatches, %d compared (from entry %d, from resume %d; early %d, alloc %d, cmova %d, zero %d, "
           "copy %d, slow %d), %d declined, %d raised, single-stepped %d cases: %u of %u instructions reached\n",
           wsst.cases, wsst.mismatches, wsst.compared, wsst.from[0], wsst.from[1], wsst.paths[0], wsst.paths[1], wsst.paths[2],
           wsst.paths[3], wsst.paths[4], wsst.paths[5], wsst.declined, wsst.raised, wsst.stepped,
           cov_count(g_cov_wstr, sizeof g_cov_wstr), WSTR_NINSN);
    cov = getenv("TEST_NATIVE32_COVERAGE"); /* optional: the reached instruction addresses, one per line */
    if (cov != NULL && cov[0] != '\0' && (f = fopen(cov, "w")) != NULL) {
        uint32_t a;
        for (a = 0u; a < sizeof g_cov_dxt; ++a) {
            if (g_cov_dxt[a]) {
                fprintf(f, "%08x\n", DXT_ENTRY + a);
            }
        }
        for (a = 0u; a < sizeof g_cov_bilin; ++a) {
            if (g_cov_bilin[a]) {
                fprintf(f, "%08x\n", BILIN_LO + a);
            }
        }
        for (a = 0u; a < sizeof g_cov_cells; ++a) {
            if (g_cov_cells[a]) {
                fprintf(f, "%08x\n", CELLS_ENTRY + a);
            }
        }
        for (a = 0u; a < sizeof g_cov_sins; ++a) {
            if (g_cov_sins[a]) {
                fprintf(f, "%08x\n", SINS_LO + a);
            }
        }
        fclose(f);
    }
    return ds.mismatches == 0 && cst.mismatches == 0 && tst.mismatches == 0 && bst.mismatches == 0 && fst.mismatches == 0 &&
                   pst.mismatches == 0 && lst.mismatches == 0 && fist.mismatches == 0 && eqst.mismatches == 0 &&
                   ast.mismatches == 0 && dst.mismatches == 0 && mst.mismatches == 0 && ryst.mismatches == 0 &&
                   sst.mismatches == 0 && rbst.mismatches == 0 && cbst.mismatches == 0 && abst.mismatches == 0 &&
                   stst.mismatches == 0 && vfst.mismatches == 0 && vrst.mismatches == 0 && nist.mismatches == 0 &&
                   s8st.mismatches == 0 && wsst.mismatches == 0
               ? 0
               : 1;
}
