/*
 * test_live_rt.c - the live runtime's own code (port/lifted_live/live_rt.c) against what it stands in for. No ledger
 * covers it (docs/lifted_tier.md, "Not covered by either ledger"). Built and run by scripts/lift/check_live_rt.py,
 * linked with live_rt.c and, with -DLIVE_RT_LEAFS, with the generated live_rt_leaves.c.
 *
 *     test_live_rt.exe [cases]     exit code 0 when every comparison agrees; cases: random cases per helper (20000)
 *
 * lock   live_lock_{xadd,inc,dec,or,and,cmpxchg,xchg}{8,16,32} against the host's LOCK-prefixed instruction (XCHG with
 *        memory locks without the prefix), run in a code thunk on a copy of the same memory under the same incoming
 *        flags. Compared: the register the code scripts/lift/live_ops.py emits writes (XADD's and XCHG's register
 *        operand, CMPXCHG's accumulator), the operand's cache line, CF PF AF ZF SF OF. The operand stays inside one
 *        cache line (a split lock can trap). Edge values pairwise, then random ones.
 * leave  lift_leave: the MXCSR, the x87 control word and the x87 status word (exception flags, condition codes,
 *        TOP) in force when control leaves a function are in force where the runner resumes (longjmp would reload
 *        the MXCSR and control word setjmp saved and clear the exception flags); and, from a jump buffer filled by
 *        hand with random values, where it lands (RIP) the registers are the buffer's (RBX RBP RSI RDI R12-R15
 *        XMM6-XMM15, RSP) and EAX the transfer value, as after the CRT's longjmp, which is run the same way as the
 *        positive control.
 * stub   lift_stub_insn: CPUID (leaves 0, 1 and 7.0), RDTSC, RDTSCP and XGETBV write the registers the instructions
 *        write, with what the host gives on the same processor; any other kind raises the trap exception.
 * fault  live_access_fault through lift_r8/16/32 and lift_w32: an access inside mapped pages does not fault, one that
 *        straddles into an unmapped page faults at that page's first byte and writes nothing, one inside an
 *        unmapped page faults at its address. live_env_access_fault through lift_mptr_env (an x87 environment
 *        image): the same on mapped pages, also outside the trial model's ranges, except that one straddling into
 *        an unmapped page faults at its last byte (lm_env_access_fault's rule).
 * link   live_link_call / live_link_icall (live_only.h's linked calls) against what the dispatch loop does on entering
 *        a function: made-up functions in place of lifted ones are called with their record's coverage and entry
 *        count, the caller's coverage is back after them, a site keeps its target (an indirect one per target), and
 *        nothing is called (nor looked up or counted) for a native stand-in, an address with no lifted code, a stop
 *        pending, the process ending, links off, or less host stack left than the room; then a chain of linked
 *        calls on a 1 MB thread stack stops linking with about the room left, and gs:[0x1478] is
 *        GetCurrentThreadStackLimits' low limit on the main thread and on that thread.
 * string lift_stos and lift_movs (whole-page blocks between lift_rt.c's iterations) against lift_rt.c's own, as
 *        live_rt.c compiles them (lift_stos_trial, lift_movs_trial), from the same registers, DF, step count, step
 *        budget and limit and the same random bytes on three guest pages (each on a host page of its own, the pages
 *        either side unmapped): sizes 1, 2 and 4, no prefix, REP and REPNE, counts from 0 to past the pages, addresses
 *        near the page boundaries and on the unmapped pages, sources overlapping the destination either side, a
 *        source segment base. Compared: EAX..EDI, the step count, how the helper ended (returned, or a fault or the
 *        step limit with its kind, address and status) and the pages.
 * leafs  each live_ops.INLINE_LEAFS snippet against the lifted callee entered through the call (return address
 *        pushed) and left through its ret, on the same registers, flags and memory: EAX..EDI, the flags image, the
 *        data pages and the stack at and above the final ESP, and that the callee returned to the pushed address.
 *        A case whose pointer is unmapped must fault in both at the same data address.
 */
#include <windows.h>
#include <immintrin.h>
#include <intrin.h>
#include <setjmp.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "live.h"

/* What lifted.dll's generated objects define and live_rt.c's live_core_get and live_probe_set read: empty here. */
const lift_fn_entry lift_batch_fns[1] = {{0}};
const uint32_t lift_batch_fn_count = 0u;
const lift_thunk_desc lift_batch_thunks[1] = {{0}};
const uint32_t lift_batch_thunk_count = 0u;
const lift_fn_entry live_extra_fns[1] = {{0}};
const uint32_t live_extra_fn_count = 0u;
const lift_thunk_desc live_extra_thunks[1] = {{0}};
const uint32_t live_extra_thunk_count = 0u;
const live_range live_ranges[1] = {{0}};
const uint32_t live_range_count = 0u;
const uint32_t live_probe_addrs[1] = {0u};
const uint32_t live_probe_count = 0u;
volatile int64_t live_probe_hits[1];

#ifdef LIVE_RT_LEAFS
typedef struct live_rt_leaf {
    uint32_t entry;
    void (*lifted)(lift_ctx *c);  /* the callee's verified C (lifter.lift_function) */
    void (*snippet)(lift_ctx *c); /* what the live build puts in place of the call (live_ops.INLINE_LEAFS) */
} live_rt_leaf;
extern const live_rt_leaf live_rt_leafs[];
extern const uint32_t live_rt_leaf_count;
#endif

#define FL_MASK 0xd501u /* lift_flags_pack: SF ZF AF PF CF in bits 15, 14, 12, 10, 8, OF in bit 0 */
#define DATA_PAGE 0x20000u /* guest page numbers the tests map */
#define FAULT_PAGE 0x20020u
/* Above the trial model's arena (LM_ARENA_HI): the page of the menu run's stack where FNSTENV at 116b89e7 stored
 * its image (ESP 6fffc84c, EBP-20h 6fffc854), which the model's page rule faulted. */
#define LIVE_STACK_PAGE 0x6fffcu
#define ENV_IMAGE 28u /* bytes of a 32-bit protected-mode FNSTENV/FLDENV image */
#define LEAF_PAGE 0x20030u
#define STACK_PAGE 0x20040u
#define UNMAPPED 0x30000000u
#define RET_SENTINEL 0x7ffe0000u

static uint32_t g_rng = 0x2545f491u;
static uint64_t g_cases, g_failed;
static uint8_t *g_code; /* executable scratch page */
static uint8_t g_cov[64];

static uint32_t rnd(void) {
    g_rng ^= g_rng << 13;
    g_rng ^= g_rng >> 17;
    g_rng ^= g_rng << 5;
    return g_rng;
}

static const uint32_t k_edges[] = {
    0x00000000u, 0x00000001u, 0x00000002u, 0x00000003u, 0x0000000fu, 0x00000010u, 0x0000007fu, 0x00000080u,
    0x000000ffu, 0x00000100u, 0x00007fffu, 0x00008000u, 0x0000ffffu, 0x00010000u, 0x7fffffffu, 0x80000000u,
    0xffffffffu, 0xfffffffeu, 0x55555555u, 0xaaaaaaaau, 0x00ff00ffu, 0x80008080u, 0x7f7f7f7fu, 0xffff8000u,
    0xffffff80u, 0x000000feu, 0x0000fffeu, 0x40000000u, 0xc0000000u, 0x00004000u, 0x00000040u, 0x000000c0u,
};
#define N_EDGES (sizeof k_edges / sizeof k_edges[0])

static uint32_t operand(void) {
    uint32_t r = rnd();
    switch (r & 7u) {
    case 0u: return k_edges[(r >> 3) % N_EDGES];
    case 1u: return (r >> 3) & 0xffu;
    case 2u: return 0u - ((r >> 3) & 0xffu);
    default: return rnd();
    }
}

static int fail(const char *fmt, ...) {
    va_list ap;
    if (++g_failed <= 40u) {
        va_start(ap, fmt);
        printf("MISMATCH ");
        vprintf(fmt, ap);
        printf("\n");
        va_end(ap);
    }
    return 0;
}

static uint8_t *host_page(void) {
    uint8_t *p = VirtualAlloc(NULL, LM_PAGE, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (p == NULL) {
        fprintf(stderr, "test_live_rt: out of memory\n");
        exit(2);
    }
    return p;
}

/* Guest pages first..first+n-1, each on a host page of its own (not adjacent unless contiguous is set). */
static uint8_t *map_pages(lift_ctx *c, uint32_t first, uint32_t n, int contiguous) {
    uint8_t *base = NULL;
    uint32_t k;
    if (contiguous) {
        base = VirtualAlloc(NULL, (SIZE_T)n * LM_PAGE, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (base == NULL) {
            fprintf(stderr, "test_live_rt: out of memory\n");
            exit(2);
        }
    }
    for (k = 0u; k < n; ++k) {
        c->pt[first + k] = contiguous ? base + (size_t)k * LM_PAGE : host_page();
    }
    return base;
}

static void fill_page(lift_ctx *c, uint32_t pn) {
    uint32_t k;
    for (k = 0u; k < LM_PAGE; k += 4u) {
        uint32_t v = rnd();
        memcpy(c->pt[pn] + k, &v, 4u);
    }
}

/* ---- lock ----------------------------------------------------------------------------------------------------- */

typedef struct lock_io {
    uint32_t a, b, n, fl_in; /* eax, edx, ecx in; packed flags in */
    uint32_t ra, rb, rn, fl_out;
    uint64_t mem; /* host address of the operand */
} lock_io;
_Static_assert(offsetof(lock_io, mem) == 32u, "the thunk reads mem at r8+32");

typedef void (*lock_fn)(lock_io *io);

enum { OP_XADD, OP_INC, OP_DEC, OP_OR, OP_AND, OP_CMPXCHG, OP_XCHG, OP_COUNT };
static const char *const k_ops[OP_COUNT] = {"xadd", "inc", "dec", "or", "and", "cmpxchg", "xchg"};

/* The instruction on [r9], with edx the register operand and eax / ax / al CMPXCHG's accumulator. */
static size_t lock_insn(int op, uint32_t bits, uint8_t *out) {
    uint8_t *p = out;
    int b8 = bits == 8u;
    if (op != OP_XCHG) {
        *p++ = 0xf0; /* lock */
    }
    if (bits == 16u) {
        *p++ = 0x66;
    }
    *p++ = 0x41; /* REX.B: r9 */
    switch (op) {
    case OP_XADD: *p++ = 0x0f; *p++ = b8 ? 0xc0 : 0xc1; *p++ = 0x11; break;  /* xadd [r9], edx */
    case OP_INC: *p++ = b8 ? 0xfe : 0xff; *p++ = 0x01; break;                  /* inc [r9] */
    case OP_DEC: *p++ = b8 ? 0xfe : 0xff; *p++ = 0x09; break;                  /* dec [r9] */
    case OP_OR: *p++ = b8 ? 0x08 : 0x09; *p++ = 0x11; break;                   /* or [r9], edx */
    case OP_AND: *p++ = b8 ? 0x20 : 0x21; *p++ = 0x11; break;                  /* and [r9], edx */
    case OP_CMPXCHG: *p++ = 0x0f; *p++ = b8 ? 0xb0 : 0xb1; *p++ = 0x11; break; /* cmpxchg [r9], edx */
    default: *p++ = b8 ? 0x86 : 0x87; *p++ = 0x11; break;                      /* xchg [r9], edx */
    }
    return (size_t)(p - out);
}

/* host thunk: r8 = io; flags, eax, edx, ecx and r9 loaded; <insn>; outputs stored (as lift_flagtest.c's). */
static lock_fn lock_thunk(int op, uint32_t bits) {
    static const uint8_t pre[] = {
        0x49, 0x89, 0xc8,       /* mov r8, rcx */
        0x41, 0x8b, 0x40, 0x0c, /* mov eax, [r8+12] */
        0x04, 0x7f,             /* add al, 7fh      ; OF from bit 0 */
        0x9e,                   /* sahf */
        0x4d, 0x8b, 0x48, 0x20, /* mov r9, [r8+32] */
        0x41, 0x8b, 0x00,       /* mov eax, [r8] */
        0x41, 0x8b, 0x50, 0x04, /* mov edx, [r8+4] */
        0x41, 0x8b, 0x48, 0x08, /* mov ecx, [r8+8] */
    };
    static const uint8_t post[] = {
        0x41, 0x89, 0x40, 0x10, /* mov [r8+16], eax */
        0x41, 0x89, 0x50, 0x14, /* mov [r8+20], edx */
        0x41, 0x89, 0x48, 0x18, /* mov [r8+24], ecx */
        0x0f, 0x90, 0xc0,       /* seto al */
        0x9f,                   /* lahf */
        0x41, 0x89, 0x40, 0x1c, /* mov [r8+28], eax */
        0xc3,                   /* ret */
    };
    uint8_t *p = g_code;
    memcpy(p, pre, sizeof pre);
    p += sizeof pre;
    p += lock_insn(op, bits, p);
    memcpy(p, post, sizeof post);
    FlushInstructionCache(GetCurrentProcess(), g_code, 256u);
    return (lock_fn)(void *)g_code;
}

/* The helper as live_ops.py emits its call; returns the register value the emitted code then writes. */
static uint32_t lock_model(lift_ctx *c, int op, uint32_t bits, uint32_t addr, uint32_t src, uint32_t acc) {
    uint32_t d;
#define BY_BITS(name, args) (bits == 8u ? name##8 args : bits == 16u ? name##16 args : name##32 args)
    switch (op) {
    case OP_XADD: return BY_BITS(live_lock_xadd, (c, addr, src));
    case OP_INC: BY_BITS(live_lock_inc, (c, addr)); return 0u;
    case OP_DEC: BY_BITS(live_lock_dec, (c, addr)); return 0u;
    case OP_OR: BY_BITS(live_lock_or, (c, addr, src)); return 0u;
    case OP_AND: BY_BITS(live_lock_and, (c, addr, src)); return 0u;
    case OP_CMPXCHG:
        d = BY_BITS(live_lock_cmpxchg, (c, addr, acc, src));
        return c->zf ? acc : d; /* if (!c->zf) { <accumulator> = d } */
    default: return BY_BITS(live_lock_xchg, (c, addr, src));
    }
#undef BY_BITS
}

static int lock_case(lift_ctx *c, int op, uint32_t bits, uint32_t mem, uint32_t src, uint32_t acc, uint32_t fl,
                     uint8_t *ref_page) {
    uint32_t m = bits == 32u ? 0xffffffffu : (1u << bits) - 1u, bytes = bits / 8u;
    uint32_t line = (rnd() % 63u) * 64u, off = line + rnd() % (65u - bytes), addr = (DATA_PAGE << 12) + off, got;
    uint32_t want_reg, flags_model;
    lock_io io;
    uint32_t k;
    for (k = 0u; k < 64u; k += 4u) {
        uint32_t v = rnd();
        memcpy(c->pt[DATA_PAGE] + line + k, &v, 4u);
    }
    memcpy(c->pt[DATA_PAGE] + off, &mem, bytes);
    memcpy(ref_page + line, c->pt[DATA_PAGE] + line, 64u);
    memset(&io, 0, sizeof io);
    io.a = acc & m;
    io.b = src & m;
    io.n = rnd();
    io.fl_in = fl;
    io.mem = (uint64_t)(uintptr_t)(ref_page + off);
    lock_thunk(op, bits)(&io);
    lift_flags_unpack(c, fl);
    c->eip = 0x10001000u;
    got = lock_model(c, op, bits, addr, src & m, acc & m);
    flags_model = lift_flags_pack(c) & FL_MASK;
    want_reg = op == OP_CMPXCHG ? io.ra : io.rb;
    ++g_cases;
    if (memcmp(c->pt[DATA_PAGE] + line, ref_page + line, 64u) != 0) {
        uint32_t now = 0u, ref = 0u;
        memcpy(&now, c->pt[DATA_PAGE] + off, bytes);
        memcpy(&ref, ref_page + off, bytes);
        return fail("lock %s%u mem=%08x src=%08x acc=%08x flags=%04x: memory %08x, the instruction leaves %08x",
                    k_ops[op], bits, mem & m, src & m, acc & m, fl, now, ref);
    }
    if ((op == OP_XADD || op == OP_CMPXCHG || op == OP_XCHG) && (got & m) != (want_reg & m)) {
        return fail("lock %s%u mem=%08x src=%08x acc=%08x flags=%04x: register %08x, the instruction leaves %08x",
                    k_ops[op], bits, mem & m, src & m, acc & m, fl, got & m, want_reg & m);
    }
    if (flags_model != (io.fl_out & FL_MASK)) {
        return fail("lock %s%u mem=%08x src=%08x acc=%08x flags=%04x: flags %04x, the instruction leaves %04x",
                    k_ops[op], bits, mem & m, src & m, acc & m, fl, flags_model, io.fl_out & FL_MASK);
    }
    return 1;
}

static void test_lock(lift_ctx *c, uint32_t cases) {
    static const uint32_t k_flags[] = {0x0200u, FL_MASK | 0x0200u, 0x0300u, (FL_MASK & ~0x0100u) | 0x0200u};
    uint8_t *ref_page = host_page();
    int op;
    uint32_t bits, i, j, n;
    map_pages(c, DATA_PAGE, 1u, 0);
    for (op = 0; op < OP_COUNT; ++op) {
        for (bits = 8u; bits <= 32u; bits *= 2u) {
            uint64_t failed = g_failed, before = g_cases;
            for (i = 0u; i < N_EDGES; ++i) {
                for (j = 0u; j < N_EDGES; ++j) {
                    uint32_t acc = (i + j) & 1u ? k_edges[i] : k_edges[(i * 7u + j) % N_EDGES];
                    lock_case(c, op, bits, k_edges[i], k_edges[j], acc, k_flags[(i + j) & 3u], ref_page);
                }
            }
            for (n = 0u; n < cases; ++n) {
                uint32_t mem = operand(), acc = rnd() & 1u ? mem : operand();
                lock_case(c, op, bits, mem, operand(), acc, (rnd() & FL_MASK) | 0x200u, ref_page);
            }
            printf("lock    live_lock_%s%u: %llu cases, %llu mismatches\n", k_ops[op], bits,
                   (unsigned long long)(g_cases - before), (unsigned long long)(g_failed - failed));
        }
    }
}

/* ---- leave ------------------------------------------------------------------------------------------------------ */

LIFT_THUNK(t_fnstcw) = {0xd9, 0x39, 0xc3}; /* fnstcw [rcx]; ret */
LIFT_THUNK(t_fldcw) = {0xd9, 0x29, 0xc3};  /* fldcw [rcx]; ret */
LIFT_THUNK(t_fnstsw) = {0xdd, 0x39, 0xc3}; /* fnstsw [rcx]; ret */
LIFT_THUNK(t_x87_reset) = {0xdb, 0xe3, 0xd9, 0x29, 0xc3}; /* fninit; fldcw [rcx]; ret */

/* x87 code that leaves a status word, stored to [rcx] (fnstsw [rcx]; ret) just before the transfer. */
LIFT_THUNK(t_x87_inexact) = {0xdb, 0xe2, 0xd9, 0xe8, 0xd9, 0xe8, 0xde, 0xc1, 0xd9, 0xe8, 0xde, 0xc1, 0xd9, 0xe8, 0xde,
                             0xf1, 0xdd, 0xd8, 0xdd, 0x39, 0xc3}; /* fnclex; 1 / (1 + 1 + 1): PE; fstp st(0) */
LIFT_THUNK(t_x87_less) = {0xdb, 0xe2, 0xd9, 0xe8, 0xd9, 0xee, 0xde, 0xd9, 0xdd, 0x39, 0xc3};  /* fld1; fldz; fcompp: C0 */
LIFT_THUNK(t_x87_equal) = {0xdb, 0xe2, 0xd9, 0xee, 0xd9, 0xee, 0xde, 0xd9, 0xdd, 0x39, 0xc3}; /* fldz; fldz; fcompp: C3 */
LIFT_THUNK(t_x87_pushed) = {0xdb, 0xe2, 0xd9, 0xe8, 0xdd, 0x39, 0xc3};                         /* fld1: TOP 7 */
LIFT_THUNK(t_x87_both) = {0xdb, 0xe2, 0xd9, 0xe8, 0xd9, 0xe8, 0xde, 0xc1, 0xd9, 0xe8, 0xde, 0xf1, 0xd9, 0xee, 0xd8,
                          0xd1, 0xdd, 0x39, 0xc3}; /* 1 / 2 exact, fldz, fcom st(1): C0, TOP 6 */

/* Where a hand-made jump buffer lands: k_land_* with three addresses put in between (land_code) store the registers
 * the jump loaded into g_landed, then the CRT's longjmp goes back to g_host_jb. RSP is the buffer's (g_land_stack). */
typedef struct regs_snap {
    uint64_t gpr[8]; /* RBX RBP RSI RDI R12 R13 R14 R15 */
    uint64_t rsp, rax;
    uint8_t xmm[10][16]; /* XMM6..XMM15 */
} regs_snap;
_Static_assert(offsetof(regs_snap, rsp) == 0x40 && offsetof(regs_snap, rax) == 0x48 && offsetof(regs_snap, xmm) == 0x50,
               "k_land_body's offsets");
static const uint8_t k_land_head[] = {
    0x49, 0x89, 0xc3, /* mov r11, rax */
    0x48, 0xb8,       /* mov rax, &g_landed */
};
static const uint8_t k_land_body[] = {
    0x48, 0x89, 0x18,                                     /* mov [rax], rbx */
    0x48, 0x89, 0x68, 0x08,                               /* mov [rax+08h], rbp */
    0x48, 0x89, 0x70, 0x10,                               /* mov [rax+10h], rsi */
    0x48, 0x89, 0x78, 0x18,                               /* mov [rax+18h], rdi */
    0x4c, 0x89, 0x60, 0x20,                               /* mov [rax+20h], r12 */
    0x4c, 0x89, 0x68, 0x28,                               /* mov [rax+28h], r13 */
    0x4c, 0x89, 0x70, 0x30,                               /* mov [rax+30h], r14 */
    0x4c, 0x89, 0x78, 0x38,                               /* mov [rax+38h], r15 */
    0x48, 0x89, 0x60, 0x40,                               /* mov [rax+40h], rsp */
    0x4c, 0x89, 0x58, 0x48,                               /* mov [rax+48h], r11 */
    0xf3, 0x0f, 0x7f, 0xb0, 0x50, 0x00, 0x00, 0x00,       /* movdqu [rax+50h], xmm6 */
    0xf3, 0x0f, 0x7f, 0xb8, 0x60, 0x00, 0x00, 0x00,       /* movdqu [rax+60h], xmm7 */
    0xf3, 0x44, 0x0f, 0x7f, 0x80, 0x70, 0x00, 0x00, 0x00, /* movdqu [rax+70h], xmm8 */
    0xf3, 0x44, 0x0f, 0x7f, 0x88, 0x80, 0x00, 0x00, 0x00, /* movdqu [rax+80h], xmm9 */
    0xf3, 0x44, 0x0f, 0x7f, 0x90, 0x90, 0x00, 0x00, 0x00, /* movdqu [rax+90h], xmm10 */
    0xf3, 0x44, 0x0f, 0x7f, 0x98, 0xa0, 0x00, 0x00, 0x00, /* movdqu [rax+0a0h], xmm11 */
    0xf3, 0x44, 0x0f, 0x7f, 0xa0, 0xb0, 0x00, 0x00, 0x00, /* movdqu [rax+0b0h], xmm12 */
    0xf3, 0x44, 0x0f, 0x7f, 0xa8, 0xc0, 0x00, 0x00, 0x00, /* movdqu [rax+0c0h], xmm13 */
    0xf3, 0x44, 0x0f, 0x7f, 0xb0, 0xd0, 0x00, 0x00, 0x00, /* movdqu [rax+0d0h], xmm14 */
    0xf3, 0x44, 0x0f, 0x7f, 0xb8, 0xe0, 0x00, 0x00, 0x00, /* movdqu [rax+0e0h], xmm15 */
    0x48, 0xb9,                                           /* mov rcx, &g_host_jb */
};
static const uint8_t k_land_call[] = {
    0xba, 0x01, 0x00, 0x00, 0x00, /* mov edx, 1 */
    0x48, 0xb8,                   /* mov rax, longjmp */
};
static const uint8_t k_land_tail[] = {
    0x48, 0x83, 0xe4, 0xf0, /* and rsp, -16 */
    0x48, 0x83, 0xec, 0x20, /* sub rsp, 20h */
    0xff, 0xd0,             /* call rax */
    0xcc,                   /* int3 */
};
static regs_snap g_landed;
static jmp_buf g_host_jb;
static __declspec(align(16)) uint8_t g_land_stack[8192];

static uint8_t *put(uint8_t *p, const void *src, size_t n) {
    memcpy(p, src, n);
    return p + n;
}

static void *land_code(void) {
    uint8_t *start = g_code + 2048u, *p = start; /* lock_thunk writes the start of g_code */
    uint64_t landed = (uint64_t)(uintptr_t)&g_landed, host = (uint64_t)(uintptr_t)&g_host_jb;
    uint64_t jump = (uint64_t)(uintptr_t)&longjmp;
    p = put(p, k_land_head, sizeof k_land_head);
    p = put(p, &landed, 8u);
    p = put(p, k_land_body, sizeof k_land_body);
    p = put(p, &host, 8u);
    p = put(p, k_land_call, sizeof k_land_call);
    p = put(p, &jump, 8u);
    put(p, k_land_tail, sizeof k_land_tail);
    FlushInstructionCache(GetCurrentProcess(), start, 1024u);
    return start;
}

static uint64_t rnd64(void) {
    uint64_t hi = rnd();
    return (hi << 32) | rnd();
}

/* c->jb filled by hand (random registers, RIP at the landing code), left through the CRT's longjmp (crt) or
 * lift_leave: 1 when the registers where it lands are the buffer's. */
static int leave_regs(lift_ctx *c, int crt, char *why, size_t n) {
    static const char *const k_names[8] = {"rbx", "rbp", "rsi", "rdi", "r12", "r13", "r14", "r15"};
    _JUMP_BUFFER *jb = (_JUMP_BUFFER *)c->jb;
    static _JUMP_BUFFER want;
    volatile uint16_t fcw = 0u;
    uint64_t gpr[8];
    uint32_t k;
    memset(jb, 0, sizeof *jb);
    jb->Rbx = rnd64(), jb->Rbp = rnd64(), jb->Rsi = rnd64(), jb->Rdi = rnd64();
    jb->R12 = rnd64(), jb->R13 = rnd64(), jb->R14 = rnd64(), jb->R15 = rnd64();
    for (k = 0u; k < 40u; ++k) {
        uint32_t v = rnd();
        memcpy((uint8_t *)&jb->Xmm6 + 4u * k, &v, 4u);
    }
    jb->Rsp = (uint64_t)(uintptr_t)(g_land_stack + sizeof g_land_stack - 64u);
    jb->Rip = (uint64_t)(uintptr_t)land_code();
    jb->MxCsr = _mm_getcsr();
    LIFT_TX(t_fnstcw)((void *)&fcw);
    jb->FpCsr = fcw;
    memcpy(&want, jb, sizeof want);
    memset(&g_landed, 0, sizeof g_landed);
    c->eip = 0x10001000u;
    if (setjmp(g_host_jb) == 0) {
        ((_JUMP_BUFFER *)g_host_jb)->Frame = 0u;
        if (crt) {
            longjmp(c->jb, LIVE_JMP_TRANSFER);
        }
        lift_leave(c);
    }
    gpr[0] = want.Rbx, gpr[1] = want.Rbp, gpr[2] = want.Rsi, gpr[3] = want.Rdi;
    gpr[4] = want.R12, gpr[5] = want.R13, gpr[6] = want.R14, gpr[7] = want.R15;
    for (k = 0u; k < 8u; ++k) {
        if (g_landed.gpr[k] != gpr[k]) {
            snprintf(why, n, "%s %016llx, the buffer's %016llx", k_names[k], g_landed.gpr[k], gpr[k]);
            return 0;
        }
    }
    if (g_landed.rsp != want.Rsp || g_landed.rax != LIVE_JMP_TRANSFER) {
        snprintf(why, n, "rsp %016llx rax %llx, the buffer's rsp %016llx and %d", g_landed.rsp, g_landed.rax,
                 want.Rsp, LIVE_JMP_TRANSFER);
        return 0;
    }
    if (memcmp(g_landed.xmm, &want.Xmm6, sizeof g_landed.xmm) != 0) {
        for (k = 0u; k < 10u && memcmp(g_landed.xmm[k], (const uint8_t *)&want.Xmm6 + 16u * k, 16u) == 0; ++k) {
        }
        snprintf(why, n, "xmm%u differs from the buffer's", k + 6u);
        return 0;
    }
    return 1;
}

static void test_leave(lift_ctx *c) {
    static const uint32_t k_mxcsr[] = {0x1f80u, 0x3f80u, 0x5f80u, 0x7f80u, 0x9fc0u, 0x9f80u}; /* exceptions masked */
    static const uint16_t k_fcw[] = {0x027fu, 0x037fu, 0x067fu, 0x0a7fu, 0x0e7fu, 0x007fu};
    static const struct {
        const unsigned char *code;
        const char *what;
    } k_x87[] = {
        {t_x87_inexact, "an inexact FDIV (PE)"},
        {t_x87_less, "FCOMPP of 0 and 1 (C0)"},
        {t_x87_equal, "FCOMPP of 0 and 0 (C3)"},
        {t_x87_pushed, "one value pushed (TOP 7)"},
        {t_x87_both, "FCOM of 0 and 1 over two values (C0, TOP 6)"},
    };
    uint64_t failed = g_failed, before = g_cases;
    uint32_t i;
    for (i = 0u; i < sizeof k_mxcsr / sizeof k_mxcsr[0]; ++i) {
        volatile uint16_t fcw = k_fcw[i], got_fcw = 0u, host_fcw = 0x027fu;
        volatile uint32_t got_mxcsr;
        c->eip = 0x10001000u;
        if (setjmp(c->jb) == 0) {
            _mm_setcsr(k_mxcsr[i]);
            LIFT_TX(t_fldcw)((void *)&fcw);
            lift_leave(c);
        }
        got_mxcsr = _mm_getcsr();
        LIFT_TX(t_fnstcw)((void *)&got_fcw);
        _mm_setcsr(0x1f80u);
        LIFT_TX(t_fldcw)((void *)&host_fcw);
        ++g_cases;
        if ((got_mxcsr & ~0x3fu) != k_mxcsr[i] || got_fcw != fcw) {
            fail("leave: MXCSR %08x and FCW %04x before lift_leave, %08x and %04x after it", k_mxcsr[i], fcw,
                 got_mxcsr, got_fcw);
        }
    }
    for (i = 0u; i < sizeof k_x87 / sizeof k_x87[0]; ++i) {
        volatile uint16_t sw_before = 0u, sw_after = 0u, host_fcw = 0x027fu;
        c->eip = 0x10001000u;
        if (setjmp(c->jb) == 0) {
            ((_JUMP_BUFFER *)c->jb)->Frame = 0u;
            LIFT_TX(k_x87[i].code)((void *)&sw_before);
            lift_leave(c);
        }
        LIFT_TX(t_fnstsw)((void *)&sw_after);
        LIFT_TX(t_x87_reset)((void *)&host_fcw);
        ++g_cases;
        if (sw_after != sw_before) {
            fail("leave: x87 status word %04x after %s before lift_leave, %04x after it", sw_before, k_x87[i].what,
                 sw_after);
        }
    }
    for (i = 0u; i < 2u; ++i) { /* the CRT's longjmp, the control, then lift_leave */
        char why[160];
        ++g_cases;
        if (!leave_regs(c, i == 0u, why, sizeof why)) {
            fail(i == 0u ? "harness: after the CRT's longjmp: %s (this test cannot judge lift_leave)"
                         : "leave: where lift_leave lands: %s", why);
        }
    }
    printf("leave   lift_leave: %llu cases, %llu mismatches\n", (unsigned long long)(g_cases - before),
           (unsigned long long)(g_failed - failed));
}

/* ---- stub ------------------------------------------------------------------------------------------------------- */

static int stub_cpuid(lift_ctx *c, uint32_t leaf, uint32_t sub) {
    int r[4];
    c->r[LM_EAX] = leaf;
    c->r[LM_ECX] = sub;
    c->r[LM_EBX] = c->r[LM_EDX] = 0xdeadbeefu;
    lift_stub_insn(c, LM_INSN_CPUID);
    __cpuidex(r, (int)leaf, (int)sub);
    ++g_cases;
    if (c->r[LM_EAX] != (uint32_t)r[0] || c->r[LM_EBX] != (uint32_t)r[1] || c->r[LM_ECX] != (uint32_t)r[2] ||
        c->r[LM_EDX] != (uint32_t)r[3]) {
        return fail("stub CPUID %x.%x: %08x %08x %08x %08x, the instruction gives %08x %08x %08x %08x", leaf, sub,
                    c->r[LM_EAX], c->r[LM_EBX], c->r[LM_ECX], c->r[LM_EDX], r[0], r[1], r[2], r[3]);
    }
    return 1;
}

static void test_stub(lift_ctx *c) {
    uint64_t failed = g_failed, before = g_cases, t0, t1, tm;
    unsigned aux = 0u;
    int r[4];
    DWORD_PTR process = 0u, system = 0u, one = 1u;
    GetProcessAffinityMask(GetCurrentProcess(), &process, &system);
    while (one != 0u && (one & process) == 0u) {
        one <<= 1;
    }
    SetThreadAffinityMask(GetCurrentThread(), one); /* one processor: CPUID and RDTSCP answer per processor */
    Sleep(0);
    stub_cpuid(c, 0u, 0u);
    stub_cpuid(c, 1u, 0u);
    stub_cpuid(c, 7u, 0u);
    t0 = __rdtsc();
    lift_stub_insn(c, LM_INSN_RDTSC);
    t1 = __rdtsc();
    tm = ((uint64_t)c->r[LM_EDX] << 32) | c->r[LM_EAX];
    ++g_cases;
    if (tm < t0 || tm > t1) {
        fail("stub RDTSC: EDX:EAX %016llx, not between the host's %016llx and %016llx", tm, t0, t1);
    }
    t0 = __rdtscp(&aux);
    c->r[LM_ECX] = 0xdeadbeefu;
    lift_stub_insn(c, LM_INSN_RDTSCP);
    t1 = __rdtscp(&aux);
    tm = ((uint64_t)c->r[LM_EDX] << 32) | c->r[LM_EAX];
    ++g_cases;
    if (tm < t0 || tm > t1 || c->r[LM_ECX] != aux) {
        fail("stub RDTSCP: EDX:EAX %016llx ECX %08x, the host's %016llx..%016llx and %08x", tm, c->r[LM_ECX], t0, t1, aux);
    }
    __cpuidex(r, 1, 0);
    if ((r[2] >> 27) & 1) { /* OSXSAVE */
        uint64_t x = _xgetbv(0);
        c->r[LM_ECX] = 0u;
        lift_stub_insn(c, LM_INSN_XGETBV);
        ++g_cases;
        if (c->r[LM_EAX] != (uint32_t)x || c->r[LM_EDX] != (uint32_t)(x >> 32)) {
            fail("stub XGETBV 0: EDX:EAX %08x:%08x, the instruction gives %016llx", c->r[LM_EDX], c->r[LM_EAX], x);
        }
    }
    live_fp_enter(c); /* lift_exit restores the host state live_fp_enter saved */
    c->eip = 0x10001000u;
    ++g_cases;
    if (setjmp(c->jb) == 0) {
        lift_stub_insn(c, LM_INSN_TRAP);
        fail("stub kind %u returned", LM_INSN_TRAP);
    } else if (c->tkind != LM_T_EXC || c->tb != LM_X_TRAP || c->ta != 0x10001000u) {
        fail("stub kind %u: terminal %u at %08x class %u, not the trap exception", LM_INSN_TRAP, c->tkind, c->ta, c->tb);
    }
    SetThreadAffinityMask(GetCurrentThread(), process);
    printf("stub    lift_stub_insn: %llu cases, %llu mismatches\n", (unsigned long long)(g_cases - before),
           (unsigned long long)(g_failed - failed));
}

/* ---- fault ------------------------------------------------------------------------------------------------------ */

/* 0 when the access did not fault, else 1 with the faulting data address in *at. */
static int try_access(lift_ctx *c, uint32_t kind, uint32_t addr, uint32_t *at) {
    live_fp_enter(c);
    c->eip = 0x10002000u;
    c->tkind = 0u;
    if (setjmp(c->jb) == 0) {
        switch (kind) {
        case 1u: (void)lift_r8(c, addr); break;
        case 2u: (void)lift_r16(c, addr); break;
        case 4u: (void)lift_r32(c, addr); break;
        case ENV_IMAGE: (void)lift_mptr_env(c, addr, ENV_IMAGE); break;
        default: lift_w32(c, addr, 0x11223344u); break;
        }
        return 0;
    }
    *at = c->tb;
    return c->tkind == LM_T_FAULT ? 1 : 2;
}

static void test_fault(lift_ctx *c) {
    static const struct {
        uint32_t kind, addr; /* kind 1, 2, 4: read of that size; 0: a 4-byte write; ENV_IMAGE: lift_mptr_env */
        int faults;
        uint32_t at;
    } k_cases[] = {
        {4u, (FAULT_PAGE << 12) + 0xff0u, 0, 0u},
        {4u, (FAULT_PAGE << 12) + 0xffcu, 0, 0u},
        {4u, (FAULT_PAGE << 12) + 0xffeu, 1, (FAULT_PAGE + 1u) << 12},
        {2u, (FAULT_PAGE << 12) + 0xfffu, 1, (FAULT_PAGE + 1u) << 12},
        {1u, ((FAULT_PAGE + 1u) << 12) + 4u, 1, ((FAULT_PAGE + 1u) << 12) + 4u},
        {0u, (FAULT_PAGE << 12) + 0xffdu, 1, (FAULT_PAGE + 1u) << 12},
        {0u, ((FAULT_PAGE + 1u) << 12) - 4u, 0, 0u},
        {ENV_IMAGE, (FAULT_PAGE << 12) + 0xfe4u, 0, 0u},
        {ENV_IMAGE, (FAULT_PAGE << 12) + 0xff0u, 1, (FAULT_PAGE << 12) + 0xff0u + ENV_IMAGE - 1u},
        {ENV_IMAGE, ((FAULT_PAGE + 1u) << 12) + 0x10u, 1, ((FAULT_PAGE + 1u) << 12) + 0x10u},
        {ENV_IMAGE, (LIVE_STACK_PAGE << 12) + 0x854u, 0, 0u},
        {4u, (LIVE_STACK_PAGE << 12) + 0x84cu, 0, 0u},
    };
    uint64_t failed = g_failed, before = g_cases;
    uint32_t i;
    map_pages(c, FAULT_PAGE, 1u, 0); /* FAULT_PAGE + 1 stays unmapped */
    map_pages(c, LIVE_STACK_PAGE, 1u, 0);
    for (i = 0u; i < sizeof k_cases / sizeof k_cases[0]; ++i) {
        uint8_t before_bytes[8];
        uint32_t at = 0u;
        int got;
        fill_page(c, FAULT_PAGE);
        memcpy(before_bytes, c->pt[FAULT_PAGE] + LM_PAGE - 8u, 8u);
        got = try_access(c, k_cases[i].kind, k_cases[i].addr, &at);
        ++g_cases;
        if (got != k_cases[i].faults || (got && at != k_cases[i].at)) {
            fail("fault: %s of %u bytes at %08x: %s %08x, expected %s %08x",
                 k_cases[i].kind == ENV_IMAGE ? "x87 environment image" : k_cases[i].kind ? "read" : "write",
                 k_cases[i].kind ? k_cases[i].kind : 4u, k_cases[i].addr, got ? "fault at" : "no fault", at,
                 k_cases[i].faults ? "a fault at" : "no fault", k_cases[i].at);
        } else if (got && memcmp(before_bytes, c->pt[FAULT_PAGE] + LM_PAGE - 8u, 8u) != 0) {
            fail("fault: the faulting write at %08x changed the mapped page", k_cases[i].addr);
        }
    }
    printf("fault   live_access_fault, live_env_access_fault: %llu cases, %llu mismatches\n",
           (unsigned long long)(g_cases - before),
           (unsigned long long)(g_failed - failed));
}

/* ---- link ------------------------------------------------------------------------------------------------------- */
/* Made-up functions in place of lifted ones: each "returns" to EDX as a ret would to its return address, and leaves
 * its mark in EAX. Index 2 is a native stand-in (fn NULL), index 3 calls itself through a linked call, 4 is the record
 * for an address with no lifted code. */
#define LINK_A 0x10001000u
#define LINK_B 0x10002000u
#define LINK_NATIVE 0x10003000u
#define LINK_REC 0x10004000u
#define LINK_NONE 4u
#define LINK_RET 0x10009000u

static uint8_t g_link_cov[LINK_NONE + 1u][8];
static uint32_t g_link_entered[LINK_NONE + 1u];
static uint32_t g_link_finds, g_link_depth, g_link_too_deep, g_link_room, g_link_target;
static uintptr_t g_link_left;
static const uint8_t *g_link_seen_cov;
static volatile long g_link_stop, g_link_exit;
static live_link_rec g_link_recs[LINK_NONE + 1u];

static int link_find(uint32_t eip) {
    ++g_link_finds;
    switch (eip) {
    case LINK_A: return 0;
    case LINK_B: return 1;
    case LINK_NATIVE: return 2;
    case LINK_REC: return 3;
    default: return -1;
    }
}

static void link_fn_a(lift_ctx *c) {
    g_link_seen_cov = c->cov;
    c->r[LM_EAX] += 1u;
    c->eip = c->r[LM_EDX];
}

static void link_fn_b(lift_ctx *c) {
    g_link_seen_cov = c->cov;
    c->r[LM_EAX] += 0x100u;
    c->eip = c->r[LM_EDX];
}

/* Calls itself through a linked call, with 2 KB of its own on the host stack, until live_link_call declines; it stops
 * by itself (a mismatch) before the stack has less than half the room left, so a wrong room check fails here instead
 * of overflowing the stack. */
static void link_fn_rec(lift_ctx *c) {
    static volatile uint32_t site;
    volatile uint8_t frame[2048];
    ULONG_PTR lo = 0u, hi = 0u;
    uintptr_t left;
    frame[(c->r[LM_ECX] + g_link_depth) & 2047u] = 1u;
    GetCurrentThreadStackLimits(&lo, &hi);
    left = (uintptr_t)_AddressOfReturnAddress() - lo;
    ++g_link_depth;
    if (left < g_link_room / 2u) {
        g_link_too_deep = 1u;
    } else if (!live_link_call(c, &site, LINK_REC)) {
        g_link_left = left;
    }
    c->eip = c->r[LM_EDX] + frame[(c->r[LM_ECX] + g_link_depth) & 2047u] * 0u;
}

/* The TEB's DeallocationStack, which live_link_go reads, against GetCurrentThreadStackLimits' low limit. */
static int link_teb_ok(void) {
    ULONG_PTR lo = 0u, hi = 0u;
    GetCurrentThreadStackLimits(&lo, &hi);
    return lo != 0u && (uintptr_t)__readgsqword(0x1478) == lo;
}

typedef struct link_depth_run {
    lift_ctx *c;
    int teb_ok;
} link_depth_run;

static DWORD WINAPI link_depth_thread(void *arg) {
    link_depth_run *run = arg;
    run->teb_ok = link_teb_ok();
    run->c->eip = LINK_REC;
    run->c->r[LM_EDX] = LINK_RET;
    link_fn_rec(run->c);
    return 0u;
}

/* One linked call: what live_link_call or live_link_icall returned, and the state the checks look at. */
static int link_once(lift_ctx *c, volatile uint32_t *site, volatile uint64_t *isite, uint32_t target) {
    g_link_target = target;
    c->eip = target;
    c->r[LM_EAX] = 0u;
    c->r[LM_EDX] = LINK_RET;
    c->cov = g_cov;
    g_link_seen_cov = NULL;
    return isite != NULL ? live_link_icall(c, isite) : live_link_call(c, site, target);
}

static void link_expect(lift_ctx *c, const char *what, int got, int linked, uint32_t eax, uint32_t fn) {
    uint32_t target = g_link_target;
    ++g_cases;
    if (got != linked) {
        fail("link: %s: live_link_call returned %d, expected %d", what, got, linked);
    } else if (c->r[LM_EAX] != eax) {
        fail("link: %s: eax %08x, expected %08x (the callee %s)", what, c->r[LM_EAX], eax, eax ? "ran" : "did not run");
    } else if (c->eip != (linked ? LINK_RET : target) || c->cov != g_cov) {
        fail("link: %s: eip %08x and coverage %s after the call", what, c->eip,
             c->cov == g_cov ? "the caller's" : "not the caller's");
    } else if (linked && g_link_seen_cov != g_link_cov[fn]) {
        fail("link: %s: the callee ran with %s coverage", what, g_link_seen_cov == g_cov ? "the caller's" : "other");
    }
}

/* live_link_set_import's callback in place of live.exe's link_import: the import's call, made (its mark in EAX, the
 * "return" to EDX) or declined. */
static uint32_t g_link_imp_calls;
static int g_link_imp_makes;

static int link_imp(lift_ctx *c) {
    ++g_link_imp_calls;
    if (!g_link_imp_makes) {
        return 0;
    }
    c->r[LM_EAX] += 0x10000u;
    c->eip = c->r[LM_EDX];
    return 1;
}

/* A target with no lifted code goes to the import callback when one is set, at a direct and at an indirect site; the
 * site goes on when it made the call and leaves when it declined; a native stand-in, a call while a stop is pending and
 * a call with no callback never reach it. Links are on (room 0) on entry and on return. */
static void test_link_import(lift_ctx *c, volatile uint32_t *site_none, volatile uint64_t *isite_none,
                             volatile uint32_t *site_native, volatile uint32_t *site) {
    struct {
        const char *what;
        volatile uint32_t *site;
        volatile uint64_t *isite;
        uint32_t target;
        int makes, stop, set, linked, called;
    } k_cases[] = {
        {"an import the callback makes, direct", site_none, NULL, 0x7ffe0000u, 1, 0, 1, 1, 1},
        {"an import the callback makes, indirect", NULL, isite_none, 0x7ffe0000u, 1, 0, 1, 1, 1},
        {"an import the callback declines", NULL, isite_none, 0x7ffe0000u, 0, 0, 1, 0, 1},
        {"a native stand-in with an import callback", site_native, NULL, LINK_NATIVE, 1, 0, 1, 0, 0},
        {"an import while a stop is pending", NULL, isite_none, 0x7ffe0000u, 1, 1, 1, 0, 0},
        {"an import with no callback", site_none, NULL, 0x7ffe0000u, 1, 0, 0, 0, 0},
        {"a lifted target with an import callback", site, NULL, LINK_A, 1, 0, 1, 1, 0},
    };
    uint32_t i;
    for (i = 0u; i < sizeof k_cases / sizeof k_cases[0]; ++i) {
        const uint32_t calls = g_link_imp_calls, entered = g_link_entered[LINK_NONE];
        const int lifted = k_cases[i].target == LINK_A;
        int got;
        live_link_set_import(k_cases[i].set ? link_imp : NULL);
        g_link_imp_makes = k_cases[i].makes;
        g_link_stop = k_cases[i].stop;
        got = link_once(c, k_cases[i].site, k_cases[i].isite, k_cases[i].target);
        g_link_stop = 0;
        ++g_cases;
        if (got != k_cases[i].linked) {
            fail("link: %s: returned %d, expected %d", k_cases[i].what, got, k_cases[i].linked);
        } else if (g_link_imp_calls - calls != (uint32_t)k_cases[i].called) {
            fail("link: %s: the import callback ran %u times, expected %d", k_cases[i].what, g_link_imp_calls - calls,
                 k_cases[i].called);
        } else if (c->r[LM_EAX] != (!got ? 0u : lifted ? 1u : 0x10000u)
                   || c->eip != (got ? LINK_RET : k_cases[i].target) || c->cov != g_cov) {
            fail("link: %s: eax %08x, eip %08x and coverage %s after the call", k_cases[i].what, c->r[LM_EAX], c->eip,
                 c->cov == g_cov ? "the caller's" : "not the caller's");
        } else if (g_link_entered[LINK_NONE] != entered) {
            fail("link: %s: an import counted an entry", k_cases[i].what);
        }
    }
    live_link_set_import(NULL);
}

static void test_link(lift_ctx *c) {
    uint64_t failed = g_failed, before = g_cases;
    volatile uint32_t site = 0u, site_native = 0u, site_none = 0u;
    volatile uint64_t isite = 0u, isite_none = 0u;
    uint32_t finds, entered;
    link_depth_run run;
    HANDLE thread;
    static const lift_fn fns[LINK_NONE] = {link_fn_a, link_fn_b, NULL, link_fn_rec};
    for (uint32_t k = 0u; k <= LINK_NONE; ++k) {
        g_link_recs[k].fn = k < LINK_NONE ? fns[k] : NULL;
        g_link_recs[k].cov = g_link_cov[k];
        g_link_recs[k].entered = &g_link_entered[k];
    }
    live_link_set(g_link_recs, LINK_NONE, link_find, &g_link_stop, &g_link_exit, 0u, 1);

    link_expect(c, "a direct call", link_once(c, &site, NULL, LINK_A), 1, 1u, 0u);
    ++g_cases;
    if (g_link_entered[0] != 1u || g_link_finds != 1u || site != 1u) {
        fail("link: a direct call: entered %u times, %u lookups, site %u (expected 1, 1, 1)", g_link_entered[0],
             g_link_finds, site);
    }
    link_expect(c, "the same site again", link_once(c, &site, NULL, LINK_A), 1, 1u, 0u);
    ++g_cases;
    if (g_link_entered[0] != 2u || g_link_finds != 1u) {
        fail("link: the same site again: entered %u times, %u lookups (expected 2, 1: the site keeps its target)",
             g_link_entered[0], g_link_finds);
    }
    link_expect(c, "a native stand-in", link_once(c, &site_native, NULL, LINK_NATIVE), 0, 0u, 2u);
    link_expect(c, "no lifted code", link_once(c, &site_none, NULL, 0x7ffe0000u), 0, 0u, LINK_NONE);
    ++g_cases;
    if (g_link_entered[2] != 0u || g_link_entered[LINK_NONE] != 0u || site_none != LINK_NONE + 1u) {
        fail("link: a native stand-in or no lifted code counted an entry (%u, %u) or the site holds %u",
             g_link_entered[2], g_link_entered[LINK_NONE], site_none);
    }

    finds = g_link_finds;
    entered = g_link_entered[1];
    g_link_stop = 1;
    link_expect(c, "a stop pending", link_once(c, &site, NULL, LINK_B), 0, 0u, 1u);
    g_link_stop = 0;
    g_link_exit = 1;
    link_expect(c, "the process ending", link_once(c, &site, NULL, LINK_B), 0, 0u, 1u);
    g_link_exit = 0;
    live_link_set(g_link_recs, LINK_NONE, link_find, &g_link_stop, &g_link_exit, 0u, 0);
    link_expect(c, "links off", link_once(c, &site, NULL, LINK_B), 0, 0u, 1u);
    live_link_set(g_link_recs, LINK_NONE, link_find, &g_link_stop, &g_link_exit, 0xffffffffu, 1);
    link_expect(c, "less host stack left than the room", link_once(c, &site, NULL, LINK_B), 0, 0u, 1u);
    ++g_cases;
    if (g_link_finds != finds || g_link_entered[1] != entered) {
        fail("link: a declined call looked its target up or counted an entry");
    }

    live_link_set(g_link_recs, LINK_NONE, link_find, &g_link_stop, &g_link_exit, 0u, 1);
    link_expect(c, "an indirect call", link_once(c, NULL, &isite, LINK_A), 1, 1u, 0u);
    link_expect(c, "the same indirect site, another target", link_once(c, NULL, &isite, LINK_B), 1, 0x100u, 1u);
    link_expect(c, "the same indirect site, the first target", link_once(c, NULL, &isite, LINK_A), 1, 1u, 0u);
    finds = g_link_finds;
    link_expect(c, "the same indirect site, the same target", link_once(c, NULL, &isite, LINK_A), 1, 1u, 0u);
    ++g_cases;
    if (g_link_finds != finds) {
        fail("link: an indirect site looked up the target it holds");
    }
    link_expect(c, "an indirect call to no lifted code", link_once(c, NULL, &isite_none, 0x7ffe0000u), 0, 0u, LINK_NONE);
    test_link_import(c, &site_none, &isite_none, &site_native, &site);

    /* Depth: on a thread with a 1 MB stack and 256 KB of room, the chain links until about the room is left. */
    g_link_room = 256u << 10;
    g_link_depth = 0u;
    live_link_set(g_link_recs, LINK_NONE, link_find, &g_link_stop, &g_link_exit, g_link_room, 1);
    run.c = c;
    run.teb_ok = 0;
    thread = CreateThread(NULL, 1u << 20, link_depth_thread, &run, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    if (thread == NULL) {
        fail("link: cannot start the depth thread");
    } else {
        WaitForSingleObject(thread, INFINITE);
        CloseHandle(thread);
        g_cases += 2u;
        if (!link_teb_ok() || !run.teb_ok) {
            fail("link: gs:[0x1478] is not GetCurrentThreadStackLimits' low limit (main thread %d, a 1 MB thread %d)",
                 link_teb_ok(), run.teb_ok);
        }
        if (g_link_too_deep || g_link_depth < 64u || g_link_left + 8192u < g_link_room || g_link_left > g_link_room + 8192u) {
            fail("link: a chain of linked calls on a 1 MB stack with %u bytes of room: %u deep, %s, %llu bytes left where "
                 "it stopped", g_link_room, g_link_depth, g_link_too_deep ? "went past half the room" : "stopped by itself",
                 (unsigned long long)g_link_left);
        }
    }
    live_link_set(NULL, 0u, NULL, NULL, NULL, 0u, 0);
    printf("link    live_link_call, live_link_icall: %llu cases, %llu mismatches; a 1 MB stack linked %u deep and "
           "stopped with %llu bytes left (room %u)\n", (unsigned long long)(g_cases - before),
           (unsigned long long)(g_failed - failed), g_link_depth, (unsigned long long)g_link_left, g_link_room);
}

/* ---- string ----------------------------------------------------------------------------------------------------- */

/* lift_rt.c's helpers as live_rt.c compiles them, beside its own lift_stos and lift_movs. */
void lift_stos_trial(lift_ctx *c, uint32_t size, uint32_t rep);
void lift_movs_trial(lift_ctx *c, uint32_t size, uint32_t rep, uint32_t seg_base);

#define STR_PAGE 0x20050u /* STR_PAGES guest pages, each on a host page of its own; the pages either side unmapped */
#define STR_PAGES 3u

typedef struct str_state {
    uint32_t r[8], tkind, ta, tb, status;
    uint64_t steps;
    int stopped; /* the helper ended through c->jb: a fault or the step limit */
    uint8_t mem[STR_PAGES][LM_PAGE];
} str_state;

typedef struct str_case {
    uint32_t r[8], df, size, rep, seg;
    uint64_t steps, budget, limit;
} str_case;

static str_state g_str_in, g_str_trial, g_str_live;

static void str_run(lift_ctx *c, const str_case *k, int movs, int live, str_state *out) {
    uint32_t p;
    for (p = 0u; p < STR_PAGES; ++p) {
        memcpy(c->pt[STR_PAGE + p], g_str_in.mem[p], LM_PAGE);
    }
    memcpy(c->r, k->r, sizeof c->r);
    c->df = (uint8_t)k->df;
    c->steps = k->steps;
    c->budget = k->budget;
    c->limit = k->limit;
    c->tkind = 0u;
    c->ta = c->tb = 0u;
    c->status = LM_S_OK;
    c->eip = 0x10003000u;
    live_fp_enter(c);
    out->stopped = 0;
    if (setjmp(c->jb) == 0) {
        if (movs) {
            (live ? lift_movs : lift_movs_trial)(c, k->size, k->rep, k->seg);
        } else {
            (live ? lift_stos : lift_stos_trial)(c, k->size, k->rep);
        }
    } else {
        out->stopped = 1;
    }
    memcpy(out->r, c->r, sizeof out->r);
    out->steps = c->steps;
    out->tkind = c->tkind;
    out->ta = c->ta;
    out->tb = c->tb;
    out->status = c->status;
    for (p = 0u; p < STR_PAGES; ++p) {
        memcpy(out->mem[p], c->pt[STR_PAGE + p], LM_PAGE);
    }
}

/* A guest address: mostly in the string pages, often within 16 bytes of a page boundary, sometimes on an unmapped
 * page either side. */
static uint32_t str_addr(void) {
    uint32_t r = rnd(), lo = STR_PAGE << 12;
    switch (r & 7u) {
    case 0u: return lo - 64u + (rnd() & 127u);
    case 1u: return lo + STR_PAGES * LM_PAGE - 64u + (rnd() & 127u);
    case 2u:
    case 3u: return lo + (1u + rnd() % (STR_PAGES - 1u)) * LM_PAGE - 16u + (rnd() & 31u);
    default: return lo + rnd() % (STR_PAGES * LM_PAGE);
    }
}

static uint32_t str_count(uint32_t size) {
    uint32_t r = rnd();
    switch (r & 7u) {
    case 0u: return (r >> 3) & 3u;
    case 1u:
    case 2u: return 1u + ((r >> 3) & 15u);
    case 3u:
    case 4u: return 1u + (r >> 3) % 600u;
    case 5u: return 0xffffffffu - ((r >> 3) & 7u);
    default: return 1u + (r >> 3) % ((STR_PAGES * LM_PAGE + 256u) / size);
    }
}

/* lift_stos and lift_movs against lift_rt.c's lift_stos and lift_movs from the same registers, flags, step count, step
 * budget and memory: the registers, the step count, how the helper ended (returned, or a fault or the step limit
 * with its kind, address and status) and the string pages. */
static void test_string(lift_ctx *c, uint32_t cases) {
    static const uint32_t k_sizes[3] = {1u, 2u, 4u};
    uint64_t failed = g_failed, before = g_cases;
    uint32_t i, p;
    map_pages(c, STR_PAGE, STR_PAGES, 0);
    for (i = 0u; i < 2u * cases; ++i) {
        int movs = (int)(i & 1u);
        str_case k;
        uint32_t r = rnd(), src;
        for (p = 0u; p < STR_PAGES; ++p) {
            fill_page(c, STR_PAGE + p);
            memcpy(g_str_in.mem[p], c->pt[STR_PAGE + p], LM_PAGE);
        }
        for (p = 0u; p < 8u; ++p) {
            k.r[p] = operand();
        }
        k.size = k_sizes[r % 3u];
        k.rep = (r >> 2) % 8u == 0u ? LIFT_REP_NONE : (r >> 2) % 8u == 1u ? LIFT_REP_NE : LIFT_REP_E;
        k.df = (r >> 5) % 10u == 0u;
        k.seg = (r >> 9) % 4u == 0u ? rnd() : 0u;
        k.r[LM_ECX] = str_count(k.size);
        k.r[LM_EDI] = str_addr();
        /* the source: elsewhere in the pages, or close before or after the destination (an overlapping copy) */
        src = (r >> 11) % 3u == 0u ? str_addr() : k.r[LM_EDI] + ((r >> 13) % 2u ? rnd() % 64u : 0u - rnd() % 64u);
        k.r[LM_ESI] = src - k.seg;
        k.steps = rnd();
        k.budget = (r >> 14) % 2u ? ~0ull : k.steps + rnd() % 700u;
        k.limit = (r >> 15) % 4u == 0u && k.budget != ~0ull ? k.budget + rnd() % 64u : k.budget;
        str_run(c, &k, movs, 0, &g_str_trial);
        str_run(c, &k, movs, 1, &g_str_live);
        ++g_cases;
        if (memcmp(g_str_trial.r, g_str_live.r, sizeof g_str_trial.r) != 0 || g_str_trial.steps != g_str_live.steps
            || g_str_trial.stopped != g_str_live.stopped || g_str_trial.tkind != g_str_live.tkind
            || g_str_trial.ta != g_str_live.ta || g_str_trial.tb != g_str_live.tb || g_str_trial.status != g_str_live.status) {
            fail("string %s size %u rep %u df %u ecx %08x edi %08x src %08x budget %s+%llu: lift_rt.c ecx %08x "
                 "edi %08x esi %08x steps +%llu %s kind %u at %08x; live ecx %08x edi %08x esi %08x steps +%llu %s kind %u at %08x",
                 movs ? "movs" : "stos", k.size, k.rep, k.df, k.r[LM_ECX], k.r[LM_EDI], src,
                 k.budget == ~0ull ? "none " : "", (unsigned long long)(k.budget == ~0ull ? 0u : k.budget - k.steps),
                 g_str_trial.r[LM_ECX], g_str_trial.r[LM_EDI], g_str_trial.r[LM_ESI],
                 (unsigned long long)(g_str_trial.steps - k.steps), g_str_trial.stopped ? "stopped" : "returned",
                 g_str_trial.tkind, g_str_trial.tb, g_str_live.r[LM_ECX], g_str_live.r[LM_EDI], g_str_live.r[LM_ESI],
                 (unsigned long long)(g_str_live.steps - k.steps), g_str_live.stopped ? "stopped" : "returned",
                 g_str_live.tkind, g_str_live.tb);
        } else if (memcmp(g_str_trial.mem, g_str_live.mem, sizeof g_str_trial.mem) != 0) {
            fail("string %s size %u rep %u df %u ecx %08x edi %08x src %08x: the pages differ", movs ? "movs" : "stos",
                 k.size, k.rep, k.df, k.r[LM_ECX], k.r[LM_EDI], src);
        }
    }
    printf("string  lift_stos, lift_movs: %llu cases, %llu mismatches\n", (unsigned long long)(g_cases - before),
           (unsigned long long)(g_failed - failed));
}

/* ---- leafs ------------------------------------------------------------------------------------------------------ */

#ifdef LIVE_RT_LEAFS
typedef struct leaf_state {
    uint32_t r[8], eflags, eip;
    int end; /* 2 control left through ret, 0 the snippet ran through, 1 stopped (a fault) */
    uint32_t tkind, tb;
    uint8_t data[2][LM_PAGE], stack[2][LM_PAGE];
} leaf_state;

static void leaf_load(lift_ctx *c, const leaf_state *s) {
    memcpy(c->r, s->r, sizeof s->r);
    lift_eflags_set(c, s->eflags);
    memcpy(c->pt[LEAF_PAGE], s->data[0], LM_PAGE);
    memcpy(c->pt[LEAF_PAGE + 1u], s->data[1], LM_PAGE);
    memcpy(c->pt[STACK_PAGE], s->stack[0], LM_PAGE);
    memcpy(c->pt[STACK_PAGE + 1u], s->stack[1], LM_PAGE);
    c->cov = g_cov;
    c->steps = 0u;
    c->budget = c->limit = ~0ull;
    c->tkind = 0u;
    live_fp_enter(c);
}

static void leaf_save(const lift_ctx *c, leaf_state *s, int end) {
    memcpy(s->r, c->r, sizeof s->r);
    s->eflags = lift_eflags_get(c);
    s->eip = c->eip;
    s->end = end;
    s->tkind = c->tkind;
    s->tb = c->tb;
    memcpy(s->data[0], c->pt[LEAF_PAGE], LM_PAGE);
    memcpy(s->data[1], c->pt[LEAF_PAGE + 1u], LM_PAGE);
    memcpy(s->stack[0], c->pt[STACK_PAGE], LM_PAGE);
    memcpy(s->stack[1], c->pt[STACK_PAGE + 1u], LM_PAGE);
}

static void run_lifted(lift_ctx *c, const live_rt_leaf *leaf, leaf_state *out) {
    int j;
    lift_push32(c, RET_SENTINEL); /* the call */
    c->eip = leaf->entry;
    j = setjmp(c->jb);
    if (j == 0) {
        leaf->lifted(c);
        j = 3; /* a lifted function never returns */
    }
    leaf_save(c, out, j);
}

static void run_snippet(lift_ctx *c, const live_rt_leaf *leaf, leaf_state *out) {
    int j;
    c->eip = leaf->entry; /* only a fault's address (ta, not compared) depends on it */
    j = setjmp(c->jb);
    if (j == 0) {
        leaf->snippet(c);
    }
    leaf_save(c, out, j);
}

static uint32_t leaf_pointer(void) { /* mostly into the data pages (also across their boundary), else unmapped */
    return (rnd() & 7u) != 0u ? (LEAF_PAGE << 12) + rnd() % (2u * LM_PAGE - 12u) : UNMAPPED + (rnd() & 0xffcu);
}

static void test_leafs(lift_ctx *c, uint32_t cases) {
    static leaf_state init, lifted, snippet;
    uint32_t i, n;
    map_pages(c, LEAF_PAGE, 2u, 1);
    map_pages(c, STACK_PAGE, 2u, 1);
    for (i = 0u; i < live_rt_leaf_count; ++i) {
        const live_rt_leaf *leaf = &live_rt_leafs[i];
        uint64_t failed = g_failed, before = g_cases, faults = 0u;
        for (n = 0u; n < cases; ++n) {
            uint32_t k, esp = (STACK_PAGE << 12) + 0x1000u + (rnd() % 0x300u) * 4u;
            for (k = 0u; k < 8u; ++k) {
                init.r[k] = operand();
            }
            init.r[LM_ECX] = leaf_pointer();
            init.r[LM_ESP] = esp;
            init.eflags = (rnd() & 0xcd5u) | 0x2u; /* CF PF AF ZF SF DF OF */
            for (k = 0u; k < LM_PAGE; k += 4u) {
                uint32_t v[4] = {rnd(), rnd(), rnd(), rnd()};
                memcpy(init.data[0] + k, &v[0], 4u);
                memcpy(init.data[1] + k, &v[1], 4u);
                memcpy(init.stack[0] + k, &v[2], 4u);
                memcpy(init.stack[1] + k, &v[3], 4u);
            }
            { /* the argument the caller pushed: a pointer (as 0x1011fe30 takes) or a value */
                uint32_t arg = rnd() & 1u ? leaf_pointer() : operand(), off = esp - (STACK_PAGE << 12);
                memcpy(init.stack[off >> 12] + (off & (LM_PAGE - 1u)), &arg, 4u);
            }
            leaf_load(c, &init);
            run_lifted(c, leaf, &lifted);
            leaf_load(c, &init);
            run_snippet(c, leaf, &snippet);
            ++g_cases;
            if (lifted.end == 1 || snippet.end == 1) {
                ++faults;
                if (lifted.end != snippet.end || lifted.tkind != snippet.tkind || lifted.tb != snippet.tb) {
                    fail("leaf %08x ecx=%08x arg case %u: the callee ends %d (%u at %08x), the snippet %d (%u at %08x)",
                         leaf->entry, init.r[LM_ECX], n, lifted.end, lifted.tkind, lifted.tb, snippet.end,
                         snippet.tkind, snippet.tb);
                }
                continue;
            }
            if (lifted.end != 2 || lifted.eip != RET_SENTINEL || snippet.end != 0) {
                fail("leaf %08x case %u: the callee ends %d at %08x, the snippet %d", leaf->entry, n, lifted.end,
                     lifted.eip, snippet.end);
                continue;
            }
            if (memcmp(lifted.r, snippet.r, sizeof lifted.r) != 0 || lifted.eflags != snippet.eflags) {
                fail("leaf %08x case %u: eax..edi %08x %08x %08x %08x %08x %08x %08x %08x flags %08x after the call, "
                     "%08x %08x %08x %08x %08x %08x %08x %08x flags %08x after the snippet", leaf->entry, n,
                     lifted.r[0], lifted.r[1], lifted.r[2], lifted.r[3], lifted.r[4], lifted.r[5], lifted.r[6],
                     lifted.r[7], lifted.eflags, snippet.r[0], snippet.r[1], snippet.r[2], snippet.r[3], snippet.r[4],
                     snippet.r[5], snippet.r[6], snippet.r[7], snippet.eflags);
                continue;
            }
            {
                uint32_t live_off = lifted.r[LM_ESP] - (STACK_PAGE << 12);
                const uint8_t *a = &lifted.stack[0][0], *b = &snippet.stack[0][0];
                if (memcmp(lifted.data, snippet.data, sizeof lifted.data) != 0 ||
                    memcmp(a + live_off, b + live_off, 2u * LM_PAGE - live_off) != 0) {
                    fail("leaf %08x case %u: memory differs (data pages, or the stack at and above ESP %08x)",
                         leaf->entry, n, lifted.r[LM_ESP]);
                }
            }
        }
        printf("leafs   %08x inlined against the callee: %llu cases (%llu faulting), %llu mismatches\n", leaf->entry,
               (unsigned long long)(g_cases - before), (unsigned long long)faults,
               (unsigned long long)(g_failed - failed));
    }
}
#endif

int main(int argc, char **argv) {
    uint32_t cases = argc > 1 ? (uint32_t)strtoul(argv[1], NULL, 0) : 20000u;
    lift_ctx *c;
    setvbuf(stdout, NULL, _IONBF, 0);
    lift_pin_performance_cores(); /* the flag helpers model the performance cores (lift_rt.h) */
    g_code = VirtualAlloc(NULL, 4096u, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    c = lift_ctx_create();
    if (g_code == NULL || c == NULL) {
        fprintf(stderr, "test_live_rt: out of memory\n");
        return 2;
    }
    test_lock(c, cases);
    test_leave(c);
    test_stub(c);
    test_fault(c);
    test_link(c);
    test_string(c, cases);
#ifdef LIVE_RT_LEAFS
    test_leafs(c, cases);
#else
    printf("leafs   SKIPPED: built without the generated callees\n");
#endif
    printf("test_live_rt: %llu cases, %llu mismatches\n", (unsigned long long)g_cases, (unsigned long long)g_failed);
    return g_failed != 0u;
}
