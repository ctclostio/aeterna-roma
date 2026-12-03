/*
 * live_rt.c - the lifted runtime with real control transfers. See live.h.
 *
 * lift_rt.c is compiled unchanged; only the two entry points that stand in
 * for the outside world during a trial are replaced:
 *
 *   lift_leave      a trial records a call event and applies a stub; here the
 *                   transfer is real and goes back to the dispatch loop. The
 *                   generated functions of lifted.dll leave by return instead
 *                   (live_only.h); this serves the native stand-ins and the
 *                   atomic forms they hand calls to, shims and guest_call.
 *   lift_stub_insn  a trial writes seed-derived values; here CPUID, RDTSC,
 *                   RDTSCP and XGETBV execute on the host.
 *
 * and REP STOS and REP MOVS (lift_stos, lift_movs) run lift_rt.c's loop with
 * whole-page blocks between its iterations (see "string instructions").
 *
 * Faults, exceptions, untranslated instructions and the instruction budget
 * keep lift_rt.c's behaviour and end the run (LIVE_JMP_STOP).
 */
#include "../lifted_runtime/lift_model.h"

/* A guest page is valid when the runner has mapped it (lift_ctx.pt), not
 * when the trial model's fixed image and arena ranges say so. */
static int live_access_fault(const lm_env *env, uint32_t addr, uint32_t len, uint32_t *fault_addr);
static int live_env_access_fault(const lm_env *env, uint32_t addr, uint32_t len, uint32_t *fault_addr);

/* lift_rt.c keeps the context its host-fault handler serves in one static, `g_ctx`. Each guest thread has its
 * own context, so here the name stands for a per-thread slot: its declaration in lift_rt.c then declares the
 * accessor below, and every use reads or writes the calling thread's slot. */
#define g_ctx (*live_ctx_slot())
#define lm_access_fault live_access_fault
#define lm_env_access_fault live_env_access_fault
#define lift_leave lift_leave_trial
#define lift_stub_insn lift_stub_insn_trial
#define lift_movs lift_movs_trial
#define lift_stos lift_stos_trial
#include "../lifted_runtime/lift_rt.c"
#undef g_ctx
#undef lm_access_fault
#undef lm_env_access_fault
#undef lift_leave
#undef lift_stub_insn
#undef lift_movs
#undef lift_stos

static __declspec(thread) lift_ctx *live_thread_ctx;
static lift_ctx **live_ctx_slot(void) {
    return &live_thread_ctx;
}

static int live_access_fault(const lm_env *env, uint32_t addr, uint32_t len, uint32_t *fault_addr) {
    const lift_ctx *c = (const lift_ctx *)((const char *)env - offsetof(lift_ctx, env));
    uint32_t last = addr + (len - 1u);
    if (c->pt[addr >> 12] == NULL) {
        *fault_addr = addr;
        return 1;
    }
    if (((addr ^ last) >> 12) != 0u && c->pt[last >> 12] == NULL) {
        *fault_addr = last & ~(LM_PAGE - 1u);
        return 1;
    }
    return 0;
}

/* lm_env_access_fault's rule for an x87 environment or state image (lift_mptr_env: FNSTENV, FLDENV, FNSAVE,
 * FRSTOR), the image's last byte checked first, on the runner's pages. */
static int live_env_access_fault(const lm_env *env, uint32_t addr, uint32_t len, uint32_t *fault_addr) {
    const lift_ctx *c = (const lift_ctx *)((const char *)env - offsetof(lift_ctx, env));
    uint32_t last = addr + (len - 1u);
    if (c->pt[addr >> 12] != NULL && c->pt[last >> 12] == NULL) {
        *fault_addr = last;
        return 1;
    }
    return live_access_fault(env, addr, len, fault_addr);
}

#include "live.h"

#include <intrin.h>

/* fnstcw word ptr [rcx]; ret */
LIFT_THUNK(live_fnstcw) = {0xd9, 0x39, 0xc3};

/* live_jump(jb, value): setjmp returns value where it saved jb, as longjmp makes it with a zero Frame (no
 * unwinding), without longjmp's LDMXCSR, FNCLEX and FLDCW: the MXCSR, the x87 control word and the x87 status
 * word (exception flags, condition codes, TOP) stay the guest's. The CRT's math exits read the precision flag
 * right after a transfer (fnstsw at 0x116b328c, after the jmp from 0x116a0c88, 0x116a0d98 and 0x116b8348).
 * The binaries are not /CETCOMPAT: there is no shadow stack to unwind. */
_Static_assert(offsetof(_JUMP_BUFFER, Rbx) == 0x08 && offsetof(_JUMP_BUFFER, Rsp) == 0x10 &&
                   offsetof(_JUMP_BUFFER, Rbp) == 0x18 && offsetof(_JUMP_BUFFER, Rsi) == 0x20 &&
                   offsetof(_JUMP_BUFFER, Rdi) == 0x28 && offsetof(_JUMP_BUFFER, R12) == 0x30 &&
                   offsetof(_JUMP_BUFFER, R15) == 0x48 && offsetof(_JUMP_BUFFER, Rip) == 0x50 &&
                   offsetof(_JUMP_BUFFER, Xmm6) == 0x60 && offsetof(_JUMP_BUFFER, Xmm15) == 0xf0,
               "live_jump reads _JUMP_BUFFER at these offsets");
LIFT_THUNK(live_jump) = {
    0x89, 0xd0,                                           /* mov eax, edx */
    0x48, 0x8b, 0x59, 0x08,                               /* mov rbx, [rcx+08h] */
    0x48, 0x8b, 0x69, 0x18,                               /* mov rbp, [rcx+18h] */
    0x48, 0x8b, 0x71, 0x20,                               /* mov rsi, [rcx+20h] */
    0x48, 0x8b, 0x79, 0x28,                               /* mov rdi, [rcx+28h] */
    0x4c, 0x8b, 0x61, 0x30,                               /* mov r12, [rcx+30h] */
    0x4c, 0x8b, 0x69, 0x38,                               /* mov r13, [rcx+38h] */
    0x4c, 0x8b, 0x71, 0x40,                               /* mov r14, [rcx+40h] */
    0x4c, 0x8b, 0x79, 0x48,                               /* mov r15, [rcx+48h] */
    0xf3, 0x0f, 0x6f, 0x71, 0x60,                         /* movdqu xmm6, [rcx+60h] */
    0xf3, 0x0f, 0x6f, 0x79, 0x70,                         /* movdqu xmm7, [rcx+70h] */
    0xf3, 0x44, 0x0f, 0x6f, 0x81, 0x80, 0x00, 0x00, 0x00, /* movdqu xmm8, [rcx+80h] */
    0xf3, 0x44, 0x0f, 0x6f, 0x89, 0x90, 0x00, 0x00, 0x00, /* movdqu xmm9, [rcx+90h] */
    0xf3, 0x44, 0x0f, 0x6f, 0x91, 0xa0, 0x00, 0x00, 0x00, /* movdqu xmm10, [rcx+0a0h] */
    0xf3, 0x44, 0x0f, 0x6f, 0x99, 0xb0, 0x00, 0x00, 0x00, /* movdqu xmm11, [rcx+0b0h] */
    0xf3, 0x44, 0x0f, 0x6f, 0xa1, 0xc0, 0x00, 0x00, 0x00, /* movdqu xmm12, [rcx+0c0h] */
    0xf3, 0x44, 0x0f, 0x6f, 0xa9, 0xd0, 0x00, 0x00, 0x00, /* movdqu xmm13, [rcx+0d0h] */
    0xf3, 0x44, 0x0f, 0x6f, 0xb1, 0xe0, 0x00, 0x00, 0x00, /* movdqu xmm14, [rcx+0e0h] */
    0xf3, 0x44, 0x0f, 0x6f, 0xb9, 0xf0, 0x00, 0x00, 0x00, /* movdqu xmm15, [rcx+0f0h] */
    0x48, 0x8b, 0x51, 0x50,                               /* mov rdx, [rcx+50h] */
    0x48, 0x8b, 0x61, 0x10,                               /* mov rsp, [rcx+10h] */
    0xff, 0xe2,                                           /* jmp rdx */
};
typedef void (*live_jump_fn)(void *jb, int value);

void lift_leave(lift_ctx *c) {
    /* The MXCSR and x87 control word stay live through live_jump. The buffer gets them too, for a
     * LIVE_JMP_STOP longjmp from this level, which reloads them. */
    _JUMP_BUFFER *jb = (_JUMP_BUFFER *)c->jb;
    jb->MxCsr = _mm_getcsr();
    LIFT_TX(live_fnstcw)(&jb->FpCsr);
    ((live_jump_fn)(void *)live_jump)(c->jb, LIVE_JMP_TRANSFER);
    __assume(0);
}

void lift_stub_insn(lift_ctx *c, uint32_t kind) {
    int r[4];
    uint64_t v;
    unsigned aux;
    switch (kind) {
    case LM_INSN_CPUID:
        __cpuidex(r, (int)c->r[LM_EAX], (int)c->r[LM_ECX]);
        c->r[LM_EAX] = (uint32_t)r[0];
        c->r[LM_EBX] = (uint32_t)r[1];
        c->r[LM_ECX] = (uint32_t)r[2];
        c->r[LM_EDX] = (uint32_t)r[3];
        break;
    case LM_INSN_RDTSC:
        v = __rdtsc();
        c->r[LM_EAX] = (uint32_t)v;
        c->r[LM_EDX] = (uint32_t)(v >> 32);
        break;
    case LM_INSN_RDTSCP:
        v = __rdtscp(&aux);
        c->r[LM_EAX] = (uint32_t)v;
        c->r[LM_EDX] = (uint32_t)(v >> 32);
        c->r[LM_ECX] = aux;
        break;
    case LM_INSN_XGETBV:
        v = _xgetbv(c->r[LM_ECX]);
        c->r[LM_EAX] = (uint32_t)v;
        c->r[LM_EDX] = (uint32_t)(v >> 32);
        break;
    default:
        lift_exc(c, LM_X_TRAP);
    }
}

/* ---- string instructions --------------------------------------------------------------------------------------------
 * REP STOS and REP MOVS with DF clear run lift_rt.c's loop (one iteration through lift_w8/16/32 and lift_r8/16/32,
 * then rep_next), and after each iteration the iterations that follow wholly on the guest pages that iteration wrote
 * (STOS) or read and wrote (MOVS) run as one block: the host's REP STOS fills the destination, memmove copies the
 * source, and ECX, EDI and ESI move and the step count grows as that many iterations move and count them. An
 * iteration that reaches another page runs alone, so an unmapped page, or a page whose guest protection forbids the
 * access (protection is the same across a page), faults where lift_rt.c's loop faults, with that iteration's registers
 * and step count. A block stops one iteration short of the last, whose ECX of 0 ends the loop, and short of the step
 * budget (rep_next calls lift_step_limit from c->budget on). A MOVS block is not taken when its destination starts
 * inside its source, after the start (the loop would read bytes it wrote there). DF set, no REP prefix, an exploration
 * record or a trace: lift_rt.c's helper as it is (lift_stos_trial, lift_movs_trial).
 * scripts/lift/check_live_rt.py (test_live_rt.c, part string) compares both with lift_rt.c's. */

/* How many iterations of size bytes from next on lie wholly on the page of last (the last byte the iteration before
 * accessed), at most limit. */
static uint32_t live_rep_room(uint32_t last, uint32_t next, uint32_t size, uint32_t limit) {
    uint32_t room;
    if ((last >> 12) != (next >> 12)) {
        return 0u;
    }
    room = (LM_PAGE - (next & (LM_PAGE - 1u))) / size;
    return room < limit ? room : limit;
}

/* The iterations a block may take: ECX less the last one, and no more rep_next calls than reach c->budget. */
static uint32_t live_rep_limit(const lift_ctx *c) {
    uint64_t left = c->budget > c->steps ? c->budget - c->steps : 0u;
    uint32_t n = c->r[LM_ECX] - 1u;
    return left < n ? (uint32_t)left : n;
}

void lift_stos(lift_ctx *c, uint32_t size, uint32_t rep) {
    if (rep == LIFT_REP_NONE || c->df || c->xp != NULL || c->trace != NULL) {
        lift_stos_trial(c, size, rep);
        return;
    }
    if (c->r[LM_ECX] == 0u) {
        return;
    }
    for (;;) {
        uint32_t next = c->r[LM_EDI] + size, n;
        wr_n(c, c->r[LM_EDI], c->r[LM_EAX], size);
        c->r[LM_EDI] = next;
        if (--c->r[LM_ECX] == 0u) {
            return;
        }
        rep_next(c);
        n = live_rep_room(next - 1u, next, size, live_rep_limit(c));
        if (n != 0u) {
            uint8_t *p = c->pt[next >> 12] + (next & (LM_PAGE - 1u));
            if (size == 1u) {
                __stosb(p, (uint8_t)c->r[LM_EAX], n);
            } else if (size == 2u) {
                __stosw((unsigned short *)p, (unsigned short)c->r[LM_EAX], n);
            } else {
                __stosd((unsigned long *)p, c->r[LM_EAX], n);
            }
            c->r[LM_EDI] = next + n * size;
            c->r[LM_ECX] -= n;
            c->steps += n;
        }
    }
}

void lift_movs(lift_ctx *c, uint32_t size, uint32_t rep, uint32_t seg_base) {
    if (rep == LIFT_REP_NONE || c->df || c->xp != NULL || c->trace != NULL) {
        lift_movs_trial(c, size, rep, seg_base);
        return;
    }
    if (c->r[LM_ECX] == 0u) {
        return;
    }
    for (;;) {
        uint32_t src = seg_base + c->r[LM_ESI] + size, dst = c->r[LM_EDI] + size, n;
        wr_n(c, c->r[LM_EDI], rd_n(c, seg_base + c->r[LM_ESI], size), size);
        c->r[LM_ESI] += size;
        c->r[LM_EDI] = dst;
        if (--c->r[LM_ECX] == 0u) {
            return;
        }
        rep_next(c);
        n = live_rep_room(src - 1u, src, size, live_rep_room(dst - 1u, dst, size, live_rep_limit(c)));
        if (n != 0u && (dst == src || dst - src >= n * size)) {
            memmove(c->pt[dst >> 12] + (dst & (LM_PAGE - 1u)), c->pt[src >> 12] + (src & (LM_PAGE - 1u)), (size_t)n * size);
            c->r[LM_ESI] += n * size;
            c->r[LM_EDI] = dst + n * size;
            c->r[LM_ECX] -= n;
            c->steps += n;
        }
    }
}

/* ---- atomic read-modify-write ---------------------------------------------------------------
 * LOCK-prefixed instructions and XCHG with memory, as scripts/lift/live_ops.py emits them for the live build.
 * Flags come from the same helpers the trial tier uses, applied to the value the atomic operation saw. The guest
 * space is contiguous in host memory, so an operand that straddles a page is still one host operand. */
static void *lock_ptr(lift_ctx *c, uint32_t addr, uint32_t len) {
    lift_probe(c, addr, len); /* a guest fault when the operand is not mapped */
    return c->pt[addr >> 12] + (addr & (LM_PAGE - 1u));
}

#define LIVE_LOCK(bits, S, U, sfx) \
    uint32_t live_lock_xadd##bits(lift_ctx *c, uint32_t addr, uint32_t src) { \
        uint32_t old = (U)_InterlockedExchangeAdd##sfx(lock_ptr(c, addr, bits / 8u), (S)src); \
        (void)lift_add##bits(c, old, src); \
        return old; \
    } \
    void live_lock_inc##bits(lift_ctx *c, uint32_t addr) { \
        (void)lift_inc##bits(c, (U)_InterlockedExchangeAdd##sfx(lock_ptr(c, addr, bits / 8u), 1)); \
    } \
    void live_lock_dec##bits(lift_ctx *c, uint32_t addr) { \
        (void)lift_dec##bits(c, (U)_InterlockedExchangeAdd##sfx(lock_ptr(c, addr, bits / 8u), -1)); \
    } \
    void live_lock_or##bits(lift_ctx *c, uint32_t addr, uint32_t src) { \
        (void)lift_logic##bits(c, (U)_InterlockedOr##sfx(lock_ptr(c, addr, bits / 8u), (S)src) | src); \
    } \
    void live_lock_and##bits(lift_ctx *c, uint32_t addr, uint32_t src) { \
        (void)lift_logic##bits(c, (U)_InterlockedAnd##sfx(lock_ptr(c, addr, bits / 8u), (S)src) & src); \
    } \
    /* Returns what the destination held; ZF says whether src was stored. */ \
    uint32_t live_lock_cmpxchg##bits(lift_ctx *c, uint32_t addr, uint32_t acc, uint32_t src) { \
        uint32_t old = (U)_InterlockedCompareExchange##sfx(lock_ptr(c, addr, bits / 8u), (S)src, (S)acc); \
        (void)lift_sub##bits(c, acc, old); \
        return old; \
    } \
    uint32_t live_lock_xchg##bits(lift_ctx *c, uint32_t addr, uint32_t src) { \
        return (U)_InterlockedExchange##sfx(lock_ptr(c, addr, bits / 8u), (S)src); \
    }
LIVE_LOCK(8, char, uint8_t, 8)
LIVE_LOCK(16, short, uint16_t, 16)
LIVE_LOCK(32, long, uint32_t, )

const live_core *live_core_get(void) {
    static live_core core;
    uint32_t i = 0u, j = 0u, k = 0u;
    lift_fn_entry *fns;
    lift_thunk_desc *thunks;
    if (core.fns != NULL) {
        return &core;
    }
    /* Both function tables ascend by entry; the host-fault handler needs every thunk in one table. */
    core.n_thunks = lift_batch_thunk_count + live_extra_thunk_count;
    fns = malloc((size_t)(lift_batch_fn_count + live_extra_fn_count + 1u) * sizeof *fns);
    thunks = malloc((size_t)(core.n_thunks + 1u) * sizeof *thunks);
    if (fns == NULL || thunks == NULL) {
        fprintf(stderr, "live_rt: out of memory\n");
        exit(3);
    }
    while (i < lift_batch_fn_count || j < live_extra_fn_count) {
        if (j == live_extra_fn_count || (i < lift_batch_fn_count && lift_batch_fns[i].entry < live_extra_fns[j].entry)) {
            fns[k++] = lift_batch_fns[i++];
        } else {
            /* An extra entry at an inventory address is that function's atomic form and replaces it. */
            if (i < lift_batch_fn_count && lift_batch_fns[i].entry == live_extra_fns[j].entry) {
                ++i;
                ++core.n_atomic;
            }
            fns[k++] = live_extra_fns[j++];
        }
    }
    core.n_fns = k;
    memcpy(thunks, lift_batch_thunks, (size_t)lift_batch_thunk_count * sizeof *thunks);
    memcpy(thunks + lift_batch_thunk_count, live_extra_thunks, (size_t)live_extra_thunk_count * sizeof *thunks);
    core.fns = fns;
    core.thunks = thunks;
    core.ranges = live_ranges;
    core.n_ranges = live_range_count;
    return &core;
}

/* ---- linked calls (live_only.h: LIVE_CALL, LIVE_ICALL, LIVE_JMP) ---------------------------------------------------
 * The dispatch loop would return from the caller's C function, find the target's (find_fn), count the entry, point
 * c->cov at its coverage and call it; and when the target returns, do the same for the caller at the return address
 * and enter its switch. A linked call does the first half from the call site, on the host stack, and the caller goes
 * on at its return address itself when the target's C function returns with c->eip there (live_only.h checks that);
 * whatever else the guest did (a call the target left to the loop, an unwind, a jump elsewhere), the site leaves as
 * before and the loop goes on at c->eip. The guest state is all in the context, so the same instructions run in the
 * same order either way; what differs is how many host frames are on the stack, hence the room check. */
static const live_link_rec *live_link_recs;
static uint32_t live_link_none;
static int (*live_link_find)(uint32_t eip);
static const volatile long *live_link_stop, *live_link_exit;
static uintptr_t live_link_room;
static volatile int live_link_on;
static int (*volatile live_link_imp)(lift_ctx *c);

void live_link_set_import(int (*imp)(lift_ctx *c)) {
    live_link_imp = imp;
}

void live_link_set(const live_link_rec *recs, uint32_t none, int (*find)(uint32_t eip), const volatile long *stop,
                   const volatile long *exit_tid, uint32_t room, int on) {
    live_link_on = 0;
    live_link_recs = recs;
    live_link_none = none;
    live_link_find = find;
    live_link_stop = stop;
    live_link_exit = exit_tid;
    live_link_room = room;
    live_link_on = on && recs != NULL && find != NULL && stop != NULL && exit_tid != NULL;
}

/* The stack's lowest reserved address is the TEB's DeallocationStack (x64: gs:[0x1478]), which
 * GetCurrentThreadStackLimits reports as the low limit; live.exe checks that before it turns links on. */
static __forceinline int live_link_go(void) {
    return live_link_on && *live_link_stop == 0 && *live_link_exit == 0 &&
           (uintptr_t)_AddressOfReturnAddress() - (uintptr_t)__readgsqword(0x1478) > live_link_room;
}

static __forceinline uint32_t live_link_index(uint32_t eip) {
    int fn = live_link_find(eip);
    return (fn < 0 ? live_link_none : (uint32_t)fn) + 1u;
}

/* A target with no lifted code (an import) goes to live_link_imp when one is set: the loop's call of it, from the site. */
static __forceinline int live_link_enter(lift_ctx *c, uint32_t k) {
    const live_link_rec *r = &live_link_recs[k - 1u];
    uint8_t *cov;
    if (r->fn == NULL) {
        int (*imp)(lift_ctx *c) = live_link_imp;
        return k == live_link_none + 1u && imp != NULL ? imp(c) : 0;
    }
    cov = c->cov;
    c->cov = r->cov;
    ++*r->entered;
    r->fn(c);
    c->cov = cov;
    return 1;
}

int live_link_call(lift_ctx *c, volatile uint32_t *site, uint32_t target) {
    uint32_t k;
    if (!live_link_go()) {
        return 0;
    }
    k = *site;
    if (k == 0u) {
        k = live_link_index(target);
        *site = k;
    }
    return live_link_enter(c, k);
}

/* The site keeps the last target it saw with its record (one 64-bit word, so another thread reads a whole pair). */
int live_link_icall(lift_ctx *c, volatile uint64_t *site) {
    uint32_t t = c->eip, k;
    uint64_t s;
    if (!live_link_go()) {
        return 0;
    }
    s = *site;
    if ((uint32_t)(s >> 32) == t && (uint32_t)s != 0u) {
        k = (uint32_t)s;
    } else {
        k = live_link_index(t);
        *site = (uint64_t)t << 32 | k;
    }
    return live_link_enter(c, k);
}

void live_fp_enter(lift_ctx *c) {
    c->host_mxcsr = _mm_getcsr();
    _fxsave64(c->host_fx);
    memset(c->fx, 0, LM_FX_SIZE);
    lm_put16(c->fx + LM_FX_FCW, 0x027fu);
    lm_put32(c->fx + LM_FX_MXCSR, 0x1f80u);
    memset(c->xmm, 0, sizeof c->xmm);
    c->fx_valid = 0u;
    c->in_trial = 1u;
    _mm_setcsr(0x1f80u);
    x87_load(c->fx);
}

lift_ctx *live_ctx_create_worker(uint8_t **shared_pt) {
    lift_ctx *c = lift_ctx_create();
    VirtualFree(c->pt, 0u, MEM_RELEASE);
    c->pt = shared_pt;
    return c;
}

void live_ctx_destroy_worker(lift_ctx *c) {
    if (c == NULL) {
        return;
    }
    c->pt = NULL;
    lift_ctx_destroy(c);
}

/* ---- probes (scripts/lift/live_probes.py) ---------------------------------------------------------------------- */
static live_probe_fn live_probe_first;
static live_probe_fn live_probe_each; /* live.exe --probe-trace: every hit, after the count */

void live_probe_hit(lift_ctx *c, uint32_t i) {
    if (_InterlockedIncrement64(&live_probe_hits[i]) == 1 && live_probe_first != NULL) {
        live_probe_first(c, i);
    }
    if (live_probe_each != NULL) {
        live_probe_each(c, i);
    }
}

/* Sets the function every hit of every probe calls, on the hitting thread (NULL: none, the default). */
void live_probe_set_each(live_probe_fn each) {
    live_probe_each = each;
}

uint32_t live_probe_set(live_probe_fn first_hit, const uint32_t **addrs, const volatile int64_t **hits) {
    live_probe_first = first_hit;
    *addrs = live_probe_addrs;
    *hits = live_probe_hits;
    return live_probe_count;
}
