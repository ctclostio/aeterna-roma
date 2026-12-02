/*
 * raised_rt.h - what the raised C of scripts/lift/raise/raiser.py uses (a prototype for the M5 decision; see
 * docs/m5_method_proposal.md).
 *
 * A raised function is the lifted function's C (live_verify.live_form: the hot /O2 form the live build compiles)
 * with the guest registers and status flags in C locals instead of lift_ctx, and without LIFT_I's per-instruction
 * step count, EIP store and coverage byte. It keeps the lifted function's protocol (port/lifted_live/live.h):
 * it is entered with c->eip at its entry or at a return address of one of its calls (a resume point), loads the
 * registers and flags from c there, and leaves through lift_leave with every register and flag stored back, as
 * the lifted function leaves. Guest memory, XMM0-7 (c->xmm), the x87 unit and MXCSR are used exactly as the
 * lifted code uses them, in the same order.
 *
 * Every instruction that touches memory first checks that each byte it may touch is a mapped guest page
 * (c->pt, the runner's page table, whose mapped entries are the identity: live_main.c maps guest page n at host
 * address n << 12). When a check fails the instruction is handed back: the registers and the status flags live
 * (all six, or with raiser.py --flags live only those its liveness over the lifted text finds live there) are stored
 * to c, c->eip is set to it and the lifted function runs from there, so a fault is taken by the lifted code. An
 * instruction the raiser does not take is handed back the same way, unconditionally.
 *
 * Include after live.h, fast_inc/lift_rt.h and live_sse.h (the hot shards' includes).
 */
#ifndef ROME2_RAISED_RT_H
#define ROME2_RAISED_RT_H

#include <string.h>

typedef struct rz_flags {
    uint8_t cf, pf, af, zf, sf, of;
} rz_flags;

/* ---- registers: locals named as the x86 registers, indexed as lift_ctx.r ---- */
#define RZ_REG_0 eax
#define RZ_REG_1 ecx
#define RZ_REG_2 edx
#define RZ_REG_3 ebx
#define RZ_REG_4 esp
#define RZ_REG_5 ebp
#define RZ_REG_6 esi
#define RZ_REG_7 edi
#define RZ_REG(i) RZ_REG_##i
#define RZ_R16(i) (RZ_REG(i) & 0xffffu)
#define RZ_R8L(i) (RZ_REG(i) & 0xffu)
#define RZ_R8H(i) ((RZ_REG(i) >> 8) & 0xffu)
#define RZ_W16(i, v) (RZ_REG(i) = (RZ_REG(i) & 0xffff0000u) | ((uint32_t)(v) & 0xffffu))
#define RZ_W8L(i, v) (RZ_REG(i) = (RZ_REG(i) & 0xffffff00u) | ((uint32_t)(v) & 0xffu))
#define RZ_W8H(i, v) (RZ_REG(i) = (RZ_REG(i) & 0xffff00ffu) | (((uint32_t)(v) & 0xffu) << 8))

#define RZ_LOCALS \
    uint32_t eax, ecx, edx, ebx, esp, ebp, esi, edi; \
    rz_flags fl
#define RZ_LOAD() \
    (eax = c->r[0], ecx = c->r[1], edx = c->r[2], ebx = c->r[3], esp = c->r[4], ebp = c->r[5], esi = c->r[6], \
     edi = c->r[7], fl.cf = c->cf, fl.pf = c->pf, fl.af = c->af, fl.zf = c->zf, fl.sf = c->sf, fl.of = c->of)
#define RZ_SPILL_R() \
    (c->r[0] = eax, c->r[1] = ecx, c->r[2] = edx, c->r[3] = ebx, c->r[4] = esp, c->r[5] = ebp, c->r[6] = esi, \
     c->r[7] = edi)
#define RZ_SPILL_F() (c->cf = fl.cf, c->pf = fl.pf, c->af = fl.af, c->zf = fl.zf, c->sf = fl.sf, c->of = fl.of)
#define RZ_RELOAD_F() (fl.cf = c->cf, fl.pf = c->pf, fl.af = c->af, fl.zf = c->zf, fl.sf = c->sf, fl.of = c->of)

/* Leaves to target with the whole guest state in c, as the lifted function's exits do. */
#define RZ_LEAVE(target) \
    do { \
        uint32_t rz_t_ = (target); \
        RZ_SPILL_R(); \
        RZ_SPILL_F(); \
        c->eip = rz_t_; \
        lift_leave(c); \
        __assume(0); \
    } while (0)

/* ---- condition codes over the local flags (lift_rt.h's LIFT_CC_*) ---- */
#define RZ_CC_O (fl.of)
#define RZ_CC_NO (!fl.of)
#define RZ_CC_B (fl.cf)
#define RZ_CC_AE (!fl.cf)
#define RZ_CC_E (fl.zf)
#define RZ_CC_NE (!fl.zf)
#define RZ_CC_BE (fl.cf | fl.zf)
#define RZ_CC_A (!(fl.cf | fl.zf))
#define RZ_CC_S (fl.sf)
#define RZ_CC_NS (!fl.sf)
#define RZ_CC_P (fl.pf)
#define RZ_CC_NP (!fl.pf)
#define RZ_CC_L (fl.sf != fl.of)
#define RZ_CC_GE (fl.sf == fl.of)
#define RZ_CC_LE (fl.zf | (fl.sf != fl.of))
#define RZ_CC_G (!(fl.zf | (fl.sf != fl.of)))

/* ---- guest memory: checked before the instruction (RZ_OK), accessed directly here ---- */
/* Every byte of [a, a + n) is on a mapped guest page and the range does not wrap (n is at most 512). Mapped is all
 * it checks: enough in the harness, where every guest page is read/write, not in live.exe, whose guest page
 * protections (read-only views and image sections, PAGE_GUARD, committed PAGE_NOACCESS) are host protections on
 * pages c->pt still maps; an access they forbid would fault inside raised code (raiser.py). */
static __forceinline int rz_ok(uint8_t *const *pt, uint32_t a, uint32_t n) {
    uint32_t last = a + (n - 1u);
    return last >= a && pt[a >> 12] != NULL && (((a ^ last) >> 12) == 0u || pt[last >> 12] != NULL);
}
#define RZ_OK(a, n) rz_ok(pt, (a), (n))
#define RZ_OK16(a) (((a) & 15u) == 0u && rz_ok(pt, (a), 16u)) /* an aligned 128-bit operand: #GP first */
#define RZ_G(a) ((uint8_t *)(uintptr_t)(uint32_t)(a))
#define RZ_MPTR(a, n) RZ_G(a) /* lift_mptr's pointer once RZ_OK holds: the identity, no bounce buffer */

/* ---- floating point: no instruction of a raised function may trap ----
 * A lifted x87 or SSE instruction that raises an unmasked exception traps on the host; the runner's handler takes
 * the guest instruction from c->eip and the guest state from c, which a raised function does not keep up to date.
 * So a raised function with x87 or SSE instructions runs only while every exception is masked (MXCSR bits 7-12,
 * the x87 control word's bits 0-5) and the x87 unit has no exception pending (status word bit 7): checked when it
 * is entered or resumed and after an instruction that loads the control word or MXCSR; otherwise the lifted
 * function runs from there. */
static LIFT_THUNK(rz_fpcw_t) = {0xd9, 0x39, 0xdd, 0x79, 0x02, 0xc3}; /* fnstcw [rcx]; fnstsw [rcx+2]; ret */
static __forceinline int rz_fp_masked(void) {
    uint16_t w[2];
    LIFT_TX(rz_fpcw_t)(w);
    return (_mm_getcsr() & 0x1f80u) == 0x1f80u && (w[0] & 0x3fu) == 0x3fu && (w[1] & 0x80u) == 0u;
}

static __forceinline uint32_t rz_ld8(uint32_t a) { return *RZ_G(a); }
static __forceinline uint32_t rz_ld16(uint32_t a) { uint16_t v; memcpy(&v, RZ_G(a), 2u); return v; }
static __forceinline uint32_t rz_ld32(uint32_t a) { uint32_t v; memcpy(&v, RZ_G(a), 4u); return v; }
static __forceinline void rz_st8(uint32_t a, uint32_t v) { *RZ_G(a) = (uint8_t)v; }
static __forceinline void rz_st16(uint32_t a, uint32_t v) { uint16_t w = (uint16_t)v; memcpy(RZ_G(a), &w, 2u); }
static __forceinline void rz_st32(uint32_t a, uint32_t v) { memcpy(RZ_G(a), &v, 4u); }
/* A push writes before it moves ESP; a pop reads before it moves ESP (lift_rt.h). */
static __forceinline void rz_push32(uint32_t *sp, uint32_t v) { rz_st32(*sp - 4u, v); *sp -= 4u; }
static __forceinline uint32_t rz_pop32(uint32_t *sp) { uint32_t v = rz_ld32(*sp); *sp += 4u; return v; }

/* ---- status flags: fast_inc/lift_rt.h's helpers with the flags in rz_flags ---- */
static __forceinline uint32_t rz_mask_of(uint32_t bits) { return bits == 32u ? 0xffffffffu : ((1u << bits) - 1u); }
static __forceinline uint8_t rz_parity8(uint32_t x) {
    x ^= x >> 4;
    return (uint8_t)((0x9669u >> (x & 15u)) & 1u);
}
static __forceinline void rz_set_szp(rz_flags *f, uint32_t r, uint32_t bits) {
    f->zf = (uint8_t)(r == 0u);
    f->sf = (uint8_t)((r >> (bits - 1u)) & 1u);
    f->pf = rz_parity8(r);
}
static __forceinline uint32_t rz_add_n(rz_flags *f, uint32_t a, uint32_t b, uint32_t carry, uint32_t bits) {
    uint32_t m = rz_mask_of(bits), r;
    uint64_t wide;
    a &= m;
    b &= m;
    wide = (uint64_t)a + b + carry;
    r = (uint32_t)wide & m;
    f->cf = (uint8_t)((wide >> bits) & 1u);
    f->af = (uint8_t)(((a ^ b ^ r) >> 4) & 1u);
    f->of = (uint8_t)((((a ^ r) & (b ^ r)) >> (bits - 1u)) & 1u);
    rz_set_szp(f, r, bits);
    return r;
}
static __forceinline uint32_t rz_sub_n(rz_flags *f, uint32_t a, uint32_t b, uint32_t borrow, uint32_t bits) {
    uint32_t m = rz_mask_of(bits), r;
    uint64_t wide;
    a &= m;
    b &= m;
    wide = (uint64_t)a - b - borrow;
    r = (uint32_t)wide & m;
    f->cf = (uint8_t)(wide >> 63);
    f->af = (uint8_t)(((a ^ b ^ r) >> 4) & 1u);
    f->of = (uint8_t)((((a ^ b) & (a ^ r)) >> (bits - 1u)) & 1u);
    rz_set_szp(f, r, bits);
    return r;
}
static __forceinline uint32_t rz_logic_n(rz_flags *f, uint32_t r, uint32_t bits) {
    r &= rz_mask_of(bits);
    f->cf = 0u;
    f->of = 0u;
    f->af = 0u;
    rz_set_szp(f, r, bits);
    return r;
}
static __forceinline uint32_t rz_inc_n(rz_flags *f, uint32_t a, uint32_t bits) {
    uint32_t m = rz_mask_of(bits), r = (a + 1u) & m;
    f->af = (uint8_t)((r & 15u) == 0u);
    f->of = (uint8_t)(r == (1u << (bits - 1u)));
    rz_set_szp(f, r, bits);
    return r;
}
static __forceinline uint32_t rz_dec_n(rz_flags *f, uint32_t a, uint32_t bits) {
    uint32_t m = rz_mask_of(bits), r = (a - 1u) & m;
    f->af = (uint8_t)((r & 15u) == 15u);
    f->of = (uint8_t)(r == (m >> 1));
    rz_set_szp(f, r, bits);
    return r;
}
static __forceinline uint32_t rz_shl_n(rz_flags *f, uint32_t a, uint32_t n, uint32_t bits) {
    uint32_t m = rz_mask_of(bits), r;
    uint64_t wide;
    a &= m;
    n &= 31u;
    if (n == 0u) {
        return a;
    }
    wide = (uint64_t)a << n;
    r = (uint32_t)wide & m;
    f->cf = (uint8_t)((wide >> bits) & 1u);
    f->of = (uint8_t)(((a >> (bits - 1u)) ^ (a >> (bits - 2u))) & 1u);
    f->af = 0u;
    rz_set_szp(f, r, bits);
    return r;
}
static __forceinline uint32_t rz_shr_n(rz_flags *f, uint32_t a, uint32_t n, uint32_t bits) {
    uint32_t m = rz_mask_of(bits), r;
    a &= m;
    n &= 31u;
    if (n == 0u) {
        return a;
    }
    r = a >> n;
    f->cf = (uint8_t)((a >> (n - 1u)) & 1u);
    f->of = (uint8_t)((a >> (bits - 1u)) & 1u);
    f->af = 0u;
    rz_set_szp(f, r, bits);
    return r;
}
static __forceinline uint32_t rz_sar_n(rz_flags *f, uint32_t a, uint32_t n, uint32_t bits) {
    uint32_t m = rz_mask_of(bits), r;
    int64_t wide;
    a &= m;
    n &= 31u;
    if (n == 0u) {
        return a;
    }
    wide = (int64_t)((uint64_t)a << (64u - bits)) >> (64u - bits);
    r = (uint32_t)(wide >> n) & m;
    f->cf = (uint8_t)((wide >> (n - 1u)) & 1);
    f->of = 0u;
    f->af = 0u;
    rz_set_szp(f, r, bits);
    return r;
}
/* lift_rt.c mul_flags: CF = OF = overflow, AF 0, SF and PF of the low half, ZF 0 (the reference host's rule). */
static __forceinline void rz_mul_flags(rz_flags *f, uint32_t lo, uint32_t bits, uint32_t overflow) {
    f->cf = (uint8_t)overflow;
    f->of = (uint8_t)overflow;
    f->af = 0u;
    rz_set_szp(f, lo & rz_mask_of(bits), bits);
    f->zf = 0u;
}
static __forceinline uint32_t rz_imul16(rz_flags *f, uint32_t a, uint32_t b) {
    int32_t wide = (int32_t)(int16_t)a * (int32_t)(int16_t)b;
    uint32_t r = (uint32_t)wide & 0xffffu;
    rz_mul_flags(f, r, 16u, wide != (int32_t)(int16_t)r);
    return r;
}
static __forceinline uint32_t rz_imul32(rz_flags *f, uint32_t a, uint32_t b) {
    int64_t wide = (int64_t)(int32_t)a * (int64_t)(int32_t)b;
    uint32_t r = (uint32_t)wide;
    rz_mul_flags(f, r, 32u, wide != (int64_t)(int32_t)r);
    return r;
}
static __forceinline void rz_bt_flags(rz_flags *f, uint32_t bit) { f->cf = (uint8_t)(bit & 1u); }
static __forceinline void rz_sahf(rz_flags *f, uint32_t ah) {
    f->cf = (uint8_t)(ah & 1u);
    f->pf = (uint8_t)((ah >> 2) & 1u);
    f->af = (uint8_t)((ah >> 4) & 1u);
    f->zf = (uint8_t)((ah >> 6) & 1u);
    f->sf = (uint8_t)((ah >> 7) & 1u);
}
static __forceinline uint32_t rz_flags_pack(const rz_flags *f) {
    return ((uint32_t)f->sf << 15) | ((uint32_t)f->zf << 14) | ((uint32_t)f->af << 12) | ((uint32_t)f->pf << 10) |
           0x200u | ((uint32_t)f->cf << 8) | f->of;
}
static __forceinline void rz_flags_unpack(rz_flags *f, uint32_t ax) {
    rz_sahf(f, ax >> 8);
    f->of = (uint8_t)(ax & 1u);
}

#define RZ_BINARY(name, expr) \
    static __forceinline uint32_t rz_##name##8(rz_flags *f, uint32_t a, uint32_t b) { enum { BITS = 8 }; return expr; } \
    static __forceinline uint32_t rz_##name##16(rz_flags *f, uint32_t a, uint32_t b) { enum { BITS = 16 }; return expr; } \
    static __forceinline uint32_t rz_##name##32(rz_flags *f, uint32_t a, uint32_t b) { enum { BITS = 32 }; return expr; }
#define RZ_UNARY(name, expr) \
    static __forceinline uint32_t rz_##name##8(rz_flags *f, uint32_t a) { enum { BITS = 8 }; return expr; } \
    static __forceinline uint32_t rz_##name##16(rz_flags *f, uint32_t a) { enum { BITS = 16 }; return expr; } \
    static __forceinline uint32_t rz_##name##32(rz_flags *f, uint32_t a) { enum { BITS = 32 }; return expr; }
RZ_BINARY(add, rz_add_n(f, a, b, 0u, BITS))
RZ_BINARY(adc, rz_add_n(f, a, b, f->cf, BITS))
RZ_BINARY(sub, rz_sub_n(f, a, b, 0u, BITS))
RZ_BINARY(sbb, rz_sub_n(f, a, b, f->cf, BITS))
RZ_UNARY(logic, rz_logic_n(f, a, BITS))
RZ_UNARY(inc, rz_inc_n(f, a, BITS))
RZ_UNARY(dec, rz_dec_n(f, a, BITS))
RZ_UNARY(neg, rz_sub_n(f, 0u, a, 0u, BITS))
RZ_BINARY(shl, rz_shl_n(f, a, b, BITS))
RZ_BINARY(shr, rz_shr_n(f, a, b, BITS))
RZ_BINARY(sar, rz_sar_n(f, a, b, BITS))
#undef RZ_BINARY
#undef RZ_UNARY

#endif /* ROME2_RAISED_RT_H */
