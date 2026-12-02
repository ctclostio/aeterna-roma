/*
 * rz_pilot.h - the table of raised functions a raise_harness build holds (raised_table.c, written by
 * scripts/lift/raise/check_raised.py) and harness.c reads.
 */
#ifndef ROME2_RZ_PILOT_H
#define ROME2_RZ_PILOT_H

#include <stdint.h>

typedef struct lift_ctx lift_ctx;

typedef struct rz_call {
    uint32_t ret, pop, fp_ret; /* meta.calls: a call's return address, the bytes its callee pops, x87 result */
} rz_call;

typedef struct rz_pilot {
    uint32_t entry;
    void (*raised)(lift_ctx *c);
    void (**fallback)(lift_ctx *c); /* the raised unit's rz_fb_<entry>: the harness sets it to the table row */
    uint32_t n_calls;
    const rz_call *calls;
    uint32_t n_insn;
} rz_pilot;

extern const rz_pilot rz_pilots[];
extern const uint32_t rz_n_pilots;

#endif /* ROME2_RZ_PILOT_H */
