# M5 by hand: the functions in order of measured payoff, in waves

Lane s-hand, 2026-12-09, on `lane/s-hand` at `38d37ca` (lane r-integ's integrated tree). On 2026-12-09 the owner chose
hand-written native stand-ins (M4's route, `port/native/`) as the next target, not the raised route of
`docs/m5_method_proposal.md`. This doc covers:

- where the native tier stands;
- the procedure for one function, as practised;
- the order, in waves;
- the third-party functions left out, and their routes;
- a fleet plan with each wave's payoff bound.

Nothing was run for it: no live run, build or measurement. A repair agent held the machine's live runs in lane
r-integ while it was written. Numbers are cited to a file (path:line or row) or a commit. "Inference" marks what is
reasoned rather than measured.

The order comes from two earlier steps of this workflow:

- **A ranking.** Its score is the weighted share of self time, with weights battle main thread 1.0, battle worker
  0.5, start-up 0.4 and campaign end turn 0.2. The denominators are the main thread's 36.4 ms a frame, the worker's
  48.5 ms a tick, 109.423 s of start-up and 841.0 G cycles of the campaign end turn.
- **A per-function assessment.** For each function it read the bytes and recorded difficulty, lines, days, gain
  and blockers.

Their figures are the profile rows cited per function below. Their caveats apply here too:

- There is no main-thread profile with today's defaults (all nine stand-ins on).
- The battle profiles are from 2026-12-02.
- The start-up seconds per function come from lane q-startup's profiled menu run P: the main thread's 109.4 s to
  the first frame (`docs/lifted_tier.md:1224-1225`). They are the ranker's per-function sums from that run; the
  committed table of that kind, `port/lifted_live/startup_profile.tsv`, is older (2026-11-28, in cycles).
- The samples are thin.

## 1. Where it stands

### 1.1 The stand-ins

Nine are admitted. All are on by default: `g_native_default_off[]` holds only the placeholder 0
(`port/lifted_live/live_main.c:6621`). Indices 0-8 are taken: `verify_native.py:102-103`, `live_main.c:6500-6502`
(`LIVE_NATIVE_N 9`) and `port/native/live_native.c:59` (`NATIVE_N 9u`). Two kinds exist:

- **Resume points.** A `lift_leave` resume point is excluded from linked calls (`live_main.c` link_init,
  6543-6553).
- **Returning leaves.** `NATIVE_RETURNS` (`scripts/lift/live_ops.py:101`, `live_main.c:6505`) are leaves that
  linked calls reach.

A NATIVE entry's fallback is lifted without `linked()` (`live_ops.py:377-384`), so all its call sites go back through
`run()`.

| index | entry | core (`port/native/`) | kind | added | lines | days | per call against lifted | ran / handed back on the replay |
|---:|---|---|---|---|---:|---:|---|---|
| 0 | 1156a650 | dxt1_strip.h | resume points | 2538c25, a8afbd9, e66b358 | 1,337 | 0.08 | 17.5x-29.6x | 2,496 / 0 |
| 1 | 1018ce70 | grid_cells.h | resume points | 2538c25 | 1,364 | 0.08 | 6.86x-13.3x | 588,507 / 41 |
| 2 | 1156d710 | tile_feedback.h | resume points | 155525b, b03b7c2, d11d4d4 | 1,238 | 0.83 | - | 265 / 0 |
| 3 | 11357e10 | layer_blend.h | resume points | 013248e | 774 | 0.25 | 31.7x | 29,928 / 0 |
| 4 | 11448aa0 | frustum_classify.h | resume points | 013248e | 792 | 0.25 | 8.9x | 4,729,515 / 0 |
| 5 | 1038a6a0 | cell_pairs.h | resume points | 5748d6a | 1,994 | 0.09 | - | 917,411 / 0 |
| 6 | 103c0230 | terrain_sample.h | returning | 3419279 | 752 | 0.32 | 2.1x (0.446 against 0.216 us) | 13,480,157 / 0 |
| 7 | 100ff8f0 | string_find.h | returning | 86d93cf, 0ff5233, 4090b3a | 545 | 4.17 | - | 49,447,362 / 0 |
| 8 | 100f28a0 | string_equals.h | returning | 86d93cf | 543 | 4.17 | - | 541,394,114 / 0 |

About the table's columns:

- **Lines** count every file of the adding commits.
- **Days** run from the commits' times, as collected for this doc.
- **Per-call speedups** come from the adding commits' records. The raised-route doc's table has 1018ce70 at 6.75 /
  6.86 / 6.87 and 1156a650 at 17.46 / 17.52 / 17.54 (`docs/m5_method_proposal.md:314-315`).
- **Ran / handed back** come from `port/native/admitted.json` (written 2026-12-09T17:33:06, `b915201`).

That admission's replay was 388 of 388 ticks identical: off 205.8 s (with `--native 0 --native-capture`), on
148.4 s. Every function had 20,000 randomised calls. The recorded calls file is 1,381,534,864 bytes.

Two more are written and not committed. They live in `X:\Sandbox\aeterna-s-worker-leaf`, based on `d11d4d4`, which
is older than `38d37ca`:

| entry | core | battle worker self time | insns | lines | state |
|---|---|---|---:|---:|---|
| 10d99350 | unit_attribute.h | 0.607 ms a model tick, 1.03% of W (`unit_attribute.h:4-5`, from `worker_profile.tsv`) | 43 | 518 | uses index 7, taken by 100ff8f0 |
| 10d9a080 | db_find_row.h | 0.338 ms a model tick, 0.57% of W (`db_find_row.h:3-5`) | 25 | 504 | uses index 8, taken by 100f28a0 |

The lifted 10d99350 costs 443 / 451 / 468 ns a call (`docs/m5_method_proposal.md:307`). Instruction counts here and
below come from `generated/lifted/live/core/functions.tsv` (column `n_insn`) of r-integ's build.

### 1.2 Measured effects

These come from `port/native/measured.json`. The copy in `X:\Sandbox\aeterna-r-integ` is uncommitted and was being
rewritten by the repair agent; the values below were read about 19:58 on 2026-12-09. The committed copy at
`38d37ca` is older (lifted.dll `5d79e678`). Each block is cited by its `written` time.

In every run the window was behind another at every look. Each figure is the mean of 3 runs with the stand-in on
against 3 with it off, interleaved and exclusive. "load" is the battle load, from tick 0 to the game's first frame.
"ticks/s" and "fps" are over ticks 280-387.

| entry | written | build | load s, off -> on | last tick s, off -> on | ticks/s, off -> on | fps, off -> on |
|---|---|---|---|---|---|---|
| 1156a650 | 2026-12-09T19:35:23 | 38d37ca | 76.933 -> 53.933 | 174.933 -> 148.733 | 10.206 -> 10.195 | 22.13 -> 22.36 |
| 1018ce70 | 2026-12-09T19:52:03 | 38d37ca | 65.767 -> 55.100 | 163.5 -> 153.267 | 10.219 -> 10.158 | 21.733 -> 21.473 |
| 1156d710 | 2026-12-09T18:46:59 | 38d37ca | 53.233 -> 53.533 | 147.1 -> 147.533 | 10.241 -> 10.224 | 15.81 -> 22.347 (x1.41) |
| 11357e10 | 2026-12-09T19:02:32 | 38d37ca | 52.833 -> 53.033 | 147.333 -> 147.533 | 9.996 -> 10.217 (x1.022) | 17.93 -> 22.24 (x1.24) |
| 103c0230 | 2026-12-09T19:18:24 | 38d37ca | 56.867 -> 53.267 | 152.067 -> 149.0 | 10.216 -> 10.213 | 21.96 -> 21.86 |
| 100f28a0 | 2026-12-09T18:31:27 | 38d37ca | 52.367 -> 52.900 | 151.133 -> 146.733 | 10.218 -> 10.240 | 22.290 -> 22.227 |
| 11448aa0 | 2026-12-02T11:16:38 | 7064e7b | 58.8 -> 60.1 | 176.367 -> 181.333 | 10.262 -> 10.245 | 12.61 -> 12.94 |
| 1038a6a0 | 2026-12-02T12:06:59 | 7064e7b | 58.1 -> 58.2 | 175.267 -> 177.133 | 9.744 -> 10.261 (x1.053) | 13.057 -> 12.700 |

100ff8f0 has no block. Its measurement at 2026-12-09T18:15:45 failed the window rule: one on run was in front at
22 of 22 looks, the others at 0 (`generated/lifted/native_check/measure_100ff8f0.json`, `problems`). Its effect line
there, which is not admissible, reads last tick -13.2 s and ticks/s +0.032.

The two 2026-12-02 blocks are of another build. They count as of other sources, so `verify_native.py check` prints
them as NOT CHECKED (`scripts/lift/verify_native.py:769-770`).

### 1.3 Speeds today, and the thread that bounds each

**Start-up to the menu.** The main thread bounds it.

| run | time to the TIME TO FIRST FRAME line | source |
|---|---|---|
| lane r-startup (string stand-ins) | 97.531 s | `86d93cf`'s message |
| integrated watched run, 2026-12-02 | 102.097 s | `README.md:109` |
| original, two windowed runs | 9.41 s and 8.89 s | `port/lifted_live/startup_sections.tsv`, `wall` row (line 32) |

All of the excess is the main thread's processor time in lifted code: 85.7 s in `/O2` code, 11.7 s in helpers, 6.1 s
in dispatch and 4.2 s in `/Od` code (`README.md:99-102`). Of the 102.5 s excess (`README.md:95-99`):

- database tables: 50.2 s;
- "Finished VFS load_release": 22.8 s;
- `m_vfs.load_mods`: 8.0 s;
- outside the sections: 19.6 s.

**Battle ticks.** The pace of the game's clock bounds them, not a thread. The lifted runs above make 10.16-10.24
ticks a second. The original makes 10.16 behind another window (`docs/lifted_tier.md:1651-1653`, record
`20261201_212129`) and 10.12 in front (`lifted_tier.md:1783`).

- The rule over today's R (`lifted_tier.md:2326-2335`): "frames of 46 ms or less keep ten a second". At 33.3 ms
  frames it gives 9.979 / 10.266 ticks a second (from a lead of 0 / 300 ms).
- The battle worker's model tick W: 50.3-50.9 ms in fc_D, both large stand-ins on (`lifted_tier.md:2311-2312`);
  48.5 ms is the worker's processor time in int_wk_x_1 (`lifted_tier.md:2068`).
- An earlier stage's target, "Ten ticks a second at 30 frames a second needs W at most about 25 ms", assumed R = main
  + W and one frame a tick (`lifted_tier.md:1963-1964`). The later rule table gives ten a second at 33.3 ms frames
  with today's R.
- Inference: so W does not bind ticks at 30 frames a second. W matters again only if frames fall into the band
  between about 48 ms and R, which loses ticks (`lifted_tier.md:2332`).

**Battle frames.** The main thread bounds them.

- Lifted, behind another window: 21.47-22.36 fps on the 2026-12-09 on runs above.
- Original: 30.00 Presents a second behind another window, 33.3 ms frames (`lifted_tier.md:1782`).
- In fc_D (both large stand-ins on) the frame was 43-44 ms. The main thread's processor time was 36.4 ms a frame
  (`lifted_tier.md:2308-2311`), and 9.22-9.30 ms of the frame it was not running (`lifted_tier.md:2281-2282`).
- Inference: a 33.3 ms frame needs about 10-11 ms off the frame. If the time not running stays, that means
  processor time near 24 ms, about 12 ms off 36.4.

**Campaign end turn.** The main thread bounds it.

- From the end-turn warning's tick to Rome's second turn: 272.17 s with linked calls on (`lifted_tier.md:2353`).
- The main thread ran 97.0% of the window (`lifted_tier.md:2366`).
- The profile is flat (`lifted_tier.md:2372-2375`). The busiest function is 3.2% (`0x1156d710`, now a stand-in on by
  default). The top 10 functions hold 15.4%, the top 100 hold 53.6%.
- Lua is 12.03% (`lifted_tier.md:2376-2378`). The autosave's LZMA is 30.5 s, 11.6% (`lifted_tier.md:2388-2389`).
- This doc found no timing of the original's end turn.

## 2. The procedure for one function, as practised

These steps follow the stand-ins above. "Exclusive" means the step takes the machine's live runs to itself.

0. **Branch.** Branch from the newest integrated tip, now `38d37ca`. The counter-example is lane s-worker-leaf, which
   was based on `d11d4d4`; it collides on indices and must be rebased.
1. **Pick.** Choose from a profile row:
   - main frame: `port/lifted_live/frame_profile.tsv`;
   - battle worker: `port/lifted_live/worker_profile_on.tsv`;
   - start-up: run P or `startup_profile.tsv`;
   - campaign: `campaign_end_turn_profile_linked.tsv`.
2. **Check it can be admitted.**
   - Its hot ledger row must be form `exact` (`verify_native.py:170-183`). Rows made `no-atomic` by `INLINE_LEAFS`
     (`live_ops.py:88-93`) cannot be admitted today.
   - The Pydna replay must call it (`verify_native.py:351-357`).
3. **Screen out third-party code.** `work/module_map` is not enough on its own. Examples:
   - 10124e50 is dlfree and 112ee440 is float3pk;
   - `_controlfp_s` 0x101150a0 stays lifted inside layer_blend (`layer_blend.h:18-20`).

   Section 4 lists what is excluded.
4. **Read the bytes.**
   - Read the contracts row, if any (for example row 7991 for 100ff8f0).
   - Write the header's "What the bytes show" block, with address ranges per path.
   - Decide the resume points and hand-backs: a returning leaf goes in `NATIVE_RETURNS`, anything with callees uses
     resume points.
5. **Write the core** `port/native/<name>.h`, `native_<x>_run(...)`. It returns 1 when it ran and 0 when it declined.
   - Follow core rules (a)-(e) as practised. Exceptions: `grid_cells.h:66-69`, `terrain_sample.h:31-35`,
     `cell_pairs.h:49-51`.
   - x87 rounding uses `native_x87_round2` (`live_native.c:938-951`, `test_native32.c:46-57`).
   - The core declines on:
     - an unmapped frame or operand;
     - aliasing with the pushed-register slots;
     - any state it does not cover.

     See `unit_attribute.h:23-24` and `db_find_row.h:18-19`.
6. **Glue in `live_native.c`.**
   - the `entries[]` row (88-99);
   - `cap_wanted`/`cap_write` (140-163, 262-278, 350-354);
   - the case kind in `native_cases.h` (107-110);
   - the stats exports via `build_live.py` (104-107).
7. **Register the entry.** The index list lives in about eight places:
   - `live_ops.py:97` (`NATIVE`) and `:101` (`NATIVE_RETURNS`);
   - `live_main.c:6500-6505`, 6975, 7073-7075 and 6621;
   - `verify_native.py:87-91` (`CORES`) and `:102-103` (`INDEX`);
   - `scripts/test_verify_native.py`;
   - `build_live.py` `write_extra`, 252-261, if needed.
8. **Regenerate the ledgers.** Run `python scripts/lift/live_verify.py hot`, then `python scripts/lift/live_verify.py
   ledger`. This takes 7-9 min with 16 workers (`lifted_tier.md:1157-1158`).
9. **Original bytes: `test_native32.c`, a 32-bit program.**
   - Add the function's original bytes, mapped at their own addresses, and the RANDOM/RESULT lines.
   - Use flag mask 0x8d5.
   - Huge-frame cases are `FK_HUGE_*` (3229-3247).
   - Build line: `cl /nologo /W4 /O2 /TC /I<port/native> test_native32.c /link /LARGEADDRESSAWARE`
     (`test_native32.c:14`).
10. **Lifted function: `test_native64.c`, linked against lifted.dll.**
    - Add `make_<x>`, the differential check, `bench_one` and the cases dispatch (about 1523-1578).
    - Also `live_native_counts` (line 51) and the stubs (154-191).
11. **`python scripts/lift/check_native.py`.**
    - It takes no live lock, only this checkout's lock through `build_live.py` (56-60).
    - Iterate until 20,000 cases show 0 mismatches.
    - Speed: `test_native64.exe <image.bin> bench` (`test_native64.c:1742`).
12. **Mutants and an adversarial review.** Precedents: `2538c25` 8/8, `e66b358`, `155525b` 4, `013248e` 8/10 and
    10/11, `5748d6a` 12/14.
13. **Replay, exclusive.** `python scripts/lift/verify_native.py replay [--lock-wait S]` (`verify_native.py:376-421`).
    The last one took off 205.8 s and on 148.4 s, plus the build.
14. **Admit.** `python scripts/lift/verify_native.py admit --iterations 20000` (`verify_native.py:427-483`). It
    rewrites `admitted.json` whole: all stand-ins pass or nothing is written. It took 1 min 11 s for three functions.
15. **Measure, exclusive.** `python scripts/lift/verify_native.py measure <entry> [--pairs 3]`
    (`verify_native.py:697-737`).
    - It takes about 909 s an entry: 6 runs of 147-165 s (`measure_*.json` `runs`).
    - A window failure leaves `measured.json` untouched. That happened to 100ff8f0 and earlier to 103c0230.
16. **Default and gate.**
    - The stand-in is on by default unless it trades ticks for frames (`b03b7c2`, `013248e`, `d11d4d4`).
    - Run `python scripts/lift/gate.py`; its steps are native and native-admit (`gate.py:179-187, 393-394`).
    - After any integration, redo replay, admit and measure (`49cf711`, `eafad6a`, `b915201`; `610f5c2`).

Files touched per function, from the admitted ones:

| file | size of the change |
|---|---|
| core header | 82-809 lines |
| `test_native32.c` | +349-536 a commit |
| `test_native64.c` | +116-342 |
| `live_main.c` | 13-39 lines |
| `verify_native.py` | 2-14 |
| `test_verify_native.py` | 4-16 |

Also touched each time:

- `live_native.c`;
- `native_cases.h`;
- `live_ops.py`;
- `live_hot_ledger.tsv` and `live_manifest.json` (regenerated);
- `admitted.json` (rewritten whole);
- one block of `measured.json`;
- docs.

What makes one function harder than another, in order:

1. callees;
2. x87;
3. declines and aliasing;
4. frames against ticks;
5. measurement.

Integer leaves are the easy ones.

### 2.1 A stand-in that calls guest functions: the decision-B pilot (10340da0)

Lane t-pilot-b wrote the wave-3 pilot, so that decision B can be judged on working code. The pieces:

- `live_native_10340da0` in `port/native/live_native.c`;
- the core, `port/native/steer_blend.h`;
- native index 17, listed in `NATIVE_RETURNS`.

It is not admitted. How it works:

- **Segments.** The core runs one segment at a time. A segment starts at the entry or at the return address of one
  of the function's ten calls (`native_steer_resume`). It ends at the next call, at the `ret`, or at an instruction
  where the core hands back. At a call, the core does what `call` does: it pushes the return address and sets EIP to
  the target.
- **The call is a linked call.** The glue calls `live_link_call` for the two direct calls (0x10341c30, 0x103751a0) and
  `live_link_icall` for the eight virtual ones. Each site has its own cache, as `LIVE_CALL` / `LIVE_ICALL` sites in a
  hot form do. If the callee's C function returns with EIP at the return address, the glue runs the next segment in
  the same host frame.
- **When the call is not linked, the glue returns.** That happens with links off, with a stop or exit pending, with
  less than `LINK_ROOM` of host stack left, or when the target has no record (an import, or a stand-in that leaves by
  `lift_leave`). It also returns when the callee came back with EIP somewhere else. The dispatch loop then makes the
  call. When the guest returns to one of the return addresses, the table row enters the stand-in again there. Either
  way the guest runs the same instructions in the same order.
- **The fallback has no link sites.** `atomic_10340da0` is lifted without them (`live_ops.linked` skips `NATIVE`), so
  that after each call the stand-in, not the fallback, takes over again.
- **The native frame is safe to drop.** At a call, all guest state is in `lift_ctx` and guest memory. The stand-in's
  frame holds no lock, allocation or handler.
  - `LIVE_JMP_STOP` (a fault, or the budget) longjmps to `run()` without unwinding (`Frame = 0`). It drops the
    stand-in's frame together with the callee's.
  - Guest SEH and C++ throws are raised by imports, and imports never link. So by the time an unwind starts, the
    chain of linked calls has already returned to the loop. 0x10340da0 sets up no SEH frame of its own.
  - Each thread has its own context. The only shared state is the sites' caches, which `live_rt.c` writes one word at
    a time.
  - The host-stack check bounds nesting. A stand-in can enter itself through a slot.
- **Declines and hand-backs.**
  - The glue declines under a non-default MXCSR or x87 control word, or with ST7 in use.
  - The core declines, writing nothing, when the frame, the object or a static address is unmapped.
  - The core checks every other address where the original reads it. If one is unmapped, the core hands back at that
    instruction, with the original's state there.
- **What live.exe reports.** `native 10340da0 segments:` gives how each segment ended: at the ret, at a call linked
  back to its return, at a call left to the dispatch loop, at a linked call that came back elsewhere, or handed back.

Checks, in `check_native.py`:

- **`test_native32.c`.** One segment per case, against the original bytes. The calls are stubs at seg_stop.
- **`test_native64.c`.** Whole calls, against `atomic_10340da0`. Each case runs three times:
  - stand-ins off;
  - on, with links off;
  - on, with links on (`live_link_set` set up as `link_init` does).

  Some of its kinds:
  - a fault inside a linked callee, so `LIVE_JMP_STOP` leaves through the stand-in's frame;
  - the +0x50 slot set to 0x10340da0 itself (a nested stand-in, whose linked call comes back elsewhere);
  - every unmapped read, to cover the hand-backs;
  - NaN payloads.

  The callees are lifted functions of the slots' calling convention (0x1026ce40, 0x103751a0). Which functions the
  slots hold in the game, the bytes do not say.

  It also checks the links' own count. A linked call comes back elsewhere in every case of that nested kind and in
  no other case.
- **Mutants: 13 written, 12 killed.**
  - Core, 8 of 8: a comparison, the 0x8000 case, an `and` mask, a `jbe`, the `fistp`, the pair's halves, an
    `addss` operand order (NaN payloads), the flags of `add esp`.
  - Glue, 4 of 5: no flags at the stop, no check of the return, stale XMM after a call, a virtual call cached as a
    direct one.
  - The survivor drops the FP-environment check. It is equivalent wherever the harness can compare. The core runs
    the guest's own SSE and x87 instructions on the host unit, and an unmasked exception that fires crashes the off
    run as well.
  - One mutant was equivalent and was replaced: the `xorps` before `sqrtss`. XMM0 is dead, or XMM1's upper lanes
    are zero, at all three sites.

What the pilot leaves open:

- **The gain.** None is expected (wave 3's table). It is measured only after admission.
- **The hot ledger row.** Listing the function in `NATIVE` removes the link sites from its hot form, so its row in
  `live_hot_ledger.tsv` must be regenerated before `verify_native.py` can admit it.
- **The callees' C++ throws.** No case throws from inside a callee, because the harnesses have no import that
  throws. The argument above rests on imports never linking.

## 3. The order, in waves

Waves are grouped by what blocks them, then ordered by payoff. Only waves 0 and 1 need nothing from the owner.

Column notes:

- "Self" is the profile's own-time figure.
- "Gain" is the assessment's expected saving.
- "Decl." lists the decline and hand-back cases known so far; "step 4" means they are still to be read from the
  bytes.

### Wave 0: integrate what is written (no authoring)

| entry | core | self | gain | work |
|---|---|---|---|---|
| 10d99350 | unit_attribute.h | W 0.607 ms a tick | up to 0.607 ms W (Amdahl bound) | rebase on the tip; index 9 |
| 10d9a080 | db_find_row.h | W 0.338 ms a tick | up to 0.338 ms W | index 10 |

Expected payoff: at most 0.945 ms of W. Ticks and frames are unchanged (inference: ticks are already on the clock's
pace, section 1.3).

### Wave 1: battle main frame and worker, no new mechanism, no owner decision

| rank | entry | n_insn | self (source) | difficulty | lines / days | gain | decl. / hand-back | blockers |
|---:|---|---:|---|---|---|---|---|---|
| 3 | 11450ea0 | 1,725 | main 0.974 ms a frame (`frame_profile.tsv:481`) | medium | 1,400 / 1.5 | 0.55-0.7 ms a frame net | resume 0x114510e9, exit at 0x113e0990; `tanf` stays lifted | none |
| 6 | 113e1550 | 322 | main 0.748 (`frame_profile.tsv:482`) | medium | 1,050 / 0.6 | main 0.60-0.66 ms a frame; on the pool threads 38.5-47.9 ms a frame of processor (over all threads it takes 46-53 ms a frame); times its coverage | step 4 | path mix unknown |
| 5 | 1033fd90 | 131 | W 2.273 ms a tick (`worker_profile_on.tsv:24`) | medium | 1,000 / 0.5 | 0.97-1.94 ms W (2-4%); ticks within spread | leaf; x87 roundings; `NATIVE_RETURNS` | none; ledger 131/131 verified |
| 25 | 11464310 | 94 | main 0.310 (`frame_profile.tsv:495`) | easy | 750 / 0.4 | 0.16-0.29 ms a frame | step 4 | pair with 11464040 |
| below cut | 11464040 | 116 | main 0.269 (`frame_profile.tsv:497`) | not assessed | with 11464310 | at most 0.269 (Amdahl) | step 4 | none known |
| unranked | 11456d10 | 141 | main 0.234 (`frame_profile.tsv:500`) | not assessed; a leaf | - | at most 0.234 | step 4 | none known; it is the better target than 113f8520 |

Expected payoff, as an Amdahl bound:

- **Main thread.** The assessed gains sum to 1.31-1.65 ms a frame. With the two unassessed bounds it is at most 2.15
  ms, 5.9% of 36.4 ms.
- **Frames (inference).** If the saving all came off the 43-44 ms frame, about 41-42 ms, 23-24 fps behind another
  window. Not 30.
- **Worker.** 0.97-1.94 ms of W. Ticks: none expected.

### Wave 2: start-up, after owner decision A (no-atomic hot rows)

Four of these five have hot rows of form `no-atomic` because of `INLINE_LEAFS`. `verify_native.py` requires `exact`
(section 5, decision A). The start-up seconds are run P's (see the preface).

| rank | entry | n_insn | start-up self | difficulty | lines / days | gain | decl. / hand-back | blockers |
|---:|---|---:|---|---|---|---|---|---|
| 9 | 112c1130 | 89 | 4.614 s | easy | 750 / 1 | 3.94-4.47 s | step 4 | hot row no-atomic, ledger line 831; decision A |
| 11 | 112da500 | 339 | 4.329 s | medium | 900 / 0.5 | 3.7-4.2 s | step 4 | no-atomic row 854; the cost of unlinking its callers |
| 13 | 10e77f10 | 807 | 4.095 s | medium | 1,300 / 1.5 | 3.6-4.3 s | step 4 | no-atomic row 704; its FaceFX label is taken as a mislabel: owner to confirm (decision D) |
| 14 | 112ddee0 | 164 | 3.882 s | medium | 950 / 1.5 | 2.8-3.6 s | step 4 | no-atomic row 859 |
| 27 | 112a9560 | 491 | 2.149 s | medium | 850 / 0.5 | 1.5-2.0 s | probe loop, resume 0x112a9875 | none (could go in wave 1) |
| unranked | 100f3040 | 31 | `startup_profile.tsv:40` (cycles) | not assessed | - | - | step 4 | one of the four functions under `m_vfs.load_mods` (`README.md:344-346`) |

Expected payoff:

- **Start-up.** The assessed gains sum to 15.5-18.6 s; the self-time bound is 19.1 s.
- **Inference.** From 97.5 s that is about 79-82 s, against the original's 9.41 and 8.89 s. This assumes run P's self
  times still hold on today's build, which has the string stand-ins that run P lacked.
- **Battle and campaign.** None expected.

### Wave 3: after owner decision B (native code calling guest functions)

Every item here needs a stand-in to call lifted guest functions. The route would be `live_link_call` /
`live_link_icall` (`port/lifted_live/live_rt.c:388-416`). No admitted stand-in does that today. The pilot goes first
and alone; the rest follow when it is admitted.

| rank | entry | n_insn | self | difficulty | lines / days | gain | blockers |
|---:|---|---:|---|---|---|---|---|
| 19 | 10340da0 (pilot) | 251 | W 1.301 ms (`worker_profile_on.tsv:28`) | hard | 1,550 / 1.5 | net 0 or less under `lift_leave`; it is the pilot for the mechanism | decision B |
| 7 | 100ef2c0 (+100ef330) | 45 (+48) | main 0.236 ms a frame (`frame_profile.tsv:499`), start-up 3.803 s | medium | 800 / 1 | start-up 2.5-3.4 s; battle main 0.16-0.21 ms | its allocator call needs B |
| 1 | 10341c30 | 1,039 | W 2.891 ms (`worker_profile_on.tsv:21`) | hard | 3,000 / 3 | 1.4-2.2 ms W; no tick change | B; a probe first |
| 8 | 103886c0 | 681 | W 1.834 ms (`worker_profile_on.tsv:25`) | hard | 2,600 / 2 | stage 1 about 0.3-0.4 ms W; stage 2 0.84-1.26 | B for stage 2 |
| 17 | 1035d4c0 | 1,082 | W 1.332 ms (`worker_profile_on.tsv:27`) | hard | 2,100 / 2 | at most 0.7-1.4 ms W | B; a vcall allowlist from a probe |
| 10 | 1138ecf0 (+1138fce0) | 200 (+111) | main 0.586 (`frame_profile.tsv:483`; 1138fce0 0.212, `:503`) | medium | 1,200 / 1.5 | 0.15-0.55 ms a frame, times its coverage | decision C: the first slot-checked vtable inlining |

Expected payoff:

- **Worker W.** At most 2.9-4.9 ms, using stage 2 for 103886c0 and leaving out the pilot.
- **Main thread.** 0.31-0.76 ms a frame.
- **Start-up.** 2.5-3.4 s.
- **All of waves 0, 1 and 3 on W (inference).** At most about 4.8-7.8 ms off 48.5-50.9 ms. W stays above 40 ms: above
  the 35 ms at which a tick fits one 45 ms frame (`lifted_tier.md:2047-2048`), and above the earlier 25 ms target.
  By section 1.3 neither binds ticks today.

### Wave 4: probe first, tooling, or owner rulings

| rank | entry | n_insn | self | difficulty | lines / days | gain | blockers |
|---:|---|---:|---|---|---|---|---|
| 24 | 114f88a0 | 50 | main 0.318 (`frame_profile.tsv:494`) | medium | 1,350 / 1 | 0.17-0.28 ms a frame | a counting run first |
| 28 | 114c90b0 | - (an extra function, `extra_functions.tsv:8471`) | main 0.283 (`frame_profile.tsv:496`) | medium | 800 / 0.75 | 0.23-0.27 ms a frame | no-atomic; tooling for extra functions (decision A) |
| 12 | 114b3860 | 1,008 | main 0.576 | hard | 1,500 / 1.5 | at most 0.26-0.44 ms a frame before the cost of unlinking | an A/B with a null stand-in first |
| 22 | 1159f510 | 471 | main 0.420 (`frame_profile.tsv:489`) | hard | 1,350 / 1.25 | 0.14-0.32 ms a frame | `acosf` 1168cad5, `_CIfmod` 1169c5e0 and `copysign` 116989a5 stay lifted |
| 20 | 11484e20 | 273 | main 0.436 | hard | 1,450 / 0.75 | at most 0.26-0.38 ms | CRT memmove per append (decision F) |
| 29 | 103ed670 | 1,411 | W 0.740 ms (`worker_profile_on.tsv:30`) | hard | 1,430 / 1.5 | small: at most 0.39-0.66 ms W | none named |
| 26 | 112c14b0 | 734 | start-up 2.213 s | hard | 2,100 / 2 | stage A 0.1-0.5 s; A+B 1-2 s | owner ruling on STL 112ac2d0 (decision E); a change to linking |

Expected payoff:

- **Main thread.** At most 1.06-1.69 ms a frame.
- **W.** At most 0.39-0.66 ms.
- **Start-up.** 0.1-2 s.

### All waves together, against the targets

**Main thread.** At most about 2.7-4.6 ms a frame:

| wave | ms a frame |
|---|---|
| 1 | up to 2.15 |
| 3 | 0.31-0.76 |
| 4 | 1.06-1.69 |

- **Inference.** That is a frame of 39-41 ms at best, about 24-26 fps behind another window. The sum of every wave
  cannot reach 30 fps, which needs about 12 ms of main-thread processor off 36.4 (section 1.3).
- **The largest main-frame items left after the waves** are not hand targets:
  - CRT `memmove` 116bd8d0, 1.662 ms (`frame_profile.tsv:478`);
  - 104e5ec0, 1.017 ms (`:479`, not feasible below);
  - the STL sort helpers 1147c6a0, 0.559 (`:485`), and 114802e0, 0.419 (`:490`);
  - the lifted runtime's own categories.

**Ticks.** At 10.16-10.24 a second, on the original's pace (section 1.3). No wave is expected to change them.

**Start-up.** At most about 18-24 s off 97.5 s (inference):

| wave | seconds |
|---|---|
| 2 | 15.5-19.1 |
| 3 | 2.5-3.4 |
| 4 | 0.1-2 |

That leaves more than 70 s against the original's 9 s. Of the rest, much is outside the hand list:

- database tables 50.2 s (`README.md:95`);
- dlmalloc 6.6 s and IJG libjpeg about 5 s (`README.md:347-349`), third-party, section 4.

**Campaign end turn.** The profile is flat (section 1.3). The best campaign item in the ranking, 10a6c7a0 (score 0.44,
`campaign_end_turn_profile_linked.tsv:186`), is 1.06% of it. Inference: hand-writing cannot move the end turn much.
Lua (12.03%) and LZMA (11.6%) are routes of section 4.

### Not feasible, or not worth it (with the reason)

| rank | entry | n_insn | self | reason |
|---:|---|---:|---|---|
| 2 | 104e5ec0 | 2,005 | main 1.017 (`frame_profile.tsv:479`) | 224 calls, about 7,500 lines and 12 days; needs a ruling on FaceFX 101f8940 |
| 4 | 103ec120 | 950 | W 2.359 (`worker_profile_on.tsv:23`) | a dispatcher with 86 calls; target its leaves instead |
| 15 | 11481d90 | 362 | main 0.509 | CRT memmove per element; needs decisions F1/F2 |
| 16 | 104ab350 | 1,768 | main 0.508 | net about 0 or negative; CRT `acosf` 1168cad5 inside |
| 18 | 10465900 | 3,248 | - | 154 calls. Do the build route first: its C4883 (`lifted_tier.md:1976`), by `/d2OptimizeHugeFunctions` or a split (the assessment's options) |
| 21 | 1043de30 | 248 | main 0.422 | a dispatcher with 8 vcalls; net about 0 or negative |
| 23 | 113f8520 | 80 | main 0.329 (`frame_profile.tsv:493`) | glue; target 11456d10 (wave 1) and 1138fce0 (wave 3) instead |
| 30 | 105f6ac0 | 55 | W 0.740 | bound by its calls; gain about 0 |

Not ranked as hand targets:

- 11416540, a thunk;
- the D3D wrappers 114633d0 and 11463170;
- the cold `/Od` functions 1036cdd0, 103aa3d0 and 1037c190;
- 112fda40, Creative Assembly glue with a score of 0.21.

Just below the ranking's cut and not assessed: 1059e630 (0.744), 1036f010, 101b5d90.

## 4. Third-party functions: excluded, and their routes

By `CLAUDE.md` section 2 none of these is written by hand. Each is either bound to the host's or an upstream library
built natively, or left lifted. Most routes need an owner decision.

| library | functions | where they cost | route |
|---|---|---|---|
| MSVC CRT memmove | 116bd8d0, 116bde50 | main 1.662 ms a frame (`frame_profile.tsv:478`) | the host's `memmove` |
| MSVC CRT memset | 116be510 | start-up 2.322 s; REP STOSB already runs as blocks (`lifted_tier.md:1225-1228`) | the host's `memset` |
| MSVC CRT math | `acosf` 1168cad5 (inferred), `tanf` 1169c43b, `atanf` 1169c5fe, `copysign` 116989a5, `cintrindisp` 1169c5e0 and 116b0ec0 | inside 104ab350, 1159f510, 11450ea0 | stay lifted, or the host CRT if bit-exact |
| MSVC CRT other | `printf` 1168baca, 11689871, 11689ef1; `__ftoui3` 11683b10; the magic-static trio 11683a32, 116838ea, 116839e8; `_controlfp_s` 0x101150a0; `__CheckForDebuggerJustMyCode` 11684841 | small | stay lifted or host |
| MSVC guard | `guard_check_icall` 100d6560 | small | stay lifted or host |
| MSVC STL | `_Unguarded_partition` 1147c6a0 (0.559), `_Sort` 114802e0 (0.419), tree iterator 112ac2d0 (start-up 1.730 s), 10a8a760 | main frame, start-up | the image's STL built natively, or left lifted (decision E) |
| dlmalloc | `malloc` 101254a0 (3.188 s), `free` 10124e50 (3.382 s) | start-up; 6.6 s (`README.md:347-348`) | the upstream dlmalloc built natively |
| IJG libjpeg | 113450c0 (3.182 s), 11325680 (1.897 s), 11329380, 113268a0 | start-up, about 5 s (`README.md:348-349`) | upstream libjpeg; the version the image links is not established |
| libpng | 11317860 (0.872 s) | start-up | upstream libpng |
| zlib | 115ce820 (0.448 s) | start-up | upstream zlib |
| LZMA SDK | 10f57120 (5.21 s), 10f5a890, 10f5a5f0, 10f56480, 10f582c0, 10f5a7e0, 10f56be0 | campaign autosave, 30.5 s, 11.6% (`lifted_tier.md:2388-2392`) | the upstream release built natively |
| Lua 5.1 (the image's build) | 10f4db60, 10f4a500, 10f44690, 10f43c00, 10f43fe0, 10f48190 | campaign 12.03% (`lifted_tier.md:2376-2378`) | native binding; waits on owner decisions (`docs/lua_binding_audit.md` section 12) |
| Wwise / Vorbis | 115fd9c0, 11682f60, 11682d50, 1166ff70, 1167fce0, 116807b0, 11666070, 115fce40, 11681c90, 115f5a90, 11683050 | - | the vendor's library; the route is not established |
| DirectX packing | `float3pk` 112ee440 | - | stays lifted or uses the host's DirectXMath |
| FaceFX | 101f8940 (under 104e5ec0) | main frame | needs a ruling (CLAUDE.md section 2: never by hand) |

## 5. Fleet plan

### What runs in parallel and what does not

**Authoring runs in parallel**, steps 0-12 of section 2.

- Each author works in its own worktree, branched from the tip, and takes no live lock. `check_native.py` takes only
  its own checkout's lock (`build_live.py:56-60`).
- The limit is the machine's memory:
  - a build starts about 33 `cl.exe`, and lanes have run with `cl_throttle.ps1 -Cap 12` (from this workflow's notes,
    not a committed file);
  - `live_verify.py` uses 16 workers (`lifted_tier.md:1157`).
- Inference: 3-5 authors at once. The practice so far has been two functions a commit.

**Integration is serial**, for six reasons:

1. **One index list in about eight places** (section 2, step 7). Two authors who both take "the next index" collide,
   as s-worker-leaf did. The integrator gives out indices before a wave starts: 9 and 10 for wave 0, 11-16 for wave 1,
   and so on. Inference: authors who keep to their reserved index make their edits to these lists unions that merge
   without conflict in content.
2. **Shared ledger regeneration.** `live_verify.py hot` and `ledger` run once per wave on the merged tree: 7-9 min.
3. **All-or-nothing admission.** `admit` rewrites `admitted.json` for every stand-in. A replay that is not
   identical fails the wave. The failing stand-in is pulled out and the replay repeated.
4. **Exclusive runs.**
   - replay: about 354 s (205.8 + 148.4) plus a build;
   - measure: about 909 s an entry, re-run on a window failure (failures left 100ff8f0 and, earlier, 103c0230
     unmeasured);
   - gate: 585-713 s (`README.md:180-183`).

   Every wave changes `live_native.c` and the harness. Those files are in each stand-in's recorded sources
   (`verify_native.py:92-93, 134-138`), so every earlier measurement becomes NOT CHECKED (`verify_native.py:769-770`).
   Re-measuring the nine costs about 2.3 h (inference: 9 x 909 s).
5. **Capture budget.**
   - `CAP_BYTES` is 2 GiB (`live_native.c:163`); the recorded calls already take 1,381,534,864 bytes, which leaves
     765,948,784.
   - `CAP_CASES` is 16384 calls a function (`live_native.c:159`).
   - How many more functions fit depends on their argument sizes and is not established. A wave that passes the
     budget needs it raised: tooling, decision G.
6. **Only functions the replay calls can be admitted** (`verify_native.py:351-357`). Start-up-only functions (wave 2)
   must be called somewhere in the Pydna replay's run, which loads the game first. Inference: their start-up calls
   are in that run, as the string stand-ins' are (49 M and 541 M calls on it, section 1.1). Check the capture
   counts at step 13.

### How an integrator merges a wave

1. Before the wave: give out indices and core file names; record the tip sha.
2. When the authors are done: merge each branch (each rebased on the recorded tip) into an integration worktree, then
   run `live_verify.py hot` and `ledger` once.
3. `check_native.py`, then the exclusive steps in order:
   - `verify_native.py replay`;
   - `verify_native.py admit --iterations 20000`;
   - one `verify_native.py measure <entry>` per new entry, and per older entry to refresh it;
   - `gate.py`.
4. Commit the regenerated ledgers, `admitted.json` and the `measured.json` blocks, then fast-forward main by the
   owner's rule.
5. Exclusive time (inference from step 3's figures): about 30 + 15 N min for N new entries; about 2 h for wave 1
   (N = 6), plus about 2.3 h if the older nine are re-measured.

### Payoff per wave (Amdahl bounds, from section 3)

| wave | entries | blocked by | main ms a frame | W ms a tick | start-up s |
|---|---:|---|---|---|---|
| 0 | 2 | nothing | 0 | up to 0.95 | 0 |
| 1 | 6 | nothing | 1.31-1.65 assessed, up to 2.15 | 0.97-1.94 | 0 |
| 2 | 5 (+100f3040) | decision A | 0 | 0 | 15.5-18.6 assessed, up to 19.1 |
| 3 | 7 (pilot first) | decisions B, C | 0.31-0.76 | up to 2.9-4.9 | 2.5-3.4 |
| 4 | 7 | probes; decisions A, E, F | up to 1.06-1.69 | up to 0.39-0.66 | 0.1-2 |

Stated plainly:

- **30 fps.** No wave, and no sum of them, reaches 30 frames a second (about 12 ms of main-thread processor needed;
  at most about 4.6 ms here).
- **Ticks.** They stay on the clock's pace with or without the waves.
- **Start-up.** No wave reaches the original's 9 s; the waves take it toward 75-80 s at best (inference).
- **Campaign.** Inference: no function in the waves moves the campaign end turn by more than about 1%, the share
  of the best campaign item (section 3).

### Owner decisions the waves wait on

| decision | what | which waves |
|---|---|---|
| A | Admit `no-atomic` hot rows. Option (i) lifts NATIVE fallbacks without `INLINE_LEAFS`; it also needs tooling for extra functions (114c90b0). | 2, 4 |
| B | Native stand-ins calling guest functions through `live_link_call` / `live_link_icall` (`live_rt.c:388-416`); no precedent | 3 |
| C | Slot-checked vtable inlining in a stand-in (1138ecf0) | 3 |
| D | Confirm 10e77f10's FaceFX label is a mislabel, so that it may be written by hand | 2 |
| E | STL 112ac2d0 (and 1147c6a0, 114802e0): the image's STL built natively, or left lifted | 4, section 4 |
| F | CRT memmove inside engine loops (11481d90, 11484e20): host call or left lifted | 4 |
| G | Raise the capture budget (`CAP_BYTES`) when it runs out | any |
| - | The third-party routes of section 4 (dlmalloc, libjpeg, libpng, zlib, LZMA, Lua, Wwise, CRT, FaceFX 101f8940) | outside the waves |
