# M5: moving the engine's code from lifted C to native code at scale

A measured proposal for the owner's M5 decision. Lane q-m5, 2026-12-02, on `lane/q-m5` from `7b29024`. M5 is the
scale-out of the approved migration plan: about 77,000 Creative Assembly engine functions. Today's route, M4,
has three functions. The prototype and every number below come from the files in `scripts/lift/raise/` and the
runs listed in "Where the numbers come from" at the end.

## The answer in brief

- **Hand-written route (M4).** It produces the fastest code: 13.3 to 13.6 and 29.6 to 29.8 times the lifted code's
  speed on the recorded calls of its two oldest functions (section 4). It costs a person's careful work per
  function: 183 to 311 lines of hand-written C, plus 773 lines of harness changes (447 + 326) for the third
  function. M4 made three functions in four days (2026-11-28 to 2026-12-01); at that rate 77,000 would take
  about 280 years.
- **Raised route (this prototype).** It is mechanical: no hand-written lines per function, and at most 0.02 s to
  lift and raise each one. Across ten pilots it was bit-exact with the lifted function on 199,745 randomised calls
  and 45,008 recorded calls. That holds in the harness, where every guest page is read/write; faults that come
  from the guest's page protections in `live.exe` are not covered yet (risk 4).
  - With the flags kept exact, its median speedup per function over the lifted /O2 code is 1.10 to 4.33 across
    the ten pilots; the middle two pilots are 1.31 and 1.34.
  - On the recorded calls of the two M4 functions it is 2.45 to 2.46 and 4.69 to 4.73 times as fast, against the
    hand-written code's 13.3 to 13.6 and 29.6 to 29.8.
  - That is well short of hand-written C, because it keeps the lifted code's guest memory accesses, x87 thunks,
    call protocol and exact flags.
- **Recommendation.**
  - Use raising as M5's bulk route and keep hand-writing for the few functions where the profile says the extra
    speed pays.
  - Check raised code automatically, per function, with this harness. Then check it per subsystem batch with the
    Pydna replay's 388 identical ticks, rather than one by one through verify_native.
  - The decisions that belong to the owner are listed at the end.

## 1. The two routes

### Hand-written: M4 as it stands

- **Who writes it.** A person reads the function's bytes and writes C over the guest structures
  (`port/native/*.h`), with a wrapper in `live_native.c` that declines states it does not cover.
- **How it is admitted.** `verify_native.py` admits a function when four checks hold:
  - (a) its lifted function's ledger rows are verified;
  - (b) `test_native32.c` matches the original bytes;
  - (c) `test_native64.c` matches the lifted function under the live protocol;
  - (d) the Pydna replay's 388 ticks are identical with the stand-ins off and on.
- **Three functions so far.**
  - 0x1156a650 (`dxt1_strip.h`, 183 lines) and 0x1018ce70 (`grid_cells.h`, 210 lines), in `2538c25` on
    2026-11-28.
  - 0x1156d710 (`tile_feedback.h`, 311 lines), in `155525b` on 2026-12-01.
- **What one function costs.** The third function's commit is +1,446 / -122 lines in 12 files:
  - the core header;
  - +447 lines in `test_native32.c` and +326 in `test_native64.c`;
  - +212 in `live_native.c`.

  Lane q-native2 is now doing 0x11357e10 (`layer_blend.h`); its uncommitted tree is +1,103 lines in 7 files (read,
  not run).
- **What it achieved.** On the Pydna replay the first two stand-ins cut the battle load from about 102 s to about
  69 s, with identical tick logs (`progress.md`, lane m-perf).
- **The open question.** `b03b7c2` records one caveat: 0x1156d710 gave more frames per second but fewer battle
  ticks per second, and nobody knows why.

### Raised: this prototype

`scripts/lift/raise/raiser.py` takes the lifter's own output for a function, in the form the live build compiles
for a hot function (`live_verify.live_form`: atomic forms, fast SSE, built as a hot shard is), and rewrites each
statement mechanically.

| Part of the lifted code | What the raised function does with it |
|---|---|
| guest registers `c->r[0..7]` | C locals `eax`..`edi`. They are loaded from `c` at the entry and at each return address of the function's calls, and stored back at every exit. |
| status flags `c->cf`..`c->of` | A local `rz_flags fl`, written by copies of the `fast_inc/lift_rt.h` helpers (`raised_rt.h`), so the compiler can drop a flag nothing reads. |
| `LIFT_I` (step count, budget check, `c->eip`, coverage byte) | Dropped. |
| guest memory accesses | Every byte an instruction may touch is checked first: the page is mapped (`c->pt`), the range does not wrap, and a 16-byte operand is aligned where the lifter requires it (every instruction but `ops/thunks.py`'s `UNALIGNED_OK`, such as `movups`). Then the instruction accesses memory directly at the identity address. A failed check hands the instruction back: state to `c`, `c->eip` set, the lifted function runs from there and takes the fault itself. The check sees whether a page is mapped, not its protection (risk 4). |
| calls, returns, indirect jumps | Unchanged protocol: push, store, `lift_leave`. A return re-enters the raised function through a switch on `c->eip`. A computed jump inside the function goes through a local switch. |
| XMM, x87, MXCSR | Unchanged: `c->xmm` through `live_sse.h`, x87 through the lifter's thunks. A function with x87, MMX or SSE code runs raised only while every FP exception is masked and none is pending. This is checked at the entry, at each resume point and after any load of the control word or MXCSR; otherwise the lifted function runs. What counts as such code (`raiser.is_fp`): an x87 or `cvt*` mnemonic, an x87/MMX/XMM register operand, capstone's x87 and SIMD groups, or a lifted statement that runs a host FP or SIMD instruction or thunk. The groups take the conversions from memory that name no XMM register (`cvttss2si r32, m32` and the like), which the first version missed (section 3). |
| anything else (string instructions, LOCK forms, `lift_rt.c`'s out-of-line helpers such as DIV or rotates, x87 environment images, inlined leaves) | Handed back unconditionally at that instruction. |

There are two variants:

- `--flags exact` (the default) stores all six flags at a hand-back. A run that faults on an unmapped page therefore
  leaves `c` exactly as the lifted function would. That is all the harness can show: it maps every guest page
  read/write. `live.exe` also faults on pages the guest has protected, which the check does not see (risk 4).
- `--flags live` stores only the flags that the raiser's liveness finds live there.

Raised code is still machine-level C. It names registers, not fields, and it does not recover types or 64-bit
pointers. It speeds up what runs; it does not make the source readable, and it does not move M6 forward.

## 2. The pilots

The pilots are ten Creative Assembly functions of different shapes:

- four battle functions from the conflict-phase battle profile (`port/lifted_live/battle_profile_hot.tsv`, /O2
  hot forms). None of them is taken by lane q-native2: `git -C X:\Sandbox\aeterna-q-native2 log` shows no commit
  past `7b29024`, and its tree works on 0x11357e10;
- the two M4 functions with recorded calls;
- start-up leaves and float code from `hot_functions.tsv`.

Names come from `work/funcid_*.tsv` where one exists.

| entry | name, shape | instructions | lifted C lines | raised lines | checked instructions | resume points | FP guard | share of all threads' processor time in the battle window |
|---|---|---|---|---|---|---|---|---|
| 100f28a0 | start-up leaf: compares two counted byte strings; loop | 26 | 61 | 81 | 14 | 0 | no | 0.02% |
| 10d99350 | land_unit_has_attribute (battle leaf) | 43 | 95 | 119 | 18 | 0 | no | 0.12% |
| 100ff8f0 | start-up loop leaf | 114 | 237 | 286 | 43 | 0 | no | 0.00% |
| 112ee440 | float3pk_pack_r11g11b10f (bit packing, SSE) | 138 | 285 | 316 | 24 | 0 | yes | 0.35% |
| 103c0230 | terrain_grid_sample_bilinear (float) | 115 | 239 | 296 | 50 | 0 | yes | 0.27% |
| 1026c890 | interp_buffer2_sample_pos_heading (battle, float) | 98 | 205 | 275 | 63 | 0 | yes | 0.06% |
| 1033fd90 | battle_spatial_hash_insert_entity_cell_range (battle, loops) | 131 | 271 | 357 | 79 | 0 | yes | 0.18% |
| 10407790 | battle_nav_grid_find_poly_at_point (battle, 4 calls) | 195 | 399 | 513 | 103 | 4 | yes | 0.15% |
| 1018ce70 | grid cells (M4: `grid_cells.h`; x87, SSE, 3 calls) | 240 | 489 | 623 | 124 | 3 | yes | not sampled in the window (the stand-ins were off); it runs in the battle load |
| 1156a650 | DXT1 strip (M4: `dxt1_strip.h`; loops) | 521 | 1051 | 1259 | 201 | 0 | yes | not sampled in the window (the stand-ins were off); it runs in the battle load |

- No instruction of any pilot had to be handed back unconditionally.
- "Raised lines" counts one comment line per instruction (its disassembly) plus the checks.
- Raising added no hand-written line to any function.
- Lifting and raising one function took 0.00 to 0.02 s once the image was loaded.

## 3. Verification

### What was compared

`scripts/lift/raise/harness.c`, generalised from `test_native64.c`, runs the raised function and the lifted
function (`lifted.dll`'s table row, the /O2 hot form) from the same state, under the live runner's dispatch
protocol. After each run it compares:

- EAX..EDI, EIP, the six flags and DF;
- XMM0-7, MXCSR, and the x87 state (the fxsave image without FOP, FIP and FDP);
- every call the function made: target, return address, ESP and four arguments;
- how the run ended;
- every guest byte either run wrote, including the stack below the final ESP. That is stricter than M4's rule
  for stand-ins.

Calls out of the function go to stubs. The allocator 0x100fcc80 gets blocks from an arena.

The randomised states have these properties:

- 30, 60 or 85% of dwords are pointers into a data region;
- half the cases draw their values from a small per-case pool, so that equal values happen;
- one call in three starts with another x87 control word and one in three with another MXCSR, drawn from the set
  `test_native64.c`'s `make_cells` uses; 0x027e and 0x1f00 unmask invalid-operation (added with the review fix
  below; timed calls keep the masked defaults);
- the image is mapped at its own address, and every guest page is read/write.

0x1018ce70 and 0x1156a650 use the input makers of `test_native64.c` instead. The recorded calls are the four cases
files of `live.exe --native-capture` (`%LOCALAPPDATA%\aeterna\native_cases`: `0e899f9b`, `63259b93`, `79bb5aba`,
`97e1a98f`), which hold calls of the M4 functions only.

The figures below are from the re-run after the review fixes (2026-12-02 05:14 to 05:34). The first run's figures,
with the generic maker's FP control state fixed at 0x027f / 0x1f80 and two cases files, are in
`results/stage1/`: 199,752 randomised calls and 22,504 recorded calls, 0 mismatches under `--flags exact`.

### Results, `--flags exact`: no difference

| entry | randomised calls compared | mismatches | returned / faulted | instructions reached (lifted) | recorded calls (each file) | mismatches |
|---|---|---|---|---|---|---|
| 100f28a0 | 19,802 | 0 | 7,638 / 12,164 | 26 of 26 | not established | |
| 10d99350 | 20,000 | 0 | 16,084 / 3,916 | 43 of 43 | not established | |
| 100ff8f0 | 19,943 | 0 | 6,728 / 13,215 | 111 of 114 | not established | |
| 112ee440 | 20,000 | 0 | 8,027 / 11,973 | 132 of 138 | not established | |
| 103c0230 | 20,000 | 0 | 2,293 / 17,707 | 115 of 115 | not established | |
| 1026c890 | 20,000 | 0 | 7,930 / 12,070 | 98 of 98 | not established | |
| 1033fd90 | 20,000 | 0 | 76 / 19,924 | 131 of 131 | not established | |
| 10407790 | 20,000 | 0 | 127 / 19,869 | 143 of 195 | not established | |
| 1018ce70 | 20,000 | 0 | 19,745 / 255 | 239 of 240 | 10,205 in each of 4 files (230 of 240 reached) | 0 |
| 1156a650 | 20,000 | 0 | 19,800 / 200 | 417 of 521 | 1,047 in each of 4 files (521 of 521 reached) | 0 |

That is 199,745 randomised and 45,008 recorded calls with no difference. In the first run, on the recorded calls
of its two files, the M4 stand-ins also matched the lifted functions, under their own admission rule (the stack
below the final ESP left out). On the whole stack they do not, because they write that dead stack
differently.

**Recorded inputs for the eight other pilots: not established.** The capture records only the stand-ins' entries.
A generic capture would need changes to `live_native.c` and `build_live.py` and a live run; it was not done.

### Results, `--flags live`: the flags at a fault, and only there

Every mismatch was the status flags of a run that stopped at a fault (`flags_only_at_fault` equals `mismatches`).
Examples:

| entry | mismatches |
|---|---|
| 100f28a0 | 187 |
| 1033fd90 | 17,937 |
| 1018ce70 | 84 |
| 1156a650 | 198 |

Over the ten pilots, 87,534 of the 199,745 randomised calls differed, all of them in the flags at a fault. The
recorded calls matched in full, because none of them faults. This is the expected price of the variant: the
flags that are dead at the faulting instruction are stale in `c`. In `live.exe` a guest fault becomes a guest SEH
exception, whose CONTEXT carries EFLAGS. So this variant is not behaviour-identical by construction, and it would
need the owner's decision (listed at the end).

### The FP guard: a gap the review found, and its fix

- **What was wrong.** `raiser.is_fp` decides whether a function gets the guard. It counted an instruction as
  floating point by an x87 mnemonic, a load of the control word or MXCSR, or an x87/MMX/XMM register operand. The
  SSE conversions from memory to an integer register (`cvttss2si`, `cvtss2si`, `cvttsd2si`, `cvtsd2si` with an
  `r32, m32/m64` form) name no XMM register, so it missed them. The fast-SSE form runs them as `_mm_cvttss_si32`
  and the like on the host, which traps when invalid-operation is unmasked.
- **How many functions.** `scan_image.py`: 291 of the image's 81,280 functions have such a conversion, and in 35
  of them it is the only floating-point instruction, so those would have been raised with no guard. No pilot was
  among them: the raised code of all ten pilots is byte for byte the same before and after the fix.
- **Why the harness did not see it.** Only the 1018ce70 input maker varied the x87 control word and MXCSR.
- **The fix.** `is_fp` now also counts `cvt*` mnemonics, capstone's x87 and SIMD instruction groups, and any
  lifted statement that runs a host FP or SIMD instruction or thunk. The generic input maker now draws the control
  word and MXCSR as above.
- **The check.** Five of the 35 functions, raised with the fix (10540bf0, 1114c750, 1103c960, 10d65d20,
  10640090): 0 mismatches on 5 x 20,000 randomised calls. The same five with the guard taken out (`--mutate
  fpguard`): found in 3. In 10540bf0, case 565 (MXCSR 0x1f00), the lifted run stops at 10540bf3, the
  `cvttss2si`, with EAX holding the pointer it loaded. The mutant traps in raised code (host exception
  `c0000090`, invalid operation) and stops with EIP 10540bf0, the entry, and EAX as it was at the entry. That is
  the stale state the guard exists to prevent.
  - Not found in 10d65d20, at 20,000 calls or at 100,000 with seed 0x9e3779b9: its conversion runs only after two
    loads give 0 and a third gives a mapped pointer, which these inputs rarely combine with an unmasked control
    word and an invalid operand.
  - Not found in 10640090: these inputs never reached its conversion (10 of 28 instructions reached).
- **The ten pilots with the guard taken out:** found in 5 of the 7 that have a guard (103c0230, 1026c890,
  1033fd90, 10407790, 1018ce70; 3 to 141 mismatches). It cannot be found in 112ee440 and 1156a650: their only SIMD
  instructions are moves (`movq`, `movups`), which raise no FP exception, so their guard has no observable effect.

### How sensitive the comparison is: mutations

`check_raised.py --mutate KIND` builds every pilot with one bug of a kind put into the raised code and runs the same
20,000 randomised calls. Each table cell counts pilots with the mutation found out of pilots that have such a
place.

| bug put in | found |
|---|---|
| the first conditional jump negated (`cond`) | 10 of 10 |
| the first CMP computes flags as an ADD (`flags`) | 10 of 10 (1033fd90 with 3 mismatches; in the first run it took 100,000 calls with another seed) |
| the first base+displacement load reads the next dword (`disp`) | 10 of 10 |
| the first 32-bit store dropped (`store`) | 8 of 8 (two pilots have none). In 1018ce70 the raised loop also ran for ever: the first try hit `check_raised.py`'s 900 s timeout, and the harness now has a 20 s watchdog that reports it |
| the first memory check through a register other than ESP removed (`nocheck`) | 7 of 10 |
| the FP guard at the entry removed (`fpguard`) | 5 of 7 pilots that have one (above); 3 of the 5 conversion functions |

- **Why `flags` is rare in 1033fd90.** Its CMP is `cmp byte [ebx+0x3b], 1`. Done as an ADD, it changes
  ZF, which the following `jne` and `je` read, only when that byte is 1 or 0xff. Even then the `addss` that the
  `jne` skips adds 0.0f, the image's value at 0x11bd17f8.
- **Why three `nocheck` mutants were not found.** The removed checks guard accesses that cannot fault under these
  inputs:
  - `[ebp+0xc]` in 112ee440 and `[ebp+8]` in 1018ce70 are stack arguments, after `mov ebp, esp`;
  - `[ecx+8]` in 1156a650 reads the context, which the DXT input maker always maps.

  A check matters only when the access faults, so these mutants are not observable with these inputs. They also
  show which checks could be removed (section 7).

### What each route's verification gives

- **Hand-written code.**
  - It is checked against the original bytes and against the lifted code, on randomised calls and recorded
    calls, then by the replay.
  - The person writing it decides what the function's contract is: which states the wrapper declines, and which
    memory is dead.
  - Its correctness rests on that reading being right everywhere the replay and the inputs do not reach.
  - The checks have to be written per function: the 447 + 326 harness lines of `155525b`.
- **Raised code.**
  - It is the lifted function's statements in the same order, with the state moved. The ledger already checks
    the lifted function against the original.
  - The differential check is generic: no per-function harness code, and it holds the raised function to every
    byte and every flag.
  - Its weakness is input coverage, not interpretation. Random states reach rare paths unevenly: 10407790 reached
    143 of 195 instructions, and 1033fd90 returned on 76 of 20,000 calls. For the M4 functions the recorded calls
    reach what the replay reaches.
  - Because the transformation is uniform, a raiser bug tends to show up in many functions at once, as the
    mutation table shows. A bug that only rare inputs expose would need recorded calls to find.

## 4. Speed

### How it was measured

The measurement was two runs of `check_raised.py --bench-only --bench 20000 --rounds 3`, each in an exclusive slot
(`live_lock.py run --exclusive`) on 2026-12-02: all ten functions from 02:44:32 to about 03:29, then four of them
again (below). It used the `exact` and `live` builds
above and `lifted.dll` at sha256 `fbc9459364fe8ae8...`; the time-stamp counter ran at 3.187 GHz.

For each function and build, `harness.c bench` works like this:

- **States.** 20,000 states, the same ones every round.
- **Interleaving.** The forms run interleaved call by call: lifted, raised, and for the M4 functions the native
  stand-in.
- **Which calls count.** A warm-up round keeps only the calls where the lifted function returns and the raised one
  never hands back.
- **What a figure is.** Three timed rounds follow. A figure below is the best round's mean time per call.
- **Repeats.** The whole run was repeated 3 times. The tables give min / median / max over the repeats that no
  build overlapped (below).
- **What a call's time includes.** The protocol a call costs in `live.exe`: `setjmp`, the table lookup,
  `lift_leave`'s `longjmp`, and the stubs of the function's calls.

Other lanes' `cl.exe` or `link.exe` were running at the start or end of 9 of the 60 timed rows. Those rows are left
out, and the four functions they touched (100f28a0, 103c0230, 1033fd90, 1156a650) were timed again, 3 repeats, in
a second exclusive run (`bench_2`, 03:56:37 to about 04:20). In that run 2 of 24 rows overlapped a `cl.exe`
(103c0230, one per build) and are left out too. So each row below has 3 to 5 repeats: 3 for the six functions
only in the first run, 4 for 100f28a0, 5 / 4 (exact / live) for 103c0230, and 5 for 1033fd90 and 1156a650.
The lifted column is taken from the exact build's runs; the live build's runs time the lifted function again and
agree within 5% (the widest is 1026c890: 926 against 968 ns median).

The review fixes that followed (section 3) did not change what was timed, so these figures were not measured
again: the raised code of all ten pilots is byte for byte the same before and after them, and timed calls draw
the same states (the new FP control draws are made only for untimed calls).

Recorded calls were timed as well, with the cases mode, once per repeat. Each recorded call ran once per form, in
the same order: lifted, raised, native. Each run started after the harness rewrote the case's memory. The figures
are the sums of cycles over the calls.

### Time per call, made inputs

| entry | calls used | lifted /O2 (ns) | raised exact (ns) | exact speedup | raised live (ns) | live speedup | hand-written (ns), speedup |
|---|---|---|---|---|---|---|---|
| 100f28a0 | 7,553 | 142 / 149 / 153 | 75 / 77 / 78 | 1.91 / 1.94 / 1.97 | 70 / 72 / 74 | 2.02 / 2.07 / 2.12 | |
| 10d99350 | 16,145 | 443 / 451 / 468 | 411 / 417 / 426 | 1.06 / 1.10 / 1.10 | 406 / 407 / 407 | 1.08 / 1.09 / 1.11 | |
| 100ff8f0 | 6,858 | 2,450 / 2,468 / 2,469 | 1,101 / 1,106 / 1,114 | 2.21 / 2.22 / 2.24 | 737 / 744 / 748 | 3.29 / 3.30 / 3.33 | |
| 112ee440 | 7,936 | 904 / 909 / 916 | 746 / 758 / 765 | 1.19 / 1.21 / 1.21 | 737 / 743 / 743 | 1.20 / 1.21 / 1.24 | |
| 103c0230 | 2,389 | 803 / 810 / 848 | 598 / 618 / 623 | 1.30 / 1.34 / 1.37 | 565 / 570 / 596 | 1.41 / 1.42 / 1.43 | |
| 1026c890 | 8,029 | 903 / 926 / 931 | 813 / 823 / 843 | 1.10 / 1.11 / 1.13 | 806 / 832 / 835 | 1.16 / 1.16 / 1.17 | |
| 1033fd90 | 73 | 1,527 / 1,575 / 1,600 | 1,188 / 1,203 / 1,222 | 1.28 / 1.31 / 1.35 | 1,177 / 1,202 / 1,219 | 1.29 / 1.31 / 1.32 | |
| 10407790 | 146 | 827 / 833 / 861 | 648 / 663 / 665 | 1.24 / 1.26 / 1.33 | 633 / 635 / 635 | 1.28 / 1.29 / 1.33 | |
| 1018ce70 | 20,000 | 6,492 / 6,523 / 6,532 | 3,084 / 3,091 / 3,110 | 2.10 / 2.10 / 2.11 | 2,555 / 2,559 / 2,608 | 2.49 / 2.53 / 2.53 | 946 / 952 / 966, 6.75 / 6.86 / 6.87 |
| 1156a650 | 20,000 | 699,725 / 700,527 / 701,134 | 161,413 / 161,725 / 161,901 | 4.33 / 4.33 / 4.34 | 88,727 / 88,780 / 89,056 | 7.87 / 7.89 / 7.91 | 39,924 / 39,991 / 40,115, 17.46 / 17.52 / 17.54 |

### Recorded calls (the admitted cases file, `0e899f9b...`)

The calls were identical in all three forms in every repeat, including the repeats a build overlapped: 0
mismatches and no hand-back. Each cell gives the lifted cycles divided by the form's cycles, min / max over the
repeats no build overlapped (1018ce70: 3 per build; 1156a650: 5 per build), and over both builds for the
hand-written code. The time in brackets is the mean per call.

| entry | calls | lifted per call | raised exact | raised live | hand-written |
|---|---|---|---|---|---|
| 1018ce70 | 10,205 | 17.7 µs | 2.45 / 2.46 (7.2 µs) | 3.13 / 3.13 (5.6 µs) | 13.31 / 13.61 (1.3 µs) |
| 1156a650 | 1,047 | 12.0 ms | 4.69 / 4.73 (2.5 ms) | 9.48 / 9.52 (1.3 ms) | 29.59 / 29.77 (0.40 ms) |

### What the numbers say

- **Exact flags cost most where the code is dense in flag-writing arithmetic between memory accesses.**
  Raised-live against raised-exact:
  - 100ff8f0: 744 ns against 1,106;
  - 1156a650 recorded: 9.5 times against 4.7.

  In those functions most flag computation is dead except at the hand-back points before memory instructions.
  In the other eight, the live variant ranges from 1% slower (1026c890: 832 against 823 ns) to 1.21 times as fast
  (1018ce70: 2,559 against 3,091 ns).
- **Raising gives least on small leaves.** 10d99350 gains 1.10x and 1026c890 1.11x: they are dominated by the call
  protocol and by checked memory accesses, which raising keeps.
- **Raising gives most on long loops without calls.** 100ff8f0 gains 2.2x and 1156a650 4.3x (made inputs) and 4.7x
  (recorded).
- **The hand-written code stays 3.3x (1018ce70, made inputs) to 6.3x (1156a650, recorded) ahead of exact raised
  code.** It drops the per-access checks, the x87 thunks and the guest-memory indirections, which no mechanical
  raise of the lifted text can drop without types.
- **No whole-game speed figure is established.** The pilots are 0.00% to 0.35% of all threads' processor time each
  in the battle window. Raising was not installed in `live.exe`, so its effect on fps or battle ticks per second
  is not measured.

## 5. The observable contract: what callers read

The brief asks for flags and FPU state to be kept only where a caller reads them. `scripts/lift/raise/contract.py`
establishes what callers read from the image:

- It finds every direct call (`E8`) and tail jump (`E9`) to a function at an instruction of a known function.
- It finds every place the function's address is held as a 32-bit value, which would mean calls the scan cannot
  follow.
- At each call's return address it walks the caller's instructions forward. It records what is read before it is
  written: each status flag, EAX, ECX and EDX. A later call may take ECX or EDX as arguments; that is counted
  separately.

| entry | direct calls | tail jumps | address held (code / data) | read after a return, any site | sites reading a flag |
|---|---|---|---|---|---|
| 100f28a0 | 3,053 | 0 | 0 / 0 | EAX, ECX, EDX | 0 |
| 10d99350 | 84 | 0 | 0 / 0 | EAX, ECX, EDX | 0 |
| 100ff8f0 | 545 | 0 | 0 / 0 | EAX, ECX, EDX | 0 |
| 112ee440 | 1 | 0 | 0 / 0 | nothing | 0 |
| 103c0230 | 187 | 0 | 0 / 0 | EAX, ECX, EDX | 0 |
| 1026c890 | 3 | 0 | 0 / 0 | ECX | 0 |
| 1033fd90 | 10 | 0 | 0 / 0 | EAX | 0 |
| 10407790 | 27 | 1 | 0 / 0 | EAX | 0 |
| 1018ce70 | 9 | 0 | 0 / 0 | EAX | 0 |
| 1156a650 | 2 | 0 | 0 / 0 | nothing | 0 |

- **Flags.** None of the 3,921 direct call sites reads a flag the function leaves, and no pilot's address is held
  anywhere in the image. For these ten functions, then, the flags at a normal return are not observable: the
  contract would allow dropping them. One site is not covered: the caller's caller at 10407790's one tail jump
  was not followed.
- **Why exact flags stay anyway.** The prototype keeps exact flags at every exit. Storing six bytes at an exit costs
  little. What keeps flag computation alive is the hand-back points before memory instructions, and those are
  about faults, not returns. A fault's state is observable through guest SEH whatever any caller reads, so the
  contract scan cannot license dropping them.
- **ECX and EDX.** Some callers read them after the call, for example 23 sites of 100f28a0. So "the return
  registers" are not only EAX: a raised function keeps all eight registers, as the lifted one does.
- **x87 and MXCSR.** These stay as the lifted code leaves them. The raised function runs the same thunks in the
  same order, so nothing was dropped.

## 6. Effort

| | hand-written (M4) | raised (prototype) |
|---|---|---|
| per function, written by a person | 183 / 210 / 311 lines of core C, plus wrapper and harness changes (+1,446 / -122 lines in `155525b` for the third) | none |
| per function, machine time | a compile | lift and raise: 0.00 to 0.02 s; one hot-shard compile |
| one-off tooling | `verify_native.py` (548 lines), `test_native32.c` / `test_native64.c` (2,527 / 1,128 lines today), `check_native.py` | `raiser.py`, `raised_rt.h`, `harness.c`, `check_raised.py`, `contract.py`, `scan_image.py` (2,458 lines with `rz_pilot.h`); `test_raise.py` (195 lines, 17 tests) |
| functions so far | 3 in 2026-11-28 to 2026-12-01 (a fourth in progress in lane q-native2) | 10 pilots in one lane session; all passed with no hand-back |
| what it scales with | a person's reading of each function | the raiser's vocabulary: an instruction outside it is handed back, not mistranslated |

The time a person spent on each M4 function cannot be read from git, so it is not established here. Only the line
counts and dates are.

## 7. Risks

1. **The protocol is kept, and so is its cost.** In the battle window of `battle_profile_hot.tsv` the dispatch
   loop and `lift_leave`'s jump take 7.5% + 4.2% of all threads' processor time, and raising leaves both as they
   are. The lifted /O2 code itself is 45.0% and the runtime helpers 8.4%. Raising works on the 45% only. Calling
   a raised function from another raised function without the protocol is the next step, and it is not
   prototyped.
2. **No step count.** Raised functions do not count instructions, so live.exe's per-function step profile no longer
   covers them, and the safety budget cannot stop a raised function that loops. The `store` mutant of 1018ce70 did
   exactly that; the harness now has a 20 s watchdog. In live.exe, a raised function that hangs would hang the
   thread.
3. **Fault state.** `--flags exact` keeps it bit for bit for the faults the harness produces: an access to an
   unmapped page, under the harness's all-read/write mapping, which the check hands back to the lifted function.
   `--flags live` does not (section 3). In both variants a host-level FP trap is avoided only by running lifted
   while an exception is unmasked. The first build had no such guard and failed exactly there: 25 mismatches in
   1018ce70 under unmasked MXCSR, where `c->eip` and the registers were stale. The guard's first rule then missed
   the SSE conversions from memory (`cvttss2si r32, m32` and the like), which name no XMM register: 291
   functions of the image have one, and in 35 it is the only FP instruction, so they would have been
   raised with no guard. Only the 1018ce70 input maker varied the FP control state, so the harness could not see
   it in the other pilots. Both are fixed and checked (section 3).
4. **Faults the harness cannot produce: guest page protections.** The memory check (`raised_rt.h` `rz_ok`) sees
   only whether `c->pt` maps a page. `live.exe` applies the guest's page protections as host protections
   (`--page-protections`, on by default) and keeps those pages in `c->pt` (`live_main.c` `vm_set`, `vm_protect`):
   the image's headers and sections (`protect_image`), file views mapped for reading (`map_view`, behind the
   `MapViewOfFile` shims), and whatever the guest asks of `VirtualAlloc` and `VirtualProtect`, including
   `PAGE_GUARD` and committed `PAGE_NOACCESS` pages.
   - A raised access that such a protection forbids, such as a store to a read-only page or any access to a guard
     page, passes the check and faults on the host inside raised code.
   - `guest_page_fault` then raises the guest fault from `c->eip` and `c->r`, which hold the state at the entry or
     the last resume point, not at the faulting instruction (if the raised code is outside `lifted.dll`, the fault
     goes on to `lift_rt.c`'s handler, which ends the run as a harness failure). Either way the result differs
     from the lifted function's, `--flags exact` or not.
   - So the install path needs a protection-aware check first: for example a per-page protection bit beside
     `c->pt` (readable, writable, not a guard page) that `vm_set` and `vm_protect` keep and `rz_ok` tests, with a
     failed test handing back as an unmapped page does. Not prototyped; its cost is not measured.
   - The same shape had a second case, now fixed in the raiser: `live_sse.h`'s packed forms (`addps xmm, m128`,
     the other packed arithmetic and bitwise forms, `shufps`, `pshufd`) check the operand's alignment inside the
     helper and call `lift_fault_gp` from raised code. The raiser used to check alignment only where the lifted
     statement named an `_a16` form. It now takes the lifter's own rule (`ops/thunks.py`: a 16-byte operand is
     aligned unless the instruction is one of `UNALIGNED_OK`), so a misaligned operand hands back first.
     1,001 functions of the image have such a packed operand; none of the pilots does.
5. **Coverage of the check.** Randomised inputs miss rare paths, and recorded calls exist only for the M4 entries.
   A raiser bug that only a rare path exposes can pass the per-function check, which is why the replay check per
   batch (section 8) is part of the proposal, not an option.
6. **Same semantics, same bugs.** A raised function is checked against the lifted function, not against the
   original. A lifter bug is carried over, and caught only by the ledger (which covers lifted against original)
   and by the replay.
7. **Not prototyped:** installing raised functions in `live.exe` and admitting them. That needs changes to
   `verify_native.py`, `live_native.c` and `build_live.py`. Lane q-native2 has uncommitted changes in those files,
   so this lane did not touch them, and no raised function ran in `live.exe` (section 9).
8. **Compile time and code size at 77,000 functions** were not measured. Raised C has about 1.2 to 1.3 times the
   lifted C's lines, and the hot shards already take the longest to compile.
9. **Checks that can never fail**, such as `[ebp+8]` after `mov ebp, esp`, are still emitted. Removing them is a
   further optimisation and was not done.

## 8. Checking per subsystem

The brief reports that an outside audit suggested checking at the level of a subsystem rather than function by
function. The audit's text is not in the repository, so this section works only from that description.

- **What the replay already gives.** M4's part (d), the Pydna replay's 388 identical ticks, is already a check
  over everything the battle runs.
- **What raising makes possible.** Because raising is mechanical, a whole subsystem can be raised at once, for
  example every battle-module function of `work/module_map`. That gives two levels of checking:
  - **Per function, automatic:** `check_raised.py`, with no person per function. It runs randomised calls, plus
    recorded calls once a generic capture exists, and it costs seconds per function on a shared slot.
  - **Per subsystem batch:** one replay with the batch raised, which must give 388 of 388 identical ticks against
    the base build. That is one exclusive run per batch instead of one per function.
- **When a batch fails.** Bisect the batch by turning raised functions off. A per-entry switch like
  `--native-skip` is what that needs.
- **What it does not give.** Identical ticks show that the replay's paths behave the same. They say nothing about
  paths the replay does not reach; for those the per-function check is the evidence. That is why both levels are
  in the proposal.

## 9. Recommendation

1. **Make raising M5's bulk route.** It turns the 77,000-function problem into a tool problem: grow the raiser's
   vocabulary, and check mechanically. Keep hand-writing for the few functions where the profile shows the gap
   between raised and native speed pays. The M4 pilots show that gap: on their recorded calls the hand-written
   code runs 13.3 to 13.6 and 29.6 to 29.8 times the lifted speed, against 2.45 to 2.46 and 4.69 to 4.73 for
   exact raised code. Hand-write only after a function has been raised and measured.
2. **Keep `--flags exact`** unless the owner accepts stale flags at a fault. Its state at a fault is bit-exact for
   faults on unmapped pages; for faults from the guest's page protections it needs the protection-aware check of
   risk 4 first.
3. **Prove one subsystem end to end** before scaling:
   - an install path (the function table's row runs the raised function, with the lifted one as its fallback);
   - a memory check that sees the guest's page protections (risk 4);
   - an admission rule extended for raised functions;
   - a generic call capture for recorded inputs;
   - one battle batch checked by the replay.

   These are the `verify_native.py` and `live_native.c` changes that lane q-native2 currently has open.
4. **Then remove the protocol between raised functions** (risk 1). That is where the next large part of the
   processor time is.

## What the owner has to decide

1. Whether M5's bulk is raised code: machine-level C, faster but not readable, and not a step toward 64-bit data.
   Native hand-written C would stay the exception.
2. The fault-state rule: exact flags at a fault (`--flags exact`, measured above), or the contract-only variant.
   The measurement covers faults on unmapped pages only; with either rule, faults that come from the guest's page
   protections stay wrong until the check of risk 4 exists.
3. The admission rule for raised code: the per-function differential plus the replay per subsystem batch (section
   8), instead of M4's per-function four-part admission.
4. Whether raised functions may run without step counting. That gives up the per-function step profile and the
   budget's stop for them.
5. Which lane owns the install and admission changes in `verify_native.py`, `live_native.c` and `build_live.py`.

## Where the numbers come from

- Builds: `python scripts/lift/raise/check_raised.py --cases 20000 --flags exact|live` into
  `generated/lifted/raised/<flags>/`, against this checkout's `generated/lifted/live/lifted.dll` (built from
  `7b29024`). The results are in `generated/lifted/raised/results/functional_{exact,live}.json`, which is not
  committed.
- Mutations: `check_raised.py --mutate cond|flags|disp|store|nocheck|fpguard` (`results/mutate_*.json`), and
  `--mutate fpguard` on the five conversion functions (`results/mutate_fpguard_fpprobe.json`). The extra 10d65d20
  run was `raise_harness.exe ... random 10d65d20 100000 0x9e3779b9` with the conversion functions' build in
  `mutate_fpguard/` (since rebuilt for the pilots); the first run's extra
  1033fd90 run was `raise_harness.exe ... random 1033fd90 100000 0x9e3779b9` in `mutate_flags/`.
- The re-run after the review fixes: every functional and mutation run above, in one shared slot
  (`live_lock.py run`), 2026-12-02 05:14:39 to 05:34:28 (`results/chain2.log`), with
  `check_raised.py 10540bf0 1114c750 1103c960 10d65d20 10640090` for the conversion functions
  (`results/functional_fpprobe_exact.json`). The first run's results are in `results/stage1/`.
- Image scan: `python scripts/lift/raise/scan_image.py --json generated/lifted/raised/results/scan_image.json`
  (conversions from memory, packed operands that must be aligned).
- Contract: `python scripts/lift/raise/contract.py <ten entries>` (`results/contract.json`).
- Speed: `python scripts/lift/live_lock.py run --exclusive -- python -I scripts/lift/raise/check_raised.py
  --bench-only --bench 20000 --rounds 3 --json generated/lifted/raised/results/bench_1.json` (2026-12-02 02:44 to
  03:29; its rows are in `results/bench_1.log`). The repeat for the four functions whose rows overlapped a build was
  the same command with `--json .../bench_2.json 100f28a0 103c0230 1033fd90 1156a650` (03:56:37 to about 04:20;
  `results/bench_2.log`).
- Hand-written route: `git show --stat 2538c25 155525b e66b358`, `wc -l port/native/*`, and `progress.md` /
  `b03b7c2` for the replay numbers quoted.
