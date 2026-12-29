# Lifted tier: mechanically lifted functions, verified against the original bytes

The handwritten tier in `port/recovered_types/` models functions by hand with
named layouts. This tier is generated: every canonical function is translated
instruction by instruction into C, and the C is differential-tested against
the original machine code running on the host CPU. It pins behaviour with raw
offsets, not named types, and is always reported separately from handwritten
work.

`port/lifted_runtime/lift_model.h` is the authoritative contract for trial
inputs, stubs and the digest. This document describes everything around it.

## What a verified function means

For a function `F` and a seed, both sides start from the same register,
x87/SSE and memory state, run until control leaves `F` for good, and produce a
64-bit digest over every call `F` made (target, registers, stack words,
x87/SSE state), the terminal event, the final machine state and every memory
byte that changed. `F` is **verified** when

- every instruction in its body ranges was translated,
- at least 8 trials were comparable (see "Excluded trials"), and
- every comparable trial has the same terminal record and digest on both sides.

Callees are never executed. Each call is an event followed by a deterministic
stub, so every function is verified in isolation. Instruction coverage
(executed instruction addresses / instructions in the body, over matching
trials) is recorded per function; a verified function with low coverage is a
weaker claim and the ledger says so.

x87 and SIMD instructions are not re-expressed in C. The generated code
executes the same instruction on the host through a small thunk, so their
semantics are the CPU's on both sides. Integer, control-flow, stack, string and
memory semantics are plain C and are what the differential test checks.

## Layout

| Path | Role |
| --- | --- |
| `port/lifted_runtime/lift_model.h` | Shared model (both sides) |
| `port/lifted_runtime/lift_rt.h`, `lift_rt.c` | Lifted-side runtime: CPU context, guest memory, flags, events, thunk support |
| `port/lifted_runtime/lift_main.c` | Lifted runner: links one generated batch, runs jobs, prints results |
| `tests/lift_ref/ref_dbg.c` | Reference debugger (32-bit) |
| `tests/lift_ref/ref_child.c` | Inert 32-bit child the reference hijacks |
| `scripts/lift/` | Lifter (Python + capstone), job/metadata writer, batch verification, driver and ledger, self-tests |
| `scripts/test_lift_*.py` | Public Python tests (no image needed) |
| `generated/lifted/` | Generated C, binaries, per-batch results (git-ignored, regenerable) |
| `port/lifted/ledger_part*.tsv`, `manifest.json` | Committed result ledger |
| `port/lifted/trials_part*.tsv` | The extra trials behind the ledger's coverage, by function |
| `scripts/lift/live_verify.py`, `port/lifted/live_*.tsv`, `live_manifest.json` | The code the live build runs beyond the inventory ledger: extra functions, hot functions in their `/O2` form (see "Live build") |

Generated C is never committed: it is a mechanical transformation of the
original code and stays local, like `src_canonical_out/`.

Function inventory: `work/binary_contracts/function_contracts_part{1,2}.tsv`
(81,280 rows; `address`, `body_ranges` as `lo-hi` inclusive joined by `;`,
`sha256`, `callee_pop_bytes`, `return_type`). Image:
`Total War Rome II/empire.retail.dll`, mapped at `0x10000000` as the loader
would lay it out, with no relocation or import processing.

## Trial protocol (both sides)

Setup for `(function, seed)`:

- General registers from `lm_init_gpr`; `EIP` = entry; `EFLAGS` =
  `LM_EFLAGS_INIT`; x87/SSE state from `lm_init_fx`; the upper halves of
  `YMM0..7` from `lm_init_ymm_hi` for a function with `LM_F_YMM` and zero for
  every other (see "Model features").
- Memory: image pages hold image bytes; arena pages hold `lm_fill_page(seed)`;
  the TEB page at `fs_base` holds the page given in the environment file (zeros
  when `fs_base == 0`). Arena and image pages materialise on first access. `FS`
  addresses are `fs_base + offset`; every other segment has base 0.

Running:

1. Control stays inside the body ranges until an instruction transfers outside
   them, faults, or raises an exception. A `call`/`jmp`/`ret` whose target is
   inside the body is ordinary control flow (recursion runs for real).
2. **Leaving the body** at target `T`: let `w` be the dword at `[ESP]` (read
   only when model-valid). If `w` is the return address of a `call` instruction
   in the body (a *call site*), this is a **call event**: hash `lm_hash_call`
   (with `r[ESP]` as it is now, and the eight stack words above the return
   address) and, for a function with `LM_F_YMM`, `lm_hash_ymm_hi`, then apply
   the stub: `EAX/ECX/EDX` from `lm_stub_call_regs`,
   `ESP += 4 + pop_bytes(site)`, `lm_fx_push(lm_stub_call_st0)` when
   `fp_ret(site)`, `EIP = w`, stub counter `n += 1`. Otherwise the trial ends
   with `LM_T_LEAVE(T)`. The classification depends only on `(T, [ESP])`, so
   both sides classify identically without knowing which instruction left.
3. **Stubbed instructions** (`cpuid`, `rdtsc`, `rdtscp`, `xgetbv`): hash
   `lm_hash_insn`, write `lm_stub_insn_regs` (`cpuid`: all four; `rdtsc` and
   `xgetbv`: `EAX`, `EDX`; `rdtscp`: `EAX`, `EDX`, `ECX`), skip the
   instruction, `n += 1`. `int n` (other than `int3`), `syscall` and
   `sysenter` end the trial with `LM_T_EXC(LM_X_TRAP)`; they are never executed.
4. **Faults**: an access to a page that is not model-valid ends the trial with
   `LM_T_FAULT(eip, lm_access_fault address)`: the first byte of the access
   when its page is invalid, otherwise the start of the next page. The x87
   environment and state images are the exception (`lm_env_access_fault`): the
   CPU checks an image's last byte first, so an image that starts on a valid
   page and ends on an invalid one faults at the address of its last byte
   (measured for `fnstenv`, `fldenv`, `fnsave` and `frstor`). A
   general-protection fault (for
   example an aligned SSE access to an unaligned address) is
   `LM_T_FAULT(eip, 0xffffffff)`. Instructions are atomic: a faulting
   instruction changes nothing (a `rep` instruction keeps completed
   iterations). Divide errors, `int3` in the body, illegal and privileged
   instructions and unmasked FP exceptions end the trial with `LM_T_EXC`.
5. At the end: hash `lm_hash_terminal`, for a function with `LM_F_YMM`
   `lm_hash_ymm_hi`, then the memory record over all bytes that differ from
   their pristine value, ascending by address.

**Step mode** runs the same protocol with a step budget `B`. Every completed
instruction counts one step (each `rep` iteration is one step; a `rep` with
`ECX == 0` is one step; a stubbed instruction is one step; a faulting
instruction is none). After each step: handle leaving the body (rule 2), then
if `steps >= B` end with `LM_T_STEP(eip)`. The budget is only looked at after a
step, so `B = 0` behaves like `B = 1`. The host CPU counts the same way under
the trap flag (measured: `rep movsd` with `ECX = 3` is 3 steps, with `ECX = 0`
1 step, `rep stosb` with `ECX = 0x2800` is 0x2800 steps).

### Input overrides

A trial may carry a list of *input overrides* (`lm_override` in
`lift_model.h`). Each replaces one input the seed would otherwise decide, and
both sides apply the list identically. An override is an input, never a
result: it says what a register, a memory dword or a stub holds, and the trial
then runs and is compared like any other. A trial is `(function, seed,
override list)`; the empty list is the trial of the seed alone, and its result
line and digest are exactly what they were before overrides existed.

| Letter | Kind | `a` | `b` | `v` replaces |
| --- | --- | --- | --- | --- |
| `r` | `LM_OVR_REG` | register 0..7 (`EAX ECX EDX EBX ESP EBP ESI EDI`) | 0 | its initial value |
| `m` | `LM_OVR_MEM` | address | 0 | the pristine dword at `a` (little-endian) |
| `c` | `LM_OVR_CALL` | stub counter `n` of a call event | 0 `EAX`, 1 `ECX`, 2 `EDX`, 3..5 `ST(0)` parts | that part of the stub's result |
| `i` | `LM_OVR_INSN` | stub counter `n` of a stubbed instruction | 0 `EAX`, 1 `EBX`, 2 `ECX`, 3 `EDX` | that register of `lm_stub_insn_regs` |
| `x` | `LM_OVR_XMM` | dword 0..31 of `XMM0..7` (`XMMk` is dwords `4k..4k+3`) | 0 | that dword of the initial state |
| `s` | `LM_OVR_ST` | x87 register slot 0..7 (`ST(a)` at entry) | 0 low dword of the mantissa, 1 high dword, 2 sign and exponent | that part of the initial 80-bit value |
| `f` | `LM_OVR_FLAGS` | 0 | 0 | the initial `CF PF AF ZF SF DF OF` (`v & LM_EFLAGS_OVR`) |

Rules, all implemented by the `lm_ovr_*` functions of `lift_model.h`:

- Overrides apply in list order; where two name the same input, the later one
  wins. A list has at most `LM_OVR_MAX` (1024) entries.
- **Registers, flags, x87/SSE** replace values in the state `lm_init_gpr`,
  `LM_EFLAGS_INIT` and `lm_init_fx` produce. `r 4` moves the stack: the return
  address the trial starts with is then whatever memory holds at the new `ESP`.
  An `f` override changes the seven listed flags and nothing else. An `s`
  override also marks the register as in use in the tag word (`lm_init_fx`
  starts with an empty x87 stack); parts it does not name stay what
  `lm_init_fx` put in the slot. Sign and exponent are 16 bits.
- **Memory** overrides are part of a page's *pristine* contents. Whenever a
  page materialises, on either side and in whatever order, the bytes of every
  memory override that fall on it are written over the image bytes or the
  seed's fill. A dword that straddles two pages is applied to each page when
  that page materialises, so the result does not depend on which comes first.
  The address may lie anywhere in the arena (the stack included: `m 5ff00000`
  is the return address, `m 5ff00004` the first stack argument) or on an image
  page. Since the override is the pristine value, the memory record lists a
  byte only when the trial leaves it different from the overridden value, and
  the reference puts the image bytes back after the trial.
- **Call stubs**: for the call event whose stub counter is `a`, parts 0..2
  replace `EAX`, `ECX`, `EDX` of `lm_stub_call_regs`; parts 3..5 replace the low
  mantissa dword, the high mantissa dword and the sign and exponent of the
  value `lm_stub_call_st0` would push, and matter only at an `fp_ret` site.
  **Stubbed instructions**: parts replace registers of `lm_stub_insn_regs`
  before the instruction's kind decides which of them are written. The counter
  is the shared one (`n` of the `call` and `insn` trace lines); an override
  whose counter names an event of the other kind, or no event, has no effect
  on what runs.
- **Digest**: a trial with overrides starts its digest with `lm_hash_overrides`:
  a tag, the list as given (count, then kind, `a`, `b`, `v` of each), and
  `lm_hash_state` of the overridden initial registers, flags and x87/SSE state.
  Both sides hash the list they parsed and the state they are about to run, so
  a side that applied an override differently, or not at all, differs in the
  digest even when the function never looks at the input. Memory overrides are
  covered by the list.
- **Refused**: a memory override whose first or last byte is outside the arena
  and the image (the TEB page included), or on a page that holds bytes of the
  function's own body ranges, makes the trial `LM_S_HARNESS` on both sides
  without running it. The reference shows the body's pages through the exec
  view and serves the TEB through `FS` only, so neither side could give such
  an override the same meaning. A malformed override (unknown letter, `a` or
  `b` out of range) is a malformed job line.

### Per-function metadata

Computed once by the lifter and given to both sides:

- body ranges;
- call sites: return address -> `pop_bytes`, `fp_ret`. For a direct call to a
  contract row, `pop_bytes` = `callee_pop_bytes` and `fp_ret` = return type is
  `float`, `double` or `float10`. For every other call `pop_bytes` = 0 and
  `fp_ret` = the instruction at the return address is an x87 instruction that
  consumes `ST(0)` (anything starting with `f` except loads, constants and
  control-word instructions). These only shape what the code after the call
  sees; both sides read the same table, so the choice cannot cause a mismatch;
- stubbed instructions: address, length, kind (`LM_INSN_*`);
- data windows: ranges on the body's pages, outside the body, that the function
  addresses through an absolute memory-operand displacement (jump and lookup
  tables in `.text`), each extended to the next function start or 1024 bytes;
- model features (`LM_F_*`, `meta.features_of`): `LM_F_YMM` when an
  instruction of the body is VEX-encoded, `LM_F_X87_ENV` when the body has
  `fnstenv` or `fnsave`.

### Model features: YMM state and x87 environment images

Model version 2 adds two pieces of state that only a few functions can
observe. Each is switched on per function by a bit of the mask on the job's
`M` line. A function without the bit runs exactly as under version 1 and has
the same digests, so nothing changes for the rest of the inventory.

**`LM_F_YMM` (1): the body has a VEX-encoded instruction.** Only VEX-encoded
instructions read or change the upper halves of `YMM0..7`; a legacy SSE
instruction leaves them alone. So only such a function can observe them, and
only for such a function are they part of the trial:

- at the start of a trial they are `lm_init_ymm_hi(seed)`; for every other
  function they are zero and no translated instruction can tell;
- `lm_hash_ymm_hi` (128 bytes, register order) follows every call record and
  the terminal record;
- callee and instruction stubs leave them alone.

The inventory has 5 such functions with 22 VEX-encoded instructions, of eight
mnemonics: `vmovdqu`, `vpshufd`, `vpcmpeqb`, `vpcmpeqw`, `vpxor`, `vpmovmskb`
(128- and 256-bit forms), `vpermq` and `vzeroupper`. These are the translated
set; any other VEX-encoded instruction is untranslated. A VEX-128 form zeroes
the upper half of its destination and `vzeroupper` all of them, as the CPU
does.

**`LM_F_X87_ENV` (2): the body stores an x87 environment image** (`fnstenv`,
28 bytes, or `fnsave`, 108 bytes; layout at "x87 environment image" in
`lift_model.h`). Control, status and tag words and the registers are plain x87
state. The last-instruction fields are not, and for them the model is what the
reference CPU does (measured on the development machine, the same in fast and
step mode):

- FIP is the address (of the first prefix byte) of the last executed x87
  instruction that is not a control instruction. Control instructions are
  `fnstcw`, `fldcw`, `fnstsw`, `fnclex`, `fninit`, `fnstenv`, `fldenv`,
  `fnsave`, `frstor`, `wait` and the no-ops `feni`, `fdisi`, `fsetpm`; MMX
  instructions and `emms` do not count either. `fnop`, `ffree`, `fincstp`,
  `fxam`, `fcomi` and the like do;
- FOP and FDP change only when such an instruction leaves an unmasked
  exception pending: FOP becomes the low three bits of its first opcode byte
  followed by its ModRM byte (`d8 76 10` gives `076`, `de f9` gives `6f9`),
  FDP the offset of its memory operand without the segment base
  (`fs:[0x700]` gives `700`); a register form leaves FDP alone;
- the selectors FCS and FDS are stored as zero and the upper words of the
  FCW, FSW, FTW and FDS dwords as `ffff`;
- all three fields are zero at the start of a trial (the image there is
  `7f02ffff 0000ffff ffffffff 00000000 00000000 00000000 0000ffff`); `fninit`
  and `fnsave` zero them, `fldenv` and `frstor` load them from the image (FOP
  from its low 11 bits), callee stubs leave them alone.

A function can only observe these fields by storing an image, which the
memory record then covers; that is why they are tracked for functions with
this bit only and are not in `lm_hash_fx`. `fldenv` and `frstor` are
translated in every function. The masking that `fnstenv` and `fnsave` do, the
reinitialisation after `fnsave` and the re-evaluation of the summary bits
after `fldenv` and `frstor` are the CPU's own on both sides. The forms with an
operand-size prefix (14- and 94-byte images) are not translated; neither are
`fxsave`, `fxrstor` and the `xsave` family.

Processors differ in these fields: older ones update FDP with every memory
operand and store the selectors. CPUID does not settle it (on the development
machine `CPUID.(EAX=7,ECX=0):EBX` is `239c27a9`: bit 13, "FCS and FDS
deprecated", is set and bit 6, "FDP updated only on exceptions", is clear,
while FDP is in fact only updated on exceptions on both core classes), so the
reference decides by experiment (see "Reference side").

The inventory has 4 functions with these instructions (`fnstenv`/`fldenv` in
three, `fnsave`/`frstor` in one). 7,218 functions contain an x87 instruction
at all; they are unaffected.

Seeded trials hardly reach the new instructions in the image: the AVX2 paths
of the five functions sit behind CPU-feature variables in the image's data,
which hold their file value in every trial, and the `fnsave` path needs
special operands (measured with 16 seeds: none of the 22 VEX-encoded
instructions and neither `fnsave` nor `frstor` is reached; the three
`fnstenv`/`fldenv` pairs are). Their semantics are pinned by the hand-encoded
cases of `selftest_e2e.py` instead, which put every translated form through
both sides, and `selftest_lift.py` checks that every thunk the lifter makes
for a VEX-encoded or environment instruction of the image (16 thunks) is one
of those the cases run. A one-off check outside the tools, with the two
variables (`[0x1212564c]` = 5, bit 5 of `[0x119ebd90]`) set in a scratch copy
of the image, reached all 22 VEX-encoded instructions and matched in 597 of
597 comparable trials of the five functions (64 seeds, fast and step mode).

### Job, result and environment files

Plain text, one record per line, hex without `0x` unless noted.

Job file:

```
F <entry> <n_ranges> <n_calls> <n_stubs> <n_windows>
M <features>                     LM_F_* mask; only written when it is not 0
R <lo> <hi_exclusive>
C <return_addr> <pop_bytes_dec> <fp_ret 0|1>
I <addr> <len_dec> <kind_dec>
W <lo> <hi_exclusive>
T <seed> <mode 0=fast 1=step> <budget_dec>
P <kind letter> <a> <b> <v>
E
```

`F` opens a function, `E` closes it, `T` lines are its trials. The `M` line
follows the `F` line directly; a mask with an unknown bit is an error on both
sides. `P` lines are the input overrides of the `T` line above them, in list
order (see "Input overrides"); a `P` line before the first `T` line of a
function is an error.

Result line, same on both sides:

```
<entry> <seed> <mode> <status_dec> <tkind_dec> <a> <b> <digest 16 hex> <steps_dec> [<override id 16 hex>]
```

Hex fields are lowercase without padding; the digest always has 16 digits.
`steps` is 0 in fast mode. A line whose status is not `LM_S_OK` carries no
terminal record (the reference prints zeros), so lines are compared only when
both statuses are `LM_S_OK`. One line is written per `T` line, in job order.
The tenth field is present exactly when the trial has overrides: `lm_ovr_id`,
the FNV-1a 64 of the list (count, then kind, `a`, `b`, `v` of each as dwords).
`(entry, seed, mode, override id)` names a trial; `meta.override_id` computes
the same number in Python.

The runner's coverage file (`--cov`) has one line per trial it ran, in job
order, and one per function:

```
T <entry> <seed> <mode> <insns_dec> <n_covered_dec> <bitmap hex> <events_dec> <pages_dec> [<override id 16 hex>]
F <entry> <n_insn_dec> <n_covered_dec> <bitmap hex>
```

Bit `k` of the bitmap (byte `k / 8`, bit `k % 8`) is the function's `k`-th
instruction in ascending address order; a function without instructions has
the bitmap `-`. `insns` is the number of instructions the trial completed,
`events` its call events and stubbed instructions, `pages` the guest pages it
materialised. `F` is the union over the function's trials in this file.

Both tools accept `--trace <entry> <seed>`. They then run only the trials of
that function and seed, with and without overrides (their result lines are
still written; an entry of 0 selects every trial of the job file) and print,
on standard output, every event, the terminal state and each differing memory
byte, so a mismatch can be diffed:

```
trial <entry %08x> <seed %08x> <mode> [<override id 16 hex>]
page <addr %08x>                               lazy page materialised (not compared, see below)
call <n> target=%08x site=%08x eax=%08x ecx= edx= ebx= esp= ebp= esi= edi= df=<0|1> fx=<16 hex> stack=<w0>,...,<w7>
insn <n> kind=<dec> addr=%08x
step <steps so far> <eip %08x> eax=... df=     state before each step (step mode)
term kind=<dec> a=%08x b=%08x eax=... df=
fx fcw=%04x fsw=%04x ftw=%02x mxcsr=%08x
st<0..7> <20 hex>                              FXSAVE register slots, in image order
xmm<0..7> <32 hex>
ymmh<0..7> <32 hex>                            upper halves (function with LM_F_YMM only)
mem <addr %08x> <byte %02x>                    one per differing byte, ascending
end status=<dec> digest=<16 hex> steps=<dec>
```

`n` is the stub counter before the event, `site` the return address, `esp` on
a `call` line the value hashed by `lm_hash_call`, and `fx=` the FNV-1a 64 of
`lm_hash_fx` over the x87/SSE state alone. A `call` line of a function with
`LM_F_YMM` ends with ` ymmh=<16 hex>`, the FNV-1a 64 of the 128 bytes of the
upper halves. Registers on the `term` line are the
ones hashed by `lm_hash_terminal`. For a trial without `LM_S_OK` the lines
between `trial` and `end` are whatever happened before it was given up. Both
sides print `page` lines, but when a page materialises is a detail of each
side (the reference touches a page when the CPU faults on it, the runner when
it checks an access), so a comparison leaves them out; every other line is the
same text on both sides.

Environment file, written by the reference when its run ends and read by the
lifted runner (`--env`):

```
fs_base <hex>
image_size <hex>                 image file size rounded up to a page
teb <8192 hex digits>            the TEB page
foreign <lo> <hi_exclusive>      one line per range, ascending
```

`fs_base` is `7efdd000`. The TEB page is zero except for the dwords 32-bit
code reads through `FS`: `+0` `ffffffff` (empty handler chain), `+4`
`60000000` and `+8` `5fe00000` (stack bounds), `+18` `7efdd000` (self),
`+20`/`+24` `1000`/`1004` (ids), `+2c` `5fd00000` (thread-local storage array)
and `+30` `5fc00000` (PEB), the last two in the arena, so what they point at
is seed-shaped like any other arena memory. These three records are the same
in every run.

The reference refuses a child that keeps accessible memory of its own outside
two zones, `10000-1000000` and `7e000000-80000000`. The foreign ranges are

- every range of the low zone in which a child of this run had accessible
  memory (system views, its TEB and PEB, the read-only top of the 64-bit
  stack), merged over all children the run started, and
- the whole high zone. The TEB page lies in it on purpose, so an `FS`-relative
  access that misses the page is foreign rather than a fault (the reference
  child has unrelated memory next to its real TEB).

A model-valid page is never foreign. An address of the low zone that is not
listed has nothing accessible behind it in any child of the run, so it faults
there exactly as the model says and the trial is compared. Which low ranges
are listed depends on where the system placed things in the child, so a trial
that faults in the low zone can be comparable in one run and excluded in
another; its result never differs.

### Excluded trials

- `LM_S_TIMEOUT`: the reference ran past its wall-clock limit (fast mode).
- `LM_S_FOREIGN`: on the lifted side a faulting address lies in a foreign range,
  where the reference child has real memory instead of a fault.
- `LM_S_BUDGET`: the lifted side's safety limits (50,000,000 instructions in
  fast mode, 8,192 materialised pages, 250,000 call and stub events).
- `LM_S_UNSUPPORTED`: the lifted side reached an instruction that was not
  translated, control entered the middle of an instruction, or the trial
  changed bytes of the function's own body. The original then runs the new
  bytes, which the translation of the old ones cannot follow; the lifted side
  checks for it when the trial ends.
- `LM_S_HARNESS`. On the reference side it covers a child that died or could
  not be trusted any more (it is replaced and the run goes on), a function
  whose description cannot be used (no body range, a range or window outside
  the image, a stubbed instruction outside the body), and an access to the TEB
  page by flat address: the reference serves the TEB only through `FS`. On
  both sides it is also the status of a trial with a refused memory override
  (see "Input overrides"). No trial behind the ledger has overrides yet, so
  this affects 0 of its trials; the end-to-end self-test has 10 such trials
  (5 addresses, each in fast and in step mode).

A function with fewer than 8 comparable fast trials is retried in step mode,
and with more seeds when that is not enough (see "Driver and ledger").
A fast trial that does not match is re-run in step mode too, because the
reference's fast mode has known differences from the model (see "Reference
side"). When the step trial of the same seed ends at a terminal other than
`LM_T_STEP` and matches, the fast difference was the reference's and the trial
counts as matched; otherwise the mismatch stands.

## Reference side

`ref_dbg.exe` (32-bit) starts `ref_child.exe` under `DEBUG_ONLY_THIS_PROCESS`,
takes the thread at the loader breakpoint and never lets the child run its own
code again. It then:

- reserves the image range and the arena in the child, writes the image, and
  keeps image pages `PAGE_NOACCESS` and arena pages uncommitted so the first
  touch of a page is a debug event (commit, fill, record, continue). The child
  is linked without a CRT at a fixed low base (`0x00400000`, `/NXCOMPAT`,
  `/DYNAMICBASE:NO`); a child that has anything in either range is discarded
  and another one started;
- **takes all access away from every other region of the child** (its image,
  the system DLLs, stacks and heaps become `PAGE_NOACCESS`). The committed top
  of the 64-bit stack stays read-only because the system reads it when it gets
  or sets a WOW64 thread context. What the system does not allow to be
  re-protected (shared read-only views, the PEB/TEB block, shared user data)
  must be non-executable and lie inside the two zones. It then walks the
  whole address space with `VirtualQueryEx`, again every time an exec view is
  installed, and requires that nothing outside the current exec view is
  executable, and it checks that jumping to a non-executable page raises an
  execute fault (DEP active). It refuses to run trials otherwise. Guest code
  can therefore only ever execute bytes of the function under test. The same
  walk records what is still accessible in the low zone; those ranges go into
  the environment file as foreign;
- checks once per child that an x87/SSE state from `lm_init_fx` survives a
  resume unchanged (the hashed FXSAVE fields round-trip bit for bit through
  `CONTEXT_EXTENDED_REGISTERS`);
- reads and writes the upper halves of `YMM0..7` through the extended-state
  part of the thread context (`CONTEXT_XSTATE` with the AVX feature, in a
  context of its own that carries nothing else), which works for a 32-bit
  debugger and a 32-bit child, and checks once per child that a pattern
  written there survives a resume bit for bit, that writing it leaves the
  FXSAVE image alone, that writing the FXSAVE image leaves it alone, and that
  the child ends the probe with all upper halves zero. Before a trial of a
  function with `LM_F_YMM` it writes `lm_init_ymm_hi`; before any other trial
  it writes zeros when a function with `LM_F_YMM` has run in this child since
  they were last zero (nothing else changes them). It reads them at every
  call event and terminal of a function with `LM_F_YMM`. Measured cost: 37
  microseconds per write and 23 per read. A function with `LM_F_YMM` on a
  machine without AVX2, or whose system does not keep YMM state, ends the run
  with an error;
- before the first trial of a function with `LM_F_X87_ENV`, stores two x87
  environment images in its own process, one after an instruction that raised
  nothing and one after an instruction that left an unmasked exception
  pending, and ends the run with an error unless both follow the rules of
  "Model features";
- writes the model TEB page over the child's real TEB page, which is where
  `FS`-relative accesses land. The real page is at a different address in
  every child; the address `fs_base` itself is only reserved, and a trial that
  touches it by flat address ends as `LM_S_HARNESS`. Memory differences on the
  page are reported at `fs_base` addresses;
- for each function installs the *exec view* on the body's pages: original
  bytes inside body ranges and data windows, `0xCC` everywhere else and on the
  first byte of each stubbed instruction (step mode: original bytes on the whole
  page, stubbed instructions still `0xCC`); pages are `PAGE_EXECUTE_READWRITE`;
- drives each trial through debug events only and never passes an exception on
  to the child: execute faults and filler breakpoints are "left the body" (in
  step mode `EIP` is checked after every step instead), read/write faults are
  lazy pages or `LM_T_FAULT`, other exceptions map through `lm_exc_class`.
  `a` is the exception address for breakpoints and `EIP` otherwise. An execute
  fault at an address other than `EIP` (an instruction that runs off the end
  of the body's pages) is `LM_T_FAULT(eip, address)`. When a stub hands
  control to an address outside the body (a call whose return address is a
  jump table), rule 2 is applied again before the thread is resumed;
- in fast mode gives up a trial `--timeout-ms` (default 50) after it started:
  the thread is suspended and sent to an unmapped address, where it also waits
  between trials. Step mode has no wall-clock limit, only the budget;
- sets and reads x87/SSE state through `CONTEXT_EXTENDED_REGISTERS` (FXSAVE
  image), and restores touched pages, the TEB page and the exec view between
  trials;
- reports `LM_S_HARNESS` for a trial during which the child died or stopped
  answering, starts a new child and goes on. A new child is equivalent to the
  old one except for what it keeps in the low zone, which is added to the
  foreign ranges, so results do not depend on when that happens.

Trap flag: in step mode the flags image stored by `pushf`/`pushfd` is
corrected so the harness's trap flag never reaches guest memory; in fast mode
a single-step trap caused by the guest setting the flag itself is absorbed and
the flag cleared.

Known differences from the model, all of which show up as a mismatch or an
excluded trial rather than silently:

- fast mode: a read of a byte on a body page that is outside the body ranges
  and data windows sees `0xCC`, not the image byte, and a write of `0xCC` to
  such a byte is not reported as a difference. Step mode has neither
  restriction, so the driver re-runs a fast trial that does not match in step
  mode (see "Excluded trials");
- fast mode: a jump or return from inside the body into a data window executes
  the window's bytes instead of ending with `LM_T_LEAVE` (a stub's return into
  a window is handled, see above);
- a trial that overwrites instructions of the function itself runs the new
  bytes. The lifted side cannot and reports `LM_S_UNSUPPORTED`;
- an `FS`-relative access outside the TEB page reaches whatever the child has
  next to its real TEB (foreign on the lifted side when it is within the high
  zone of `fs_base`); a write there is not undone;
- `popfd` that sets `AC` makes later unaligned accesses raise an alignment
  exception (`LM_X_OTHER`).

The reference CPU is the host CPU. Undefined-flag behaviour and the results of
approximate instructions are therefore the host's; `manifest.json` records the
CPU brand string. On a hybrid CPU the core classes are not identical: on the
development machine (Raptor Lake) an access that wraps past `0xffffffff` is
reported at its first byte on a performance core, as the model has it, and at
address 0 or as a general-protection fault on an efficiency core. `ref_dbg`
therefore restricts itself and the child to the most capable core class among
the processors it may use; the lifted runner has to run on the same class.

`ref_dbg` instances are independent, so several can run at once. Build with
`python scripts/lift/build_ref.py` (output in `generated/lifted/ref/`); test
with `python scripts/lift/selftest_ref.py` (hand-encoded snippets checked
against an independent Python port of the model, then a few thousand functions
of the game image when it is present). Two reference runs of the same job
agree on every line except where a wall-clock timeout or a child's own memory
in the low zone is involved; the self-test checks exactly that.

## Lifted side

Each function becomes `void lifted_<entry>(lift_ctx *c)`: a dispatch `switch`
on the guest instruction address with one label per instruction, so direct
jumps are `goto` and indirect transfers re-enter the dispatch. Requirements:

- set `c->eip` before each instruction (fault reporting, coverage, steps);
- probe every memory access of an instruction before changing any state, so a
  fault leaves the pre-instruction state;
- compute documented flags exactly; where the manual says undefined, follow
  the host CPU (the differential test decides);
- x87 instructions run through generated leaf thunks (`<bytes with the memory
  operand rewritten to [rcx]>; ret`) against the live host x87 state, which is
  the guest x87 state for the duration of a trial;
- SIMD instructions run through generated thunks that load guest `XMM0..7`
  from the context, execute the original instruction with its memory operand
  rewritten to `[r8]` and any general register loaded into the same-numbered
  host register, then store the registers (and returned flags or general
  register) back. Thunks are leaf code in an executable section and keep `rsp`
  unchanged; host faults inside a thunk are caught and reported as the guest
  fault at `c->eip`;
- VEX-encoded instructions run through thunks of the same kind that first
  join guest `YMM0..7` from the context's `XMM` and upper-half arrays and
  split them again afterwards, and execute `vzeroupper` before the host's own
  SSE code runs again. The instruction is re-encoded with a three-byte VEX
  prefix and its memory operand at `[r8]`. Only the encoding 32-bit code
  normally has is taken: the prefix bits that would name a register above 7 on
  the host (which a 32-bit CPU ignores) must be clear, and there is no
  operand-size, repeat or lock prefix in front. The runner ends with an error
  before the first trial when a batch has such a thunk, or a function
  `LM_F_YMM`, and the host lacks AVX2 or a system that keeps YMM state;
- `fnstenv`, `fnsave`, `fldenv` and `frstor` run as x87 leaf thunks. In a
  function with `LM_F_X87_ENV` the generated code reports every x87
  instruction that is not a control instruction to the runtime
  (`lift_x87_track`), which keeps the guest's FIP, FOP and FDP: the host's own
  are host addresses. It writes them over the host's in a stored image and
  takes them from a loaded one. Whether an instruction left an unmasked
  exception pending is read from the status word afterwards: every instruction
  that counts raises a pending exception instead of executing, so a summary
  bit that is set after one was set by it;
- guest pages are host allocations aligned to 4096 so alignment-sensitive
  instructions fault exactly when they would natively;
- when a trial ends, check whether a changed byte lies in the function's own
  body; such a trial is `LM_S_UNSUPPORTED`.

The runtime builds without `/guard:cf` (thunks are called through data
pointers) and is not part of the handwritten test graph. Test with
`python scripts/lift/selftest_lift.py`. Its stages: `flags` runs every integer
flag helper against the real instruction on the host CPU; `vectors` lifts and
runs 6,000 random register-only instructions, and every SETcc, CMOVcc and Jcc
under every combination of the flags it can read (1,536 more), against the
same bytes executed on the host; `synthetic` runs hand-encoded snippets against
expected terminals, registers, memory, events, coverage and step counts;
`real` lifts the whole inventory and builds and runs a sample of it when the
game image is present.

## Driver and ledger

`python scripts/lift/driver.py run` selects functions (`--all`, `--index`,
`--addr`, `--list`, `--entries`, `--smallest`, `--stride`; the union of what
is given), splits them into batches of 400 (`--batch-size`) and verifies the
batches in a pool of 24 worker processes (`--workers`). One batch
(`scripts/lift/batch_verify.py`):

1. lifts its functions, writes the job file with 16 fast trials per function
   (`meta.seed_for(address, 0..15)`, `--seeds`) and builds the runner;
2. runs `ref_dbg` on the job file, then the runner, with the reference's
   environment file, on the trials the reference finished with `LM_S_OK` (the
   others are excluded whatever the lifted side would report);
3. compares the result lines: a trial is *comparable* when both statuses are
   `LM_S_OK` and *matched* when terminal kind, `a`, `b`, digest and steps are
   all equal;
4. re-runs in step mode every seed of a function with fewer than 8 comparable
   fast trials (budget 4000, `--step-budget`) and every fast trial that did
   not match (budget 100000, `--confirm-budget`);
5. finds and confirms extra trials for the verified functions that are not
   reached in full (see "Extra trials");
6. writes `result.json` with one row per function, including the result lines
   of every mismatching trial.

Functions that come out of this with fewer than 8 comparable trials go through
a second round: the same steps with 64 seeds (`--retry-seeds`;
`meta.seed_for(address, 0..63)`, so the first 16 are the trials already run).
Nothing else changes: the function is verified when at least 8 of those trials
are comparable and every comparable one matches. The round exists for
functions most of whose trials are excluded, for example because they fault at
an address where the reference child has memory of its own.

A batch lives in `generated/lifted/batches/<key>/`. The key hashes the sources
of both sides, the lifter and `batch_verify.py`, the columns of the contract
tables this tier reads (`address`, `body_ranges`, `sha256`, `callee_pop_bytes`,
`return_type`; the others change with every handwritten layer), the mapped
image, the trial parameters and the batch's function list; a finished
batch is skipped until one of them changes. `driver.py clean` removes the
directories of other tool versions. Where two results cover a function, the
second round's replaces the first round's and a newer one an older one, except
that a mismatch is never replaced.

Function status:

- `unsupported`: an instruction of the body was not translated (`note` names
  the mnemonics). Trials still run and are counted;
- `mismatch`: a comparable trial, first or extra, differs and its step-mode
  re-run did not clear it;
- `verified`: at least 8 comparable trials and all of them match. `mode` is
  `fast` when the fast trials carry the claim and `step` when the step-mode
  retry does; a step trial that ends at its budget verifies only the steps it
  ran;
- `uncomparable`: fewer than 8 comparable trials in both modes, in the second
  round too (`note` gives the exclusion counts);
- `untested`: no batch result for the current tools.

`driver.py ledger` merges the batch results of the current tools into
`port/lifted/ledger_part1.tsv` and `ledger_part2.tsv` (every inventory row,
ascending by address, split where the contract tables are split):

```
address  bytes_sha256  lift_sha256  status  mode  trials  matched  insn_total  insn_covered  extra  insn_static  insn_covered_static  note
```

`bytes_sha256` is the contract row's hash and `lift_sha256` hashes the
generated C of the function. `trials` and `matched` count the comparable and
the matching first trials of `mode`; `insn_covered` counts the instructions
reached by matching trials, first and extra; `extra` is the number of extra
trials listed for the function (see "Extra trials"); `insn_static` and
`insn_covered_static` are the same counts over the instructions a static path
from the entry leads to (see "Static reachability"). `note` starts with `64 seeds` for a row of the second
round; an empty field is written as `-`. `port/lifted/manifest.json` records
the counts per status, the coverage histogram of verified functions, the
instruction totals (all instructions, those reached by matching trials of
verified functions, and the number of verified functions reached in full), the
model version, the trial parameters with
the number of functions per seed count, the reference CPU's brand string, the
Python, capstone and MSVC versions and the hash of every tool source.

Results are not bit-reproducible between runs: which fast trials the reference
times out depends on machine load, and which low-zone faults are comparable
depends on the reference child (see the environment file). Both only move
trials between comparable and excluded, so `trials`, `matched`,
`insn_covered` and, for a function near the limit of 8, the seed count can
differ from run to run; a trial that is comparable in two runs has the same
result in both.

`driver.py report` prints the same counts with throughput, exclusion totals
and the untranslated mnemonics ranked by the functions they block.
`driver.py mismatches` rebuilds the mismatching functions, traces the first
mismatching trial of each on both sides (in step mode, and in fast mode when
that is where it differed) and groups the functions by the instruction that
ran last before the traces part and the first field that differs.

`python scripts/lift/selftest_e2e.py` is the end-to-end test that needs no game
image: hand-encoded snippets for every kind of event, terminal and memory
record, every translated VEX-encoded form and the x87 environment instructions
(with operands that straddle a page and operands that fault) go through both
sides, and result lines and traces must be equal. Its
`overrides` suite has a snippet for every kind of input override and checks,
on the reference's trace, that the override produced what it must: a register
override that turns a faulting trial into a returning one, a memory override
that does the same, a dword across two pages that materialise in the opposite
order, overlapping dwords, an image page (and that the next trial sees the
image again), the stack, the three registers and the `ST(0)` parts of a call
stub, the registers of stubbed instructions, initial `XMM` and x87 values,
the flags, and the five kinds of refused memory override.
Its `search` stage runs the directed search on snippets no seed reaches in
full: it has to find overrides that reach every instruction, find the same
ones when it runs again, and the reference has to confirm every trial found.
Its last stage, `canary`, is the positive control of the comparison itself. It
runs `batch_verify.verify_batch`, without extra trials and directed search, on
a small synthetic image, and again with
the reference on a copy of that image in which five functions differ by one
byte from the bytes that were lifted. The first run must verify them. The
second must report exactly those five as mismatches: one through a register of
the terminal record, one through a register at a call event, one through a
byte of changed memory, one through the fault address, and one whose step-mode
re-run stops at its budget before the difference and so must clear nothing. A
function whose trials the lifted side gives up must be `uncomparable` in both
runs. Two more functions differ in something the record does not hold (a
status flag at a call, and memory that only a callee could read); they come
out `verified`, which pins the two model gaps described under "What the
differential test does not see".
`scripts/test_lift_driver.py` covers the comparison and status rules, the
choice of extra trials and the text forms of trials and overrides.

### Extra trials

The first 16 seeds reach under half of the instructions. After a batch's
functions have their status, every **verified** function that its matching
trials do not reach in full gets extra trials (`batch_verify.py`,
`explore`, `choose_trials`, `extra_stage`):

1. **Explore, lifted side only.** The seeds `seed_for(address, 16..16+4095)`
   (`--explore-seeds`, 4096) and the first seeds on which the reference ran
   out of time are run by the runner alone, in step mode with a budget of
   20000 steps (`--explore-budget`), which costs no reference time (measured
   on 60 functions with 1024 seeds each: of 61,440 trials 1,475 run into this
   budget; ten times the budget makes 3 more trials usable and takes 2.9 times
   as long). A trial
   is a candidate when it ends at a real terminal, not at the budget, and its
   call events, stubbed instructions and materialised pages together are at
   most 4000 (`EXTRA_COST_MAX`: each is a debugger round trip on the
   reference). For every distinct coverage bitmap the cheapest candidate is
   kept, then the one with the lowest seed index.
2. **Choose.** Greedy set cover: repeatedly the candidate that adds the most
   instructions to what is reached so far; among equals the cheapest, then the
   lowest seed index; at most 64 trials per function over all rounds
   (`--extra-max`).
3. **Confirm on the reference.** Exactly the chosen trials are run like first
   trials: `ref_dbg` in fast mode with a wall-clock limit of 2000 ms
   (`--extra-timeout-ms`), then the runner on the ones the reference finished,
   many trials per process. A chosen trial that does not match is re-run in
   step mode (budget 100000) and judged by the rule for first trials: it counts
   as matched when the stepped trial reaches a real terminal and matches;
   otherwise **the function is a mismatch**, whatever its first trials said.
   Nothing the exploration saw is used as a result: coverage comes from the
   runner's run of the confirmed trial.
4. Steps 2 and 3 repeat up to 3 times (`EXTRA_ROUNDS`) with the candidates not
   yet tried, which makes up for trials the reference excluded.

Only an extra trial that matched counts, and one is *used* when it adds an
instruction to what the trials before it reached. Extra trials never make a
function verified: the status rules above look at the first trials only. The
second round (64 seeds) explores the seeds after its own.

The exploration is deterministic; which chosen trials the reference times out
is not. The trials behind a ledger are therefore written down
(`port/lifted/trials_part1.tsv`, `trials_part2.tsv`, split like the ledger):

```
address  trials
```

one line per function with extra trials, ascending by address; `trials` is a
space-separated list in the order the trials were run. A trial reads
`<seed index>` or `<seed index>/<override>,<override>,...` with an override
written `<letter><a>[.<b>]=<v>` (hex, `.b` left out when 0), for example
`17/r6=30000400,m5ff00004=0,c1.2=5`. For a verified function the list is its
used extra trials; for a function an extra trial made a mismatch it also has
the mismatching ones. `driver.py run --replay` explores nothing and runs
exactly the listed trials after the first trials of each function, so the
coverage the ledger states can be checked from committed files; a replayed
batch has its own key, which includes the listed trials.
`driver.py trial <entry> <trial>...` runs named trials of one function on both
sides (`--lifted-only` for the runner alone, `--step <budget>` for step mode)
and prints result, coverage bitmap and cost of each.

The ledger's `extra` column is the number of trials listed for the function;
`trials` and `matched` keep counting the first trials only. The manifest has
`extra_trials` (functions, trials, and row count and hash of each trials
file), `instructions_covered_by_first_trials` and the parameters above.

Measured on the whole inventory with the tools of `dc5a782`, before the
directed search and the YMM / x87-environment model (16 workers, 1850 s wall, of which the
exploration is 21,150 of 29,217 process-seconds): 154,850,857 lifted-only
trials explored for the 37,800 verified functions their first trials do not
reach in full; 64,784 trials chosen and run on the
reference, 64,778 matched, 6 excluded (4 `ref_harness`, 2 `lift_foreign`),
none mismatched, none timed out, 1 matched only in step mode. The 64,778
matching ones are used by 29,689 functions (14,622 of them use one, 45 use
20 or more, 1 reached the limit of 64) and complete 13,064. Instructions reached by matching
trials of verified functions went from 2,964,656 (45.1%, first trials alone)
to 4,497,259 of 6,570,415 (68.4%), and the verified functions reached in full
from 43,471 to 56,535. A replay of 6,000 functions (`run --stride 6000
--replay`) gave every one of them the status and `insn_covered` of the
ledger; one function used one extra trial fewer, because a first trial the
reference had timed out in the ledger's run finished in the replay.

### Directed search

Seeds reach what random inputs reach. What is left behind a branch is most
often decided by a value no seed changes (a global, a field read through a
loaded pointer, a stack local, a call stub's result). For every verified
function that its first and extra trials still do not reach in full, and none
of whose extra trials mismatched, `batch_verify.directed_search` looks for
input overrides that go further (`scripts/lift/search.py`):

1. **Records.** The trials found so far (first the 16 seeds and the used
   extra trials) run again on the lifted side with exploration records
   (`runner --explore`; `lift_rt.h`, "exploration records"). A trial runs the
   same with and without them; the record lists the input cells it consumed
   (memory read before it was written, with the value read, and every stub
   result), for every conditional instruction and table jump how often it went
   each way and the operands of the instruction that last set the flags, and
   the registers when the trial ended.
2. **Plan.** `search.Planner` proposes trials that differ from a recorded one
   by one more override: a fresh arena pointer for the cell behind a faulting
   address (fault repair), a value that makes a one-sided comparison go the
   other way (branch flip), each case not reached of a table jump (switch), the
   other way at once for a branch a budget-bound trial took many times (loop),
   a divisor that divides (divide error). Which cell is behind a register is
   found by following the register back over straight-line code to the load,
   the call or the function entry that gave it its value; a cell of equal
   value is the fallback. Planning is deterministic: the same records give the
   same proposals in the same order.
3. **Run, lifted side only.** Up to 256 proposals per function and round
   (`SEARCH_ROUND_TRIALS`), at most 4096 per function over all rounds
   (`--search-trials`), in step mode with the exploration budget. A proposal
   that reaches an instruction nothing reached before is a gain; the best 8
   gains of a round (`SEARCH_WINNERS`, greedy cover as for extra trials) are
   the next round's parents. A proposal the reference could not be asked to
   confirm (not a real terminal, or over `EXTRA_COST_MAX`) can still be
   searched on from: the best 2 of those join the parents. At most 32 rounds
   (`--search-rounds`; 0 turns the search off).
4. **Confirm on the reference.** The gains go through the extra-trial stage
   (`extra_stage`, kind `directed`), at most 64 per function (`--search-max`),
   under the same rules: only a matching trial counts, and one that still
   differs after its step-mode re-run makes the function a mismatch.

The used directed trials are listed in the trials files after the function's
further seeds: they are the tokens with overrides, and `run --replay` runs the
two groups in that order. The manifest's `extra_trials` also counts the trials
with overrides and the functions that have one, and
`instructions_covered_without_directed_search` is the coverage before this
stage. A record the planner cannot read costs proposals, not a result
(`search_plan_errors` in a batch's `trials` counts).

Measured on the whole inventory, in the run behind the committed ledger
(2026-11-28, 24 workers; 24 batches spread over the inventory first, 221 s
wall, then the other 180 and the second round, 1,327 s wall; lifted-side
exploration 23,422 of 33,774 batch-seconds): all 81,280 functions verified,
0 mismatching. Instructions reached by matching trials of verified functions:
2,965,854 (45.1%) by the first trials alone, 4,497,854 (68.5%) with the
further seeds, 5,576,151 of 6,570,415 (84.9%) with the directed search;
functions reached in full: 43,471, 56,536 and 67,121. Further seeds: 64,787
run on the reference, 64,782 matched, 5 excluded (4 `ref_harness`, 1
`ref_timeout`), none mismatched. Directed search: 526,496 parent trials run
again with records, 1,096,826 proposals run on the lifted side, 0 planning
errors; 50,875 found trials run on the reference, 50,854 matched, 21 excluded
(18 `ref_harness`, 3 `lift_foreign`), none mismatched; they are used by
19,392 functions. The trials files list 115,636 trials of 36,034 functions,
50,854 of them with overrides. Of the 6,570,415 instructions 6,570,284 are
statically reachable (outside: 2 padding, 129 without a static path).

Trials from a longer search (2026-12-01). The 1,768 inventory functions a
battle run executed in part where no matching trial reached
(`live_verify.py live-gaps`, below) were run again with
`--search-rounds 64 --search-trials 16384 --search-max 1024
--explore-seeds 32768 --extra-max 256`, batches of their own: all verified,
none mismatching (5,102 further seeds and 4,889 directed trials run on the
reference; 21 excluded, 15 `ref_harness` and 6 `lift_foreign`). Their
matching trials reached 421,899 of the 651,113 instructions of those
functions; the ledger's rows had 403,996. More rounds and proposals alone
changed little: a pilot on the 24 largest gaps with only the first two
options reached 22,837 instructions against the ledger's 22,466; raising the
reference caps gave 23,362, and 32,768 explored seeds 24,225. The search
of a function ends when a round reaches nothing new or the planner proposes
nothing, here after at most 1,487 proposals, far from 16,384.
`scripts/lift/merge_trials.py` appends the trials such a run used to the
trials files (6,495 trials of 1,102 functions, and 66 of 2 functions from the
pilot), skipping any function that run did not verify, and the ledger is then
made as always: `driver.py run --all --replay` with the default parameters,
which the manifest's `trial_parameters` state, and `driver.py ledger`. The
result: 5,605,036 of 6,570,415 instructions (85.3%) reached, 67,215 functions
in full, 0 mismatching; 117,773 trials of 36,031 functions, 50,897 with
overrides. Five functions reach less than before (10107ca0 371 to 306,
1011c450 313 to 169, 1012b9e0 222 to 123, 10bb6a60 230 to 105, 116cef80 276
to 269): the old rows were in step mode, because fewer than 8 first trials
finished within the reference's 50 ms; in this replay 8 or 9 did, so no
step-mode round ran. Replaying them again with 8 and 4 workers gave the same.

### Static reachability

`insn_total` counts every instruction of the body ranges, including padding
and table data decoded as instructions. `scripts/lift/flow.py` gives each
instruction its static successors (fall-through, direct jumps and conditional
branches inside the body, the instruction after every call, a direct call's
target inside the body, and the cases of jump tables recovered from the
image), and `static_reach` marks what a path of such edges leads to from the
entry. That set is the second denominator: ledger columns `insn_static` (its
size) and `insn_covered_static` (those of it that matching trials reach), and
the manifest's `static_reachability` (totals, the coverage histogram of
verified functions over it, and the instructions outside it by class:
`padding`, `table data`, `no static path`). `flow.py` is part of the batch
key; `frontier.py` and the directed search use the same graph.

### Coverage frontier

`python scripts/lift/frontier.py [--probe] [--first-trials]` reads the batch
results of the current tools and puts every instruction that matching trials
of a verified function do not reach into one class:

- **excluded**: a trial reached it, but the trial was excluded (by reason).
  The reference does not say where a trial it gave up had been, so `--probe`
  runs those trials on the lifted side alone, in step mode;
- **frontier**: no trial reached it and it is the static successor of an
  instruction that was reached. The class says what stopped the trials there:
  a conditional branch one side of which was never taken (split by loop
  entry or back edge, loop exit, and other branches, and by where the
  condition's value comes from), a jump table target never selected, a fault
  at the instruction before it (by the faulting address: null or small
  integer, float pattern, below the image, between image and arena, above the
  arena, upper half; and by where the pointer came from), an exception, a
  call into the body that does not come back, a step budget;
- **behind**: reachable from frontier instructions only through other
  unreached instructions; counted for the class of the nearest one;
- **detached**: no static path from the entry (padding, table data decoded as
  instructions, code only exception tables lead to).

Where a value comes from is found by a backward scan over straight-line code
(call stub result, field loaded through a pointer and where that pointer came
from, stack slot, global, register argument, x87/SSE comparison, constant);
it is a classification for planning, not a proof. `--first-trials` leaves the
extra trials out, which is the measurement before them. The tool feeds nothing
into the ledger and is not part of the batch key.

Measured on the run behind the ledger of `dc5a782`, before the directed
search, and not run again since (`--probe`; unreached instructions of
verified functions, frontier classes with what lies behind them):

| Class | First trials alone | With extra trials |
| --- | ---: | ---: |
| conditional branch, one side never taken | 1,447,342 | 825,324 |
| fault: null or small integer | 1,030,504 | 499,373 |
| conditional loop entry or back edge | 480,233 | 508,844 |
| excluded: reference timeout | 199,543 | 26,030 |
| fault: upper half (unshaped value) | 172,985 | 56,418 |
| conditional loop exit | 64,197 | 44,271 |
| switch target never selected | 55,401 | 35,416 |
| fault: below the image | 41,649 | 21,525 |
| fault: above the arena (unshaped value) | 40,156 | 11,793 |
| fault: float pattern | 27,346 | 8,123 |
| fault: image to arena gap | 19,735 | 11,032 |
| exception: divide error | 13,016 | 17,992 |
| excluded: lifted foreign address | 7,841 | 15 |
| call into the body does not come back | 2,264 | 1,277 |
| fault: general protection (alignment) | 1,810 | 4,478 |
| detached: no static path from the entry | 456 | 123 |
| excluded: reference harness | 256 | 256 |
| excluded: lifted budget | 158 | 0 |
| detached: padding | 3 | 2 |
| all, in functions not reached in full | 3,604,895 in 37,800 | 2,072,292 in 24,736 |

A class can grow: an instruction moves to the class of the frontier it is now
behind. Of what is left, the deciding value is most often a global (406,229
instructions, 19.6%; a conditional branch on one 173,552, a null or small
pointer loaded from one 170,211), which no seed changes because image data is
the same in every trial; then a field read through a loaded pointer
(282,243), a stack local (258,785) and a call stub's result or a field of it
(255,819). Those are what input overrides are for.

## Live build

The ledger verifies the C this tier generates for the inventory, compiled
`/Od` and linked with `lift_rt.c`. `scripts/lift/build_live.py` links more
than that into `lifted.dll`:

| Code | Functions | What differs from the verified C |
| --- | ---: | --- |
| inventory, cold (`core/batch*.c`) | 79,840 with the next row (81,280 less the 1,440 hot) | nothing: the same lifter and flags; `live_rt.c` replaces `lift_leave`, `lift_stub_insn` and the page-validity rules of `lift_rt.c` (`lm_access_fault`, `lm_env_access_fault`), and runs REP STOS and REP MOVS with DF clear (`lift_stos`, `lift_movs`) as `lift_rt.c`'s loop with whole-page blocks between its iterations |
| inventory with atomic forms (`core/atomic.tsv`), cold | in the row above | lifted again under `live_ops.atomic()`: LOCK-prefixed instructions and XCHG with memory call `live_lock_*` (in `live_rt.c`), and calls to the four `live_ops.INLINE_LEAFS` are replaced by C. VEX-encoded and x87-environment instructions keep the trial tier's forms (`LM_F_YMM`, `LM_F_X87_ENV`) |
| hot (`hot_functions.tsv`) | 1,456 (1,440 inventory, 123 of them `no-atomic` in `live_hot_ledger.tsv` and 23 the native stand-ins' fallbacks; 16 extra, 2 of them `no-atomic`); 537 of them the battle-phase rows `scripts/lift/hot_list.py` chose, 144 from `battle_profile.tsv`, 213 from `battle_profile_hot.tsv` and 180 from `battle_profile_hot2.tsv`; 89 the worker's model-tick rows (`hot_list.py --worker port/lifted_live/worker_profile.tsv --share 0 --extra`: every function of the worker's attribution that ran cold); 289 start-up rows (287 inventory, 2 extra) it chose from `startup_windows/start_to_first_frame.tsv`; and 141 the main thread's battle-frame rows (140 inventory, 1 extra; `hot_list.py --share 0.0002 --extra` over the three windows of `frame_windows/` summed, lane q-frame) | lifted under `atomic()`, `fast_sse()` (common SSE forms as `live_sse.h` intrinsics instead of thunks) and `linked()` (call sites marked for linked calls, below) and compiled `/O2` against `port/lifted_live/fast_inc/lift_rt.h` |
| extra (`extra_functions.tsv`) | 11,827 | not in the inventory, so not in the ledger; lifted under `atomic()` |
| leave by return (every `core/*.c`) | all of the above | the text is the one each row names; its compile gets `/FIlive_only.h` (`build_live.LIVE_ONLY_CFLAGS`, not a ledger's flags), so a function leaves by returning to `run()` instead of calling `lift_leave`; the atomic forms of the native stand-ins' functions keep `lift_leave`, called as `(lift_leave)(c)`, except those of the 15 in `live_ops.NATIVE_RETURNS`, whose stand-in returns too |
| native stand-ins (`live_ops.NATIVE`) | 23 | hand-written C, checked by `check_native.py` against the original bytes and the lifted functions, and admitted by `verify_native.py` (`port/native/admitted.json`: the lifted functions' ledger rows, both harnesses on randomised calls and on calls recorded from the Pydna replay, its 388 ticks identical off and on); all are on unless live.exe is given `--native 0`, which hands every call to the lifted function, or `--native-skip <entry>` (`live_main.c` `g_native_default_off` is empty: `1156d710` and `11357e10` were off until 2026-12-02) |

`scripts/lift/live_verify.py` tests the extra and the hot functions with the
same harness and rules as the ledger:

- `extra` verifies every row of `extra_functions.tsv` like an inventory
  function (16 seeds, the 64-seed second round, extra trials, directed
  search). `verify_batch` finds them through a function index the worker
  installs, the way the canary runs on its synthetic inventory. Callee stack
  bytes come from the inventory as for any other function; an extra's own
  `pop_bytes` is 0 (`live_extra.load_extra`), which only matters to its
  callers.
- `hot` builds the hot functions the way `build_live.compile_core` builds
  `core/live_hot_NN.c`: lifted with `live_ops.fast_sse()`, compiled with
  `LIVE_GEN_CFLAGS`, `fast_inc` ahead of the runtime and `live_sse.h`
  included after `lift_rt.h`, and linked with the tier's own runner and
  `lift_rt.c`. Each function runs the trials its `/Od` row stands on: its
  seeds (16, or 64 for a second-round row) and the trials the trials files
  list for it. Nothing is explored: `fast_inc`'s inline paths do not report to
  the exploration hooks, and the point is the same trials in the other build.
  A hot function whose live form has `atomic()` forms is checked without them,
  as the trial tier lifts those instructions (`form` `no-atomic`). The
  `live_lock_*` helpers take the operand as one host range, which only the
  live build's contiguous guest memory gives, and an inlined leaf call is no
  call event, which the trial model stubs. `live_verify.live_form`
  reproduces `build_live.write_extra`; on the build of this ledger its text
  equals `core/live_hot_NN.c` for all 400 functions.
- `ledger` writes `port/lifted/live_extra_ledger.tsv` (the ledger's columns
  plus `body_ranges`, `found_by` and `live_form`: `same` when the live build's
  `atomic()` lifting gives the verified C, `atomic` when it does not, `hot`),
  `live_extra_trials.tsv` (like `trials_part*.tsv`), `live_hot_ledger.tsv`
  (`form`; `live_sha256` of the live form; `checked_sha256` of the C that ran;
  `ledger_insn_covered`, what the `/Od` row reaches) and `live_manifest.json`.
  The inventory ledger and its manifest are left alone, so their hashes and
  the README row do not move. Batches are kept in
  `generated/lifted/live_batches/`, keyed by the tier's tool hash, the body
  ranges of their functions and, for `hot`, the hashes of
  `fast_inc/lift_rt.h`, `live_sse.h`, `live_ops.py` and `LIVE_GEN_CFLAGS`.
  `scripts/test_lift_live_ledger.py` (in `gate.py`'s ledger step) fails when
  the extra table, the hot list or one of those files changed without a new
  run.

Results of 2026-11-28, on the tools of the ledger above:

- `extra`: all 11,827 extra functions verified (3 in the 64-seed round), none
  mismatching or uncomparable; 189,005 comparable first trials, all matching.
  Their matching trials reach 250,714 of 269,317 instructions (93.1%), 11,436
  functions in full, with 5,904 further trials of 3,225 functions (3,906 of
  them directed). The live build's `atomic()` lifting changes the C of 148 of
  them (`live_form` `atomic`; 134 found by relocation, 14 by call); 2 are hot.
- `hot`: all 400 hot functions verified in their `/O2` form, none mismatching:
  6,225 comparable first trials, all matching; 65,927 of 85,224 instructions
  reached, 204 functions in full. 350 are checked in exactly the form the live
  build compiles, 50 without their atomic forms (48 call an inlined leaf, 7
  have LOCK-prefixed instructions, 5 both). 399 reach exactly what their `/Od`
  row reaches. The other, `0x1158e490`, reaches 165 instructions instead of
  150: one of its first trials was excluded in the ledger's run (15
  comparable) and comparable here, and a replay of its `/Od` form
  (`driver.py run --entries 1158e490 --replay`) now reaches 165 too.

Results of 2026-12-01, with the 144 battle-phase rows (`hot_list.py --share 0.001`: cold functions holding at
least 0.1% of the main thread's or all threads' lifted cycles in ticks 276-387 of the profiled Pydna replay):

- `hot`: all 544 verified in their `/O2` form, none mismatching: 8,490 comparable first trials, all matching;
  94,533 of 123,887 instructions reached, 284 functions in full; 493 checked in exactly the live form, 51
  without their atomic forms (of the new rows 143 and 1, `0x11442750`). The new rows: 2,264 trials, 28,606 of
  38,663 instructions, 80 in full. 543 reach what their `/Od` row reaches; the other is still `0x1158e490`.
  One earlier row, `0x11630120`, has 11 comparable trials where the run above had 10.
- `extra` was run again only so that `ledger` had its batches: all 11,827 verified again, none with another
  status, but 253 rows came out with another count of comparable first trials (for example `0x1000a8f0` 15, not
  16; 188,743 in all, not 189,005), 3 of them also with other further trials (3 lines of `live_extra_trials.tsv`).
  The table did not change, so the committed extra ledger and the `extra` part of `live_manifest.json` are kept
  from the run above.

Results of 2026-12-01, with the 213 second-round rows (`hot_list.py --profile
port/lifted_live/battle_profile_hot.tsv --share 0.0005 --extra`: the same window of the profiled replay on the build
with the first 144 rows; 206 inventory and 7 extra functions, holding 16.9% of the main thread's lifted cycles there):

- `hot`: all 757 verified in their `/O2` form, none mismatching: 11,792 comparable first trials, all matching;
  126,163 of 160,006 instructions reached, 410 functions in full; 688 exact, 69 without their atomic forms. The new
  rows: 3,307 trials, 31,630 of 36,119 instructions, 126 in full, 195 exact and 18 without atomic forms. 756 reach
  what their `/Od` row reaches (not `0x1158e490`). Four earlier rows came out with other trial counts, all still
  verified: `0x112ce6b0` 8 comparable trials by fast comparison where the run above had 16 by single-stepping,
  `0x1147c6a0` 12 (11), `0x1153b5a0` and `0x115f28a0` 16 (15). The batches are cut by address, 25 functions each,
  so with more rows a function shares its batch with other functions; whether that is why its count of comparable
  trials moved is not established.
- The 7 extra functions are now `hot` in `live_extra_ledger.tsv` (`10464a90`, `10471be0`, `104eb320`, `104eec50`,
  `11464630`, `11596c20` were `same`, `114c90b0` `atomic`); every other column of that ledger and of
  `live_extra_trials.tsv` is kept from the 2026-11-28 run, for the reason above (`ledger` took the extra batches
  of the first-round run again).

Results of 2026-12-01, the integration of the two lanes above (the 757 rows of the hot list with the trials of the
longer search and the `live_ops.py` of "Directed search", which lifts VEX and x87-environment instructions as the
trial tier does):

- `hot`, all 757 run again in 31 batches (6 min 7 s, 16 workers): all verified in their `/O2` form, none
  mismatching: 11,789 comparable first trials, all matching; 131,673 of 160,006 instructions reached, 432 functions
  in full; 688 exact, 69 without their atomic forms. 756 reach what their `/Od` row reaches (not `0x1158e490`).
  The `live_sha256` of the 357 battle-phase rows is the one the run above wrote. Against that run, 47 of them reach
  more instructions with the new trials (62,807 of 74,782, 218 in full; 60,236 before) and one has one comparable
  trial fewer; of the 400 earlier rows, `0x1153b5a0` and `0x115f28a0` have 15 comparable trials (16 in the last
  run of each lane, 15 in the 2026-11-28 ledger and in the 544-row run). Why the count moves between runs is not
  established.
- `ledger` took the extra batches of the run of "Directed search": `live_extra_ledger.tsv` and
  `live_extra_trials.tsv` came out byte for byte as that run's with the 7 `hot` forms above.

Results of 2026-12-02, with the 180 third-round rows (`hot_list.py --profile
port/lifted_live/battle_profile_hot2.tsv --share 0.0005 --extra`: ticks 280-387 of the profiled replay on the build
with the 757 rows above; 178 inventory and 2 extra functions, 27,087 instructions, holding 15.2% of the main thread's
lifted cycles there and 5.8% of all threads'):

- `hot`, all 937 in 39 batches (5 min 3 s, 16 workers): all verified in their `/O2` form, none mismatching: 14,650
  comparable first trials, all matching; 155,393 of 187,093 instructions reached, 577 functions in full; 862 exact,
  75 without their atomic forms. 936 reach what their `/Od` row reaches (not `0x1158e490`). The new rows: 2,860
  trials, 23,720 of 27,087 instructions, 145 in full, 174 exact and 6 without atomic forms, all reaching what their
  `/Od` row reaches; `0x115bbbe0` runs 64 seeds, as its ledger row did. Three earlier rows came out with other
  counts of comparable trials, still verified: `0x113725c0` 12 (13 in the run above), `0x1153b5a0` and
  `0x115f28a0` 16 (15).
- `ledger` took the extra batches the lane was seeded with: in `live_extra_ledger.tsv` only the live form of the 2
  extra functions changed (`104e4e10` and `1114a300`, `same` before, now `hot`); `live_extra_trials.tsv` is
  unchanged.

Results of 2026-12-02 in lane q-startup, on the 757 rows before the third round, with its 293 start-up rows (`hot_list.py --profile
port/lifted_live/startup_windows/start_to_first_frame.tsv --share 0.00005 --extra`: the cold functions with at least
0.005% of the main thread's or all threads' lifted cycles from `live.exe`'s start to the game's TIME TO FIRST FRAME line
in lane q-startup's profiled menu run P; 291 inventory and 2 extra functions, holding 4.8% of the main thread's lifted
cycles there, where every cold form together ran 4.22 s of the main thread's 109.4 s):

- `hot`, all 1,050 in 42 batches (5 min 42 s, 16 workers): all verified in their `/O2` form, none mismatching: 16,373
  comparable first trials, all matching; 187,538 of 227,774 instructions reached, 622 functions in full; 936 exact,
  114 without their atomic forms. All 1,050 reach what their `/Od` row reaches. The new rows: 4,589 trials, 55,880 of
  67,768 instructions, 190 in full, 248 exact and 45 without atomic forms. Four earlier rows came out with other trial
  counts, all still verified: `0x101145e0`, `0x1158e490` and `0x115f28a0` 15 (16), `0x113f6170` 11 (16); `0x1158e490`
  now reaches 150 instructions, what its `/Od` row reaches (165 in the run above).
- `ledger`: in `live_extra_ledger.tsv` only the `live_form` of the 2 extra functions changed (`10e85b80` same, `10eae990`
  atomic, both now `hot`).
- Measured (lane q-startup, 2026-12-02, exclusive menu runs to the game's TIME TO FIRST FRAME line, interleaved with
  the build before, each on a fresh profile holding only `gfx_fullscreen false;`, `--dpi-aware 0`, client area
  2560x1440, the display mode the same at the start and the end, no `cl.exe` or `link.exe` on the machine during
  them): 108.98 s and 109.11 s against 110.43 s and 110.98 s for the build before (a third run of it, 112.35 s, had a
  compile in its first 13 s and is left out); 1.7 s less. The Pydna replay is 388 of 388 ticks identical with it.

Results of 2026-12-02 on the integration of phase 4 (`lane/q-integ`), with both: the 180 third-round rows and the
start-up rows chosen again by the same command (`hot_list.py --profile
port/lifted_live/startup_windows/start_to_first_frame.tsv --share 0.00005 --extra --section "# start-up profile
additions" --write`) on the 937-row list: 289 rows (287 inventory, 2 extra, 67,546 instructions), the lane's 293 less
4 the third round had listed (`0x100f33b0`, `0x100f60b0`, `0x10244270`, `0x116a587a`):

- `hot`, all 1,226 in 50 batches (7 min 8 s, 16 workers), and again after lane q-native2's merge put three more
  stand-ins' fallbacks in `live_ops.NATIVE` (9 min 2 s; their hot forms came out as before): all verified in their
  `/O2` form, none mismatching: 19,176 comparable first trials in the second run, all matching (19,173 in the first);
  211,052 of 254,639 instructions reached, 764 functions in full; 1,107 exact, 119 without their atomic forms. 1,225
  reach what their `/Od` row reaches (not `0x1158e490`, 165 against 150). The 289 start-up rows: 4,525 trials, 55,659
  of 67,546 instructions, 187 in full, 245 exact and 44 without atomic forms. Of the 937 rows before, four came out
  with other counts of comparable trials, all still verified: `0x101145e0` 16 (15 in the third round's run),
  `0x1138afe0` 15 (14), `0x113f6170` 16 (13), `0x1153b5a0` 15 (16); `0x10e02cf0` reaches 622 instructions (590).
- `ledger`: `live_extra_ledger.tsv` came out as the merge of both sides (the live form of the third round's 2 extra
  functions and of the start-up rows' 2 is `hot`).

### What a profiled run executes

`live_verify.py coverage` weighs every function by the processor time a
profiled run spent in it (`profile_live.py`; helpers it calls included) and
puts it in one class by what tests the code that ran. By default it reads
`port/lifted_live/startup_profile.tsv`, the per-function sums of the newest
profile: main's build of 2026-11-28 11:56 from start-up to the game's
"TIME TO FIRST FRAME" (303 s under the profiler). 1,362 lifted functions were
sampled; lifted code took 46.5% of the processor time (its own instructions
37.1%, helpers 9.4%), the runner and its shims 52.2%. Shares of the lifted
time:

| Class | Inventory ledger only | With the live ledgers |
| --- | ---: | ---: |
| cold, the verified C, reached in full | 12.10% (753) | 12.16% (767) |
| cold, the verified C, reached in part | 11.48% (291) | 11.52% (293) |
| hot, the `/O2` form verified | - | 56.50% (236) |
| hot, the `/O2` form verified without its atomic forms | - | 19.72% (46) |
| hot, only the `/Od` form verified | 74.66% (281) | - |
| cold with atomic forms, only the trial form verified | 0.10% (19) | 0.11% (20) |
| no differential trials (extra functions) | 1.65% (18) | - |

So before this, the code that ran had itself matched the reference for 23.6%
of the lifted time (11.0% of all processor time): the hot functions alone take
76.2%, and none of them had run in the form the live build compiles. With the
live ledgers it is 80.2% (37.3% of all processor time), and 99.9% when the 46
hot functions checked without their atomic forms count. In both columns a
function counts as a whole: the share in functions whose trials reach every
instruction is 12.1% before and 31.6% after. Which of a function's
instructions a live run executes is not recorded (the runner keeps a reached
byte per instruction but prints only the total), so a finer measure needs a
new profile. The profile covers start-up only: battle loading, where the two
native stand-ins and the battle-load rows of `hot_functions.tsv` run, is not
in it. The `steps` column of `hot_functions.tsv` comes from a `--profile-top`
run whose total the file does not keep, so it gives no share.

Not covered by either ledger: the atomic forms themselves (`live_lock_*` in
`live_rt.c` and the four `INLINE_LEAFS` snippets of `live_ops.py`),
`live_rt.c`'s replacements of `lift_leave`, `lift_stub_insn`, the two
page-validity rules, `lift_stos` and `lift_movs`, and the runner's dispatch between functions.
`scripts/lift/check_live_rt.py` (gate step live-rt) holds all but the dispatch
to what they stand in for, outside the ledgers: `live_lock_*` against the
host's LOCK instructions, `lift_leave`, `lift_stub_insn`, `live_access_fault`
and `live_env_access_fault`, `lift_stos` and `lift_movs` against `lift_rt.c`'s own
(registers, step count, how they end and the pages, across page boundaries, unmapped pages, overlapping copies and
the step budget), and each `INLINE_LEAFS` snippet against its lifted
callee (not under `--quick`); mutants of `live_rt.c` must each be caught. The
dispatch stays uncovered.

`lift_stos` and `lift_movs` (REP STOS, REP MOVS) are `lift_rt.c`'s loop, one iteration and one step at a time, in
the live build too, except with DF clear and a REP prefix: after each iteration the iterations that follow wholly on
the page it wrote (and for MOVS the page it read) run as one block, the host's REP STOS or `memmove`, with ECX, EDI,
ESI and the step count moved as that many iterations move them. A block stops one iteration short of the last and
short of the step budget, and an iteration onto another page runs alone, so an unmapped page or a guest protection
fault comes where the loop's comes, with its registers (guest protection is the same across a page). A MOVS block
whose destination starts inside its source after its start is not taken (the loop would read bytes it had just
written). In lane q-startup's profiled menu run P, before this, `lift_stos` was the busiest runtime helper: 2.25 s of
the main thread's 109.4 s to the first frame, 97% of `memset` (`0x116be510`), whose large-block path is REP STOSB
(`0x116be54c`); `lift_movs` 0.39 s. Measured with the blocks (on top of the 293 start-up rows, same runs and
conditions as theirs above): 105.85 s and 105.71 s to the TIME TO FIRST FRAME line against 108.98 s and 109.11 s
without them, 3.3 s less, most of it in "Finished VFS load_release" (1.9 s less) and after the last section to the
first frame (1.0 s less). A later pair, in the same conditions: 110.98 s for the build before both, 108.57 s with
both, 2.4 s less; in that run with the blocks `building_levels_table` took 13.66 s, 1.4 s more than in the other two
(12.19 s, 12.28 s), and the rest of the database 1.2 s more, with no compile on the machine: the three runs
with both changes spread over 105.71-108.57 s. The Pydna replay is 388 of 388 ticks identical with them.

Until 2026-12-01 the live build had forms of its own for the VEX-encoded
instructions (`live_v*`, AVX2 intrinsics on a YMM image) and for FNSTENV and
FLDENV (`live_x87_*`) in 8 inventory functions; they are gone, and those
functions run the C the ledger verified. Two things the trial form needed in
the live build: `lift_mptr_env` checks an environment image with
`lm_env_access_fault`, whose page rule is the trial model's (image, arena
`0x20000000`-`0x60000000`, TEB page), so the live build replaces it as it does
`lm_access_fault` (`live_env_access_fault`: the runner's pages, the image's
last byte checked first). Without that, the first menu run stopped at the
FNSTENV at `0x116b89e7` with its image on the stack at `0x6fffc854`.

`lift_leave` goes back to the dispatch loop through `live_jump`, a thunk that
loads the registers the jump buffer holds and jumps, where the CRT's `longjmp`
also reloads the MXCSR and the x87 control word setjmp saved and runs FNCLEX.
The x87 status word (exception flags, condition codes, TOP) now stays the
guest's across a transfer, as on the processor. The guest reads it there: the
C runtime's math exits jump from the acos, asin and log10 cores (`0x116a0c88`,
`0x116a0d98`, `0x116b8348`) to `0x116b327b`, which, when the saved control word
is not `0x27f` and masks the precision exception, reads FNSTSW at `0x116b328c`
and calls `0x116b3187` with EAX 8 when the precision flag is set
(`0x116b3294`). In the battle run of 2026-12-01 (built with `longjmp`)
`0x116b3285` and `0x116b328c` ran and `0x116b3294` never did; in a menu run
with `live_jump` (180 frames) all three ran 128 times. What the original does
there is not measured. `check_live_rt.py` tests five status words across
`lift_leave` (an inexact FDIV's precision flag, C0, C3, TOP 7, C0 with TOP 6)
and the registers where it lands against a jump buffer filled by hand, with
the CRT's `longjmp` as the control; a `lift_leave` built on `longjmp` fails it.

Since 2026-12-02 a generated function does not call `lift_leave` at all: every
one leaves at one place, `leave: lift_leave(c); goto dispatch;` (`lifter.py`),
and `port/lifted_live/live_only.h`, forced into each core object's compile
after `lift_rt.h`, defines `lift_leave(c)` as `return`. `run()` then goes on
at `c->eip`, as it did where `live_jump` landed; the guest state is the same,
since neither reloads the MXCSR or the x87 control word or clears the x87
status word. The generated text, the ledgers' flags and what `live_verify.py`
compiles do not change; `live_deps.py` records `live_only.h` as a header of
every core object. A native stand-in (`port/native/live_native.c`) still
expects the atomic form it hands a call to never to return, so `build_live.py`
writes the leave of those forms (the stand-ins not in
`live_ops.NATIVE_RETURNS`) as `(lift_leave)(c)`, which the macro does not take. `lift_leave` itself stays for the stand-ins, the shims that transfer
(`RaiseException`, `RtlUnwind`) and the levels of `guest_call`, and the
`LIVE_JMP_STOP` paths keep the CRT's `longjmp`; the `MxCsr` and `FpCsr` such a
`longjmp` reloads are no longer refreshed at every transfer, which `guest_fault`
does not depend on (it loads the guest's x87 state and MXCSR from `c->fx`).
In ticks 280-387 of the profiled Pydna replay before it (`battle_profile_hot2.tsv`),
`lift_leave` and its jump took 0.7% of the main thread's processor time.

Linked calls (lane q-worker, 2026-12-02). With every transfer a return to
`run()`, a call between two lifted functions goes through the loop twice: to
enter the callee (its checks, the transfer ring, `find_fn`, the entry count,
the coverage pointer, an indirect call) and to come back to the caller's
return address, which `find_fn` and the caller's `switch` find again. The
worker's model tick makes about 37 guest instructions a transfer (def_2: 4.23e9
transfers, 156.4e9 instructions), and of its 58.84 ms of processor time a tick
5.85 went to `run`, `find_fn` and `guest_call` (`worker_profile.tsv`). A hot
form's call sites now call their target themselves. `live_ops.linked()` adds
`LIVE_CALL(target, next, L_next)` after `c->eip = target;` of a direct call that
leaves the function, `LIVE_ICALL(next, L_next)` before an indirect call's
`goto dispatch`, and `LIVE_JMP(target)` to a jump out of the function and to a
call whose return address is not one of its instructions; a call inside the
function, to an inline leaf or with a 16-bit operand size keeps its text.
`fast_inc/lift_rt.h` defines the three empty, so `live_verify.py hot` checks
the trial form's transfers (`scripts/test_live_link.py`: the linked text less
the macros is the trial text, on a made-up function and on every 25th hot
function). `live_only.h` makes them `live_link_call` and `live_link_icall`
(`live_rt.c`): what `run()` does on entering a function (the function of the
site's cached record, `find_fn` once a site or once a target for an indirect
site; its coverage; its entry count), the call, and the caller's coverage put
back. The site then goes on at `L_next` when the guest returned there
(`c->eip == next`); otherwise it leaves as before and `run()` goes on at
`c->eip` (an unwind, a call the callee left to the loop, a stop). The guest
state is all in the context, so the same instructions run in the same order;
the host stack holds more frames. No call is linked to a native stand-in (its
record has no function: it leaves by `lift_leave`), except one of
`live_ops.NATIVE_RETURNS` (it returns as a lifted function does,
and so does its fallback; `live_main.c` `g_native_returns`), to an address with no
lifted code (imports, the sentinel), while a stop is pending or another thread
ends the process, with less than 4 MB of host stack left (from the TEB's
DeallocationStack, which live.exe checks against GetCurrentThreadStackLimits
before it turns links on; the largest fixed frame in lifted.dll's unwind data is
127 KB), with `live.exe --link 0`, or with `--trace`, `--profile-top` or a call
record, which need every transfer to pass `run()`. A native stand-in's fallback
form is lifted without `linked()`, unless `live_ops.NATIVE_LINKED` names it
(`0x11464040`): it hands each call to the loop so that the
stand-in, not the fallback, runs from the return. Linked transfers are not in
`run()`'s transfer ring or its "control transfers" count (the Pydna replay:
about 3.39e9 without, 0.46e9 to 0.60e9 with); their entries count in
"functions executed". `check_live_rt.py` part `link` runs `live_link_call` and
`live_link_icall` on made-up functions (records, cache, every reason not to
link) and a chain of linked calls on a 1 MB thread stack with 256 KB of room
(367 deep, stopped with 262,184 bytes left), with five mutants. `profile_live.py`
counts `live_link_call` and `live_link_icall` as "transfers: linked calls".

What a live run executed that no trial reached: `live.exe --cov-out <file>`
(build_live.py's runs write `generated/lifted/live/live_cov.txt`) writes the
run's coverage bitmaps in the trial runner's bit order, and
`live_verify.py live-gaps` holds them against the bitmaps of the ledgers'
winning trials (replayed: `driver.py run --list ... --replay`,
`live_verify.py extra --replay --list ...`, `live_verify.py hot`) by module and
cause, into `generated/lifted/live_gaps.{tsv,json}`.

The battle run of 2026-12-01 (`--stop-after 1018583f+10`) executed 1,500,698
distinct instructions in 28,269 functions. Against the ledgers of that day,
142,794 of them (9.5%, in 1,787 functions) were reached by no matching trial,
725 ran in a live-only form. With the trials of the longer search (see
"Directed search"), the VEX and x87-environment instructions in the ledger's
form (above) and the hot functions checked again on the new trials (68,866 of their 85,224 instructions reached, 65,927 before):
124,708 (8.3%, in 1,559 functions), no function more than before, and 711
live-only. Of what is left, 43.9% lies behind a fault on a null or small
pointer (30.1% such a pointer from a stack local), 23.4% behind a conditional
branch and 18.7% behind a loop.

    python scripts/lift/live_verify.py extra && python scripts/lift/live_verify.py hot
    python scripts/lift/live_verify.py ledger
    python scripts/lift/live_verify.py coverage
    python scripts/lift/live_verify.py coverage --samples generated/lifted/live_profile/samples.tsv --write-profile --note "run: ..."

#### What a live-state capture would need (not built)

A trial's memory is the image, the arena `0x20000000`-`0x60000000` (the seed's
fill and `m` overrides; the stack below `0x5ff00000`) and the TEB page; any
other address faults on both sides (`lm_valid_page`). A live run's data is
mostly elsewhere: the process heap at `0x60000000`-`0x6f000000`
(`live_main.c`, `HEAP_LO`/`HEAP_HI`), the main thread's stack below
`0x70000000`, the TEB, PEB and TLS array at `0x7fff0000`-`0x7fff4fff`, and
VirtualAlloc blocks anywhere in `0x10000`-`0xfffe0000` (the menu run of
2026-12-01 ended with 29,469 heap blocks, 31.6 MB live, and 1,143 MiB of guest
memory committed). So a trial cannot start from what the live run had at a
function's entry, and the directed search reaches only what seed values and
dword overrides can steer to. Starting trials from captured live state would
take:

- **The capture**: at an entry the gap list names (a `--log-at` probe), the
  thread's registers, flags and x87/SSE state, and the guest pages the
  function then reads. Those pages are known only after a run: a lifted-only
  pass against the frozen memory gives them (`page_in` already traces each
  page it materialises).
- **A model change**: captured pages have to be valid and materialise from the
  capture rather than the seed's fill. That is a new input kind in
  `lift_model.h`, `lift_rt.c`, `ref_child.c` and `ref_dbg.c`, all tool
  sources: a new `LM_MODEL_VERSION`, a new tool hash and a full re-run of the
  ledger. Moving the captured data into the arena instead would mean rewriting
  every pointer in it without knowing which dwords are pointers.
- **The reference side**: the 32-bit child must map the pages at the same
  addresses. The heap and stack ranges are ordinary 32-bit user addresses; the
  TEB, PEB and TLS pages at `0x7fff0000` lie in the no-access block below
  2 GiB that no 32-bit process can map (`HOLE_LO`/`HOLE_HI`), so they would
  have to come in through the model's own TEB page; blocks above 2 GiB need a
  large-address-aware child.
- **Calls**: callees stay stubs. A captured trial follows the live path only
  until the first call whose result matters; the live results of the callees
  could become `c` overrides, but what a callee writes to memory has no
  override kind.
- **Threads**: a capture is one moment of memory that other guest threads
  write too (31 worker threads ran and ended in that menu run); a trial is
  single-threaded.
- **Storage**: the pages per captured trial, beside `trials_part*.tsv`, and a
  token that names the capture, since a token is now a seed and overrides.

### The original's records (the baseline)

The rungs from VFS to the menu are compared by records of the original 32-bit
game watched from outside (`milestones.py`, `compare_rungs.py`). The original
is one build only: the 2023 build the port is made from, in
`X:\decompilation\Total War Rome II`: `Rome2.exe` (TimeDateStamp `0x6480e753`)
SHA-256 `332de1aac9303ce71dbee82fe2f8fcb9d2f82766ebd2e6943db6fe9dac30519d`
with `empire.retail.dll` (`0x6480e696`) SHA-256
`d0d9805f41b69f2e5e9a54fbe07c327f18e311e76116e219512ad328bde43528`.
The Steam install (`C:\Program Files (x86)\Steam\steamapps\common\Total War
Rome II`) is another build under the same file names and is never started or
compared.

Every watcher writes a provenance beside its records (`scripts/lift/provenance.py`):
the images it saw alive, their SHA-256, PE TimeDateStamps, the DLL beside
them, bitness, start time and compatibility layer, and the SHA-256 of each
record it vouches for. A comparison says "not compared:" for an original record
with no provenance, one whose provenance names no program, one of any other
build or under the Steam folder, an original record whose provenance says it is
of a launch other than one to the main menu (the `launch` block
`run_original.py` adds: a `battle` or `replay` launch), a lifted record whose
`live.exe` or `lifted.dll` is not the checkout's `generated/lifted/live` one,
and any record changed since its provenance was written. A provenance with no
`launch` block (a watcher run by hand, or the first `run_original.py` run,
`20261130_210657`, a run to the menu) says nothing of the launch and is
compared as before. Different compatibility layers on the two sides are said
after the result. `scripts/lift/milestones.py` writes these results, with the
SHA-256 of each record read and the builds the provenances name, to
`port/lifted_live/verify_rungs.json` (its form: `verify_rungs.schema.json`)
whenever it writes the ladder. `scripts/lift/watch_lifted.py` makes the lifted
side's records in one slot (the Direct3D, file and window watchers, the profile's
logs), next to the original's, and keeps each run's under
`generated/lifted/d3d_watch/runs/<stamp>/records`: only the records a provenance
written in that run vouches for, and it exits 1 naming each record the run did
not write; `docs/live_import_policy.md` is the ledger of live.exe's answers
that differ from the original's (`scripts/test_live_import_policy.py` holds it
to the shim table).

`scripts/lift/run_original.py menu` makes the original's records. It refuses any
build but the pinned one, takes the live-run slot, exports
`HKCU\Software\The Creative Assembly` before and after, lists the owner's
profile and the game folder before and after, arms `watch_game.py wait --out`
and `watch_rungs.py`'s window and OutputDebugString recorders, starts
`Rome2.exe -sptest` from its folder (profile folder `Rome2_autotest`, which must
not exist before the run and is moved to the run's folder after it), closes it
with WM_CLOSE 30 s after the first-frame banner (taskkill /T after that, and
for a dialog, which is never answered), and copies `mods.log.txt` and
`gfx.log.txt`. Before the launch it copies the owner's profile files of at most
1 MiB (preferences and logs, not the saves) to the run's folder. It looks at the
registry and the owner's profile again 150 s (`--settle-seconds`, no less)
after the game ended: on the first launch NVIDIA App's NvBackend, which looks
at the process list once a minute, logged the game's exit 42 s after it, and
the owner's `scripts\preferences.script.txt` was rewritten in the same second,
26 s after the launcher's first look. Each look's whole list is kept
(`runs\<stamp>\owner_profile_{before,after,settled}.json`), the latest also as
`owner_profile_last_look.json`, and the next pre-flight compares the profile
with it, so a change after a run's last look is still caught. Any registry
change to a key the Steam install shares, any change to the owner's profile
(also one the owner made, for example by playing the Steam game), a dialog or a
second `Rome2.exe` is a blocker, and no later launch starts while
`run_original.blocked` exists; a `menu` refused for a profile change adds it to
that file and takes the profile as it is then as the last look, so a person's
removal of the file is what accepts the change. The file is written when a
launch begins ("NOT COMPLETE") and again with the first look's blockers before
the list after the run becomes the last look and `Rome2_autotest` is moved
away; it is taken away only when the second look found nothing. So a launcher
ended on the way (a closed console, a shell's time limit: a run to the menu
takes about 200 s) leaves a stop, not a pass. `--check` prints the checks and
starts nothing.

The records are kept in one folder outside the repository that every checkout
reads, `X:\Sandbox\aeterna-k\records` (each run's own folder under `runs\`).
It is `run_original.py`'s default `--records`, and the stop file and the last
look are always kept and looked for there, whatever `--records` names (a stop
file in the `--records` folder also stops a launch):

    python scripts/lift/run_original.py menu --reg-backup X:\Sandbox\aeterna-k\reg_backup
    python scripts/lift/compare_rungs.py --records X:\Sandbox\aeterna-k\records
    python scripts/lift/gate.py --records X:\Sandbox\aeterna-k\records

The run conditions are part of the baseline and are not yet the same on both
sides. Neither side uses the owner's profile: every launcher of `live.exe`
(`build_live.py`, `battle_ticks.py`, `compare_orig.py`, `profile_live.py`)
passes `--profile`, the runner answers `SHGetFolderPathW` for `CSIDL_APPDATA`
(and the local, common and documents folders) with that folder and
`GetTempPathW` with it too, and it stops when the game opens a file for
writing, or creates, deletes or moves one, outside it, unless
`--allow-writes 1` is given (`live_main.c`: the `SHGetFolderPathW` shim and
`write_allowed`). So `build_live.py` runs read and write
`generated\lifted\live\profile\The Creative Assembly\Rome2`, whose contents
come from earlier lifted runs (`battle_ticks.py` runs on a copy of that
folder, to which it adds its own `scripts\user.script.txt`). What differs is
the profile folder's name and contents, and the argument: `live.exe` gives the
game the command line `"<game folder>\Rome2.exe"` with no `-sptest`
(`live_main.c`, unless `--mirror` gives one), so the lifted run uses `Rome2`
under its `--profile` folder, while the original runs with `-sptest` on an
empty `Rome2_autotest` (the game's defaults, no mod packs). `empire.retail.dll`
names `"-sptest"` in one place: `0x101016c0` pushes it at `0x10101835`
(operand `0x10101836`), looks for it in `GetCommandLineA()`, and when it is
there replaces the folder's last `\` with `_autotest\`; that branch does
nothing else, and `Rome2.exe` does not name the string. Records of the two are
like for like only once both start from the same profile contents; until then
a difference in `mods.log.txt`, `gfx.log.txt`, the windows or the log may come
from the profile.

The top level of the records folder holds the records of the last run to the
menu: the reference `compare_rungs.py`, `gate.py` and `milestones.py` compare
with `--records`. A run to the menu's records
are also copied to `runs\<stamp>\records`, and
`scripts/lift/rung_noise.py <runs\A\records> <runs\B\records>` compares two runs
of the same build as the rungs compare them, classing each difference (order
only, thread numbering or assignment, a repeated line's count, content): the
noise floor below which an original-against-lifted difference says nothing of
the lifting. It refuses two runs whose provenances name different launches
(mode, arguments, switches, replay), and two folders whose provenances name the
same process (one run's records twice). `run_original.py manifest` (and every launch) rewrites
`MANIFEST.tsv` in the records folder: each file's SHA-256, run, build and the
run's conditions.

`run_original.py replay --replay <file> --ticks N` (and `battle --ticks N`)
starts the original on a new `Rome2_autotest` holding only the switches
`battle_ticks.py run` gives a lifted run (`battle_ticks.switches`) and the
replay, ends it after the engine's `sync_logger_tick_<N-1>_replay.txt`, and
keeps the tick logs in `runs\<stamp>\ticks` with `ticks_provenance.json` (the
image and DLL, the switches, no preferences at the start). Its watchers write
their records (the Direct3D record, the file opens, the windows, the log,
`mods.log.txt`, `gfx.log.txt`, their provenances, the monitor's trace and log)
to `runs\<stamp>\records` only, so a battle or replay launch leaves the menu
reference at the top level as it was, and its provenances name the launch, so
its records are refused as that reference wherever they are put.
`battle_ticks.py run` writes the same tick provenance for the lifted side. `battle_ticks.py compare
<original ticks> <lifted ticks>` names tick 0, the engine's `replay_desync.txt`,
the conflict tick and both sides' conditions (replay SHA-256, switches, packs,
preferences at the start); a difference voids the comparison and one not
recorded leaves it not established. With `--record
port/lifted_live/verify_battle.json` it is the battle rung's check
(`milestones.battle_check`), which passes only for the pinned original against
this checkout's build. `battle_ticks.py phases <ticks>` prints the phase
timeline with the names the image's notifier `0x10222380` gives the
`MANAGER::set_battle_phase` values, and exits 0 only when the battle reached
Complete (C or D).

### Gameplay identity

`scripts/lift/battle_ticks.py` compares battles by the engine's own per-tick
fingerprint of the battle simulation (its module text has the details). A
sync logger (global `0x11f843f4`, entry `0x10c87f30`) sums a few entries every
tick: player and setup checksums at tick 0, the x/z position bits of every
squad from `SQUAD::update`, and `MANAGER::set_battle_phase`.
`DUMP_TICKLOGS <n>` writes tick k < n of it to
`logs\sync_logger_tick_<k>.txt` (`_replay.txt` when a replay plays), and
replay playback compares the recorded sum of every tick with the simulated
one, writing `logs\replay_desync.txt` at the first mismatch (`0x10306a90`; a
mismatch at tick 0 switches the check off without a report, `0x102d7dfc`).
Only squad positions and the phase feed the sum, so a difference in anything
else shows once it moves a squad.

`live.exe` gives `entry_point` an empty command line, so `battle_ticks.py run`
puts the switches in the run's fresh copy of the build's profile, as
`scripts\user.script.txt`: `constant_random_seed true` (battle seed `0x6394`
instead of `timeGetTime()`, `0x10caec30`), `DUMP_TICKLOGS N`,
`force_exit_after_battle true`, and `game_startup_mode battle <XML>` (by
default `script\py_pydna\py_battle.xml`, the Pydna historical battle) or, with
`--replay FILE`, `game_startup_mode replay det_input`; `--save-replay` adds
`ALWAYS_SAVE_BATTLE_REPLAY true`. Frames are not ticks (host clocks pace the
model), so two live runs with the same click can start the battle at
different ticks; a replay is what repeats one battle exactly.

    python scripts/lift/battle_ticks.py run <label> --ticks N [--battle XML | --replay FILE] [--click F:X,Y]
                                         [--input EVENTS] [--save-replay] [--native [0|1]] [--max-frames N] [--limit S]
    python scripts/lift/battle_ticks.py compare <dir A> <dir B> [--record PATH]
    python scripts/lift/battle_ticks.py phases <dir>

On record: `port/lifted_live/verify_battle.json`, the original's windowed run
of the Pydna replay (`run_original.py replay`, run `20261201_212129`) against
a lifted windowed run of it: 388 of 388 ticks identical (5,738 entries), the
conflict phase at tick 276 on both. No tick log is committed. Two lifted runs,
or one side alone, never count for the battle rung (`milestones.battle_check`).

A campaign has no such file (`docs/gameplay_identity.md`). For a change
meant to leave a campaign's behaviour as it was,
`scripts/lift/campaign_identity.py compare <run A> <run B>` compares two runs
of `session.py`'s route `campaign_end_turn` (Rome's first turn ended, every
faction's turn, Rome's second turn begun, `live.exe --probe-trace`) on the
engine's own observables: the checksum the turn advance logs after each
faction's turn (`ebx` at the probe `0x10774150`), the campaign events in
order, the game's log to Rome's second turn without its timed lines, and the
autosave with its wall-clock values excused by named rules
(`docs/gameplay_identity.md`, "The campaign identity check").

### Battle pace: frames versus ticks

Why a faster frame can make the battle tick slower (lane q-pace, 2026-12-02).
The scheduler, read from the image:

- The main loop `0x100dbf80` measures each frame with `timeGetTime`
  (`0x112e2bb0`, between `timeBeginPeriod(1)` and `timeEndPeriod(1)`), clamps
  it to 300 ms (`0x100dc253`) and hands it, through the battle mode's vfn
  `0x20` (`0x10215150`), to the tick provider. A replay's provider (vtable
  `0x11753f70`, built by `0x101ce490`) adds it to its game clock T (`+0x60`)
  at `0x10215780`, but T may lead the next tick's time N (`+0x68`) by at most
  300 ms times the game speed (`0x1174025c`, clamp at `0x10215863`): time
  beyond that is dropped.
- The loop then asks the mode for ticks (`0x100dc7af`-`0x100dc9a7`). Its vfn 0
  (`0x10206140`) first calls vfn `0x90` (`0x1020fa90`), which answers "no tick"
  while the tick started on a worker is still running (`+0x64408` set and
  `+0x640d8` still 1), and only then pops the provider (`0x10205fe0`: a tick
  is due when T >= N, `0x1021d600`; the pop adds 100 ms to N).
- A popped tick goes to vfn `0x94` (`0x1030f9e0`): it takes the worker's
  result (or runs the model tick `0x101b0ac0` on the main thread when none was
  started), writes the sync log, and then vfn `0x74` (`0x10307220`) starts the
  next tick at once as a thread-pool job (`0x103073a0`, run by `0x1030fbd0`)
  and spins at most 2 ms for it to start, never for it to end.

So with the asynchronous tick a frame takes at most one tick, and a tick is
taken at the first frame whose poll comes after the worker has finished it.
The earliest the next tick can be taken is R = (the main thread's work from
the pop to the dispatch) + W (the worker's model tick) after the pop; with
frames of F ms the ticks come about every F x ceil(R / F) ms while the game
clock is ahead of N, and they keep T's own pace (100 ms) whatever the frame's
phase only when R + F <= 100 ms. Ticks per second therefore do not rise with
frames per second: with R near 100 ms, F = 95 ms gives one frame per tick and
F = 76 ms two (152 ms). When the ticks fall behind, the provider's cap drops
the game time beyond 300 ms: the battle runs slower than real time rather
than catching up.

`live.exe --probe-trace <path>` writes every probe hit (time, thread, the
eight registers) and every Present's time; `scripts/lift/pace_trace.py` has
the probe list and reads the trace:

    python scripts/lift/build_live.py --log-at "$(python scripts/lift/pace_trace.py probes)"
    python scripts/lift/battle_ticks.py run <label> --exclusive --replay pydna_I.replay --ticks 388 --live-args "--probe-trace <path>"
    python scripts/lift/pace_trace.py report <path> --ticks generated/lifted/battle_ticks/<label>/ticks --from-tick 280 --to-tick 387

Traced Pydna replays (`pydna_I.replay`, 388 ticks, every one identical to
`pydna_replay_ebbe18b_20261201_0152`), ticks 280-387, one exclusive hold per
pair, no compiler running at any run's start or end. R is the pop to the
worker's end; "busy" counts the ticks with a frame before them whose poll found
the job still running. Runs marked "behind" had the game's window behind
another one: their pace is not a measurement, their mechanism rows are.

| run | build | ticks/s | tick to tick, ms (p10-p90) | Presents/s, ms | W, ms (p10-p90) | W on the CPU | R, ms (p10-p90) | busy |
|---|---|---|---|---|---|---|---|---|
| pace_def_1 | default | 7.83 | 101.8 (93.6-183.2) | 10.55, 94.9 | 84.4 (79.1-114.6) | | 94.4 (89.1-125.8) | 37 of 107 |
| pace_on_1 | `--native-on 1156d710` | 6.30 | 152.5 (143.2-171.7) | 13.09, 76.6 | 95.1 (89.1-108.1) | | 105.1 (99.0-118.5) | 107 of 107 |
| pace_def_2 (behind) | default | 6.43 | 187.6 (109.1-203.3) | 9.86, 104.3 | 99.6 (89.5-147.6) | | 109.6 (98.9-157.1) | 57 of 107 |
| pace_on_2 | `--native-on 1156d710` | 6.45 | 150.1 (141.8-166.9) | 13.16, 75.8 | 95.0 (89.9-104.2) | | 105.3 (99.8-114.8) | 103 of 107 |
| pace_deep_def (behind) | default | 8.65 | 98.0 (93.1-178.1) | 10.53, 96.0 | 82.4 (79.9-97.7) | 97.2% | 92.4 (89.6-108.5) | 23 of 107 |
| pace_deep_on (behind) | `--native-on 1156d710` | 6.29 | 151.9 (143.8-168.8) | 13.13, 76.8 | 93.8 (89.7-102.5) | 96.5% | 103.9 (99.8-115.0) | 107 of 107 |

In every trace: each worker's end was followed by a popped tick at the next
poll and no poll reported the job running after it had ended (the rule above,
checked hit by hit); the main thread never waited for the job (0 ms at
`0x1030fa00`); the dispatch reached the worker in at most 0.4 ms; every frame's
increment of T equalled its measured milliseconds, and those matched the
Present-to-Present times (95.0 against 94.9 ms, 76.5 against 76.6 ms); no
frame found T behind N. The main thread spends about 10 ms of R between the
pop and the dispatch (the sync log written at `0x1030faac`, then `0x10307220`).
The original (`records/runs/20261201_212129`, ticks 280-387): 10.16 ticks a
second, median 100.0 ms (p10 66.7, p90 133.2), every gap a whole number of
33.3 ms frames (66 of 107 three, 20 two, 19 four, 2 one): ticks on T's pace.

So the trade is the engine's own design (at most one asynchronous tick per
frame, polled without waiting) meeting a lifted model tick as long as a frame:
no clock or thread of the runner distorts it. W is the worker running lifted
code (96-97% of W is the thread's own processor time, `QueryThreadCycleTime`),
98% of it in one call: `0x101b5d90`, which `0x101b35f0` (called at
`0x101b0bee`) makes at `0x101b39e9` in phase 7 (`[ebx+0x14]` at `0x101b375c`,
jump table `0x101b3ddc`). In the `--native-on` builds the same ticks take the
worker about 10 ms longer (W 95.1 and 95.0 against 84.4 ms in the runs in
front; processor time 89.9 against 80.2 ms in the deep pair); why is not
established. A further run probed inside `0x101b5d90` (its counts are valid;
it overlapped other lanes' compiles and its trace was cut at 2^20 hits, so it
has no times): in each of the 112 phase-7 calls of `0x101b5d90` the
thread-pool paths are taken (the flag byte `0x1193798d` set: `0x1012eac0` at
`0x101b642b`, and `0x101b85e0` at `0x101b621e`, which reaches `0x1012e5a0`),
and the worker itself walks `[ebx+0x288]` twice, calling vfn 8 (`0x101b6240`)
and vfn 0xc (`0x101b63aa`) 5592 times each on average.
The fix this implies is to bring R well under a frame by making the lifted
code under `0x101b5d90` faster; making the poll wait for the job would change
the engine's scheduling, not restore it.

#### Where R and F go (stage pace-fixes)

`--probe-trace` now also writes the processor of each hit
(`GetCurrentProcessorNumberEx`, a `cpu` column, group << 8 | number) and two
header lines from `GetSystemCpuSetInformation`: each logical processor's
efficiency class and core. `pace_trace.py report` then splits the worker's
model ticks by the class of the processor they started and ended on and
counts those that started on the main thread's processor or its SMT sibling.

The slow model ticks are the game's own work, not where Windows ran them. In
five traced replays (pace_def_1, pace_def_2, pace_on_1, pace_on_2, prof_def)
the worker's model-tick times of ticks 280-387 correlate from run to run
(Pearson r 0.60 to 0.95), and the ticks more than 30 ms above a run's median
include, in every run, ticks 288, 299, 310, 321, 332, 343, 354, 365, 376 and
387: every 11th tick (exactly those in the two `--native-on` runs; 3 more in
pace_def_1 and prof_def, 14 more in pace_def_2, whose window was behind). In
the profiled run (prof_def,
`profile_live.py` with the trace) those ten ticks took 168 ms at the median
against 110 ms, and the extra processor time is in battle code that the other
ticks do not reach at all: `0x1036f010` 9.1 ms a tick, `0x1037c370` 4.5,
`0x1038e440` 4.0, `0x103c8fd0` 3.0, `0x1038e5f0` 2.3 (names in the inventory:
deployment-position evaluation, route-claim release, nav-poly and predicted-path
work). Every model tick of prof_def started on a performance core (class 1);
49 of 112 ended on an efficiency core; of the 25 over 130 ms, 23 started and
ended on performance cores. The earlier guess that the slow cluster was efficiency-core
placement is therefore not borne out.

In prof_def's window (ticks 280-387, the same base as the table above) the
worker's model-tick spans hold, of their processor time: lifted code 82.5%
(its own instructions 68.0%, helpers 14.5%), the runner's dispatch loop 14.4%
(`run` 11.4%, `find_fn` 3.0%), time before a wait 2.8%. Render work that a
pool worker could take from the queue while it waits inside the tick is small
there (`0x11357e10`, the main thread's largest function, 1.5%). Against the
hot lists: 56.0% is in functions on this
base's hot list, 10.2% in functions lane p-perf added (937), 16.3% in neither.
The main thread ran 59% of the window (54.5 ms of processor time a 92 ms
frame); in the runs in front, `GetWriteWatch` in the Direct3D bridge's
`Unmap` took 11.4 ms a frame (pace_def_1: 1927.7 ms over 169 frames) and
10.2 ms with `--native-on 1156d710`. A run whose window is occluded is
another workload, not just a slower one: pace_def_2 and prof_def had 335 of
363 and 394 of 422 Presents answered `DXGI_STATUS_OCCLUDED`, and in their
`--import-times` windows the game made 65 and 55 `Map`/`Unmap` pairs a frame
against 883 in pace_def_1 (0 occluded), so `GetWriteWatch` took 0.1 ms a
frame there. The behind but unoccluded deep runs made 760 a frame.

The rule predicts the guarded regions' result. `whatif.py` (a scratch tool:
it replays a trace's polls with other R or frame times under the rule) gives,
for pace_def_1 with every frame 10% shorter and R as traced, 6.16 ticks a
second; lane p-perf measured 6.08-6.14 with the guarded regions, which cut
frames by about that much (commit 9c3eb71). With R 20% shorter as well it
gives 9.13 (frames 10% shorter) and 9.79 (20% shorter).

Lane p-perf's hot list of 937 and its leave by return (merged from lane
p-integ at f3feff5) made R that much shorter: W 69-70 ms, R 77-78 ms. On that
base the guarded regions keep the ticks and raise the frames, so they are
back (9c3eb71 reverted; `d3d11_bridge.c`, "Guarded regions"). Eight traced
Pydna replays, one exclusive hold for all, interleaved (A = the merged base,
live.exe `1984f633`; B = the same with 9c3eb71 reverted, live.exe `67eae01b`;
the same lifted.dll `6f61caa9` with the pace probes; `--import-times 150`;
every run 388 of 388 ticks identical to `pydna_replay_ebbe18b_20261201_0152`,
0 Presents occluded, no compiler at any run's start or end). Ticks 280-387;
Presents a second and tick-to-tick times from the trace over the same ticks;
`GetWriteWatch` from the `--import-times` window:

| run | build | stand-ins | ticks/s | tick to tick, ms (p10-p90) | Presents/s, ms | frames a tick (p90) | W, ms (p10-p90) | R, ms | busy | `GetWriteWatch`, ms a frame |
|---|---|---|---|---|---|---|---|---|---|---|
| m_A_def_1 | A | default | 10.036 | 92.5 (88.1-102.8) | 10.89, 91.6 | 1 (1) | 69.8 (67.0-73.6) | 78.2 | 9 of 107 | 10.13 |
| m_B_def_1 | B | default | 10.041 | 86.2 (79.6-152.8) | 12.12, 81.6 | 1 (2) | 69.9 (67.4-89.6) | 78.5 | 22 of 107 | 1.12 |
| m_B_on_1 | B | `--native-on 1156d710` | 7.581 | 125.2 (119.4-146.7) | 15.82, 63.4 | 2 (2) | 81.2 (77.2-88.4) | 90.1 | 107 of 107 | 0.94 |
| m_A_on_1 | A | `--native-on 1156d710` | 7.213 | 139.0 (84.9-159.6) | 13.90, 72.0 | 2 (2) | 79.8 (68.8-89.0) | 88.3 | 90 of 107 | 9.80 |
| m_B_def_2 | B | default | 10.245 | 83.9 (79.1-152.9) | 12.27, 81.8 | 1 (2) | 68.9 (66.0-73.7) | 77.3 | 11 of 107 | 1.09 |
| m_A_def_2 | A | default | 10.145 | 91.9 (87.1-100.6) | 11.01, 91.0 | 1 (1) | 69.3 (66.5-74.6) | 78.0 | 9 of 107 | 10.14 |
| m_A_on_2 | A | `--native-on 1156d710` | 7.147 | 138.0 (86.5-158.5) | 14.04, 71.2 | 2 (2) | 82.4 (70.4-92.1) | 90.9 | 94 of 107 | 9.66 |
| m_B_on_2 | B | `--native-on 1156d710` | 7.779 | 124.3 (116.0-141.0) | 16.16, 61.9 | 2 (2) | 80.0 (75.3-88.6) | 88.8 | 106 of 107 | 0.91 |

m_B_def_1's window lost the foreground (not occlusion) for 8 Presents around
the tick window's start; the others stayed in front. With the stand-ins at
their defaults B gives 10.04-10.25 ticks a second against A's 10.04-10.15
and 12.1-12.3 Presents a second against 10.9-11.0: R (77-78 ms) is now
shorter than B's frames (82 ms), so a tick still takes one frame, except
the ticks whose R is longer (busy 11 and 22 of 107 against 9; the 10 ticks
of every 11th still take 136 ms of W at the median in m_A_def_1's trace), and
the game clock's lead makes those up. `whatif.py` on m_A_def_2's trace with
frames 10% shorter gave 9.41: the rule's direction, but the measured runs did
better than it.

`--native-on 1156d710` is the same trade as before on this base: frames 28-32%
faster (13.9-16.2 Presents a second), ticks 25-30% slower (7.15-7.78), because
with it the worker's model tick takes 10-13 ms longer (W 80-82 ms against
69-70, and its processor time as much longer, on performance cores too), so
R (88-91 ms) is longer than the frames (62-72 ms) and a tick takes two. Why
the main thread's stand-in makes the worker's tick slower is not established.
For both to rise with it, R would have to come under about 62 ms, i.e. W
under about 53 ms.

#### The original's pace, and where the worker's model tick goes (lane q-worker)

The original runs the same rule. It keeps 10 ticks a second at 30 and at 213
Presents a second because its R (a pop to the end of the model tick the worker
started after it) is short, not because of its frames: its own pops show it,
and the lifted R replayed over its own frames loses ticks at 30 a second.
`pace_trace.py original` reads a watched run's ETL trace (DXGI
`IDXGISwapChain_Present` start and stop, QPC times) against that run's tick
logs (their file times). Records on disk, the original not launched:

| record | Presents/s, Present to Present ms (p10-p90) | inside Present, ms | ticks 280-387, ticks/s | tick to tick, ms (p10-p90) | Presents between tick logs |
|---|---|---|---|---|---|
| `runs/20261201_212129` (`original_20261201_220002.etl`, pid 32580, never in front) | 30.00, 33.3 (31.6-35.0) | 27.6 | 10.16 | 100.0 (66.7-133.1) | 3 at 66 of 107 (2: 20, 4: 19, 1: 2) |
| `runs/20261202_000213` (`original_20261202_010315.etl`, pid 5836, in front 3.05-83.06 s) | 213.44, 4.6 (4.2-5.3) | 0.1 | 10.12 | 100.0 (97.1-102.5) | 18-24 (21-22 most) |

SyncInterval is 0 in both. In the first, a tick log is written 27.9 ms after
its interval's Present started, just after it returns. Ticks 0-275 ran at 88-97
a second (start-up). The traces have no Kernel-File events, so a tick's time is
its log's file time. In the lifted build the log of tick k is written 1.0-1.1 ms
after the pop of tick k at the median (at most 2.5 ms; ticks 280-387 of
m_A_def_1, m_A_def_2, m_B_def_1 and m_A_on_1, `pace_trace.py report --ticks`);
the original runs the same code natively, so its log times stand for its pops
to about that (inferred, not measured on the original). The traces show nothing
of the original's worker (no W, no pool threads) or of what reached the
screen. A watched run would need Kernel-File keyword 0x80 (create, event 12,
keeping its TimeCreated) or 0x200 (write) for per-tick times, DxgKrnl for flip
and display times, and CPU sampling or context switches for the pool threads.

What the original's pops say about its R: the pop of tick k+1 waits for the
job started after the pop of tick k, so the original's R of tick k is at most
the time from tick k's log to tick k+1's. In the 30 a second record ticks 281,
282 and 283 came one, one and two frames after the tick before (33.5, 33.5,
67.1 ms: the lead from start-up), and 20 of the 107 intervals are two frames
(66.1-67.5 ms): the original's R was under one frame at ticks 280 and 281 and
at most 66.1-67.5 ms at those 20 ticks, about one tick in five, while def_1's
R is at least 67.0 ms at every tick. In the 213 a second record tick 281 was
logged 11.0 ms after tick 280 (def_1's R of tick 280: 83.6 ms), and no interval
is longer than 104.8 ms (tick 288 to 289), while the lifted build's slow tick
of every eleven has R 134-218 ms (def_1's longest, tick 343: 205.6 ms, against
the original's 103.0). Over ticks 280-386 def_1's R is longer than the
original's interval at 30 of 107 ticks of the 30 a second record and 11 of 107
of the 213 a second one (def_2 the same; `pace_trace.py rule --presents` prints
these).

`pace_trace.py rule` replays the rule with a lifted trace's per-tick R over
other frames. Over the trace's own frames and its traced T - N it gives the
traced ticks a second exactly (def_1 10.249, def_2 10.228, on_1 7.786, on_2
7.902), which checks the replay. Over the original's own Presents (their
returns as the polls), with def_1's R (ticks a second; the longest tick to
tick in brackets; T - N at tick 280 is not in the records, so 0 and the cap):

| the original's frames | T - N at tick 280 | R x 1 | R x 0.9 | R x 0.5 | the original's own |
|---|---|---|---|---|---|
| `runs/20261201_212129`, 30.00 Presents/s | 0 | 9.414 (233.3) | 9.969 (200.0) | 9.969 (136.5) | 10.159 (134.1) |
| | 300 | 9.414 | 10.256 | | |
| `runs/20261202_000213`, 213.44 Presents/s | 0 | 10.000 (207.3) | 10.000 (188.5) | 10.000 (104.1) | 10.123 (104.8) |
| | 300 | 10.284 | 10.284 | | |

At the original's 30 frames a second the lifted R loses ticks (9.41 against
10.16). At 213 it keeps the rate, because twenty-odd frames a tick let the
lead give back what the slow ticks take, but its slowest tick still comes 207.3
ms after the one before (188.5 with R x 0.9) where the original's never came
more than 104.8 ms after. Only with R about halved do the replays look like
the original's records.

Under the rule the period of a tick is P = F·ceil(R/F) when the game clock does
not hold it back. It passes 100 ms, and the tick loses time, when F lies in
(100/k, R/(k-1)) with k = ceil(R/F) ≥ 2, or F > 100: with R 74 ms, frames of
33.3-37 ms (three a tick) and 50-74 ms (two a tick). A tick whose R is over 100
ms loses time at any F; the lead (at most 300 ms) gives it back only through
later ticks whose P is under 100 ms, ceil(R/F)·F < 100. At F 33.3 that needs R
under 2F = 66.7 ms, which the lifted R never is, so the slow ticks' time is
lost; at F 16.7 a tick of R 74 takes five frames (83.5 ms) and gives back 16.5
ms. The same replay with fixed frames (a model: R as traced, the frames fixed;
ticks a second with T - N 0 / 300 at tick 280):

| R series | F 84.8 | F 62.6 | F 36 | F 33.3 | F 16.7 | F 4.7 |
|---|---|---|---|---|---|---|
| def_1 (R median 73.9) | 9.935 / 10.176 | 7.631 / 7.631 | 9.619 / 9.682 | 9.395 / 9.423 | 9.996 / 10.284 | 9.998 / 10.287 |
| on_1 (`--native-on 1156d710`, R 85.3) | 7.601 / 7.601 | 7.631 / 7.631 | 8.716 / 8.716 | 9.368 / 9.368 | 9.827 / 9.934 | 9.998 / 10.278 |

At the stand-in's frames (62.6 ms) the default R loses as many ticks as the
stand-in's R does. The model holds R fixed; R grows with frames a tick (below).
So mirroring the original means shortening R, which is mostly W. With this R
the model holds the rate only at frames longer than R (one a tick, as the
default build's 82-85 ms frames are now) or of about 16.7 ms and shorter, not at
30 a second or at 50-74 ms, and those faster frames only if R does not grow
with more frames a tick, which it did with `1156d710`.

Merged build (lane q-native2 `6e32da1` into q-worker `d886245`, lifted.dll
`f86d52bd`), profiled Pydna replays under one exclusive hold, interleaved,
no compiler at any start or end, each 388 of 388 ticks identical to
`pydna_replay_ebbe18b_20261201_0152`, 0 Presents occluded; ticks 280-387:

| run | stand-ins | ticks/s | Presents/s, ms | frames a tick | W, ms (p10-p90) | R, ms |
|---|---|---|---|---|---|---|
| def_1 | default | 10.249 | 11.60, 84.8 | 1 | 64.9 (62.0-72.3) | 73.9 |
| on_1 | `--native-on 1156d710` | 7.786 | 15.89, 62.6 | 2 | 76.2 (72.5-83.7) | 85.3 |
| on_2 | `--native-on 1156d710` | 7.902 | 16.34, 61.1 | 2 | 74.0 (69.4-80.5) | 82.9 |
| def_2 | default | 10.228 | 12.16, 82.8 | 1 | 64.0 (61.5-68.5) | 72.9 |

`worker_profile.py table` splits each samples line of a pool thread by the
share of its interval inside the model ticks that thread ran (the worker,
whichever pool thread it was that tick) and inside the others' (the rest of the
pool). `port/lifted_live/worker_profile.tsv` (def_1 and def_2, 214 model ticks)
ranks the worker's 58.8 ms of processor time a model tick: lifted /O2 28.5 ms,
before a wait 14.4, the runner's dispatch loop 5.8, cold /Od 5.2, helpers 4.6;
`0x103ec120` 2.5, `0x103c0230` 2.5, `0x103886c0` 2.2, `0x10341c30` 1.6 lead.
`worker_profile_on.tsv` is the same for on_1 and on_2.

The two call sites in `0x101b5d90` (`worker_profile.py calls`, a build with
its probes: live.exe `6fd7cec3`, lifted.dll `0f48c174`; c_def and c_on, 388 of
388 ticks identical, 0 occluded) carry most of W. `port/lifted_live/worker_calls.tsv`:
vfn 8 at `0x101b6240` reaches `0x103ec120` (vtable `0x1176e490`) 4428 times a
tick, 28.1 ms of processor, 4.6 us a call at the median, and `0x105f8100`
(`0x11786d1c`) 1029 times, 6.8 ms; vfn 0xc at `0x101b63aa` reaches `0x103a1990`
(`0x1176e490`) 4428 times, 6.5 ms, and `0x1059e630` (`0x11786d1c`) 1029 times,
3.6 ms; the other targets add 1.3 ms. That is 46 ms of c_def's W of 69.7 (the
probes add four hits an entity).

The parallel paths are not where W goes. At all 107 model ticks `0x1012eac0`
read N = 23 from its pool (`[ecx+0x1c]`), asked `0x101a16b0` for 2N+2 = 48 parts
and got 57 chunks: 54.3 a tick ran on other pool threads (25.3 ms of processor)
and 2.7 on the tick's own thread (1.2 ms). `0x1012e5a0` read N = 23 and got 0
chunks each time. Pool size: N is 23 on this machine (24 cores, 32 logical
processors); 24 threads ran `0x1012eac0`'s chunks in the model ticks, and 28-29
threads start at `0x1169b4e1` in these runs. The image names GetSystemInfo,
GetNativeSystemInfo, GetProcessAffinityMask, GetCurrentProcessorNumber and
SetThreadAffinityMask, and no GetLogicalProcessorInformation(Ex) or
GetActiveProcessorCount. live.exe answers GetSystemInfo with at most 32
processors and the mask's low 32 bits, GetProcessAffinityMask with the low 32
bits, and CPUID is the host's: what WOW64 gives a 32-bit process on this
machine, so the original would size its pool the same here (from the shims
and the import names, not from a run of the original). How 0x10100e50's CPUID
table becomes 23 was not traced.

Why `1156d710` makes the tick slower (W 64.5 to 75.3 ms over the pairs; c_def
69.7 to c_on 78.9). With two frames a tick instead of one, the other pool
threads did 650 ms of processor work a model tick against 354 (`0x11357e10`
31.6 to 101.3 ms, `0x113e1550` 50.5 to 87.0, `0x11448aa0` 11.6 to 24.7), and
two things land on the worker:

1. It runs render tasks: `0x11357e10` on the worker in its own model tick, 0.26
   to 5.60 ms a tick. `0x11357e10` is called from `0x11364fa0`, the run slot of
   task vtable `0x118a2238`, whose destructor slot (`0x101617e0`) is the one of
   `0x1012eac0`'s chunk tasks (`0x11750658`, run `0x10185a20`). After queueing
   its chunks, `0x1012eac0` calls `0x101865d0`, which takes the head of the pool's
   one queue and runs it until the queue is empty, then waits; a pool thread
   takes any task (`0x1136edf0` finds the caller among the pool's threads, so
   the skip flag is 0). Render tasks queued before the chunks run first.
2. The vfn 0xc targets do more: `0x103a1990` 6.6 to 10.6 ms a tick over the
   same 4522 calls (median 1.4 to 2.0 us, p90 2.2 to 4.4), `0x1059e630` 3.6 to
   5.3; vfn 8's `0x103ec120` stays at 28.8 to 29.0. `0x103a1990` calls
   `0x10341c30` or `0x10340da0`; in the samples, callees of `0x10341c30` that
   hardly ran by default run with the stand-in (`0x1035d4c0` 0.14 to 1.33 ms,
   `0x1037c190` 0 to 0.36, `0x1038c3d0` 0 to 0.29) and `0x103d5060` and
   `0x103d1790` run less. The ticks logged are identical, so the model tick
   takes other paths on state the tick logs do not hold; which state is not
   established.

Shortening W through the runner and the build (lane q-worker, stage
dispatch-hot). Two changes: linked calls (above, under Live build) and the
89 functions of the worker's attribution that ran cold made hot
(`hot_list.py --worker`, the "worker model-tick additions" of
`hot_functions.tsv`; all 89 have verified `/Od` rows; `worker_profile.tsv` now
holds every row of the table). Three builds with pace_trace.py's probes, all
live.exe `cef4789d` but the base (the committed `live_main.c` differs from that
build's only in a line of the usage text): base (HEAD `67e7f15`: live.exe `6fd7cec3`,
lifted.dll `f86d52bd`), linked only (lifted.dll `1ca57759`, 937 hot), linked
and the additions (lifted.dll `fa54cec1`, 1026 hot; `--link 0` turns the links
off in the same build). Pydna replays, each exclusive, interleaved, each 388 of
388 ticks identical to `pydna_replay_ebbe18b_20261201_0152`; ticks 280-387. R
is pop to the worker's end (the earliest the next tick can be taken), main is
pop to the worker's start:

| run | build | ticks/s | Presents/s | W, ms (p10-p90) | worker processor, ms | main, ms | R, ms | transfers through `run()` |
|---|---|---|---|---|---|---|---|---|
| qw_base_0 | base | 10.246 | 12.18 | 64.0 (61.6-71.2) | 62.0 | 8.7 | 72.8 | 3.39e9 |
| qw_l1_1 | linked + additions | 10.281 | 12.12 | 54.4 (52.1-58.5) | 52.5 | 10.3 | 64.8 | 0.46e9 |
| qw_l0_1 | additions, `--link 0` | 10.239 | 12.07 | 60.4 (57.9-64.3) | 58.2 | 10.7 | 71.6 | 3.39e9 |
| qw_base_1 | base | 10.236 | 12.36 | 65.0 (62.0-69.9) | 62.8 | 8.4 | 73.5 | 3.40e9 |
| qw_l0_2 | additions, `--link 0` | 10.280 | 11.83 | 60.8 (58.5-63.7) | 58.5 | 10.8 | 71.7 | 3.39e9 |
| qw_l1_2 | linked + additions | 10.228 | 12.44 | 54.5 (51.9-58.1) | 52.1 | 10.2 | 64.8 | 0.60e9 |
| qw_base_2 | base | 10.246 | 12.27 | 64.6 (62.1-69.5) | 62.3 | 8.5 | 73.3 | 3.40e9 |
| qw_a_1 | linked only | 10.260 | 12.39 | 59.1 (56.6-64.3) | 57.7 | 10.3 | 69.5 | 0.54e9 |

No cl.exe or link.exe at any run's start or end except qw_a_1's end (1); one
was seen in a 5-second poll during qw_base_0, qw_l1_2, qw_base_2 and qw_a_1.
W: 64.0-65.0 base, 59.1 linked only, 54.4-54.5 with both; the additions alone
(with the markers' calls declining, `--link 0`) 60.4-60.8. R: 72.8-73.5 to
64.8. Ticks stay at 10.2-10.3 a second and frames at one a tick (Presents
11.8-12.4 a second, Present to Present 80-85 ms): the main loop's frames (81-83
ms measured) are longer than R, so a shorter R does not show in frames yet.
Ten ticks a second at 30 frames a second needs W at most about 25 ms, at 60
about 8 ms (this stage's targets, with R = main + W); W is still 2.2 times the
first.

The main part grew in every build with the markers, links on or off, with or
without the additions: the main thread's processor time from `decide`
(`0x103072df`) to `dispatch` (`0x103073a0`) in `0x10307220` is 2.30-2.31 ms in
the base runs and 4.17-4.45 ms in the others (wall 2.34-2.41 against
4.35-4.62), the rest of main unchanged (pop to `decide` 5.8-6.1 ms). The
callees there (`0x103074a0` and below) hold four of the additions, leaves of
9-15 instructions that the main thread did not run in `battle_profile_hot2.tsv`
(and qw_a_1, without them, has the 2 ms too). The eight shards with the largest
hot functions compile to 1-4% larger objects with the markers than without and
give the same C4883 (only `atomic_10465900`, in both forms). What costs the 2 ms is not established; a
profiled window of the main thread from `decide` to `dispatch` in both builds
would show it.

Native code in the worker's model tick (lane q-worker, stage worker-native,
on the merge of `origin/main` `7156afd`, `65080a4`). The vfn targets of
`0x101b5d90`'s two walks are dispatchers, not leaves: `0x103ec120` (vfn 8 of
vtable `0x1176e490`, 4,428 calls a tick) is 950 instructions with 86 calls,
`0x105f8100` 20 with 4, `0x103a1990` (vfn 0xc) 49 with 8, `0x1059e630` 181
with 14 (linear disassembly of the image). Their own time is small against
what they call; `worker_profile.tsv` ranks `0x103c0230` second of all
functions by the worker's processor time (2.51 ms of 58.84 a model tick,
4.26%: 2.01 own, 0.49 in helpers, the x87 thunks), a 115-instruction leaf.
It is the first worker function with a stand-in: `port/native/terrain_sample.h`
(a float grid sampled bilinearly at a point; the same x87 rounding as
`grid_cells.h`, the same SSE operations in the same paths, the cells read
after both roundings). It is the first stand-in that returns
(`live_ops.NATIVE_RETURNS`, `live_main.c` `g_native_returns`): a leaf called
13.5 million times in the replay would otherwise send every call from a
linked site back to `run()`. Its fallback, the hot form, returns too.

Admission (`verify_native.py`, build lifted.dll `f4cb4879`): `check_native.py`
20,000 randomised cases against the original bytes (17,294 compared, 2,348
declined: 965 with ST7 in use, the rest a point, grid or cell over the frame;
358 faulted alike) and 20,000 against the lifted function (6,170 declined),
no mismatch; the replay pair `native_admit_off` (`--native 0
--native-capture`) and `native_admit_on` (all seven on) 388 of 388 ticks
identical; 13,475,264 calls in the off run, 16,384 recorded, all matching
both ways (11,585 at their own addresses, 4,799 moved); 13,479,721 ran
natively in the on run, none handed back. `test_native64.exe bench`: 0.446
us lifted, 0.216 us native a call (2.1x; the stand-in pays `fnstenv` for
`native_fp_default`, nine mapping checks and nine x87 byte thunks a call).

Speed (build with the pace probes, lifted.dll `43033803`, live.exe
`f246b091`; one exclusive hold 15:51-16:09, interleaved; no cl.exe or link.exe
at any run's start or end or in its 5-second polls; every run 388 of 388
ticks identical with `pydna_replay_ebbe18b_20261201_0152`):

| run | stand-ins | window | ticks/s | Presents/s | W median (p10-p90) ms | worker processor ms | R ms | frames a tick |
| --- | --- | --- | ---: | ---: | --- | ---: | ---: | ---: |
| measure_103c0230_on_1 | default (`103c0230` on) | behind | 10.268 | 13.07 | 53.1 (50.6-56.5) | 51.1 | 63.4 | 1 |
| measure_103c0230_off_1 | `--native-skip 103c0230` | behind | 10.236 | 13.03 | 54.1 (51.9-58.2) | 52.1 | 64.4 | 1 |
| qw_x_1 | default + `1156d710`, `11357e10` | behind | 10.095 | 20.98 | 50.1 (47.8-56.2) | 48.1 | 60.3 | 2 |
| measure_103c0230_off_2 | `--native-skip 103c0230` | behind | 10.242 | 13.32 | 54.5 (51.9-61.6) | 52.7 | 64.5 | 1 |
| measure_103c0230_on_2 | default | in front | 10.231 | 13.40 | 53.0 (51.0-56.1) | 50.6 | 62.7 | 1 |
| qw_x_2 | default + `1156d710`, `11357e10` | behind | 10.190 | 21.36 | 51.0 (48.5-57.7) | 49.1 | 60.9 | 2 |

`0x103c0230` takes 1.0-1.5 ms off W (2-3%) and off R; ticks and frames stay
within the runs' spread, so it is on by default. `verify_native.py measure
103c0230 --no-run --pairs 2` gives +0.011 ticks/s and +0.005 frames/s on
against off and did not write `measured.json`: `measure_103c0230_on_2` had the
window in front at every look and the others behind at every look
(`generated/lifted/native_check/measure_103c0230.json` keeps the record).

`0x1156d710`'s cost to the worker, found in the stage before, had two parts.
(a) The worker drains render tasks from the pool's queue inside its tick
(`0x101865d0` from `0x1012eac0`); with faster frames there are more of them,
mostly `0x11357e10`. That stand-in is admitted and off by default; turned on
with `0x1156d710`, W is 50.1-51.0 ms, below the default's 53.0-53.1, where
`0x1156d710` alone had added 10-13 ms. (b) The second walk's longer calls
(vfn 0xc, `0x103a1990` 6.6 to 10.6 ms) are the worker on efficiency cores, not
more work: in the counts runs (`q_worker/c_def`, `c_on`, call to return in
cycles by the processor's efficiency class) 146,981 of 626,304 vfn 0xc calls
ran on class 0 with `0x1156d710` on against 3,596 without (median 3.5 us
there against 1.6-2.0 on class 1), and the class 1 calls took 2.28 us on
average against 1.83. The vfn 8 walk stayed on class 1 in both. Even so,
ticks with both on are 10.095 and 10.190 a second against the default's
10.231-10.268, below every default run, so `0x1156d710` stays off: R (60.3-60.9
ms) is longer than the 45 ms frames, a tick takes two frames (95 and 93 of
107) or three (10 and 12), and in qw_x_2 T - N reached the 300 ms cap at 3 of
224 frames, which drops game time. With 45 ms frames a tick fits one frame
when R is under about 45 ms, W under about 35.

The lane against main (lane q-worker, stage integrate, on `origin/main`
`0258ba9`, the phase-4 integration, merged in `65080a4` and `7e290eb`). Both
builds were made in this worktree with the pace probes (`build_live.py
--log-at "$(python scripts/lift/pace_trace.py probes)"`): main's sources
(1,226 hot, no linked calls, six stand-ins) gave live.exe `2879878c`,
lifted.dll `de2eb1b4`; the lane's (1,315 hot, linked calls, seven stand-ins)
live.exe `f246b091`, lifted.dll `43033803`. The runs used copies of each
build (`battle_ticks.py run --exe`), one exclusive hold on 2026-12-02 (the
four runs 18:06:54-18:18:50, after the windowed record replay `br_windowed`
of the default build), interleaved, from an empty profile; no cl.exe or link.exe at any
run's start or end or in its 5-second polls; every run 388 of 388 ticks
identical with `pydna_replay_ebbe18b_20261201_0152`, conditions the same.
Every window was behind another at every look, so `fps_report.py` takes none
of the frame rates as a timing figure; ticks and W are the measurement.

| run | build | stand-ins | ticks/s | Presents/s (behind) | W median (p10-p90) ms | worker processor ms | main ms | R ms | frames a tick |
| --- | --- | --- | ---: | ---: | --- | ---: | ---: | ---: | ---: |
| int_main_def_1 | main `0258ba9` | default | 10.242 | 12.75 | 64.5 (62.0-69.6) | 62.5 | 8.6 | 73.3 | 1 |
| int_wk_def_1 | lane | default | 10.281 | 13.08 | 52.3 (50.3-55.6) | 50.5 | 10.2 | 62.7 | 1 |
| int_wk_x_1 | lane | default + `1156d710`, `11357e10` | 10.116 | 21.12 | 49.9 (47.5-55.1) | 48.5 | 10.3 | 60.3 | 2 |
| int_main_x_1 | main `0258ba9` | default + `1156d710`, `11357e10` | 9.763 | 20.65 | 67.3 (63.7-72.9) | 63.6 | 8.7 | 76.1 | 2 |

At default the lane takes W from 64.5 to 52.3 ms (-12.2 ms, -18.9%) and R
from 73.3 to 62.7 ms; ticks stay at the game's pace (10.242 and 10.281 a
second), because both R are shorter than the frames (77-79 ms Present to
Present), one frame a tick. With `1156d710` and `11357e10` on, W goes from
67.3 to 49.9 ms (-17.4 ms, -25.9%) and ticks from 9.763 to 10.116 a second:
on main the two stand-ins lengthen W by 2.8 ms over its default, on the lane
they shorten it by 2.4 ms. On main with both on, a tick takes two to four
frames and T - N reached the 300 ms cap at 23 of 226 frames, where the
provider drops game time; on the lane a tick takes one to three frames and
T - N never reached the cap (0 of 223 frames; at default 1 of 133 on main,
0 of 136 on the lane). One run per row; the lane's binaries gave W 53.1
and 53.0 ms and 10.268 and 10.231 ticks a second at default and W 50.1 and
51.0 ms and 10.095 and 10.190 ticks with both on in the stage before
(`measure_103c0230_on_1`, `_on_2`, `qw_x_1`, `qw_x_2`), so their run to run
spread is about 1 ms of W and 0.05-0.1 ticks a second. main still costs the
main thread less from the pop to the worker's start (8.6-8.7 ms against
10.2-10.3), the 2 ms from `decide` to `dispatch` found in stage
dispatch-hot, cause not established. The targets are not reached: 10 ticks
a second at 30 frames needs W at most about 25 ms, at 60 frames about 8 ms;
W is 52.3.

#### Where the main thread's battle frame goes (lane q-frame)

`scripts/lift/frame_profile.py` cuts the main thread's battle frames into
their parts from a probe trace (`probes`: pace_trace.py's probes, the main
loop's, its battle listener's, the global pool's and two call sites; `table`
sums runs into `port/lifted_live/frame_profile.tsv`, its rows described in the
script). live.exe gained, for measuring only: `--import-times-at ADDR:N` (the
`--import-times` window starts at the N-th hit of probe ADDR: `102060de:280`
is the pop of tick 280), `--import-sites 1` (the main thread's import calls in
the window by call site, with the thread's processor time inside each:
`[import-site]` lines), the two dwords at the guest's ESP on each probe line
(`s0`, `s1`: a callee's return address and first argument) and a flags column
on the trace's Present lines (1 occluded, 2 in the background).
`scripts/test_frame_profile.py` checks every probe against the image.

Eight Pydna replays, each with the machine to itself, ticks 280-387. Every run
388 of 388 ticks identical to fr_base_1, 0 Presents occluded, every Present
made in the background: Windows kept the foreground with a steamwebhelper
window and refused it to the game's in all eight, so there are no runs in
front. No cl.exe or link.exe at any run's start or end; a 5-second poll saw one
during each profiled run (profile_live.py builds its own live.exe before it
starts the game). Base: live.exe `2b34e6e8`, lifted.dll `ad053e24` (eb7d816).
The probe builds add this stage's probes (live.exe `6ad701b6`; lifted.dll
`dc55ca4d`, then `7ea3984f` with the listener's and the call sites' probes,
then `4eb245a7` with the probes inside the listener). Frames a second from
`battle_ticks.py bench` (live.exe's `[fps]` lines), the frame from the trace:

| run | build | live.exe arguments | ticks/s | frames/s | frame ms (trace), Presents/s |
|---|---|---|---:|---:|---|
| fr_base_1 | base | | 10.243 | 13.11 | |
| fr_t_1 | probes 1 | trace, import sites | 10.222 | 12.78 | 78.63, 12.71 |
| fr_p_1 | probes 1, profiled | the same | 10.266 | 12.54 | 80.72, 12.38 |
| fr_u_1 | probes 1 | | 10.221 | 12.77 | |
| fr_base_2 | base | | 10.265 | 13.31 | |
| fr_t_2 | probes 2 | trace, import sites | 10.218 | 12.57 | 79.85, 12.51 |
| fr_p_2 | probes 2, profiled | the same | 10.211 | 12.49 | 81.13, 12.31 |
| fr_p_3 | probes 3, profiled | the same | 10.217 | 12.73 | 81.09, 12.32 |

The probes cost 0.3-0.5 frames a second (fr_u_1's 12.77 against 13.11-13.31);
the trace and the import sites cost nothing more (fr_t_1's 12.78). Over the
five traced runs (646 frames, 10.226 ticks a second) the main thread's frame is
80.27 ms (median 80.8, p10-p90 70.0-85.2): 69.26 ms running, 11.01 ms not. One
frame of fr_p_3 (81.09 ms) by the calls the probes bracket (wall / processor
ms, nested work included):

| part | wall | processor |
|---|---:|---:|
| the battle listener (vtable `0x1173dbc0`, vfn 4 `0x100d6e30`, called by the main loop at `0x100dce8b`, once a frame) | 71.28 | 61.44 |
| of it the renderer's vfn `0x34c` (`0x1140b350`, the inventory's render-frame function) | 38.88 | 37.06 |
| of that `0x115c0940`'s call of `0x1156d710` (the tile read-back counts, one a frame) | 17.57 | 17.11 |
| of the listener `0x100d7090` (the inventory's app_update_views) | 31.52 | 23.54 |
| of that the pool jobs the main thread drains from the queue (`0x101865d0`) | 19.16 | 17.79 |
| of those `0x11357e10`'s row jobs (vtable `0x118a2238`) | 13.17 | 12.19 |
| of the listener the battle mode's vfn `0x34` (`0x10207250`) and `0x100d7040` | 0.87 | 0.83 |
| the tick loop (pop, join, decide, dispatch: lane q-worker's "main") | 9.14 | 8.52 |
| the rest (main loop, Present through `0x11432250`, frame limiter) | 0.67 | 0.64 |

Not running, by the main thread's import calls (`--import-sites`, 732 window
frames; blocked = the wall time in the shim less the thread's processor time):
kernel object waits 6.60 ms a frame, all in the joins of the pool's parallel
fors (`0x10410e10`, jobs `0x1177de20` running `0x1043de30`: 2.61;
`0x11395d30` 1.57; `0x1040fc70` 0.66; `0x10410410` 0.43; `0x11487c80` 0.37;
the rest under 0.3); Direct3D calls 1.10 and other imports 0.95 (about 0.2 us
a call: the measurement's own QueryThreadCycleTime pair, not waiting); critical
sections 0.30; file I/O 0.15; Present 0.006 (behind, it returns in 0.07 ms);
Sleep 0.005; `0x11386310` (a wait for one pool task) 0.002: its 3.8 waits a
frame all found their task done. The other 1.9 ms not running are outside
import calls (preemption, page and guard faults). The main thread does not wait
for a slow pool task; it waits at the end of parallel fors whose rest the pool
threads run (8.0 of fr_p_3's 10.5 ms not running are under `0x100d7090`). The
sampler's "used before a wait" (processor time it finds spent just before a
wait) is 5.9 ms a frame, 8.6% of the main thread's sampled time.

The pool (five runs, a frame): the main thread drains 9.2 of `0x11357e10`'s
row jobs (10.5 ms), 6.5 of `0x1043de30`'s (4.1 ms) and 48 others (5.0 ms).
The pool threads run 107 row jobs of `0x11357e10` (236 ms of their time a
frame), 104 of `0x1043de30` (86 ms), the model tick (47.7 ms) and the rest
(about 140 ms; a job that drains the queue itself is counted with what it
drains). The row jobs are queued by `0x1134ecc0` (called by `0x1135aeb0`,
twice a frame, on pool threads only: 19.5 ms), each with its own semaphore
(`0x100f12c0`: 790 CreateSemaphoreA a frame on the main thread, and 680
ReleaseSemaphore from the pool's wake-up `0x11386330`). In fr_p_3 the guest
thread started at `0x11649160` (the inventory's Wwise event-manager thread)
ran 316 M guest instructions a second over the window, more than any thread
but the main one (430-454 M in the five runs).

Processor time by the sampler (three profiled runs, 384 frames, ms a frame):
lifted code `/O2` 42.4, used before a wait 5.9, runtime helpers 5.1, the
dispatch loop (`run`, `find_fn`) 5.1, lifted code `/Od` 4.0, the Direct3D
bridge 3.3, import shims 1.8, linked calls 1.8. The sampler places time badly
where the pool is busy: in fr_p_3 its looks put 10.3 ms a frame in the call of
`0x1156d710` against 17.1 by the trace's cycle counts, and 17.5 in the row
jobs against 12.2 (`segcheck` rows). In fr_p_2 only 76 looks fell in that
call where its 2592 ms called for 162 at the 16 ms interval (47%; fr_p_3: 72
of 165), against 625 of 823 (76%) for the main thread over the stretch from
its first call to its last, and a missed look's cycles go to the next one. Why
the looks thin out there is not established. The ranked table therefore takes
each segment's processor time from the trace and splits it as the samples in
that segment split (`rank` rows, fr_p_3's segments: an item under about 1 ms
rests on a few looks).

The Direct3D bridge, a frame of the main thread: Map 767 and Unmap 767 (1.83
and 2.11 ms, of it 1.56 and 1.84 processor), IASetVertexBuffers 1166,
DrawIndexedInstanced 543, PSSetShaderResources 492, DrawIndexed 72,
PSSetShader 65, RSSetViewports 62, OMSetRenderTargets 60, VSSetShader 57,
Draw 26, GetData 14, CopyResource 10, CopySubresourceRegion 7,
UpdateSubresource 1, Present 1; no CreateBuffer or CreateTexture2D in the
window. All threads (fr_t_2, 148 frames): Map fills 18 a frame (2.5 MB),
Unmaps copying the whole shadow 300 (10.7 MB), Unmaps copying written pages
468 (6.1 MB); GetWriteWatch 0.78 ms a frame, the copies 0.78, the host's Unmap
0.05; 8.6 guarded regions a frame opened by a write fault. The sampler's
bridge items on the main thread: Map 1.0, `b11_guard_list` 0.9.

The ranked table (`rank` rows of `frame_profile.tsv`, of the 80.27 ms):

| rank | ms | item | the fix it implies |
|---|---:|---|---|
| 1 | 17.5 | `0x1156d710` (one call a frame from `0x115c0940`, in the render frame) | native: the admitted stand-in `tile_feedback.h`, off by default |
| 2 | 9.5 | `0x11357e10` (the row jobs the main thread drains) | native: the admitted stand-in `layer_blend.h`, off by default; it also shortens the pool's queue |
| 3 | 4.7 | the dispatch loop `run` (mostly in the render frame) | runner: linked calls on the render paths |
| 4 | 3.8 | used before a wait | none (not placed by sampling) |
| 5 | 2.6 | the join of `0x10410e10` | engine design (a parallel for's join); less work ahead in the queue |
| 6 | 1.9 | not running outside import calls | runner and bridge; not split |
| 7 | 1.6 | the join in `0x11395d30` | engine design |
| 8-40 | 0.34-1.52 each | lifted functions (`0x11450ea0` 1.5, `0x104ab350` 1.3), linked calls (1.2 and 0.8), `find_fn` 0.8, the bridge's Map (1.0) and `b11_guard_list` (0.9), the CRT memmove `0x116bd8d0` (0.8), helpers (`lift_imul32`, `lift_logic8`, `lift_r32`), the semaphore shims (0.6 and 0.4) | hot list, inline helpers, the bridge, the host's memmove through admission, engine design |

The rule (`pace_trace.py rule`, these traces' R: 64.0-64.2 ms at the median)
says what a shorter frame does to the ticks. Every frame 73.5 ms: 9.97 ticks a
second; 63: 8.94-9.13; 57: 8.38-8.46; 50: 9.55; 46: 9.98; 40: 9.98; 33.3:
9.98 (the traces' own frames give their measured 10.216-10.222). A frame
between about 48 ms and R takes two frames a tick and loses ticks.
`0x1156d710`'s stand-in alone puts the frame there: port/native/measured.json
has 17.38-17.73 frames a second (about 57 ms) and 8.25-8.44 ticks a second
for it (the rule at 57 ms: 8.38-8.46); `0x11357e10`'s alone has 13.50-13.75
frames and 9.58-10.23 ticks a second. Together they take the main thread past
the band: lane q-worker's qw_x_1 and qw_x_2 (both on, on that lane's build,
behind; its own subsection) had 20.98 and 21.36 Presents a second (47-48 ms)
at 10.095 and 10.190 ticks a second. That pair, turned on together, is the
change these measurements point to first; it changes live.exe's defaults,
which `verify_native.py` admission and a measured pair decide, not this stage.
After it about 47 ms remain: the render frame's own 20 ms (the dispatch loop
and linked calls 4.4 ms of it, the bridge 1.6, the rest spread over many
render functions, none over 1.5 ms), `0x100d7090`'s own 5.7 ms, its other
drained jobs (about 6 ms) and joins, and the tick loop's 9 ms. 30 frames a
second (33.3 ms) keeps 9.98 ticks a second by the rule.

#### Cutting the main thread's frame (lane q-frame, stage frame-cut)

Three changes down that table, each measured against the build without it.
Pydna replays, ticks 280-387, each run with the machine to itself, in this
order (one exclusive hold each, `battle_ticks.py run --exclusive`), every
run 388 of 388 ticks identical to fc_A_1. Every Present was made with the
game's window behind another one (Windows kept the foreground with
steamwebhelper's window in six runs, Windows Terminal's in fc_B_2), so these
are behind figures. Both builds carry `frame_profile.py`'s probes and write a trace:
base (HEAD `da735a3`, the stage before's probe build 3: lifted.dll
`4eb245a7`, live.exe `6ad701b6`) and new (lifted.dll `3d6039de`, live.exe
`e7b7e145`: the main thread's hot additions and the linked import calls,
which `--link-imports 0` turns off in the same build). Presents a second
and the main loop's own measure of its frame (its `timeGetTime`
milliseconds) from `pace_trace.py report` over the ticks; `battle_ticks.py
bench`'s frames a second over its `[fps]` span in brackets; T - N the game
clock's lead over the next tick at tick 280's pop (`pace_trace.py rule
--own`); cut: frames whose time the provider dropped (T held at N plus the
300 ms cap).

| run | build | live.exe arguments | ticks/s | Presents/s (bench) | frame ms, median (p10-p90) | frames a tick (p90) | W ms | R ms | T - N at 280 | cut | compilers |
|---|---|---|---:|---|---|---|---:|---:|---:|---|---|
| fc_A_1 | base | | 10.219 | 12.62 (12.77) | 81.0 (69-83) | 1 (2) | 54.5 | 64.9 | 294 | 0 of 132 | none |
| fc_B_1 | new | `--link-imports 0` | 10.231 | 13.11 (13.14) | 77.0 (67-81) | 1 (2) | 53.9 | 63.8 | 289 | 0 of 137 | one in a poll |
| fc_C_1 | new | | 10.240 | 13.31 (13.21) | 76.0 (66-81) | 1 (2) | 52.9 | 62.5 | 284 | 0 of 139 | one at its end |
| fc_D_1 | new | `--native-on 1156d710 --native-on 11357e10` | 10.216 | 21.90 (22.18) | 43.0 (38-53) | 2 (3) | 50.9 | 60.9 | 255 | 0 of 229 | none |
| fc_D_2 | new | the same | 10.217 | 21.90 (22.21) | 44.0 (38-53) | 2 (3) | 50.3 | 60.1 | 255 | 0 of 229 | none |
| fc_C_2 | new | | 10.263 | 13.44 (13.49) | 76.0 (65-79) | 1 (2) | 51.9 | 61.5 | 287 | 0 of 140 | none |
| fc_B_2 | new | `--link-imports 0` | 10.251 | 13.43 (13.61) | 75.5 (65-80) | 1 (2) | 52.5 | 62.2 | 291 | 0 of 140 | one at its end |
| fc_A_2 | base | | not a measurement: from its 41st Present (132.7 s into the run) every one answered DXGI_STATUS_OCCLUDED (274 of 314), its run took 271 s against 168-173, and 7 compilers ran at its end | | | | | | | | |
| fc_A_3 | base | | not a measurement either (its replacement, the ninth exclusive run): another lane's build was running at its end (31 compilers), Windows gave the game's window the foreground for 16 of 29 looks, and 36 of 116 frames were cut; 9.210 ticks a second, 9.99 Presents a second, frame 99.0 ms | | | | | | | | |

The main thread's frame by `frame_profile.py table` over each run's trace
(ms a frame, wall / processor; "own" is a region's time without the calls
nested in it):

| run | frame, mean / median | processor | not running | render frame `0x1140b350` own | `0x1156d710` | `0x11357e10`'s drained row jobs | `0x100d7090` own | `0x1043de30`'s drained jobs | tick loop: after join, after decide |
|---|---|---:|---:|---|---|---|---|---|---|
| fc_A_1 | 79.25 / 80.6 | 68.56 | 10.69 | 19.93 / 18.62 | 17.80 / 17.09 | 13.09 / 11.98 | 11.46 / 5.25 | 2.46 / 2.29 | 4.25, 3.59 |
| fc_B_1 | 76.25 / 77.5 | 66.70 | 9.55 | 18.66 / 17.58 | 17.64 / 17.11 | 11.22 / 10.51 | 11.10 / 5.07 | 4.15 / 3.88 | 3.64, 3.29 |
| fc_B_2 | 74.46 / 75.6 | 65.62 | 8.84 | 18.70 / 17.79 | 17.67 / 17.14 | 9.87 / 9.32 | 10.87 / 5.02 | 4.25 / 4.07 | 3.58, 3.19 |
| fc_C_1 | 75.13 / 76.0 | 65.36 | 9.77 | 18.80 / 17.85 | 17.71 / 17.23 | 10.43 / 9.45 | 11.14 / 5.02 | 3.97 / 3.73 | 3.74, 3.23 |
| fc_C_2 | 74.39 / 75.7 | 64.55 | 9.84 | 18.59 / 17.44 | 17.74 / 17.07 | 10.21 / 9.46 | 10.89 / 4.93 | 3.75 / 3.48 | 3.59, 3.21 |
| fc_D_1 | 45.67 / 43.8 | 36.37 | 9.30 | 18.30 / 17.29 | 1.56 / 1.50 | 0.02 / 0.02 | 11.55 / 4.93 | 4.41 / 3.69 | 2.27, 1.98 |
| fc_D_2 | 45.67 / 43.5 | 36.45 | 9.22 | 18.30 / 17.30 | 1.52 / 1.47 | 0.02 / 0.02 | 11.69 / 4.94 | 4.37 / 3.80 | 2.24, 1.98 |

1. The main thread's cold functions on the hot list (`213e841`, kept). The
   three profiled windows of the stage before (`frame_windows/`, 1,407 look
   rounds together; `hot_list.py` now sums several) gave 141 functions at
   `--share 0.0002 --extra`, 10.9% of the main thread's lifted cycles in
   them; all 1,456 hot functions verified in their `/O2` form. fc_B against
   fc_A_1: 13.11-13.43 Presents a second against 12.62 (the stage before's
   traced runs of the probe builds: 12.31-12.71), the frame 75.5-77.0 ms against 81.0, the
   main thread's processor 65.6-66.7 ms a frame against 68.6, and 10.231-10.251
   ticks a second against 10.219: frames up beyond what fc_A_1 and the
   stage before's five traced runs of the probe builds spread over, ticks
   held. The render frame's own time fell 1.2 ms and the tick loop's 1 ms.
2. Linked import calls (`5681f9e`, reverted by `562efe9`). A linked site
   that called an import left to `run()`, and every linked caller around it
   returned too and was re-entered by `run()` at its return address; the
   main thread makes about 9,200 import calls a frame. With the site making
   the import's call itself (`run()`'s own code, moved into `import_call`),
   the run's transfers through `run()` fell from 436-460 M to 367-369 M, but
   fc_C against fc_B stayed within the spread: 13.31-13.44 against
   13.11-13.43 Presents a second, the frame 76.0 against 75.5-77.0 ms,
   10.240-10.263 against 10.231-10.251 ticks a second, W 51.9-52.9 against
   52.5-53.9 ms. The render frame's own time did not move (17.44-17.85 ms
   processor against 17.58-17.79), so the import calls' trips through
   `run()` are not where its time in `run()` goes. Reverted; the commit keeps
   the code.
3. Both admitted stand-ins on (`--native-on 1156d710 --native-on 11357e10`,
   on build new with item 2 on). fc_D against fc_C: 21.90 Presents a second
   against 13.31-13.44 (+63%), the frame 43-44 ms against 76, the main
   thread's processor 36.4 ms against 64.6-65.4; W 50.3-50.9 against
   51.9-52.9. Ticks: 10.216-10.217 a second
   against 10.240-10.263, below that spread, so by the rule they stay off
   by default (`g_native_default_off` unchanged). A tick took two frames at
   the median and three at the p90; every tick had a busy poll among the
   frames before it (107 of 107, against 9 of 107 in the other runs); no
   frame's time was cut (0 of 229): within the window the battle kept its
   clock. The difference in the
   window's rate is the lead it starts with: T - N at tick 280's pop was 255
   ms in both fc_D runs against 284-294 in all the others, and
   `pace_trace.py rule` over fc_D_1's R with every frame 43.5 ms gives 10.207
   ticks a second from a lead of 255 ms and 10.249 from 285, the same as over
   fc_C_1's R. Why the stand-ins' runs reach tick 280 with less lead is not
   established.

The rule over these runs' R (median 60.1-64.9 ms), every frame of one
length, ticks a second from a lead of 0 / 300 ms at tick 280: 76 ms 9.985 /
10.277; 63 ms 8.450-9.991 / 8.450-10.231 (at R itself: one frame a tick or
two, as each tick's R falls); 57 ms 8.42-9.03; 50 ms 9.554; 46 ms 9.983 /
10.247; 43.5 ms 9.999 / 10.249; 40 ms 9.981 / 10.288; 38 ms 9.985 / 10.277;
33.3 ms 9.979 / 10.266; 25 ms 10.000 / 10.288; 16.7 ms 9.996 / 10.284. So
frames between about 48 ms and R lose ticks, frames longer than R keep one a
tick, and frames of 46 ms or less keep ten a second. With the hot additions
alone the frame (75.5-77 ms) is still longer than R (62-64 ms): one frame a
tick. With the stand-ins on it is 43-44 ms, two frames a tick.

The cumulative table (Presents a second and ticks a second over ticks
280-387, the frame's median in ms):

| step | runs | Presents/s | ticks/s | frame ms | outcome |
|---|---|---|---|---|---|
| base (`da735a3`) | fc_A_1 (fc_A_2 and fc_A_3 void) | 12.62 | 10.219 | 81.0 | one base run in this stage; the stage before's traced probe-build runs 12.31-12.71 Presents/s |
| + the main thread's hot additions | fc_B_1, fc_B_2 | 13.11-13.43 | 10.231-10.251 | 75.5-77.0 | kept (`213e841`) |
| + linked import calls | fc_C_1, fc_C_2 | 13.31-13.44 | 10.240-10.263 | 76.0 | within the spread of the step before: reverted (`562efe9`) |
| + both stand-ins on (on the step before) | fc_D_1, fc_D_2 | 21.90 | 10.216-10.217 | 43.0-44.0 | ticks below the step before's spread: off by default |

#### A campaign end turn (lane r-campaign)

Two exclusive `profile_live.py` runs of `eb7d816` (lane q-worker's `65080a4`
on main's `0258ba9`; stand-ins off, `profile_live.py`'s default), Rome's
first turn ended by the clicks of lane m-campaign's `t4_next_turn` from a
fresh profile with its switches, a probe trace on (2026-12-02): from the
end-turn warning's tick to Rome's second turn 272.17 s with linked calls on
(the default; `live.exe` reports `linked calls: on`) and 272.36 s with
`--link 0`, run after it (`***ROUND TIME for AI was` 229.1 and 229.7), against
306.6 s in `97e7fd5`'s profile of lane q-lua's `7b29024` (one run each; the
first run's window had other lanes' compilers and a link for its first two
minutes, the second a link in its last 20 s; 18 and 17 of their frames were
made with the game's window behind another). Both runs agree with each other
and with `ce_id2` on the campaign identity check above. Linked calls change
the main thread's dispatch little in this window (dispatch loop and linked
calls 4.71% of its processor time on, 4.85% off): the call sites linked are
the battle worker's.

Where the main thread goes (`port/lifted_live/campaign_end_turn_profile_linked.tsv`,
the run with linked calls on; the main thread ran 97.0% of the window, so it
is the end turn's critical path): lifted code at `/Od` 52.8% of its processor
time, the runtime helpers that code calls 27.5% (`lift_r32` 7.9%,
`lift_sub32` 2.9%, `lift_add32` 1.7%, `lift_push32` 1.3%, `lift_pop32` 1.2%),
lifted code at `/O2` (the hot list) 13.0%, the dispatch loop 4.4%, the
Direct3D 11 bridge 1.4%, linked calls 0.4%, time before a wait 0.4%. It is
flat: the busiest function is 3.2% (`0x1156d710`, hot), and the main thread's
`/Od` functions with their helpers, 79.0% of it, spread over 1,758 functions:
the busiest 10 hold 15.4% of the main thread, 50 hold 41.3%, 100 hold 53.6%,
400 hold 72.2%. The lifted Lua (the functions of
`docs/lua_binding_audit_functions.tsv` but `0x116d1f30`) is 12.03% of the
main thread (13.93% in the AI's turns, Carthage's turn start to Rome's second
turn), against 13.95% and 15.83% in `97e7fd5`'s profile.

The first 45.6 s of the window, from the tick to Carthage's turn, are the
autosave (SavingGame at 471.8 s): 47.9% of the main thread's processor time
there is in the eleven functions sampled there that the inventory names
`lzfind_*` and `lzma_*` (the image's LZMA SDK encoder: its hash-chain match
finder, range coder and length and literal coders), and 20.8% more in
`0x10f57120` and `0x10f56480`, whose callers are only the encoder's
(`0x10f57120` is called from `lzma_enc_encode2` `0x10f57d00` at `0x10f57d1e`
and `0x10f57d87`, `0x10f56480` from `0x10f57120` at `0x10f5725f`) and which
call its functions; their names are not established. Together 30.5 s of processor time, 11.6% of the
main thread's in the whole end turn, and none in the AI's turns. The LZMA SDK
is third-party code: its route is the upstream release built natively, as
Lua's is, and the autosave's bytes are what the identity check would hold it
to.

## The game's code translated to x64 (`live.exe --x64 1`)

`scripts/lift/x64/translate.py` turns every instruction of the live build's functions (6,829,104 instructions of 93,107
functions) into x64 machine code, `generated/lifted/x64/game_x64.bin` (51.4 MB of code in a file of 106 MB, made in about 9 s; `build_live.py` makes
it again when `encode.py`, `translate.py`, the image, the functions, the probes or capstone's version change).
`live.exe --x64 1` runs that code in place of the lifted functions. It is off by default. It first ran in the game on
2026-12-22 ("In the game" below). It is a separate axis: nothing of the ledger, the lifted functions or their counts changes, and the
lifted functions stay the reference it is checked against and the fallback it uses.

It is not a decompilation. No source comes out of it, and it still needs the 32-bit address space below 4 GiB.

How it works (`encode.py` has the forms, `x64_rt.h` and `x64_stubs.asm` the ways in and out):

- Guest addresses are host addresses, so an instruction that does not touch ESP or FS keeps its operands, and 4,898,629
  of them become one instruction. EAX to EDI, XMM0-7, the x87 stack, MXCSR and the flags are the host's own; ESP is R15D,
  the thread's FS base R14, its `lift_ctx` R13, the map from guest to host addresses R12.
- A call pushes the guest's return address on the guest's stack and calls the target's code; after the return it checks
  that the guest came back to that address. Any other place (an exception, `longjmp`) leaves to `run()`.
- Imports are called from translated code (`x64_import_call`), through the same `import_call` as `run()`'s.
- 89 instructions have no form of their own, and an instruction that faults has changed nothing; both run in their
  lifted function. Page protections, guard pages and divide errors reach the guest that way.
- Every function reads a word as it is entered. `guest_interrupt` takes its page away, which is how a stop or a process
  exit reaches a thread in translated code.
- A probe (`probes.tsv`, `--log-at`) counts and reports as in the lifted build. One difference: a probed instruction that
  faults counts twice, once in each code.
- A call and a return end the life of the status flags, except at the 15 returns whose callers read them (`entries`
  below checks both that list and the three functions that read flags they are entered with).

`scripts/lift/x64/check_x64.py` checks it without starting the game. On 2026-12-21, on the build of `59bc305`:

| Check | What it does | Result |
| --- | --- | --- |
| `code` | disassembles the x64 code again and compares each instruction with rules written a second time, from the disassembly text | 6,829,104 instructions, 0 differences |
| `entries` | what the translation takes for granted about flags at calls and returns | holds |
| `step` | every instruction alone from random states, beside its lifted function | 0 differences in each of six rounds with different seeds |
| `calls` | every function run whole from random states, with everything it calls, and runs from every probe: the hits and the registers they see are compared too | 0 differences |
| `nest` | `calls`, with imports that call the game back, unwind past such calls and end the thread | 0 differences in 2.2 million runs |
| `stop` | every function leaves at its entry when the guest is to stop | 93,107 of 93,107 |
| `cases` | the 83,529 calls `--native-capture` recorded in the Pydna replay, run again from their recorded memory | 0 differences; 3,346 end both ways at memory the record does not hold |
| `mutants` | six translations with one deliberate mistake each | each found by `code` and by `step` or `calls` |
| `live` | `live.exe`'s own code (`test_x64_live.c` includes `live_main.c`) around the image's C runtime, started and used both ways: files, locales with an import that calls back, C++ throws and a second one inside the first, faults caught by `__except`, 288 threads, a stop with four of them running, `_exit`; and `--record`, ended by `--record-stop` | 0 differences, also with a guest call nested in every import; the 85,737 recorded import calls are the same, and so are the image's 2,098,567 dwords of data but for 51 that vary between any two runs, lifted or not |

How much of the code that is: `check_x64.py left --live-cov <file>` adds up what `step`, `calls`, `nest` and `cases` have
compared since the last build, and holds it against what a run executed. An instruction counts when it ran to its end in the
lifted C and in the x64 code with one result. That is 6,828,999 of the 6,829,104 instructions (99.998%), and all 1,519,358
of the worktree's recorded battle run (the last eight, indirect calls and jumps and aligned moves whose operands random
states seldom hit, by 1,500 rounds of `step --address` each). **This is not the ledger's coverage** ("live-gaps" above, 8.3% of a battle run unreached), which
holds the lifted C against the original's bytes on the processor in 32-bit mode, and it does not change that figure. What
it compares are two translations made by different rules; 2,853,052 instructions (610,886 of the battle's) have x64 code
that is the original's own bytes, and there the lifted C is held against the processor itself.

Random runs of whole functions reach 4.5 million of the 6.8 million instructions. `test_x64.c`'s header says what it leaves out and
counts: NaN payloads where the hot functions swap operands, the four leaf calls they run in place, and made-up control
flow no caller has.

Speed, on one performance core (time-stamp cycles; lifted functions with their linked calls, as in the game):

| Recorded calls of | Instructions per call | Lifted | x64 | Native stand-in |
| --- | ---: | ---: | ---: | ---: |
| `1156a650` | 10,098,540 | 37,824,641 | 1,311,761 | 1,253,731 |
| `11357e22` | 93,574 | 264,181 | 14,379 | 8,566 |
| `113e1550` | 7,388 | 18,740 | 2,557 | 3,042 |
| `1018ce70` | 1,925 | 5,279 | 474 | 603 |
| `1038a6a0` | 784 | 2,697 | 311 | 693 |
| `100ff8f0` | 458 | 1,340 | 196 | 113 |
| `1033fd90` | 273 | 935 | 201 | 287 |
| `11448b61` | 214 | 754 | 159 | 260 |

About 130 cycles of each x64 call are the way in and out, which calls between translated functions do not have. Over
647 runs of 500 instructions or more from random states it is 1.69 cycles per instruction against 9.45.

In the game (2026-12-22, `8b36b77` and after; one run each unless said; the lifted figures are the same build without
`--x64 1`, or the earlier run named):

| | `--x64 1` | lifted | the original |
|---|---|---|---|
| `compare_orig.py`: DLL start-up, `entry_point` to 100ed3c0 and to 1169b63d | 0 dwords differ; 61,265 and 61,471 import calls in the same order | the same | |
| Pydna replay, 388 ticks against `20261201_212129` | 388 identical | 388 identical | |
| the game's TIME TO FIRST FRAME, started to the menu | 8.7 to 9.5 s (five runs, 2026-12-22) | 79 s (2026-12-21) | 8.9 to 9.7 s (three runs) |
| the same, started into the Pydna replay | 12.7 to 14.1 s | | 11.9 and 13.5 s |
| the replay's battle, in front, 2560x1440 (`--dpi-aware 0`, the original's condition), 2026-12-23, `526de1f` | 186.6, 199.4, 195.4 and 185.7 a second (ticks 285-385) | not run | 209.0 and 210.2, launched in turns with the first two |
| the same, 2026-12-23 evening, `ce8ff55` (the sections' spin, the bridge's fast calls, the semaphore waker: below) | 226.1, 224.4, 227.5 and 224.4 a second; main's build `c6eb98f` in the same rounds 196.0, 198.9, 199.2, 198.9 | not run | 206.9 and 222.1, launched between the rounds |
| the same at 3840x2160 | 182.4 and 188.1; 134 and 140 on 2026-12-22, before the ring's length and the semaphores | 20.8 | it renders 2560x1440: it declares no DPI awareness |
| ticks a second in it | 10.05 | 7.8 (it lost the foreground) | 10.16 |
| a new campaign as Rome, left on its map (`run_original.py campaign`; `battle_ticks.py run --mode campaign --mode-arg main_rome`), in front, 2560x1440, 2026-12-23: the game's TIME TO FIRST FRAME | 20.7 and 20.5 s | not run | 21.5 s |
| frames a second on that map, over 60 s | 143.9; 147.1 with the waker | not run | 183.9 |
| campaign end turn, "ROUND TIME for AI" | 5.8 s | 217.4 s | not measured |
| the same end turn by `campaign_identity.py` (`docs/gameplay_identity.md`) | the lifted build's | the reference | not compared |
| options: resolution 2560x1440, and "Run in window" | both work; the desktop's mode is left as it was | not run | |

`session.py` routes whole with `--x64 1`: `frontend_pydna` (menu, battle, results, menu, quit, exit code 0; 135 s),
`custom_battle`, `campaign_end_turn`, `campaign_save`, `frontend_load` (that save from the menu), `campaign_from_menu` (a
new campaign and its first end turn), `campaign_battle` (a battle inside a campaign, back to the campaign). The main thread is what limits the battle's frames: it runs 85% of
the time, 45% of it translated code (a third of that one function, `0x1156d710`), 31% the Direct3D bridge, 11% import
shims (`profile_live.py`, ticks 280-387). `--x64 1` bypassed every
native stand-in in these runs.

The first custom battle crashed the run, by a defect of the runner that the lifted code's timing had hidden: a
reservation at a place already taken was granted (`26ed5df`).

Then four changes for speed (2026-12-22). The replay ran behind another program's window, where the graphics driver holds
the game to 30 frames a second (it waits inside Present), so what is compared is the main thread's processor cycles per
frame over ticks 285-385, read from outside the process; two runs each, one for all four together; the 388 ticks the
original's in every run:

| `--x64 1` with | main thread, million cycles a frame | whole process |
|---|---|---|
| all four on | 30.7 (30.6-30.7, three runs) | 99 |
| `--x64-native 0` | 34.7 | 97 |
| `--d3d11-speed 0` | 33.0 | 95 |
| `--import-fast 0` | 31.3 | 114 |
| `--d3d11-exact-range 0` | 28.6 (27.8-29.4) | 94 |
| `--one-wait 1` | 30.2 | 96 |
| all four off | 36.2 (one run) | 106 |

The exact range, which then copied all of the range the game had locked, cost more than it saved. It was safe: `--d3d11-exact-range check` compared
187,841 locked ranges of the replay and found nothing written outside one, and `--d3d11-check-unmaps 1` found no byte of
122,330 Unmaps different on the GPU. With the window in front (two runs) the battle made 134 and 140 frames a second,
at 19.9 million main-thread cycles a frame, 39% of them translated code, 27% the Direct3D bridge, 18% import shims
(most of it semaphores made and released) and 12% waits.

Two more, later the same day, both on by default and in both modes:

- `--d3d11-exact-range 1` copies less. In 145 frames of the battle the bridge's Unmaps copied 1,620 MB of whole
  shadows and 998 MB of written pages. Most of it was not needed: after a `WRITE_DISCARD` map what the game did not
  write is undefined, and it wrote 1% of the 5.6 MB texture it discards once a frame and 85.8 MB of the 513 MB of its
  discarded vertex buffers (it says which: the range it locks); and of the ranges it locks in the `WRITE_NO_OVERWRITE`
  maps of its 30 MB ring, 155 KB on average, it writes 10 KB. Now the first is copied by page as written, the second by its
  range, and the third by the written pages inside the range, without the guarded regions. The main thread took 27.3
  million cycles a frame against 28.8 with 0 (three runs each, behind another window, ticks 285-385; 388 ticks the
  original's in each). `check` compared 302,733 locked ranges, those of the `WRITE_DISCARD` maps among them: 0 written
  outside. `--d3d11-check-unmaps 1` fills what a discard leaves undefined with 0xcc and compares the rest.
- `--view-read 1` reads a view of a file mapped for reading with `ReadFile` straight into guest memory, in place of
  mapping it on the host, copying it and unmapping it: 43,900 views and 2.7 GB in a run, 0.87 s in place of 1.60. The
  first frame came at 13.9 s against 14.6 with 0 (four runs each, 13.8-14.0 and 14.4-14.8). The runner keeps a handle
  of its own on such a file while the guest's mapping object lives, so a guest open that shares the file with nobody
  would fail in that time; the game makes none in these runs.

Then two for what the profile of that build showed, 1,037 samples of the main thread in the battle: 20% in
ReleaseSemaphore, CreateSemaphoreA and CloseHandle, 7.5% in listing the pages written of the 30 MB vertex ring.
Both ran in the game on 2026-12-23 (`526de1f`): 388 ticks the original's in each of 20 runs. The ring's length was
used by 165,806 of 286,802 Unmaps, `--d3d11-exact-range check` found 0 written outside a range, and
`--d3d11-check-unmaps 1` found no byte that differs in 41,583 Unmaps. The main thread, behind another window, ticks
285-385, three runs each in turns:

| `--x64 1` with | main thread, million cycles a frame | whole process |
|---|---|---|
| neither (the build before) | 24.6 (24.4-24.7) | 77 |
| the ring's length (`--fast-sem 0`) | 22.3 (22.1-22.5) | 75 |
| both | 21.3 (21.2-21.4) | 72 |
| both, `--sem-spin 5000` / `20000` / `60000` | 21.3 / 21.1 / 21.0 | 77 / 85 / 101 |

So `--sem-spin` stays 0: what the main thread gains is within 1.4%, and the workers burn up to 40% more.

- The vertex ring says itself how much was written. `0x1139a1a0` makes it (vtable `0x118b5698`, the buffer's wrapper at
  +0x10, 30 MiB at +0x14, the offset of the next write at +0x1c), and the 37 places that write to it add count times
  stride to that offset before they unlock. The bridge finds the ring from the stack at a buffer's first Maps, checks
  vtable, capacity, resource and offset at every Map, and at the Unmap copies from the offset locked to the offset
  reached, without `GetWriteWatch` and without the page faults that follow its reset. When anything does not fit it
  copies the written pages as before. Part of `--d3d11-exact-range 1`; `check` holds the same length against what
  changed. `test_d3d11_bridge.c` `test_ring_of`: eight ways for a ring to be wrong, each falling back; seven deliberate
  errors in the lookup, all caught (the test without its window parts).
- `--fast-sem 1` (the default) keeps a semaphore without a name in the process (`live_sync.c`). A parallel loop of the
  game (`0x1012e5a0` and its like) makes a semaphore in every job, which nothing waits on, one for its end, and releases
  one for every worker thread whether it sleeps or not (`0x11386330`). Now only a release that finds a thread asleep,
  and the sleep itself, call Windows. `--sem-spin N` lets an INFINITE wait look for a count for N time-stamp ticks before it
  sleeps (0, the default). `WaitForMultipleObjects` and `DuplicateHandle` of such a semaphore stop the run; the image
  waits on several objects in two places, for the standard input with libcurl's socket event (`0x10f36900`) and for events
  (`0x1167c9e0`), and duplicates only the CRT's files. `check_sync.py` runs
  them beside Windows' own, the loop pattern and a close under a sleeper among the cases: 1,110 values the same. A
  review found that a timed wait could lose the post it was promised to a later sleeper and then wait without limit; it
  now looks at both in turn (`shim_sem_handover_check` holds a release at that point). 13 deliberate errors, all caught.

Then the bridge's own work on the calls the game makes most (`--d3d11-fast-calls 1`, the default; 0 is the
build before). The battle makes about 640 Map/Unmap pairs and 3,700 context calls a frame, and the bridge was 16.5%
of the main thread's processor time there in a profile of 2026-12-23 (window in front). Shares of that thread's
cycles in that profile for what this changes (the shares are of whole items, of which the change removes a part:
`b11_lookup`'s includes Map's look at its resource, about 0.5%, which stays; the import test still looks at every
argument while a shadow is guarded, and saves the call):

- A Map record is reused from a list of its thread's (at most 8) instead of allocated and freed each time
  (`_malloc_base` under Map: 0.73%).
- The host pointer behind a guest object is kept per thread (2,048 entries, direct-mapped) instead of looked up
  under the bridge's critical section by every call (`b11_lookup`: 3.39%). An entry answers only while no object has
  been retired since it was read (`b11_retire`, the one place an entry loses its pointer, moves a generation) and the
  interface asked for is the object's or one it derives from. Map's look at its resource, which also reads the kept
  facts, goes the old way.
- Every import call looks for an argument inside the guarded shadows with an inline range test and calls
  `d3d11_bridge_before_import` only when there is one (0.84%).
- Unmap reads the clock three times only while calls are counted (`--import-times`, whose report alone reads those
  times).

Behind other windows the Pydna replay's ticks 0-387 are the original's with 1, with 0, with `--d3d11-exact-range
check` (246,452 locked ranges, 0 written outside one) and with `--d3d11-check-unmaps 1` (120,582 Unmaps compared,
none with a byte that differs). `test_d3d11_bridge.c` (without its window tests, both builds): 12 deliberate errors,
each caught, and four more that a second reader found passing (the cache answering or a record kept with the switch
off, the cache never filled): the test now looks at the cache's entry and the list's length with the switch on and off.

In front (2560x1440, ticks 285-385, four rounds in turns, 2026-12-23): 208.7 frames a second with the fast calls
(204.8 to 210.9) against 199.6 without (198.9 to 200.4), the main thread at 12.67 against 13.25 million cycles a
frame. How many of the cache's looks hit is not counted.

Looked at and left as they are: Map and Unmap each still take the critical section once for the list of open maps,
and Unmap and its copies still add to shared counters with interlocked instructions.

Two switches change how the runner answers the game's calls, in both modes:
`--import-fast` (1, the default) counts import calls per thread instead of in one shared counter per import, and lets
`CloseHandle` run without the runner's lock except for a mapping pseudo-handle. `--one-wait 1` (off by default) asks
Windows for the one object of an `INFINITE` wait that is not alertable, alertably, instead of for it and the stop event;
the stop wakes such a thread with an APC (`live_sync.c`, `stop_waits`). A user APC that something else queues to it
runs during that wait, which it would not on Windows.

### A contended critical section is spun on first (`--cs-spin`, `--sem-spin-main`)

The shim's `EnterCriticalSection` put a thread to sleep the moment another held the section; Windows spins first, for
the count in the section's `SpinCount` field. The job pool is where that shows: its threads (loop `0x1137f700`, 23 of
them in the profiled battle) each enter the queue's section at `pool+0x24` (`0x1137f74c`) at every wake and every job.
The pool's constructor makes it with `InitializeCriticalSection` (`0x113565f6`), so its count is Windows' default, 2000.
The suspicion is that the sleeps and wakes are part of the main thread's longer wait at the joins of the game's
parallel loops. Now `--cs-spin 1` (the default) spins for the section's own count, `0` never (the behaviour before), `N > 1`
at most N, and N where the count is 0. A spinner is not registered in `LockCount`; it takes a free section, or a
wake-up nobody has taken yet, as a running thread may on Windows. Taking the wake-up makes it the owner, and it counts
itself afterwards, so the other spinners spin on; registering first turned all of them into sleepers as soon as the one
ahead of them had the wake-up. Windows' dynamic adjustment of the count is not
copied. The run's report has the entries that found a section taken, how many got it after a spin and how many slept,
the five most contended sections, and the main thread's sleeps in semaphore waits and in critical sections.
`--sem-spin-main N` is `--sem-spin` for the main thread alone (0, the default: off).

`check_sync.py` runs the critical section and condition variable scenarios with `--cs-spin` 1, 0 and 200000 against
Windows, a new one with 16 threads on three sections, and checks of the shims alone (spinner unregistered, the cap, the
stop, a wake-up taken by a spinner at once, four spinners behind one sleeper, a long sleep counted once in its own
section's row, the main thread's look and sleep counts): 1,562 values the same, 30 of 30 deliberate errors caught.

In replays behind other windows or in front of them the ticks did not differ from the original's (`--cs-spin 1` twice,
`0` once, `--sem-spin-main 20000` once; `compare` calls the comparison void because the recorded run's preferences and
command line differ). The runs fall in two regimes, about 5 ms a frame in two of them and held at 33 ms in the other
two, so counts and milliseconds compare only within one. The 5 ms pair is `--cs-spin` 1 against 0, one run each:
11,129 of 1,382,661 contended entries slept against 810,134 of 1,712,619, and the main thread slept 1.1 ms in critical
sections against 270 ms, but 1.38 s against 1.33 s in semaphore waits, and the run made 2,466 frames against 2,453
(median 5.22 ms in both). The section with the pool's count (`SpinCount` 020007d0, the most contended in every run)
slept on 1.0% of its entries with the spin and 48% without. That is one pair on a shared machine, not a speed
measurement, but it gives no sign that the sleeps on sections were what the joins waited for. `--cs-spin 0` is not
quite the build before: the counters and the look at the owner stay.

In front (2560x1440, ticks 285-385, four rounds in turns, 2026-12-23): 208.7 frames a second with `--cs-spin 1`
(204.8 to 210.9) against 206.1 with 0 (204.5 to 207.6); the main thread's cycles a frame are the same (12.67 and
12.70 million), the time it is blocked 0.82 against 0.87 ms a frame, the process's cycles 57.2 against 59.5 million.
A gain of about 1%, inside the spread of single runs; the default stays 1, as Windows does it.

### The pool's wake-ups from a thread of the runner's (`--sem-waker`, on by default)

A parallel loop's dispatcher, the main thread in the battle, releases the semaphore of each of the pool's 23 threads
(`0x11386330`) before it starts on the loop's jobs itself, about 650 releases a frame. Each one that finds its thread
asleep is a call into Windows, and those calls were 17.8% of the main thread's cycles in the profile of 2026-12-23
(window in front). With `--sem-waker 1` a thread that serves several sleepers in a row (posts less than 100,000
time-stamp ticks apart) makes the first `--sem-waker-own N` (1) itself and hands the others to the waker, a thread
of the runner's that makes them. The count is given at once, as before; only the sleeper's wake-up comes from another
thread. A served sleeper keeps its place until it has its post, and the host semaphore stays with the place, so a
late post finds the right sleeper (the rule the semaphores already had for the gap between the count and the post).
The posts wait in a ring of 4,096; a release that finds it full makes its posts itself.

`check_sync.py` runs the semaphore scenarios with the default, with every wake-up through the waker
(`--sem-waker-own 0`), the same with a ring of 2 so that releases find it full, and with `--sem-waker 0`, and one check
of a wake-up handed over while the waker is on its way to sleep: 11 deliberate errors in the waker, each caught.
The Pydna replay's ticks 0-387 are the original's with the default, with `--sem-waker-own 0` and with `--sem-waker 0`.

In front (the same four rounds): 225.6 frames a second with the waker (224.4 to 227.5; `--sem-waker-own 0`: 223.4)
against 208.7 without, the main thread at 11.39 against 12.67 million cycles a frame, the process at 64.3 against
57.2 (the waker's own calls and the workers' earlier starts). The original in that session: 206.9 and 222.1, and
209.0 and 210.2 that morning. On the campaign map, where the pool does little, 147.1 against 143.9 (one run each).

### One function as native C (`--x64-native`, on by default)

The texel loop of `0x1156d710` runs in `port/native/tile_feedback.h` in place of its translated code. `x64_rt.h` puts an
INT3 at its two resume points after the map call (`0x1156d749`, `0x1156d87c`), `run()` calls the core there, and
translated code goes on at the address the core hands back. A row of `g_x64_natives` is one function; there is one. The
core applies a run of equal texels in one step (the recorded frame: 960 x 540 texels, mean run 39.7). After a push that
grows the array the rest of that call runs translated. `--x64-native 0` turns it off. Without `--x64 1` the same core,
with its run step, is the `1156d710` stand-in, on by default (`--native-skip 1156d710` turns that off). Measured 2026-12-22 on one core,
the function alone, both ways in `test_x64.exe` (`check_x64.py nativebench`): the recorded frame 1,804 us translated and
266 us native (6.8x), a made-up one 1,355 and 292 us (4.6x); in the game, the table above. `check_x64.py native` compares
it with the translated code from 2,000 made-up states and the recorded calls at those two points (0 differences);
`test_native32` and `test_native64` hold the core to the original's bytes and the lifted function (`<image> tiles`).

Tried and not kept, each correct and without a measurable gain; each is a tag of the repository it was made in:

- `archive/x64-import-stubs-*`: `TlsGetValue`, `GetLastError`, `GetCurrentThreadId` and the critical sections in
  assembler.
- `archive/x64-grid-walk-*`: `0x1018ce70` four cells at a time, entered through a call written over the poll at a
  function's entry. 0 differences in 20,000 made-up and 10,205 recorded calls, 1.03 us a call against 0.41; the first
  frame at 12.7 s with it and 12.8 without. Its 1.9 s of processor time in loading are spread over 16 threads that run
  at once, 0.12 s of the wait: read `samples.tsv` by thread before choosing a function for the loading time.

Not done: the gate with `--x64 1`; `--max-insns`, `--trace`, `--profile-top`, `--cov-out`, `--native-capture`, `--lua-native` and `--lua-trace`, which
`--x64 1` refuses. `profile_live.py -- --x64 1` profiles translated code (`check_x64.py profile` checks the sampler), and
`compare_orig.py --x64 1` and `compare_orig.py --entry --x64 1` hold its start-up to the original's.

## Mutation audit

`scripts/lift/mutation_audit.py` measures what these tests would notice by
breaking the tools on purpose. A mutant is one small semantic change to a tool
source, of the kind a wrong translation rule would be (not a crash):
`(file, exact old text, new text)`. There are 85: 38 in the lifter
(`ops/*.py` 36, `lifter.py` 1, `meta.py` 1), 42 in the runtime (`lift_rt.c`
38, `lift_rt.h` 4) and 5 in the comparison (`batch_verify.py`).
`mutation_audit.py list` prints them and checks that every old text occurs
exactly once.

`mutation_audit.py run` takes one mutant at a time: apply it, check that the
source still builds, run the layers, record, restore. The restore is in the
exit path of a context manager, a journal under `generated/lifted/mutation/`
lets the next start undo a mutant that a killed process left applied, and
after every mutant `git diff --quiet HEAD` over the tool sources must hold or
the run stops. Objects and bytecode built from a mutated source are removed on
both edges, and `driver.py clean` runs after every mutant.

| Layer | What runs |
| --- | --- |
| unit | `scripts/test_lift_driver.py` |
| gate | `scripts/test_lift_ledger.py`. It fails for every mutant, because the committed ledger names the source hashes. That detects a change, not an error, so it is recorded but never counted as a kill |
| flags, vectors, synthetic | the stages of `selftest_lift.py --no-real` |
| real | the `real` stage, only for a mutant the stages above and `selftest_e2e.py` let through (it has no expected values: two runs must agree and no trial may be a harness failure) |
| e2e | `selftest_e2e.py`: `events`, `core`, `fp`, `kinds`, `canary` |
| sample | `driver.py run --smallest 4000 --stride 3000 --workers 8`: 6,844 functions, all `verified` with the unmutated tools |
| targeted | when fewer than 40 sampled functions contain the mutated form: the same driver run over up to 400 functions of the whole inventory that contain it, and over the same list with the unmutated tools |

For every mutant the audit also determines which instructions carry the
mutated form. For a lifter mutant these are the instructions whose generated C
(with the bytes of the thunks it names) differs between the unmutated and the
mutated lifter, narrowed by a pattern where the change is wider than the
error. For a runtime mutant they are the instructions whose generated C
matches a pattern given with the mutant, usually the call of the changed
helper. With the coverage bitmaps of the unmutated run this gives, per mutant,
the functions that *contain* the form, those in which a matching trial
*executes* it, and those that *detect* the mutant (leave `verified`).

### Result

Measured on the tools of commit `1175b42`, 2026-11-25, reference CPU as in
`port/lifted/manifest.json`. "First pass" is the self-tests as they were
before the audit. Four mutants (`pushfd_if_clear`, `stub_fp_push_not_loaded`,
`simd_gpr_result_not_stored`, `x87_store_not_committed`) were re-anchored
afterwards on the text that the YMM, x87-environment and input-override
changes left around them; the change each makes is the same. On the merged
tools (the ledger of 2026-11-28) the self-test layers were run again
(`run --layers unit,lift,e2e`, 20 minutes): all 85 mutants fail at least one
self-test (`selftest_lift.py` 80, `selftest_e2e.py` 52,
`test_lift_driver.py` 2) and the gate trips for all 85. The driver layers
(`sample`, `targeted`) and the tables below were not run again.

| family | mutants | fail a self-test | with the added cases | noticed by a driver run | sample functions with the form that leave verified |
| --- | --- | --- | --- | --- | --- |
| operands | 6 | 6 | 6 | 6 | 979 / 1585 = 61.8% |
| memory | 1 | 1 | 1 | 0 | 0 / 6283 = 0.0% |
| extension | 4 | 4 | 4 | 4 | 78 / 283 = 27.6% |
| stack | 11 | 8 | 11 | 9 | 2393 / 5794 = 41.3% |
| call/stub | 8 | 7 | 8 | 8 | 7632 / 11862 = 64.3% |
| metadata | 1 | 1 | 1 | 0 | 0 / 1443 = 0.0% |
| control flow | 2 | 1 | 2 | 1 | 0 / 47 = 0.0% |
| arith/flags | 9 | 9 | 9 | 6 | 242 / 9805 = 2.5% |
| mul/div | 6 | 6 | 6 | 4 | 54 / 441 = 12.2% |
| shift/rotate | 7 | 7 | 7 | 5 | 55 / 459 = 12.0% |
| bit/exchange | 5 | 5 | 5 | 4 | 3 / 13 = 23.1% |
| condition | 6 | 4 | 6 | 5 | 153 / 669 = 22.9% |
| string | 6 | 3 | 6 | 5 | 5 / 66 = 7.6% |
| x87/SSE thunk | 8 | 6 | 8 | 6 | 123 / 934 = 13.2% |
| comparison | 5 | 2 | 5 | 0 | - |
| all | 85 | 70 | 85 | 63 | 11717 / 39684 = 29.5% |

- First pass: 70 of 85 mutants fail at least one self-test (`unit` 2,
  `flags` 24, `vectors` 40, `synthetic` 35, `e2e:events` 13, `e2e:core` 28,
  `e2e:fp` 11, `e2e:kinds` 4; a mutant can fail several). The `real` stage ran
  for the 17 mutants that passed every other stage of both self-tests and
  failed for none of them. The gate tripped for all 85.
- Of the 80 mutants that change a translation, 63 are noticed by at least one
  function of the sample or of the targeted run. The 5 comparison mutants
  cannot be: a weaker comparison shows only as fewer mismatches.
- 55 mutants are caught by self-tests and driver, 15 by self-tests alone, 8 by
  the driver alone, and 7 by nothing.
- With the cases added by the audit (below), all 85 fail at least one
  self-test.

Of the sampled functions that contain a mutated form, how many detect the
mutant? Over the 69 mutants whose form occurs in a sampled function:

| Set | function-mutant pairs that contain the form | a matching trial executes it | detect | detect, of those that execute |
| --- | --- | --- | --- | --- |
| whole sample | 39,684 | 34,880 (87.9%) | 11,717 (29.5%) | 11,713 of 34,880 (33.6%) |
| stride part (3,000 functions) | 35,168 | 30,364 (86.3%) | 11,551 (32.8%) | 11,547 of 30,364 (38.0%) |
| targeted runs (34 mutants) | 6,737 | 3,782 (56.1%) | 1,570 (23.3%) | 1,569 of 3,782 (41.5%) |

Per mutant the detecting fraction of the sample has median 21.6% and mean
30.0%, and for 18 of the 69 mutants no sampled function detects it. The
fraction depends on what the error changes: a wrong address, stack slot or
call record is seen by most functions that execute it (operands 61.8%,
call/stub 64.3%), a wrong flag almost never (arith/flags 2.5%), because most
flag results are written again before anything reads them.

| mutant | family | self-tests that fail | with the added cases | sample: left verified / contain (execute) | stride part | targeted | image functions | verdict |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| ea_scale_as_shift | operands | vectors, synthetic, e2e:core | vectors, synthetic, e2e:core | 506 / 849 (672) | 503 / 846 (669) | - | 22197 | killed: self-tests and driver |
| ea_disp8_zero_extended | operands | vectors, synthetic, e2e:core | vectors, synthetic, e2e:core | 258 / 360 (270) | 257 / 359 (269) | - | 9918 | killed: self-tests and driver |
| ea_fs_base_dropped | operands | synthetic, e2e:events, e2e:kinds | synthetic, e2e:events, e2e:kinds | 93 / 103 (93) | 93 / 103 (93) | - | 2710 | killed: self-tests and driver |
| reg16_write_zero_extends | operands | flags, vectors, synthetic, e2e:core | flags, vectors, synthetic, e2e:core | 88 / 161 (130) | 83 / 156 (125) | - | 4122 | killed: self-tests and driver |
| reg8h_read_as_low | operands | vectors | vectors | 18 / 57 (22) | 18 / 57 (22) | - | 1584 | killed: self-tests and driver |
| reg8h_write_clears_upper | operands | vectors | vectors | 16 / 55 (22) | 16 / 55 (22) | - | 1503 | killed: self-tests and driver |
| fault_addr_first_byte | memory | synthetic, e2e:core, e2e:fp | synthetic, e2e:core, e2e:fp | 0 / 6283 (6283) | 0 / 2927 (2927) | - | 79487 | killed: self-tests only |
| movsx_as_movzx | extension | vectors | vectors | 9 / 21 (14) | 8 / 20 (13) | 99 / 400 (203) | 546 | killed: self-tests and driver |
| movzx_as_movsx | extension | vectors, synthetic, e2e:core | vectors, synthetic, e2e:core | 67 / 237 (133) | 66 / 236 (132) | - | 7140 | killed: self-tests and driver |
| cdq_as_zero | extension | vectors | vectors | 1 / 11 (6) | 1 / 11 (6) | 56 / 340 (178) | 340 | killed: self-tests and driver |
| cwde_as_zero_ext | extension | vectors | vectors | 1 / 14 (5) | 1 / 14 (5) | 60 / 330 (147) | 330 | killed: self-tests and driver |
| push_moves_esp_first | stack | synthetic, e2e:core | synthetic, e2e:core | 553 / 983 (754) | 553 / 983 (754) | - | 26840 | killed: self-tests and driver |
| push_fault_esp_moved | stack | synthetic, e2e:core | synthetic, e2e:core | 1 / 2546 (2496) | 1 / 2522 (2472) | - | 67761 | killed: self-tests and driver |
| push_imm8_zero_extended | stack | synthetic, e2e:core | synthetic, e2e:core | 40 / 58 (40) | 40 / 58 (40) | - | 1354 | killed: self-tests and driver |
| push_esp_new_value | stack | none | synthetic, e2e:core | 9 / 13 (9) | 9 / 13 (9) | 163 / 363 (163) | 363 | killed: driver only; now killed by synthetic, e2e:core |
| push_mem_esp_after_decrement | stack | none | synthetic, e2e:core | 443 / 598 (446) | 443 / 598 (446) | - | 16196 | killed: driver only; now killed by synthetic, e2e:core |
| pop_mem_addr_before_pop | stack | synthetic, e2e:core | synthetic, e2e:core | 0 / 0 (0) | 0 / 0 (0) | - | 0 | killed: self-tests only |
| ret_n_ignored | stack | synthetic, e2e:core | synthetic, e2e:core | 1315 / 1533 (1314) | 1232 / 1450 (1231) | - | 39201 | killed: self-tests and driver |
| leave_pops_from_esp | stack | synthetic, e2e:core | synthetic, e2e:core | 23 / 25 (23) | 23 / 25 (23) | 363 / 398 (365) | 551 | killed: self-tests and driver |
| pushfd_if_clear | stack | synthetic, e2e:events, e2e:core | synthetic, e2e:events, e2e:core | 1 / 1 (1) | 1 / 1 (1) | 4 / 4 (4) | 4 | killed: self-tests and driver |
| lahf_bit1_clear | stack | vectors | vectors | 8 / 37 (14) | 8 / 37 (14) | 121 / 400 (201) | 1116 | killed: self-tests and driver |
| popfd_id_bit_fixed | stack | none | synthetic, e2e:core | 0 / 0 (0) | 0 / 0 (0) | - | 0 | SURVIVED; now killed by synthetic, e2e:core |
| stub_pop_bytes_ignored | call/stub | synthetic, e2e:events, e2e:core | synthetic, e2e:events, e2e:core | 1161 / 1438 (1164) | 1147 / 1424 (1150) | - | 38483 | killed: self-tests and driver |
| stub_ecx_edx_swapped | call/stub | synthetic, e2e:events, e2e:core, e2e:fp, e2e:kinds | synthetic, e2e:events, e2e:core, e2e:fp, e2e:kinds, e2e:canary | 2132 / 2431 (2192) | 2109 / 2408 (2169) | - | 64981 | killed: self-tests and driver |
| stub_counter_stuck | call/stub | synthetic, e2e:events, e2e:core | synthetic, e2e:events, e2e:core | 1593 / 2431 (2192) | 1593 / 2408 (2169) | - | 64981 | killed: self-tests and driver |
| stub_fp_push_not_loaded | call/stub | synthetic, e2e:events, e2e:core, e2e:fp, e2e:kinds | synthetic, e2e:events, e2e:core, e2e:fp, e2e:kinds | 59 / 99 (59) | 59 / 99 (59) | - | 2610 | killed: self-tests and driver |
| call_stack_words_shifted | call/stub | synthetic, e2e:events, e2e:core, e2e:fp, e2e:kinds | synthetic, e2e:events, e2e:core, e2e:fp, e2e:kinds, e2e:canary | 2185 / 2431 (2192) | 2162 / 2408 (2169) | - | 64981 | killed: self-tests and driver |
| call_fx_not_captured | call/stub | synthetic, e2e:events, e2e:core, e2e:fp | synthetic, e2e:events, e2e:core, e2e:fp | 223 / 2431 (2192) | 223 / 2408 (2169) | - | 64981 | killed: self-tests and driver |
| call_target_read_after_push | call/stub | none | synthetic, e2e:core | 279 / 601 (381) | 278 / 600 (380) | - | 15164 | killed: driver only; now killed by synthetic, e2e:core |
| cpuid_ecx_not_written | call/stub | synthetic, e2e:events, e2e:core | synthetic, e2e:events, e2e:core | 0 / 0 (0) | 0 / 0 (0) | 3 / 4 (3) | 4 | killed: self-tests and driver |
| meta_pop_bytes_zero | metadata | synthetic, e2e:events, e2e:core | synthetic, e2e:events, e2e:core | 0 / 1443 (1443) | 0 / 1429 (1429) | - | 38638 | killed: self-tests only |
| fallthrough_goto_missing | control flow | none | synthetic, e2e:core | 0 / 0 (0) | 0 / 0 (0) | 1 / 1 (1) | 1 | killed: driver only; now killed by synthetic, e2e:core |
| jmp_indirect_no_dispatch | control flow | synthetic, e2e:events, e2e:core | synthetic, e2e:events, e2e:core | 0 / 47 (26) | 0 / 47 (26) | - | 1167 | killed: self-tests only |
| adc_ignores_carry | arith/flags | flags, vectors | flags, vectors | 1 / 8 (3) | 1 / 8 (3) | 38 / 193 (117) | 193 | killed: self-tests and driver |
| sbb_ignores_borrow | arith/flags | flags, vectors | flags, vectors | 53 / 82 (58) | 52 / 81 (57) | - | 2094 | killed: self-tests and driver |
| inc_sets_cf | arith/flags | flags, vectors | flags, vectors | 0 / 621 (312) | 0 / 612 (303) | - | 15779 | killed: self-tests only |
| dec_sets_cf | arith/flags | flags, vectors | flags, vectors | 0 / 156 (79) | 0 / 152 (75) | - | 3788 | killed: self-tests only |
| neg_keeps_cf | arith/flags | flags, vectors | flags, vectors | 41 / 76 (49) | 40 / 75 (48) | - | 2122 | killed: self-tests and driver |
| add_af_cleared | arith/flags | flags, vectors | flags, vectors | 1 / 2114 (1832) | 1 / 2009 (1727) | - | 53787 | killed: self-tests and driver |
| parity_low_nibble | arith/flags | flags, vectors | flags, vectors | 10 / 2818 (2802) | 10 / 2434 (2418) | - | 65310 | killed: self-tests and driver |
| sub_of_as_add | arith/flags | flags, vectors | flags, vectors | 136 / 2156 (2115) | 132 / 1930 (1889) | - | 50944 | killed: self-tests and driver |
| logic_cf_not_cleared | arith/flags | flags, vectors | flags, vectors | 0 / 1774 (1583) | 0 / 1740 (1549) | - | 46892 | killed: self-tests only |
| imul3_uses_dst | mul/div | vectors | vectors | 46 / 73 (46) | 43 / 70 (43) | - | 2109 | killed: self-tests and driver |
| imul_flags_never_overflow | mul/div | flags, vectors | flags, vectors | 0 / 124 (75) | 0 / 121 (72) | - | 3504 | killed: self-tests only |
| mul32_edx_not_written | mul/div | flags, vectors | flags, vectors | 6 / 15 (6) | 6 / 15 (6) | 213 / 400 (222) | 536 | killed: self-tests and driver |
| div32_ignores_edx | mul/div | flags, vectors | flags, vectors | 1 / 113 (49) | 1 / 113 (49) | - | 2781 | killed: self-tests and driver |
| div32_zero_check_missing | mul/div | flags, vectors, synthetic, e2e:events, e2e:core | flags, vectors, synthetic, e2e:events, e2e:core | 1 / 113 (49), 1 of them uncomparable | 1 / 113 (49), 1 of them uncomparable | - | 2781 | killed: self-tests and driver |
| idiv32_negative_overflow_unchecked | mul/div | flags, vectors | flags, vectors | 0 / 3 (2) | 0 / 3 (2) | 0 / 89 (42) | 89 | killed: self-tests only |
| sar_as_shr | shift/rotate | flags, vectors | flags, vectors | 51 / 160 (63) | 51 / 160 (63) | - | 5017 | killed: self-tests and driver |
| shl_count_mask_63 | shift/rotate | flags, vectors | flags, vectors | 3 / 11 (8) | 3 / 11 (8) | 88 / 400 (231) | 523 | killed: self-tests and driver |
| shr_cf_off_by_one | shift/rotate | flags, vectors | flags, vectors | 1 / 283 (133) | 1 / 281 (131) | - | 7712 | killed: self-tests and driver |
| shr_zero_count_sets_flags | shift/rotate | flags, vectors | flags, vectors | 0 / 4 (2) | 0 / 4 (2) | 0 / 138 (95) | 138 | killed: self-tests only |
| rol_as_ror | shift/rotate | vectors | vectors | 0 / 0 (0) | 0 / 0 (0) | 12 / 27 (15) | 27 | killed: self-tests and driver |
| rol_cf_from_msb | shift/rotate | flags, vectors | flags, vectors | 0 / 0 (0) | 0 / 0 (0) | 0 / 27 (15) | 27 | killed: self-tests only |
| shld_fills_from_low_bits | shift/rotate | flags, vectors | flags, vectors | 0 / 1 (1) | 0 / 1 (1) | 11 / 25 (15) | 25 | killed: self-tests and driver |
| bt_mem_index_wraps | bit/exchange | synthetic, e2e:core | synthetic, e2e:core | 0 / 0 (0) | 0 / 0 (0) | 2 / 2 (2) | 2 | killed: self-tests and driver |
| bsr_zero_clears_dst | bit/exchange | flags, vectors | flags, vectors | 0 / 0 (0) | 0 / 0 (0) | 0 / 23 (14) | 23 | killed: self-tests only |
| xchg_one_sided | bit/exchange | vectors, synthetic, e2e:core | vectors, synthetic, e2e:core | 0 / 3 (0) | 0 / 3 (0) | 36 / 62 (39) | 62 | killed: self-tests and driver |
| xadd_src_gets_sum | bit/exchange | vectors, synthetic, e2e:core | vectors, synthetic, e2e:core | 3 / 10 (6) | 3 / 10 (6) | 74 / 191 (94) | 191 | killed: self-tests and driver |
| cmpxchg_no_acc_load | bit/exchange | vectors | vectors | 0 / 0 (0) | 0 / 0 (0) | 1 / 5 (3) | 5 | killed: self-tests and driver |
| jcc_ja_as_jae | condition | vectors | vectors | 12 / 131 (75) | 12 / 131 (75) | - | 3910 | killed: self-tests and driver |
| setcc_a_as_ae | condition | vectors | vectors | 5 / 17 (9) | 4 / 16 (8) | 43 / 400 (148) | 507 | killed: self-tests and driver |
| cmov_l_as_le | condition | none | vectors | 0 / 7 (3) | 0 / 7 (3) | 7 / 228 (112) | 228 | killed: driver only; now killed by vectors |
| cc_l_ignores_of | condition | flags, vectors | flags, vectors | 4 / 75 (39) | 4 / 74 (38) | - | 2150 | killed: self-tests and driver |
| cc_be_ignores_zf | condition | flags, vectors | flags, vectors | 132 / 421 (273) | 132 / 419 (271) | - | 10642 | killed: self-tests and driver |
| cmov_reads_when_taken | condition | none | synthetic, e2e:core | 0 / 18 (8) | 0 / 18 (8) | 0 / 400 (207) | 784 | SURVIVED; now killed by synthetic, e2e:core |
| movs_ignores_df | string | none | synthetic, e2e:core | 0 / 15 (12) | 0 / 15 (12) | 0 / 400 (236) | 428 | SURVIVED; now killed by synthetic, e2e:core |
| rep_movs_zero_count_runs | string | synthetic, e2e:core | synthetic, e2e:core | 0 / 15 (12) | 0 / 15 (12) | 4 / 400 (236) | 411 | killed: self-tests and driver |
| movs_fault_esi_advanced | string | none | synthetic, e2e:core | 3 / 15 (12) | 3 / 15 (12) | 74 / 400 (236) | 428 | killed: driver only; now killed by synthetic, e2e:core |
| string_opsize16_ignored | string | synthetic, e2e:core | synthetic, e2e:core | 2 / 3 (2) | 2 / 3 (2) | 48 / 71 (54) | 71 | killed: self-tests and driver |
| rep_iteration_not_a_step | string | synthetic, e2e:events, e2e:core | synthetic, e2e:events, e2e:core | 0 / 18 (13) | 0 / 18 (13) | 2 / 397 (221) | 529 | killed: self-tests and driver |
| cld_noop | string | none | synthetic, e2e:core | 0 / 0 (0) | 0 / 0 (0) | 1 / 7 (5) | 7 | killed: driver only; now killed by synthetic, e2e:core |
| comiss_flags_not_written | x87/SSE thunk | synthetic, e2e:fp | synthetic, e2e:fp | 66 / 211 (80) | 66 / 211 (80) | - | 5500 | killed: self-tests and driver |
| fcompi_flags_not_written | x87/SSE thunk | synthetic, e2e:fp | synthetic, e2e:fp | 1 / 3 (2) | 1 / 3 (2) | 33 / 63 (37) | 64 | killed: self-tests and driver |
| simd_gpr_result_not_stored | x87/SSE thunk | synthetic, e2e:fp | synthetic, e2e:fp | 19 / 169 (64) | 18 / 168 (63) | - | 4507 | killed: self-tests and driver |
| sse_align_after_page_check | x87/SSE thunk | none | synthetic, e2e:fp | 1 / 76 (29) | 1 / 76 (29) | - | 1984 | killed: driver only; now killed by synthetic, e2e:fp |
| comisd_mem_size_16 | x87/SSE thunk | synthetic, e2e:fp | synthetic, e2e:fp | 0 / 0 (0) | 0 / 0 (0) | 13 / 21 (15) | 21 | killed: self-tests and driver |
| fld_qword_probe_4 | x87/SSE thunk | none | synthetic, e2e:fp | 0 / 5 (5) | 0 / 4 (4) | 0 / 128 (106) | 129 | SURVIVED; now killed by synthetic, e2e:fp |
| x87_store_not_committed | x87/SSE thunk | synthetic, e2e:fp | synthetic, e2e:fp | 0 / 416 (345) | 0 / 273 (202) | - | 7134 | killed: self-tests only |
| xmm7_not_written_back | x87/SSE thunk | synthetic, e2e:fp | synthetic, e2e:fp | 36 / 54 (36) | 36 / 54 (36) | - | 1332 | killed: self-tests and driver |
| compare_ignores_digest | comparison | unit | unit, e2e:canary | 0 / 6844 (6844) | 0 / 3000 (3000) | - | 81280 | killed: self-tests only |
| classify_excluded_as_matched | comparison | unit | unit, e2e:canary | 0 / 6844 (6844) | 0 / 3000 (3000) | - | 81280 | killed: self-tests only |
| step_compare_ref_with_ref | comparison | none | e2e:canary | 0 / 6844 (6844) | 0 / 3000 (3000) | - | 81280 | SURVIVED; now killed by e2e:canary |
| fast_compare_ref_with_ref | comparison | none | e2e:canary | 0 / 6844 (6844) | 0 / 3000 (3000) | - | 81280 | SURVIVED; now killed by e2e:canary |
| step_budget_end_not_recognised | comparison | none | e2e:canary | 0 / 6844 (6844) | 0 / 3000 (3000) | - | 81280 | SURVIVED; now killed by e2e:canary |

Columns: the stages that fail in the first pass and with the added cases;
`detect / contain (execute)` for the sample, its stride part and the targeted
run; the functions of the whole image that carry the form.

### What no self-test noticed, and what was added

Fifteen mutants passed every self-test in the first pass. Each is a missing
case, and each now has one; the new cases pass on the unmutated tools and
against the reference (`selftest_lift.py` 46,436 checks, `selftest_e2e.py`
2,274 checks, 0 failures).

- `push_esp_new_value`: no self-test pushed ESP; added core/push_esp_forms
- `push_mem_esp_after_decrement`: no self-test pushed an ESP-relative operand; added core/push_esp_forms
- `popfd_id_bit_fixed`: no self-test changed the ID flag; added core/flags_id_bit
- `call_target_read_after_push`: no self-test called through a memory operand that is ESP-relative or unreadable; added core/call_esp_slot
- `fallthrough_goto_missing`: every self-test function had one body range; added core/split_body and core/split_body_taken
- `cmov_l_as_le`: the random vectors met cmovl only in states where L and LE agree; added every condition code under every combination of the flags it reads (1536 vectors)
- `cmov_reads_when_taken`: needs a false condition and an unreadable source at once, which no trial of the driver produced; added core/fault_cmov_not_taken
- `movs_ignores_df`: no self-test ran movs with DF set, and DF is clear at every entry (three functions of the image set it); added core/rep_movs_down and core/strings_down
- `movs_fault_esi_advanced`: no self-test made the store of a movs fault; added core/rep_movs_store_fault
- `cld_noop`: no self-test ran cld with DF set; added core/strings_down
- `sse_align_after_page_check`: no self-test had an operand both misaligned and unmapped; added fp/sse_misaligned_unmapped
- `fld_qword_probe_4`: no self-test loaded an x87 operand that starts on a valid page and ends on an invalid one, and no trial of the driver did; added fp/x87_load_fault
- `step_compare_ref_with_ref`: nothing ran verify_batch on a wrong translation, and a weaker comparison shows in a driver run only as fewer mismatches; added the canary stage of selftest_e2e.py
- `fast_compare_ref_with_ref`: as step_compare_ref_with_ref; added the canary stage of selftest_e2e.py
- `step_budget_end_not_recognised`: as step_compare_ref_with_ref; added canary/long

Eight of the fifteen were noticed by the driver (in 1 to 443 functions).
Seven were noticed by nothing:

- `cmov_reads_when_taken`, `fld_qword_probe_4`, `movs_ignores_df`: the error
  needs a machine state that the trials' inputs did not produce in any of the
  400 targeted functions (a false condition with an unreadable source; an
  operand that starts on a valid page and ends on an invalid one; a `movs`
  with DF set, where DF is clear at every entry and three functions of the
  image set it).
- `popfd_id_bit_fixed`: the image has no `popfd`, so the helper is reachable
  only from a self-test.
- `step_compare_ref_with_ref`, `fast_compare_ref_with_ref`,
  `step_budget_end_not_recognised`: `verify_batch` had unit tests for
  `compare` and `classify` but nothing ran it on a wrong translation.

### What the differential test does not see

The mutants that only self-tests catch show where a `verified` status says
less than it seems to. None of this is changed here; the first three items
are recommendations.

1. **Trials the lifted side gives up.** A trial the reference finished and
   the lifted side ended with `LM_S_UNSUPPORTED`, `LM_S_HARNESS`,
   `LM_S_BUDGET` or `LM_S_FOREIGN` is excluded, and the function keeps its
   status on the other trials. A wrong translation that ends in a give-up is
   therefore invisible as long as 8 trials avoid it.
   `jmp_indirect_no_dispatch` makes the lifted code unable to follow any jump
   table: of the 47 sampled functions with a jump-table jump (26 execute it)
   all 47 stay `verified`, while 98 trials turn into `lift_unsupported`.
   `div32_zero_check_missing` lets the runner crash on a zero divisor: 121
   trials turn into `lift_harness`, and of the 113 sampled functions with a
   `div r/m32` (49 execute it) 112 stay `verified` and one becomes
   `uncomparable`; none is a mismatch. The unmutated run of the sample has no
   `lift_unsupported` and no `lift_harness` trial, 157 `lift_foreign` trials
   in 78 functions and 2 `lift_budget` trials in 2 functions. A later run
   that leaves the translation alone (`step_budget_end_not_recognised`)
   differs from it by 2 given-up trials, one of them `lift_unsupported`; the
   reference timed out on 51 fewer trials in that run.
   Recommended: a lifted-side `LM_S_HARNESS` on a trial the reference
   finished counts as a mismatch. A lifted-side `LM_S_UNSUPPORTED` in a
   function whose instructions were all translated counts as a mismatch
   unless the trial changed the body or a step-mode re-run of the reference
   shows the next instruction address is not an instruction start. Trials
   given up for `LM_S_FOREIGN` or `LM_S_BUDGET` are confirmed by a step-mode
   run of both sides up to the last step the lifted side completed, and the
   ledger counts them per function. At the measured rates (no `lift_harness`
   trial and at most one `lift_unsupported` trial among 109,568 fast trials)
   the first two rules cost next to nothing on the unmutated tools.
2. **Status flags at a function boundary** (model). The digest holds DF only,
   and `EFLAGS` starts as `LM_EFLAGS_INIT` in every trial.
   `mutation_audit.py boundary-flags` finds 23 functions that read a status
   flag before writing it (ZF 23, CF 4, AF, PF and SF 1 each), entered by 74
   direct calls and jumps in 50 functions, and 13 callees after whose return
   a status flag is read, at 45 of 549,932 direct call sites. A wrong flag
   left at such a call or return is in no record (`canary/unseen_flags`), and
   the 23 functions only ever run with every status flag clear. This can
   hide an error in up to 86 functions. Recommended: hash the six status
   flags in call events whose target is one of the 23, and in the terminal
   record of the 13, named in the job description; start those 23 with status
   flags taken from the seed.
3. **Memory at a call event** (model). Memory enters the digest once, when
   the trial ends. A value stored before a call and replaced after it could
   be read by the callee only (`canary/unseen_store`).
   `mutation_audit.py overwritten-stores` counts such stores in address
   order, with the operand's registers unwritten and the operand unread in
   between: 4,276 stores in 2,829 functions (3.5% of the inventory); 2,423 of
   those functions have one outside the stack frame (3,310 stores through a
   register, 265 to an absolute address). Recommended: add the changed-memory
   record, or a hash of it, to every call event; if a scan of the dirty pages
   per call is too slow in the reference, hash the bytes the argument words
   and ECX point to.
4. **The job description is common to both sides.** `meta_pop_bytes_zero`
   changes the call lines of 38,638 functions; 1,443 sampled functions have
   such a line and none detects the change, because the reference and the
   runner read callee stack bytes and float returns from the same job file.
   Errors of `meta.py` are caught by the self-tests' hand-written
   expectations only.
5. **States the trials do not reach.** A fault address that differs only for
   an access straddling the end of a valid page (`fault_addr_first_byte`: 0 of
   6,283 functions), an x87 store that straddles a page
   (`x87_store_not_committed`: 0 of 416), `bsr` of zero (0 of 23), a shift by
   a zero count in CL (0 of 138), a negative `idiv` overflow (0 of 89). And
   flags that nothing reads before they are written again: `inc_sets_cf` (0
   of 621), `dec_sets_cf` (0 of 156), `logic_cf_not_cleared` (0 of 1,774),
   `imul_flags_never_overflow` (0 of 124); in those functions the mutant is
   equivalent to the correct rule. For both groups the `flags`, `vectors` and
   `synthetic` stages are the only layer that tells the difference.
6. **Instructions no matching trial executes.** In 12.1% of the sampled
   function-mutant pairs, and in 43.9% of the targeted ones, the form is never
   executed by a matching trial. The ledger's `insn_covered` says so per
   function.

Reproduce:

```
python scripts/lift/mutation_audit.py baseline
python scripts/lift/mutation_audit.py run                                           # every layer: about 2 hours
python scripts/lift/mutation_audit.py run --layers unit,lift,e2e --results after.json   # self-tests only: 11 minutes
python scripts/lift/mutation_audit.py report --after after.json
```

Results are kept in `generated/lifted/mutation/` (`results.json`,
`matrix.md`, `summary.json`). When a translation rule or a runtime helper
changes, run the self-test layers of the audit and add a mutant for the new
rule: a mutant that no self-test kills is a missing case.
