# Total War: ROME II — 32→64-bit Decompilation Project

[![Tests](https://github.com/ctclostio/aeterna-roma/actions/workflows/ci.yml/badge.svg)](https://github.com/ctclostio/aeterna-roma/actions/workflows/ci.yml)
[![Status page](https://github.com/ctclostio/aeterna-roma/actions/workflows/status-page.yml/badge.svg)](https://ctclostio.github.io/aeterna-roma/)
[![License: Unlicense](https://img.shields.io/badge/license-Unlicense-blue.svg)](LICENSE)

Long-horizon effort to decompile Total War: Rome II (2013) so the game can be
recompiled as a native 64-bit executable. This remains a work in progress:
every recorded session of the x64 build is driven by scripted input, and none
played by hand is recorded. The whole engine is decompiled and exported.
Every function is also lifted mechanically, instruction by instruction, into
C that keeps the original's 32-bit pointers and data layout: 32-bit logic
recompiled for x64, not native-width source. That lifted code runs as one x64
process (`port/lifted_live/live.exe`). With scripted input it boots to the
front end, starts the Pydna historical battle from the menus, ends it (by
conceding) at the results screen, returns to the front end and quits by the
game's own Quit button; a campaign started from the menus ends its first
turn, and the AI's turns run until the turn is the player's again; a
campaign started through `user.script.txt` ends a turn, autosaves and loads
that save, fights a battle from the campaign map
and returns to it, and is saved through the Game Menu and loaded through the
front end (the "Live gameplay record" row below). Its start-up is compared
with the original game as far as the "Live x64 run milestones" row says, and
it runs far slower than the original (Open work). Native-width code is
twenty-three hand-written stand-ins, all of them on by default, last admitted
by `scripts/lift/verify_native.py` on 2026-12-22, and the hand-reconstructed C17 of
`port/recovered_types/` is a set of small, test-only slices, now frozen.

<a href="https://ctclostio.github.io/aeterna-roma/">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://ctclostio.github.io/aeterna-roma/status-dark.svg">
    <img alt="Decompilation status: completion axes, pinned functions and test gates" src="https://ctclostio.github.io/aeterna-roma/status-light.svg">
  </picture>
</a>

## Status

The [status page](https://ctclostio.github.io/aeterna-roma/) and the card above
are rebuilt from this repository on every push to `main`
(`scripts/gen_status_site.py`). They read the table and open-work list below,
the latest verification counts in [progress.md](progress.md) (its "Current
verification" section names the CI run they come from and is updated by hand),
the pinned counts
in `port/recovered_types/contracts.json` and its Git history, the lifted-tier
ledger in `port/lifted/`, the gameplay record in
`port/lifted_live/gameplay_ladder.json`, and the next milestone in
`docs/x64_next_milestone_candidates.md`. Update those sources and
the page follows. Generated rows change only through their tools:
`scripts/lift/readme_row.py` (lifted C), `scripts/lift/milestones.py` (live
x64 run milestones) and `scripts/lift/gameplay_ladder.py --readme` (live
gameplay record); each has a test or `--check` that fails when the row and its
file disagree.

These are separate completion axes and must not be blended into one percentage:

| Axis | Current state | What it means |
| --- | ---: | --- |
| Canonical decompiler export | 81,280 / 81,280 (100%) | Every indexed function has canonical output, and the former non-indexed gaps are closed: all 1,973 named `.text` addresses and all 20 startup registrar handlers now have functions and decompilations. The corpus grew from 63,326 to 81,280 functions (+17,954). See `docs/code_recovery_wave.md`. |
| Function identification | 81,280 / 81,280 (100.0%) | Unique canonical functions named across Wave 1 (`work/funcid_*.tsv`) and Wave 2 (`work/funcid_w2_*.tsv`: hubs `49/49`, `t0` `382/382`, `t1` `173/173`, `t2` `80/80`, `t3` `42/42`, `t4` `64/64`). |
| Indirect-call resolution | 59,079 / 59,079 (100.0%) | All sites classified via whole-program cross-function type propagation and sound multi-slot/arity CHA closure (33,987 [57.53%] statically narrowed: 7,700 high, 26,287 medium; 25,092 low sound CHA closure; 0 unresolved); 9,639 vtables / 123,569 slots / 3,698 families inventoried and 3,961 target sets deduplicated. See `work/indirect_call_summary_after.md`. |
| Decompiler-warning triage | 9,856 / 9,856 (100.0%) | All warnings across 6,765 functions classified (`0` untriaged): 9,724 benign/dispatch/symbol/dead-code/artifact (`1,698` virtual + `450` IAT + `10` reg + `4` callback tail calls, `6` `readonly_write` SSE `.rdata` aliases), `73` stack-frame `spacebase` + `2` clean-exported `restart_limit` for port verification, and `57` switch-table warnings resolved via `47` PE `.reloc`-verified jump tables across all `16` switch functions (`21` addressed + `26` selector-normalization). See `work/decomp_defects_triage_summary_after.md` and `work/switch_tables_recovered_after.tsv`. |
| Whole-binary ABI & type contracts | 81,280 / 81,280 (100.0%) | PE-verified static contract pinning across all 81,280 canonical functions (+31 curated non-index slots), 9,639 vtables, 181 MSVC RTTI descriptors (`15` COLs), `95,747` member/ctor field entries across `6,281` vtables, and `11,299` static globals (`port/recovered_types/contracts.json` stays separate for handwritten C17 native semantics; see the next row). See `work/binary_contracts/summary.md`. |
| Handwritten type recovery | Layer 86 · Partition 13 · frozen | Frozen by `CLAUDE.md`: no new layers, partitions or `*_ops` models in `port/recovered_types/` unless a request names the function or file, and no hand reconstruction of the CRT, Win32, OpenSSL, libcurl, Lua or FaceFX. What exists: bounded C17 reconstruction in `port/recovered_types/` pins 2,210 functions, 1,250 globals, 90 vtables and 1,747 instruction witnesses against the original image, across eleven sealed partitions, Layers 84-85 of Partition 12 and Layer 86 of Partition 13, which stays open (`3,219` cumulative REA records), with 143 native CTest suites. The last layer, 86, added 51 libcurl handle-duplication, getinfo, recv, cookie-jar, share-option, multi-init, formpost-chain and connection-cache routines with the OpenSSL close thunks and the CRT `fgets`, `fread`, `_strtoi64` and `_ltod3` helpers behind them (6 DLL exports; `0x10f10380..0x116c7fcf`), keeping 0 open direct CALL edges and 1 remaining non-proc CRT tail jump edge (`0x11695e3c`): code `CLAUDE.md` now keeps from hand reconstruction. All of it is test-only with injected effects; the live x64 build does not link it. See [progress.md](progress.md) and `docs/vfs_recovery.md`. |
| Lifted C differential tests | 5,605,036 / 6,570,415 instructions (85.3%) | Generated tier, counted apart from the handwritten one: 81,280 of 81,280 functions are translated instruction by instruction into C (`scripts/lift/`) and match the original machine code, run natively in a debugged child process, on every comparable deterministic trial (1,279,715 trials, at least 8 per function). The axis counts the instructions those matching trials reach; 67,215 functions are reached in full and the rest are pinned only on the paths taken. Callees are stubbed, so each function is checked in isolation, at raw offsets with no named types. See `docs/lifted_tier.md` and `port/lifted/manifest.json`. |
| Live x64 run milestones | 8 / 9 rungs (88.9%) | The lifted tier run as a real x64 process (`port/lifted_live/`), on a ladder of its own: DLL init → entry_point → VFS → adapter enumeration → device → window → first Present → menu → battle. A rung counts when the run reaches it and a comparison with the original 32-bit game passes there. Compared: DLL init, entry_point, VFS, adapter enumeration, device, window, menu, battle. Reached by the last run without a comparison yet: first Present. See `port/lifted_live/milestones.json` and `scripts/lift/milestones.py`. |
| Live gameplay record | 18 / 18 rungs | What scripted sessions of the lifted x64 build have done in the game, rung by rung: a record of its own beside the start-up ladder above, compared with nothing. A rung counts when a run log kept in the run archive satisfies its rule and the run record beside the log names the build and its source commit. Reached, by the start-up mode of the run that shows it: `front_end`: menu, the game's own quit, the front end's Quit, battle conflict, battle over, manual load, battle results, campaign from the menu, next turn, custom battle from the menu; `campaign_load`: BattleCompleted, load, campaign battle, back on the campaign map; `campaign`: campaign world, campaign turn end, save, manual save (11 run logs). Not established: none. See `port/lifted_live/gameplay_ladder.json` and `scripts/lift/gameplay_ladder.py`. |
| Latest admitted x64 milestone | 150 / 150 decision-and-caller bytes (100%) | The `entry_point` entry decision: the frozen selector, conditional registration-data interval, and two caller/continuation windows compose the admitted 400-byte nonempty ordinary-domain parent in a standalone test-only route. |
| Playable/game-equivalent reconstruction | <1% (planning estimate) | The figure is a planning estimate, not a measurement: no file computes it and no measure of game equivalence is defined. What runs is the lifted build (`port/lifted_live/live.exe`): every function of `empire.retail.dll` translated mechanically into C that keeps the original's 32-bit pointers and data layout, recompiled for x64, with x64 shims standing in for its Windows, Direct3D 11 and DirectSound 8 imports; it is lifted 32-bit-width logic, not native-width source. Its main loop, renderer, UI, audio, battles, campaign and saves run as that lifted code. Driven by scripted input, it boots to the front end, starts the Pydna historical battle from the menus, ends it (by conceding) at the results screen, returns to the front end and quits by the game's own Quit; a campaign started from the menus ends its first turn and gets through the AI's turns back to the player's; a campaign started through `user.script.txt` ends a turn, autosaves and loads that save, fights a battle from the campaign map and is saved and loaded through the game's menus (the "Live gameplay record" row); its start-up is compared with the original as far as the "Live x64 run milestones" row says. Not done: play by a person; the original's speed; Bink videos, Steam and networking (their imports answer that nothing is there); comparisons with the original past the menu, apart from the Pydna replay's ticks 0-387; native-width code beyond twenty-three stand-ins, all of them on by default (Open work). |

Completed work is recorded in [progress.md](progress.md): analysis milestones,
x64 port milestones, the lifted tier, the live runner, and the type-recovery
layers.

## Open work

- **Live execution:** the lifted tier runs as one real x64 process
  (`port/lifted_live/live.exe`): 93,107 lifted functions (11,827 of them listed
  in `extra_functions.tsv` beyond the canonical index), still 32-bit code with
  32-bit pointers: the guest has the low 4 GiB at its own addresses, guest
  threads run as host threads, guest SEH (`RaiseException`, `RtlUnwind`) is
  dispatched as Windows does, and each file view is a private copy of the
  file's bytes made when it is mapped (read-only when the game maps it for
  reading; writes through a view do not reach the file, two views of one
  pagefile-backed section do not share memory, and the gate's battle run
  copies about 2.8 GiB in 41,000 views, 1.8 s of it under the runner's lock).
  Direct3D 11 goes through `d3d11_bridge.c` and DirectSound 8
  through `audio_bridge.c` (the lifted Wwise plays sound; XAudio2 stays refused
  because it calls the guest back on its own threads); 436 of 615 static
  imports have a shim. It renders the main menu: the game's own "TIME TO FIRST
  FRAME" line came after 132 to 186 s in the runs recorded from 2026-11-28,
  with the 400 hottest functions of `hot_functions.tsv` compiled `/O2`, and
  after 114 to 118 s in the integration's runs of 2026-12-01, and after 106
  and 107 s in the gate's and the watched run of 2026-12-02 (`eafad6a`).
  Lane q-startup mapped that time by the game's own start-up sections against
  the original's two windowed runs (`scripts/lift/startup_sections.py`,
  `port/lifted_live/startup_sections.tsv`; 111.63 s against 9.41 and 8.89 s):
  of the 102.5 s excess, the database tables and their fixups take 50.2 s
  (the 23 of them with a ratio 12 to 27 times the original's), "Finished VFS
  load_release" 22.8 s,
  `m_vfs.load_mods` 8.0 s and the time outside the sections, mostly from the
  last section to the first frame, 19.6 s. All of it is processor time of the
  main thread in lifted code (from `live.exe`'s start to the menu: 85.7 s in
  `/O2` code, 11.7 s in runtime helpers, 6.1 s in dispatch transfers, 4.2 s
  in cold `/Od` code, 0.03 s waiting); none is timers, Steam, the network or
  file reading. 293 start-up functions on the `/O2` list and REP STOS and REP
  MOVS run as whole-page blocks (`live_rt.c`) took its exclusive menu runs on
  a fresh profile from 110.43 and 110.98 s to 105.85, 105.71 and 108.57 s
  (lane q-startup, on `7b29024`; 289 of those functions were new to the
  937-function list, which then had 1,226; it has 1,456 since lane
  q-frame). The integrated build of
  2026-12-02 (`fc5946d`, `live.exe` `6fe9963b`, `lifted.dll` `5d79e678`)
  came to the line after 102.097 s in its watched run to the menu in the
  original's conditions (`watch_lifted.py --menu --original-conditions`,
  exclusive, records `20261202_101710`), against 107.694 s in the same
  command's run of the base build's sources (`f69ead6`, the same
  `lifted.dll` `6327399f` as `f227c62`; records `20261202_081836`): one run
  each, made two hours apart. The menu
  presented 155 to 163 frames a second at 3840x2160 with its window in front
  (the `[fps]` lines of the ladder's run of `54f73b1`); the ladder's run of
  2026-12-01, whose window Windows kept behind another, presented 30.00, which
  `fps_report.py` calls not valid for timing. With scripted clicks
  (`--input`; the gate's recipe, `milestones.LADDER_RUN_ARGS`) it starts the
  prologue, loads "The Siege of Capua", plays the battle's opening cutscene
  and starts its conflict phase: the battle rung, the probe at `0x1018583f` of
  `port/lifted_live/probes.tsv`, first hit 319.983 s into the run of `54f73b1`
  at frame 437, where its 50 frames from 400 to 450 came at 3.35 a second, and
  281.271 s into the ladder's run of 2026-12-01 (`3907fb5`). Since then
  357 functions of the battle's conflict phase, chosen from profiles of the
  Pydna replay (`port/lifted_live/battle_profile.tsv`), are compiled `/O2` as
  well (757 hot forms, each verified): over ticks 280-387 of that replay the
  battle went from 3.02 to 5.30 ticks a second and frames 200-350 from 6.24 to
  10.62 a second, with all 388 tick logs identical to the reference replay
  (lane m-perf, 2026-12-01). Lane p-perf put 180 more on the list (937 hot
  forms) and made a lifted function leave by return in the live build:
  9.914 ticks and 10.89 frames a second (medians of 7 exclusive runs). The
  integrated build (`eafad6a`'s `live.exe` and `lifted.dll`) ran ticks
  280-387 at 9.940 a second (`battle_ticks.py bench`, run `integ_bench`,
  exclusive) and 10.074 (run `integ_windowed`, windowed, exclusive);
  `fps_report.py` calls both runs' frame rates not valid for timing (8 and
  9 Presents were made with the window behind another). Why faster frames
  gave fewer ticks (lane q-pace, `live.exe --probe-trace`,
  `scripts/lift/pace_trace.py`; `docs/lifted_tier.md`, "Battle pace"): the
  main loop `0x100dbf80` polls the asynchronous model tick once a frame and
  nothing waits for the pool's job, so a frame takes at most one tick, at
  the first poll after the worker ends, and ticks come about every F x
  ceil(R/F) (F the frame time, R the time from the pop to the worker's end);
  the guest clock, the frame times and the dispatch were checked and do not
  distort it. On the 937-function build R is 77-78 ms against 91 ms frames,
  so the replay keeps the game's pace: ticks 280-387 at 10.04-10.25 a second.
  There the Direct3D bridge's guarded regions no longer cost ticks, so they
  are back (`017c344`): `GetWriteWatch` from about 10 ms a frame to 1,
  Presents from 10.9-11.0 to 12.1-12.3 a second, ticks 10.04 and 10.25
  against 10.04 and 10.15 a second without them (4 exclusive interleaved
  runs, 388 of 388 ticks identical in each). The worker's model tick is
  96-97% its own processor time, 98% of it under `0x101b5d90`. The
  integrated build (`fc5946d`) against the base build's binaries
  (`f227c62`), the Pydna replay windowed, one exclusive hold, each run from
  an empty profile, both windows behind another at every look and 0
  Presents occluded, no `cl.exe` or `link.exe` at either run's start or
  end: ticks 280-387 at 10.271 against 10.040 a second, frames 150-200 at
  13.00 against 11.07 a second, the last tick 176.6 s against 186.5 s after
  `live.exe`'s start (runs `br_windowed` and `base_windowed`, one each; 388
  of 388 ticks identical to the original's and to the reference). Frames made
  behind another window are not a timing figure by `fps_report.py`'s rule,
  so these two runs are not the measurement of the frame rate. Lane
  q-worker (linked calls from hot call sites, the worker's 89 cold functions
  `/O2`, `0x103c0230` native; `docs/lifted_tier.md`, "Battle pace") against
  main's `0258ba9`, both built with the pace probes, one exclusive hold,
  interleaved, one run each, 388 of 388 ticks identical in each: the
  worker's model tick W 52.3 ms (median) against 64.5, R 62.7 against 73.3,
  ticks 280-387 at 10.281 against 10.242 a second (both at the game's pace,
  one frame a tick); with `--native-on 1156d710 --native-on 11357e10` W
  49.9 against 67.3 ms and ticks 10.116 against 9.763 a second (two frames
  a tick). Every window was behind another, so the frame rates of these
  runs (13.08 against 12.75 Presents a second at default) are not a timing
  figure either; a comparison in front is still to be made. The original
  keeps 10 ticks a second at 30 and 213 Presents a second because its R is
  short, not because of its frames (its own tick logs bound R at 11.0 ms at
  tick 280 and at most 104.8 ms at every tick); 10 ticks a second at 30
  frames needs W at most about 25 ms, at 60 frames about 8. The full
  `scripts/lift/gate.py` builds, compares start-up and `entry_point`, runs the
  self-tests and replays that run (443 s and 454 s in its two recordings at
  `54f73b1`, 462 s at `3907fb5`, 433 s at `eafad6a`, 585 s at `fc5946d`,
  where the native admission's step took 56 s and the native harnesses 150
  s, and 713 s at `a86f571`, lane q-worker's build, where they took 71 s
  and 191 s). No
  run changes the desktop's display mode: the bridge creates the game's
  exclusive full-screen swap chain windowed and refuses
  `SetFullscreenState(TRUE)`, and `live.exe` and `orig32.exe` call
  `SetProcessDPIAware`. Compared with the original 32-bit game: the DLL
  start-up (`compare_orig.py`: 10,922 import calls identical, 0 dwords
  unexplained) and `entry_point` from inside (`compare_orig.py --entry`: both
  runs to the call of `0x100ed3c0`, 61,263 import calls identical, 0 dwords
  unexplained; `port/lifted_live/verify_entry.json`), and on to the main
  thread's first `_beginthreadex` (`compare_orig.py --entry 1169b63d`, the
  gate's `first-thread` step, no rung: 61,469 import calls identical, 0 dwords
  unexplained; `verify_first_thread.json`). The original with its threads
  running repeats its calls from run to run to the VFS line `0x100e8e69`,
  except where the engine allocator calls `VirtualAlloc`
  (`compare_orig.py --repeat`, `repeat_100e8e69.json`). The original's
  watched records are one run to the menu of the pinned 2023 build
  (`scripts/lift/run_original.py`, 2026-11-30). Against it, from the watched
  run to the menu of the integrated build in the original's conditions
  (`scripts/lift/watch_lifted.py --menu --original-conditions`: a game
  mirror of real folders and hard links, `game_mirror.py`; the window
  behind; no DPI declaration; an empty profile; records `20261212_115002`,
  `port/lifted_live/verify_rungs.json`), these are the same: VFS
  (`mods.log.txt`, 108 lines, and the first opens of the 36 packs),
  adapters (73 Direct3D lines), device (74), window (1 window as first
  seen), menu (the game's log through "TIME TO FIRST FRAME", 1,403 lines
  against 1,403, with `steam_api.dll`'s own 2-line message left out of the
  original's by the owner's decision of 2026-12-01) and `gfx.log.txt` (13
  lines). First Present is not compared: 260 lifted lines against the
  original's 267, each difference classed in `docs/live_import_policy.md`
  ("Windowed": every constant answer of the shims, with file:line and
  callers) and awaiting an owner decision: seven questions there since lane
  t-present, which also counts the 11 ids the image asks `nvapi_QueryInterface`
  for and the gdi32 row's part in the third difference. In every rung the lifted guest
  has no `-sptest`. The window rung is the same when the lifted window,
  like the original's, does not get the foreground. Lifted run-to-run noise
  (`rung_noise.py`, two runs): none on any rung part; lane p-rungs found two
  original windowed runs the same as each other in every compared part. The
  battle rung (`battle_ticks.py`; `docs/lifted_tier.md`, "Gameplay
  identity"): the original's windowed run of the Pydna replay
  (`20261201_212129`, lane p-orig) against this build's windowed run of it
  (`--windowed --exclusive`), 388 of 388 ticks identical (5,738 entries),
  the conflict phase at tick 276 on both
  (`port/lifted_live/verify_battle.json`). Explained,
  not defects: the DLL-init comparison's 19
  former differences (FLS slots, heap and handle values, clocks, the TLS index
  and encoded pointers, counted as `environment_answer` and
  `encoded_pointer_pair`; 0 unexplained), and the game's `E_INVALIDARG` lines
  after the first frame (three in each recorded run to the menu, one from each
  of three call chains, returns `0x1140009a`, `0x11407837` and `0x1140596e`;
  six in some runs with scripted clicks, where the same three chains fail
  again after a click), a 1x1 dynamic texture with a full mip chain that the
  game itself asks for at `0x11400086` and that Direct3D 11 refuses on x86 as
  on x64.
- **Native-width migration:** the identity-mapped guest space, guest threads
  and guest SEH with page protections are in the runner (progress.md, "Live
  runner", gives each step's evidence and gaps). The native tier has twenty-three
  hand-written stand-ins in `port/native/` (`live_ops.NATIVE`), checked by
  `scripts/lift/check_native.py` and admitted by `scripts/lift/verify_native.py`,
  the M4 admission gate (gate step `native-admit`;
  `port/native/admitted.json`): the lifted fallback's ledger rows verified and
  compiled as verified, the native core against the original bytes and the
  stand-in against the lifted function, each on 20,000 randomised calls and on
  calls recorded from a replay run, and the Pydna replay's 388 ticks identical
  with the stand-ins off and on. On by default (`live.exe --native 0` turns
  them off, `--native-skip <entry>` one of them): `0x1156a650`, `0x1018ce70`,
  `0x11448aa0` (swept-sphere frustum classification,
  `port/native/frustum_classify.h`; lane q-native2: +2.4% ticks and +3.0%
  frames a second in its one valid exclusive pair) and `0x1038a6a0` (the
  grid cell-pair walk of the worker's model tick, `port/native/cell_pairs.h`;
  lane q-native2, before the 937-function list was merged in: ticks 280-387
  at 9.693 and 9.549 a second against 7.925 without it, frames unchanged at
  11.04-11.13 against 11.05; on the integrated build of 2026-12-09, means of
  three pairs in `port/native/measured.json`: ticks 10.247 against 10.232 a
  second), `0x103c0230` (the terrain grid's bilinear sample,
  `port/native/terrain_sample.h`, the first stand-in that returns; lane
  q-worker: W 53.0-53.1 ms on against 54.1-54.5 off, ticks within the
  runs' spread), and `0x100ff8f0` and `0x100f28a0` (the Creative Assembly
  string functions `ca_string_find` and `ca_string_equals`,
  `port/native/string_find.h` and `string_equals.h`, stand-ins that return;
  lane r-startup, admitted on the integrated build of 2026-12-09: in the
  admission's on run of the Pydna replay they ran 49,447,362 and
  541,394,114 times, none handed back; `0x100f28a0`'s last tick 146.7 s on
  against 151.1 s off, means of three pairs in `measured.json`; `0x100ff8f0`
  not measured yet). On by default since 2026-12-02 (the owner's decision),
  off with `live.exe --native-skip <entry>`; before lane q-worker each
  gave frames and cost ticks: the pilot `0x1156d710` (frames 10.59 to 13.53
  a second, ticks 8.79 to 6.37, lane p-native) and `0x11357e10` (layer
  blend, `port/native/layer_blend.h`, 15.5% of all threads' processor time
  in the conflict window; frames 11.3 to 12.8, ticks 7.8 to 7.1, lane
  q-native2). Why faster frames cost ticks
  is now known ("Live execution" above): with `--native-on 1156d710` the
  worker's model tick was also 10-13 ms longer, so R exceeds the frame time.
  Lane q-worker found why: the worker drains queued render tasks (mostly
  `0x11357e10`) inside its parallel-for `0x1012eac0`, and its second walk
  ran more on efficiency cores; with both stand-ins on, W is 49.9 ms on the
  lane's build against 52.3 at default (one run each), ticks are 10.116
  against 10.281 a second (the original's records: 10.12-10.16), the
  catch-up cap never reached, and the 388 ticks identical, so the owner
  switched both on. Admitted on the integrated build of 2026-12-12 (lanes
  t-w0, t-w1a-e and t-pilot-b of `docs/m5_hand_order.md`'s waves 0 and 1
  and the decision-B pilot) and on by default: `0x10d99350` and `0x10d9a080`
  (wave 0: `land_unit_has_attribute`, `unit_attribute.h`, and a database
  table's row search, `db_find_row.h`), `0x11450ea0` (the matrix inverses of
  `matrix_inverses.h`), `0x113e1550` (`ray_vertices.h`), `0x1033fd90` (the
  battle spatial hash's insert, `spatial_insert.h`), `0x11464310` and
  `0x11464040` (a shader's resource and constant-buffer bindings,
  `resource_binds.h`, `cbuffer_binds.h`), `0x11456d10` (a box against six
  planes, `frustum_aabb.h`) and `0x10340da0` (`steer_blend.h`, the first
  stand-in that makes its calls itself, as linked calls); in the admission's
  on run of the Pydna replay they ran 6,080,333, 501,673, 6,140, 145,581,
  650,898, 397,203, 536,431, 497,154 and 3,831,697 times, none handed back;
  means of three pairs in `port/native/measured.json` (window behind another):
  `10d99350` fps 23.19 on against 22.97 off (+0.22/s), `10d9a080` fps 23.12
  against 23.08 (+0.04/s), `11450ea0` fps 23.18 against 22.66 (+0.52/s,
  x1.0231; last tick 146.9 against 147.5 s), `113e1550` fps 23.00 against 22.59
  (+0.41/s, x1.018; last tick 147.6 against 148.3 s), and `1033fd90` load 52.7
  against 53.3 s, last tick 147.3 against 148.2 s, fps 23.03 against 22.95;
  `11464310`, `11464040`, `11456d10` and `10340da0` remain to be measured. Five more (lanes
  u-w2a, u-w2b, u-w2c and u-w3a, merged on `lane/t-integ` by 2026-12-16), on
  by default: `0x112c1130` and `0x112ddee0` (the lookup and the
  insert-or-assign of a VFS name table, `vfs_name_find.h`, `name_insert.h`),
  `0x112da500` (the refresh of the VFS mount table, `vfs_refresh.h`), and
  `0x100ef2c0` and `0x100ef330` (a byte string and a wide string made from a
  range, `string_alloc.h`, `wstring_alloc.h`). All twenty-three were admitted
  on 2026-12-20; in that admission's on run of the Pydna replay the five ran
  604,508, 167,293 (252 handed back), 807,150,198, 53,611,609 and 7,488,066
  times. `0x112da500` as admitted then ended a segment at each of its 53
  calls, and `m_vfs.load_mods` took 20.9 s with it against 8.86 s on the
  build of eighteen, which links and inlines the lifted function (means of 3
  runs of 2026-12-21 and 12 of 2026-12-14); so its core now runs 15 of the
  calls, to two leaves, itself and passes over a probe's slots that hold
  neither key in one loop. All twenty-three were admitted again on
  2026-12-22 for these sources, the 388 ticks identical off and on;
  `m_vfs.load_mods` then took 1.32 to 1.38 s with `0x112da500` on and 22.6
  to 23.5 s with it off (three pairs, behind another window; progress.md,
  "Live runner"). Not
  started: structure
  headers at original layout,
  adapters between native and lifted code, upstream x64 libcurl bound at its
  API entries, and engine data above 4 GiB, which lifted code with 32-bit
  pointers cannot address. Lua (lane q-lua): the image's Lua is the Lua 5.1
  release (its `lua_ident` and messages; `float` numbers, not stock 5.1.4),
  now vendored unmodified in `third_party/lua-5.1` (MIT, `SOURCE.json` pins
  every file's SHA-256) and built natively for x64 with the image's
  configuration (`python scripts/lift/build_lua.py`: 20 of 20 configuration
  checks, 46 warnings at `/W3`, all in the release's own sources). Lane
  r-lua bound it into `live.exe` at 69 of the image's Lua API entries
  (`port/lifted_live/lua_bind.c`), off by default (`live.exe --lua-native 1`
  turns it on; `--lua-trace PATH` and `scripts/lift/lua_trace.py compare`
  give its trace) and not admitted: the lifted Lua is 0.24-1.89% of the main
  thread in start-up, 0.00-0.02% in the battle's conflict phase, 13.95% in a
  campaign end turn (306.6 s, one exclusive profile,
  `port/lifted_live/campaign_end_turn_profile.tsv`) and 15.83% in its AI
  turns, so a native binding can pay only in campaign turns;
  `docs/lua_binding_audit.md` section 12 has its plan, which waits on two
  owner decisions (an admission rule for a whole-library replacement, and the
  identity risk of a native Lua heap). What the guest uses now (the gate's
  battle run, `f9c5eb0`): at most
  1,524 MiB reserved and 1,320 MiB committed of its 4,095.8 MiB range; at the
  conflict probe `0x1018583f` 1,307.8 MiB reserved and 2,788.0 MiB free, the
  largest free run 1,532.6 MiB. The runner's heap gives blocks over 64 KiB
  whole pages from the top of its range (94.0 MiB at most of its 240 MiB, 87.5
  MiB of it Direct3D mirror shadows). Every run's `status.json` has these
  under `memory`, and since lane q-mem the host's own memory too (`[host
  memory]` lines, `host_*` keys): committed above 4 GiB, private, at the menu
  1,154.8 MiB, in the Pydna battle's conflict phase 2,680.9 MiB and at a
  campaign turn end 3,345.0 MiB; inside the guest's user range the host
  holds nothing (8 KiB in 2 regions of the hole at `0x7ffe0000`), and every
  runner and bridge block there has a pointer the guest holds, so nothing
  host-only was left to move above 4 GiB. The engine sizes nothing by
  physical memory. `docs/m6_first_type.md` proposes M6's first type: the
  render object of vtable `0x118e7824` (u16 grid counts and u32 page tables,
  32.2 MiB at the conflict, 14 functions found, `0x1156d710` among them);
  `live.exe --alloc-sites` with `scripts/lift/alloc_sites.py` adds the
  guest's `VirtualAlloc`'d space up by allocation site (Pydna 891.4 MiB at the
  conflict, a campaign 979.1 MiB at its turn end).
- **Live coverage:** a battle run of the gate's recipe with
  `live.exe --cov-out` executed 28,269 functions and 1,500,698 distinct
  instructions. `live_verify.py live-gaps` holds them against the ledger's
  replayed trials: 124,708 (8.3%, in 1,559 functions) are reached by no
  matching trial, down from 142,794 (9.5%, 1,787 functions) after a longer
  directed search over those functions (`scripts/lift/merge_trials.py`, 0
  mismatching trials). The rest is mostly trial shaping (of the first count:
  null or small-integer faults 39.5%, conditional branches 25.6%, loop entries
  19.9%); 3,271 instructions are behind reference give-ups, and 725 in 251
  functions run a live-only atomic form. The live build runs VEX-encoded and
  x87-environment instructions in the form the ledger verified, and
  `scripts/lift/check_live_rt.py` (gate step `live-rt`) holds the runtime's
  own code, `live_rt.c`, to what it stands in for (at `e99317d`: 601,524 cases, 0
  mismatches, 8 of 8 mutants caught).
- **Game code translated to x64 (a separate axis, off by default):**
  `live.exe --x64 1` replaces the lifted functions by the
  image's instructions translated one at a time into x64 machine code. Outside
  the game it leaves the same registers, flags, floating-point state and memory
  as the lifted C in every check, the 1,519,358 instructions a battle run
  executes all among them, at 1.69 cycles per instruction against 9.45. In the
  game (2026-12-22) all 388 ticks of the Pydna replay are the original's, the
  menu comes after 8.7 to 9.5 s in place of 79 (the original: 8.9 to 9.7), that
  battle runs at 224 to 228 frames a second in place of 20.8 (2026-12-23, at the
  original's 2560x1440; the original: 207 to 222), a new campaign's map comes
  after 20.6 s (the original: 21.5) and shows 144 to 147 frames a second (the
  original: 184), and an AI round of
  the campaign takes 5.8 s in place of 217, with the lifted build's checksums,
  events, log and save. It is no
  decompilation and changes none of the figures above
  (`docs/lifted_tier.md`, "The game's code translated to x64").
- **Next x64 milestone:** on the lifted tier. The owner's goal for the phase
  begun 2026-12-01 is a playable lifted build: one session through the game's
  own UI (boot, menu, a battle, its results, back to the menu, a battle
  inside a campaign, a save and a load from the menus, a clean quit), every
  start-up rung the original's records allow compared, the battle faster, and
  M4's admission gate with a measured pilot. Where it stands: each part of
  that session is reached by a scripted run of its own (the gameplay record,
  18 of its 18 rungs; a campaign started from the menu and its next turn
  since lane t-rungs; a custom battle from the menu since `97a0a60`
  (2026-12-14), which changed that rung's rule: a custom battle has no battle
  script, so the script's Complete (`0x102224d8` or `0x10222516`) the rule
  asked for never came, and it now asks for the results screen filled with
  the battle's results, `0x110a47c9`), not yet by one
  session; M4's gate (`verify_native.py`) and
  its pilot (`0x1156d710`) are done, and twenty-two more stand-ins follow it,
  all twenty-three on by default (above); the first
  Present rung waits on owner decisions about its remaining lines
  (`docs/live_import_policy.md`, "Windowed"). Of the profile's earlier native
  candidates, `0x11357e10` and `0x11448aa0` are native (lane q-native2) and
  `0x112ee440` was left: the function index calls it a packed
  `float3pk` store, not Creative Assembly code. The next candidates the lanes
  measured: for the battle's pace, the lifted code under `0x101b5d90` (98% of
  the worker's model tick; the pace needs R + F at most 100 ms, lane q-pace),
  where the serial walk's vfn 8 target `0x103ec120` alone took 28 ms of the
  worker's processor time a tick before the lane's changes (4,428 calls)
  and the walks' targets are dispatchers, not leaves (lane q-worker: W
  52.3 ms after its changes, about 25 ms needed at 30 frames a second);
  for start-up, the Creative Assembly string functions (`ca_string_find`,
  `ca_string_equals`: 21.6 s of the main thread to the menu; native since
  lane r-startup as `0x100ff8f0` and `0x100f28a0`, above) and two of the four
  functions under `m_vfs.load_mods` (`112ddd70`, `100f3040`; the others,
  `112da500` and `112c1130`, are native, above), lane q-startup; and
  third-party code before the first frame to
  link from upstream builds, not to write by hand: dlmalloc's `malloc`
  (`101254a0`) and `free` (`10124e50`), 6.6 s, and IJG libjpeg, about 5 s
  (which version the image links is not established). The M5 method is
  proposed in `docs/m5_method_proposal.md` (lane q-m5): a prototype
  (`scripts/lift/raise/`) raises a lifted function's `/O2` C to C with locals
  for registers and flags, with prechecked memory, FP guards and the call
  protocol kept; on ten Creative Assembly functions it needed no hand-written
  line and matched the lifted functions on 199,745 randomised and 45,008
  recorded calls with exact flags; in its harness benches it ran 1.10-4.33
  times the lifted `/O2` speed with exact flags (median per function), and on
  the recorded calls of `0x1018ce70` and `0x1156a650` 2.45 and 4.69-4.73
  times, where their hand-written stand-ins run 13.3-13.6 and 29.6-29.8
  times. No raised function is in
  `live.exe`: its admission and install path, and a check of the guest's page
  protections, are owner decisions or next steps. The handwritten route of
  `docs/x64_next_milestone_candidates.md` has no successor frozen: its
  `entry_point` (`0x100edd70`) entry decision is admitted up to the hard stops
  `0x100edf41` and `0x100edf94`, while the lifted build runs `entry_point` to
  its return (the gameplay record's quit rungs).
- **Handwritten type recovery:** frozen by `CLAUDE.md`: no new layers,
  partitions or `*_ops` models in `port/recovered_types/` unless a request
  names the function or file. The last layer is Layer 86 of Partition 13
  (libcurl, which `CLAUDE.md` also excludes from hand reconstruction). Startup
  type recovery, resource loading (the rest of the XML object ABI) and unit
  cards (`0x10145c70`, `docs/x64_battle_unitcard_10145c70.md`) are paused with
  it.
- **Engine classes:** RTTI class recovery into headers, engine and FaceFX
  layouts, complete vtable bounds and callable method signatures, and general
  allocator and threading behaviour.
- **Identification:** identify engine modules (render, AI, battle, campaign,
  UI), refine recovered symbol names, and propagate symbols from exports and
  import thunks.
- **Startup audit re-admission:** `scripts/gen_startup_audit.py` still pins the
  63,326-function canonical index. Against the current 81,280-function local
  export its local-only tests fail (`initterm_e_int` finds 7 exact joins where
  1 is pinned). Re-pinning needs a reviewed admission, not a hash update.
- **Game integration:** the main loop, the Direct3D 11 renderer and the
  audio run as lifted code. Scripted sessions of the lifted build
  (`scripts/lift/battle_ticks.py run`, `scripts/lift/session.py`) are recorded
  apart from the start-up ladder in `port/lifted_live/gameplay_ladder.json`
  (`scripts/lift/gameplay_ladder.py`; each rung names its run log in the run
  archive and the source commit of its build). 18 of its 18 rungs are
  reached, none compared with the original. One whole session (`m_fe_sess`, 522 s, no
  new shim) boots to the front end, goes to Battles > Historical Battle >
  Pydna, starts, concedes and ends the battle (phases 7, C and D), shows its
  results screen, returns to the front end and ends by the front end's Quit
  and its tick: `DestroyWindow`, `PostQuitMessage(0)`, `entry_point` returns
  0, process exit code 0. The game also ends by its own quit on a window
  close. A grand campaign started through `user.script.txt`
  (`game_startup_mode campaign main_rome`) reaches its first tick and the
  campaign map, ends Rome's first turn by scripted clicks, runs all 115 AI
  factions' turns to Rome's second turn, writes its autosave to the run's
  private profile and loads it back to the campaign map
  (`game_startup_mode campaign_load auto_save`); two runs of the same input
  wrote saves whose unpacked models differ only in wall-clock values and one
  swap of two values in three records (`scripts/lift/save_compare.py`); the
  swap is a CHARACTER_DETAILS field that `0x107c9f30` alternates between
  `0xf6c806dd` and `0xf6c806de`, its phase drawn once per process from a
  `timeGetTime`-seeded generator: the game's own behaviour. From that
  autosave a battle of the campaign is fought (route `campaign_battle`, run
  `cb7_route`, 980 s, no STOP): the army attacks Velathri, the pre-battle
  panel's Attack is taken, not auto-resolve, the battle reaches its conflict
  phase and is conceded, and back on the campaign map the campaign tick passes
  BattleCompleted on (probe `0x10753e83`). A campaign is saved through the
  Game Menu under a typed name (route `campaign_save`: `csave.save`) and that
  save is loaded through the front end's Load Campaign screen (route
  `frontend_load`, from a copy of that run's profile) to the loaded world's
  first tick. The engine's
  sync logger writes no campaign sum in single player
  (`docs/gameplay_identity.md`), and its own target tick rate is not
  established. Still to reach: call-by-call comparisons with the original past
  `entry_point` and its threads, the campaign past Rome's second turn,
  networking; then hot paths moved to native pointer width.
- **Roadmap after this phase:** in this order.
  1. **Playable by a person.** Speed: the lifted build's "TIME TO FIRST
     FRAME" line came after 114 to 118 s in the integration's four runs to
     the menu of 2026-12-01 (and after 106 and 107 s in two of
     2026-12-02), as "Live execution" says above: 117 and 116 s
     in the runs of `b93b39a` and `3907fb5` with the ladder's recipe
     (`milestones.LADDER_RUN_ARGS`), which the run archive
     (`scripts/lift/run_archive.py`) keeps, and 118 and 114 s in the watched
     runs of the same two builds; lane q-startup's exclusive menu runs on a
     fresh profile came after 110.43 and 110.98 s on `7b29024` and after
     105.71 to 108.57 s with its two start-up fixes; the integrated build of
     2026-12-02 came after 102.097 s in its watched run in the original's
     conditions (107.694 s in the base build's).
     The archive's five earlier runs to the front end took 132 to 201 s:
     `5387eae` 133 and `54f73b1` 132 (the ladder's recipe), `72d6e1d` 135,
     `11c8c69` 201 and `716c6b1` 139 (lanes' scripted front-end sessions).
     The original's came after 9 s in its watched run of 2026-11-30. The
     Pydna replay's ticks 280-387 run at 9.914 a second and its frames at
     10.89 (lane p-perf, medians of 7 exclusive runs; 9.940 ticks a second
     in the integrated build's exclusive run), 10.04-10.25 ticks and
     12.1-12.3 Presents a second with the guarded regions back (lane q-pace),
     about the game's own pace of 10 a second; faster battles now need the
     worker's model tick shorter ("Next x64 milestone"; lane q-worker took
     it from 64.5 to 52.3 ms against main's `0258ba9`, ticks 10.242 and
     10.281 a second, one exclusive run each). The original's conflict ticks
     came at about 10.2 a second by its tick logs' file times (lane p-orig),
     which is not a timed measurement.
     Hands-on play: every recorded session is scripted input. What the shims
     leave out (`docs/live_import_policy.md`): Bink videos (each Bink import
     answers 0, no movie), XAudio2 (refused; the game goes on to its
     DirectSound sink), Steam (`SteamAPI_Init` answers 0), NVAPI (`nvapi.dll`
     is not found) and networking (the runner has no network: `socket`
     answers `WSAENETDOWN`; untested). Then long sessions.
  2. **Verification debt.** Of what the gate's battle run executes, 124,708
     instructions (8.3%, in 1,559 functions) are reached by no matching
     differential trial; 142,794 were before the longer directed search
     ("Live coverage" above).
  3. **Third-party binding.** Upstream x64 libcurl at the 17 entries the
     engine calls (`docs/libcurl_binding_audit.md`) and Lua at its 70
     (`docs/lua_binding_audit.md`; the image's Lua is the 5.1 release with
     `float` numbers, not stock 5.1.4), through adapters. The Lua 5.1 release
     is vendored and builds natively for x64 with the image's configuration
     (lane q-lua); the binding's plan is section 12 of the audit, and the
     owner decides its admission rule and the identity risk first. dlmalloc
     and IJG libjpeg, about 11.6 s of the main thread before the first frame
     (lane q-startup), are next to link from upstream builds.
  4. **M5, native scale-out.** The engine at native width: 77,253 of the
     81,280 canonical functions lie outside the modules `CLAUDE.md` keeps from
     hand reconstruction (MSVC CRT/UCRT 1,718, FaceFX SDK 1,136, Lua 499,
     libcurl 467, import thunks 207), 63,532 of them in the engine group
     (`work/module_map/modules.tsv`, whose module labels are inferred). The
     method, by hand or by a tool that raises lifted C to typed C, is the
     owner's decision; `docs/m5_method_proposal.md` (lane q-m5) compares the
     two with measurements and proposes the raiser of `scripts/lift/raise/`.
  5. **M6, memory above 4 GiB.** Lifted code keeps 32-bit pointers, so engine
     data above 4 GiB needs native code ("Native-width migration" above).
     The host's own memory is above 4 GiB already, and nothing host-only is
     left in the guest's range (lane q-mem); `docs/m6_first_type.md` proposes
     the first engine type to move (the render object of vtable
     `0x118e7824`).
  6. **Rust rewrite.** After decompilation and validation, the engine is to be
     rewritten in Rust for memory safety, modern tooling and long-term
     maintainability (`docs/rust_rewrite_decision.md`, approved 2026-11-19).

## Target binary

| File (in `Total War Rome II/`) | Role | Arch | Size |
|---|---|---|---|
| `empire.retail.dll` | **The entire game engine** (loaded by the exe) | x86 PE32, base 0x10000000 | 28 MB |
| `Rome2.exe` | Thin launcher: WOW64 check, registry, spawns game process | x86 PE32 | 0.8 MB |
| `data/*.pack` | Game assets (proprietary pack format, not code) | — | many GB |

Everything that matters is in `empire.retail.dll`:

- Built with MSVC. The `.msvcjmc` section marks a debug-ish retail build with
  JMC metadata; RTTI is on, so class names are recoverable from vftables.
- Sections: `.text` (24 MB), `.rdata`, `.data`, `.msvcjmc`, `_RDATA`, `.rsrc`, `.reloc`.
- **522 named exports** = 463 FaceFX (`OC3Ent::*`), 56 libcurl, `entry_point`,
  and two mod-option exports. See the lossless contract in
  `docs/x64_export_contract.md`; the older PE text dump drops alias names.
- Imports (`pe_meta/empire.retail_imports.json`): D3D9 + D3D11 + OpenGL,
  Steam API, Bink video, OpenSSL (LIBEAY32/SSLEAY32), Twitch SDK, WinMM/DInput8.
- PE/DLL initialization entry RVA 0x16841D0; the launcher-facing `entry_point`
  is ordinal 520 at original VA 0x100EDD70 (RVA 0x0EDD70).

## Getting started

### Toolchain

These are the **minimum supported versions**. Anything older is not
reproducible against the pinned artifacts in `port/` and `generated/canonical/`.

| Component | Required | Verified in use | Notes |
|---|---|---|---|
| Ghidra | **12.1.3** | 12.1.3 | Vendored in-tree at `ghidra_12.1.3_PUBLIC/`. Do not mix with a system Ghidra; the export scripts depend on this layout. |
| JDK | **Eclipse Adoptium OpenJDK 25 LTS** | 25.0.4.1+101 | `C:\Program Files\Eclipse Adoptium\jdk-25.0.4.101-hotspot`. Ghidra 12.1.3 requires a JDK ≥ 21. |
| Python | **3.15** | 3.15.0 (`C:\Python315`) | Automation, static gates, provenance tests. CI also runs 3.14. |
| capstone (Python package) | the version `port/lifted/manifest.json` records: **5.0.7**, as `capstone.__version__` reports it | pip `capstone` 5.0.9, whose module reports 5.0.7 | The x86 decoder of the lifted tier (`scripts/lift/`) and of `scripts/build_whole_binary_contracts.py`. `build_live.py` keeps the version in `core/.lift_stamp` and lifts again when it changes. CI does not install it. |
| pefile (Python package) | not pinned | 2024.8.26 | Only `scripts/lift/check_openssl_shims.py`, the gate's `openssl` step. CI does not install it. |
| MSVC | **Visual Studio Build Tools 2026** | 18.10.12224.181 | x64-only. MSVC toolset 14.51.36231. `/Brepro` + `/WX` builds are hash-locked, so the exact toolset version affects committed hashes. |
| Windows SDK | **10.0.26100.0** | 10.0.26100.0 | Provides the Win32 headers the port targets use. |
| CMake | **4.3.1** | 4.3.1-msvc1 (VS-bundled) | The build scripts resolve CMake from the VS install, *not* from `PATH`. |
| Ninja | **1.13.2** | 1.13.2 | Also resolved from the VS install. |
| Git | **2.50+** | 2.55.0 | Version control and evidence provenance. |
| REA CLI | **6.4.0** | 6.4.0 | `rea` is globally installed via npm and drives the Ghidra provider. |

Project dir: `X:/decompilation`; Ghidra project: `workspace/TW2`.

The Python tools use the standard library and sibling scripts, except the
lifted tier, which needs the two packages in the table. The lifter
(`scripts/lift/lifter.py`, `driver.py`, `ops/`) and the tools built on it
(`build_live.py`, `compare_orig.py`, `live_verify.py`, `profile_live.py` and
others in `scripts/lift/`) import `capstone` when they load, and
`curl_api_sites.py` and `scripts/build_whole_binary_contracts.py` when they
run, so `build_live.py` and the full `gate.py` below fail without it;
`check_openssl_shims.py` also imports `pefile`. There is no
`requirements.txt`. The public tests (`run_public_tests.py`) and
`gate.py --quick` run without either package, as CI runs them: the tests that
need capstone are skipped and say so (89 in each Python job of Tests run
46294443387). PE parsing in `scripts/pe_info.py` is hand-rolled on `struct` on
purpose: the export contract depends on exact byte offsets. Node 24 is
installed only to host the global `rea` npm shim; there is no `package.json`.

`scripts/build_compile_island.bat` and `scripts/test_compile.bat` call bare
`python`. If `where python` lists `C:\Python314\` first, the shell inherited a
stale `PATH` from a long-lived process such as `explorer.exe`. Restart it (or
sign out and back in) and open a new terminal; do not edit `PATH`.

### Build and test

```bat
:: x64 bootstrap build + CTest (resolves CMake/Ninja from the VS install)
scripts\build_x64_bootstrap.bat

:: public source/fixture suite, as run in CI
py -3.15 scripts/run_public_tests.py

:: full Python gate suite, including local-only original-byte provenance
py -3.15 -m unittest discover -s scripts -p "test_*.py" -t scripts

:: status page, written to out/status-site
py -3.15 scripts/gen_status_site.py

:: live tier (needs the game folder Total War Rome II\): lifted.dll and live.exe,
:: then a run to the main menu that ends 15 s after the game's first-frame line
py -3.15 scripts/lift/build_live.py
py -3.15 scripts/lift/build_live.py --run --run-only --max-rounds 1 -- --max-insns 0 --max-seconds 480 --stop-after "log:TIME TO FIRST FRAME+15"

:: the live tier's checks: --quick needs no game (what CI runs); the full gate
:: builds, compares start-up and entry_point with the original, and replays the battle run
py -3.15 scripts/lift/gate.py --quick
py -3.15 scripts/lift/gate.py

:: Ghidra headless analysis
scripts\analyze_dll.bat
scripts\run_headless.bat workspace TW2 -process empire.retail.dll ^
  -postScript ExportAllDecompiled.java X:\decompilation\src_out 0 1000
```

The full original-byte suite needs the local game image, canonical exports, and
frozen analysis reports, and its corpus identity pins must be reviewed after a
new export. Public CI does not claim those local proofs. See
[continuous integration](docs/continuous_integration.md) for the public
workflows and SonarQube Cloud setup.

Every launcher of `live.exe` or `orig32.exe` (`build_live.py --run`,
`gate.py`, `compare_orig.py`, `profile_live.py`, `battle_ticks.py run`,
`session.py run`, `watch_lifted.py`, `run_original.py`) takes live-run
slots: up to N ordinary runs share the machine (N from
`%LOCALAPPDATA%\aeterna\live_lock\slots.json`, 1 to 3, 1 without it), while
speed measurements, records compared with the original, gate runs and
launches of the original take every slot, and
`python scripts/lift/live_lock.py` shows who holds them and who waits.
`build_live.py` lifts again by itself when `core/.lift_stamp` says the lifted
sources were written by other tools (`--relift` forces it), and refuses to
link functions the verified ledger does not hold. Runs leave tracked files
alone unless given `--record`. Several checkouts at once:
[docs/parallel_lanes.md](docs/parallel_lanes.md).

## Pipeline

1. `scripts/validate_rome2.bat`: import, analyze and export `Rome2.exe`
   (584 functions → `src_out/Rome2.exe/decomp/*.c`). Done.
2. `scripts/analyze_dll.bat`: full auto-analysis of `empire.retail.dll`. Done;
   the older batch-export audit still lists 35 missing decompilations in
   `work/missing_decomp.txt`, but the canonical export is complete.
3. Batch decompile export with `run_headless.bat … ExportAllDecompiled.java`
   (1,000 functions per batch, resumable, index at
   `src_out/empire.retail.dll/function_index.txt`). Done: 81,280 canonical
   functions.
4. Type recovery: guest32 layouts, contracts and bounded C17 reconstructions in
   `port/recovered_types/`: 2,210 functions through Layer 86 (Partition 13),
   frozen by `CLAUDE.md` since; see the type-recovery layers in
   [progress.md](progress.md).
5. Symbolic renaming: exports, `steam_api` thunks, D3D vtables, string-xref
   names. FuncID pass complete: all 81,280 canonical functions named with
   tiered `[H]`/`[M]`/`[L]` confidence; `[L]` names remain open to refinement.
6. 64-bit port. The lifted tier (`scripts/lift/`, `port/lifted_runtime/`,
   ledgers in `port/lifted/`) translates every function into C verified
   against the original bytes; the live runner (`port/lifted_live/`) links
   it into one x64 process with its imports shimmed to x64 Win32, Direct3D 11
   and DirectSound 8. That code keeps 32-bit guest pointers. Native width
   (pointer-width fixes, calling-convention normalization from `__thiscall`
   to x64 `RCX`, and relinking against 64-bit dependencies such as
   `steam_api64` and OpenSSL x64) has twenty-three stand-ins in
   `port/native/`; the handwritten test-only startup slices are in
   `port/x64_*`.

## Repository layout

```
X:/decompilation/
├── scripts/        # automation: Ghidra postScripts, batch files, Python tools and gates
│   └── lift/              # lifter, ledger driver, live build, gate, run and comparison tools
├── port/
│   ├── lifted/            # lifted-tier ledgers and manifest (the generated C is not committed)
│   ├── lifted_runtime/    # runtime and runner the lifted C is verified with
│   ├── lifted_live/       # live runner: live.exe, import shims, bridges, milestone ladder
│   ├── native/            # native stand-ins for lifted functions (verify_native.py admits them)
│   ├── recovered_types/   # guest32 layouts, contracts.json, C17 reconstructions + tests
│   ├── x64_*/             # x64 bootstrap, exports, probe, headless, ported slices, runtime
│   └── startup_audit*/    # startup initializer audit outputs and locks
├── src/            # generated compile-island headers and decompiled-source manifest
├── tests/          # public native CTest and terminal runtime tests
│   └── lift_ref/          # reference debugger: the original bytes' side of the lifted trials
├── docs/           # design notes, specs, and recovery records (see below)
├── site/           # status page template
├── work/           # FuncID tables, analysis reports, worklists
│   └── module_map/        # every canonical function's module (generated by build_module_map.py)
├── pe_meta/        # PE exports/imports/strings dumps
├── src_out/        # raw decompiled C per binary (generated, gitignored)
├── generated/      # canonical export (generated, gitignored)
└── workspace/      # Ghidra project (gitignored, large)
```

## Documentation

- **Progress:** [progress.md](progress.md) (milestones and type-recovery
  layers), [status page](https://ctclostio.github.io/aeterna-roma/).
- **Analysis:** `docs/canonical_export.md`, `docs/code_recovery_wave.md`,
  `docs/engine_architecture.md`, `docs/funcid_report.md`,
  `docs/funcid_track3_report.md`, `docs/process_audit.md`.
- **Type recovery:** `docs/type_recovery.md`, `docs/vfs_recovery.md`,
  `docs/xml_loader_recovery.md`, `docs/unitcard_*_recovery.md`.
- **x64 port:** `docs/x64_bootstrap.md`, `docs/compile_island.md`,
  `docs/guest32_slice.md`, `docs/x64_export_contract.md`,
  `docs/x64_reproducible_build_v2.md`, `docs/startup_audit_spec.md`, the
  `docs/x64_startup_*.md` and `docs/x64_battle_*.md` milestone records, and
  `docs/x64_next_milestone_candidates.md`.
- **Lifted tier and live runner:** `docs/lifted_tier.md` (the lifter, the
  ledger, the live build, the original's records and gameplay identity),
  `docs/lua_binding_audit.md` and `docs/libcurl_binding_audit.md` (where
  upstream x64 libraries can replace the image's own).
- **Process:** `docs/continuous_integration.md`, `docs/parallel_lanes.md`
  (several checkouts building and running at once),
  `docs/pi_swarm_evaluation.md`.

## License

Project-authored software is released under the [Unlicense](LICENSE): anyone
may use, modify, redistribute, or sell it for any purpose, without an
attribution requirement. Contributions are accepted under the same terms.
This dedication applies to rights held by the contributors; it grants no
rights to Creative Assembly/SEGA's original game, assets, trademarks, or
third-party components. Game-based analysis still requires your own copy.
