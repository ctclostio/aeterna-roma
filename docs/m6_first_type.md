# M6: the first data type above 4 GiB

M6 of the native migration (progress.md, "M6, engine data above 4 GiB: not started") puts engine data above 4 GiB
one type at a time: a type's pointers widen to 64 bits once every function that touches them is native, raw data
buffers first, and (in the approved plan) M6 is done when the process commits more than 4 GiB of engine data. This note
(lane q-mem, 2026-12-02) gives the numbers a first type would be chosen by: where the memory is now, what in the
guest's range is not the engine's, what the engine sizes by the memory it is told about, the guest's VirtualAlloc'd
space by allocation site, and the candidates with the functions that touch them. It changes no layout and adds no
native function.

## Where the memory is

`live.exe` now prints a `[host memory]` line after each `[memory]` line, and two report lines: what the host has
committed above 4 GiB, and what it held in the guest's range before that range was reserved (`live_main.c`,
`host_line`, `report_memory`; `status.json` `memory`). Runs of lane q-mem's build (`live.exe` `e5aed053...`,
`lifted.dll` `fbc94593...`, source `7b29024` plus this change), shared slots:

| Place | Run | Guest reserved / committed | Guest free, largest free run | Host above 4 GiB: private, mapped, images |
|---|---|---|---|---|
| menu (TIME TO FIRST FRAME) | menu run, `last_run.txt` `a5499626...` | 1,144.4 / 1,143.2 MiB | 2,951.5 MiB, 1,436.9 MiB | 1,154.8, 26.5, 1,529.1 MiB |
| battle conflict (probe `0x1018583f`) | Pydna replay `q_mem_pydna2`, `run.txt` `35b0beb4...` | 1,200.8 / 1,199.6 MiB | 2,895.1 MiB, 1,539.8 MiB | 2,680.9, 27.8, 1,533.1 MiB |
| campaign turn end (probe `0x107b34ba`, FactionTurnEnd) | campaign run `q_mem_campaign2`, `run.txt` `ab0b89fc...` | 1,288.4 / 1,287.3 MiB | 2,807.4 MiB, 1,460.9 MiB | 3,345.0, 26.5, 1,533.1 MiB |

Before this change the same places read (base builds; no host line then): menu 1,144.4 / 1,143.3 MiB, 2,951.4 MiB
free, largest run 1,436.9 MiB (lane p-rungs' menu run, `live.exe` `9ad22de5...`); conflict 1,200.9 / 1,199.7 MiB,
2,895.0 MiB free, largest run 1,540.7 MiB (lane p-native's `m4_off_2`, `live.exe` `7fadab9e...`, the same
`lifted.dll`). The change moves no allocation, so the guest figures agree to within a run's noise (0.1 MiB, and
0.9 MiB in the largest run). The Pydna run held at most 1,524 MiB reserved (as the menu run did: a start-up peak)
and 1,222 MiB committed, against 4,095.8 MiB; the host process committed at most 3,959.5 MiB
(3,958.9 MiB in `m4_off_2`). The campaign run (the `t2_end_turn` recipe of `gameplay_ladder.json`, stopped 120 s
after the save) held at most 1,524 MiB reserved and 1,345 MiB committed, the host process 4,755.2 MiB committed; no
run of a base build printed the turn end's `[memory]` line, so the campaign has no before figure.

## What in the guest's range is not the engine's

The guest has the low 4 GiB at its own addresses (`live_main.c`, `reserve_guest_space`): every range of it that was
free when `live.exe` started is reserved before the image is loaded, so nothing the host allocates later (the
runner's tables, `lifted.dll`'s data, the Direct3D runtime and driver, DirectSound, the threads' host stacks) can land
there. What the runner itself puts into the range, by call site (`galloc`, `gdup`, `vm_alloc` in
`port/lifted_live/live_main.c`, `d3d11_bridge.c`, `audio_bridge.c`), all of it with a pointer the guest holds:

| What | Where | Why the guest needs the address |
|---|---|---|
| the guest's `HeapAlloc`, `HeapReAlloc`, `LocalAlloc`, `GlobalAlloc`, `CoTaskMemAlloc` blocks | runner heap `0x60000000-0x6f000000` (`live_heap.c`) | the guest's own blocks |
| strings and buffers handed to the guest (command lines, `SysAllocString`, resource data, `FormatMessage`-style results, the launcher's arguments) | runner heap (`gdup`) | returned to the guest |
| static TLS blocks of guest threads | runner heap | the guest's TLS array points at them |
| COM objects and their vtables of the bridges (`d3d11_bridge.c` `b11_wrap`, `audio_bridge.c`) and the COM proxies | runner heap | the guest calls through them |
| shader blobs and reflection strings (`ID3D10Blob`, `ID3D11ShaderReflection` names) | runner heap | the guest reads them |
| `ID3D11DeviceContext::Map` shadows, and a dynamic resource's mirror (one shadow for its lifetime) | runner heap, pages watched with `MEM_WRITE_WATCH` | `D3D11_MAPPED_SUBRESOURCE.pData`: the guest writes and reads through it |
| `IDirectSoundBuffer::Lock` stages | runner heap | the lock's pointers |
| arguments of a guest callback (`ID3DInclude::Open`) | runner heap, freed after the call | passed to the guest |
| file views (`MapViewOfFile(Ex)`: a copy of the file's bytes) | `vm_alloc` | the view's address |
| guest thread stacks and thread blocks (TEB), the PEB, the TLS array, the process parameters, Rome2.exe's headers at `0x400000` | `vm_alloc`, `0x7fff0000-0x80000000`, `0x400000` | `fs:`, the PEB walk, `GetModuleHandle(NULL)` |

So nothing of the runner's or the bridges' sits in the guest's range without a guest-visible pointer, and nothing
could be moved out: a Map shadow is the memory the guest writes the vertex data into, a mirror is that shadow kept
between maps so that a `WRITE_NO_OVERWRITE` map needs no copy (`d3d11_bridge.c`, above `B11_WATCH_MIN`). The host's
own regions in the range are those Windows had made before `live.exe`'s first line ran; `live.exe` now counts and
lists them (report line `host memory below 4 GiB`). In the menu and Pydna runs: none in the user range, and two pages
in the hole `0x7ffe0000-0x80000000`, 8 KiB: `0x7ffe0000`, the shared user data page Windows maps at that address in
every process, and `0x7ffe3000`, also there before `live.exe` ran; neither is `live.exe`'s to move. There is nothing
host-only to move: the host's memory is already above 4 GiB (2,680.9 MiB private at the battle's conflict phase).

## What the engine sizes by the memory it is told about

`GlobalMemoryStatusEx` (import slot `0x1172f158`) is called at three places:

| Call | Function | What the answer does |
|---|---|---|
| `0x100d55ce` | `0x100d5150` | `ullTotalPhys` goes into a system-information string next to the registry's `ProductName` and `CurrentBuildNumber`: a report |
| `0x112f61a4` | `0x112f6190` | the line `Total Phys Mem %u MB, Total Page File %u MB, Total Vrt Mem %u MB`: a report |
| `0x10103278` | `0x10103220` | fills one `MEMORYSTATUSEX` at `0x11af4098` once (a thread-safe static) and returns it to `0x10102310` and `0x10102350` |

- `0x10102310(lo, hi)` is `ullTotalPhys >= hi:lo`. Its one caller, `0x112b3040` (`0x112b3088`), pushes `-1` and
  `0x86400000`: the threshold is `0xffffffff86400000`, more than any machine has. It asks only when the byte at
  `0x120325e0` is 1; that byte lies in the zero-filled part of `.data`, and the only instruction in the image that
  names it is that compare (`0x112b3078`). So `0x112b3040` returns 1 (the byte 0) or false (the byte 1) whatever the
  physical memory, and its callers `0x112cf6c0` and `0x112e3480` branch on that.
- `0x10102350` is `ullTotalVirtual > 0x80000000` (`0x1010238d`-`0x1010239a`), kept at `0x11af4229`. Its one caller,
  `0x1157e5f0` (`0x1157e7ad`), uses `0x200000` instead of `0x100000` (and 128.0 instead of 64.0) for the object it
  builds at `+0x41c` (`0x11563740`) when this is true, dword `0x1c5ac` of the object at `[0x120f5cb4]` is 5 and dword
  `0x1c72d` is not 3.

`live.exe` passes the host's physical and page-file figures through and answers `ullTotalVirtual = 0xfffe0000`
(`live_main.c`, `SHIM(GlobalMemoryStatusEx)`): what 32-bit Windows gives a large-address-aware process. So the only
decision the engine takes on these answers already goes the way it does on Windows, and answering more physical
memory changes no branch: there is nothing to test.

The other sizes the image takes from outside:

- Video memory. `gfx_video_memory <int>` ("Override available video memory (bytes)", object `0x119f2318`, default 0,
  registered at `0x10007ee0`) and `gfx_unlimited_video_memory <bool>` ("Enable unlimited video memory allocation",
  object `0x119f0940`, default false, `0x10007e30`). The bridge gives `DXGI_ADAPTER_DESC1`'s sizes as 32-bit values,
  `0xffffffff` at most (`d3d11_bridge.c`, `b11_size32`). Over budget, `0x11404f40` calls `0x11405e00` and writes
  `Downgrading, Over budget by %d MB` (`0x114052c3`) through `0x1145c820`, the writer of the `gfx.log.txt` lines
  `0x11425840` makes (`available.unlimited_video_memory = TRUE`, `current.unlimited_video_memory = FALSE` in these
  runs). No `gfx.log.txt` under the lanes' `generated/lifted/battle_ticks` run folders (124 paths, this lane's runs
  included) has that line: the budget does not bind. Texture memory is the driver's, above 4 GiB, in any
  case.
- The engine's allocator (`0x10123e40`; state `0x11afa700`) reserves as requests come: segments with
  `VirtualAlloc(MEM_COMMIT | MEM_RESERVE)` (`0x10123fb5`), and requests of `0x40000` bytes or more (the value
  `0x10123693` stores at `0x11afa6f0`, compared at `0x10123e6b`) as their own `MEM_TOP_DOWN` blocks (`0x10123ed2`,
  flags `0x103000`). This survey found no budget that caps it.

So the engine does not hold back memory it could use: within the guest's 4 GiB it takes what its content needs, and
what more memory would buy is room for more content (M6), not a different budget. The exclusive-run budget of this
stage was not spent on a test.

## The guest's VirtualAlloc'd space by site

`live.exe --alloc-sites FILE` writes each successful guest `VirtualAlloc` and `VirtualFree` with the call's return
address and the image addresses above it on the guest stack; `scripts/lift/alloc_sites.py` adds them up by site (a
caller is kept when the bytes before it decode as a call, and named by `work/binary_contracts`' function bodies).
With `--skip 10123e40,101254a0,100fcc80,100d12b0,10125780` (the allocator's own layers, labelled
`mem_virtualalloc_reserve_pages`, `dlmalloc_alloc`, `core_heap_alloc` (15,778 call sites), its one-argument thunk
(8,008) and `dlmalloc_realloc`) a site starts at the function that asked. Module names are
`work/module_map/function_modules.tsv`'s, function names the contracts' labels.

Pydna replay (`sites_pydna.txt`, sha256 `1463abb1...`): 49,808 `VirtualAlloc` and 44,092 `VirtualFree` calls;
891.4 MiB held at the conflict probe (173.3 s), 914.4 MiB at most (178.1 s). Of the 1,200.8 MiB reserved then, the
rest is the image (34.2 MiB), the runner heap's range (240 MiB) and 35.2 MiB of thread stacks, thread blocks and
the like. Of the 891.4 MiB,
505.3 MiB are blocks of `0x40000` bytes or more that have one owner each (98 owners), 385.1 MiB are the allocator's
segments, which hold every smaller block of every type (306 functions grew them), and 1.1 MiB other. The largest
owners of blocks at the conflict:

| MiB | Blocks | Owner (first caller past the allocator) | Module |
|---:|---:|---|---|
| 122.6 | 3 | `0x10feb8e0` `ak_alloc_hook`, from `0x115e0c30` `ak_memorymgr_create_pool` | Wwise SDK (third-party) |
| 106.2 | 100 | `0x102991e0` `core_block_arena_alloc_1m` (1 MiB blocks, shared by its users) | core |
| 60.6 | 54 | `0x10102f50` `core_heap_alloc_aligned` (28.4 MiB in 27 from `0x113c3a70`, from `0x113f0430` `render_font_load_from_vfs_file`) | core |
| 21.5 | 4 | `0x1136a530` `vector_u32_insert_fill`, from `0x115b1ff0` from `0x115635a0` from `0x11563740` | core (owner: render, below) |
| 14.9 | 14 | `0x10597e60` `fs_buffered_stream_read_string_append` | fs |
| 14.6 | 5 | `0x1100a3e0` `image_u32_buffer_ctor_alloc`, from `0x1103d080` `ui_image_cache_get_or_load` | ui |
| 10.7 | 3 | `0x11563740` (render, below) | render |
| 10.1 | 28 | `0x112c8be0` `vfs_pack_entry_stream_is_ready_locked` | fs |
| 9.2 | 3 | `0x110cbf20` `ui_loading_ui_context_tick_render_and_accumulate_time` | ui |
| 8.1 | 2 | `0x113557d0` `grid2d_dword_buffer_ctor_zero` | core |
| 8.1 | 1 | `0x1039bfd0` `terrain_height_pair_grid_1024_ctor` | terrain |

Campaign turn (`sites_campaign.txt`, sha256 `df537793...`): 72,317 `VirtualAlloc` and 66,124 `VirtualFree` calls;
979.1 MiB held at the turn end (509.2 s), 998.3 MiB at most (595.6 s); blocks with one owner 579.1 MiB (114
owners), segments 399.0 MiB (360). The same allocators lead (Wwise 122.6 MiB, the block arena 98.8 MiB, the
aligned heap 83.3 MiB); then the UI image buffers (`0x1100a3e0`, 34.2 MiB in 9), `0x113ac760`
`render_named_resource_base_ctor` (18.8 MiB in 50), `0x1095c200` (18.2 MiB in 3), `0x10597e60` (17.0 MiB in 16)
and `0x112aa710` (16.2 MiB in 3). The render object below holds 2.1 MiB there, in 3 blocks.

## Candidates

What makes a first type: raw data (no pointers inside, so no layout of its own changes), one owner, few functions
that touch it, and enough bytes to show. By owner:

- Wwise's pools (123.7 MiB with the 1.1 MiB `0x115e0c30` takes itself): the largest, but Wwise is a third-party SDK
  (CLAUDE.md section 2: not hand-reconstructed), and no native Wwise of this version is in the repo. Out.
- The 1 MiB block arena (`0x102991e0`, 106.2 MiB) and the aligned heap (`0x10102f50`, 60.6 MiB) are allocators:
  every type they serve would widen together. Not a type.
- The render object of vtable `0x118e7824` (`work/binary_contracts/vtable_class_contracts.tsv`: render, 6 slots),
  built by `0x11563740` from `0x1157e5f0` (`0x1157e87d`) and kept at `+0x41c` of its holder; the parameters
  `0x1157e5f0` passes include the `0x100000` or `0x200000` the large-address answer picks (above), how that sizes
  the levels was not traced. Two raw buffers hang off it, 32.2 MiB in 7 blocks at the conflict (the smaller levels
  of each are in segments, not counted):
  - `+0x9c`: a table of 16-byte grids `{+0 counts, +4 width, +8 height, +0xc width*height}`, one per level, each
    level half the last; the counts are `u16`, allocated and zeroed at `0x11563c6e`-`0x11563c7e`. 10.7 MiB.
    `port/native/tile_feedback.h` reads the same layout.
  - `+0xa4`: a level array of 24-byte entries `{u32 vector, width, height, width*height}` (`0x115635a0`), the
    vectors grown by `0x115b1ff0` and `0x1136a530`. 21.5 MiB.

  The functions that touch them, found: `0x11563740` (allocates both), `0x115635a0` (the levels), `0x11567d10`
  (frees both: its fields `[0x27]` and `[0x29]`), `0x115c0940` (hands `+0x9c` to `0x1156d710`), `0x1156d710`
  (counts up; native in `port/native/tile_feedback.h` and admitted, off by default), `0x11576670` (reads the counts
  through their addresses, doubles and zeroes them, and tells which grid an address is in by comparing it with the
  grid's bounds), and for `+0xa4`, per their canonical decompilations, `0x1159e3f0`, `0x115b17d0`, `0x115a0690` and
  `0x115855c0`, which read the level array, and `0x11554da0`, `0x11554fa0`, `0x115559d0` and `0x11555bd0`, which
  they hand it to (each maps a texture through `0x1142c0d0`). That is 14 functions of this type, one of them
  native. `work/binary_contracts/class_field_layouts.tsv` names only `0x11563740` and
  `0x11567d10` for `+0x9c`, and those and `0x1159e3f0` for `+0xa4`: its evidence is a lower bound
  (`0x115c0940` reads `+0x98` and `+0x9c` and is not listed). Shared helpers in the path: `0x100eaf40`
  (`vector_u32_push_back`, 3,478 call sites) stores each count's address into a 4-byte slot, and `0x115b1ff0` /
  `0x1136a530` (1 and 3 call sites) grow the levels.
- The UI image buffers (`0x1100a3e0`, 14.6 MiB in 5 at the conflict and 5.1 MiB of smaller ones; 34.2 MiB in 9
  at the campaign turn end), the font loads (`0x113c3a70`,
  28.4 MiB in 27), the terrain height grid (`0x1039bfd0`: one block of 1024 x 1024 8-byte elements, its holder
  `{+0 data, +4 count}`, 8.1 MiB) and `0x113557d0`'s grids (8.1 MiB in 2): raw data too, but their holders have no
  vtable, so the contracts have no field evidence for them, and the functions that touch them were not counted in
  this survey: not established.

The render object's buffers are the first type: one owner, raw `u16` and `u32` elements, 14 functions found, one of
them native already, and at its far end a mapped texture the bridge already handles.

## What a pilot would take

- Its 14 functions native, each admitted by `verify_native.py` (ledger, the original's bytes, the lifted function,
  the Pydna replay's ticks with the native code off and on). `0x1156d710` is.
- The 4-byte homes of the buffers' addresses: each grid's `+0`, each level's vector, and the dword array
  `0x1156d710` pushes count addresses into (read back by `0x11576670`). Widened to 8 bytes, the grid (16 bytes) and
  the level entry (24 bytes) change size, so every function that walks them changes at once, and the pushes need a
  push of their own, not `0x100eaf40`. Kept at 4 bytes, the field would hold something else than an address (an
  option only, not designed here): `0x11576670`'s bounds compare then has to hold for it too.
- The two allocations (`0x11563c6e`, and `0x1136a530` under `0x115635a0`) and the two frees in `0x11567d10` done
  above 4 GiB by the native side.
- Gain: 32.2 MiB of the guest's range at the conflict phase, 2.1 MiB at the campaign turn end. Small against the M6
  bar (more than 4 GiB of engine data committed); what it buys is the mechanism, on a type with one owner. The UI
  images, fonts and terrain grids are the next raw buffers by size once their functions are counted; Wwise's pools,
  the largest, need a native Wwise.
