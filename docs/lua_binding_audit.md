# Lua binding audit: can upstream x64 Lua replace the lifted Lua at its API entries?

Read-only audit of `empire.retail.dll` (x86 PE32, base `0x10000000`) at commit `1fc6895`. It feeds milestone M5 of
the native migration plan ("Lua 5.1.4: upstream x64 build bound at its public API entries, after an audit of whether
engine code reaches into its internals"). No runner, build or `port/recovered_types/` file was changed.

**Verdict: yes.** Engine code reaches Lua only through 70 entry points, all public `lua_*`/`luaL_*` API plus one
Creative Assembly (CA) setter: 9,701 direct call sites in 1,420 engine functions. It makes no calls into Lua
internals and never reaches into Lua structures. Lua code calls nothing in the engine except through function
pointers. The binding still needs real adapter work:

* The image is **not stock 5.1.4**. It is a float-`lua_Number` build of an earlier 5.1 release with CA patches.
* Guest pointers must stay below 4 GiB.
* Guest `lua_CFunction`s must be dispatched from native Lua.
* `longjmp` crosses lifted frames.

These are covered in sections 5, 7 and 8. Statements about upstream Lua are marked *(upstream, not checked against
source)*: no Lua source exists on disk under `X:\decompilation`, `X:\Sandbox`, `C:\Games\CHIM` or `C:\LoreRim`, and
nothing was downloaded.

## 1. Inputs and tools

| Input | Use |
|---|---|
| `X:\decompilation\Total War Rome II\empire.retail.dll` | all code and data evidence (capstone 32-bit decode, pefile) |
| `src_canonical_out/empire.retail.dll/canonical_function_index.tsv`, `port/lifted_live/extra_functions.tsv` | function bodies (93,107 functions) |
| `work/binary_contracts/function_contracts_part{1,2}.tsv` | prior labels (identical to the `work/funcid_*.tsv` labels for all 513 Lua-block rows) |
| `port/recovered_types/lua_*_ops.c` (`/* 0xADDR */` comments) | prior hand-matched names, 153 functions (read only) |
| `port/recovered_types/guest32_layouts.h` | 32-bit Lua layouts, cross-checked against code below |
| `Total War Rome II/data/*.pack` (7 of 36 scanned) | precompiled-chunk check (section 5) |

Outputs:

* `docs/lua_binding_audit.md`: this document.
* `docs/lua_binding_audit_functions.tsv`: 532 rows giving address, size, module, name, confidence and sources.
* `scripts/lift/lua_api_sites.py`: **reusable.** It regenerates the table in section 3, adds per-entry marshalling tags,
  and gates that no engine call targets a non-API Lua function (exit 1). It also lists engine immediates into Lua code
  and Lua references to writable data. It takes 3 s. In a worktree, which has no game binary, pass `--image <path to empire.retail.dll>`.

The one-off analysis scripts (call-graph scan, argument recovery, shape classifier, header-read scan, thread check)
stay in the session scratch folder. They are not part of the repository.

## 2. The Lua code in the image

There are two contiguous blocks, 532 functions and 92,283 bytes in total:

* **core + lauxlib**, `[0x10f43be0, 0x10f54ac0)`: 335 functions (332 canonical + 3 extra), 64,109 bytes.
* **libraries**, `[0x116cfa80, 0x116d703c)`: 197 functions (181 + 16 extra), 28,174 bytes.

How the bounds were fixed:

* At each edge, the neighbouring code has engine callers and engine callees; for example, 0x10cabe80 calls the
  function that starts at 0x10f54ac0.
* Inside the blocks, the only direct callees outside Lua are CRT functions.
* The only writable data any Lua instruction references is `0x11fb5b30`, the CA print hook (section 5).
* No engine instruction holds an immediate or displacement into Lua code (`lua_api_sites.py`: 0).

| Module (approximate run) | Funcs | Bytes | | Module | Funcs | Bytes |
|---|---:|---:|---|---|---:|---:|
| lapi `0x10f43be0` | 65 | 4,457 | | lmem `0x10f4dfc0` | 3 | 284 |
| lauxlib `0x10f44f80` | 34 | 4,182 | | llex `0x10f4e0f0` | 16 | 4,521 |
| CA setter `0x10f460d0` | 1 | 10 | | lparser `0x10f4f540` | 33 | 9,764 |
| lobject `0x10f460e0` | 8 | 1,399 | | lundump `0x10f52000` | 7 | 2,594 |
| lzio `0x10f46720` | 6 | 371 | | lcode `0x10f52a70` | 43 | 7,584 |
| lstate `0x10f468c0` | 8 | 1,084 | | linit `0x116cfa80` | 1 | 59 |
| ldebug `0x10f46d50` | 23 | 3,714 | | lbaselib `0x116cfac0` | 40 | 4,265 |
| ldo `0x10f47d10` | 18 | 3,289 | | ltablib `0x116d0cb0` | 12 | 2,187 |
| lfunc `0x10f48a80` | 10 | 933 | | liolib `0x116d1580` | 31 | 4,462 |
| lgc `0x10f48e60` | 21 | 5,425 | | loslib `0x116d27f0` | 13 | 1,799 |
| lstring `0x10f4a500` | 3 | 894 | | lstrlib `0x116d2f40` | 28 | 6,462 |
| ltable `0x10f4a8a0` | 17 | 3,046 | | lmathlib `0x116d4b10` | 29 | 2,189 |
| ldump `0x10f4b510` | 4 | 1,189 | | ldblib `0x116d54a0` | 18 | 3,242 |
| lvm `0x10f4b9d0` | 12 | 9,170 | | loadlib `0x116d61d0` | 16 | 2,956 |
| ltm `0x10f4dee0` | 3 | 199 | | bit (not stock) `0x116d6de0` | 9 | 553 |

`0x116d1f30` (in liolib's run) is an inlined copy of UCRT `fscanf`, not Lua. Its contract label "fprintf" is wrong.

**Name confidence** in `lua_binding_audit_functions.tsv`:

| Confidence | Count | Basis |
|---|---:|---|
| high | 178 | verified by disassembly in this audit, or named by a `luaL_Reg` string next to the pointer in the image |
| medium | 154 | hand-matched in `port/recovered_types/lua_*_ops.c`, or names from strings and callers here without a body check |
| low | 186 | only the `function_contracts` / `funcid` label, normalised |
| none | 14 | placeholder label or no label (mostly the 19 lifted-only extra functions) |

### Library tables

The `lualibs[]` table at `0x11921f10` lists the openers:

| Library | Opener |
|---|---|
| `""` | `0x116d0ba0` |
| package | `0x116d6af0` |
| table | `0x116d14f0` |
| io | `0x116d24c0` |
| os | `0x116d2e90` |
| string | `0x116d3ea0` |
| math | `0x116d5440` |
| debug | `0x116d6160` |
| **bit** | `0x116d7000` |

The openers register these `luaL_Reg` tables:

| Library | Table address | Entries |
|---|---|---|
| base | `0x119220d0` | 24 (for example print `0x116cfac0`, pcall `0x116d03d0`) |
| coroutine | `0x11922198` | 6 |
| table | `0x11922498` | 9 |
| io functions | `0x11922570` | 11 |
| io FILE* methods | `0x119225d0` | 9 |
| os | `0x11922820` | 11 |
| debug | `0x11922dd0` | 14 |
| package | `0x11922f8c` | loadlib, seeall |
| package globals | `0x11922fa4` | module, require |
| bit | `0x11923210` | cast `0x116d6de0`, bnot, band, bor, bxor, lshift, rshift, arshift |

The bit library also sets `bit.bits` to 32 (float `0x42000000` at `0x116d7018`). Its function names match Reuben
Thomas's bitlib *(upstream, not checked against source)*. It is third-party code, not CA code.

### Version

The image is **5.1 or 5.1.1, not 5.1.4**:

* `lua_ident` at `0x11846a78` reads `$Lua: Lua 5.1 Copyright (C) 1994-2006 Lua.org, PUC-Rio $`. 5.1.4 says 1994-2008
  *(upstream, not checked against source)*.
* `_VERSION` is `"Lua 5.1"` (`0x119223dc`).

The code agrees with a pre-5.1.4 release *(comparisons upstream, not checked against source)*:

* `lua_State` is 0x64 bytes with no `baseCcalls`: `preinit_state` writes dword `0x01000000` at `+0x34`, which sets
  nCcalls/hookmask/allowhook at 0x34/0x36/0x37 (`0x10f46c67`), and `guest32_layouts.h` has the same layout.
* `lua_newstate` allocates `0x148` (= 0x64 + 0xe4) at `0x10f46aeb`.
* `lua_checkstack` (`0x10f43d10`) has no `size > LUAI_MAXCSTACK` guard.
* `lua_resume` (`0x10f488a0`) uses the "cannot resume dead coroutine" / non-suspended two-message form.

The earlier layers call this "Lua 5.1.4". That label is wrong.

## 3. Engine calls into Lua (task 2)

All 70 targets are entries; there are no calls into internals (`lua_api_sites.py` exits 0). No engine call targets
`lua_load`, `lua_yield`, `lua_sethook`, `lua_atpanic`, `lua_gc`, `lua_dump` or any `luaL_Buffer` function.

Pseudo-indices pushed by engine code:

| Index | Value | Sites |
|---|---|---:|
| `LUA_REGISTRYINDEX` | -10000 | 218 |
| `LUA_GLOBALSINDEX` | -10002 | 160 |
| `lua_upvalueindex(1)` | -10003 | 112 |

The marshalling tags are defined in the header of `lua_api_sites.py`:

* `ptr-ret`: returns a pointer the guest dereferences.
* `static`: may return a pointer to a native static string.
* `size_t` / `integer`: width change.
* `float-arg` / `x87-ret`: `lua_Number` passing.
* `varargs`: C varargs read from the guest stack.
* `cfunc`: takes or returns a guest function address.
* `reg-table`: reads a guest `luaL_Reg` array.
* `debug`: reads or writes a guest `lua_Debug`.
* `state`: takes or returns a `lua_State*` the guest keeps.
* `alloc`: takes the guest allocator.
* `raises`: always raises a Lua error.

| Entry | Name | Sites | Functions | Marshalling | Example call sites |
|---|---|---:|---:|---|---|
| `10f44b80` | lua_settable | 1038 | 280 | - | `101c61cf` `101d3bec` |
| `10f44690` | lua_pushstring | 939 | 217 | - | `101d3bd9` `101d3c01` |
| `10f440c0` | lua_gettop | 888 | 767 | - | `100de1c0` `101b9e99` |
| `10f44160` | lua_insert | 677 | 61 | - | `101d3be1` `101d3c09` |
| `10f44500` | lua_pushcclosure | 654 | 197 | cfunc | `101cecc0` `101d3c3e` |
| `10f44bb0` | lua_settop | 576 | 345 | - | `100de1d9` `100de204` |
| `10f45fb0` | luaL_typerror | 455 | 87 | raises | `101bb572` `101bd256` |
| `10f44720` | lua_pushvalue | 447 | 157 | - | `101c61c6` `101d3bce` |
| `10f44ef0` | lua_type | 424 | 247 | - | `100de1ea` `100de21b` |
| `10f45680` | luaL_error | 354 | 354 | raises varargs | `101d8594` `101d85e4` |
| `10f44ec0` | lua_touserdata | 346 | 173 | ptr-ret | `100de1c8` `101bd210` |
| `10f451b0` | luaL_argerror | 333 | 248 | raises | `101b9eae` `101b9f6b` |
| `10f43fe0` | lua_getfield | 296 | 200 | - | `10163e8b` `1016752c` |
| `10f445f0` | lua_pushlightuserdata | 236 | 145 | - | `101c6170` `101c61bd` |
| `10f44900` | lua_remove | 206 | 141 | - | `101c61da` `101ced40` |
| `10f44040` | lua_getmetatable | 145 | 86 | - | `101bd231` `101bd6c8` |
| `10f44780` | lua_rawequal | 143 | 84 | - | `101bd242` `101bd6d9` |
| `10f43df0` | lua_createtable | 136 | 70 | - | `101d3bac` `101d3d58` |
| `10f44ad0` | lua_setmetatable | 135 | 134 | - | `101d3dac` `101d400c` |
| `10f43d10` | lua_checkstack | 123 | 76 | - | `10202460` `102029dc` |
| `10f444e0` | lua_pushboolean | 120 | 108 | - | `101f2574` `101f25f0` |
| `10f44090` | lua_gettable | 106 | 103 | - | `101c6179` `101f78b4` |
| `10f44d70` | lua_tolstring | 95 | 90 | ptr-ret size_t | `101b9ed0` `101b9f82` |
| `10f44350` | lua_newuserdata | 89 | 87 | ptr-ret size_t | `101c619b` `10202468` |
| `10f44cd0` | lua_toboolean | 79 | 67 | - | `101b9f39` `101ba359` |
| `10f44df0` | lua_tonumber | 79 | 43 | x87-ret | `101ba2bb` `101ba3f9` |
| `10f44940` | lua_replace | 73 | 73 | - | `102024a5` `10202a21` |
| `10f445a0` | lua_pushfstring | 71 | 71 | ptr-ret varargs | `100de23c` `1021d8a2` |
| `10f44650` | lua_pushnil | 71 | 71 | - | `101c61ec` `10202958` |
| `10f45bc0` | luaL_newmetatable | 57 | 57 | - | `101d3bbf` `101d3e1f` |
| `10f44a70` | lua_setfield | 46 | 22 | - | `102d78b6` `102d7917` |
| `10f44f10` | lua_typename | 32 | 17 | static | `100de223` `100de22e` |
| `10f44d30` | lua_tointeger | 31 | 21 | integer | `101ba95d` `101baa0a` |
| `10f447f0` | lua_rawgeti | 26 | 6 | - | `107d88e7` `107d8922` |
| `10f44250` | lua_isuserdata | 17 | 17 | - | `100de1b1` `107d8690` |
| `10f43e70` | lua_error | 16 | 16 | raises | `100de243` `107d870b` |
| `10f441b0` | lua_iscfunction | 16 | 8 | - | `101d12b2` `101d12f4` |
| `10f44d00` | lua_tocfunction | 16 | 8 | cfunc | `101d12c0` `101d1302` |
| `10f44460` | lua_pcall | 15 | 11 | - | `101ecf86` `101ecfec` |
| `10f45800` | luaL_getmetafield | 12 | 12 | - | `101f789d` `101f78fd` |
| `10f45ed0` | luaL_register | 11 | 9 | reg-table | `107e79df` `10ca0968` |
| `10f45380` | luaL_checkinteger | 8 | 8 | integer | `101bda7c` `101bdb4c` |
| `10f44670` | lua_pushnumber | 7 | 6 | float-arg | `1090b9da` `112ac07c` |
| `10f441e0` | lua_isnumber | 5 | 3 | - | `101bee70` `10911da3` |
| `10f44890` | lua_rawseti | 5 | 4 | - | `1090bac1` `10c93cf5` |
| `10f453f0` | luaL_checklstring | 5 | 5 | ptr-ret size_t | `101b9f78` `101c1757` |
| `10f45990` | luaL_loadbuffer | 5 | 5 | size_t | `101d7774` `107e8286` |
| `10f43cd0` | lua_call | 4 | 3 | - | `107e7909` `107e7932` |
| `10f443f0` | lua_objlen | 3 | 3 | size_t | `10ca3348` `112adc8d` |
| `10f440d0` | lua_getupvalue | 2 | 1 | static | `112c6dc1` `112c6ef2` |
| `10f443b0` | lua_next | 2 | 1 | - | `1090b75b` `1090b92f` |
| `10f447c0` | lua_rawget | 2 | 2 | - | `11006e7f` `11006fef` |
| `10f459c0` | luaL_loadfile | 2 | 2 | - | `112ae0b9` `112ae183` |
| `10f45ca0` | luaL_optlstring | 2 | 2 | ptr-ret size_t | `112ae082` `112ae0f2` |
| `10f460d0` | print-hook setter (CA addition) | 2 | 2 | cfunc | `10c98756` `10c987a5` |
| `10f46a80` | lua_close | 2 | 1 | state | `112ad35c` `112ad38e` |
| `10f47720` | lua_getlocal | 2 | 1 | debug static | `112be5e2` `112be63d` |
| `10f47770` | lua_getstack | 2 | 1 | debug | `112be5af` `112be949` |
| `10f44220` | lua_isstring | 1 | 1 | - | `112abe62` |
| `10f44310` | lua_newthread | 1 | 1 | state | `112ade53` |
| `10f445d0` | lua_pushinteger | 1 | 1 | integer | `1090b9b8` |
| `10f44610` | lua_pushlstring | 1 | 1 | size_t | `10218e7a` |
| `10f449f0` | lua_setfenv | 1 | 1 | - | `112ade95` |
| `10f45860` | luaL_gsub | 1 | 1 | ptr-ret | `112ae6a0` |
| `10f45e20` | luaL_ref | 1 | 1 | - | `112adee0` |
| `10f45ff0` | luaL_unref | 1 | 1 | - | `112ad31c` |
| `10f46ae0` | lua_newstate | 1 | 1 | state alloc | `112ada49` |
| `10f475e0` | lua_getinfo | 1 | 1 | debug static | `112be659` |
| `10f488a0` | lua_resume | 1 | 1 | - | `112dc18f` |
| `116cfa80` | luaL_openlibs | 1 | 1 | - | `112ada51` |

Names that the earlier labels lacked or got wrong were checked here by disassembly:

* `luaL_typerror` 0x10f45fb0
* `luaL_loadbuffer` 0x10f45990, which builds a `getS` reader (0x10f450a0) for `lua_load` (0x10f442d0)
* `luaL_optlstring` 0x10f45ca0
* `lua_tocfunction` 0x10f44d00
* `lua_iscfunction` 0x10f441b0
* `lua_pushnumber` 0x10f44670
* `lua_pushinteger` 0x10f445d0
* `lua_checkstack` 0x10f43d10
* `lua_rawequal` 0x10f44780
* `lua_isnumber` 0x10f441e0
* `lua_isstring` 0x10f44220
* `lua_touserdata` 0x10f44ec0 (payload at Udata + 0x18)
* `lua_next` 0x10f443b0
* `luaL_unref` 0x10f45ff0
* `lua_replace` 0x10f44940
* `lua_close` 0x10f46a80
* `lua_resume` 0x10f488a0

**Format strings.** All 354 `luaL_error` sites and 70 of the 71 `lua_pushfstring` sites pass a literal format that uses
only `%s`. The one dynamic format is at `0x112dbcdb` in `0x112dbc80`. The engine formats `%p` itself with `sprintf`
(0x10126cd0, for example in `0x1021d870`).

The binding layer uses only the public API:

* `0x112ada40` creates the state: `lua_newstate(0x10102c60, NULL)` at `0x112ada49`, then `luaL_openlibs` at
  `0x112ada51`.
* `0x112addc0` creates threads: it stores the `lua_newthread` result as a 32-bit value at `[edi]` (`0x112ade61`), keeps
  the main state in global `0x12031f0c`, and anchors the thread with `luaL_ref(REGISTRY)`.
* `0x112ad700` is a `lua_pcall` wrapper with message handler `0x112be4c0`.
* `0x112be4c0` builds a traceback from `lua_getstack`, `lua_getlocal` and `lua_getinfo("Slnfu")`.
* `0x1090b980` converts doubles to float before `lua_pushnumber`.

## 4. Direct access to Lua internals from engine code (task 3)

**None found.** The checks:

| Check | Result |
|---|---|
| Engine `call`/`jmp` into a Lua function that is not a public entry | 0 (`lua_api_sites.py`) |
| Engine immediate or displacement pointing into Lua code (address taken) | 0 |
| Engine reference to Lua data: `luaO_nilobject_` `0x11846c28`, `dummynode` `0x11846ee0`, `lua_ident` `0x11846a78`, type-name table | 0 |
| Inlined `lua_gettop` byte pattern (`mov r,[L+8]; sub r,[L+0xc]; sar r,3`) outside Lua | 0. The same pattern finds 3 hits inside Lua (`0x10f43d19`, `0x10f43d93`, `0x10f440c4`), so the probe works |
| Heuristic reads or writes at `lua_State`/`global_State` field offsets on a value that came from an API argument or result | 14 candidates, all false positives on review: vtable or container accesses such as `0x1090b980`, `0x106ba2e0`, `0x1119db30` |
| Reads at a negative displacement (TString, Udata or Table header) from pointers returned by `lua_touserdata`, `lua_newuserdata`, `lua_tolstring`, `luaL_checklstring`, `luaL_optlstring`, `lua_pushfstring`, `lua_newthread` or `lua_typename` | 0 in 347 functions |

The only shared state is the CA print-hook pointer `0x11fb5b30`, which the engine reads directly:

* in `0x112ae750` at `0x112ae755`, which calls the hook unconditionally;
* in `0x112be4c0` at `0x112be58a`, `0x112be792`, `0x112be843` and `0x112be8fa`.

The engine reads the public `lua_Debug` fields at `ar+0x4`, `ar+0xc` and `ar+0x1c`, with `ar` at `[esp+0xe0]`
(`0x112be686`..`0x112be6a4`). It also treats `lua_State*` as an opaque key: `0x112ae010` looks up a table keyed by
`lightuserdata(L)`.

Limit: indirect calls are not followed. An engine function pointer to a Lua internal would show up as an address-taken
immediate or as a data relocation into a Lua block, and none was found.

## 5. Changes from stock Lua (task 4)

| Item | Image | Evidence | Stock (upstream, not checked against source) |
|---|---|---|---|
| `lua_Number` | **float** | `lua_tonumber` `fld dword` at `0x10f44e20`; `lua_tointeger` `cvttss2si` at `0x10f44d5e`; `lua_pushnumber` takes 4 bytes (`0x10f44674`); `lua_pushinteger` `cvtdq2ps` (`0x10f445da`); `luaO_str2d` `fstp dword` (`0x10f4668d`); VM `addss/subss/mulss/divss` from `0x10f4c66b` | double |
| `LUAI_UACNUMBER` | double | `%f` in pushvfstring reads 8 bytes, then `cvtpd2ps` at `0x10f46449` | double |
| arithmetic | `OP_MOD` floors in double (`0x10f4c946`..); `OP_POW` calls `0x1169b981` with float `xmm0/xmm1` (also used by `math.pow` at `0x116d4fbc`) | | `floor`, `pow` on double |
| math library | float libm: `math.sin` calls `0x1169b6ce` (libm_sse2 sinf); `math.sqrt` uses `sqrtss` (`0x116d4f69`); `math.modf` uses double `modf` then `cvtpd2ps` (`0x116d4f08`..) | | double libm |
| `LUA_NUMBER_FMT` | `"%.14g"` (`0x11846f30`, used by `luaV_tostring` via `sprintf` `0x10126cd0` at `0x10f4de98`) | | same |
| `LUA_NUMBER_SCAN` | left at `"%lf"` (`0x1189b080`), passed to fscanf `0x116d1f30` at `0x116d2183` in `g_read` `0x116d2040` | see the latent bug below | `"%lf"` for double |
| `LUAI_MAXCSTACK` | **0x800** (`lua_checkstack`, `cmp eax,0x800` at `0x10f43d26`) | | 8000 in 5.1.4; the value in the earlier release is unknown (TODO) |
| `MINSTRTABSIZE` | **0x800**: `luaS_resize(L, 0x800)` in `f_luaopen` (`0x10f46982`) | | 32 |
| `LUA_IDSIZE` | **255** (`push 0xff` to `luaO_chunkid` at `0x10f46e3e`, `0x10f47479`; `lua_Debug` is 0x128 bytes) | | 60 |
| Other limits | `LUAI_MAXCALLS` 20000 (`0x10f47df8`), `LUAI_MAXCCALLS` 200 / 225 (`0x10f47e45`), `LUAI_MAXVARS` 200, `LUAI_MAXUPVALUES` 60, `LUAI_GCPAUSE` / `LUAI_GCMUL` 200 (`0x10f46ba8`), `LUAI_EXTRASPACE` 0 (`luaE_newthread` pushes 0x64) | | same |
| String hash | stock loop (`0x10f4a509`..`0x10f4a539`) | | same |
| `lua_lock` / `luai_userstate*` | no-ops | | same |
| Errors | `setjmp`/`longjmp`: `luaD_rawrunprotected` calls `_setjmp3` (`0x116bf480`) with `jmp_buf` at `-0x44` (`0x10f48643`); `luaD_throw` calls `longjmp` (`0x116bf467`), else `exit(1)` (`0x1168d37f`) | | longjmp in C builds |
| Panic | the engine never calls `lua_atpanic`, so an unprotected error exits | | same |
| `print` | **patched**: `0x116cfac0` calls the hook `[0x11fb5b30]` with each piece (`"\t"` `0x117e3634`, the value, `"\n"` `0x1173f1f4`; at `0x116cfb21`, `0x116cfb4b`, `0x116cfb81`), else `fputs` to stdout | | `fputs` only |
| Hook setter | **CA addition** `0x10f460d0`: `mov [0x11fb5b30], arg`. Its real name is unknown; the contracts guess `lua_set_print_output_callback`. The engine installs `0x100d6560`, a bare `ret`, at `0x10c98756` and `0x10c987a5` | | none |
| `luaL_register` | 3 arguments with `luaI_openlib` inlined, `nup` 0 (`0x10f45ed0`) | | same |
| Libraries | `bit` added to `lualibs[]` (`0x11921f10`). `LUA_PATH` and `LUA_CPATH` defaults are the stock Windows ones (`.\?.lua;!\lua\?.lua;...`) | | no bit |
| Bytecode header | `luaU_header` (`0x10f52950`) writes `1b 4c 75 61 51 00 01 04 04 04 04 00`: size_t is 4 bytes, lua_Number is 4 bytes and not integral | | the x64 build writes size_t 8 |

**Latent bug.** In `g_read`, `"%lf"` writes 8 bytes at `[esp+0x14]` (`0x116d217e`), which is entry ESP − 4. Only 4 bytes
are reserved there (`sub esp,8` plus 4 pushes), so the upper half overwrites the return address. The read-back is
`movss` (`0x116d2196`). In the image, `io.read("*n")` / `file:read("*n")` corrupt the stack.

**Precompiled chunks.** `data_rome2.pack` holds `ui\coreutils.luac` (13,683 bytes, at offset 481,421,231). Its header
is `1b 4c 75 61 51 00 01 04 04 04 04 00`, the same as `luaU_header`'s. Two things are not established:

* whether the engine loads it: no `coreutils` or `.luac` literal appears in the image;
* whether other packs hold chunks: only 7 of the 36 packs were scanned (boot, data, data_rome2, local_en, invasion,
  divided, blood_rome2), and no other chunk was found in them.

**Memory allocator.** `lua_newstate(0x10102c60, NULL)` is called at `0x112ada49`:

* `0x10102c60` pools the size classes ≤0x10, 0x18, 0x20 and 0x50. The freelists are at `0x11af4050`/`40`/`38`/`48`
  and the chunk heads at `0x11af4054`/`44`/`3c`/`4c`.
* The pool chunks are 0x32004 or 0x31ffc bytes, taken from CRT thunk `0x1168d0c3`.
* Larger blocks go to `0x100fcc80` and are freed through `0x100fcc50`.
* Realloc goes through `0x10125780` and writes a page-tag byte at `0x119f3f68 + (ptr >> 12)` (`0x10102db3`), so it
  assumes 32-bit pointers.
* There is no locking.

## 6. Engine C functions registered in Lua (task 5)

| Mechanism | Sites | Functions |
|---|---:|---|
| `lua_pushcclosure` with an immediate function | 525 of 654 | **473 distinct**. Per site, nupvalues is 0 at 467 sites, 1 at 56 and unresolved at 2 |
| `lua_pushcclosure` with `[esi+0xc]` from a registration vector | 129 | unresolved. Example: `0x106bdbd0` walks a magic-static vector at `0x11e1e794`..`0x11e1e7a0` filled through `0x106bcc50` |
| `luaL_register`, static tables | 7 sites | `0x117a3768` (3 rows), `0x118370f0` (9), `0x1186de18` (7), `0x1186deb0` (3), `0x1187ae70` (20), `0x11896760` (7 debug names, all mapped to stub `0x100dbc00`): 49 rows, 42 distinct functions, 41 not already counted above |
| `luaL_register`, built at run time | 4 sites | tables built in `0x10ca08e0` (2 sites), `0x10cb0e80` (on the stack at `[esp+0x10]`), `0x110563c0` and `0x111971c0` (`[eax+8]`): unresolved |
| `lua_pcall` message handler and `lua_tocfunction` comparisons | - | `0x112be4c0`, compared against at `0x101d12c8` and `0x101d130a` |
| Print hook (a plain C callback, not a `lua_CFunction`) | 2 | `0x100d6560` |

There are at least 514 distinct registered functions (473 + 41). The estimate is **about 954**: those 514 plus 440
engine functions that take the state as their first argument, pass it on to Lua as the first argument, and have their
address taken (an immediate or a data relocation), presumably those registered through vectors. 4 of the candidates are
also called directly by engine code. TODO: resolve the 129 vector sites and the 4 run-time tables by enumerating the
vector fills.

## 7. Pointer width and the call boundary (task 6)

| Issue | Evidence | What the binding needs |
|---|---|---|
| `lua_State*` held by the guest | stored as 32 bits at `0x112ade61`, global `0x12031f0c`, `lightuserdata(L)` keys (`0x112ae010`) | every state and thread below 4 GiB, so all native Lua allocations go to low memory |
| Userdata and string pointers | `lua_touserdata` 346 sites, `lua_newuserdata` 89, `lua_tolstring` 95, `lua_pushfstring` 71, `luaL_gsub` 1 | a low-memory allocator (below). The pointers point into GC objects, so they are low if the heap is |
| Native static strings returned to the guest | `lua_typename` (32 sites); `lua_getupvalue` returns `""` for C functions; `lua_getlocal` returns `"(*temporary)"`; `lua_getinfo` sets `what`/`namewhat` | the adapter returns low copies (one interned copy per static string) |
| Light userdata | `lua_pushlightuserdata` 236 sites | zero-extend; `lua_touserdata` gives the same 32-bit value back. The hash order of pointer keys changes |
| `size_t` | `lua_tolstring` `len*`: NULL at 90 sites, a pointer at 5; `luaL_checklstring` / `luaL_optlstring`: always NULL; `lua_objlen` result; `lua_newuserdata`, `lua_pushlstring` and `luaL_loadbuffer` sizes | the adapter writes 32 bits through guest `len*`, truncates results and zero-extends arguments |
| `lua_Integer` | `lua_tointeger` 31, `luaL_checkinteger` 8, `lua_pushinteger` 1; truncation by `cvttss2si` | define `LUA_INTEGER int` in the native `luaconf.h` so out-of-range conversions behave the same |
| `lua_Number` passing | `lua_pushnumber` takes a 4-byte float on the guest stack (`0x10f44674`); `lua_tonumber` returns in x87 ST(0) (contract return type float10) | the adapter reads the float bits and pushes the result onto the lifted runtime's x87 stack (`meta.py` already classifies fp-return callees) |
| Varargs | `luaL_error` 354 and `lua_pushfstring` 71 sites; all literal formats use only `%s`; one dynamic format at `0x112dbcdb` | the adapter walks the format and reads 4-byte guest arguments (`%s` `%d` `%c` `%p`; `%f` reads 8) |
| `luaL_Reg` | 8-byte guest rows `{u32 name, u32 func}` in `.rdata` | translate to a native array, or push and set each row |
| `lua_Debug` | guest structure of 0x128 bytes on the stack of `0x112be4c0`, with `short_src` at 0x24, `i_ci` at 0x124 and `LUA_IDSIZE` 255 | copy in and out on `lua_getstack`, `lua_getinfo` and `lua_getlocal`, keeping `i_ci` as an opaque native handle |
| Guest `lua_CFunction`s | about 954 functions; `lua_tocfunction` results compared with `0x112be4c0` (`0x101d12c8`) | native Lua stores the guest address in `CClosure.f`, and `luaD_precall` dispatches through `guest_call` when the address belongs to the guest. This needs native Lua code above 4 GiB, or a tag bit. `lua_tocfunction` returns the stored guest address. The same path covers `__gc`/`__index` metamethods run by the native GC, so dispatch must be re-entrant: the runner's `guest_call` already is, per guest thread (`docs/libcurl_binding_audit.md` section 7), but it is `static` in `live_main.c`, so the native tier needs an entry to it |
| Errors crossing lifted frames | `luaL_error`/`typerror`/`argerror`/`lua_error`: 1,158 engine sites; a native `longjmp` from them skips lifted frames | `luaD_rawrunprotected` (or the dispatch trampoline) saves and restores guest ESP, registers and runner nesting. See the SEH note below |
| SEH between `setjmp` and `longjmp` | only 128 image functions touch `fs:[0]`; none of the 1,420 engine Lua callers do; of those 128, only `entry_point` `0x100edd70` reaches Lua by direct calls | skipping guest frames is faithful: there is nothing to unwind. Whether MSVC x64 `longjmp` runs `__finally`/destructors in native frames is upstream CRT behaviour, not checked (TODO test) |
| Allocator | guest `0x10102c60` assumes pointers below 4 GiB (page tag at `0x10102db3`) | **A:** native Lua calls the guest allocator through `guest_call`. It stays low, but there is one guest call per allocation and the 64-bit object sizes change the pool use. **B:** a native arena below 4 GiB. Either way the engine heap no longer matches the original in `compare_orig.py` (it needs a new axis, not a relabelled one) |
| Print hook | the engine reads and calls `[0x11fb5b30]` itself (`0x112ae755`) | native `print` reads the guest global and calls the hook through `guest_call` with low strings (it can reuse the guest's own `0x117e3634` and `0x1173f1f4`). The setter `0x10f460d0` can stay lifted |
| Libraries using the host CRT | native `io`/`os` call the host CRT | these calls bypass the guest import records that `compare_orig.py` sees |
| Threads | only 4 start routines are visible as immediates near `CreateThread` / `_beginthreadex` (`0x11637800`, `0x11649160`, `0x1167c9e0`, `0x1169b4e1`), and none reaches Lua by direct calls; the other spawners (`0x100fcb80`, `0x10f24970`, `0x11678220`) pass their routine indirectly | TODO: establish whether Lua is used off the main thread. There is no `lua_lock` |

## 8. Verdict, adapters, blockers, order of work (task 7)

**Verdict.** Upstream x64 Lua 5.1 can replace the lifted core and standard libraries at the 70 entries:

* There are no calls into internals, no structure reach-ins, no address-taken internals and no SEH frames in between
  (sections 3, 4 and 7).
* `lua_State`, `global_State`, `TValue` and `Udata` never need the guest layout. Only `lua_Debug` and `luaL_Reg` cross
  the boundary.

**Required native configuration** (each item tied to section 5):

1. Lua release: the 5.1 / 5.1.1 sources that match `lua_ident`, or 5.1.4 with the differences listed. 5.1.4 gives a
   different `lua_State` and different checks; behaviour may differ from the image (TODO, below).
2. `luaconf.h`:
   * `LUA_NUMBER float`, `LUAI_UACNUMBER double`, `LUA_NUMBER_FMT "%.14g"`;
   * `LUA_INTEGER int`;
   * `LUA_IDSIZE 255`, `LUAI_MAXCSTACK 0x800`, `MINSTRTABSIZE 0x800`;
   * a decision on `LUA_NUMBER_SCAN`: `"%f"` is correct; `"%lf"` would reproduce the stack overwrite, which cannot be
     matched meaningfully on x64.
3. Float numerics: `luai_numpow` as float pow; `math.*` libm calls with the same float/double split as the image.
   The M4 gate requires bit-exact float results, and x64 UCRT `sinf`/`powf` may differ from the x86 libm_sse2 versions
   (TODO).
4. Patches: `print` calls the hook; the `bit` library (upstream bitlib built native, or the lifted copy left in place,
   never hand-rewritten); bytecode loading of 4-byte `size_t` headers if `.luac` chunks are loaded.

**Adapters** (generated per entry from the tags in `lua_api_sites.py`). The function contracts cannot drive
`build_native.py` alone: 492 of the 513 Lua contracts have an unknown calling convention. All engine-used entries are
cdecl (the callers clean up with `add esp`). The adapters cover:

* argument widening and size_t;
* float in and x87 out;
* low copies of static strings;
* varargs;
* `luaL_Reg` and `lua_Debug` translation;
* guest `lua_CFunction` dispatch and `lua_tocfunction`;
* the `longjmp` boundary;
* the allocator.

**Blockers.**

1. Low-memory allocation for every object the guest can see (option A or B).
2. An entry to the runner's `guest_call` from the native tier: GC metamethods and nested `pcall` run guest C
   functions inside native Lua. `guest_call` is already re-entrant and per guest thread
   (`docs/libcurl_binding_audit.md` section 7); it is `static` in `live_main.c`.
3. The error boundary: guest state restored when a native `longjmp` (or C++ throw) skips lifted frames.
4. The exact upstream release and float numerics, without which the M4 gate fails.
5. Unresolved registrations (129 sites, 4 tables) only matter for coverage tests, not for correctness: the dispatch is
   generic.

**Order of work.**

1. Fix the release: build candidate upstream sources for x86 with float `luaconf` and byte-compare against the two
   blocks. This also settles C vs C++ compilation (the float overloads of `sin`/`pow` point that way) and the
   `LUAI_MAXCSTACK` value.
2. Native x64 Lua with the configuration above, plus the `luaD_precall` guest dispatch and `lua_tocfunction`.
3. The generated adapters for the 70 entries, with a trial per tag class under `verify_native.py`.
4. Error-boundary tests: a guest C function calling `luaL_error` under `lua_pcall`, and a coroutine `lua_resume` at
   `0x112dc18f`.
5. The allocator choice, and the new `compare_orig.py` axis for the Lua heap.
6. A full start-up run to the prologue battle, comparing the order of calls into script C functions against the
   lifted Lua.

## 9. Open items

* Done (section 11): the release is 5.1; its stock `LUAI_MAXCSTACK` is 2048 (the image's), `MINSTRTABSIZE` 32
  and `LUA_IDSIZE` 60 (the image's are `0x800` and 255); the sources were compiled as C.
* **TODO:** float libm, `sprintf` and `strtod` bit-exactness of the host's CRT on x64 (section 12, step 6 avoids it).
* **TODO:** whether `ui\coreutils.luac` is loaded, and a scan of the other 29 packs for `\x1bLuaQ` chunks.
* **TODO:** the 129 `lua_pushcclosure` vector sites and the 4 run-time `luaL_register` tables.
* **TODO:** threads that may call Lua; the MSVC x64 `longjmp` unwinding semantics across native frames.
* **TODO:** pairs order. Iteration over pointer-keyed tables (light userdata, tables) will differ from the original
  because addresses differ, and GC timing differs, so script-visible order can diverge from the original traces.
* The 14 functions without a name in `lua_binding_audit_functions.tsv`. They do not affect the binding.

## 10. What the lifted Lua costs (measured 2026-12-02)

The share of processor time in the 531 functions of `lua_binding_audit_functions.tsv` (all but `0x116d1f30`, the
inlined `fscanf`), from `scripts/lift/profile_live.py` samples: a look at a thread names the lifted function it is
in, with the helpers that function called (kinds G and H), so a share is Lua's own code, not what Lua calls. The
module map's `Lua` module is 499 of those 531; it leaves out `luaV_execute` `0x10f4c0f0` and `luaD_precall`
`0x10f48190` among others, so its shares are lower (12.08% of the main thread in the end turn, against 13.95%).
Every Lua sample of these runs is on the main thread.

| Phase | Run | Main thread | All threads |
|---|---|---:|---:|
| start-up to the menu's first frame | `X:\decompilation` profile of 2026-11-28 (`port/lifted_live/startup_profile.tsv`; the thread of the first look, with 73% of the cycles, taken as the main one) | 0.24% | 0.17% |
| replay start-up to the battle's first frame | lane p-perf's Pydna replay profile of 2026-12-01 23:11 (`live.exe` `da366fa0...`) | 0.36% | 0.06% |
| battle conflict phase, ticks 276-387 | the same run | 0.022% | 0.003% |
| battle conflict phase, ticks 276-387 | `port/lifted_live/battle_profile.tsv` | 0.013% | 0.002% |
| campaign start-up to the map's first frame (394.8 s) | lane q-lua's campaign profile below | 1.89% | 1.30% |
| first frame to Rome's turn 1 (11.7 s) | the same run | 11.66% | 9.70% |
| Rome's turn 1, the scripted clicks to End Turn (64.1 s) | the same run | 0.00% | 0.00% |
| **End Turn: the confirm click to Rome's turn 2 (306.6 s)** | the same run, `port/lifted_live/campaign_end_turn_profile.tsv` | **13.95%** | 6.79% |
| the other factions' turns: Carthage's turn start to Rome's turn 2 (260.4 s) | the same run | 15.83% | 7.43% |

The campaign profile: `profile_live.py` at `7b29024` with the machine to itself (2026-12-02 00:25-00:39, 818.7 s,
`live.exe` `209b53e6...`, `lifted.dll` `fbc94593...`, stand-ins off), Rome's grand campaign from the start-up mode
(`game_startup_mode campaign main_rome`, `constant_random_seed true`, `show_cpu_moves_level 0`: the switches of lane
m-campaign's `t4_next_turn`), its scripted End Turn (the clicks of `t4_next_turn`), and a `close` 100 frames after
Rome's turn 2. The game logged `***ROUND TIME for AI was 263.2`. In the end turn the main thread ran 95.5% of the
window, so it is the end turn's critical path. Its busiest Lua functions: `luaV_execute` 1.29% of the main thread,
`luaV_gettable` 1.27%, `index2adr` 1.06%, `luaH_getstr` 1.04%, `lua_pushstring` 0.94%, `luaH_get` 0.85%,
`luaS_newlstr` 0.80%, `lua_getfield` 0.75%, `luaD_precall` 0.57%: the virtual machine and the engine's API calls,
not the compiler (start-up's Lua time is the lexer, parser and code generator: `llex`, `luaK_*`).

Not in these shares: the transfers between Lua functions are counted in each function's helpers (H), but the
runner's dispatch loop and shims are not attributed to a caller (every R and W look of the 2026-12-01 profile has
guest function 0 below it), and Lua's calls into the image's CRT and allocator are charged to those (the allocator
`0x10102c60` 0.19% of the main thread in the end turn, `0x100fcc80` 0.22%, `pow` 0.03%, from every caller).

So a native Lua could save at most about 14% of the main thread's time in an end turn and nothing measurable in a
battle; whether it pays depends on how much faster it runs than the lifted code (not measured).

## 11. The release, and a native x64 build of it (2026-12-02)

**The image's Lua is the Lua 5.1 release** (lua.org, 2006-02-20), not 5.1.1. Three differences between the two
releases' sources settle it, each read in the image's bytes:

* `lua_ident` (`0x11846a78`) is 5.1's byte for byte: `$Lua: Lua 5.1 Copyright (C) 1994-2006 Lua.org, PUC-Rio $`,
  then the authors and URL lines. 5.1.1 builds it from `LUA_RELEASE`, `"Lua 5.1.1"`.
* `str_format`'s error is 5.1's `invalid option to 'format'` (`0x11922af8`, pushed at `0x116d3a9d`); 5.1.1 has
  `invalid option '%%%c' to 'format'`.
* 5.1.1's `index2adr` raises `no calling environment`; the string is not in the image.

Its stock `LUAI_MAXCSTACK` is 2048, the image's `0x800`; its stock `MINSTRTABSIZE` is 32 and `LUA_IDSIZE` 60, so the
image's `0x800` and 255 are changes (section 9's first TODO).

**Source.** `third_party/lua-5.1`: `COPYRIGHT` (MIT), `README` and `src/` of `https://www.lua.org/ftp/lua-5.1.tar.gz`
unmodified. `SOURCE.json` pins the tarball (SHA-256 `7f5bb9061eb3b9ba1e406a5aa68001a66cb82bac95748839dc02dd10048472c1`,
206,877 bytes, both as lua.org's file listing gives them) and each file's SHA-256 as a member of it;
`scripts/test_build_lua.py` checks them.

**Configuration.** `port/lua_native/luaconf.h` is the release's `luaconf.h` with the image's settings of section 5,
each marked `image:` with its address: `LUA_NUMBER float` (no `LUA_NUMBER_DOUBLE`), `LUA_INTEGER int`,
`LUA_IDSIZE 255`, `MINSTRTABSIZE 0x800`, and `LUA_NUMBER_SCAN "%f"` (a deliberate difference: the image's `"%lf"`
overwrites `g_read`'s return address). `LUAI_UACNUMBER double`, `LUA_NUMBER_FMT "%.14g"`, `LUAI_MAXCSTACK`, the other
limits and `lua_number2int` (`(int)(d)`: `cvttss2si`, as at `0x10f44d5e`) are the release's. It is compiled as C:
the image's `OP_MOD` divides in float and floors in double (`0x10f4c946`-`0x10f4c99f`), which is C's `floor`, not
C++'s float overload. The image's `print` hook (section 5) is not in this build.

**Hooks.** Four things the image does with its own CRT go through functions the build leaves to whoever links it
(`port/lua_native/luaimg.h`): number to text (`sprintf` `0x10126cd0` with `"%.14g"`), text to number (`strtod`, the
`FID_conflict_strtod` `0x1169f033` that `luaO_str2d` calls at `0x10f4667d`, stored as a float), the float pow
(`0x1169b981`) and the error `longjmp`. `luaimg_host.c` gives them the host's CRT. Whether the host's `sprintf`,
`strtod` and `powf` give the image's results bit for bit is **not established**; a binding can call the image's own.
The math library's functions (`math.sin` calls `libm_sse2` `sinf` `0x1169b6ce`, `math.sqrt` uses `sqrtss`) call
the host's here, which is not established to match either.

**Build and test.** `python scripts/lift/build_lua.py` copies the sources to `generated/lua_native/src` with that
`luaconf.h` in place, compiles them for x64 (`/W3 /O2`, 46 warnings: below) into `generated/lua_native/lua51img.lib`,
and runs `port/lua_native/test_lua_native.c`: 20 checks, 0 failed on 2026-12-02. They are facts of the image or of
C's float: `lua_ident` is the image's; `lua_Number` and `lua_Integer` are 4 bytes; `short_src` is 255 bytes; the
string table starts at `0x800`; `lua_checkstack` allows `0x800` slots and not `0x801`; `lua_dump`'s header is the
image's `luaU_header` (`1b 4c 75 61 51 00 01 04 04 04 04 00`) but for `size_t`, 8 here; `1/3` is the float quotient
and prints as `%.14g` of it; `16777217` reads as `16777216`; `%` floors; `lua_tointeger` truncates and gives
`0x80000000` for `3e9`; `pcall` and `lua_pcall` catch errors; `string.format`'s bad-option message is 5.1's.

**Warnings.** The build is not free of warnings. An earlier version of this section, and commit 2fe9995's message,
said it was; `build_lua.py` then discarded cl's output, so nothing had checked that. It now prints every warning cl,
lib and link give, then a count by code. On 2026-12-02, cl at `/W3` gives 46 warnings in the library's 29 sources
and none in `luaimg_host.c` or `test_lua_native.c`; lib and link give none. All 46 are in the release's unedited
sources:

| Code | Count | Conversion | Where |
|---|---:|---|---|
| C4244 | 32 | double to `lua_Number` (float) | lmathlib.c (27 lines: the math functions return double, for example `sin` at line 32), lcode.c(644) and lvm.c(325, 486) (`luai_nummod`'s double `floor`), lobject.c(92) (`lua_str2number`, the text-to-number hook, returns double), loslib.c(189) (`difftime`) |
| C4305 | 1 | double constant to `lua_Number` | lmathlib.c(253) (`PI`) |
| C4244 | 1 | int to `lua_Number` | lbaselib.c(212) (`collectgarbage`'s result) |
| C4244, C4267 | 5 + 1 + 3 | `__int64`, `ptrdiff_t`, `size_t` to `lua_Integer` (int) | lstrlib.c(477, 506, 523, 524, 562), (109), (31, 507, 651) |
| C4334 | 3 | a 32-bit shift widened to 64 bits | lgc.c(288), ltable.c(323, 376) |

- The 35 conversions to `lua_Number` come from the image's float `lua_Number` in sources written for double; C
  rounds to float where the code assigns or passes the value. They mark where a native result can differ from the
  image's if the image computed at another precision there. For example, the image's `math.sin` calls `sinf`
  (above), while lmathlib.c(32) calls `sin` in double and rounds. Whether each one matches is **not established**:
  this is the math-library and CRT question above. The binding's trace compare (section 12, step 7) checks them.
- The 9 conversions to `lua_Integer` narrow x64's 64-bit sizes and pointer differences to the image's 32-bit
  `lua_Integer`. In the image, `size_t` and `ptrdiff_t` are 32 bits, so nothing is narrowed there. A length or
  offset below 2^31 converts exactly.
- The 3 shifts are `twoto(lsizenode)` (`1<<x` in int, lobject.h:359-360). `lsizenode` is set only at
  ltable.c:292, after `setnodevector` raises "table overflow" for more than `MAXBITS` bits, and at ltable.c:366
  (0). `MAXBITS` is 26 when `int` has 32 bits (ltable.c:39-43). So the shift is at most `1<<26`, and it never
  overflows before it is widened.

Consequence of the header: a native Lua cannot load the image's precompiled chunks (`ui\coreutils.luac`, section 5)
without converting their 4-byte `size_t` fields; whether the engine loads any is still open.

## 12. Does a native binding pay? The plan for it (2026-12-02)

**Where it can pay.** Lua is at least about 5% of the main thread only in the campaign (section 10): 13.95% of the
end turn (306.6 s; 15.83% of its AI turns) and 11.66% of the 11.7 s from the first frame to Rome's turn 1. Start-up
is 0.24% to 1.89%, the battle's conflict phase 0.00% to 0.02%. So the binding can pay only for campaign turns, and
the Pydna battle replay hardly runs it.

The end turn's 13.95% of the main thread, from `campaign_end_turn_profile.tsv`:

| Split | Shares of the main thread |
|---|---|
| by source file | lapi 4.93%, ltable 2.89%, lvm 2.87%, ldo 1.03%, lstring 0.88%, lgc 0.43%, lmem 0.29%, ltm 0.28%, lobject 0.26%, lauxlib 0.05%, lfunc 0.02%, lbaselib 0.01% |
| by tier | `/Od` inventory 12.75%; `/O2` hot 1.19% (6 of the 532 functions are in `hot_functions.tsv`: luaS_newlstr, luaH_set, mainposition, newkey, llex, luaX_save) |
| helpers and transfers | 26.5% of the Lua cycles |
| the guest allocator `0x10102c60` Lua allocates through | 0.19% (not counted in the 13.95%) |

The gain is at most 13.95% of the end turn's main thread, less what the native Lua itself takes and what the boundary
costs: each engine call at the 70 entries still leaves through the dispatch loop, and each guest C function becomes a
`guest_call`. How fast native Lua does the same work is **not established**; only the binding can measure it.

**A cheaper step, behaviour-identical.** 12.75 of the 13.95 points run `/Od`. Adding the busiest Lua functions of
section 10 that are not hot yet (luaV_execute, luaV_gettable, index2adr, luaH_getstr, lua_pushstring, luaH_get,
lua_getfield, luaD_precall) to `hot_functions.tsv` keeps the lifted Lua, so the replay and the campaign stay
identical by construction. Its gain is not established. The hot list belongs to whoever owns the `/O2` build.

**What a native Lua cannot keep identical.** Its objects have other sizes (64-bit pointers) and other addresses:

1. Tables keyed by pointers (light userdata, tables, functions) hash differently, so `next` and `pairs` visit them in
   another order. The engine calls `lua_next` at 2 sites (`0x1090b75b`, `0x1090b92f`); the scripts' own `pairs` loops
   are not enumerated.
2. The collector's thresholds count native sizes, so `__gc` metamethods and weak-table clearing run at other times.
3. The guest allocator gets other sizes, so the engine heap differs from the original's after Lua's first allocation.

Whether any of this changes a campaign's outcome under `constant_random_seed` is **not established**. The AI turns
run 15.83% Lua, so an order difference there could change AI decisions. This decides whether the binding is usable
at all; step 7 measures it.

**Plan.** Each step lands with its test. The switch stays off by default until step 7 passes.

1. **Link and switch.** `build_live.py` builds `lua51img.lib` (`build_lua.py`) and links it and a new shim module,
   `port/lifted_live/lua_bind.c`, into `live.exe` (native code, above 4 GiB). `--lua-native 0|1`, default 0. With 1,
   `live.exe` copies `g_core`'s function table (lifted.dll's, `const`) and points the 70 entries at adapters. With 0
   nothing changes, and `run()` is untouched. Every lifted call to an entry leaves through the dispatch loop (for
   example `c->eip = 0x10f44b80u; goto leave` for the call at `0x101c61cf`, `batch_f013.c`). No lifted form calls a
   Lua entry's function directly (checked in `generated/lifted/live/core` on 2026-12-02), so the table is the one
   place to intercept. `lua51img.lib` keeps `build_lua.py`'s flags. Its sources are the release's, unedited, and
   give 46 warnings at `/W3` (section 11), so it cannot build with the runner's `/W4 /WX`. `lua_bind.c` builds with
   them.
2. **Adapters,** generated from section 3's table (entry, name, tags) and `lua.h`'s prototypes, not written by hand
   one by one. An adapter reads the cdecl arguments at guest ESP+4, calls the native function, sets EAX, and pops the
   return address into eip. By tag:
   * **state:** L is native but below 4 GiB (step 3), so it passes as 32 bits.
   * **ptr-ret, static:** a returned pointer at or above 4 GiB is replaced by an interned low copy. This covers the
     native static strings: lua_typename, lua_getinfo's what, namewhat and the source `=[C]`, lua_getupvalue's
     `""` and lua_getlocal's `(*temporary)`.
   * **size_t, integer:** results are truncated, arguments zero-extended, and 32 bits are written through `len*`.
   * **float-arg:** lua_pushnumber reads the 4 bytes at ESP+8 as a float.
   * **x87-ret:** lua_tonumber's float is loaded into ST(0) by an executable `fld dword [rcx]; ret` thunk
     (`d3d11_bridge.c`'s `b11_live_fld`).
   * **varargs:** luaL_error and lua_pushfstring walk the format. 5.1's `luaO_pushvfstring` takes `%s %c %d %f %p %%`;
     `%f` reads a double. They copy the guest's 4-byte arguments (8 for `%f`) into a native `va_list` and call
     lua_pushvfstring. luaL_error then does what upstream's does: luaL_where, lua_concat, lua_error.
   * **debug:** the guest's 0x128-byte `lua_Debug` (`short_src` at 0x24, `i_ci` at 0x124, an `int` in 5.1) is
     copied into a native one and back.
   * **reg-table:** luaL_register reads the guest's 8-byte rows and sets each name to a trampoline closure (step 4).
   * **pseudo-indices:** inside a guest C function, `lua_upvalueindex(k)` (-10002-k) becomes -10002-(k+1).
3. **Allocation** (section 7, option A). `lua_newstate(0x10102c60, NULL)` (`0x112ada49`) becomes native
   `lua_newstate` with an allocator that guest_calls `0x10102c60` with (ud, ptr, osize, nsize), each fitting 32
   bits. Every object then sits below 4 GiB, so each pointer the guest holds (L, threads, userdata, strings) fits.
   Alignment (settled on lane r-lua, 2026-12-02): `0x10102c60` returns 8-byte-aligned blocks, which native objects
   need. Its pools (sizes up to 0x10, 0x18, 0x20 and 0x50: `0x10102e30`) carve blocks of 16, 24, 32 and 80 bytes
   from the start of chunks whose link is at the end (`0x100f0647`, `0x100f073d`). The chunks come from the CRT's
   malloc (`0x1168d0c3` -> `0x116a59a1` -> HeapAlloc), whose blocks are 8-aligned. Larger blocks go to a dlmalloc
   (`0x100fcc80` -> `0x101254a0`) that rounds requests to 8 (`0x101254fd`-`0x10125500`). `lua_bind.c` counts every
   block that is not 8-aligned; the runs found none (the status at the end of this section).
4. **Guest C functions.** `lua_pushcclosure(L, f, n)` with a guest `f` pushes `lightuserdata(f)` below the n
   upvalues, then the native trampoline closure with n+1 upvalues. The trampoline guest_calls `f` with L.
   * `lua_tocfunction` returns upvalue 1 of a trampoline. For a native function (the standard libraries), the return
     value is TODO: check all 16 sites before choosing. The two shown in section 3 compare with `0x112be4c0`.
   * `lua_getupvalue` and lua_getinfo's `nups` shift by one for a trampoline.
   * `print`: `lbaselib.c` is compiled with a forced include that sends each piece to the hook at `[0x11fb5b30]`
     through `guest_call`, with the image's own `"\t"` (`0x117e3634`) and `"\n"` (`0x1173f1f4`). When the hook is
     NULL, the piece goes to the image's `fputs` (`0x1168ef8f`) on `acrt_iob_func(1)` (`0x11699f33`), as
     `0x116cfb21`-`0x116cfb48` do. The setter `0x10f460d0` stays lifted.
5. **Errors.** Before `guest_call`, each trampoline records a boundary: the host stack pointer, `g_level`'s depth,
   the guest registers and `fs:[0]`. `luaimg_throw` then:
   1. finds the outermost boundary the jump skips (host stack pointer below the target `jmp_buf`'s Rsp);
   2. restores the guest state and the level depth from it;
   3. sets the `jmp_buf`'s Frame to 0, as `run()`'s own `c->jb` has, so no unwind runs through lifted.dll and `run()`
      frames;
   4. longjmps.

   Panic goes to `stop()`. TEST_LIVE tests (section 8, step 4): a guest C function calling luaL_error under
   lua_pcall; an error crossing two nested pcalls; an erroring coroutine run by `lua_resume` (`0x112dc18f`).
6. **The image's CRT.** The `luaimg` hooks call the image's own functions:
   * number to text: `crt_sprintf` `0x10126cd0`, `"%.14g"` into a low buffer.
   * text to number: `strtod` `0x1169f033`, from a low copy with a low `endptr`; the double comes back in ST(0).
   * pow: `0x1169b981`, with the floats in guest xmm0 and xmm1 and the result in xmm0 (`0x10f4ca5d`-`0x10f4ca6a`).

   The math functions, `string.format`'s `sprintf`, and io's and os's file and clock functions go the same way, through
   one forced include per library naming the image's CRT entries. TODO: enumerate them from the image's lmathlib,
   lstrlib, liolib and loslib, as for `sinf` `0x1169b6ce`. Through the guest CRT, files go through the runner's import
   shims, path mapping and `write_allowed`, as they do now. Host `fopen` would bypass them and could write into the
   game install. `luaL_loadfile` reads through the same path. The image's `.luac` chunks have a 4-byte `size_t`
   (section 11), so a native Lua cannot load them unconverted; whether the engine loads any is still open.

   Done on lane r-lua: number to text and text to number go through the image's sprintf `0x10126cd0` with its
   `"%.14g"` `0x11846f30`, and its strtod `0x1169f033`. These are the calls its own Lua makes at `0x10f4bea4`,
   `0x10f4bf02`, `0x10f4de9e` and `0x10f4667d`. `0x10126cd0` is UCRT's inline sprintf, statically linked. Its first
   call is `__local_stdio_printf_options` `0x100de0d0`. The host's UCRT rounds a tie in the last digit to even,
   where an older UCRT may not, so the host's sprintf need not give the image's text. Also done: print (step 2),
   math.random and math.randomseed (rand `0x1169ce21`, srand `0x1169ce42`), and os.clock and os.time (clock
   `0x116a0850`; time `0x1168ca95`, a 64-bit `time_t` in EDX:EAX). The `^` operator and math.pow go through the
   image's SSE2 powf `0x1169b981`: x goes in the guest's xmm0 and y in its xmm1, and the result comes back in xmm0
   (`0x10f4ca5d`-`0x10f4ca6a`, `0x116d4fac`-`0x116d4fc4`). Not done: string.format's sprintf, os.date, os.getenv,
   os.setlocale, os.difftime, and io's reads and writes. All of these still use the host's functions.
7. **Proof.**
   1. Each adapter against the native API, in a TEST_LIVE test with guest memory.
   2. A trace. `--lua-trace PATH` writes each call at the 70 entries: the entry, the caller's return address, the scalar
      arguments and the results (numbers as bits, strings as bytes, pointers as first-seen ids). The traces of a
      lifted run and a native run with the same input are compared up to their first difference, for start-up to the
      menu and for section 10's campaign recipe to Rome's turn 2. This replaces `verify_native.py`'s per-call capture:
      a Lua call's input is the whole Lua heap, which a capture does not hold.

      As built on lane r-lua (`live.exe --lua-trace PATH`, `scripts/lift/lua_trace.py compare`), the trace leaves
      out two things this plan named:
      * Results. A lifted entry can return to the dispatch loop before its result exists, at a callee that is not
        linked, so its row never sees the result. A wrong result still shows up in the arguments of later calls.
      * Calls made from inside the image's two Lua blocks (section 2). A native Lua makes those calls internally,
        so they never reach the function table.

      Thread ids are also numbered by first sight.
   3. `battle_ticks.py` compare of the Pydna replay's 388 ticks with `--lua-native 1`, and `gate.py --quick`.
   4. Only then the measurement: interleaved exclusive A/B pairs of section 10's window, `--lua-native 0` against
      1, on one build.
8. **Admission.** Native code enters only through `verify_native.py`. Its checks are per entry and per captured call,
   and do not fit a whole-library replacement whose state is the Lua heap. Admission needs a rule the owner approves:
   for example step 7's trace identity plus the replay.
