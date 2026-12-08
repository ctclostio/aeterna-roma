"""Generates port/lifted_live/lua_bind_gen.h: the adapters that bind the native x64 Lua at the image's API entries.

docs/lua_binding_audit.md section 3 lists the 70 entries engine code calls (scripts/lift/lua_api_sites.py ENTRIES:
address, name, marshalling tags), and section 12 says how each tag crosses the boundary between the 32-bit guest and
the native Lua. The prototypes are the release's own (third_party/lua-5.1/src/lua.h, lauxlib.h, lualib.h, unedited),
so an adapter is a function of the entry's prototype and tags, not written by hand one by one:

    static void lb_a_<name>(lift_ctx *c)   reads the cdecl arguments at guest ESP+4 (every one a dword: the image's
                                           lua_Number is a 4-byte float, its size_t 4 bytes), calls the native function,
                                           sets EAX (or the x87 ST(0) for a lua_Number), and returns to the guest
                                           caller as a lifted function's ret does: EIP from [ESP], ESP + 4 (the caller
                                           removes the arguments)

Arguments by C type: lua_State* (state) passes as 32 bits (every native Lua object is below 4 GiB, lua_bind.c's
allocator); a stack index (a parameter lua.h or lauxlib.h names idx, idx1, idx2, objindex, funcindex, numArg, numarg,
narg, obj or t) moves an upvalue pseudo-index down by one (pseudo-indices: a guest C function runs as a trampoline
closure whose upvalue 1 is its guest address); const char* and void* are guest addresses, valid host pointers below
4 GiB; size_t (size_t) is zero-extended and a size_t* gets 32 bits written through it; lua_Number (float-arg) is
read as the bits of a float; lua_Integer (integer) is the image's 32-bit int; a lua_Debug* (debug) is copied from the
guest's 0x128-byte lua_Debug and back. Results: int and lua_Integer to EAX; a const char* (ptr-ret, static) to EAX,
a native static string above 4 GiB replaced by an interned low copy; void* and lua_State* to EAX, stopping the run
when one is above 4 GiB; size_t truncated (stopping above 4 GiB); lua_Number (x87-ret) loaded into ST(0).

Entries whose tags need more than a type (cfunc, varargs, reg-table, alloc, and the trampoline's shifts in
lua_getupvalue and lua_getinfo) call a helper of lua_bind.c instead of the native function (OVERRIDES, each tied to
the tags it handles; the generator fails when ENTRIES' tags and OVERRIDES disagree). The CA print-hook setter
0x10f460d0 has no adapter: it writes the guest's own global 0x11fb5b30 and stays lifted.

For live.exe --lua-trace the file also has each entry's argument kinds (KINDS), a row function per entry and the
image's two blocks of Lua code (lua_api_sites.py LUA_BLOCKS), whose calls the trace leaves out.

    python scripts/lift/gen_lua_bind.py          rewrite port/lifted_live/lua_bind_gen.h
    python scripts/lift/gen_lua_bind.py --check  exit 1 when the file is not what the generator writes
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LUA_SRC = ROOT / "third_party" / "lua-5.1" / "src"
LUACONF = ROOT / "port" / "lua_native" / "luaconf.h"
OUT = ROOT / "port" / "lifted_live" / "lua_bind_gen.h"
HEADERS = ("lua.h", "lauxlib.h", "lualib.h")

# Parameter names lua.h and lauxlib.h give a stack index (pseudo-indices: LB_INDEX).
INDEX_NAMES = frozenset({"idx", "idx1", "idx2", "objindex", "funcindex", "numArg", "numarg", "narg", "obj", "t"})
# The CA setter of the print hook: not a Lua function, it stays lifted (section 12, step 4).
LIFTED = {0x10F460D0}
# Entries that call a helper of lua_bind.c: name -> (tags the helper handles, call expression, result type). The
# expression names the decoded parameters by their lua.h names and a raw guest dword as a[i].
OVERRIDES = {
    "lua_pushcclosure": ("cfunc", "lb_pushcclosure(L, a[1], n)", "void"),
    "lua_tocfunction": ("cfunc", "lb_tocfunction(L, idx)", "uint32_t"),
    "lua_newstate": ("state alloc", "lb_newstate(a[0], a[1])", "lua_State *"),
    "lua_close": ("state", "lb_close(L)", "void"),
    "luaL_register": ("reg-table", "lb_register(L, libname, a[2])", "void"),
    "luaL_error": ("raises varargs", "lb_error(L, fmt, a + 2)", "int"),
    "lua_pushfstring": ("ptr-ret varargs", "lb_pushfstring(L, fmt, a + 2)", "const char *"),
    "lua_getupvalue": ("static", "lb_getupvalue(L, funcindex, n)", "const char *"),
    "lua_getinfo": ("debug static", "lb_getinfo(L, what, &lb_ar)", "int"),
    "luaL_openlibs": ("", "lb_openlibs(L)", "void"),
}
# Tags a type rule handles, so a tag of ENTRIES is accounted for by the prototype alone.
TYPE_TAGS = {"size_t": ("size_t", "size_t *"), "integer": ("lua_Integer",), "float-arg": ("lua_Number",),
             "x87-ret": ("lua_Number",), "debug": ("lua_Debug *", "const lua_Debug *"), "state": ("lua_State *",),
             "ptr-ret": ("const char *", "void *"), "static": ("const char *",)}

PROTO = re.compile(r"\bLUA(?:LIB)?_API\s+(?P<ret>[^;()]*?)\s*\(?\s*(?P<name>lua[L_]?\w+)\s*\)?\s*\((?P<params>[^;()]*)\)\s*;")


def norm_type(text: str) -> str:
    """'const char  *' -> 'const char *'; 'lua_State*' -> 'lua_State *'."""
    text = re.sub(r"\s+", " ", text.replace("*", " * ")).strip()
    return re.sub(r"(\*) (?=\*)", r"\1", text).replace(" *", " *")


def parse_param(text: str) -> tuple[str, str]:
    """('const char *', 'fmt') from 'const char *fmt'; ('...', '...') for the varargs."""
    text = text.strip()
    if text == "...":
        return "...", "..."
    arr = re.fullmatch(r"(?P<type>.*?[\s*])(?P<name>\w+)\s*\[\s*\]", text)
    if arr is not None:  # luaL_checkoption's 'const char *const lst[]': a pointer
        return norm_type(arr.group("type") + "*"), arr.group("name")
    m = re.fullmatch(r"(?P<type>.*?[\s*])(?P<name>\w+)", text)
    if m is None:
        raise ValueError(f"cannot read the parameter {text!r}")
    return norm_type(m.group("type")), m.group("name")


def parse_prototypes(text: str) -> dict[str, tuple[str, list[tuple[str, str]]]]:
    """name -> (result type, [(type, name)]) for every LUA_API / LUALIB_API prototype of a header's text."""
    text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
    out = {}
    for m in PROTO.finditer(text):
        params = [p for p in m.group("params").split(",") if p.strip()]
        plist = [] if [p.strip() for p in params] == ["void"] else [parse_param(p) for p in params]
        out[m.group("name")] = (norm_type(m.group("ret")), plist)
    return out


def prototypes() -> dict[str, tuple[str, list[tuple[str, str]]]]:
    out = {}
    for header in HEADERS:
        out.update(parse_prototypes((LUA_SRC / header).read_text(encoding="latin-1")))
    return out


def lua_idsize() -> int:
    """LUA_IDSIZE of port/lua_native/luaconf.h (the image's, 255)."""
    m = re.search(r"^#define LUA_IDSIZE\s+(\d+)", LUACONF.read_text(encoding="ascii"), re.M)
    if m is None:
        raise SystemExit("FAIL: LUA_IDSIZE not found in port/lua_native/luaconf.h")
    return int(m.group(1))


def debug_fields() -> list[tuple[str, str, int, int]]:
    """(C type, name, guest offset, guest size) of lua.h's struct lua_Debug laid out as the 32-bit image has it:
    int and pointers 4 bytes, each aligned to its size, short_src LUA_IDSIZE chars."""
    text = re.sub(r"/\*.*?\*/", " ", (LUA_SRC / "lua.h").read_text(encoding="latin-1"), flags=re.S)
    body = re.search(r"struct lua_Debug\s*\{(.*?)\};", text, re.S)
    if body is None:
        raise SystemExit("FAIL: struct lua_Debug not found in lua.h")
    fields, off = [], 0
    for decl in body.group(1).split(";"):
        decl = decl.strip()
        if not decl:
            continue
        arr = re.fullmatch(r"char\s+(\w+)\s*\[\s*LUA_IDSIZE\s*\]", decl)
        if arr:
            fields.append(("char[]", arr.group(1), off, lua_idsize()))
            off += lua_idsize()
            continue
        ctype, name = parse_param(decl)
        if ctype not in ("int", "const char *"):
            raise SystemExit(f"FAIL: lua_Debug field {decl!r} has a type the copy does not know")
        off = (off + 3) & ~3
        fields.append((ctype, name, off, 4))
        off += 4
    fields.append(("size", "", (off + 3) & ~3, 0))
    return fields


def entries() -> list[tuple[int, str, str]]:
    """(address, name, tags) of section 3's table, from scripts/lift/lua_api_sites.py."""
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import lua_api_sites  # noqa: E402 - imported here: it needs capstone, which a --help does not

    return [(addr, name, tags) for addr, (name, tags) in sorted(lua_api_sites.ENTRIES.items())]


def lua_blocks() -> tuple[tuple[int, int], ...]:
    """The image's two blocks of Lua code (section 2), from scripts/lift/lua_api_sites.py."""
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import lua_api_sites  # noqa: E402

    return tuple(lua_api_sites.LUA_BLOCKS)


def arg_code(i: int, ctype: str, name: str) -> tuple[str, str, str, str]:
    """(declaration, call argument, statement before the call, statement after it) for parameter i."""
    a = f"a[{i}]"
    if ctype == "lua_State *":
        return f"lua_State *{name} = LB_STATE({a});", name, "", ""
    if ctype == "int":
        return f"int {name} = {'LB_INDEX' if name in INDEX_NAMES else '(int)'}({a});", name, "", ""
    if ctype == "const char *":
        return f"const char *{name} = LB_STR({a});", name, "", ""
    if ctype == "size_t":
        return f"size_t {name} = (size_t){a};", name, "", ""
    if ctype == "size_t *":
        return (f"size_t lb_n{i} = 0u;", f"{a} != 0u ? &lb_n{i} : NULL", "",
                f"if ({a} != 0u) {{\n        LB_PUT32({a}, lb_size32(lb_n{i}));\n    }}")
    if ctype == "lua_Number":
        return f"lua_Number {name} = LB_FLOAT({a});", name, "", ""
    if ctype == "lua_Integer":
        return f"lua_Integer {name} = (lua_Integer)(int32_t){a};", name, "", ""
    if ctype == "void *":
        return f"void *{name} = (void *)(uintptr_t){a};", name, "", ""
    if ctype in ("lua_Debug *", "const lua_Debug *"):
        return "lua_Debug lb_ar;", "&lb_ar", f"lb_debug_in(&lb_ar, {a});", f"lb_debug_out({a}, &lb_ar);"
    return "", "", "", ""  # no type rule: an override passes the raw dword


# --lua-trace's argument kinds (lua_bind.c lb_trace_arg), one letter per dword of the prototype: L a lua_State (an id by
# first sight), x a stack index, i an int or lua_Integer, s a string (its bytes), z a size_t, Z a size_t* (null or not),
# f a lua_Number (its bits), p a void* (an id by first sight), D a lua_Debug*, g a guest address (a C function, an
# allocator, luaL_Reg rows or a list: the same in a lifted and a native run), v the varargs (not read).
KINDS = {"lua_State *": "L", "const char *": "s", "size_t": "z", "size_t *": "Z", "lua_Number": "f", "lua_Integer": "i",
         "void *": "p", "const void *": "p", "lua_Debug *": "D", "const lua_Debug *": "D", "lua_CFunction": "g",
         "lua_Alloc": "g", "lua_Reader": "g", "lua_Writer": "g", "const luaL_Reg *": "g", "const char * const *": "g",
         "...": "v"}


def arg_kinds(name: str, params) -> str:
    out = []
    for ctype, pname in params:
        if ctype == "int":
            out.append("x" if pname in INDEX_NAMES else "i")
        elif ctype in KINDS:
            out.append(KINDS[ctype])
        else:
            raise SystemExit(f"FAIL: {name}: parameter {pname} has the type {ctype}, which has no trace kind")
    return "".join(out)


def result_code(ctype: str, name: str) -> str:
    if ctype == "void":
        return ""
    if ctype in ("int", "lua_Integer"):
        return "c->r[LM_EAX] = (uint32_t)lb_r;"
    if ctype == "uint32_t":
        return "c->r[LM_EAX] = lb_r;"
    if ctype == "const char *":
        return "c->r[LM_EAX] = lb_low_str(lb_r);"
    if ctype in ("void *", "lua_State *"):
        return f'c->r[LM_EAX] = lb_low_ptr(lb_r, "{name}");'
    if ctype == "size_t":
        return "c->r[LM_EAX] = lb_size32(lb_r);"
    if ctype == "lua_Number":
        return "lb_fld(lb_r);"
    raise SystemExit(f"FAIL: {name}: no rule for a result of type {ctype}")


def adapter(addr: int, name: str, tags: str, protos) -> str:
    if name not in protos:
        raise SystemExit(f"FAIL: {name} ({addr:08x}) has no prototype in {', '.join(HEADERS)}")
    ret, params = protos[name]
    if name in OVERRIDES:
        want, call, ret = OVERRIDES[name]
        if sorted(want.split()) != sorted(tags.split()):
            raise SystemExit(f"FAIL: {name}: ENTRIES gives the tags {tags!r}, its helper handles {want!r}")
    else:
        call = None
        for tag in tags.split():
            if tag == "raises":
                continue
            types = TYPE_TAGS.get(tag)
            if types is None or not ({ret} | {t for t, _ in params}) & set(types):
                raise SystemExit(f"FAIL: {name}: tag {tag!r} is not handled by a type of its prototype or a helper")
    decls, pre, post, args = [], [], [], []
    for i, (ctype, pname) in enumerate(params):
        if ctype == "...":
            continue
        decl, arg, before, after = arg_code(i, ctype, pname)
        if not arg and call is None:
            raise SystemExit(f"FAIL: {name}: parameter {pname} has the type {ctype}, which needs a helper")
        if call is not None and not before and re.search(rf"\b{pname}\b", call) is None:
            continue  # the helper takes this one as the raw dword a[i]
        decls += [decl] if decl else []
        pre += [before] if before else []
        post += [after] if after else []
        args.append(arg)
    if call is None:
        call = f"{name}({', '.join(args)})"
    lines = [f"/* {addr:08x} {name}{' [' + tags + ']' if tags else ''} */",
             f"static void lb_a_{name}(lift_ctx *c) {{",
             "    const uint32_t esp = c->r[LM_ESP];",
             "    const uint32_t *a = (const uint32_t *)(uintptr_t)(esp + 4u);",
             f"    LB_ENTER(c, 0x{addr:08x}u);"]
    lines += [f"    {d}" for d in decls]
    lines += [f"    {p}" for p in pre]
    result = result_code(ret, name)
    lines.append(f"    {ret + (' ' if not ret.endswith('*') else '')}lb_r = {call};" if ret != "void" else f"    {call};")
    lines += [f"    {p}" for p in post]
    if result:
        lines.append(f"    {result}")
    if not params:
        lines.append("    (void)a;")
    lines += ["    LB_RET(c, esp);", "}", ""]
    return "\n".join(lines)


def debug_copy() -> str:
    fields = debug_fields()
    size = fields[-1][2]
    out = [f"/* lua.h's struct lua_Debug laid out as the image has it (4-byte int and pointers, LUA_IDSIZE {lua_idsize()}):",
           f" * {size:#x} bytes (docs/lua_binding_audit.md section 7: 0x128, short_src at 0x24, i_ci at 0x124). */",
           f"#define LB_AR_SIZE {size:#x}u"]
    for ctype, fname, off, _ in fields[:-1]:
        out.append(f"#define LB_AR_{fname.upper()} {off:#x}u")
    out += ["", "static void lb_debug_in(lua_Debug *ar, uint32_t g) {"]
    for ctype, fname, off, size_ in fields[:-1]:
        if ctype == "int":
            out.append(f"    ar->{fname} = (int)LB_GET32(g + {off:#x}u);")
        elif ctype == "const char *":
            out.append(f"    ar->{fname} = LB_STR(LB_GET32(g + {off:#x}u));")
        else:
            out.append(f"    memcpy(ar->{fname}, (const void *)(uintptr_t)(g + {off:#x}u), {size_}u);")
    out += ["}", "", "static void lb_debug_out(uint32_t g, const lua_Debug *ar) {"]
    for ctype, fname, off, size_ in fields[:-1]:
        if ctype == "int":
            out.append(f"    LB_PUT32(g + {off:#x}u, (uint32_t)ar->{fname});")
        elif ctype == "const char *":
            out.append(f"    LB_PUT32(g + {off:#x}u, lb_low_str(ar->{fname}));")
        else:
            out.append(f"    memcpy((void *)(uintptr_t)(g + {off:#x}u), ar->{fname}, {size_}u);")
    out += ["}", ""]
    return "\n".join(out)


def generate() -> str:
    protos = prototypes()
    rows = [(addr, name, tags) for addr, name, tags in entries() if addr not in LIFTED]
    parts = ["/* lua_bind_gen.h - generated by scripts/lift/gen_lua_bind.py from scripts/lift/lua_api_sites.py ENTRIES",
             " * (docs/lua_binding_audit.md section 3) and the prototypes of third_party/lua-5.1/src lua.h, lauxlib.h and",
             " * lualib.h. Do not edit: run the generator. Included by port/lifted_live/lua_bind.c, which defines the LB_",
             " * macros and lb_ helpers it names. */", "", debug_copy()]
    for addr, name, tags in rows:
        parts.append(adapter(addr, name, tags, protos))
    parts.append(f"/* The {len(rows)} adapted entries, ascending: entry, name, tags, adapter, argument kinds (KINDS). */")
    parts.append("static const lb_entry LB_ENTRIES[] = {")
    for addr, name, tags in rows:
        parts.append(f'    {{0x{addr:08x}u, "{name}", "{tags}", lb_a_{name}, "{arg_kinds(name, protos[name][1])}"}},')
    parts += ["};", f"#define LB_N_ENTRIES {len(rows)}u", ""]
    parts.append("/* --lua-trace's row functions, one per adapted entry, in LB_ENTRIES' order (lua_bind.c lb_trace_row). */")
    parts.append("static void lb_trace_row(lift_ctx *c, uint32_t k);")
    for k in range(len(rows)):
        parts.append(f"static void lb_t_{k}(lift_ctx *c) {{ lb_trace_row(c, {k}u); }}")
    parts.append("static const lift_fn LB_TRACE_FNS[] = {" + ", ".join(f"lb_t_{k}" for k in range(len(rows))) + "};")
    parts.append("")
    blocks = lua_blocks()
    parts.append("/* The image's Lua code (section 2, lua_api_sites.py LUA_BLOCKS): [lo, hi). --lua-trace leaves out the calls")
    parts.append(" * made from it, which a native Lua makes inside itself. */")
    parts.append(f"#define LB_N_LUA_BLOCKS {len(blocks)}u")
    parts.append("static const uint32_t LB_LUA_BLOCKS[][2] = {" + ", ".join(f"{{0x{lo:08x}u, 0x{hi:08x}u}}" for lo, hi in blocks) + "};")
    parts.append("")
    return "\n".join(parts)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="exit 1 when the generated file is out of date")
    args = ap.parse_args(argv)
    text = generate()
    if args.check:
        current = OUT.read_text(encoding="utf-8") if OUT.is_file() else ""
        if current != text:
            print(f"FAIL: {OUT.relative_to(ROOT)} is not what scripts/lift/gen_lua_bind.py writes; run it")
            return 1
        print(f"{OUT.relative_to(ROOT)}: current")
        return 0
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    print(f"wrote {OUT.relative_to(ROOT)}: {text.count('static void lb_a_')} adapters")
    return 0


if __name__ == "__main__":
    sys.exit(main())
