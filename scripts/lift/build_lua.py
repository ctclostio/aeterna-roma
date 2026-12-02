"""Builds the native x64 Lua 5.1 with the image's configuration, and tests it.

    python scripts/lift/build_lua.py            build generated/lua_native/lua51img.lib and run its test
    python scripts/lift/build_lua.py --check    only check third_party/lua-5.1 against its SOURCE.json

The sources are the Lua 5.1 release (third_party/lua-5.1: the files of lua-5.1.tar.gz unmodified, each named with its
SHA-256 in SOURCE.json, which also pins the tarball's). The image's Lua is that release (docs/lua_binding_audit.md
section 11) built with float numbers and other settings (section 5): port/lua_native/luaconf.h is the release's
luaconf.h with those changes, and takes its place. Because lua.h includes "luaconf.h" from its own folder, the
sources are copied to generated/lua_native/src with that file in it; the copy is not edited otherwise.

luaconf.h routes four things through hooks (port/lua_native/luaimg.h): numbers to text, text to numbers, the float
pow and the error longjmp. The library leaves them undefined; luaimg_host.c defines them with the host's C runtime for
the test (port/lua_native/test_lua_native.c), and a binding in the live runner can define them with the image's own.

Compiled as C (the image's OP_MOD floors in double after a float divide, 0x10f4c946-0x10f4c99f: C's floor, not
C++'s float overload), x64, /W3 /O2, without the interpreter and compiler programs (lua.c, luac.c, print.c).
Output: generated/lua_native/ (src/, obj/, lua51img.lib, luaimg_host.obj, test_lua_native.exe). Exit 0 when the
sources match SOURCE.json and the test passes.

Warnings are not errors here (the release's sources are not edited), but they are not hidden either: every warning
cl, lib and link give is printed as the tool gives it, then a count by warning code for the library and for the test.
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from toolchain import BuildError, run_tool  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
UPSTREAM = ROOT / "third_party" / "lua-5.1"
PORT = ROOT / "port" / "lua_native"
OUT = ROOT / "generated" / "lua_native"
PROGRAMS = ("lua.c", "luac.c", "print.c")  # the release's stand-alone programs, not the library
CFLAGS = ["/nologo", "/std:c17", "/TC", "/W3", "/O2", "/Z7", "/guard:cf-", "/GS-", "/D_CRT_SECURE_NO_WARNINGS"]
# A compiler or linker warning line: "<file>(<line>[,<column>]): warning C<code>: <text>" from cl,
# "<where> : warning LNK<code>: <text>" from link or lib.
WARNING = re.compile(r"^(?P<where>.*?)\s*:\s*warning (?P<code>(?:C|LNK)\d+)\s*:\s*(?P<text>.*)$")


def warnings_of(output: str) -> list[str]:
    """The warning lines of a cl, link or lib output, in its order, one per warning as the tool reports it."""
    return [line.strip() for line in output.splitlines() if WARNING.match(line.strip())]


def warning_counts(warnings: list[str]) -> str:
    """'<n> warning(s)' with the count of each code, for example '46 warnings (C4244 x45, C4334 x1)'."""
    codes = collections.Counter(WARNING.match(w).group("code") for w in warnings)
    detail = ", ".join(f"{code} x{n}" for code, n in sorted(codes.items()))
    return f"{len(warnings)} warning{'' if len(warnings) == 1 else 's'}" + (f" ({detail})" if detail else "")


def check_sources() -> list[str]:
    """Problems of third_party/lua-5.1 against SOURCE.json: a file missing, changed or not listed."""
    manifest = json.loads((UPSTREAM / "SOURCE.json").read_text(encoding="utf-8"))
    problems = []
    listed = manifest["files"]
    present = {p.relative_to(UPSTREAM).as_posix() for p in UPSTREAM.rglob("*") if p.is_file() and p.name != "SOURCE.json"}
    for rel in sorted(present - set(listed)):
        problems.append(f"{rel}: not in SOURCE.json")
    for rel, row in sorted(listed.items()):
        path = UPSTREAM / rel
        if not path.is_file():
            problems.append(f"{rel}: missing")
        elif hashlib.sha256(path.read_bytes()).hexdigest() != row["sha256"]:
            problems.append(f"{rel}: not the release's bytes ({row['member']})")
    return problems


def build() -> tuple[Path, list[str]]:
    """Copies the sources with the image's luaconf.h, compiles them and makes the library. Returns its path and
    the warnings of cl and lib."""
    src, obj = OUT / "src", OUT / "obj"
    shutil.rmtree(src, ignore_errors=True)
    shutil.rmtree(obj, ignore_errors=True)
    src.mkdir(parents=True)
    obj.mkdir(parents=True)
    for path in sorted((UPSTREAM / "src").iterdir()):
        if path.suffix in (".c", ".h") and path.name not in PROGRAMS:
            shutil.copyfile(path, src / path.name)
    shutil.copyfile(PORT / "luaconf.h", src / "luaconf.h")
    shutil.copyfile(PORT / "luaimg.h", src / "luaimg.h")
    sources = sorted(str(p) for p in src.glob("*.c"))
    warnings = warnings_of(run_tool(["cl", *CFLAGS, "/c", f"/I{src}", f"/Fo{obj}\\", *sources], cwd=OUT))
    lib = OUT / "lua51img.lib"
    warnings += warnings_of(run_tool(["lib", "/nologo", "/Brepro", f"/OUT:{lib}", *sorted(str(p) for p in obj.glob("*.obj"))],
                                     cwd=OUT))
    return lib, warnings


def build_test(lib: Path) -> tuple[Path, list[str]]:
    """Compiles the hooks and the test and links them with the library. Returns the test's path and the warnings of
    cl and link."""
    src = OUT / "src"
    host = OUT / "luaimg_host.obj"
    warnings = warnings_of(run_tool(["cl", *CFLAGS, "/c", f"/I{src}", f"/Fo{host}", str(PORT / "luaimg_host.c")], cwd=OUT))
    exe = OUT / "test_lua_native.exe"
    warnings += warnings_of(run_tool(["cl", *CFLAGS, f"/I{src}", f"/Fo{OUT / 'test_lua_native.obj'}", f"/Fe{exe}",
                                      str(PORT / "test_lua_native.c"), "/link", "/INCREMENTAL:NO", str(lib), str(host)],
                                     cwd=OUT))
    return exe, warnings


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--check", action="store_true", help="only check the sources against SOURCE.json")
    args = ap.parse_args(argv)
    problems = check_sources()
    for problem in problems:
        print(f"FAIL: third_party/lua-5.1/{problem}")
    if problems:
        return 1
    print(f"third_party/lua-5.1: {len(json.loads((UPSTREAM / 'SOURCE.json').read_text(encoding='utf-8'))['files'])} files, "
          "each the release's")
    if args.check:
        return 0
    try:
        lib, lib_warnings = build()
        exe, test_warnings = build_test(lib)
    except BuildError as error:
        print(str(error)[-4000:], file=sys.stderr)
        return 1
    for warning in lib_warnings + test_warnings:
        print(warning)
    print(f"/W3: {warning_counts(lib_warnings)} in the library's {len(list((OUT / 'src').glob('*.c')))} sources, "
          f"{warning_counts(test_warnings)} in luaimg_host.c and test_lua_native.c")
    print(f"{lib} ({lib.stat().st_size} bytes)")
    result = subprocess.run([str(exe)], cwd=OUT, capture_output=True, text=True, timeout=60)
    print(result.stdout.rstrip())
    if result.returncode != 0:
        print(f"FAIL: {exe.name} exit code {result.returncode}{(': ' + result.stderr.strip()) if result.stderr.strip() else ''}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
