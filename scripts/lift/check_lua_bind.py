"""Checks the native Lua binding of live.exe --lua-native 1 (port/lifted_live/lua_bind.c) without the game.

    python scripts/lift/check_lua_bind.py

- port/lifted_live/lua_bind_gen.h is what scripts/lift/gen_lua_bind.py writes (its --check).
- generated/lua_native/lua51img.lib is built from the release's sources (build_lua.ensure()).
- port/lifted_live/test_lua_bind.c, which includes lua_bind.c the way a shim module's test includes its module, is
  built with the runner's flags (toolchain.RUNTIME_CFLAGS: /W4 /WX), linked with the library and run: each adapter tag
  against upstream Lua's own behaviour (its heading lists them). Its exit code is the number of failed checks.

Output in generated/lua_bind/. Exit 0 when everything passes.
"""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import build_lua  # noqa: E402
import gen_lua_bind  # noqa: E402
import toolchain  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
LIVE_DIR = ROOT / "port" / "lifted_live"
OUT = ROOT / "generated" / "lua_bind"


def symbolize(text: str, map_file: Path) -> str:
    """The test's CRASH lines (offsets in the executable) with the function of the link map each falls in."""
    syms = []
    for line in map_file.read_text(encoding="latin-1").splitlines():
        m = re.match(r"\s*[0-9a-f]{4}:[0-9a-f]{8}\s+(\S+)\s+([0-9a-f]{16})\s", line)
        if m is not None:
            syms.append((int(m.group(2), 16) - 0x140000000, m.group(1)))
    syms.sort()

    def name(off: int) -> str:
        best = [s for s in syms if s[0] <= off]
        return f"{best[-1][1]}+{off - best[-1][0]:x}" if best else "?"

    return re.sub(r"\+([0-9a-f]+)", lambda m: f"+{m.group(1)} {name(int(m.group(1), 16))}", text) \
        if "CRASH" in text else text


def main() -> int:
    if gen_lua_bind.main(["--check"]) != 0:
        return 1
    lib = build_lua.ensure()
    OUT.mkdir(parents=True, exist_ok=True)
    exe = OUT / "test_lua_bind.exe"
    toolchain.run_tool(["cl", *toolchain.RUNTIME_CFLAGS, f"/I{toolchain.RUNTIME_DIR}", f"/I{build_lua.OUT / 'src'}",
                        f"/I{LIVE_DIR}", f"/Fo{OUT}\\", f"/Fe{exe}", str(LIVE_DIR / "test_lua_bind.c"), "/link",
                        "/INCREMENTAL:NO", "/DYNAMICBASE:NO", f"/MAP:{OUT / 'test_lua_bind.map'}", str(lib)], cwd=OUT)
    proc = subprocess.run([str(exe)], cwd=OUT, capture_output=True, text=True, timeout=120)
    print(symbolize(proc.stdout.rstrip(), OUT / "test_lua_bind.map"))
    if proc.returncode != 0:
        print(f"FAIL: test_lua_bind.exe exit code {proc.returncode}{(': ' + proc.stderr.strip()) if proc.stderr.strip() else ''}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
