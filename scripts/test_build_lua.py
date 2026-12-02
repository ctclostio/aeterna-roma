"""third_party/lua-5.1 is the Lua 5.1 release unmodified, and port/lua_native/luaconf.h changes only what it marks.

    python -m unittest scripts/test_build_lua.py

The build and its own test (port/lua_native/test_lua_native.c) need the x64 compiler: scripts/lift/build_lua.py.
"""
from __future__ import annotations

import difflib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "lift"))
import build_lua  # noqa: E402


class BuildLuaTest(unittest.TestCase):
    def test_sources_are_the_release(self) -> None:
        """Every file of third_party/lua-5.1 has the SHA-256 SOURCE.json gives it, as a member of the pinned tarball."""
        self.assertEqual(build_lua.check_sources(), [])
        manifest = json.loads((build_lua.UPSTREAM / "SOURCE.json").read_text(encoding="utf-8"))
        self.assertEqual(manifest["url"], "https://www.lua.org/ftp/lua-5.1.tar.gz")
        self.assertEqual(manifest["sha256"], "7f5bb9061eb3b9ba1e406a5aa68001a66cb82bac95748839dc02dd10048472c1")
        self.assertIn("COPYRIGHT", manifest["files"])

    def test_luaconf_changes_are_marked(self) -> None:
        """Each line port/lua_native/luaconf.h adds to or removes from the release's is in a hunk that says why with
        "image:" (or is the include of the hooks, or the file's own heading)."""
        upstream = (build_lua.UPSTREAM / "src" / "luaconf.h").read_text(encoding="ascii").splitlines()
        ours = (build_lua.PORT / "luaconf.h").read_text(encoding="ascii").splitlines()
        matcher = difflib.SequenceMatcher(a=upstream, b=ours, autojunk=False)
        hunks = [(tag, upstream[i1:i2], ours[j1:j2]) for tag, i1, i2, j1, j2 in matcher.get_opcodes() if tag != "equal"]
        self.assertTrue(hunks)
        for tag, removed, added in hunks:
            text = "\n".join(added)
            with self.subTest(tag=tag, removed=removed[:2], added=added[:2]):
                self.assertTrue("image:" in text or "port/lua_native/luaconf.h" in text or '#include "luaimg.h"' in text
                                or not "".join(added).strip(), text)

    def test_warnings_are_counted(self) -> None:
        """build_lua.py keeps the warnings of cl, lib and link and leaves out the rest of their output. The outputs are
        the tools' own, from runs on 2026-12-02: cl with build_lua.CFLAGS on the build's lgc.c and lapi.c, and lib
        given an unknown option."""
        cl = ("lgc.c\nX:\\Sandbox\\aeterna-q-lua\\generated\\lua_native\\src\\lgc.c(288): warning C4334: '<<': result of "
              "32-bit shift implicitly converted to 64 bits (was 64-bit shift intended?)\nlapi.c\nGenerating Code...\n")
        lib = "LINK : warning LNK4044: unrecognized option '/FOO'; ignored\n"
        warnings = build_lua.warnings_of(cl) + build_lua.warnings_of(lib)
        self.assertEqual(warnings, [cl.splitlines()[1], lib.strip()])
        self.assertEqual(build_lua.warning_counts(warnings), "2 warnings (C4334 x1, LNK4044 x1)")
        self.assertEqual(build_lua.warning_counts(build_lua.warnings_of(cl)), "1 warning (C4334 x1)")
        self.assertEqual(build_lua.warning_counts([]), "0 warnings")


if __name__ == "__main__":
    unittest.main()
