"""scripts/lift/gen_lua_bind.py: the adapters of live.exe --lua-native 1 are generated from section 3's table
(scripts/lift/lua_api_sites.py ENTRIES) and the release's prototypes, every entry but the print-hook setter has one,
each tag is handled, and port/lifted_live/lua_bind_gen.h is current.

    python -m unittest scripts/test_gen_lua_bind.py

The adapters' behaviour against upstream Lua is port/lifted_live/test_lua_bind.c (scripts/lift/check_lua_bind.py),
which needs the x64 compiler.
"""
from __future__ import annotations

import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "lift"))
import gen_lua_bind as g  # noqa: E402

# Section 3's table is scripts/lift/lua_api_sites.py's, which imports capstone (CI's Python jobs install no packages).
try:
    import capstone  # noqa: F401
    HAVE_CAPSTONE = True
except ImportError:
    HAVE_CAPSTONE = False


def adapter_text(text: str, name: str) -> str:
    m = re.search(rf"static void lb_a_{name}\(lift_ctx \*c\) \{{\n(.*?)\n\}}", text, re.S)
    if m is None:
        raise AssertionError(f"no adapter for {name}")
    return m.group(1)


class ParseTest(unittest.TestCase):
    def test_params(self) -> None:
        self.assertEqual(g.parse_param("const char *fmt"), ("const char *", "fmt"))
        self.assertEqual(g.parse_param(" lua_State*L "), ("lua_State *", "L"))
        self.assertEqual(g.parse_param("..."), ("...", "..."))
        self.assertEqual(g.parse_param("const char *const lst[]"), ("const char * const *", "lst"))
        self.assertEqual(g.parse_param("size_t *len"), ("size_t *", "len"))

    def test_prototypes(self) -> None:
        text = """LUA_API void  (lua_pushcclosure) (lua_State *L, lua_CFunction fn, int n);
/* a comment: LUA_API int (lua_fake) (lua_State *L); */
LUALIB_API int (luaL_error) (lua_State *L, const char *fmt, ...);
LUA_API int   (lua_gettop) (lua_State *L);
LUA_API lua_State *(lua_newthread) (lua_State *L);
LUALIB_API lua_State *(luaL_newstate) (void);"""
        protos = g.parse_prototypes(text)
        self.assertEqual(protos["lua_pushcclosure"], ("void", [("lua_State *", "L"), ("lua_CFunction", "fn"), ("int", "n")]))
        self.assertEqual(protos["luaL_error"], ("int", [("lua_State *", "L"), ("const char *", "fmt"), ("...", "...")]))
        self.assertEqual(protos["lua_newthread"], ("lua_State *", [("lua_State *", "L")]))
        self.assertEqual(protos["luaL_newstate"], ("lua_State *", []))
        self.assertNotIn("lua_fake", protos)

    @unittest.skipUnless(HAVE_CAPSTONE, "scripts/lift/lua_api_sites.py needs capstone")
    def test_release_prototypes(self) -> None:
        """Every adapted entry has a prototype in the release's headers."""
        protos = g.prototypes()
        for addr, name, _ in g.entries():
            if addr not in g.LIFTED:
                self.assertIn(name, protos, name)

    def test_lua_debug_layout(self) -> None:
        """The guest lua_Debug of docs/lua_binding_audit.md section 6: 0x128 bytes, short_src at 0x24, i_ci at 0x124."""
        fields = {name: (off, size) for _, name, off, size in g.debug_fields()}
        self.assertEqual(g.lua_idsize(), 255)
        self.assertEqual(fields["short_src"], (0x24, 255))
        self.assertEqual(fields["i_ci"][0], 0x124)
        self.assertEqual(max(off + size for off, size in fields.values()), 0x128)


@unittest.skipUnless(HAVE_CAPSTONE, "scripts/lift/lua_api_sites.py needs capstone")
class GenerateTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.text = g.generate()
        cls.rows = g.entries()

    def test_every_entry_but_the_setter(self) -> None:
        self.assertEqual(len(self.rows), 70)
        self.assertEqual(g.LIFTED, {0x10F460D0})
        adapted = re.findall(r'\{0x([0-9a-f]{8})u, "(\w+)", "([^"]*)", lb_a_(\w+), "([LxisZzfpDgv]*)"\}', self.text)
        self.assertEqual([(int(a, 16), n, t) for a, n, t, _, _ in adapted],
                         [r for r in self.rows if r[0] not in g.LIFTED])
        self.assertTrue(all(n == f for _, n, _, f, _ in adapted))
        kinds = {n: k for _, n, _, _, k in adapted}
        self.assertEqual(kinds["lua_getfield"], "Lxs")
        self.assertEqual(kinds["lua_pushnumber"], "Lf")
        self.assertEqual(kinds["lua_tolstring"], "LxZ")
        self.assertEqual(kinds["luaL_error"], "Lsv")
        self.assertEqual(kinds["lua_pushcclosure"], "Lgi")
        self.assertEqual(kinds["lua_newstate"], "gp")
        self.assertEqual(kinds["lua_getinfo"], "LsD")
        self.assertIn("#define LB_N_ENTRIES 69u", self.text)
        self.assertEqual(self.text.count("static void lb_a_"), 69)

    def test_entry_check(self) -> None:
        for addr, name, _ in self.rows:
            if addr not in g.LIFTED:
                self.assertIn(f"LB_ENTER(c, 0x{addr:08x}u);", adapter_text(self.text, name), name)

    def test_overrides_match_tags(self) -> None:
        """Each override handles the tags its entry has in section 3's table, and no override names a missing entry."""
        by_name = {name: tags.split() for _, name, tags in self.rows}
        for name, (tags, call, _) in g.OVERRIDES.items():
            self.assertIn(name, by_name)
            for tag in tags.split():
                self.assertIn(tag, by_name[name], name)
            self.assertIn(call, adapter_text(self.text, name))

    def test_every_tag_is_handled(self) -> None:
        """Every tag of the table is handled by an override or a type rule (TYPE_TAGS) of the entry's prototype; raises
        by lua_bind.c's luaimg_throw for every entry (an error crossing a guest C function restores its guest state)."""
        protos = g.prototypes()
        for addr, name, tags in self.rows:
            if addr in g.LIFTED:
                continue
            ret, params = protos[name]
            types = {ret, *(t for t, _ in params)}
            over = g.OVERRIDES.get(name, ("", "", ""))[0].split()
            for tag in tags.split():
                if tag in over or tag == "raises":
                    continue
                self.assertIn(tag, g.TYPE_TAGS, f"{name}: tag {tag} has no rule")
                self.assertTrue(types & set(g.TYPE_TAGS[tag]), f"{name}: tag {tag} and types {types}")

    def test_type_rules(self) -> None:
        t = self.text
        self.assertIn("int idx = LB_INDEX(a[1]);", adapter_text(t, "lua_getfield"))
        self.assertIn("lua_Number n = LB_FLOAT(a[1]);", adapter_text(t, "lua_pushnumber"))
        self.assertIn("lb_fld(lb_r);", adapter_text(t, "lua_tonumber"))
        self.assertIn("c->r[LM_EAX] = lb_low_str(lb_r);", adapter_text(t, "lua_tolstring"))
        self.assertIn("LB_PUT32(a[2], lb_size32(lb_n2));", adapter_text(t, "lua_tolstring"))
        self.assertIn("lb_debug_in", adapter_text(t, "lua_getlocal"))
        self.assertIn("lb_debug_out", adapter_text(t, "lua_getstack"))
        self.assertIn("lb_low_ptr(lb_r, \"lua_newuserdata\")", adapter_text(t, "lua_newuserdata"))
        for name in ("lua_pushinteger", "lua_tointeger"):
            self.assertIn("lua_Integer", adapter_text(t, name))

    def test_file_is_current(self) -> None:
        self.assertEqual(g.OUT.read_text(encoding="utf-8"), self.text,
                         "port/lifted_live/lua_bind_gen.h is stale: python scripts/lift/gen_lua_bind.py")


class TraceCompareTest(unittest.TestCase):
    """scripts/lift/lua_trace.py: the first line two --lua-trace files differ at."""

    def test_first_difference(self) -> None:
        import lua_trace
        a = ["t1 lua_gettop @10000000 L1", "t1 lua_settop @10000010 L1 0"]
        self.assertIsNone(lua_trace.first_difference(a, list(a)))
        self.assertEqual(lua_trace.first_difference(a, [a[0], "t1 lua_settop @10000010 L1 1"]), 1)
        self.assertEqual(lua_trace.first_difference(a, a[:1]), 1)
        self.assertEqual(lua_trace.first_difference([], a), 0)


if __name__ == "__main__":
    unittest.main()
