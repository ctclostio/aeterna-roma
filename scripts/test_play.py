"""scripts/lift/play.py: what it would start, without starting it."""
import contextlib
import io
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "lift"))
import play  # noqa: E402


class Play(unittest.TestCase):
    def test_no_limit_and_no_script(self):
        cmd = play.command(Path("C:/x/live.exe"), Path("C:/p/profile"), False, [])
        self.assertEqual(Path(cmd[cmd.index("--crash-dir") + 1]), Path("C:/p"))  # beside the sessions' logs
        for limit in ("--max-insns", "--max-frames", "--max-seconds"):
            self.assertEqual(cmd[cmd.index(limit) + 1], "0")
        self.assertEqual(cmd[cmd.index("--player") + 1], "1")
        for scripted in ("--input", "--stop-after", "--x64"):
            self.assertNotIn(scripted, cmd)
        others = [p.name for p in (ROOT / "scripts" / "lift").glob("*.py") if "--player" in p.read_text(encoding="utf-8")]
        self.assertEqual(others, ["play.py"])  # no unattended run moves the user's pointer
        self.assertEqual(play.command(Path("C:/x/live.exe"), Path("C:/p"), True, ["--front", "0"])[-4:], ["--x64", "1", "--front", "0"])

    def test_the_translated_game_unless_lifted_is_asked_for(self):
        with tempfile.TemporaryDirectory() as folder:
            for argv, x64 in (([], True), (["--lifted"], False)):
                with contextlib.redirect_stdout(io.StringIO()) as out:
                    self.assertEqual(play.main(["--dry-run", "--profile", folder, *argv]), 0)
                self.assertEqual("--x64 1" in out.getvalue(), x64)

    def test_the_start_file(self):
        start = (ROOT / "play.cmd").read_text(encoding="utf-8")
        self.assertIn('"%~dp0scripts\\lift\\play.py" --windowed %*', start)
        self.assertIn('if not "%errorlevel%"=="0" pause', start)  # a crash's code is negative to cmd

    def test_saves_outlast_the_checkout(self):
        self.assertNotIn(ROOT, play.HOME.parents)
        self.assertNotIn("The Creative Assembly", play.HOME.parts)

    def test_dry_run_and_missing_build_start_nothing(self):
        with tempfile.TemporaryDirectory() as folder, mock.patch.object(play, "LIVE", Path(folder) / "live"), \
                mock.patch.object(play.run_log, "run", side_effect=AssertionError("started")), \
                contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()) as err:
            self.assertEqual(play.main(["--dry-run", "--profile", folder]), 0)
            self.assertIn("--max-seconds 0", out.getvalue())
            self.assertEqual(play.main(["--profile", folder]), 2)
            self.assertIn("not built", err.getvalue())


if __name__ == "__main__":
    unittest.main()
