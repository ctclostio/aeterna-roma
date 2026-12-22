"""Starts the lifted build for a person to play: no scripted input, no time or frame limit, saves that stay.

    python scripts/lift/play.py [--x64] [--windowed] [--profile FOLDER] [--dry-run] [-- live.exe arguments]

The game starts as Rome2.exe starts it, to its main menu, with the real mouse and keyboard, and ends when it is quit
from its menu. This is the only way of starting it in which it may move the pointer (the camera's mouse-look), use the
clipboard and open web pages (live.exe --player 1). Preferences and saved games stay in the profile folder,
%LOCALAPPDATA%\\aeterna\\play\\profile unless --profile names another: outside the checkouts, so they outlast one, and
never the retail game's own folder. The output of every session is kept beside it (play_<time>.txt); when a session ends
otherwise than by the game's own quit, the line that says why is printed.

--x64 runs the game's code translated to x64 (docs/lifted_tier.md, "The game's code translated to x64") in place of the
lifted functions. --windowed writes the game's own preference gfx_fullscreen false when the profile has no preferences
yet; the desktop's display mode is not changed either way (d3d11_bridge.c). --dry-run prints the command and starts
nothing.

A session holds this checkout's lock and every live-run slot (live_lock.py), so no build replaces live.exe under it and no
other run shares the machine with it.
"""
from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import live_lock  # noqa: E402
import run_log  # noqa: E402
from battle_ticks import LIVE, WINDOWED, script_bytes  # noqa: E402
from image import IMAGE_PATH  # noqa: E402

HOME = Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "aeterna" / "play"
WHY = re.compile(r"^(STOP|live: |guest MessageBox)")


def command(exe: Path, profile: Path, x64: bool, extra: list[str]) -> list[str]:
    """live.exe's command line. 0 is no limit for the three it has (live_main.c)."""
    return [str(exe), "--image", str(exe.with_name("image.bin")), "--game-dir", str(IMAGE_PATH.parent),
            "--profile", str(profile), "--max-insns", "0", "--max-frames", "0", "--max-seconds", "0", "--player", "1",
            *(["--x64", "1"] if x64 else []), *extra]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--x64", action="store_true", help="run the game's code translated to x64")
    ap.add_argument("--windowed", action="store_true", help="a new profile starts with gfx_fullscreen false")
    ap.add_argument("--profile", type=Path, default=HOME / "profile", help="preferences and saves (default: %(default)s)")
    ap.add_argument("--dry-run", action="store_true", help="print the command, start nothing")
    ap.add_argument("live_args", nargs="*", help="arguments passed to live.exe (after --)")
    args = ap.parse_args(argv)
    profile = args.profile.resolve()
    cmd = command(LIVE / "live.exe", profile, args.x64, args.live_args)
    if args.dry_run:
        print(subprocess.list2cmdline(cmd))
        return 0
    need = [LIVE / "live.exe", LIVE / "lifted.dll", LIVE / "image.bin"]
    need += [LIVE.parent / "x64" / "game_x64.bin"] if args.x64 else []
    if missing := [str(p) for p in need if not p.is_file()]:
        print(f"not built: {', '.join(missing)}. Build first: python scripts/lift/build_live.py", file=sys.stderr)
        return 2
    with live_lock.checkout_lock("play.py"), live_lock.acquire("live.exe (play.py)"):
        prefs = profile / "The Creative Assembly" / "Rome2" / "scripts" / "preferences.script.txt"
        profile.mkdir(parents=True, exist_ok=True)
        if args.windowed and not prefs.is_file():
            prefs.parent.mkdir(parents=True, exist_ok=True)
            prefs.write_bytes(script_bytes(list(WINDOWED)))
        log = profile.parent / f"play_{time.strftime('%Y%m%d_%H%M%S')}.txt"
        print(f"starting; the output goes to {log}", flush=True)
        code, out, err = run_log.run(cmd, log, cwd=LIVE)
    print(f"ended with exit code {code}")
    if code != 0:
        print("\n".join([line for line in (out + err).splitlines() if WHY.match(line)][-5:]) or f"see {log}")
    return code


if __name__ == "__main__":
    sys.exit(main())
