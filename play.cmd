@echo off
rem Double-click to play: scripts\lift\play.py, in a window. A session that fails leaves its message on the screen.
python "%~dp0scripts\lift\play.py" --windowed %*
if not "%errorlevel%"=="0" pause
