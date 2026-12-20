@echo off
rem SPDX-License-Identifier: GPL-3.0-only. Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>
set "VERSION=1.1"
title A7C II open gate collect camera info - kit %VERSION%
rem Sony A7C II (firmware 2.01): READ-ONLY: read this camera's software (build stamp and the files the kit patches), compare it with Sony's 2.01 and keep what differs, to send back (nothing is written; --small skips the three big files).
rem READ-ONLY: nothing on the camera is written or changed; it reads files and compares them with Sony's 2.01.
rem Asks whether the camera is set to NTSC (24p) or PAL (25p). Extra options are passed on, e.g.  --ntsc  --pal  --cycle  --dsq-menu  --replug  --dry-run  --selftest  --no-lcd32  --rate100  --no-meta
cd /d "%~dp0"
echo ==== A7C II open gate collect camera info, kit %VERSION%: open_gate_apply_c2.py 81b4ed32a4f5 ====
echo A7C II open gate test kit %VERSION% (build bd37771995275bc46bb0bc73f8932905) - Copyright (C) 2026 Arcane Lantern, https://github.com/ArcaneLantern
echo GPL-3.0-only with additional terms (see NOTICE). No warranty: patching a camera is at your own risk.
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\open_gate_apply_c2.py" --collect %*
echo.
echo The sessions are in windows\camera_private (newest folders). Zip them and send them back with what the camera did.
echo (A7C II open gate collect camera info, kit %VERSION%, finished)
pause
