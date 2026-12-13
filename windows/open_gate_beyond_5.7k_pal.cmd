@echo off
rem SPDX-License-Identifier: GPL-3.0-only. Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>
set "VERSION=1.1"
title A7C II open gate beyond 5.7k pal - kit %VERSION%
rem Sony A7C II (firmware 2.01): open gate BEYOND 5.7K for a camera set to PAL (XAVC S 4K 25p): 5760x4224 here; add --size 6144x3968, --size 6144x4096, --size 6528x4224 or --size 6528x4288 for the others (the last is the largest that ran, on an FX2). 300 Mbps, headers at the real size, rear screen 3:2. Ran on a PAL FX2 (2026-11-28), not yet on an A7C II.
rem FIELD TEST KIT (the 4K and 5.7K states have recorded on a contributor's A7C II). Writes TEMPORARY settings into the camera's memory. A cold boot (battery out for 10 seconds) returns it to stock.
rem Asks whether the camera is set to NTSC (24p) or PAL (25p). Extra options are passed on, e.g.  --ntsc  --pal  --cycle  --dsq-menu  --replug  --dry-run  --selftest  --no-lcd32  --rate100  --no-meta
cd /d "%~dp0"
echo ==== A7C II open gate beyond 5.7k pal, kit %VERSION%: open_gate_apply_c2.py ef1032512d4f ====
echo A7C II open gate test kit %VERSION% (build bd37771995275bc46bb0bc73f8932905) - Copyright (C) 2026 Arcane Lantern, https://github.com/ArcaneLantern
echo GPL-3.0-only with additional terms (see NOTICE). No warranty: patching a camera is at your own risk.
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\open_gate_apply_c2.py" --size 5760x4224 %*
echo.
echo The sessions are in windows\camera_private (newest folders). Zip them and send them back with what the camera did.
echo (A7C II open gate beyond 5.7k pal, kit %VERSION%, finished)
pause
