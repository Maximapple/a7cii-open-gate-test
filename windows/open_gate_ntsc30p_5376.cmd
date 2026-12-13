@echo off
rem SPDX-License-Identifier: GPL-3.0-only. Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>; Copyright (C) 2026 Maximapple (contributor; see NOTICE)
set "VERSION=1.1"
title A7C II NTSC 29.97p open gate (5376x3520) - kit %VERSION%
rem OFFLINE-EMULATED ONLY - not yet tested on physical hardware. Writes TEMPORARY bytes into RAM.
cd /d "%~dp0"
echo ==== A7C II NTSC 29.97p open gate (5376x3520), kit %VERSION% ====
echo A7C II open gate test kit %VERSION% (build bd37771995275bc46bb0bc73f8932905) - Copyright (C) 2026 Arcane Lantern, https://github.com/ArcaneLantern
echo GPL-3.0-only with additional terms (see NOTICE). No warranty: patching a camera is at your own risk.
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\open_gate_apply_c2.py" --ntsc30p --size 5376x3520 %*
echo.
pause
