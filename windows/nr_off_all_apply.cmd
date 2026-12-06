@echo off
rem SPDX-License-Identifier: GPL-3.0-only. Copyright (C) 2026 Maximapple (contributor; see NOTICE)
set "VERSION=1.1"
title A7C II noise reduction + LIM28 off (full NR off) - kit %VERSION%
rem Sony A7C II (firmware 2.01): switch temporal 3DNR (nrvoff_c2_v1), spatial CamNrs + high-ISO limiter LIM28 (nrslim28off_c2_v1) OFF in coprocessor RAM.
rem OFFLINE-EMULATED ONLY - NOT YET RUN ON PHYSICAL HARDWARE.
rem Put back with nr_off_all_putback.cmd or a 10-second cold boot (battery out).
cd /d "%~dp0"
echo A7C II open gate test kit %VERSION% (build bd37771995275bc46bb0bc73f8932905) - Copyright (C) 2026 Arcane Lantern, https://github.com/ArcaneLantern
echo GPL-3.0-only with additional terms (see NOTICE). No warranty: patching a camera is at your own risk.
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\open_gate_apply_c2.py" --nr-off-only --nr-off --lim28-off %*
echo.
pause
