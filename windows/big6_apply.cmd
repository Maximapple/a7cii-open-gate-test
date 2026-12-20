@echo off
rem SPDX-License-Identifier: GPL-3.0-only. Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>
set "VERSION=1.1"
title A7C II Big 6 Home Screen - kit %VERSION%
rem Sony A7C II (firmware 2.01): Sony's HOME function on the movie custom keys, so a key opens the Big 6 Home Screen (big6_c2_v1).
rem Then MENU > Setup > Custom Key (movie), a key other than C2 > HOME. Built and emulated (30/30 on the A7C II's own firmware); NOT RUN ON AN A7C II yet.
rem Writes TEMPORARY bytes into the camera's main-processor memory (one step). A cold boot (battery out for 10 seconds) returns it to stock.
cd /d "%~dp0"
echo ==== A7C II Big 6 Home Screen (big6_c2_v1), kit %VERSION%: open_gate_apply_c2.py 81b4ed32a4f5 ====
echo A7C II open gate test kit %VERSION% (build bd37771995275bc46bb0bc73f8932905) - Copyright (C) 2026 Arcane Lantern, https://github.com/ArcaneLantern
echo GPL-3.0-only with additional terms (see NOTICE). No warranty: patching a camera is at your own risk.
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\open_gate_apply_c2.py" --big6-only %*
echo.
echo The sessions are in windows\camera_private (newest folders). Zip them and send them back with what the camera did.
echo (A7C II Big 6 Home Screen, kit %VERSION%, finished)
pause
