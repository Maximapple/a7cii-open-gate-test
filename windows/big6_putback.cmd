@echo off
rem SPDX-License-Identifier: GPL-3.0-only. Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>
set "VERSION=1.1"
title A7C II put back Big 6 - kit %VERSION%
rem Sony A7C II (firmware 2.01): put back the Big 6 step (big6_c2_v1): HOME leaves the movie custom-key lists.
rem Set the key back to another function first. A cold boot (battery out for 10 seconds) does the same.
cd /d "%~dp0"
echo ==== A7C II put back Big 6 (big6_c2_v1), kit %VERSION%: open_gate_apply_c2.py ef1032512d4f ====
echo A7C II open gate test kit %VERSION% (build bd37771995275bc46bb0bc73f8932905) - Copyright (C) 2026 Arcane Lantern, https://github.com/ArcaneLantern
echo GPL-3.0-only with additional terms (see NOTICE). No warranty: patching a camera is at your own risk.
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\open_gate_apply_c2.py" --big6-putback %*
echo.
echo The sessions are in windows\camera_private (newest folders). Zip them and send them back with what the camera did.
echo (A7C II put back Big 6, kit %VERSION%, finished)
pause
