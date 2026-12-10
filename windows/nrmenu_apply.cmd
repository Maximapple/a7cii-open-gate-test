@echo off
rem SPDX-License-Identifier: GPL-3.0-only. Copyright (C) 2026 Maximapple (contributor; see NOTICE)
set "VERSION=1.1"
title A7C II Video NR Menu - kit %VERSION%
rem Sony A7C II (firmware 2.01): Video NR Mode native menu + Custom Key + 2560p classifier (nrmenu_c2_v1).
rem OFFLINE-EMULATED ONLY - not yet tested on physical hardware. Volatile RAM only.
cd /d "%~dp0"
echo ==== A7C II Video NR Mode menu (nrmenu_c2_v1), kit %VERSION% ====
echo A7C II open gate test kit %VERSION% (build bd37771995275bc46bb0bc73f8932905) - Copyright (C) 2026 Arcane Lantern, https://github.com/ArcaneLantern
echo GPL-3.0-only with additional terms (see NOTICE). No warranty: patching a camera is at your own risk.
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\open_gate_apply_c2.py" --nrmenu-only %*
echo.
pause
