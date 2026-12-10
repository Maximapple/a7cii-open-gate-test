@echo off
rem SPDX-License-Identifier: GPL-3.0-only. Copyright (C) 2026 Maximapple (contributor; see NOTICE)
set "VERSION=1.1"
title A7C II FX2 AWB Priority - kit %VERSION%
rem Sony A7C II (firmware 2.01): FX2-style AWB Priority tuning (awb_fx2_c2_v1).
rem OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
rem Writes TEMPORARY bytes into coprocessor RAM (1 atomic step: 3 words in cpapp-b.bin).
rem Put back with awb_fx2_putback.cmd or a 10-second cold boot (battery out).
cd /d "%~dp0"
echo ==== A7C II FX2 AWB Priority tuning (awb_fx2_c2_v1), kit %VERSION% ====
echo A7C II open gate test kit %VERSION% (build bd37771995275bc46bb0bc73f8932905) - Copyright (C) 2026 Arcane Lantern, https://github.com/ArcaneLantern
echo GPL-3.0-only with additional terms (see NOTICE). No warranty: patching a camera is at your own risk.
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\open_gate_apply_c2.py" --awb-only %*
echo.
pause
