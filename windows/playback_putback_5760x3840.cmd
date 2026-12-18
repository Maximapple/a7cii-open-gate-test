@echo off
rem SPDX-License-Identifier: GPL-3.0-only. Copyright (C) 2026 Maximapple (contributor; see NOTICE)
set "VERSION=1.1"
title A7C II 5.7K playback put back - kit %VERSION%
rem Sony A7C II (firmware 2.01): put back PL30 -> PL20 -> K20 (5.7K in-camera playback).
rem Ported from @yanispap's ArcaneLantern/fx2-open-gate-test#37.
rem OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
cd /d "%~dp0"
echo ==== A7C II 5.7K playback put back (PL30 -> PL20 -> K20), kit %VERSION% ====
echo OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\open_gate_apply_c2.py" --play57-putback %*
echo.
pause
