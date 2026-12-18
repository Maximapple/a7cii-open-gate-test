@echo off
rem SPDX-License-Identifier: GPL-3.0-only. Copyright (C) 2026 Maximapple (contributor; see NOTICE)
set "VERSION=1.1"
title A7C II 5.7K playback (STILL only) - kit %VERSION%
rem Sony A7C II (firmware 2.01): in-camera playback of 10-bit 5760x3840 clips (ogfile57r300m1_c2_v4 + PL19 + PL29).
rem Ported from @yanispap's ArcaneLantern/fx2-open-gate-test#37 (FX2 1.01 result is FX2-only).
rem OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
rem STILL ONLY: do NOT enter MOVIE and do NOT record. Finish with a 10-second battery pull.
cd /d "%~dp0"
echo ==== A7C II 5.7K in-camera playback (ogfile57r300m1_c2_v4 + PL19 + PL29), kit %VERSION% ====
echo OFFLINE-EMULATED ONLY - not yet tested on physical hardware (ported from @yanispap, fx2-open-gate-test#37).
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\open_gate_apply_c2.py" --play57 %*
echo.
pause
