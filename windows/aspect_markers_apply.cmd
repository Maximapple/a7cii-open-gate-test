@echo off
set "VERSION=1.1"
title A7C II Aspect Markers Apply - kit %VERSION%
rem Sony A7C II (firmware 2.01): unlock 16:9 Aspect Marker (val=8 -> 16/16 ratios, RAM-only).
rem Variable Shutter (HIGH_RES_SS) is already 100%% enabled in stock A7C II 2.01 firmware.
rem OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
cd /d "%~dp0"
echo ==== A7C II Aspect Markers Apply (16 ratios, RAM-only), kit %VERSION% ====
echo OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\open_gate_apply_c2.py" --aspect-markers-only %*
echo.
pause
