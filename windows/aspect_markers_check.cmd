@echo off
set "VERSION=1.1"
title A7C II Aspect Markers Check (read-only) - kit %VERSION%
rem Sony A7C II (firmware 2.01): read-only check for Backup_write clamp (aspect_bkclamp_c2_v1) and 16:9 Aspect Marker (aspect16_c2_v1).
rem Variable Shutter (HIGH_RES_SS) is already 100%% enabled in stock A7C II 2.01 firmware.
rem OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
cd /d "%~dp0"
echo ==== A7C II Aspect Markers Check (read-only, zero writes), kit %VERSION% ====
echo OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\open_gate_apply_c2.py" --aspect-markers-check %*
echo.
pause
