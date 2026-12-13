@echo off
set "VERSION=1.1"
title A7C II Volatile Movie-only HsTypeToIndex (offline-emulated) - kit %VERSION%
rem Sony A7C II (firmware 2.01): Volatile Movie-only HsTypeToIndex (offline-emulated).
rem OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\open_gate_apply_c2.py" --vol-hstype %*
echo.
pause
