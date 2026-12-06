@echo off
set "VERSION=1.0"
title A7C II Put back Anamorphic 1.7x/1.8x - kit %VERSION%
rem Sony A7C II (firmware 2.01): Put back Anamorphic 1.7x & 1.8x Ratios (anamorphic_17_18x_c2_v1).
rem OFFLINE-EMULATED ONLY - NOT YET RUN ON PHYSICAL HARDWARE.
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\open_gate_apply_c2.py" --anamorphic-17-18x-only --putback %*
echo.
pause
