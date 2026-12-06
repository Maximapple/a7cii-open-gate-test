@echo off
set "VERSION=1.0"
title A7C II noise reduction off (temporal + spatial) - kit %VERSION%
rem Sony A7C II (firmware 2.01): switch movie temporal 3DNR (nrvoff_c2_v1) and spatial CamNrs (nrsoff_c2_v1) OFF in coprocessor RAM.
rem OFFLINE-EMULATED ONLY - NOT YET RUN ON PHYSICAL HARDWARE.
rem Put back with nr_off_putback.cmd or a 10-second cold boot (battery out).
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\open_gate_apply_c2.py" --nr-off-only %*
echo.
pause
