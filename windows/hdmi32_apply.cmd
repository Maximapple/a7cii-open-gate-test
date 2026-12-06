@echo off
set "VERSION=1.0"
title A7C II Clean 3:2 HDMI - kit %VERSION%
rem Sony A7C II (firmware 2.01): Clean 3:2 HDMI monitoring & uncropped anamorphic HDMI de-squeeze (hdmi32_c2_v1).
rem OFFLINE-EMULATED ONLY - NOT YET RUN ON PHYSICAL HARDWARE.
rem 100% volatile RAM-only (zero flash/NVRAM/Backup writes).
rem Put back with hdmi32_putback.cmd or a 10-second cold boot (battery out).
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\open_gate_apply_c2.py" --hdmi32-only %*
echo.
pause
