@echo off
set "VERSION=1.0"
title A7C II HDMI Cinema OSD 3:2 - kit %VERSION%
rem Sony A7C II (firmware 2.01): HDMI Cinema OSD 3:2 (hdmi32_pro_c2_v1).
rem OFFLINE-EMULATED ONLY - NOT YET RUN ON PHYSICAL HARDWARE.
rem 100% volatile RAM-only (zero flash/NVRAM/Backup writes).
rem Put back with hdmi32_pro_putback.cmd or a 10-second cold boot (battery out).
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\open_gate_apply_c2.py" --hdmi32-pro-only %*
echo.
pause
