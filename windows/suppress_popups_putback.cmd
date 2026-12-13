@echo off
set "VERSION=1.1"
title A7C II Suppress Popups Put Back - kit %VERSION%
rem Sony A7C II (firmware 2.01): Put back suppress_popups (hs10bit_a7cii_v1 + ntscpal_a7cii_v1, level 38).
rem OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
cd /d "%~dp0"
echo ==== A7C II Suppress Popups Put Back, kit %VERSION% ====
echo OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\open_gate_apply_c2.py" --suppress-popups-putback %*
echo.
pause
