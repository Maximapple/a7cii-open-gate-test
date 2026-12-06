@echo off
rem SPDX-License-Identifier: GPL-3.0-only. Copyright (C) 2026 Maximapple (contributor; see NOTICE)
set "VERSION=1.1"
title A7C II Camera ID / Reel# / Camera Position (v2) - kit %VERSION%
rem Sony A7C II (firmware 2.01): Camera ID, Reel Number, Camera Position, and Cam ID + Reel# (v2).
rem OFFLINE-EMULATED ONLY - NOT YET RUN ON PHYSICAL A7C II HARDWARE.
rem Writes TEMPORARY bytes into appFw.so RAM (camid_bkclamp_c2_v1 + camid_c2_v1).
rem Put back with camid_putback.cmd (set File Name Format to Standard first) or a 10-second cold boot.
cd /d "%~dp0"
echo ==== A7C II Camera ID / Reel# / Camera Position, kit %VERSION% ====
echo A7C II open gate test kit %VERSION% (build bd37771995275bc46bb0bc73f8932905) - Copyright (C) 2026 Arcane Lantern, https://github.com/ArcaneLantern
echo GPL-3.0-only with additional terms (see NOTICE). No warranty: patching a camera is at your own risk.
if not exist ".venv\Scripts\python.exe" (
  echo Python environment missing: run setup.cmd first.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -I -B "tools\camera_tests\CT6_memory_read_check\open_gate_apply_c2.py" --camid-only %*
echo.
pause
