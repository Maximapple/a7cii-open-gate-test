#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-only. Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>
# Sony A7C II (firmware 2.01): Sony's HOME function on the movie custom keys, so a key opens the Big 6 Home Screen (big6_c2_v1).
# Then MENU > Setup > Custom Key (movie), a key other than C2 > HOME. Built and emulated (30/30 on the A7C II's own firmware); NOT RUN ON AN A7C II yet.
# Writes TEMPORARY bytes into the camera's main-processor memory (one step). A cold boot (battery out for 10 seconds) returns it to stock.
VERSION="1.1"
printf '\033]0;%s\007' "A7C II Big 6 Home Screen - kit $VERSION"
echo "==== A7C II Big 6 Home Screen (big6_c2_v1), kit $VERSION: open_gate_apply_c2.py 7edf89a248d6 ===="
echo "A7C II open gate test kit $VERSION (build bd37771995275bc46bb0bc73f8932905) - Copyright (C) 2026 Arcane Lantern, https://github.com/ArcaneLantern"
echo "GPL-3.0-only with additional terms (see NOTICE). No warranty: patching a camera is at your own risk."
cd "$(dirname "$0")" || exit 1
"$PWD/run.sh" apply --big6-only "$@"
rc=$?
echo "(A7C II Big 6 Home Screen, kit $VERSION, finished)"
exit $rc
