#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-only. Copyright (C) 2026 Maximapple (contributor; see NOTICE)
# Sony A7C II (firmware 2.01): put back Camera ID, Reel Number, Camera Position, and Cam ID + Reel# (v2).
# Set File Name Format back to Standard first. Puts back camid_c2_v1 (level 20) FIRST, then camid_bkclamp_c2_v1 (level 38).
VERSION="1.1"
printf '\033]0;%s\007' "A7C II put back Camera ID / Reel# - kit $VERSION"
echo "==== A7C II put back Camera ID / Reel# / Camera Position, kit $VERSION ===="
echo "A7C II open gate test kit $VERSION (build bd37771995275bc46bb0bc73f8932905) - Copyright (C) 2026 Arcane Lantern, https://github.com/ArcaneLantern"
echo "GPL-3.0-only with additional terms (see NOTICE). No warranty: patching a camera is at your own risk."
cd "$(dirname "$0")" || exit 1
"$PWD/run.sh" apply --camid-only --putback "$@"
rc=$?
echo "(A7C II put back Camera ID / Reel#, kit $VERSION, finished)"
exit $rc
