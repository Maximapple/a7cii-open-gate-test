#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-only. Copyright (C) 2026 Maximapple (contributor; see NOTICE)
# Sony A7C II (firmware 2.01): apply higher bitrates (200/300 Mbps for 40 4K Long-GOP profiles, hbr_c2_v1; offline-emulated only, NOT yet run on physical A7C II hardware).
# Works standalone or with 3840x2560 open gate; refuses cleanly if 5.7K/6.9K/beyond-5.7K is applied. Use a fast SD card (V60/V90).
# WRITES TEMPORARY bytes into camera memory only (not firmware, not settings). Put back with hbr_putback.command or a 10-second cold boot.
VERSION="1.1"
printf '\033]0;%s\007' "A7C II higher bitrates 200/300 Mbps - kit $VERSION"
echo "==== A7C II higher bitrates 200/300 Mbps (hbr_c2_v1), kit $VERSION ===="
echo "A7C II open gate test kit $VERSION (build bd37771995275bc46bb0bc73f8932905) - Copyright (C) 2026 Arcane Lantern, https://github.com/ArcaneLantern"
echo "GPL-3.0-only with additional terms (see NOTICE). No warranty: patching a camera is at your own risk."
cd "$(dirname "$0")" || exit 1
"$PWD/run.sh" apply --hbr-only "$@"
rc=$?
echo "(A7C II higher bitrates apply, kit $VERSION, finished)"
exit $rc
