#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-only. Copyright (C) 2026 Maximapple (contributor; see NOTICE)
# Sony A7C II (firmware 2.01): put back spatial CamNrs + high-ISO limiter LIM28 (nrslim28off_c2_v1) and temporal 3DNR (nrvoff_c2_v1) to stock 0x00 bytes.
# A 10-second cold boot (battery out) also restores stock.
VERSION="1.1"
printf '\033]0;%s\007' "A7C II put back noise reduction + LIM28 - kit $VERSION"
echo "==== A7C II put back noise reduction + LIM28, kit $VERSION ===="
echo "A7C II open gate test kit $VERSION (build bd37771995275bc46bb0bc73f8932905) - Copyright (C) 2026 Arcane Lantern, https://github.com/ArcaneLantern"
echo "GPL-3.0-only with additional terms (see NOTICE). No warranty: patching a camera is at your own risk."
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply --nr-putback --nr-off --lim28-off "$@"
