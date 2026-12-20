#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-only. Copyright (C) 2026 Maximapple (contributor; see NOTICE)
# Sony A7C II (firmware 2.01): Cine EI / Cine EI Quick / Base ISO (800/3200) / Exposure Index.
# OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.
# 100% volatile RAM-only (cineei2_c2_v1 + ceiiso_c2_v1 + bkclamp3_c2_v1). Cold boot returns to stock.
VERSION="1.1"
printf '\033]0;%s\007' "A7C II Cine EI - kit $VERSION"
echo "==== A7C II Cine EI bundle (cineei2 + ceiiso + bkclamp3), kit $VERSION ===="
echo "A7C II open gate test kit $VERSION (build bd37771995275bc46bb0bc73f8932905) - Copyright (C) 2026 Arcane Lantern, https://github.com/ArcaneLantern"
echo "GPL-3.0-only with additional terms (see NOTICE). No warranty: patching a camera is at your own risk."
cd "$(dirname "$0")" || exit 1
"$PWD/run.sh" apply --cineei-only "$@"
rc=$?
echo "(A7C II Cine EI bundle, kit $VERSION, finished)"
exit $rc
