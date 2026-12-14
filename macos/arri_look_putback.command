#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-only. Copyright (C) 2026 Arcane Lantern, https://github.com/ArcaneLantern
# Sony A7C II (firmware 2.01): put back ARRI LogC4 + AWG4 to stock S-Log3 + S-Gamut3.Cine.
VERSION="1.1"
printf '\033]0;%s\007' "A7C II ARRI LogC4 + AWG4 put back - kit $VERSION"
echo "==== A7C II ARRI LogC4 + AWG4 put back, kit $VERSION ===="
echo "A7C II open gate test kit $VERSION (build bd37771995275bc46bb0bc73f8932905) - Copyright (C) 2026 Arcane Lantern, https://github.com/ArcaneLantern"
echo "GPL-3.0-only with additional terms (see NOTICE). No warranty: patching a camera is at your own risk."
cd "$(dirname "$0")" || exit 1
"$PWD/run.sh" apply --arri-look-putback "$@"
rc=$?
echo "(A7C II ARRI LogC4 + AWG4 put back, kit $VERSION, finished)"
exit $rc
