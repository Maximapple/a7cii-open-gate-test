#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-only. Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>
# Sony A7C II (firmware 2.01): put back the Big 6 step (big6_c2_v1): HOME leaves the movie custom-key lists.
# Set the key back to another function first. A cold boot (battery out for 10 seconds) does the same.
VERSION="1.1"
printf '\033]0;%s\007' "A7C II put back Big 6 - kit $VERSION"
echo "==== A7C II put back Big 6 (big6_c2_v1), kit $VERSION: open_gate_apply_c2.py ef1032512d4f ===="
echo "A7C II open gate test kit $VERSION (build bd37771995275bc46bb0bc73f8932905) - Copyright (C) 2026 Arcane Lantern, https://github.com/ArcaneLantern"
echo "GPL-3.0-only with additional terms (see NOTICE). No warranty: patching a camera is at your own risk."
cd "$(dirname "$0")" || exit 1
"$PWD/run.sh" apply --big6-putback "$@"
rc=$?
echo "(A7C II put back Big 6, kit $VERSION, finished)"
exit $rc
