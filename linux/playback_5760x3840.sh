#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-only. Copyright (C) 2026 Maximapple (contributor; see NOTICE)
# Sony A7C II (firmware 2.01): in-camera playback of 10-bit 5760x3840 clips (ogfile57r300m1_c2_v4 + PL19 + PL29).
# Ported from @yanispap's ArcaneLantern/fx2-open-gate-test#37 (FX2 1.01 result is FX2-only).
# OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
# STILL ONLY: do NOT enter MOVIE and do NOT record. Finish with a 10-second battery pull.
VERSION="1.1"
printf '\033]0;%s\007' "A7C II 5.7K playback (STILL only) - kit $VERSION"
echo "==== A7C II 5.7K in-camera playback (ogfile57r300m1_c2_v4 + PL19 + PL29), kit $VERSION ===="
echo "OFFLINE-EMULATED ONLY - not yet tested on physical hardware (ported from @yanispap, fx2-open-gate-test#37)."
cd "$(dirname "$0")" || exit 1
"$PWD/run.sh" apply --play57 "$@"
rc=$?
echo "(A7C II 5.7K playback, kit $VERSION, finished)"
exit $rc
