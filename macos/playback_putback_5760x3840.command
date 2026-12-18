#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-only. Copyright (C) 2026 Maximapple (contributor; see NOTICE)
# Sony A7C II (firmware 2.01): put back PL30 -> PL20 -> K20 (5.7K in-camera playback).
# Ported from @yanispap's ArcaneLantern/fx2-open-gate-test#37.
# OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
VERSION="1.1"
printf '\033]0;%s\007' "A7C II 5.7K playback put back - kit $VERSION"
echo "==== A7C II 5.7K playback put back (PL30 -> PL20 -> K20), kit $VERSION ===="
echo "OFFLINE-EMULATED ONLY - not yet tested on physical hardware."
cd "$(dirname "$0")" || exit 1
"$PWD/run.sh" apply --play57-putback "$@"
rc=$?
echo "(A7C II 5.7K playback put back, kit $VERSION, finished)"
exit $rc
