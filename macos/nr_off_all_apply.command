#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-only. Copyright (C) 2026 Maximapple (contributor; see NOTICE)
# Sony A7C II (firmware 2.01): switch temporal 3DNR (nrvoff_c2_v1), spatial CamNrs + high-ISO limiter LIM28 (nrslim28off_c2_v1) OFF in coprocessor RAM.
# OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.
# Put back with nr_off_all_putback.command or a 10-second cold boot (battery out).
VERSION="1.1"
printf '\033]0;%s\007' "A7C II noise reduction + LIM28 off (full NR off) - kit $VERSION"
echo "==== A7C II noise reduction + LIM28 off (full NR off), kit $VERSION ===="
echo "A7C II open gate test kit $VERSION (build bd37771995275bc46bb0bc73f8932905) - Copyright (C) 2026 Arcane Lantern, https://github.com/ArcaneLantern"
echo "GPL-3.0-only with additional terms (see NOTICE). No warranty: patching a camera is at your own risk."
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply --nr-off-only --nr-off --lim28-off "$@"
