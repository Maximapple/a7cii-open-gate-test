#!/bin/bash
# Sony A7C II (firmware 2.01): unlock 16:9 Aspect Marker (val=8 -> 16/16 ratios, RAM-only).
# Variable Shutter (HIGH_RES_SS) is already 100% enabled in stock A7C II 2.01 firmware.
# OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
VERSION="1.1"
printf '\033]0;%s\007' "A7C II Aspect Markers Apply - kit $VERSION"
echo "==== A7C II Aspect Markers Apply (16 ratios, RAM-only), kit $VERSION ===="
echo "OFFLINE-EMULATED ONLY — not yet tested on physical hardware."
cd "$(dirname "$0")" || exit 1
"$PWD/run.sh" apply --aspect-markers-only "$@"
