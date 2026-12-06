#!/bin/bash
# Sony A7C II (firmware 2.01): De-Squeeze AF & Tracking Box Fix + HDMI r0==2 rect gate (desqueeze_af_c2_v1).
# OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.
# 100% volatile RAM-only (zero flash/NVRAM/Backup writes).
# Put back with desqueeze_af_putback.command or a 10-second cold boot (battery out).
VERSION="1.0"
printf '\033]0;%s\007' "A7C II De-Squeeze AF Fix - kit $VERSION"
echo "==== A7C II De-Squeeze AF Fix (desqueeze_af_c2_v1), kit $VERSION ===="
cd "$(dirname "$0")" || exit 1
"$PWD/run.sh" apply --desqueeze-af-only "$@"
rc=$?
echo "(A7C II De-Squeeze AF Fix, kit $VERSION, finished)"
exit $rc
