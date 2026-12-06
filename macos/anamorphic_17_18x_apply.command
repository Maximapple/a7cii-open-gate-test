#!/bin/bash
# Sony A7C II (firmware 2.01): Anamorphic 1.7x & 1.8x De-Squeeze Ratios (anamorphic_17_18x_c2_v1).
# OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.
# 100% volatile RAM-only (zero flash/NVRAM/Backup writes).
# Put back with anamorphic_17_18x_putback.command or a 10-second cold boot (battery out).
VERSION="1.0"
printf '\033]0;%s\007' "A7C II Anamorphic 1.7x/1.8x Ratios - kit $VERSION"
echo "==== A7C II Anamorphic 1.7x/1.8x Ratios (anamorphic_17_18x_c2_v1), kit $VERSION ===="
cd "$(dirname "$0")" || exit 1
"$PWD/run.sh" apply --anamorphic-17-18x-only "$@"
rc=$?
echo "(A7C II Anamorphic 1.7x/1.8x Ratios, kit $VERSION, finished)"
exit $rc
