#!/bin/bash
# Sony A7C II (firmware 2.01): Put back Anamorphic 1.7x & 1.8x Ratios (anamorphic_17_18x_c2_v1).
# OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.
VERSION="1.0"
printf '\033]0;%s\007' "A7C II Put back Anamorphic 1.7x/1.8x - kit $VERSION"
echo "==== A7C II Put back Anamorphic 1.7x/1.8x (anamorphic_17_18x_c2_v1), kit $VERSION ===="
cd "$(dirname "$0")" || exit 1
"$PWD/run.sh" apply --anamorphic-17-18x-only --putback "$@"
rc=$?
echo "(A7C II Put back Anamorphic 1.7x/1.8x, kit $VERSION, finished)"
exit $rc
