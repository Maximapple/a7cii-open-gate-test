#!/bin/bash
# Sony A7C II (firmware 2.01): put back Shutter Angle 3 (shutterangle3_c2_v1).
# Restores the 14 hook words first, then zeroes the RX cave.
VERSION="1.0"
printf '\033]0;%s\007' "A7C II put back Shutter Angle 3 - kit $VERSION"
echo "==== A7C II put back Shutter Angle 3 (shutterangle3_c2_v1), kit $VERSION ===="
cd "$(dirname "$0")" || exit 1
"$PWD/run.sh" apply --shutterangle3-only --putback "$@"
rc=$?
echo "(A7C II put back Shutter Angle 3, kit $VERSION, finished)"
exit $rc
