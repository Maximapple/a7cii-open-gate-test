#!/bin/bash
# Sony A7C II (firmware 2.01): Put back Clean 3:2 HDMI (hdmi32_c2_v1).
# OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.
VERSION="1.0"
printf '\033]0;%s\007' "A7C II Put back Clean 3:2 HDMI - kit $VERSION"
echo "==== A7C II Put back Clean 3:2 HDMI (hdmi32_c2_v1), kit $VERSION ===="
cd "$(dirname "$0")" || exit 1
"$PWD/run.sh" apply --hdmi32-only --putback "$@"
rc=$?
echo "(A7C II Put back Clean 3:2 HDMI, kit $VERSION, finished)"
exit $rc
