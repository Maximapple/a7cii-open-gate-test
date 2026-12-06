#!/bin/bash
# Sony A7C II (firmware 2.01): put back spatial CamNrs + high-ISO limiter LIM28 (nrslim28off_c2_v1) and temporal 3DNR (nrvoff_c2_v1) to stock 0x00 bytes.
# A 10-second cold boot (battery out) also restores stock.
VERSION="1.0"
printf '\033]0;%s\007' "A7C II put back noise reduction + LIM28 - kit $VERSION"
echo "==== A7C II put back noise reduction + LIM28, kit $VERSION ===="
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply --nr-putback --nr-off --lim28-off "$@"
