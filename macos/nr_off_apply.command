#!/bin/bash
# Sony A7C II (firmware 2.01): switch movie temporal 3DNR (nrvoff_c2_v1) and spatial CamNrs (nrsoff_c2_v1) OFF in coprocessor RAM.
# OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.
# Put back with nr_off_putback.command or a 10-second cold boot (battery out).
VERSION="1.0"
printf '\033]0;%s\007' "A7C II noise reduction off (temporal + spatial) - kit $VERSION"
echo "==== A7C II noise reduction off (temporal + spatial), kit $VERSION ===="
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply --nr-off-only "$@"
