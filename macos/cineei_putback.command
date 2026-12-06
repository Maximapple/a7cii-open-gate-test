#!/bin/bash
# Sony A7C II (firmware 2.01): put back Cine EI bundle (bkclamp3 -> ceiiso -> cineei2).
# OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.
# Restores bkclamp3, ceiiso, and cineei2 (clamps Log Shooting <= 1 first). Cold boot also restores stock.
VERSION="1.0"
printf '\033]0;%s\007' "A7C II put back Cine EI - kit $VERSION"
echo "==== A7C II put back Cine EI bundle (bkclamp3 -> ceiiso -> cineei2), kit $VERSION ===="
cd "$(dirname "$0")" || exit 1
"$PWD/run.sh" apply --cineei-only --putback "$@"
rc=$?
echo "(A7C II put back Cine EI bundle, kit $VERSION, finished)"
exit $rc
