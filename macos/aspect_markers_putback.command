#!/bin/bash
# Sony A7C II (firmware 2.01): put Aspect Markers and Backup_write clamp back to stock (RAM-only).
# OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
VERSION="1.1"
printf '\033]0;%s\007' "A7C II Aspect Markers Put Back - kit $VERSION"
echo "==== A7C II Aspect Markers Put Back (RAM-only), kit $VERSION ===="
echo "OFFLINE-EMULATED ONLY — not yet tested on physical hardware."
cd "$(dirname "$0")" || exit 1
"$PWD/run.sh" apply --aspect-markers-putback "$@"
