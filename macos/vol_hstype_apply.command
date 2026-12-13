#!/bin/bash
# Sony A7C II (firmware 2.01): Volatile Movie-only HsTypeToIndex (offline-emulated).
# OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
VERSION="1.1"
printf '\033]0;%s\007' "A7C II Volatile Movie-only HsTypeToIndex (offline-emulated) - kit $VERSION"
cd "$(dirname "$0")" || exit 1
"$PWD/run.sh" apply --vol-hstype "$@"
