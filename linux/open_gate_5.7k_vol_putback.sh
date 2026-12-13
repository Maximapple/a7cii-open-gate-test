#!/bin/bash
# Sony A7C II (firmware 2.01): Put back 5.7K Open Gate Volatile.
# OFFLINE-EMULATED ONLY - not yet tested on physical hardware.
VERSION="1.1"
printf '\033]0;%s\007' "A7C II Put back 5.7K Open Gate Volatile - kit $VERSION"
cd "$(dirname "$0")" || exit 1
"$PWD/run.sh" putback --real57-vol-putback "$@"
