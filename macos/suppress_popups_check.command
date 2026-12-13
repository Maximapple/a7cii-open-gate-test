#!/bin/bash
# Sony A7C II (firmware 2.01): Read-only check for suppress_popups (hs10bit_a7cii_v1 + ntscpal_a7cii_v1, level 36).
# OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
VERSION="1.1"
printf '\033]0;%s\007' "A7C II Suppress Popups Check - kit $VERSION"
echo "==== A7C II Suppress Popups Check (hs10bit_a7cii_v1 + ntscpal_a7cii_v1), kit $VERSION ===="
echo "OFFLINE-EMULATED ONLY — not yet tested on physical hardware."
cd "$(dirname "$0")" || exit 1
exec "$PWD/run.sh" apply --suppress-popups-check "$@"
