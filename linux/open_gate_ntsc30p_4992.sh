#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-only. Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>; Copyright (C) 2026 Maximapple (contributor; see NOTICE)
# OFFLINE-EMULATED ONLY — not yet tested on physical hardware. Writes TEMPORARY bytes into RAM.
VERSION="1.1"
printf '\033]0;%s\007' "A7C II NTSC 29.97p open gate (4992x3328) - kit $VERSION"
echo "==== A7C II NTSC 29.97p open gate (4992x3328), kit $VERSION ===="
echo "A7C II open gate test kit $VERSION (build bd37771995275bc46bb0bc73f8932905) - Copyright (C) 2026 Arcane Lantern, https://github.com/ArcaneLantern"
echo "GPL-3.0-only with additional terms (see NOTICE). No warranty: patching a camera is at your own risk."
cd "$(dirname "$0")" || exit 1
"$PWD/run.sh" apply --ntsc30p --size 4992x3328 "$@"
rc=$?
echo "(A7C II NTSC 29.97p open gate (4992x3328), kit $VERSION, finished)"
exit $rc
