#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-only. Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>
# Sony A7C II (firmware 2.01): 4K open gate WITH THE DE-SQUEEZE DISPLAY MENU: open_gate_4k plus one more step (dsqmenu_c2_v1): MENU > Display Option > De-Squeeze Display, the item Sony hides on the A7C II, with 3:2, 2:1, 2.25:1, 2.39:1, 2.55:1 and 1.33V / 1.5V / 1.6V / 1.7V (a lens turned 90 degrees), in movie and on stills (one setting for both), on any custom key. If Sony's own hidden De-Squeeze setting is on, the first choice turns it Off through Sony's own code (it is normally Off; that setting is kept). A user reports the menu working on an A7C II (2026-11-29).
# FIELD TEST KIT (the 4K and 5.7K states have recorded on a contributor's A7C II). Writes TEMPORARY settings into the camera's memory. A cold boot (battery out for 10 seconds) returns it to stock.
# Asks whether the camera is set to NTSC (24p) or PAL (25p). Extra options are passed on, e.g.  --ntsc  --pal  --cycle  --dsq-menu  --replug  --dry-run  --selftest  --no-lcd32  --rate100  --no-meta
VERSION="1.1"
printf '\033]0;%s\007' "A7C II open gate 4k dsq menu - kit $VERSION"
echo "==== A7C II open gate 4k dsq menu, kit $VERSION: open_gate_apply_c2.py 81b4ed32a4f5 ===="
echo "A7C II open gate test kit $VERSION (build bd37771995275bc46bb0bc73f8932905) - Copyright (C) 2026 Arcane Lantern, https://github.com/ArcaneLantern"
echo "GPL-3.0-only with additional terms (see NOTICE). No warranty: patching a camera is at your own risk."
cd "$(dirname "$0")" || exit 1
"$PWD/run.sh" apply --dsq-menu "$@"
rc=$?
echo "(A7C II open gate 4k dsq menu, kit $VERSION, finished)"
exit $rc
