#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-only. Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>
# Sony A7C II (firmware 2.01): 6.9K open gate: 6912x2880 (2.4:1), the whole 3:2 sensor area squeezed vertically (rows reduced 1.6 times) for 1.6x anamorphic lenses: square pixels, no de-squeeze in post; 300 Mbps on the 100M settings, headers 6912x2880, rear screen 3:2 (the C2 preview cycle only with --cycle). Not yet run on an A7C II (--no-meta: the classic step that recorded on an A7 IV).
# FIELD TEST KIT (the 4K and 5.7K states have recorded on a contributor's A7C II). Writes TEMPORARY settings into the camera's memory. A cold boot (battery out for 10 seconds) returns it to stock.
# Asks whether the camera is set to NTSC (24p) or PAL (25p). Extra options are passed on, e.g.  --ntsc  --pal  --cycle  --dsq-menu  --replug  --dry-run  --selftest  --no-lcd32  --rate100  --no-meta
VERSION="1.1"
printf '\033]0;%s\007' "A7C II open gate 6.9k - kit $VERSION"
echo "==== A7C II open gate 6.9k, kit $VERSION: open_gate_apply_c2.py 7edf89a248d6 ===="
echo "A7C II open gate test kit $VERSION (build bd37771995275bc46bb0bc73f8932905) - Copyright (C) 2026 Arcane Lantern, https://github.com/ArcaneLantern"
echo "GPL-3.0-only with additional terms (see NOTICE). No warranty: patching a camera is at your own risk."
cd "$(dirname "$0")" || exit 1
"$PWD/run.sh" apply --size 6912x2880 "$@"
rc=$?
echo "(A7C II open gate 6.9k, kit $VERSION, finished)"
exit $rc
