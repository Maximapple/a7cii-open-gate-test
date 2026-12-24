# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>
# Copyright (C) 2026 Maximapple (contributor; see NOTICE)
# Copyright (C) 2026 gsaintmartin (contributor; see NOTICE)
"""Apply an open-gate state to a Sony A7C II (ILCE-7CM2, firmware 2.01) for this power-on. (A7C II port of open_gate_apply.py, 2026-11-24)

A FIELD TEST KIT. Every step is the A7 IV's proven step (open_gate_apply.py), rebuilt for the A7C II's firmware: the same tables
found at the A7C II's addresses, checked byte for byte, and each library run against a model A7C II (helper_c2/emu_c2_write.py).
On A7C II cameras so far (2026-11-30): a contributor's camera recorded the 4K and the 5.7K state through the Linux launchers (field runs
7 and 12, 2026-11-25); a user reports that the De-Squeeze Display menu (--dsq-menu, kit 0.8) works (2026-11-29); a tester's camera that
shows Ver. 2.01 but runs another software build refused step 4 (nothing written; --collect reads such a camera).

Temporary. Everything goes into the camera's memory only; nothing is written to flash. A cold boot (battery out for 10 seconds)
removes it and the camera is stock again.

This script sends nothing to the camera itself. It runs pinned steps of c2_level_run.py (the A7 IV runner with the A7C II
libraries) in order and checks each result before going on. Since 2026-11-29 every step of an apply goes in ONE USB session
(one_session.py, as the A7 IV kit): one connection, no unplugging between steps; the session stops at the first step that is not
done. --replug gives the earlier way (one USB session per step, with an unplug and replug in between); --putback always goes that way.

  (default)   a 3840x2560 file in XAVC HS 4K or XAVC S 4K at 24p (PAL: XAVC S 4K at 25p), with the rear screen at 3:2 and the
              focus frames kept (the C2 preview cycle only with --cycle):
                step 1  level 13, dmmwb4688_c2_v1        the raw write buffer made taller
                step 2  level 5,  ogsq_c2_v1             the full-height picture, every sensor row (PAL: ogsq880_c2_v1)
                step 3  level 16, outsz2560_c2_v1        the output size 3840x2560
                step 4  level 19, ogfile2560_hs_s_c2_v1  the encoder side for both formats
                step 5  level 16, lcdfill_c2_v2          the rear screen at 3:2 with the focus frames
                step 6  level 19, lcdcycle_c2_v1         with --cycle only: the C2 key steps the preview 3:2 -> 2:1 (1.33x) ->
                                                         2.4:1 (1.6x) -> 3:2 in movie mode
  --real57    a real 5760x3840 file in XAVC HS 4K at 24p (PAL: XAVC S 4K at 25p), 300 Mbps on the 100M record settings:
                step 2  level 5,  og57n_c2_v1            5760x3840 out of the first scaler (PAL: og57n880_c2_v1)
                step 3  level 16, og57cp_c2_v3           four scaler units, the output buffer and its id, the output size
                step 4  level 19, ogfile57r300_c2_v1     the encoder side at 300 Mbps (--rate100: ogfile57_c2_v1, the menu's rate)
  --cycle adds step 6 (an option since 2026-11-29: the owner reports the C2 cycle does not work on the A7C II, so by default C2 keeps
  its own function); --no-cycle leaves it out (the default; with --putback it skips putting step 6 back); --no-lcd32 leaves steps 5 and
  6 out. --putback puts step 6 back too, unless --no-cycle (a camera without it reports nothing to do for it).
  --big6 (2026-12-06, kit 1.1): THE BIG 6 HOME SCREEN, the A7 IV kit's big6_v1 ported to the A7C II as big6_c2_v1, one more step at the
              very end (level 37, after --dsq-menu if any): Sony's HOME function on the movie custom keys (three key-type bytes of the
              custom-key table in main-processor memory). Then MENU > Setup > Custom Key (movie), a key other than C2 > HOME: in movie that
              key opens Sony's Big 6 Home Screen (frame rate, shutter, ISO, white balance, iris, picture look). Independent of every other
              step. --big6-only applies it alone (on its own or on top of an open-gate state), --big6-putback puts it back. Built and
              emulated (30/30 on the A7C II's own firmware); NOT RUN ON AN A7C II yet. The same three bytes work on an A7 IV.
  --dsq-menu (2026-11-29, kit 0.8): THE DE-SQUEEZE DISPLAY MENU, the A7 IV kit's (dsqmenu_v7) ported to the A7C II as dsqmenu_c2_v1, one
              more step at the end (level 37, after step 5 and the cycle if any): MENU > Display Option > De-Squeeze Display offers 3:2,
              2:1, 2.25:1, 2.39:1, 2.55:1 and, for an anamorphic lens turned 90 degrees, 1.33V / 1.5V / 1.6V / 1.7V, in movie AND on
              stills (one setting for both previews), and it can go on a custom key (movie or stills; any key, so also instead of the C2
              cycle). Sony hides its own De-Squeeze Display on the A7C II; the step shows the item with these nine choices. Main-processor
              memory (appFw.so's menu tables, through /proc/self/mem) plus a small code block that sets the preview lines step 5 sets up,
              so it needs step 5 (not with --no-lcd32). With --putback, --dsq-menu puts the menu back first (level 38): choose 3:2 in the
              menu before that, as step 5's put back needs the 3:2 lines. Built and emulated on the A7C II's own code (Sony's menu code in
              Unicorn); WORKS ON AN A7C II: a user reports it working (2026-11-29, kit 0.8).
              One camera setting can change: if Sony's own (hidden) De-Squeeze Display setting is on, the first choice turns it Off
              through Sony's own code, as its menu would (normally it is Off already). That setting is kept after a cold boot.

NTSC or PAL: the script asks (or take --ntsc / --pal). On the A7C II one pair of image records serves both 24p (mode 0x8c0) and 25p
(mode 0x880); only step 2 differs.

    --replug     the old way: each step in its own USB session, with an unplug and replug of the cable in between
    --big6 / --big6-only / --big6-putback   the Big 6 Home Screen on a movie custom key (see above)
    --dry-run    show what each step would send, on a simulated camera. Nothing is sent, no USB access.
    --selftest   run each step's own self-test on a simulated camera. Nothing is sent.
                 Both also run the whole plan as ONE session on the simulated camera (not with --replug or --putback).

Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>. GPL-3.0-only with additional terms (NOTICE).
"""
import argparse
import hashlib
import json
import re
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
MAP = HERE.parents[1]
RUNNER = HERE / "c2_level_run.py"
REMOVE_LIBRARY = None                    # --remove-library: passed on to every step's run
LISTER = MAP / "camera_tests" / "CT1_usb_first_contact" / "ct1_stage2_service.py"
PRIVATE = MAP.parent / "camera_private"
sys.path.insert(0, str(HERE))
import c2_level_run as P  # noqa: E402

FIRMWARE = P.FIRMWARE
MODEL_NAME = "A7C II"
KEY = "C2"


def step(level, design, what):
    facts = {5: "level56", 6: "level56", 13: "level1314", 14: "level1314", 16: "level1617", 17: "level1617", 19: "level1920", 20: "level1920",
             36: "level3638", 37: "level3638", 38: "level3638"}[level]
    return (level, design, P.PINS[(level, design)], facts, what)


DMM = step(13, "dmmwb4688_c2_v1", "the raw write buffer made taller")
PIC = step(5, "ogsq_c2_v1", "the full-height picture, every sensor row")
PIC_57N = step(5, "og57n_c2_v1", "the full-height picture, 5760x3840 out of the first scaler")
OUT_2560 = step(16, "outsz2560_c2_v1", "the output size 3840x2560")
OUT_57 = step(16, "og57cp_c2_v3", "four scaler units, a buffer for the output picture (30.8 MB units) and its id in the size table, the output size 5760x3840")
ENC_HS_S = step(19, "ogfile2560_hs_s_c2_v1", "the encoder side for XAVC HS 4K and XAVC S 4K")
ENC_57_300 = step(19, "ogfile57r300_c2_v1", "the encoder side for 5760x3840 with the 100M record settings at 300 Mbps")
ENC_57 = step(19, "ogfile57_c2_v1", "the encoder side for 5760x3840 at the menu's own bit rate")
# 2026-11-25, the A7 IV's metadata fix (F987, F989): the MP4 headers (tkhd, stsd and Sony's PROF box) state the real size. Default; --no-meta
# gives the steps above. The 5.7K one is the A7 IV's 5.7K step 4 (ogfile57r300m1_v4): also I and P pictures only (no duplicate frames, F981/F986)
# and the HEVC edit list at 0 (first picture shown). Sony's XML in the file still says 3840x2160, 16:9, as on the A7 IV.
ENC_HS_S_META = step(19, "ogfile2560_hs_s_c2_v2", "the encoder side for XAVC HS 4K and XAVC S 4K, the MP4 headers saying 3840x2560")
ENC_57_META = step(19, "ogfile57r300m1_c2_v4", "the encoder side for 5760x3840 at 300 Mbps on the 100M settings, I and P pictures only, the MP4 headers saying 5760x3840")
LCD_32 = step(16, "lcdfill_c2_v2", "the rear screen at 3:2 with the focus frames")
CYCLE = step(19, "lcdcycle_c2_v1", "the C2 key steps the rear-screen preview 3:2 -> 2:1 -> 2.4:1 -> 3:2 in movie mode") if (19, "lcdcycle_c2_v1") in P.PINS else None
# 2026-11-29 (kit 0.8; the owner: "port the new desqueeze menu options to the A7cii repo"): the A7 IV's De-Squeeze Display menu (dsqmenu_v7)
# as dsqmenu_c2_v1 (modding/A7C2_PORT_DSQMENU.md, F1261). Level 37 applies it, 38 puts it back (putback_steps). It drives the preview lines
# step 5 (lcdfill_c2_v2) sets up, so it goes last and needs step 5; with --cycle the cycle's words are the menu's own (asserted at build).
DSQ_MENU = (step(37, "dsqmenu_c2_v1", "the De-Squeeze Display menu item: 3:2, 2:1, 2.25:1, 2.39:1, 2.55:1, 1.33V, 1.5V, 1.6V, 1.7V in movie "
                 "and on stills, and a custom key (dsqmenu_c2_v1)") if (37, "dsqmenu_c2_v1") in P.PINS else None)
# 2026-12-06 (kit 1.1; the owner: "Port the Big 6 menu to the A7siii, A7rv, A7cii and A7cr repo's from the A7iv"): the A7 IV's big6_v1 (which
# works on an A7 IV, confirmed in full) as big6_c2_v1 (build/build_big6_bodies.py; modding/BIG6_BODIES.md): Sony's HOME custom-key function on the
# A7C II's movie custom keys, three key-type bytes of column 9 (0x3ea2b7c, 0x3ea2b7d, 0x3ea2b81). Level 37 applies it, 38 puts it back. Independent
# of every other step; sent last. Built and emulated (30/30 on the A7C II's own appFw.so); NOT RUN ON AN A7C II. The A7C II's Home opener is a
# recompile of the A7 IV's with the same constants: that the press reaches it is inferred.
BIG6 = (step(37, "big6_c2_v1", "Sony's HOME function on the movie custom keys: a key set to HOME opens the Big 6 Home Screen (big6_c2_v1)")
        if (37, "big6_c2_v1") in P.PINS else None)
BIG6_PB = (step(38, "big6_c2_v1", "put back Sony's custom-key table: HOME leaves the movie custom-key lists (big6_c2_v1)")
           if (38, "big6_c2_v1") in P.PINS else None)
BIG6_NOTES = ["MENU > Setup > Custom Key (movie): set a key other than C2 to HOME (C2 is the preview cycle's key with --cycle).",
              "In movie, that key opens Sony's Big 6 Home Screen: frame rate, shutter, ISO, white balance, iris and the picture look.",
              "The same key, or the dial on stills, leaves it. Sony shows a caution where it is not allowed (stills, Direct Rec).",
              "Three bytes of the camera's custom-key table in main-processor memory; independent of every other step.",
              "Ran on an A7C II: works (as on an A7 IV). The frame-rate tile may show no guide text (two guide texts are missing in",
              "this firmware).",
              "A key set to HOME keeps that setting after a cold boot and still opens the Big 6 screen; set it to another function to stop it."]
MENU_LINES = ["     MENU > Display Option > De-Squeeze Display (movie or stills; the item Sony hides on the A7C II): 3:2, 2:1, 2.25:1, 2.39:1,",
              "     2.55:1 (1.7x), and 1.33V / 1.5V / 1.6V / 1.7V for an anamorphic lens turned 90 degrees (bars left and right). One setting",
              "     for both: a choice sets the movie and the stills preview. To put it on a key: MENU > Setup > Custom Key (movie or stills),",
              "     any key, page Display Option. A custom key stays assigned after a cold boot but then does nothing."]
PAL = {"ogsq_c2_v1": step(5, "ogsq880_c2_v1", "the full-height picture, every sensor row, in drive mode 0x880 (camera set to PAL, 25p)"),
       "og57n_c2_v1": step(5, "og57n880_c2_v1", "the full-height picture, 5760x3840 out of the first scaler, in drive mode 0x880 (camera set to PAL, 25p)")}
RATE = {"NTSC": "24p", "PAL": "25p"}
BOTH = "XAVC HS 4K or XAVC S 4K"
SCREEN = [LCD_32] + ([CYCLE] if CYCLE else [])
STATES = {
    "default": {"steps": [DMM, PIC, OUT_2560, ENC_HS_S_META] + SCREEN, "formats": BOTH, "size": "3840x2560",
                "title": "Open gate for the Sony A7C II: a 3840x2560 recording of the whole 3:2 sensor area (field test kit)",
                "notes": ["The rear screen shows the whole picture at 3:2 while shooting; every 16:9 picture on the rear screen fills it too. The file is",
                          "3840x2560 and plays back in the camera at 3:2. Its MP4 headers say 3840x2560 (editors show 3:2 without a remux).",
                          "Sony's own XML block in the file still says 3840x2160, 16:9 (as on the A7 IV). --no-meta: headers say 3840x2160."]},
    "real57": {"steps": [DMM, PIC_57N, OUT_57, ENC_57_META] + SCREEN, "formats": "XAVC HS 4K", "size": "5760x3840",
               "title": "Open gate for the Sony A7C II: a real 5760x3840 recording of the whole 3:2 sensor area (field test kit)",
               "notes": ["The file is 5760x3840 with real detail (on the A7 IV: F906). Its MP4 headers say 5760x3840 (Sony's XML block still 3840x2160).",
                         "I and P pictures only (no duplicate frames) and the first picture shown, as the A7 IV's 5.7K step. It does not play in the camera.",
                         "--no-meta gives the earlier step (headers 3840x2160, B pictures).",
                         "The record settings marked 100M record at about 300 Mbps (peaks to 340). The menu and the remaining time still say 100M:",
                         "the card fills three times as fast as shown. Use a fast card (about 40 MB a second: SD V60 / V90).",
                         "--rate100 gives the encoder step with the menu's own bit rate.",
                         "IF THE CAMERA RESTARTS OR FREEZES: say so, with the camera_private folders."]},
}
# 2026-12-01 (the owner: "port the additional open gate modes and framerates from the FX2 repo ... add them all as options"): open gate BEYOND 5.7K on a
# camera set to PAL (XAVC S 4K 25p, drive mode 0x880): five sizes up to 6528x4288, the FX2 kit's pull request 18 (a contributor's; each size ran on a PAL FX2
# 1.01, 2026-11-28) ported to the A7C II 2.01 by build/build_og_beyond57k.py (modding/OGBEYOND57K_PORT.md). They take the place of the 5.7K state's steps 2-4.
# NOT RUN on an A7C II. 6144x4096 and up record 4:2:0 8-bit at 100M (4:2:2 does not fit above ~25 MP).
BEYOND_SIZES = ('5760x4224', '6144x3968', '6144x4096', '6528x4224', '6528x4288')
PIXEL_ASPECT = {'5760x4224': '1.100', '6144x3968': '0.969', '6144x4096': '1.000', '6528x4224': '0.971', '6528x4288': '0.985'}
REC_422 = {'5760x4224': True, '6144x3968': True, '6144x4096': True, '6528x4224': False, '6528x4288': False}
BEYOND = {}
BEYOND['5760x4224'] = (
    step(5, 'og5760x4224n880_c2_v1', "the full-height picture, 5760x4224 out of the first scaler, in drive mode 0x880 (camera set to PAL, 25p; pixel aspect 1.100)"),
    step(16, 'og5760x4224cp_c2_v1', "four scaler units, an output buffer for the larger picture and the output size 5760x4224"),
    step(19, 'ogfile5760x4224_c2_v1', "the encoder side for 5760x4224 at 300 Mbps, I and P pictures only, and the MP4 headers saying 5760x4224"))
BEYOND['6144x3968'] = (
    step(5, 'og6144x3968n880_c2_v1', "the full-height picture, 6144x3968 out of the first scaler, in drive mode 0x880 (camera set to PAL, 25p; pixel aspect 0.969)"),
    step(16, 'og6144x3968cp_c2_v1', "four scaler units, an output buffer for the larger picture and the output size 6144x3968"),
    step(19, 'ogfile6144x3968_c2_v1', "the encoder side for 6144x3968 at 300 Mbps, I and P pictures only, and the MP4 headers saying 6144x3968"))
BEYOND['6144x4096'] = (
    step(5, 'og6144x4096n880_c2_v1', "the full-height picture, 6144x4096 out of the first scaler, in drive mode 0x880 (camera set to PAL, 25p; pixel aspect 1.000)"),
    step(16, 'og6144x4096cp_c2_v1', "four scaler units, an output buffer for the larger picture and the output size 6144x4096"),
    step(19, 'ogfile6144x4096_c2_v1', "the encoder side for 6144x4096 at 300 Mbps, I and P pictures only, and the MP4 headers saying 6144x4096"))
BEYOND['6528x4224'] = (
    step(5, 'og6528x4224n880_c2_v1', "the full-height picture, 6528x4224 out of the first scaler, in drive mode 0x880 (camera set to PAL, 25p; pixel aspect 0.971)"),
    step(16, 'og6528x4224cp_c2_v1', "four scaler units, an output buffer for the larger picture and the output size 6528x4224"),
    step(19, 'ogfile6528x4224_c2_v1', "the encoder side for 6528x4224 at 300 Mbps, I and P pictures only, and the MP4 headers saying 6528x4224"))
BEYOND['6528x4288'] = (
    step(5, 'og6528x4288n880_c2_v1', "the full-height picture, 6528x4288 out of the first scaler, in drive mode 0x880 (camera set to PAL, 25p; pixel aspect 0.985)"),
    step(16, 'og6528x4288cp_c2_v1', "four scaler units, an output buffer for the larger picture and the output size 6528x4288"),
    step(19, 'ogfile6528x4288_c2_v1', "the encoder side for 6528x4288 at 300 Mbps, I and P pictures only, and the MP4 headers saying 6528x4288"))
for _size, (_pic, _out, _enc) in BEYOND.items():     # the beyond-5.7K states (PAL only: "pal_size"; the sensor step is already the mode-0x880 design)
    PAL[_pic[1]] = _pic
    STATES["beyond-" + _size] = {
        "steps": [DMM, _pic, _out, _enc] + SCREEN, "formats": "XAVC S 4K", "size": _size, "pal_size": True,
        "title": "Open gate for the Sony A7C II: a %s recording of the whole 3:2 sensor area, beyond 5.7K (PAL only; field test kit)" % _size,
        "notes": ["Open gate beyond 5.7K on a camera set to PAL: XAVC S 4K 25p, a %s file (pixel aspect %s), 300 Mbps, I and P pictures only," % (_size, PIXEL_ASPECT[_size]),
                  "MP4 headers saying %s. Set Record Setting to %s." % (_size, "140M 4:2:2 10-bit (100M 4:2:0 8-bit also works)" if REC_422[_size]
                                                                      else "100M 4:2:0 8-bit (4:2:2 does not fit at this size)"),
                  "Use a fast card (V90 SD). The camera does not play these files back.",
                  "Do NOT change the file format or the frame rate while it is applied (on an FX2 a switch to XAVC HS 4K crashed the image processor).",
                  "These sizes ran on a PAL FX2 (2026-11-28); NOT YET RUN ON AN A7C II. If it fails, say so and send the camera_private folders."]}
# 2026-12-01 (the owner: "add the 6.9K 2.4x vertical from the a7iv i was privately testing to all 3"): the whole 3:2 sensor area squeezed vertically into
# 6912x2880 (2.4:1), the A7 IV's anamorphic-native state (F908, ran on an A7 IV, NTSC, XAVC HS 4K 24p) ported (modding/OG69K_PORT.md): sensor ogan7008_c2_v1
# (PAL: ogan7008_880_c2_v1), output ogan69cp_c2_v1, encoder ogfile69r300m1_c2_v4 (300 Mbps, I and P only, headers 6912x2880; --no-meta: the classic
# ogfile69_c2_v1, the A7 IV's proven step on this camera's tables).
PIC_69 = step(5, "ogan7008_c2_v1", "the full-height picture, 7008x2920 out of the first scaler: every sensor column one to one, rows reduced 1.6 times")
OUT_69 = step(16, "ogan69cp_c2_v1", "four scaler units, a buffer for the output picture (30.8 MB units) and its id in the size table, the output size 6912x2880")
ENC_69_V4 = step(19, "ogfile69r300m1_c2_v4", "the encoder side for 6912x2880 at 300 Mbps on the 100M settings, I and P pictures only, the MP4 headers saying 6912x2880")
ENC_69 = step(19, "ogfile69_c2_v1", "the encoder side for 6912x2880: both cores, memory, XAVC HS 4K and XAVC S 4K (the menu's own bit rate, headers 3840x2160)")
PAL["ogan7008_c2_v1"] = step(5, "ogan7008_880_c2_v1", "the full-height picture, 7008x2920 out of the first scaler, in drive mode 0x880 (camera set to PAL, 25p)")
# 2026-12-01 (the owner: "add in the HEVC S-I change to the public a7iv, fx2 and a7cii repos" and "port the additional ... framerates from the FX2 repo ... both in
# H265/HEVC options"): the codec options. --si / --si-hevc: one level 19 step right after the state's encoder step (XAVC S-I 4K, AVC all-intra: SI_2560 / SI_57; XAVC S-I
# 4K recorded as HEVC, I pictures only: SIH_2560 / SIH_57, the design that recorded on an A7 IV at 5.7K, F1017, on this camera's tables). --hevc25: PAL only, the two appFw.so
# words (hevc25_c2_v1) that make XAVC S 4K 25p 4:2:2 10-bit record HEVC (the FX2 kit's pull request 19, which ran on a PAL FX2). modding/OGSI_PORT.md, OGHEVC25_PORT.md.
# NOT RUN on an A7C II.
SI_2560 = step(19, "ogfilesi2560_c2_v1", "XAVC S-I 4K (All-Intra, AVC 4:2:2 10-bit, both encoder cores) at 3840x2560, on top of the encoder step")
SI_57 = step(19, "ogfilesi57_c2_v1", "XAVC S-I 4K (All-Intra, AVC 4:2:2 10-bit, both encoder cores) at 5760x3840, on top of the encoder step")
SIH_2560 = step(19, "ogfilesih2560p1_c2_v1", "XAVC S-I 4K recorded as HEVC with I pictures only at 3840x2560 (XAVC HS's I/P channel with a GOP of one picture, Sony's 300 Mbps figures)")
SIH_57 = step(19, "ogfilesih57p1_c2_v1", "XAVC S-I 4K recorded as HEVC with I pictures only at 5760x3840 (XAVC HS's I/P channel with a GOP of one picture, Sony's 300 Mbps figures)")
HEVC25 = step(19, "hevc25_c2_v1", "two instructions of the camera application's code: XAVC S 4K 25p 4:2:2 10-bit records HEVC (H.265) instead of AVC (record path and status path)")
# Open-gate dead/hot-pixel fix (Issue #12, contrib/a7cii/ddxbase): atomic 2-step RAM-only redirect in cpapp-b.bin.
# Step 1 writes 39 Thumb-2 cave words into dead-zero .text tail 0xc2ff40..0xc2ffdc; step 2 commits 1 single 4-byte word at 0x8dfc24.
# putback_steps() reverses the order automatically: restores 0x8dfc24 (level 17) FIRST, then zeroes the cave (level 17).
# OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL A7C II HARDWARE (mechanism hardware-proven on ZV-E1 2.02, ArcaneLantern/zve1-open-gate-test#34).
DDX_CAVE = step(16, "ddxbase_cave_c2_v1", "open-gate dead/hot-pixel fix step 1 (cave: 39 Thumb-2 words at 0xc2ff40..0xc2ffdc, unreachable until commit)")
DDX_COMMIT = step(16, "ddxbase_commit_c2_v1", "open-gate dead/hot-pixel fix step 2 (1 atomic commit word at 0x8dfc24 -> BASE 0x8000 DDX lookup)")
DDX_NOTES = [
    "Open-gate dead/hot-pixel fix (ddxbase_a7cii_v1, Issue #12): redirects open-gate 0x08c0/0x28c0 (NTSC) and 0x0880/0x2880 (PAL)",
    "defect-pixel lookups (rect_h > 3958) to Sony's full-sensor 0x8000 BASE defect list; stock 16:9, S35, and still modes pass through untouched.",
    "OFFLINE-EMULATED ONLY (21/21 Unicorn checks pass) — NOT YET RUN ON PHYSICAL A7C II HARDWARE (same mechanism hardware-proven on ZV-E1 2.02).",
]
# Shutter Angle 3 (contrib/a7cii/shutter3): 180-deg shutter angle display + fixed-phase shutter tracking + Cinema-style OSD (appFw.so RAM-only).
# OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL A7C II HARDWARE (same design pattern hardware-proven on ZV-E1 / A7S III).
SHUTTER3_CHECK = step(36, "shutterangle3_c2_v1", "check Shutter Angle 3 sites (174 sites in appFw.so, read-only)")
SHUTTER3_APPLY = step(37, "shutterangle3_c2_v1", "apply Shutter Angle 3 (RX cave at 0x01648000, RW state at 0x09880000, 14 hooks in appFw.so)")
SHUTTER3_NOTES = [
    "Shutter Angle 3 (shutterangle3_c2_v1): 180-degree shutter angle mode (174 write sites in appFw.so, 100% volatile RAM-only).",
    "Adapts shutter-speed table lookups across NTSC/PAL movie frame rates (MOVIE_FPS_X100), S&Q modes, and Cinema-style OSD (e.g. '1/48.0\" -> 180.0d').",
    "OFFLINE-EMULATED ONLY (Unicorn A1-A5 + B1-B3 + ELF lifecycle checks pass) — NOT YET RUN ON PHYSICAL A7C II HARDWARE.",
]

# Cine EI bundle (contrib/a7cii/cineei): cineei2_c2_v1 + ceiiso_c2_v1 + bkclamp3_c2_v1 in appFw.so RAM (100% volatile RAM-only).
# OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL A7C II HARDWARE (same architecture hardware-proven on ZV-E1 2.02 PR #50).
CINEEI_CHECK = step(36, "cineei2_c2_v1", "check Cine EI sites (RX cave/4 hooks/6 preds/57 UI bytes/75 ctrs/111 cells in appFw.so, read-only)")
CEIISO_CHECK = step(36, "ceiiso_c2_v1", "check ceiiso PP class-map slot 0x5ce7238 in appFw.so (read-only)")
BKCLAMP3_CHECK = step(36, "bkclamp3_c2_v1", "check bkclamp3 Backup_write clamp sites (10 sites in appFw.so, read-only)")
CINEEI_APPLY = step(37, "cineei2_c2_v1", "apply Cine EI / Cine EI Quick / Base ISO (800/3200) / Exposure Index in appFw.so (cave 0x0164c008, undo 0x09882000)")
CEIISO_APPLY = step(37, "ceiiso_c2_v1", "apply ceiiso (PP class-map slot 0x5ce7238 := live DOC 800/3200 slot 0x5ce7280)")
BKCLAMP3_APPLY = step(37, "bkclamp3_c2_v1", "apply bkclamp3 (Backup_write PLT clamp 0x0165eb40 -> cave 0x0164d010, slots 0x09882200/0x09882208)")
CINEEI_NOTES = [
    "Cine EI bundle (cineei2_c2_v1 + ceiiso_c2_v1 + bkclamp3_c2_v1): enables Cine EI, Cine EI Quick, Base ISO (800/3200), and Exposure Index.",
    "Forces sensor base ISO 800/3200 in sequences and via Sony's DOC class-map entry, and clamps Backup writes 2/3 -> 1 so cold boots stay safe.",
    "OFFLINE-EMULATED ONLY (34/34 + 25/25 + 50/50 Unicorn checks pass) — NOT YET RUN ON PHYSICAL A7C II HARDWARE.",
]

# Uncropped FF 4K 60p/50p (0x5002) + 3.5K 60p/50p OG + 3.5K HD (0xA6/A7/A8) + 5.8K PAL 50p (0x0882, 0xA9/AA).
# Four atomic 100% volatile RAM-only steps (zero flash, NAND, Backup.bin, or BKID 0x00030072 NVRAM writes).
# OFFLINE-EMULATED ONLY — NOT YET TESTED ON PHYSICAL HARDWARE.
FF4K60_CAVE = step(16, "ff4k60_58k50_a7cii_cave_v1",
                   "cpapp-b.bin step 1 (write 19 dead UART shell RX cave chunks + 16 B .bss.bound)")
FF4K60_COMMIT = step(16, "ff4k60_58k50_a7cii_commit_v1",
                     "cpapp-b.bin step 2 (commit 62 Thumb-2 hook/branch words; zero BKID 0x00030072 NVRAM writes)")
FF4K60_MP = step(19, "og35k_mpr_av_c2_v1",
                 "main processor step 3 (17 av-cam.bin + 37 libmpr.so reloc/3456px words; requires 2025101101)")
FF4K60_UI = step(37, "extfmt_c2_v1",
                 "appFw.so step 4 (Extended Format UI in Menu > Shooting > Image Quality > File Format; RAM-only)")
FF4K60_UI_PB = step(38, "extfmt_c2_v1",
                    "put back appFw.so Extended Format UI step 1 (restores appFw.so hooks)")
FF4K60_MP_PB = step(20, "og35k_mpr_av_c2_v1",
                    "put back av-cam.bin + libmpr.so step 2 (restores 54 words)")
FF4K60_COMMIT_PB = step(17, "ff4k60_58k50_a7cii_commit_v1",
                        "put back cpapp-b.bin commit step 3 (restores 62 hook words before cave wipe)")
FF4K60_CAVE_PB = step(17, "ff4k60_58k50_a7cii_cave_v1",
                      "put back cpapp-b.bin cave step 4 (zeroes 19 RX cave chunks + 16 B .bss.bound)")
FF4K60_NOTES = [
    "Uncropped FF 4K 60p/50p (0x5002) + 3.5K 60p/50p OG + 3.5K HD (0xA6/A7/A8) + 5.8K PAL 50p (0x0882, 0xA9/AA).",
    "Volatile 4-step RAM-only kit: cpapp-b cave -> cpapp-b commit -> av-cam/libmpr -> appFw.so Extended Format UI.",
    "Zero flash/NAND/Backup.bin/sdboot writes and zero BKID 0x00030072 NVRAM writes; a cold boot returns the camera to stock.",
    "OFFLINE-EMULATED ONLY — not yet tested on physical hardware.",
]
STATES["size-6912x2880"] = {
    "steps": [DMM, PIC_69, OUT_69, ENC_69_V4] + SCREEN, "formats": BOTH, "size": "6912x2880",
    "title": "Open gate for the Sony A7C II: a 6912x2880 (2.4:1) recording of the whole 3:2 sensor area, squeezed vertically (6.9K; field test kit)",
    "notes": ["The whole 3:2 sensor area (7008x4672) is stored 2.4:1: every sensor column, the rows reduced 1.6 times. With a 1.6x anamorphic lens the file",
              "has square pixels and needs no de-squeeze. With an ordinary lens the picture looks stretched sideways by 1.6: that is expected.",
              "6912 wide, not 7008, because the four scaler units take widths in multiples of 128. The MP4 headers say 6912x2880.",
              "The record settings marked 100M record at about 300 Mbps (peaks to 340): use a fast card (V90 SD). No in-camera playback.",
              "--no-meta gives the classic encoder step (the A7 IV's, which recorded there: the menu's bit rate, headers 3840x2160).",
              "NOT YET RUN ON AN A7C II (on an A7 IV the classic step ran, F908). If it fails, say so and send the camera_private folders."]}
COLD_BOOT = "Cold boot the camera (power off, battery out for 10 seconds). That returns it to stock."


def say(text=""):
    print(text, flush=True)


def credit():
    """The kit's notice (version, build id, copyright, licence, no warranty): the first lines every run prints."""
    for line in P.CREDIT:
        say(line)
    say()


def for_family(steps, family):
    if family != "PAL":
        return steps
    return [PAL[s[1]] if s[0] == 5 else s for s in steps]


def ask_family():
    say("Is the camera set to NTSC or PAL? (Menu > Setup > Area/Date > NTSC/PAL Selector. NTSC offers 24p/30p/60p, PAL offers 25p/50p.)")
    answer = input("Type NTSC or PAL: ").strip().upper()
    if answer not in RATE:
        raise SystemExit("Neither NTSC nor PAL. Nothing was sent.")
    return answer


def library(level, design):
    return P.library_file(level, design)


def check_libraries(steps):
    """Every pinned library is on this PC and is the file whose hash is written above."""
    for level, design, sha, _, _ in steps:
        path = library(level, design)
        if not path.is_file():
            raise SystemExit("STOP: %s is missing. Nothing was sent." % path)
        got = hashlib.sha256(path.read_bytes()).hexdigest()
        if got != sha:
            raise SystemExit("STOP: %s is not the pinned file (SHA-256 %s). Nothing was sent." % (path.name, got))


def usb_state():
    """What the PC and libusb show now: 'drive' (Mass Storage, ready), 'service', or 'other'. Listing only; nothing is sent."""
    r = subprocess.run([sys.executable, "-I", "-B", str(LISTER), "--list"], capture_output=True, text=True, encoding="utf8", errors="replace", cwd=str(MAP))
    m = re.search(r"libusb sees: (\d+) Sony mass-storage device\(s\).*?, (\d+) Sony service device\(s\)", r.stdout)
    if not m:
        return "other"
    return "drive" if int(m.group(1)) == 1 and int(m.group(2)) == 0 else "service" if int(m.group(2)) else "other"


def wait_for_drive(first, timeout=600):
    asked = False
    end = time.time() + timeout
    while True:
        if usb_state() == "drive":
            return True
        if not asked:
            say()
            if first:
                say("The camera is not showing as a USB drive (Mass Storage).")
                say("  Turn it on, switch on STILLS, and connect the USB cable. USB Connection Mode: Mass Storage.")
            else:
                say(">>> Unplug the USB cable from the camera and plug it in again.")
                say(">>> Do NOT power the camera off: that may undo the steps already done.")
            say("Waiting for the camera (Ctrl+C to stop) ...")
            asked = True
        if time.time() > end:
            return False
        time.sleep(2)


def last_result_sha():
    # A prior folder cannot prove ownership by this body, build and session.
    # Retain old results until an independent recovery review can bind them.
    return None


def _cycle_ct6_applied(ct6):
    if not isinstance(ct6, dict):
        return False
    if (ct6.get("library_on_camera_after") is not False
            or "confirm_error" in ct6 or "remove_error" in ct6):
        return False
    res = ct6.get("result")
    if not isinstance(res, dict) or res.get("complete") is not True:
        return False
    lv = res.get("level1920")
    if not isinstance(lv, dict):
        return False
    return (lv.get("verb") == "apply"
            and lv.get("design") == "lcdcycle_c2_v1"
            and lv.get("done") is True
            and not lv.get("undo_incomplete")
            and not lv.get("nothing_to_do"))


def has_completed_cycle_apply(private_dir=None):
    """True only if a completed manifest records an actual CYCLE (lcdcycle_c2_v1) apply on ILCE-7CM2 2.01."""
    base = Path(private_dir) if private_dir is not None else PRIVATE
    if not base.is_dir():
        return False
    for folder in sorted((p for p in base.iterdir() if p.is_dir() and p.name.startswith("CT6_")), reverse=True):
        try:
            man = json.loads((folder / "manifest.json").read_text(encoding="utf8"))
            if not isinstance(man, dict) or man.get("status") != "completed":
                continue
            results = man.get("results")
            if not isinstance(results, dict):
                continue
            if results.get("firmware_shown_on_camera") != FIRMWARE:
                continue
            res_model = results.get("model")
            vsm = results.get("verified_service_model")
            vsm_model = vsm.get("model") if isinstance(vsm, dict) else None
            if res_model is not None and res_model != P.MODEL:
                continue
            if vsm is not None and vsm_model != P.MODEL:
                continue
            if res_model != P.MODEL and vsm_model != P.MODEL:
                continue
            one = results.get("one_session")
            if isinstance(one, dict) and isinstance(one.get("steps"), list):
                for entry in one["steps"]:
                    if (isinstance(entry, dict)
                            and entry.get("step") == "lcdcycle_c2_v1"
                            and entry.get("ok") is True
                            and _cycle_ct6_applied(entry.get("ct6"))):
                        return True
            if results.get("level") == 19 and results.get("design") == "lcdcycle_c2_v1":
                if _cycle_ct6_applied(results.get("ct6")):
                    return True
        except (OSError, KeyError, TypeError, ValueError):
            continue
    return False


def outcome(folder, facts_key):
    man = None
    try:
        man = json.loads((Path(folder) / "manifest.json").read_text(encoding="utf8"))
        ct6 = man["results"]["ct6"]
    except (OSError, KeyError, TypeError, ValueError) as e:
        why = man.get("error") if isinstance(man, dict) else None      # the run can stop before a step began
        if why:
            return False, "the run stopped before the step began (%s)" % why, None
        return False, "the session's record could not be read (%s)" % e, None
    if (not isinstance(ct6, dict) or ct6.get("library_on_camera_after") is not False
            or "confirm_error" in ct6 or "remove_error" in ct6):
        return False, "helper cleanup was not confirmed", None
    res = ct6.get("result") or {}
    f = res.get(facts_key) or {}
    sha = res.get("sha256")
    if man.get("status") != "completed":
        return False, "the run did not complete (%s)" % (man.get("error") or man.get("status")), sha
    if not ct6.get("result_found") or not res.get("complete"):
        return False, "the camera gave no complete result", sha
    if f.get("undo_incomplete"):
        return False, "A STEP FAILED AND ITS UNDO DID NOT COMPLETE", sha
    if f.get("done"):
        return True, "done", sha
    if f.get("nothing_to_do"):
        return True, "already in place, nothing to do", sha
    why = "; ".join((f.get("refused") or []) + (f.get("problems") or [])) or "see the lines above"
    return False, ("a step failed and was put back: " if f.get("undone") else "not done: ") + why, sha


def _require_recovery_clear():
    """Refuse before any USB touch if an earlier launcher run left an unresolved recovery lock."""
    lock = P.read_unresolved_recovery()
    if not lock:
        return
    say()
    say("STOPPED before USB: unresolved recovery lock from an earlier run (%s: %s)."
        % (lock.get("status", "UNCERTAIN"), lock.get("reason", "recovery state unverified")))
    if lock.get("status") == "BODY_IDENTITY_UNVERIFIED" and lock.get("pre_mutation") is True:
        say("Re-run with --recheck-recovery for a diagnostic zero-write read-only inspection (the recovery lock is retained).")
    elif lock.get("status") in ("BODY_IDENTITY_UNVERIFIED", "CORRUPT_RECOVERY_STATE"):
        say("Verified recovery evidence (or repair of a corrupt lock file) is required before proceeding.")
    else:
        say(COLD_BOOT)
        say("After the camera cold boots, clear this host lock by re-running with --ack-cold-boot-recovery. Nothing was sent.")
    raise SystemExit(1)


def run_step(n, total, level, design, sha, facts_key, what, firmware, clear):
    _require_recovery_clear()
    say()
    say("=" * 78)
    say("Step %d of %d: level %d, %s: %s" % (n, total, level, design, what))
    say("=" * 78)
    cmd = [sys.executable, "-I", "-B", str(RUNNER), "--go", "--level", str(level), "--design", design, "--firmware-shown", firmware, "--library-sha256", sha]
    if clear:
        cmd += ["--clear-result", clear]
    if REMOVE_LIBRARY:
        cmd += ["--remove-library", REMOVE_LIBRARY]
    folder = None
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf8", errors="replace", cwd=str(MAP))
    for line in p.stdout:
        line = line.rstrip("\n")
        say("  " + line)
        m = re.match(r"Session folder: (.+)$", line)
        if m:
            folder = m.group(1).strip()
    p.wait()
    if folder is None:
        return False, "the run ended before a session was saved (exit code %d)" % p.returncode, None
    ok, text, got = outcome(folder, facts_key)
    if p.returncode != 0 and ok:
        ok, text = False, "the run ended with exit code %d" % p.returncode
    return ok, text, got


def one_session_modules():
    """The A7 IV runner pointed at the A7C II (c2_level_run.install(): its designs and pins, firmware 2.01, the canned helper on the
    simulated camera), CT1 and the engine, in this process (the phone app has them already, with its own USB patches)."""
    import one_session as osn
    if REMOVE_LIBRARY:                                   # --remove-library: as each step's run would have been told
        P.EXTRA_LIBS[REMOVE_LIBRARY] = "the file named with --remove-library"
    P.install()
    P.c.use_pmca()
    return P.c, P.R, osn


def one_session_apply(steps, shown, family, clear):
    """Every step in ONE USB session (one_session.py): one connection, no replug. Stops at the first step that is not done."""
    _require_recovery_clear()
    try:
        ready = wait_for_drive(first=True)
    except KeyboardInterrupt:
        ready = False
    if not ready:
        say()
        say("STOPPED: the camera did not show as a USB drive. Nothing was sent.")
        raise SystemExit(1)
    c, R, osn = one_session_modules()
    ad = osn.DesignAdapter(R, c, name="one_session_%dsteps" % len(steps))
    ad.require_confirmed_cleanup = True
    libs = osn.libraries(steps, ad)
    say()
    say("All %d steps in ONE USB connection (no replug). Each library is the pinned one; the session stops at the first step that is" % len(steps))
    say("not done. Before it, the whole plan runs on the simulated camera, and each library passes its own refusals and self-test.")
    res = osn.run_live(steps, libs, ad, shown, first_clear=clear, record={"which": "one_session", "family": family, "model": P.MODEL,
                                                                          "kit": "%s build %s" % (P.KIT_VERSION, P.KIT_BUILD)})
    rec = res.get("one_session") or {}
    for n, e in enumerate(rec.get("steps", []), 1):
        say("Step %d: %s." % (n, e.get("text")))
    post_check = res.get("post_rejection_check") or {}
    if rec.get("done") == len(steps) and not res.get("one_session_stop") and not post_check.get("blocked"):
        return
    n = rec.get("stopped_at")
    say()
    say("STOPPED %s: %s." % ("at step %d" % n if n else "before the first step", res.get("one_session_stop") or "see the lines above"))
    if post_check:
        say("Post-rejection read-only check: status=%s, body=%s, helper_absent=%s, stock_confirmed=%s, writes=%s, deletes=%s, blocked=%s"
            % (post_check.get("status"), post_check.get("original_body"), post_check.get("helper_absent"),
               post_check.get("stock_confirmed"), post_check.get("writes_sent"), post_check.get("deletes_sent"),
               post_check.get("blocked")))
    done = rec.get("done", 0)
    if n and DSQ_MENU is not None and steps[n - 1] == DSQ_MENU and done == n - 1:
        menu_hint(DSQ_MENU, n, res.get("one_session_stop") or "")
        raise SystemExit(1)
    if n and n > 1 and BIG6 is not None and steps[n - 1] == BIG6 and done == n - 1:
        menu_hint(BIG6, n, res.get("one_session_stop") or "")
        raise SystemExit(1)
    if done:
        say("Steps 1 to %d are in the camera's memory, the rest are not. Do not record like this." % done)
        say(COLD_BOOT + " Then start again from the list at the top. Please send the newest folders in camera_private.")
    else:
        say("Nothing of this apply was completed.")
        if n == 1:
            say("Step 1 only works straight after a cold boot with the camera on stills, before movie mode has been used.")
        if n and n > 1:
            say("If the camera does not take a second library in one session, run this again after a cold boot with --replug.")
        say("Please send the newest folders in camera_private.")
    raise SystemExit(1)


def offline(mode, steps, one=True):
    check_libraries(steps)
    say("The %d pinned libraries are present and have the pinned hashes." % len(steps))
    for n, (level, design, sha, _, what) in enumerate(steps, 1):
        say()
        say("--- step %d: level %d, %s (%s): %s" % (n, level, design, what, mode))
        r = subprocess.run([sys.executable, "-I", "-B", str(RUNNER), mode, "--level", str(level), "--design", design], capture_output=True, text=True,
                           encoding="utf8", errors="replace", cwd=str(MAP))
        lines = r.stdout.strip().splitlines()
        for line in lines[-6:] if mode == "--selftest" else lines[:3] + ["  ..."] + lines[-2:]:
            say("  " + line[:200])
        if r.returncode != 0:
            raise SystemExit("STOP: step %d's %s failed:\n%s" % (n, mode, r.stderr[-800:]))
    say()
    say("All %d steps passed their %s. Nothing was sent to any device." % (len(steps), mode.lstrip("-")))
    if one:                                              # the live apply's way: the whole plan in ONE session on the simulated camera
        c, R, osn = one_session_modules()
        ad = osn.DesignAdapter(R, c)
        ad.require_confirmed_cleanup = True
        libs = osn.libraries(steps, ad)
        good, bad = osn.selftest(steps, libs, ad)
        for line in good:
            say("PASS  one session: " + line)
        for line in bad:
            say("FAIL  one session: " + line)
        if bad:
            raise SystemExit("STOP: the one-session self-test failed. Nothing was sent to any device.")
        say("The %d steps in ONE session on the simulated camera: every check passed. Nothing was sent to any device." % len(steps))


def putback_steps(steps):
    """The reverse of an apply: each step's other level (5->6, 13->14, 16->17, 19->20, 37->38), in reverse order (the menu's put back first)."""
    return [(lv + 1, d, P.PINS[(lv + 1, d)], f, "put back: " + w) for lv, d, _, f, w in reversed(steps)]


def menu_hint(st, n, why=""):
    """What to say when the menu step, its put back or the screen step's put back stops (--dsq-menu, 2026-11-29). st: the step that stopped;
    why: its stop text."""
    level, design = st[0], st[1]
    if design == "big6_c2_v1" and level == 37:
        say("Every step before it is in place and works without it: record as usual. Only the Big 6 step did not complete (its result is")
        say("in the lines above). Please send the newest folders in camera_private.")
        if "UNDO" in why.upper():
            say("Its undo did NOT complete: do not set a key to HOME in this power-on. " + COLD_BOOT)
        return
    if design == "dsqmenu_c2_v1" and level == 37:
        say("Steps 1 to %d (the open gate and the rear screen) are in place and work without the menu: record as usual. Only the" % (n - 1))
        say("De-Squeeze Display menu step did not complete (its result is in the lines above). Please send the newest folders in")
        say("camera_private. To try the menu again: cold boot, then run the whole apply again.")
        if "UNDO" in why.upper():
            say("Its undo did NOT complete: do not use the De-Squeeze Display item or a key set to it in this power-on. The menu tables")
            say("do not take part in recording. " + COLD_BOOT)
    elif design == "dsqmenu_c2_v1" and level == 38:
        say("Nothing after the menu's put back was run. To be sure of the camera's state: " + COLD_BOOT)
    elif level == 17:
        say("If the De-Squeeze menu (--dsq-menu) was applied in this power-on: choose 3:2 in it (MENU > Display Option > De-Squeeze")
        say("Display), then run this put back again with --dsq-menu (the menu's put back goes first). Or: " + COLD_BOOT)


def collect_main(argv):
    """--collect (2026-11-29): the READ-ONLY collection of this camera's software (c2_collect.py), so the launchers, the desktop window and the
    app can offer it as one more action. Only its own options are passed on (--small, --keep-all, --dry-run, --selftest); NTSC/PAL and the
    apply's options mean nothing to it and are dropped. Nothing is written to the camera."""
    import c2_collect
    mine = [a for a in argv if a in ("--small", "--keep-all", "--dry-run", "--selftest")]
    sys.argv = ["c2_collect.py"] + (mine if ("--dry-run" in mine or "--selftest" in mine) else ["--go"] + mine)
    c2_collect.main()


def ddx_fix_standalone(argv):
    """Standalone apply (--ddx-fix-only) or putback (--ddx-fix-only --putback) of ddxbase_a7cii_v1 (Issue #12).
    Ignores unrelated open-gate choices from the desktop window; respects --putback, --dry-run, --selftest, --replug, --remove-library."""
    global REMOVE_LIBRARY
    if "--remove-library" in argv:
        i = argv.index("--remove-library")
        val = argv[i + 1] if i + 1 < len(argv) else ""
        if not re.fullmatch(r"[0-9a-fA-F]{64}", val):
            raise SystemExit("--remove-library takes the 64 hexadecimal digits of the file's SHA-256 (the stopped run prints them). Nothing was sent.")
        REMOVE_LIBRARY = val.lower()
    putback = "--putback" in argv
    dry = "--dry-run" in argv
    self_t = "--selftest" in argv
    replug = ("--replug" in argv) or putback
    steps = putback_steps([DDX_CAVE, DDX_COMMIT]) if putback else [DDX_CAVE, DDX_COMMIT]
    if dry or self_t:
        return offline("--dry-run" if dry else "--selftest", steps, one=not replug)
    title = ("Put back the open-gate dead/hot-pixel fix (ddxbase_a7cii_v1) on the Sony A7C II" if putback
             else "Open-gate dead/hot-pixel fix (ddxbase_a7cii_v1, Issue #12) for the Sony A7C II")
    say(title)
    say("-" * 78)
    say()
    say("This writes TEMPORARY bytes into the camera's coprocessor RAM, in 2 atomic steps (%s)." % (
        "one USB session per step, with a replug in between" if replug else "both in ONE USB session"))
    say("Nothing is written to flash. A cold boot (battery out for 10 seconds) returns the camera to stock.")
    say()
    for line in DDX_NOTES:
        say("  - " + line)
    if putback:
        say("  - Putback order: restores the single commit word at 0x8dfc24 FIRST, then zeroes the 39 cave words.")
    else:
        say("  - Works standalone or on top of an already-applied open-gate state (both NTSC 24p and PAL 25p).")
        say("  - Apply order: writes the 39 dead-code cave words FIRST (unreachable), then the single commit word at 0x8dfc24.")
    say()
    check_libraries(steps)
    shown = input("Type the firmware version the camera shows (Menu > Setup > Version): ").strip()
    if shown != FIRMWARE:
        raise SystemExit("This is only for A7C II firmware %s. Nothing was sent." % FIRMWARE)
    if input("Type YES to write these temporary settings to the camera: ").strip() != "YES":
        raise SystemExit("Not confirmed. Nothing was sent.")
    clear = last_result_sha()
    if not replug:
        one_session_apply(steps, shown, "ALL", clear)
    else:
        for n, (level, design, sha, facts_key, what) in enumerate(steps, 1):
            try:
                ready = wait_for_drive(first=(n == 1))
            except KeyboardInterrupt:
                ready = False
            if not ready:
                say()
                say("STOPPED before step %d: the camera did not show as a USB drive." % n)
                say(COLD_BOOT)
                raise SystemExit(1)
            ok, text, got = run_step(n, len(steps), level, design, sha, facts_key, what, shown, clear)
            clear = got or clear
            if not ok:
                say()
                say("STOPPED at step %d: %s." % (n, text))
                say(COLD_BOOT)
                raise SystemExit(1)
            say()
            say("Step %d: %s." % (n, text))
    say()
    say("=" * 78)
    say("DONE: open-gate dead/hot-pixel fix PUT BACK." if putback else "DONE: open-gate dead/hot-pixel fix APPLIED (RAM only).")
    say("=" * 78)
    say("Unplug USB. A cold boot (battery out for 10 seconds) also restores stock.")


def big6_standalone(putback, argv):
    """Standalone apply (--big6-only) or put back (--big6-putback) of big6_c2_v1 (kit 1.1). Ignores unrelated open-gate choices from the
    desktop window; respects --dry-run, --selftest and --remove-library. One step, so one USB session either way."""
    global REMOVE_LIBRARY
    if BIG6 is None or BIG6_PB is None:
        raise SystemExit("This kit has no Big 6 step. Nothing was sent.")
    if "--remove-library" in argv:
        i = argv.index("--remove-library")
        val = argv[i + 1] if i + 1 < len(argv) else ""
        if not re.fullmatch(r"[0-9a-fA-F]{64}", val):
            raise SystemExit("--remove-library takes the 64 hexadecimal digits of the file's SHA-256 (the stopped run prints them). Nothing was sent.")
        REMOVE_LIBRARY = val.lower()
    steps = [BIG6_PB] if putback else [BIG6]
    if "--dry-run" in argv or "--selftest" in argv:
        return offline("--dry-run" if "--dry-run" in argv else "--selftest", steps, one=True)
    say("Put back the Big 6 step (big6_c2_v1) on the Sony A7C II" if putback else "Big 6 Home Screen on a movie custom key (big6_c2_v1) for the Sony A7C II")
    say("-" * 78)
    say()
    say("This writes TEMPORARY bytes into the camera's main-processor memory, in one step. Nothing is written to flash.")
    say("A cold boot (battery out for 10 seconds) returns the camera to stock.")
    say()
    for line in ([] if putback else BIG6_NOTES):
        say("  - " + line)
    if putback:
        say("  - Before putting back, set the key back to another function: a key left on HOME does nothing afterwards.")
    say()
    check_libraries(steps)
    shown = input("Type the firmware version the camera shows (Menu > Setup > Version): ").strip()
    if shown != FIRMWARE:
        raise SystemExit("This is only for A7C II firmware %s. Nothing was sent." % FIRMWARE)
    if input("Type YES to write these temporary settings to the camera: ").strip() != "YES":
        raise SystemExit("Not confirmed. Nothing was sent.")
    one_session_apply(steps, shown, "ALL", last_result_sha())
    say()
    say("=" * 78)
    say("DONE: Big 6 step PUT BACK." if putback else "DONE: Big 6 step APPLIED (RAM only).")
    say("=" * 78)
    if not putback:
        say("Now: MENU > Setup > Custom Key (movie), a key other than C2 > HOME. In movie that key opens the Big 6 Home Screen.")
        say("Please report what it shows (each tile) and whether the key opens and closes it.")
    say("Unplug USB. A cold boot (battery out for 10 seconds) also restores stock.")


IBISROLL = step(16, "ibisroll_c2_v1", "disable Roll IBIS compensation and zero Roll XY/angle getters while keeping Pitch, Yaw, X, and Y active")
IBISROLL_NOTES = [
    "4-Axis Anamorphic IBIS Roll Lock (ibisroll_c2_v1, 5 words in cpapp-b.bin RAM): disables Roll IBIS compensation",
    "for mechanical gimbal shooting while keeping Pitch, Yaw, X, and Y stabilization active.",
    "OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL A7C II HARDWARE (same mechanism hardware-proven on ZV-E1 / FX3).",
]


AWBPRIO97 = step(16, "awbprio97_c2_v1", "FX2-style AWB priority erlla-97 (-1/0/97, volatile CP RX only; OFFLINE-EMULATED ONLY)")
AWBPRIO88 = step(16, "awbprio88_c2_v1", "FX2-style AWB priority fx2-stock-88 (-1/0/88, exact FX2 1.01 BK4 factory; OFFLINE-EMULATED ONLY)")
LENSCOMPAT = step(16, "lensaf_c2_v1", "third-party lens AF filter bypass (4B volatile CP RAM; OFFLINE-EMULATED ONLY; no guarantee of faster AF/fps)")
LUTCK = step(16, "lutck_c2_v1", "LUT Custom Keys unlock (0x575/0x1e4, 8 flag bytes in appFw.so, Still=0; OFFLINE-EMULATED ONLY)")
HISTLVL = step(16, "histlvl_c2_v1", "electronic level on EVF/LCD Histogram DISP (2 .rodata bytes in appFw.so; OFFLINE-EMULATED ONLY)")
LCDDCAL = step(16, "lcddcal_c2_v1", "LCD-only r4==0 warm-d65 VPH P1 cal (132 B stub, 6 BL hooks, EVF stock; OFFLINE-EMULATED ONLY)")
VERTDISP = step(16, "vertdisp_c2_v1", "Vertical Display RAM toggle (PID 0x02cf1906, BSS 0x7e732b8: 1->0, 0 UXC symlinks; OFFLINE-EMULATED ONLY)")
DSQPROT = step(16, "dsqprot_c2_v1", "De-Squeeze photo-mode aspect protection (Family A, 36 B, 0 caves; OFFLINE-EMULATED ONLY)")
VNROFF = step(16, "vnroff_c2_v1", "Video NR Off (Temporal CamNrv + Spatial CAMNRS/IsCamNrsDisabled, Gen-2, 3x1 B; OFFLINE-EMULATED ONLY)")
OG_RT300 = step(16, "og_rt300_c2_v1", "MovieRemain::CalcRecordableTime 300 Mbps fix (11 Open Gate profiles; libmpr.so 100 B cave; never pair w/ --rate100; OFFLINE-EMULATED ONLY)")
HFR_CP = step(16, "hfr_cp_c2_v1", "HFR fallback CP (210/288 B cave @ 0xc2f8c0; conflicts w/ xml3x2; OFFLINE-EMULATED ONLY)")
HFR_MPR = step(16, "hfr_mpr_c2_v1", "HFR fallback libmpr.so (400/400 B cave @ 0x6e2e0; DT_NEEDED=[]; OFFLINE-EMULATED ONLY)")
HFR_NOTES = [
    "OFFLINE-EMULATED ONLY — not yet tested on physical hardware. Two RAM-only steps: hfr_cp_c2_v1 (CP cave @ 0xc2f8c0, 210/288 B) + hfr_mpr_c2_v1 (libmpr.so cave @ 0x6e2e0, 400/400 B, DT_NEEDED=[]).",
    "Conflicts with maximapple.xml3x2. Putback runs MPR first, then CP.",
]


def hfr_fallback_standalone(argv):
    """Standalone apply (--hfr-fallback-only) or putback (--hfr-fallback-only --putback) of hfr_cp_c2_v1 + hfr_mpr_c2_v1."""
    global REMOVE_LIBRARY
    if "--remove-library" in argv:
        i = argv.index("--remove-library")
        val = argv[i + 1] if i + 1 < len(argv) else ""
        if not re.fullmatch(r"[0-9a-fA-F]{64}", val):
            raise SystemExit("--remove-library takes 64 hex digits. Nothing was sent.")
        REMOVE_LIBRARY = val.lower()
    putback = "--putback" in argv
    dry = "--dry-run" in argv
    self_t = "--selftest" in argv
    replug = ("--replug" in argv) or putback
    steps = putback_steps([HFR_CP, HFR_MPR]) if putback else [HFR_CP, HFR_MPR]
    if dry or self_t:
        return offline("--dry-run" if dry else "--selftest", steps, one=not replug)
    say(("Put back HFR fallback on the Sony A7C II" if putback else "HFR fallback for the Sony A7C II (OFFLINE-EMULATED ONLY)"))
    say("-" * 78)
    for line in HFR_NOTES:
        say("  - " + line)
    check_libraries(steps)
    shown = input("Type the firmware version the camera shows (Menu > Setup > Version): ").strip()
    if shown != FIRMWARE:
        raise SystemExit("This is only for A7C II firmware %s. Nothing was sent." % FIRMWARE)
    if input("Type YES to write these temporary settings to the camera: ").strip() != "YES":
        raise SystemExit("Not confirmed. Nothing was sent.")
    one_session_apply(steps, shown, "ALL", last_result_sha())


def _cp_standalone(argv, stp, label, notes):
    global REMOVE_LIBRARY
    if "--remove-library" in argv:
        i = argv.index("--remove-library")
        val = argv[i + 1] if i + 1 < len(argv) else ""
        if not re.fullmatch(r"[0-9a-fA-F]{64}", val):
            raise SystemExit("--remove-library takes 64 hex digits. Nothing was sent.")
        REMOVE_LIBRARY = val.lower()
    putback = "--putback" in argv
    dry = "--dry-run" in argv
    self_t = "--selftest" in argv
    replug = ("--replug" in argv) or putback
    steps = putback_steps([stp]) if putback else [stp]
    if dry or self_t:
        return offline("--dry-run" if dry else "--selftest", steps, one=not replug)
    say(("Put back %s on the Sony A7C II" if putback else "%s for the Sony A7C II") % label)
    say("-" * 78)
    for line in notes:
        say("  - " + line)
    check_libraries(steps)
    shown = input("Type the firmware version the camera shows (Menu > Setup > Version): ").strip()
    if shown != FIRMWARE:
        raise SystemExit("This is only for A7C II firmware %s. Nothing was sent." % FIRMWARE)
    if input("Type YES to write these temporary settings to the camera: ").strip() != "YES":
        raise SystemExit("Not confirmed. Nothing was sent.")
    one_session_apply(steps, shown, "ALL", last_result_sha())


def ibisroll_standalone(argv):
    """Standalone apply (--ibisroll-only) or putback (--ibisroll-only --putback) of ibisroll_c2_v1.
    Ignores unrelated open-gate choices; respects --putback, --dry-run, --selftest, --replug, --remove-library."""
    global REMOVE_LIBRARY
    if "--remove-library" in argv:
        i = argv.index("--remove-library")
        val = argv[i + 1] if i + 1 < len(argv) else ""
        if not re.fullmatch(r"[0-9a-fA-F]{64}", val):
            raise SystemExit("--remove-library takes the 64 hexadecimal digits of the file's SHA-256 (the stopped run prints them). Nothing was sent.")
        REMOVE_LIBRARY = val.lower()
    putback = "--putback" in argv
    dry = "--dry-run" in argv
    self_t = "--selftest" in argv
    replug = ("--replug" in argv) or putback
    steps = putback_steps([IBISROLL]) if putback else [IBISROLL]
    if dry or self_t:
        return offline("--dry-run" if dry else "--selftest", steps, one=not replug)
    title = ("Put back 4-Axis Anamorphic IBIS Roll Lock (ibisroll_c2_v1) on the Sony A7C II" if putback
             else "4-Axis Anamorphic IBIS Roll Lock (ibisroll_c2_v1) for the Sony A7C II")
    say(title)
    say("-" * 78)
    say()
    say("This writes TEMPORARY bytes into the camera's coprocessor RAM (1 atomic step: 5 Thumb-2 words in cpapp-b.bin).")
    say("Nothing is written to flash. A cold boot (battery out for 10 seconds) returns the camera to stock.")
    say()
    for line in IBISROLL_NOTES:
        say("  - " + line)
    say()
    check_libraries(steps)
    shown = input("Type the firmware version the camera shows (Menu > Setup > Version): ").strip()
    if shown != FIRMWARE:
        raise SystemExit("This is only for A7C II firmware %s. Nothing was sent." % FIRMWARE)
    if input("Type YES to write these temporary settings to the camera: ").strip() != "YES":
        raise SystemExit("Not confirmed. Nothing was sent.")
    clear = last_result_sha()
    if not replug:
        one_session_apply(steps, shown, "ALL", clear)
    else:
        for n, (level, design, sha, facts_key, what) in enumerate(steps, 1):
            try:
                ready = wait_for_drive(first=(n == 1))
            except KeyboardInterrupt:
                ready = False
            if not ready:
                say()
                say("STOPPED before step %d: the camera did not show as a USB drive." % n)
                say(COLD_BOOT)
                raise SystemExit(1)
            ok, text, got = run_step(n, len(steps), level, design, sha, facts_key, what, shown, clear)
            clear = got or clear
            if not ok:
                say()
                say("STOPPED at step %d: %s." % (n, text))
                say(COLD_BOOT)
                raise SystemExit(1)
            say()
            say("Step %d: %s." % (n, text))
    say()
    say("=" * 78)
    say("DONE: 4-Axis Anamorphic IBIS Roll Lock PUT BACK." if putback else "DONE: 4-Axis Anamorphic IBIS Roll Lock APPLIED (RAM only).")
    say("=" * 78)
    say("Unplug USB. A cold boot (battery out for 10 seconds) also restores stock.")


def shutter3_standalone(argv):
    """Standalone check/apply (--shutterangle3-only) or putback (--shutterangle3-only --putback) of shutterangle3_c2_v1."""
    global REMOVE_LIBRARY
    if "--remove-library" in argv:
        i = argv.index("--remove-library")
        val = argv[i + 1] if i + 1 < len(argv) else ""
        if not re.fullmatch(r"[0-9a-fA-F]{64}", val):
            raise SystemExit("--remove-library takes the 64 hexadecimal digits of the file's SHA-256 (the stopped run prints them). Nothing was sent.")
        REMOVE_LIBRARY = val.lower()
    putback = "--putback" in argv
    check_only = "--check" in argv
    dry = "--dry-run" in argv
    self_t = "--selftest" in argv
    replug = ("--replug" in argv) or putback
    steps = putback_steps([SHUTTER3_APPLY]) if putback else ([SHUTTER3_CHECK] if check_only else [SHUTTER3_APPLY])
    if dry or self_t:
        return offline("--dry-run" if dry else "--selftest", steps, one=not replug)
    title = ("Put back Shutter Angle 3 (shutterangle3_c2_v1) on the Sony A7C II" if putback
             else "Check Shutter Angle 3 (shutterangle3_c2_v1) on the Sony A7C II" if check_only
             else "Shutter Angle 3 (shutterangle3_c2_v1) for the Sony A7C II")
    say(title)
    say("-" * 78)
    say()
    say("This writes TEMPORARY bytes into the camera's RAM (%d steps, %s)." % (
        len(steps), "one USB session per step, with a replug in between" if replug else "all in ONE USB session"))
    say("Nothing is written to flash. A cold boot (battery out for 10 seconds) returns the camera to stock.")
    say()
    for line in SHUTTER3_NOTES:
        say("  - " + line)
    if putback:
        say("  - Putback order: restores the 14 hook words first, then zeroes the RX cave.")
    elif check_only:
        say("  - Read-only check (level 36): verifies all 174 sites without writing.")
    else:
        say("  - Apply order: checks all 174 sites, then writes RX cave chunks first and 14 hooks last (level 37).")
    say()
    check_libraries(steps)
    shown = input("Type the firmware version the camera shows (Menu > Setup > Version): ").strip()
    if shown != FIRMWARE:
        raise SystemExit("This is only for A7C II firmware %s. Nothing was sent." % FIRMWARE)
    if input("Type YES to write these temporary settings to the camera: ").strip() != "YES":
        raise SystemExit("Not confirmed. Nothing was sent.")
    clear = last_result_sha()
    if not replug:
        one_session_apply(steps, shown, "ALL", clear)
    else:
        for n, (level, design, sha, facts_key, what) in enumerate(steps, 1):
            try:
                ready = wait_for_drive(first=(n == 1))
            except KeyboardInterrupt:
                ready = False
            if not ready:
                say()
                say("STOPPED before step %d: the camera did not show as a USB drive." % n)
                say(COLD_BOOT)
                raise SystemExit(1)
            ok, text, got = run_step(n, len(steps), level, design, sha, facts_key, what, shown, clear)
            clear = got or clear
            if not ok:
                say()
                say("STOPPED at step %d: %s." % (n, text))
                say(COLD_BOOT)
                raise SystemExit(1)
            say()
            say("Step %d: %s." % (n, text))
    say()
    say("=" * 78)
    say("DONE: Shutter Angle 3 PUT BACK." if putback
        else "DONE: Shutter Angle 3 CHECKED (read-only)." if check_only
        else "DONE: Shutter Angle 3 APPLIED (RAM only).")
    say("=" * 78)
    say("Unplug USB. A cold boot (battery out for 10 seconds) also restores stock.")

def cineei_standalone(argv):
    """Standalone check/apply (--cineei-only) or putback (--cineei-only --putback) of cineei2 + ceiiso + bkclamp3."""
    global REMOVE_LIBRARY
    if "--remove-library" in argv:
        i = argv.index("--remove-library")
        val = argv[i + 1] if i + 1 < len(argv) else ""
        if not re.fullmatch(r"[0-9a-fA-F]{64}", val):
            raise SystemExit("--remove-library takes the 64 hexadecimal digits of the file's SHA-256 (the stopped run prints them). Nothing was sent.")
        REMOVE_LIBRARY = val.lower()
    putback = "--putback" in argv
    check_only = "--check" in argv
    dry = "--dry-run" in argv
    self_t = "--selftest" in argv
    replug = ("--replug" in argv) or putback
    apply_steps = [CINEEI_APPLY, CEIISO_APPLY, BKCLAMP3_APPLY]
    steps = (
        putback_steps(apply_steps)
        if putback
        else [CINEEI_CHECK, CEIISO_CHECK, BKCLAMP3_CHECK]
        if check_only
        else apply_steps
    )
    if dry or self_t:
        return offline("--dry-run" if dry else "--selftest", steps, one=not replug)
    title = (
        "Put back Cine EI / Base ISO / Exposure Index on the Sony A7C II"
        if putback
        else "Check Cine EI / Base ISO / Exposure Index sites on the Sony A7C II"
        if check_only
        else "Cine EI / Base ISO (800/3200) / Exposure Index for the Sony A7C II"
    )
    say(title)
    say("-" * 78)
    say()
    say("This writes TEMPORARY bytes into the camera's RAM (%d steps, %s)." % (
        len(steps), "one USB session per step, with a replug in between" if replug else "all in ONE USB session"))
    say("Nothing is written to flash. A cold boot (battery out for 10 seconds) returns the camera to stock.")
    say()
    for line in CINEEI_NOTES:
        say("  - " + line)
    if putback:
        say("  - Putback order: bkclamp3 (level 38) -> ceiiso (level 38) -> cineei2 (level 38, clamps Log Shooting <= 1).")
    elif check_only:
        say("  - Read-only check (level 36): verifies all three components without writing.")
    else:
        say("  - Apply order: cineei2 (level 37) -> ceiiso (level 37) -> bkclamp3 (level 37, Backup clamp).")
    say()
    check_libraries(steps)
    shown = input("Type the firmware version the camera shows (Menu > Setup > Version): ").strip()
    if shown != FIRMWARE:
        raise SystemExit("This is only for A7C II firmware %s. Nothing was sent." % FIRMWARE)
    if input("Type YES to write these temporary settings to the camera: ").strip() != "YES":
        raise SystemExit("Not confirmed. Nothing was sent.")
    clear = last_result_sha()
    if not replug:
        one_session_apply(steps, shown, "ALL", clear)
    else:
        for n, (level, design, sha, facts_key, what) in enumerate(steps, 1):
            try:
                ready = wait_for_drive(first=(n == 1))
            except KeyboardInterrupt:
                ready = False
            if not ready:
                say()
                say("STOPPED before step %d: the camera did not show as a USB drive." % n)
                say(COLD_BOOT)
                raise SystemExit(1)
            ok, text, got = run_step(n, len(steps), level, design, sha, facts_key, what, shown, clear)
            clear = got or clear
            if not ok:
                say()
                say("STOPPED at step %d: %s." % (n, text))
                say(COLD_BOOT)
                raise SystemExit(1)
            say()
            say("Step %d: %s." % (n, text))
    say()
    say("=" * 78)
    say(
        "DONE: Cine EI bundle PUT BACK."
        if putback
        else "DONE: Cine EI bundle CHECKED (read-only)."
        if check_only
        else "DONE: Cine EI bundle APPLIED (RAM only)."
    )
    say("=" * 78)
    say("Unplug USB. A cold boot (battery out for 10 seconds) also restores stock.")


def ff4k60_standalone(putback, argv):
    """Standalone apply (--ff4k60-58k50-only) or putback (--ff4k60-58k50-putback) of ff4k60_58k50 on A7C II 2.01."""
    global REMOVE_LIBRARY
    if "--remove-library" in argv:
        i = argv.index("--remove-library")
        val = argv[i + 1] if i + 1 < len(argv) else ""
        if not re.fullmatch(r"[0-9a-fA-F]{64}", val):
            raise SystemExit("--remove-library takes the 64 hexadecimal digits of the file's SHA-256 (the stopped run prints them). Nothing was sent.")
        REMOVE_LIBRARY = val.lower()
    replug = "--replug" in argv
    steps = ([FF4K60_UI_PB, FF4K60_MP_PB, FF4K60_COMMIT_PB, FF4K60_CAVE_PB] if putback
             else [FF4K60_CAVE, FF4K60_COMMIT, FF4K60_MP, FF4K60_UI])
    if "--selftest" in argv:
        return offline("--selftest", steps, one=not replug)
    if "--dry-run" in argv:
        return offline("--dry-run", steps, one=not replug)
    title = ("Sony A7C II (firmware %s) — put back FF 4K 60p/50p & 5.8K 50p (4 steps)" % FIRMWARE if putback
             else "Sony A7C II (firmware %s) — FF 4K 60p/50p, 3.5K OG & 5.8K 50p (OFFLINE-EMULATED ONLY)" % FIRMWARE)
    say(title)
    say("-" * 78)
    say()
    say("This writes TEMPORARY bytes into camera RAM in 4 atomic steps (%s)." % (
        "one USB session per step, with a replug in between" if replug else "all in ONE USB connection"))
    say("Nothing is written to flash or NVRAM. A cold boot (battery out for 10 seconds) returns the camera to stock.")
    say()
    for line in FF4K60_NOTES:
        say("  - " + line)
    say()
    check_libraries(steps)
    shown = input("Type the firmware version the camera shows (Menu > Setup > Version): ").strip()
    if shown != FIRMWARE:
        raise SystemExit("This is only for A7C II firmware %s. Nothing was sent." % FIRMWARE)
    if input("Type YES to write these temporary settings to the camera: ").strip() != "YES":
        raise SystemExit("Not confirmed. Nothing was sent.")
    clear = last_result_sha()
    if not replug:
        one_session_apply(steps, shown, "ALL", clear)
    else:
        for n, (level, design, sha, facts_key, what) in enumerate(steps, 1):
            try:
                ready = wait_for_drive(first=(n == 1))
            except KeyboardInterrupt:
                ready = False
            if not ready:
                say()
                say("STOPPED before step %d: the camera did not show as a USB drive." % n)
                say(COLD_BOOT)
                raise SystemExit(1)
            ok, text, got = run_step(n, len(steps), level, design, sha, facts_key, what, shown, clear)
            clear = got or clear
            if not ok:
                say()
                say("STOPPED at step %d: %s." % (n, text))
                say(COLD_BOOT)
                raise SystemExit(1)
            say()
            say("Step %d: %s." % (n, text))
    say()
    say("=" * 78)
    say("DONE: FF 4K 60p/50p & 5.8K 50p PUT BACK." if putback else "DONE: FF 4K 60p/50p & 5.8K 50p APPLIED (RAM only).")
    say("=" * 78)
    if not putback:
        say("  MENU > Shooting > Image Quality > File Format -> Extended Format (Stock / FF 4K 60p / 3.5K OG 60p / 3.5K HD 60p / 5.8K PAL 50p / 5.8K PAL C60 50p).")
    say("Unplug USB. A cold boot (battery out for 10 seconds) also restores stock.")



def main():
    if "--dry-run" not in sys.argv[1:] and "--selftest" not in sys.argv[1:]:
        credit()
    if "--ack-cold-boot-recovery" in sys.argv[1:] and "--dry-run" not in sys.argv[1:] and "--selftest" not in sys.argv[1:]:
        try:
            cleared = P.clear_unresolved_recovery()
        except P.c.StopTest as exc:
            say("STOPPED before USB: %s" % exc)
            raise SystemExit(1) from None
        if cleared:
            say("Cleared host unresolved-recovery lock after cold-boot acknowledgment.")
        else:
            say("No host unresolved-recovery lock present.")
        sys.argv = [sys.argv[0]] + [a for a in sys.argv[1:] if a != "--ack-cold-boot-recovery"]
    if "--recheck-recovery" in sys.argv[1:] and "--dry-run" not in sys.argv[1:] and "--selftest" not in sys.argv[1:]:
        try:
            res = P.recheck_pre_mutation_recovery()
        except P.c.StopTest as exc:
            say("STOPPED: %s" % exc)
            raise SystemExit(1) from None
        say("No eligible unresolved recovery lock present (%s)." % res.get("reason", "nothing to inspect"))
        sys.argv = [sys.argv[0]] + [a for a in sys.argv[1:] if a != "--recheck-recovery"]
        if len(sys.argv) == 1:
            return
    if "--require-bk4-identity" in sys.argv[1:]:
        import ct1_body_identity
        ct1_body_identity.REQUIRE_INDEPENDENT_BK4_IDENTITY = True
        sys.argv = [sys.argv[0]] + [a for a in sys.argv[1:] if a != "--require-bk4-identity"]
    if "--collect" in sys.argv[1:]:
        return collect_main(sys.argv[1:])
    if "--big6-only" in sys.argv[1:] or "--big6-putback" in sys.argv[1:]:
        if "--big6-only" in sys.argv[1:] and "--big6-putback" in sys.argv[1:]:
            raise SystemExit("--big6-only and --big6-putback do not go together. Nothing was sent.")
        return big6_standalone("--big6-putback" in sys.argv[1:], sys.argv[1:])
    if "--ddx-fix-only" in sys.argv[1:]:
        return ddx_fix_standalone(sys.argv[1:])
    for flag, stp, lbl, notes in (
        ("--awbprio-only", AWBPRIO97, "FX2-style AWB priority (erlla-97: -1/0/97)", ["OFFLINE-EMULATED ONLY. Volatile CP RX LDRB.W overrides; zero BK4/backup writes. FX2 1.01 stock is -1/0/88."]),
        ("--awbprio-88-only", AWBPRIO88, "FX2-style AWB priority (fx2-stock-88: -1/0/88)", ["OFFLINE-EMULATED ONLY. Exact ILME-FX2 1.01 BK4 factory values; zero BK4/backup writes."]),
        ("--lenscompat-only", LENSCOMPAT, "third-party lens AF filter bypass (lensaf_c2_v1)", ["OFFLINE-EMULATED ONLY. 4B volatile CP RAM bypass; no guarantee of faster AF/fps."]),
        ("--lut-custom-keys-only", LUTCK, "LUT Custom Keys unlock (lutck_c2_v1: 0x575/0x1e4)", ["OFFLINE-EMULATED ONLY. 8 flag bytes in appFw.so PT_LOAD[0] RX (zero code slots, Still=0). Caveat: unverified on HW whether stock User-LUT bodies use these IDs or a separate LUT key path."]),
        ("--histogram-level-overlay-only", HISTLVL, "electronic level on Histogram DISP (histlvl_c2_v1)", ["OFFLINE-EMULATED ONLY. 2 raw .rodata bytes in appFw.so (0 caves, 0 hooks, 0 flash writes)."]),
        ("--lcd-display-cal-only", LCDDCAL, "LCD-only warm-d65 VPH P1 calibration (lcddcal_c2_v1)", ["OFFLINE-EMULATED ONLY. 132 B compact Thumb-2 stub at 0xc2fcb0..0xc2ff20, 6 BL hooks, LCD r4==0 only, EVF stock, zero dcal.bin."]),
        ("--vertical-display-only", VERTDISP, "Vertical Display RAM toggle (vertdisp_c2_v1: PID 0x02cf1906)", ["OFFLINE-EMULATED ONLY. Volatile appFw.so BSS 0x7e732b8 (1->0) with RX getter guard; 0 /usr remount, 0 UXC symlinks."]),
        ("--desqueeze-photo-protect-only", DSQPROT, "De-Squeeze photo-mode aspect protection (dsqprot_c2_v1)", ["OFFLINE-EMULATED ONLY. Family A in-place VDF DSQ_CALC patch (36 B, 0 caves) in cpapp-b.bin."]),
        ("--video-nr-off-only", VNROFF, "Video NR Off (vnroff_c2_v1: Temporal + Spatial)", ["OFFLINE-EMULATED ONLY. Gen-2 3x1 B flips in cpapp-b.bin (0 caves, 0 overlap with existing a7cii designs)."]),
        ("--og-remaintime-300m-only", OG_RT300, "remaining-time 300 Mbps fix (og_rt300_c2_v1; never pair w/ --rate100)", ["OFFLINE-EMULATED ONLY. Scoped libmpr.so patch (100 B cave @ 0x2e4700..0x2e4764, clear of og35k_mpr_av_c2_v1 @ 0x2e4538..0x2e469c, + 1 bl hook @ 0x12b150, DT_NEEDED=[]). Never pair with --rate100."]),
    ):
        if flag in sys.argv[1:]:
            return _cp_standalone(sys.argv[1:], stp, lbl, notes)
    if "--hfr-fallback-only" in sys.argv[1:]:
        return hfr_fallback_standalone(sys.argv[1:])
    if "--ibisroll-only" in sys.argv[1:]:
        return ibisroll_standalone(sys.argv[1:])
    if "--shutterangle3-only" in sys.argv[1:]:
        return shutter3_standalone(sys.argv[1:])
    if "--cineei-only" in sys.argv[1:]:
        return cineei_standalone(sys.argv[1:])
    if "--ff4k60-58k50-only" in sys.argv[1:] or "--ff4k60-58k50-putback" in sys.argv[1:]:
        if "--ff4k60-58k50-only" in sys.argv[1:] and "--ff4k60-58k50-putback" in sys.argv[1:]:
            raise SystemExit("--ff4k60-58k50-only and --ff4k60-58k50-putback do not go together. Nothing was sent.")
        return ff4k60_standalone("--ff4k60-58k50-putback" in sys.argv[1:], sys.argv[1:])
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--real57", action="store_true", help="the real 5760x3840 state: first scaler 5760x3840, XAVC HS 4K at 24p, 300 Mbps on the 100M settings")
    ap.add_argument("--si", action="store_true", help="XAVC S-I 4K (All-Intra, AVC 4:2:2 10-bit, both encoder cores) as well: one more encoder step after the state's, at "
                    "3840x2560 or 5760x3840. NOT YET RUN ON AN A7C II (the A7 IV's 5.7K one ran at 24p, F1014). Set File Format XAVC S-I 4K. A V90 card")
    ap.add_argument("--si-hevc", dest="si_hevc", action="store_true", help="XAVC S-I 4K recorded as HEVC (H.265), I pictures only: one more encoder step after the state's, at "
                    "3840x2560 or 5760x3840. NOT YET RUN ON AN A7C II (the A7 IV's 5.7K one ran, F1017). Set File Format XAVC S-I 4K. Sony's 300 Mbps figure: a V90 card. Not "
                    "with --si, --no-meta or --rate100")
    ap.add_argument("--hevc25", action="store_true", help="PAL only: two more code words (hevc25_c2_v1) so that XAVC S 4K 25p 4:2:2 10-bit records HEVC (H.265) instead of "
                    "AVC, at the state's size (the FX2 kit's pull request 19, which ran on a PAL FX2; NOT YET RUN ON AN A7C II). Set XAVC S 4K, 25p, 140M 4:2:2 10-bit. Not "
                    "with --si, --si-hevc or --rate100")
    ap.add_argument("--size", choices=BEYOND_SIZES + ("6912x2880",), help="6912x2880 (2.4:1, the whole 3:2 sensor squeezed vertically; NTSC or PAL), or PAL only "
                    "(the FX2 kit's pull request 18, ported 2026-12-01; NOT YET RUN ON AN A7C II): open gate BEYOND 5.7K, XAVC S 4K 25p at 300 Mbps in this size, in "
                    "place of the 4K / --real57 state. 6144x4096 and up: record 100M 4:2:0 8-bit")
    ap.add_argument("--rate100", action="store_true", help="5.7K: the encoder step at the menu's own bit rate instead of 300 Mbps on the 100M settings")
    ap.add_argument("--no-meta", action="store_true", help="the encoder step without the MP4 header size: the headers say 3840x2160 as the camera's own (4K: ogfile2560_hs_s_c2_v1; 5.7K: ogfile57r300_c2_v1)")
    ap.add_argument("--cycle", action="store_true", help="add the C2 preview cycle (step 6): in movie mode C2 steps the rear screen 3:2 -> 2:1 -> "
                                                         "2.4:1 -> 3:2. An option since 2026-11-29 (reported not working on the A7C II)")
    ap.add_argument("--no-cycle", action="store_true", help="without the C2 preview cycle: C2 keeps its own function in movie mode (the default; "
                                                            "with --putback: do not put step 6 back)")
    ap.add_argument("--no-lcd32", action="store_true", help="leave out the rear-screen steps: live view squeezed in a 16:9 letterbox")
    ap.add_argument("--dsq-menu", action="store_true", help="one more step at the end: the De-Squeeze Display menu item (MENU > Display Option, "
                                                            "movie and stills) with 3:2, 2:1, 2.25:1, 2.39:1, 2.55:1, 1.33V, 1.5V, 1.6V, 1.7V and a "
                                                            "custom key (dsqmenu_c2_v1); needs the rear-screen step (not with --no-lcd32). With "
                                                            "--putback: the menu's put back first (choose 3:2 in it before)")
    ap.add_argument("--big6", action="store_true", help="one more step at the very end: Sony's HOME function on the movie custom keys (MENU > Setup > "
                                                        "Custom Key, movie, a key other than C2 > HOME), which opens Sony's Big 6 Home Screen (big6_c2_v1; "
                                                        "works on an A7C II). With --putback: Big 6 is put back first")
    ap.add_argument("--big6-only", action="store_true", help="apply only the Big 6 step (on its own or on top of an open-gate state)")
    ap.add_argument("--big6-putback", action="store_true", help="put back only the Big 6 step")
    ap.add_argument("--ddx-fix", action="store_true", help="open-gate dead/hot-pixel fix (ddxbase_a7cii_v1, Issue #12): two atomic RAM-only steps "
                                                           "(cave at 0xc2ff40, then single commit word at 0x8dfc24) redirecting open-gate DDX lookup to "
                                                           "Sony's full-sensor 0x8000 BASE list. OFFLINE-EMULATED ONLY — NOT YET RUN ON AN A7C II")
    ap.add_argument("--ddx-fix-only", action="store_true", help="apply (or with --putback, put back) only the open-gate dead/hot-pixel fix (2 atomic steps)")
    ap.add_argument("--ibis-roll-lock", action="store_true", help="4-Axis Anamorphic IBIS Roll Lock (ibisroll_c2_v1): 5 Thumb-2 words in cpapp-b.bin RAM to disable "
                                                                  "Roll IBIS compensation while keeping Pitch, Yaw, X, and Y active. OFFLINE-EMULATED ONLY — NOT YET RUN ON AN A7C II")
    ap.add_argument("--ibisroll-only", action="store_true", help="apply (or with --putback, put back) only the 4-Axis Anamorphic IBIS Roll Lock (1 step)")
    ap.add_argument("--shutterangle3-only", action="store_true", help="apply (or with --putback, put back) Shutter Angle 3 (shutterangle3_c2_v1, 180-deg shutter angle)")
    ap.add_argument("--cineei-only", action="store_true", help="apply (or with --putback/--check, put back or check) Cine EI / Base ISO (800/3200) / Exposure Index (3 steps: cineei2, ceiiso, bkclamp3)")
    ap.add_argument("--ff4k60-58k50-only", action="store_true", help="apply Uncropped FF 4K 60p/50p + 3.5K 60p OG + 3.5K HD + 5.8K PAL 50p (4 atomic RAM-only steps; OFFLINE-EMULATED ONLY)")
    ap.add_argument("--ff4k60-58k50-putback", action="store_true", help="put back the 4 ff4k60_58k50 RAM-only steps in reverse order")
    ap.add_argument("--putback", action="store_true", help="put the state back step by step instead of a cold boot (the screen preview must be at 3:2); "
                                                           "one USB session per step, with a replug in between")
    ap.add_argument("--replug", action="store_true", help="the old way: each step in its own USB session, with an unplug and replug of the "
                                                          "cable in between. Without it every step goes in ONE USB session (since 2026-11-29)")
    ap.add_argument("--ntsc", action="store_true", help="the camera's NTSC/PAL Selector is on NTSC (24p); without --ntsc or --pal the script asks")
    ap.add_argument("--pal", action="store_true", help="the camera's NTSC/PAL Selector is on PAL (25p, XAVC S 4K): step 2 is the design for drive mode 0x880")
    ap.add_argument("--dry-run", action="store_true", help="show what each step would send, on a simulated camera; nothing is sent")
    ap.add_argument("--selftest", action="store_true", help="run each step's self-test on a simulated camera; nothing is sent")
    ap.add_argument("--ack-cold-boot-recovery", action="store_true",
                    help="acknowledge a 10-second battery-out cold boot and clear an eligible recovery lock; pre-mutation identity locks require --recheck-recovery")
    ap.add_argument("--recheck-recovery", action="store_true",
                    help="diagnostic only: run a zero-write read-only file inspection on a pre-mutation BODY_IDENTITY_UNVERIFIED lock (retains the lock)")
    ap.add_argument("--require-bk4-identity", action="store_true",
                    help="experimental (default off): require unverified normal-mode 0x7A + service BK4 two-bank identity binding")
    ap.add_argument("--remove-library", metavar="SHA256", help="a libJit.so left on the camera's service partition that is none of this kit's: delete it first, "
                                                               "only if its SHA-256 is this (a library of this kit is deleted without being named)")
    args = ap.parse_args()
    global REMOVE_LIBRARY
    if args.remove_library:
        if not re.fullmatch(r"[0-9a-fA-F]{64}", args.remove_library):
            raise SystemExit("--remove-library takes the 64 hexadecimal digits of the file's SHA-256 (the stopped run prints them). Nothing was sent.")
        REMOVE_LIBRARY = args.remove_library.lower()
    if args.size and args.real57:
        raise SystemExit("--size and --real57 do not go together. Nothing was sent.")
    beyond = args.size in BEYOND_SIZES
    if beyond and (args.rate100 or args.no_meta):
        raise SystemExit("--rate100 and --no-meta do not go with these sizes: they have one encoder step (300 Mbps, headers at the real size). Nothing was sent.")
    if args.size == "6912x2880" and args.rate100:
        raise SystemExit("--rate100 does not go with 6912x2880 (--no-meta gives the classic step with the menu's bit rate). Nothing was sent.")
    if beyond and args.ntsc:
        raise SystemExit("--size %s is for a camera set to PAL (XAVC S 4K 25p, drive mode 0x880): the sensor steps of these sizes exist for PAL only. Nothing was sent." % args.size)
    st = STATES[("beyond-" if beyond else "size-") + args.size if args.size else "real57" if args.real57 else "default"]
    steps, formats, size = st["steps"], st["formats"], st["size"]
    if args.cycle and (args.no_cycle or args.no_lcd32):
        raise SystemExit("--cycle needs the rear screen at 3:2 and does not go with --no-cycle or --no-lcd32. Nothing was sent.")
    if args.cycle and CYCLE is None:
        raise SystemExit("This kit has no C2 preview-cycle step. Nothing was sent.")
    if args.no_lcd32:
        steps = [x for x in steps if x not in (LCD_32, CYCLE)]
    include_cycle = args.cycle or (args.putback and not args.no_cycle and has_completed_cycle_apply())
    if not include_cycle:         # 2026-11-29: the C2 cycle is an option (reported not working); default --putback gates on completed apply
        steps = [x for x in steps if x != CYCLE]
    if args.no_meta:
        steps = [{ENC_HS_S_META: ENC_HS_S, ENC_57_META: ENC_57_300, ENC_69_V4: ENC_69}.get(x, x) for x in steps]
    if args.rate100:
        steps = [ENC_57 if x in (ENC_57_300, ENC_57_META) else x for x in steps]
    if sum(bool(x) for x in (args.si, args.si_hevc, args.hevc25)) > 1:
        raise SystemExit("--si, --si-hevc and --hevc25 do not go together: one codec choice. Nothing was sent.")
    if args.si or args.si_hevc or args.hevc25:
        at = next((i for i, x in enumerate(steps) if x in (ENC_HS_S_META, ENC_HS_S, ENC_57_META, ENC_57_300, ENC_57, ENC_69_V4, ENC_69) + tuple(e for _p, _o, e in BEYOND.values())), None)
        if at is None:
            raise SystemExit("This state has no encoder step to put the codec step after. Nothing was sent.")
        if args.hevc25:
            if args.ntsc:
                raise SystemExit("--hevc25 is for a camera set to PAL (XAVC S 4K 25p): on NTSC XAVC HS 4K records HEVC already. Nothing was sent.")
            if args.rate100:
                raise SystemExit("--hevc25 does not go with --rate100 (the 300 Mbps encoder steps carry the HEVC edit-list and size sites it needs). Nothing was sent.")
            if args.size in BEYOND_SIZES and not REC_422[args.size]:
                raise SystemExit("--hevc25 changes XAVC S 4K 4:2:2 10-bit only, and %s records 4:2:0 8-bit (AVC at 100M): it would do nothing there. Nothing was sent." % args.size)
            steps = steps[:at + 1] + [HEVC25] + steps[at + 1:]
            formats = "XAVC S 4K"
            st = dict(st, formats="XAVC S 4K", notes=st["notes"] + [
                "HEVC at 25p: XAVC S 4K 25p 4:2:2 10-bit records HEVC (H.265) (140M; also 100M). Do not use XAVC S 4K 24p at 200M or 280M, 4:2:2 at 30p / 50p / 60p, or change",
                "the file format or the frame rate while it is applied. It ran on a PAL FX2 (stock picture and 5.7K); NOT YET RUN ON AN A7C II."])
        else:
            kind = {"3840x2560": "2560", "5760x3840": "57"}.get(st["size"])
            if kind is None or args.size:
                raise SystemExit("--si and --si-hevc go with the 3840x2560 and 5760x3840 states (not with --size). Nothing was sent.")
            if args.si_hevc and (args.no_meta or args.rate100):
                raise SystemExit("--si-hevc does not go with --no-meta or --rate100: its MP4 track takes the real size from the encoder step's header sites. Nothing was sent.")
            add = {("si", "2560"): SI_2560, ("si", "57"): SI_57, ("hevc", "2560"): SIH_2560, ("hevc", "57"): SIH_57}[("hevc" if args.si_hevc else "si", kind)]
            steps = steps[:at + 1] + [add] + steps[at + 1:]
            formats = "XAVC S-I 4K"
            st = dict(st, formats="XAVC S-I 4K", notes=st["notes"] + (
                ["XAVC S-I 4K is recorded as HEVC (H.265) with I pictures only: every frame a sync sample, Sony's 300 Mbps figure (not the menu's 240M / 250M), a rate-control",
                 "pulse about every tenth frame. Set File Format XAVC S-I 4K (24p 240M / 25p 250M). A V90 card. The A7 IV's 5.7K one ran (F1017); NOT YET RUN ON AN A7C II."]
                if args.si_hevc else
                ["XAVC S-I 4K (All-Intra, AVC 4:2:2 10-bit) is set up as well as XAVC HS 4K and XAVC S 4K. Set File Format XAVC S-I 4K (24p 240M / 25p 250M). A V90 card.",
                 "The A7 IV's 5.7K step ran (F1014); NOT YET RUN ON AN A7C II."]))
    if args.ddx_fix:
        steps = steps + [DDX_CAVE, DDX_COMMIT]
        st = dict(st, notes=st["notes"] + DDX_NOTES)
    if args.ibis_roll_lock:
        steps = steps + [IBISROLL]
        st = dict(st, notes=st["notes"] + IBISROLL_NOTES)
    if args.dsq_menu:                                                     # 2026-11-29 (kit 0.8): the De-Squeeze Display menu, last
        if DSQ_MENU is None:
            raise SystemExit("This kit has no De-Squeeze Display menu step. Nothing was sent.")
        if LCD_32 not in steps:
            raise SystemExit("--dsq-menu needs the rear-screen step lcdfill_c2_v2 (do not combine it with --no-lcd32). Nothing was sent.")
        steps = steps + [DSQ_MENU]                                       # after the screen (and the cycle): it drives the lines step 5 sets up
    if args.big6:                                                         # 2026-12-06 (kit 1.1): Big 6, last: nothing depends on it
        if BIG6 is None:
            raise SystemExit("This kit has no Big 6 step. Nothing was sent.")
        steps = steps + [BIG6]
        st = dict(st, notes=st["notes"] + BIG6_NOTES[:3] + BIG6_NOTES[4:])
    if args.ntsc and args.pal:
        raise SystemExit("--ntsc and --pal do not go together. Nothing was sent.")
    replug = args.replug or args.putback                                  # the put-back keeps its own way: one session per step
    if args.dry_run or args.selftest:
        steps = for_family(steps, "PAL" if args.pal or st.get("pal_size") or args.hevc25 else "NTSC")
        return offline("--dry-run" if args.dry_run else "--selftest", putback_steps(steps) if args.putback else steps, one=not replug)

    say(st["title"] if not args.putback else "Put back the open-gate state of the Sony A7C II, step by step")
    say("-" * 78)
    family = "PAL" if args.pal or st.get("pal_size") or args.hevc25 else "NTSC" if args.ntsc else ask_family()
    steps, rate = for_family(steps, family), RATE[family]
    if args.putback:
        steps = putback_steps(steps)
    if family == "PAL":
        formats = "XAVC S 4K"
    say()
    say("A FIELD TEST KIT: the A7 IV's working state rebuilt for the A7C II's firmware 2.01. On A7C II cameras so far: the 4K and 5.7K")
    say("states recorded on a contributor's camera, and a user reports the De-Squeeze Display menu works. Every step checks that the")
    say("camera's memory holds exactly the A7C II 2.01 stock bytes before it writes, and writes nothing otherwise.")
    say()
    say("This writes TEMPORARY settings into the camera's memory, in %d steps (%s). Nothing is" % (
        len(steps), "one USB session per step, with a replug in between" if replug else "all in ONE USB session"))
    say("written to flash. A cold boot (battery out for 10 seconds) removes all of it.")
    if DSQ_MENU in steps:
        say("With the De-Squeeze Display menu, one camera setting can change: if Sony's own (hidden) De-Squeeze Display setting is on, the")
        say("first choice in the menu turns it Off through Sony's own code (it is normally Off already). That one setting is kept.")
    say()
    if not args.putback:
        say("Before you start:")
        say("  1. The camera is set to %s: in the menu, set File Format to %s and the frame rate to %s." % (family, formats, rate))
        say("     Full frame (APS-C/Super 35 off), 4K, not S&Q.")
        say("  2. Cold boot the camera: power off, battery out for 10 seconds, battery in.")
        say("  3. Turn it on with the Still/Movie/S&Q switch on STILLS (not movie).")
        if CYCLE in steps:
            say("     For the C2 preview cycle nothing needs setting: in movie mode the C2 key itself is taken over (whatever it is")
            say("     assigned to); in stills C2 works as before.")
        if DSQ_MENU in steps:
            say("     The last step adds the De-Squeeze Display menu item (a user reports it working). Nothing needs setting for it; if it")
            say("     stops, the steps before it stay applied and work without it.")
        if BIG6 in steps:
            say("     The Big 6 step (last) adds HOME to the movie custom keys; if it stops, the steps before it stay applied and work.")
        say("  4. Connect the USB cable. USB Connection Mode: Mass Storage.")
        say()
        say("While it is applied:")
        say("  - Only %s at %s records properly. Do NOT record in another 4K format or" % (formats, rate))
        say("    frame rate, and stay in full-frame 4K: do not switch to HD, S&Q or to APS-C/Super 35")
        say("    (a mode that is not set up can stop the camera responding; it then needs a cold boot).")
        for line in st["notes"]:
            say("  - " + line if line[:1].isupper() else "    " + line)
        say("  - Do not change the NTSC/PAL Selector while it is applied.")
        say()
    else:
        say("Before you go on: the camera must still hold the state this script applied in this power-on. Press C2 in movie mode until")
        say("the preview is back at 3:2, then switch to stills and connect USB. (A cold boot does the same in one go.)")
        if any(s[1] == "dsqmenu_c2_v1" for s in steps):
            say("With the De-Squeeze menu (--dsq-menu): choose 3:2 in it first (MENU > Display Option > De-Squeeze Display); its put")
            say("back is the first step.")
    check_libraries(steps)
    shown = input("Type the firmware version the camera shows (Menu > Setup > Version): ").strip()
    if shown != FIRMWARE:
        raise SystemExit("This is only for A7C II firmware %s. Nothing was sent." % FIRMWARE)
    if input("Type YES to write these temporary settings to the camera: ").strip() != "YES":
        raise SystemExit("Not confirmed. Nothing was sent.")

    clear = last_result_sha()
    if not replug:
        one_session_apply(steps, shown, family, clear)
    for n, (level, design, sha, facts_key, what) in enumerate(steps if replug else (), 1):
        try:
            ready = wait_for_drive(first=(n == 1))
        except KeyboardInterrupt:
            ready = False
        if not ready:
            say()
            say("STOPPED before step %d: the camera did not show as a USB drive." % n)
            if n > 1:
                say("Steps 1 to %d are in the camera's memory, the rest are not. Do not record like this." % (n - 1))
                say(COLD_BOOT)
            raise SystemExit(1)
        ok, text, got = run_step(n, len(steps), level, design, sha, facts_key, what, shown, clear)
        clear = got or clear
        if not ok:
            say()
            say("STOPPED at step %d: %s." % (n, text))
            if design in ("dsqmenu_c2_v1", "big6_c2_v1") and level == 37:   # the menu / Big 6 step, last: the open gate before it stays and works
                menu_hint((level, design), n, text)
                raise SystemExit(1)
            say("The settings are NOT complete. Do not record like this.")
            if args.putback and (level == 17 or design == "dsqmenu_c2_v1"):
                menu_hint((level, design), n)
            if n == 1 and "nothing is written" in text and not args.putback:
                say("Step 1 only works straight after a cold boot with the camera on stills, before movie mode has been used.")
            if level == 5 and "holds neither" in text:
                say("Step 2 was run for a camera set to %s and the camera's stored sensor record is not the expected one. Check Menu > Setup >" % family)
                say("Area/Date > NTSC/PAL Selector, and that the camera is an A7C II on firmware %s. Nothing of step 2 was written." % FIRMWARE)
            say(COLD_BOOT + " Then start again from the list at the top. Please send the newest folders in camera_private.")
            raise SystemExit(1)
        say()
        say("Step %d: %s." % (n, text))

    say()
    say("=" * 78)
    say("ALL %d STEPS ARE IN PLACE." % len(steps) if not args.putback else "ALL %d STEPS ARE PUT BACK: the camera is stock again." % len(steps))
    say("=" * 78)
    if args.putback:
        if any(s[1] == "dsqmenu_c2_v1" for s in steps):
            say("The De-Squeeze menu is put back: the item is hidden again. A custom key set to it does nothing now.")
        if any(s[1] == "big6_c2_v1" for s in steps):
            say("The Big 6 step is put back: HOME has left the movie custom-key lists. A key set to it does nothing now.")
        return
    say("Now:")
    say("  1. Unplug the USB cable. Do not power the camera off.")
    if LCD_32 in steps:
        say("  2. Switch to movie. The rear screen should show the full-height picture at 3:2, filling the screen, with the focus frames.")
    else:
        say("  2. Switch to movie. The rear screen shows the full-height picture, squeezed.")
    if CYCLE in steps:
        say("     Press C2 to step the rear screen 3:2 -> 2:1 (1.33x) -> 2.4:1 (1.6x) -> 3:2 (say what each press shows).")
    if DSQ_MENU in steps:
        for line in MENU_LINES:
            say(line)
        if CYCLE in steps:
            say("     In movie C2 still steps 3:2 / 2:1 / 2.4:1 (the movie preview only). After 2.25:1, 2.55:1 or a V choice a C2 press")
            say("     does nothing until 3:2, 2:1 or 2.39:1 is chosen in the menu.")
    if BIG6 in steps:
        say("     Big 6 (works on an A7C II):")
        for line in BIG6_NOTES[:3]:
            say("       " + line)
    say("  3. Record a few seconds in %s at %s, stop, and play the clip back. The file should be %s." % (formats, rate, size))
    say()
    say("Please report (a field test): does it record; the clip's size and frame rate (MediaInfo); does the picture")
    say("show the whole sensor height (compare with a photo); the rear screen in movie mode; what C2 does; anything odd.")
    if DSQ_MENU in steps:
        say("  - The De-Squeeze menu: is the item there (movie and stills), what each choice shows on the rear screen, and does a custom")
        say("    key set to it open the choices.")
    if BIG6 in steps:
        say("  - Big 6: does a movie key set to HOME open the Big 6 Home Screen, what each tile shows, and does the key close it.")
    say("  - Power-off, a restart or a cold boot removes the settings; run this again to get them back.")
    say("  - If the camera misbehaves and will not respond: " + COLD_BOOT)


if __name__ == "__main__":
    main()
