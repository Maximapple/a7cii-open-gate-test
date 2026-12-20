# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>
# Copyright (C) 2026 Maximapple (contributor; see NOTICE)
"""Sony A7C II (ILCE-7CM2) firmware 2.01: run ONE pinned write library of the A7C II open-gate kit (A7C II port, 2026-11-24).

  python -I -B c2_level_run.py --go --level <L> --design <name> --firmware-shown 2.01 --library-sha256 <the pinned hash>
  python -I -B c2_level_run.py --dry-run | --selftest --level <L> --design <name>

It is the A7 IV runner (ct6_level1_run.py: the fixed packet list and guard, the simulated camera, the session steps, the result
reader) with the A7C II's libraries and pins, its firmware version, and the simulated camera's helper answering with a canned result
(the libraries themselves were run against a model A7C II by helper_c2/emu_c2_write.py). open_gate_apply_c2.py runs it once per step.

The libraries are the A7 IV helper's write levels (helper/readcheck.c) built with the A7C II's tables (helper_c2/build_c2_write.sh).
Each refuses to write unless every byte it will change, and its guards, hold the A7C II 2.01 stock values: on any other camera or
firmware it writes nothing. DeviceInfo.xml is byte-identical on the A7 IV 6.02 and the A7C II 2.01, so the known-answer read does
not tell them apart; the libraries' own checks do.
"""
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "CT1_usb_first_contact"))
sys.path.insert(0, str(HERE))
import ct1_common as c  # noqa: E402
import ct6_level1_run as R  # noqa: E402

FIRMWARE, MODEL = "2.01", "ILCE-7CM2"
KIT_VERSION = "1.1"                                     # shown by every launcher, the desktop window and the app (versionName)
KIT_BUILD = "bd37771995275bc46bb0bc73f8932905"          # this kit's build id: printed in the banner and written into every session's manifest.json
CREDIT = ["A7C II open gate test kit %s (build %s) - Copyright (C) 2026 Arcane Lantern, https://github.com/ArcaneLantern" % (KIT_VERSION, KIT_BUILD),
          "GPL-3.0-only with additional terms (see NOTICE). No warranty: patching a camera is at your own risk."]
# (level, design) -> SHA-256 of libJit_c2_level<level>_<design>.so in helper_c2 (build_c2_write.sh prints them)
PINS = {
    (13, "dmmwb4688_c2_v1"): "de6403f9c3fcb81bb751c74866433e154513bd89269066ad123acd37efb8b00e",
    (14, "dmmwb4688_c2_v1"): "92e8557dcd4caa3a4e868639b4824e6bed29b71c12cec5955c6c492026c4dec6",
    (5, "ogsq_c2_v1"): "ad5a6eebdd5c5486dc5d16a5a53b4425c44d22374153daacd87e7fad81b94153",
    (6, "ogsq_c2_v1"): "4b016996f460da15ab9cd1e55c09dd709792bbc3c5f01e4c1a86bf6ebcdd5ff0",
    (5, "og57n_c2_v1"): "3ef3e13dd50d23bfc30a374bfc8f42aa7bc4884f2f7b6056f9a5345a78befb65",
    (6, "og57n_c2_v1"): "47dd4be4f1439eca28154456341dd5ab7bf8b9435322aa097ce97b168988dfec",
    (5, "ogsq880_c2_v1"): "b924fe09e74c69176f3786678976e2073f5bf3a195c482dc72c16312450d0a73",
    (6, "ogsq880_c2_v1"): "8e552d4da3b0440b72d7a55bce6462074ce261f345190ce8dbdd8ab784195ff1",
    (5, "og57n880_c2_v1"): "b5af7af4aaf9b45e151d18ca09131fd31f15ad8b3e5db7b3816ad4f8c49bf082",
    (6, "og57n880_c2_v1"): "a6e1f2bc182c00a7c7d8142da7175434596c98fabb4c476c512bc57a5ebc6904",
    (16, "outsz2560_c2_v1"): "a8b391809475f3742c05935970328677bd210e8ae69edc82f42355f032e83dc3",
    (17, "outsz2560_c2_v1"): "3925b3cd6afcd7138117bdf098c1f832f2d2bc077ca912a1ba27a7646dd32be2",
    (16, "og57cp_c2_v3"): "3b22b7cff09c1420099a79cfaf16ed8d8cdb65b6860401ab6e786c0ada4dedf2",
    (17, "og57cp_c2_v3"): "209e046c47f9e0add8c2f9463fd6fc3e5f18a7606181a6e9684ce72a40772d05",
    (16, "lcdfill_c2_v2"): "4f0903afb480622e558ca163f0a07ac31d922e35b91cc30c1131cf8c81a90dfe",
    (17, "lcdfill_c2_v2"): "1ff0f53b1505212b0704bc1db6af3866c583da7488cfbb943e3e08700be9abb9",
    (19, "ogfile2560_hs_s_c2_v1"): "b00a8a6ac52d44f513568f1ffa29df5330965ab46c29dab058110298cf5c233a",
    (20, "ogfile2560_hs_s_c2_v1"): "8c11be5a3da84069ee9acbee636c7104934a7ddcde74cfb6b00919b989aeffdb",
    (19, "ogfile57r300_c2_v1"): "736407c4b08677eee3315fa06e06480430f25811432d9837c303fdbb2545e21b",
    (20, "ogfile57r300_c2_v1"): "e84ddbb014041f301c45c9af6ef3e83fbeed5ca8212eacf8c7fedcfb49e66a58",
    (19, "ogfile57_c2_v1"): "d6f67cfe7d78ec5f5ccca2591ce2f4de263096a8dba644fd8c3d01b80198b12f",
    (20, "ogfile57_c2_v1"): "2639d39605249ebde472c1866c72cf62ef950220e41890027c8f9c67f131e98b",
    # 2026-11-25: the A7 IV's metadata fix (F987/F989): the MP4 headers (tkhd, stsd, Sony's PROF) state 3840x2560 / 5760x3840. The 5.7K step is the
    # A7 IV's ogfile57r300m1_v4 (also I and P pictures only, F981/F986, and the HEVC edit list at 0). build_ogfile.py / build_og57.py --meta --build a7c2_201.
    (19, "ogfile2560_hs_s_c2_v2"): "d2187e06bd17ac3befc8b9a26802e84c46f388d4de2a7c5aa54da11d58893839",
    (20, "ogfile2560_hs_s_c2_v2"): "0e1a536e28344b4eecd5792591b43a068f52f54889f2122004dd12ed3e2feb2d",
    (19, "ogfile57r300m1_c2_v4"): "352829b1dd5eb85c3b7b67a37b496b4cff8c5935d5f846e39c4fd2f32bc49b44",
    (20, "ogfile57r300m1_c2_v4"): "1cb2149c38aea617514bf299534724d265811d78bdf96fc844dcfe089568a37f",
    # 2026-12-01 (session BEYOND; build/build_og_beyond57k.py, modding/OGBEYOND57K_PORT.md): open gate beyond 5.7K on a camera set to PAL, the five sizes of the
    # FX2's pull request 18 (5760x4224, 6144x3968, 6144x4096, 6528x4224, 6528x4288): sensor step (levels 5/6, og57n880_c2_v1 with the size's two first-stage
    # records, drive mode 0x880), output step (levels 16/17: og57cp_c2_v3 with the size and, from 6144x4096 up, the three key-0x5f2 output units enlarged),
    # encoder step (levels 19/20: ogfile57r300m1_c2_v4 at the size). helper_c2/build_c2_beyond57k.sh; emulated by emu_c2_write.py. Not run on an A7C II.
    (5, "og5760x4224n880_c2_v1"): "fc8e8031438ee9c584df00ae575bd6d4b169fbbbd869ae4cfbfd7906857e9ba1",
    (6, "og5760x4224n880_c2_v1"): "88a62ec17570361e5e10d7944523654e9e940a65c6c3c0b816bf6c750a506034",
    (16, "og5760x4224cp_c2_v1"): "2d906204d2c4b2a4a718b157b60557f273ae944a2138350d7385d5e74823b5f2",
    (17, "og5760x4224cp_c2_v1"): "d7e3f89204d4edba91e571eff9026dba12860eaea70a7b4869ae6d3adbf0b1ed",
    (19, "ogfile5760x4224_c2_v1"): "4f924ac97b5dc2f25135cf176d14c9e122db11e90dc077cc8d0b76ea046defae",
    (20, "ogfile5760x4224_c2_v1"): "81d0c03ced04a33dbc7d73a6f1297550d1c08f859047ab2bb5339ec826cc68f9",
    (5, "og6144x3968n880_c2_v1"): "d49be0573eab5186f7657ae45baf2ad50e4bcd1963df86cd40b6d2e90e44ab04",
    (6, "og6144x3968n880_c2_v1"): "77a9fae964b869ba1eea8c71ddca3f37468345ffaba64a08cc1421b1181b0025",
    (16, "og6144x3968cp_c2_v1"): "68e480c8f5a566b6d28a64c3f845f0a672569d8fe9987dd4886907b89148fd9d",
    (17, "og6144x3968cp_c2_v1"): "3979adca290cc9ede8aded0889af0c8882e3e75c358ef8cb4162aae0ed953cd7",
    (19, "ogfile6144x3968_c2_v1"): "6478daa8cff8dc18b7db5081ed4a507f81dfd1dc4a4c53d3c62182c65c31b41d",
    (20, "ogfile6144x3968_c2_v1"): "10d82b8defbee941b7d149beaa3fe3526dac0056ed6647627b380d9b52655705",
    (5, "og6144x4096n880_c2_v1"): "69e652a5c33636cfa0e3e0d58b77512ed4ca29e9913ad0dc81acb5d46c852da9",
    (6, "og6144x4096n880_c2_v1"): "c861b4caf525c66a2f73a8f37f719b914b7c5252c7a7a36b9e44fb0aea7683a7",
    (16, "og6144x4096cp_c2_v1"): "4e72f248e4d07a990e8072586626fe0eb038068e277038eda74a5d46b183fdda",
    (17, "og6144x4096cp_c2_v1"): "9b58966b3e70ea5c70992d7f4722e0c13367f5a47376b9ebda12850ea6cbd0be",
    (19, "ogfile6144x4096_c2_v1"): "2089f44b21e5dc7b73e34e6f2934b10b519e407ac0453ef29f40966645af6aed",
    (20, "ogfile6144x4096_c2_v1"): "fac1de831d43be65bc77526ec7f397e631ded7c1c1fe9076c18a5c6d308d81ad",
    (5, "og6528x4224n880_c2_v1"): "ef9f7bfb61d6a0b0db5b3ed1d7d46d795e8ce8092343d9e471b9ddcf22efa814",
    (6, "og6528x4224n880_c2_v1"): "88d8c0f685901b108d56f0cae1e8dd713a57799a6f8bca048df41e86a94f956d",
    (16, "og6528x4224cp_c2_v1"): "f9eaeee66301c7e4ad93464e121fb1e0cea44fdd6685f0803e656d6b0e4d4546",
    (17, "og6528x4224cp_c2_v1"): "7d8e68719a08085658ff48e65cc5ae35074b558c452bbfaaaf1015f9c5a65c79",
    (19, "ogfile6528x4224_c2_v1"): "393f02ba7f55fdcb2be70562a7708012dc7a1d67403c4618d1409826a149df30",
    (20, "ogfile6528x4224_c2_v1"): "27c8daebe4e6ce70554a26e5b282bacd1fcb2e83f7d5e2ff3706f736b7ea77c2",
    (5, "og6528x4288n880_c2_v1"): "490787b97e7aa60118d9fcac780b84d892517b06bbf15f2bc8b3f0dc7856ee19",
    (6, "og6528x4288n880_c2_v1"): "60c9d60419c27e9e709effa93f9a64cd1202b56ee99bb04b52405367b492cd90",
    (16, "og6528x4288cp_c2_v1"): "b691e9ef019769e0c177e2faaa4519d47300957d7cd17a5a304007442aee0aaa",
    (17, "og6528x4288cp_c2_v1"): "34c2fb4c9bb3ca946034211da819b56fb1296d3dc2ce4ee227f7fe0c1ad1f9aa",
    (19, "ogfile6528x4288_c2_v1"): "ab4e90520c98ee8458f1b1be6387ff0416c380086940b80408628f4aaead6a40",
    (20, "ogfile6528x4288_c2_v1"): "f9b7c14bdd5f7a5e9c88aafdf64f8d5914093fd54579a48a728eca024f4a7756",
    # the C2 preview routine in appFw.so (build/build_lcdcycle_c2.py; its cave is in .rela.dyn: modding/A7C2_PORT_LCDCYCLE.md)
    (19, "lcdcycle_c2_v1"): "15f0bcacb624779a3009c83f67ff732b87fcb4da5d0c39359db9d9cd35c3b1a3",
    (20, "lcdcycle_c2_v1"): "c5006d19529ad9bc30c7216dd4e5f02695bc8f01a509a0ec7caf21f434f5a212",
    # 2026-11-29, M2 of modding/A7C2_PORT_DSQMENU.md: the De-Squeeze Display menu (the A7 IV's dsqmenu_v7: nine choices, movie and stills, a
    # custom key), design dsqmenu_c2_v1 from build/build_dsqmenu_pp.py --build a7c2_201; levels 36 (check, read-only), 37 (apply), 38 (put
    # back), built from the unchanged helper/readcheck.c by helper_pp/build_pp.sh, emulated by helper_pp/emu_pb_pp.py. Not run on a camera.
    (36, "dsqmenu_c2_v1"): "45efddcdf873528487fb5c83e0c6679c25a7787713cd0c1c597d4e8663416649",
    (37, "dsqmenu_c2_v1"): "b4ba9b212ae5092af055b3762d780b96ce2202cf22ec6d3240dda3b1a96fd5e3",
    (38, "dsqmenu_c2_v1"): "28b68dbbe5a0c438309fa27c0a42cdfa57ec4b036baf26e7a1cec79fdc32dc53",
    # 2026-12-06 (kit 1.1; the owner: "Port the Big 6 menu to the A7siii, A7rv, A7cii and A7cr repo's from the A7iv"): the A7 IV's big6_v1 (which
    # works on an A7 IV) as big6_c2_v1 from build/build_big6_bodies.py: Sony's HOME custom-key function on the A7C II's movie custom keys, three
    # key-type bytes of column 9 at 0x3ea2b7c, 0x3ea2b7d, 0x3ea2b81. Levels 36 (check), 37 (apply), 38 (put back), built from helper/readcheck.c
    # (-DPB_H), emulated 30/30 on the A7C II's own appFw.so. Not run on an A7C II. The libraries print the design's build id (DESIGN_BUILD).
    (36, "big6_c2_v1"): "2bc9ffc20508e2f7576d9ce818688056af0a5a631e7f5a39fcaa4fcf3c8bd87d",
    (37, "big6_c2_v1"): "fc88a81c5fbb14ce373391b29e5b02d83a0a68c6e902886fef10b45ce235d368",
    (38, "big6_c2_v1"): "8c9c8427a0e02ac380a64d183248ba6805c25273c0f0af4a6020552431592828",
    # 2026-12-01 (build/build_hevc25.py; modding/OGHEVC25_PORT.md): the FX2 repo's HEVC at 25p on PAL: appFw.so's two VideoParamComb words (XAVC S 4K 4:2:2
    # 10-bit `mov w0,#2` -> `mov w0,#7`: record 0x3574950, status 0x356d820), one level 19 step after the state's encoder step; level 20 puts both back.
    (19, "hevc25_c2_v1"): "6d79c8037b41f118aedc6970513033dea4fe783a2b6bfde4af89ddbd960f79d6",
    (20, "hevc25_c2_v1"): "aa7092976adda8dff9a217655b96c36de18a9bf36633248fb042ff9b8a4fbc19",
}
# 2026-12-01: the 6.9K state (6912x2880, 2.4:1, anamorphic-native; the A7 IV's F908 ran) on the A7C II, modding/OG69K_PORT.md. Sensor sides (NTSC mode
# 0x8c0 / PAL mode 0x880) from build/build_69k_designs.py, output size from build/build_ram_words_c2.py, encoder steps from build/build_og57.py
# --build a7c2_201 --raster 6912 2880 (ogfile69r300m1_c2_v4 = 300 Mbps, M = 1, HEVC edit list 0, MP4 headers 6912x2880; ogfile69_c2_v1 = the A7 IV's
# proven step on the A7C II's tables). Built by helper_c2/build_c2_write.sh, emulated by helper_c2/emu_c2_write.py. Not run on an A7C II.
PINS.update({
    (5, "ogan7008_c2_v1"): "e21c2b21df96e05c6420be460989d2ea7ef65e0f177d680d89a0aebc04b136d8",
    (6, "ogan7008_c2_v1"): "26409783c2a17a19dadac0d634ee8a946653abed974c4521a2d667ab34be9ecd",
    (5, "ogan7008_880_c2_v1"): "897d06a75b6caf1425860bdab0d2fff0120932eae1f5dbf8628c982d09109999",
    (6, "ogan7008_880_c2_v1"): "c12a81c0b3051caa9617952b68e7b024c15e69dd424e0da8e56567478d6e3448",
    (16, "ogan69cp_c2_v1"): "e514d07077573ffc9768e0744ce0ada4c4c8ee7d72e376caacab642f9ec9ead2",
    (17, "ogan69cp_c2_v1"): "a18598ef51d9b2a5c2190fa4fd2ee2a1bf3cdeb48c6479c62f942ab09dbc77e2",
    (19, "ogfile69r300m1_c2_v4"): "0ed65492ad1dc7500ec08770afa2a8926be6d8d4230536e28c2a41d2c9ac47e6",
    (20, "ogfile69r300m1_c2_v4"): "7df1f177aa30cd2292cdf50147156b6a6cb964d36a96a8448d40d3d93a7a0238",
    (19, "ogfile69_c2_v1"): "8bcd16c04c43ebf8ea66b7d88f4b2c8fea597ad0dea43236c753aaae72f98a79",
    (20, "ogfile69_c2_v1"): "ba3070c9b840a57abfcfa58ff28510838bec531e30da168250c477098e9f1ddb",
})
# 2026-12-01 (fork F2, modding/OGSI_PORT.md): XAVC S-I 4K as one more level 19 / 20 step after the state's encoder step (build/build_ogfile_si.py --build
# a7c2_201: ogfilesi2560_c2_v1 after ogfile2560_hs_s_c2_v2, ogfilesi57_c2_v1 after ogfile57r300m1_c2_v4), and the same as HEVC with I pictures only
# (build/build_ogfile_sih.py --build a7c2_201: ogfilesih2560p1_c2_v1, ogfilesih57p1_c2_v1; the A7 IV's ogfilesih57p1_v1 ran, F1017). Each HEVC step
# replaces the AVC step of its size (they share comb row 9, so level 19 refuses the second). Built by helper_c2/build_c2_write.sh, emulated by
# helper_c2/emu_c2_write.py and build/run_ogfile_sih_emu_ports.py --build a7c2_201. Not run on an A7C II.
PINS.update({
    (19, "ogfilesi2560_c2_v1"): "fbd1aebb8f0625ee387ff36771705674ed2148959458ee2299a1bc8fda6a0a46",
    (20, "ogfilesi2560_c2_v1"): "b430ebc2fe64d65e99b2ec4013d3c1a890797ddc2ac96a16f996f772e5ee1327",
    (19, "ogfilesi57_c2_v1"): "8f62e2feae696a067f7495a21485991050177d96e1163c8625f91b666966d02d",
    (20, "ogfilesi57_c2_v1"): "497e227b7bb69029b5d9107ecfe4920982a251bbb8b916a5c9311e7e2268ad15",
    (19, "ogfilesih2560p1_c2_v1"): "eea0a9460c22ea13eb238e4ff6f772fb2ccb218babc533551120d9caf1e8fd05",
    (20, "ogfilesih2560p1_c2_v1"): "714d83db63147c41abbbd51cba5c19cf1d299f96a278647ea960646b19113e1d",
    (19, "ogfilesih57p1_c2_v1"): "1094a819de207c25d21bc9339b6cf270f1ddb6d5b6f54c81ddf28bcce45d42aa",
    (20, "ogfilesih57p1_c2_v1"): "933125295c202d57533f4d96ec1594d307c3075b6f86d9f773ae3438700f60e4",
})
# ddxbase_a7cii_v1 (Issue #12, contrib/a7cii/ddxbase): open-gate dead/hot-pixel fix in cpapp-b.bin RAM.
# Atomic 2-step build: step 1 writes 39 Thumb-2 cave words into dead-zero .text tail 0xc2ff40..0xc2ffdc (ddxbase_cave_c2_v1);
# step 2 writes 1 single 4-byte-aligned commit word at 0x8dfc24 -> b.w 0xc2ff40 (ddxbase_commit_c2_v1) so open-gate
# 0x08c0/0x28c0/0x0880/0x2880 (rect_h > 3958) redirects its DDX lookup to Sony's full-sensor 0x8000 BASE list.
# Putback restores commit (level 17) FIRST, then zeroes cave (level 17).
# OFFLINE-EMULATED ONLY (21/21 Unicorn checks pass); NOT YET RUN ON PHYSICAL A7C II HARDWARE (mechanism hardware-proven on ZV-E1 2.02).
PINS.update({
    (16, "ddxbase_cave_c2_v1"): "5dd71d44a674da2b5ac348ee50ac3841ddb23fc00803e8eb0e2b54879e241cc7",
    (17, "ddxbase_cave_c2_v1"): "40fc4bcb1f9b7ab0166b7078af7dc1c96f7b02326e097f949243b4c70d878ded",
    (16, "ddxbase_commit_c2_v1"): "b6d5f1da925fb617f0c3c513a9c4208cbad42fc7a26d97045bbd5241a165016d",
    (17, "ddxbase_commit_c2_v1"): "508b7e444339a14a85dd2ba486ed38c2de2dcccb5d4a48d4bbaa678041504202",
})
# ibisroll_c2_v1 (contrib/a7cii/ibisroll): 4-Axis Anamorphic IBIS Roll Lock in cpapp-b.bin RAM (5 Thumb-2 words, 7 guards).
# Disables Roll IBIS compensation and zeroes reported Roll XY/angle while keeping Pitch, Yaw, X, and Y active.
# OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL A7C II HARDWARE (same mechanism hardware-proven on ZV-E1 / FX3).
PINS.update({
    (16, "ibisroll_c2_v1"): "bd386ac8668a85f01ca2314fb20f46acc88c619dc4e96eb07b3446738b44201b",
    (17, "ibisroll_c2_v1"): "f0b8ee47da9f7629b0a0d90985c2d323594d33b9dfdc0813e02927342b7dd5b4",
})
# FX2-style AWB priority & third-party lens AF filter bypass (cpapp-b.bin volatile RAM only; OFFLINE-EMULATED ONLY).
PINS.update({
    (16, "awbprio97_c2_v1"): "895aa48e362f5e55904d06d497c190454c31f91e18dca3b5e787dc03e73141f1",
    (17, "awbprio97_c2_v1"): "940611e6ac6f8d37e8a744af8f751fc55341af04d13c079b16810b4ea38689b4",
    (16, "awbprio88_c2_v1"): "f7dc79e0423e7e8f8c23acccd255dd0d2f051a14883b903593a59761ba7aa787",
    (17, "awbprio88_c2_v1"): "89e8a64c374ebb43445a941398d63ff5c5d1264122601a8522f345fec7450ad3",
    (16, "lensaf_c2_v1"): "018e68a5d39d02199392f551555aec53b85f35d357be1fa9e057a151254483ba",
    (17, "lensaf_c2_v1"): "91b957bd8b30963e213b7d1b81d428073bddb1af93dc6b2ba0374039e8ff5855",
    (16, "lutck_c2_v1"): "06aa80daf2f6b679e974478742675cdc1ee9c46634327596f53d175926549b8a",
    (17, "lutck_c2_v1"): "ffbe057e51629df80ceb5106d74e6509ce0918d6e947065f72b4350a3c910d90",
})

# shutterangle3_c2_v1 (contrib/a7cii/shutter3): lock-free dual-plane 180-deg shutter-angle OSD + unified set_shut_seq hook
# in appFw.so RAM (RX cave 0x01648000, RW .bss state 0x09880000). Built from helper/readcheck.c (levels 36 check, 37 apply, 38 putback).
# OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
PINS.update({
    (36, "shutterangle3_c2_v1"): "37789199ca0dd21c82f2fafbe7990da195e89fbbd0b081a964701fafc055e3de",
    (37, "shutterangle3_c2_v1"): "c7865209a6746cb0d60e979f0edeb438193d7a70ec3562b5d268e1c2b7662084",
    (38, "shutterangle3_c2_v1"): "59c84f7cb45e32c238915638923ff4687f56153b375468dc5be27e6dcebaac7e",
})
# Cine EI bundle (contrib/a7cii/cineei): cineei2_c2_v1 (RX cave 0x0164c008, undo 0x09882000), ceiiso_c2_v1 (PP class-map slot 0x5ce7238),
# bkclamp3_c2_v1 (Backup_write PLT clamp cave 0x0164d010, slots 0x09882200/0x09882208). Levels 36 check, 37 apply, 38 putback.
# OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.
PINS.update({
    (36, "cineei2_c2_v1"): "5995e36027f2f79299364cde71ce8a525c3b8c91397c13d5d5ded670b098c3dd",
    (37, "cineei2_c2_v1"): "5b3951859ff59d7db480c20cd57371bab468cc82f65a5bd5cdbcce91acb3cd4b",
    (38, "cineei2_c2_v1"): "1ac094f699499b7e2449e10354ca480069f0599bef346e8624e6f1130c481951",
    (36, "ceiiso_c2_v1"): "bae2b60450ea73821ebaef0ace98de32dc013dccd09d5b381588110dea376463",
    (37, "ceiiso_c2_v1"): "31f3f75a7d7a885fecd6eb4ad84b200d9d85e5ba368ef59dc0e2f085d41aa60f",
    (38, "ceiiso_c2_v1"): "2cbb2335684d31a81fe9cb754aebf16ac6d63228b52d1596172e287fc67b7805",
    (36, "bkclamp3_c2_v1"): "4046d78d8300f6780b1be6022b3484fb788db03c844080d114b0eb7c3aedce37",
    (37, "bkclamp3_c2_v1"): "1929eeceb69ba4b4146eb336e91b40f09efdb073ed5284d08b730dedb8dffb5a",
    (38, "bkclamp3_c2_v1"): "a7478be4b3de7016b802130c766b1855efb69b4a50d8a3fc25d609a79d29b15b",
})
# ff4k60_58k50_a7cii (Wave 3.3, contrib/a7cii/ff4k60_58k50; OFFLINE-EMULATED ONLY):
# Uncropped FF 4K 60p/50p (0x5002) + 3.5K 60p/50p OG + 3.5K HD (0xA6/A7/A8) + 5.8K PAL 50p (0x0882, 0xA9/AA).
# Four atomic RAM-only steps:
#   1) ff4k60_58k50_a7cii_cave_v1   (levels 16/17): 19 dead UART shell RX cave chunks + 16 B .bss.bound in cpapp-b.bin
#   2) ff4k60_58k50_a7cii_commit_v1 (levels 16/17): 62 Thumb-2 hook/branch words in cpapp-b.bin (zero BKID 0x00030072 NVRAM writes)
#   3) og35k_mpr_av_c2_v1           (levels 19/20): 17 av-cam.bin + 37 libmpr.so reloc/3456px words (requires 2025101101)
#   4) extfmt_c2_v1                 (levels 36/37/38): Extended Format UI in appFw.so (no sidecar flash writes)
PINS.update({
    (16, "ff4k60_58k50_a7cii_cave_v1"): "7d23cafa956bc2f0852ac0c1138bda397082105c2656b6fecf80d1fee1b1acbd",
    (17, "ff4k60_58k50_a7cii_cave_v1"): "c22019ebbaf7663ba3f9a45508b02c14e124f853b22178f760c5ca993d7dce06",
    (16, "ff4k60_58k50_a7cii_commit_v1"): "33e330669c4e99c517b353f796e54084014d1342303b25c3bf1a6cab56f5af61",
    (17, "ff4k60_58k50_a7cii_commit_v1"): "222bb3656a65012b0320496838c04145dd5572f246ca1420be240859420c2958",
    (19, "og35k_mpr_av_c2_v1"): "6822428a02083d1122b314c57d0180b48e0caa02a64d835f1aa765f0c32bbcc0",
    (20, "og35k_mpr_av_c2_v1"): "f0a3a227d16ec70ad423a9b9c4877c895c77112a881742a586241e79f1351a63",
    (36, "extfmt_c2_v1"): "6ecfe22d73042661d141acbaf948772fcac92758e3d7f0591ba7c0661c3cafb0",
    (37, "extfmt_c2_v1"): "ddba609759c12bd6e4af56adbb53421f6ee6b87b9bb07c432fc1c3cb4058dd05",
    (38, "extfmt_c2_v1"): "eadf546d670c89b7e0b693f1e4f2e2f999423536557a2a7d1a2f2768b526e094",
})
# The build id each level 36/37/38 library prints (the runner reports a library that prints another as not this kit's).
DESIGN_BUILD = {
    "big6_c2_v1": "42460d9012c60483c8755fa6bd3c1911",
    "extfmt_c2_v1": "a4fc82242818cc7f7a8d972c61c7b3ec",
}
C2 = HERE / "helper_c2"
# 2026-11-27, the FX3 kit's fix (2026-11-26): a session cut off after its write (camera restart, cable, Ctrl+C) leaves its library on the
# service partition, which is flash: it survives a cold boot, and every later step refused to go on. Every library of this kit is one a run
# may delete (R.KNOWN_LIBS) before it goes on; --remove-library names one more file by its SHA-256 (the stopped run prints it).
EXTRA_LIBS = {}
REMOVE_HINT = "run the launcher again with --remove-library and that SHA-256"


def library_file(level, design):
    return C2 / ("libJit_c2_level%d_%s.so" % (level, design))


def known_libs():
    out = {sha: "this kit's level %d library (%s)" % (level, design) for (level, design), sha in PINS.items()}
    out.update(EXTRA_LIBS)
    return out


def install():
    """Point the A7 IV runner at the A7C II: its designs and pins, its firmware version, a canned helper on the simulated camera."""
    global _selftest
    R.DESIGN_LIBS = {}                               # only the A7C II's: an A7 IV design name is refused by --design
    for (level, design), sha in PINS.items():
        R.DESIGN_LIBS.setdefault(design, {})[level] = ("../helper_c2/" + library_file(level, design).name, sha)
    R.DESIGN_BUILD = dict(DESIGN_BUILD)
    c.KIT_INFO = {"name": "a7cii-open-gate-test", "version": KIT_VERSION, "build": KIT_BUILD}
    c.EXPECTED_FIRMWARE = FIRMWARE
    R.run_helper = lambda data: (R.canned_result(), "canned")
    R.KNOWN_LIBS = known_libs()
    R.REMOVE_HINT = REMOVE_HINT
    if R.selftest is not selftest:
        _selftest, R.selftest = R.selftest, selftest


_selftest = None


def selftest(lib):
    """The A7 IV runner's self-test, then the left-library cases on the simulated camera (a live run runs it first, as R.main does).
    The runner's own cases expect a library already on the camera to stop the run, as it does with no list: they run with the list empty."""
    saved = dict(R.KNOWN_LIBS)
    R.KNOWN_LIBS.clear()
    try:
        done = _selftest(lib)
    finally:
        R.KNOWN_LIBS.update(saved)

    def check(cond, what):
        if not cond:
            raise AssertionError("self-test failed: " + what)
        done.append(what)

    W, D = "SET_FILE2", "FILE_DELETE2"
    lp = R.LIB_PATH.decode()
    other = next(library_file(lv, d).read_bytes() for (lv, d), sha in sorted(PINS.items()) if sha != R.LIB_SHA256)
    for left, what in ((other, "another step's library"), (lib, "this step's own library")):
        s, sim, stopped = R.simulate(lib, R.body_run, files={lp: left})
        names, lr = R.sent(s), s.results["ct6"].get("leftover_removed") or {}
        check(not stopped and not sim.unexpected and names.count(D) == 2 and names.count(W) == 1 and names.index(D) < names.index(W) and lp not in sim.fs
              and sim.loads == 1 and lr.get("gone") and lr.get("sha256") == c.sha256(left) and s.results["ct6"]["library_on_camera_after"] is False,
              "%s left on the camera: deleted first, then the normal run (one write, loaded once, gone afterwards)" % what)
    s, sim, stopped = R.simulate(lib, R.body_run, files={lp: other}, fault="sticky")
    check(stopped and W not in R.sent(s) and R.sent(s).count(D) == 1 and sim.fs.get(lp) == other, "a left library the camera will not delete: stops, nothing written")
    s, sim, stopped = R.simulate(lib, R.body_run, files={lp: b"someone else's"})
    check(stopped and W not in R.sent(s) and D not in R.sent(s) and c.sha256(b"someone else's") in stopped and "--remove-library" in stopped,
          "a file that is none of this kit's: stops, nothing deleted, its SHA-256 and --remove-library are shown")
    named = b"a file named with --remove-library"
    saved = dict(R.KNOWN_LIBS)
    try:
        R.KNOWN_LIBS[c.sha256(named)] = "the file named with --remove-library"
        s, sim, stopped = R.simulate(lib, R.body_run, files={lp: named})
        check(not stopped and R.sent(s).count(D) == 2 and R.sent(s).count(W) == 1 and lp not in sim.fs, "--remove-library with the file's SHA-256: deleted, then the normal run")
    finally:
        R.KNOWN_LIBS.clear()
        R.KNOWN_LIBS.update(saved)
    s, sim, stopped = R.simulate(lib, R.body_remove_only, files={lp: other})
    check(not stopped and R.sent(s).count(D) == 1 and W not in R.sent(s) and lp not in sim.fs, "--remove-only: deletes another step's library of this kit too, writes nothing")
    check(all(sha in R.KNOWN_LIBS for sha in PINS.values()), "every library of this kit (%d) is one a run may delete" % len(PINS))
    return done


def take_remove_library(argv):
    """--remove-library SHA256 out of argv (the A7 IV runner has no such option): that file becomes one a run may delete."""
    import re
    if "--remove-library" not in argv:
        return argv
    i = argv.index("--remove-library")
    value = argv[i + 1] if i + 1 < len(argv) else ""
    if not re.fullmatch(r"[0-9a-fA-F]{64}", value):
        raise SystemExit("--remove-library takes the 64 hexadecimal digits of the file's SHA-256 (the stopped run prints them). Nothing was sent.")
    EXTRA_LIBS[value.lower()] = "the file named with --remove-library"
    return argv[:i] + argv[i + 2:]


if __name__ == "__main__":
    sys.argv = take_remove_library(sys.argv)
    install()
    if "--design" not in sys.argv or sys.argv[sys.argv.index("--design") + 1:][:1] == ["og4k_data_v1"]:
        raise SystemExit("--design must name one of the A7C II designs: %s. Nothing was sent." % ", ".join(sorted({d for _, d in PINS})))
    R.main()
