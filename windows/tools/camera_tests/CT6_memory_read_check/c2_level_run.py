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
import json
import os
import re
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "CT1_usb_first_contact"))
sys.path.insert(0, str(HERE))
import ct1_common as c  # noqa: E402
import ct6_level1_run as R  # noqa: E402

FIRMWARE, MODEL = "2.01", "ILCE-7CM2"
VERSION_PATH = b"../../version.txt"
EXPECTED_BUILDS = ("32014_05.2025101101", "32014_05.2025092301")
EXPECTED_VERSION_RAW = (
    b"32014_05.2025101101",
    b"32014_05.2025101101\n",
    b"32014_05.2025092301",
    b"32014_05.2025092301\n",
)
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
    (19, "ogfile2560_hs_s_c2_v1"): "f1d2a6131965008031516482d2d1fbdbeaf5abeb8965c59af32b4ccc19fe58d9",
    (20, "ogfile2560_hs_s_c2_v1"): "6c49b3c021cd824bce7e5566dec0671b5fda6f9e25e61d4e372480936db1ba08",
    (19, "ogfile57r300_c2_v1"): "ea289b5d32b31888270b49261db83b69e6df62a57be1cec2bdfaf733b13cfeb6",
    (20, "ogfile57r300_c2_v1"): "a232b1326bb06f44173e849821cb43b8fb5ae185ffbb601e06dca36839b9e773",
    (19, "ogfile57_c2_v1"): "47898f90c4e94d2a35cd35c8bd803e2aaad8861f05d5591eeac6a9356e3af7ec",
    (20, "ogfile57_c2_v1"): "4377e793055875bade9193d69fe1eb56512f720f0c950a0b65b97f411dd41086",
    # 2026-11-25: the A7 IV's metadata fix (F987/F989): the MP4 headers (tkhd, stsd, Sony's PROF) state 3840x2560 / 5760x3840. The 5.7K step is the
    # A7 IV's ogfile57r300m1_v4 (also I and P pictures only, F981/F986, and the HEVC edit list at 0). build_ogfile.py / build_og57.py --meta --build a7c2_201.
    (19, "ogfile2560_hs_s_c2_v2"): "6506a1d054021345cd084e6fa1da32f4719b8a29ad962d1352122a955c3f3987",
    (20, "ogfile2560_hs_s_c2_v2"): "2800ed90df28e3421f910ebd39cd9b4942e781672fde50714cfe50fd9c8fe6e9",
    (19, "ogfile57r300m1_c2_v4"): "ce0da47d8ff5ac1d7f8c619ee78e2e1ab5e0a3ceada835caeb17d140abb0efe2",
    (20, "ogfile57r300m1_c2_v4"): "8b8c40c8b1cd241b50b65f5aa81c05c1e307f2b09c973454551497208daf01c0",
    # 2026-12-01 (session BEYOND; build/build_og_beyond57k.py, modding/OGBEYOND57K_PORT.md): open gate beyond 5.7K on a camera set to PAL, the five sizes of the
    # FX2's pull request 18 (5760x4224, 6144x3968, 6144x4096, 6528x4224, 6528x4288): sensor step (levels 5/6, og57n880_c2_v1 with the size's two first-stage
    # records, drive mode 0x880), output step (levels 16/17: og57cp_c2_v3 with the size and, from 6144x4096 up, the three key-0x5f2 output units enlarged),
    # encoder step (levels 19/20: ogfile57r300m1_c2_v4 at the size). helper_c2/build_c2_beyond57k.sh; emulated by emu_c2_write.py. Not run on an A7C II.
    (5, "og5760x4224n880_c2_v1"): "fc8e8031438ee9c584df00ae575bd6d4b169fbbbd869ae4cfbfd7906857e9ba1",
    (6, "og5760x4224n880_c2_v1"): "88a62ec17570361e5e10d7944523654e9e940a65c6c3c0b816bf6c750a506034",
    (16, "og5760x4224cp_c2_v1"): "2d906204d2c4b2a4a718b157b60557f273ae944a2138350d7385d5e74823b5f2",
    (17, "og5760x4224cp_c2_v1"): "d7e3f89204d4edba91e571eff9026dba12860eaea70a7b4869ae6d3adbf0b1ed",
    (19, "ogfile5760x4224_c2_v1"): "355c46f17428bcdf9c385ef0911de2144495e8de79742af95fe4d6869fe91aeb",
    (20, "ogfile5760x4224_c2_v1"): "16e509b77a9cbc6b21fd3d4ee5ac977b4a8a9b572c5db344420f00d312a2aee5",
    (5, "og6144x3968n880_c2_v1"): "d49be0573eab5186f7657ae45baf2ad50e4bcd1963df86cd40b6d2e90e44ab04",
    (6, "og6144x3968n880_c2_v1"): "77a9fae964b869ba1eea8c71ddca3f37468345ffaba64a08cc1421b1181b0025",
    (16, "og6144x3968cp_c2_v1"): "68e480c8f5a566b6d28a64c3f845f0a672569d8fe9987dd4886907b89148fd9d",
    (17, "og6144x3968cp_c2_v1"): "3979adca290cc9ede8aded0889af0c8882e3e75c358ef8cb4162aae0ed953cd7",
    (19, "ogfile6144x3968_c2_v1"): "131241b937f547d260ded49752e386cada8ea68abcd9a2d8f34614cdbd976161",
    (20, "ogfile6144x3968_c2_v1"): "c0e8173c03f53db1c9b20f70d646e6a0408e2a895c1ad631d0f94c50d86cfc67",
    (5, "og6144x4096n880_c2_v1"): "69e652a5c33636cfa0e3e0d58b77512ed4ca29e9913ad0dc81acb5d46c852da9",
    (6, "og6144x4096n880_c2_v1"): "c861b4caf525c66a2f73a8f37f719b914b7c5252c7a7a36b9e44fb0aea7683a7",
    (16, "og6144x4096cp_c2_v1"): "4e72f248e4d07a990e8072586626fe0eb038068e277038eda74a5d46b183fdda",
    (17, "og6144x4096cp_c2_v1"): "9b58966b3e70ea5c70992d7f4722e0c13367f5a47376b9ebda12850ea6cbd0be",
    (19, "ogfile6144x4096_c2_v1"): "78dbc4309cd33956da281f4923a8c1abaeee4c32fadf217308503a2d40aee061",
    (20, "ogfile6144x4096_c2_v1"): "4214cd991af72b9ce198eb3a0b7b8bbd6dd727e4fe3602dbf17681601c03a573",
    (5, "og6528x4224n880_c2_v1"): "ef9f7bfb61d6a0b0db5b3ed1d7d46d795e8ce8092343d9e471b9ddcf22efa814",
    (6, "og6528x4224n880_c2_v1"): "88d8c0f685901b108d56f0cae1e8dd713a57799a6f8bca048df41e86a94f956d",
    (16, "og6528x4224cp_c2_v1"): "f9eaeee66301c7e4ad93464e121fb1e0cea44fdd6685f0803e656d6b0e4d4546",
    (17, "og6528x4224cp_c2_v1"): "7d8e68719a08085658ff48e65cc5ae35074b558c452bbfaaaf1015f9c5a65c79",
    (19, "ogfile6528x4224_c2_v1"): "696f2dbdc5e05a8064d2d2bfb5c87c93a854fa6f0ee897409d5ff5bd084d7c4a",
    (20, "ogfile6528x4224_c2_v1"): "a47c64b11171f8e91e14ce81815e8e98c41715fc372d9617ca56a215221e3451",
    (5, "og6528x4288n880_c2_v1"): "490787b97e7aa60118d9fcac780b84d892517b06bbf15f2bc8b3f0dc7856ee19",
    (6, "og6528x4288n880_c2_v1"): "60c9d60419c27e9e709effa93f9a64cd1202b56ee99bb04b52405367b492cd90",
    (16, "og6528x4288cp_c2_v1"): "b691e9ef019769e0c177e2faaa4519d47300957d7cd17a5a304007442aee0aaa",
    (17, "og6528x4288cp_c2_v1"): "34c2fb4c9bb3ca946034211da819b56fb1296d3dc2ce4ee227f7fe0c1ad1f9aa",
    (19, "ogfile6528x4288_c2_v1"): "dd52fa12ad548923963920eaef93bde6b1d67b067e4fcbe6acfad0c85050eb9f",
    (20, "ogfile6528x4288_c2_v1"): "74a162d6e0134f7ac2eee9c64a831d0d4c942ea2bf4a61ddd642b951ab163e80",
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
    (19, "ogfile69r300m1_c2_v4"): "187ac0c62f84e056dbd104b1de4dd0cdb93b9c119ec80e77ce09861c1b83d054",
    (20, "ogfile69r300m1_c2_v4"): "b770489c55ba3db302f6f446cfc206a102171fb0db2a34bc90d5021667ed0dd4",
    (19, "ogfile69_c2_v1"): "9bf2e4dcf79deaf9be863a65e178446965900339ba4c829295d4eb1fa25d9c16",
    (20, "ogfile69_c2_v1"): "ebfe08aff2799a6151dc7194703d0bbe1ac57b014e33b80cb62cb4db4a590d2b",
})
# 2026-12-01 (fork F2, modding/OGSI_PORT.md): XAVC S-I 4K as one more level 19 / 20 step after the state's encoder step (build/build_ogfile_si.py --build
# a7c2_201: ogfilesi2560_c2_v1 after ogfile2560_hs_s_c2_v2, ogfilesi57_c2_v1 after ogfile57r300m1_c2_v4), and the same as HEVC with I pictures only
# (build/build_ogfile_sih.py --build a7c2_201: ogfilesih2560p1_c2_v1, ogfilesih57p1_c2_v1; the A7 IV's ogfilesih57p1_v1 ran, F1017). Each HEVC step
# replaces the AVC step of its size (they share comb row 9, so level 19 refuses the second). Built by helper_c2/build_c2_write.sh, emulated by
# helper_c2/emu_c2_write.py and build/run_ogfile_sih_emu_ports.py --build a7c2_201. Not run on an A7C II.
PINS.update({
    (19, "ogfilesi2560_c2_v1"): "6cde73a9639217d33e276965c9451a28e3cb5e8f93cfc3615a28c4ae529e4329",
    (20, "ogfilesi2560_c2_v1"): "d764daa1cc5e4ced05494eed856cfe6c8269cea6739348ed9165f21c7705977d",
    (19, "ogfilesi57_c2_v1"): "2c389bb789427317f2e4eb11d2a9b36afd82c337603b8ec3d83380018de3d98a",
    (20, "ogfilesi57_c2_v1"): "11de2927ee83f232ac4ffd5b12d9a37a5cd06c6494308c9d11f133152f40d625",
    (19, "ogfilesih2560p1_c2_v1"): "2c2788571f4dc2225bf495b7047a5bef1fb55381d601aeebea5d0260dfba9887",
    (20, "ogfilesih2560p1_c2_v1"): "7e297de61d2edd418ee010667f0544ffb1c586345e60417fdcace834ab4c538f",
    (19, "ogfilesih57p1_c2_v1"): "f4b8c22af7856221ee39936a6d8178d798ece6c94266ca944f338ec92ab2ae31",
    (20, "ogfilesih57p1_c2_v1"): "40104a384948956ec4ed7b37453617e00d2906d6ebdfe965163b8279b36a3005",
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
    (16, "histlvl_c2_v1"): "77f568622827924bf23656cdad03e38c822dd2b9d9558ab7606ddacf30881b95",
    (17, "histlvl_c2_v1"): "e62a7cbaf30799de02c216f6e8e7f0075b7e8ce4d0a074e594b9290ef17f640c",
    (16, "lcddcal_c2_v1"): "1039dae03e73997b348ab6c51fd6f15a1a43f823ad2b22acfbc4c2f93653e8c6",
    (17, "lcddcal_c2_v1"): "a4e6252e1fdbff60cdac7ca52c2b0a7161d39b40da395860bedef5dbe0c3ff04",
    (16, "vertdisp_c2_v1"): "9c950ae2b06930ec836faf65c3d705211e2fb37a7cdcdb00ac7201e4895d166a",
    (17, "vertdisp_c2_v1"): "85bd7a9f5d31114954f1635a9376fd479bf655e3758cdbc6a277461fc31a1295",
    (16, "dsqprot_c2_v1"): "8a21c23ad34bf43774de59ee88c08ac4bc8d0adc186ae63a6d0784840721b60b",
    (17, "dsqprot_c2_v1"): "f37d31fc3e719456e7202f22f8a7777ace550b9ad74b1fb440a224ba0ca63daa",
    (16, "vnroff_c2_v1"): "24381c635ff506d4e5c037dada63302ef43861bce69ec3777693e40eba2b153b",
    (17, "vnroff_c2_v1"): "320d4a6ec99bf277cea602960f73e3e707750d2a307b0cb303e702d015ff78dc",
    (16, "og_rt300_c2_v1"): "9e53fdf5eafe017add48ec7d816c97c20798d816328e51ca9f6e44cd4bb254ee",
    (17, "og_rt300_c2_v1"): "c873418b026cd59ea345875422eb41c9b6313dde357077fefdc2a8be4f4100e8",
    # Wave 28C: hfr-fallback (CP cave 0xc2f8c0 210/288 B + libmpr.so cave 0x6e2e0 400/400 B, DT_NEEDED=[]; conflicts w/ xml3x2; OFFLINE-EMULATED ONLY).
    (16, "hfr_cp_c2_v1"): "068c9f71e6bf021728289dc906169aed5ad215ae41ef65f1c8c93f76d42e557d",
    (17, "hfr_cp_c2_v1"): "0b07897cf5a70d0db0aa005cb448a8db6ddac12562f48ea3938bce6ebf1380b0",
    (16, "hfr_mpr_c2_v1"): "3b6b936fd83f6467bdeb8a2c5a2ebe97900e53d93b12fed499e5bb54528a36e6",
    (17, "hfr_mpr_c2_v1"): "7d112e6958a383aca2064b3f0d433671e8b0e0b49be32bd90462ade443e29d27",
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
EXTRA_LIBS = {
    # Prior single-build (2025101101) level 19/20 ogfile* helpers so a leftover file from an earlier run can be deleted safely:
    "b00a8a6ac52d44f513568f1ffa29df5330965ab46c29dab058110298cf5c233a": "previous 2025101101-only level 19 library (ogfile2560_hs_s_c2_v1)",
    "8c11be5a3da84069ee9acbee636c7104934a7ddcde74cfb6b00919b989aeffdb": "previous 2025101101-only level 20 library (ogfile2560_hs_s_c2_v1)",
    "736407c4b08677eee3315fa06e06480430f25811432d9837c303fdbb2545e21b": "previous 2025101101-only level 19 library (ogfile57r300_c2_v1)",
    "e84ddbb014041f301c45c9af6ef3e83fbeed5ca8212eacf8c7fedcfb49e66a58": "previous 2025101101-only level 20 library (ogfile57r300_c2_v1)",
    "d6f67cfe7d78ec5f5ccca2591ce2f4de263096a8dba644fd8c3d01b80198b12f": "previous 2025101101-only level 19 library (ogfile57_c2_v1)",
    "2639d39605249ebde472c1866c72cf62ef950220e41890027c8f9c67f131e98b": "previous 2025101101-only level 20 library (ogfile57_c2_v1)",
    "d2187e06bd17ac3befc8b9a26802e84c46f388d4de2a7c5aa54da11d58893839": "previous 2025101101-only level 19 library (ogfile2560_hs_s_c2_v2)",
    "0e1a536e28344b4eecd5792591b43a068f52f54889f2122004dd12ed3e2feb2d": "previous 2025101101-only level 20 library (ogfile2560_hs_s_c2_v2)",
    "352829b1dd5eb85c3b7b67a37b496b4cff8c5935d5f846e39c4fd2f32bc49b44": "previous 2025101101-only level 19 library (ogfile57r300m1_c2_v4)",
    "1cb2149c38aea617514bf299534724d265811d78bdf96fc844dcfe089568a37f": "previous 2025101101-only level 20 library (ogfile57r300m1_c2_v4)",
    "4f924ac97b5dc2f25135cf176d14c9e122db11e90dc077cc8d0b76ea046defae": "previous 2025101101-only level 19 library (ogfile5760x4224_c2_v1)",
    "81d0c03ced04a33dbc7d73a6f1297550d1c08f859047ab2bb5339ec826cc68f9": "previous 2025101101-only level 20 library (ogfile5760x4224_c2_v1)",
    "6478daa8cff8dc18b7db5081ed4a507f81dfd1dc4a4c53d3c62182c65c31b41d": "previous 2025101101-only level 19 library (ogfile6144x3968_c2_v1)",
    "10d82b8defbee941b7d149beaa3fe3526dac0056ed6647627b380d9b52655705": "previous 2025101101-only level 20 library (ogfile6144x3968_c2_v1)",
    "2089f44b21e5dc7b73e34e6f2934b10b519e407ac0453ef29f40966645af6aed": "previous 2025101101-only level 19 library (ogfile6144x4096_c2_v1)",
    "fac1de831d43be65bc77526ec7f397e631ded7c1c1fe9076c18a5c6d308d81ad": "previous 2025101101-only level 20 library (ogfile6144x4096_c2_v1)",
    "393f02ba7f55fdcb2be70562a7708012dc7a1d67403c4618d1409826a149df30": "previous 2025101101-only level 19 library (ogfile6528x4224_c2_v1)",
    "27c8daebe4e6ce70554a26e5b282bacd1fcb2e83f7d5e2ff3706f736b7ea77c2": "previous 2025101101-only level 20 library (ogfile6528x4224_c2_v1)",
    "ab4e90520c98ee8458f1b1be6387ff0416c380086940b80408628f4aaead6a40": "previous 2025101101-only level 19 library (ogfile6528x4288_c2_v1)",
    "f9b7c14bdd5f7a5e9c88aafdf64f8d5914093fd54579a48a728eca024f4a7756": "previous 2025101101-only level 20 library (ogfile6528x4288_c2_v1)",
    "0ed65492ad1dc7500ec08770afa2a8926be6d8d4230536e28c2a41d2c9ac47e6": "previous 2025101101-only level 19 library (ogfile69r300m1_c2_v4)",
    "7df1f177aa30cd2292cdf50147156b6a6cb964d36a96a8448d40d3d93a7a0238": "previous 2025101101-only level 20 library (ogfile69r300m1_c2_v4)",
    "8bcd16c04c43ebf8ea66b7d88f4b2c8fea597ad0dea43236c753aaae72f98a79": "previous 2025101101-only level 19 library (ogfile69_c2_v1)",
    "ba3070c9b840a57abfcfa58ff28510838bec531e30da168250c477098e9f1ddb": "previous 2025101101-only level 20 library (ogfile69_c2_v1)",
    "fbd1aebb8f0625ee387ff36771705674ed2148959458ee2299a1bc8fda6a0a46": "previous 2025101101-only level 19 library (ogfilesi2560_c2_v1)",
    "b430ebc2fe64d65e99b2ec4013d3c1a890797ddc2ac96a16f996f772e5ee1327": "previous 2025101101-only level 20 library (ogfilesi2560_c2_v1)",
    "8f62e2feae696a067f7495a21485991050177d96e1163c8625f91b666966d02d": "previous 2025101101-only level 19 library (ogfilesi57_c2_v1)",
    "497e227b7bb69029b5d9107ecfe4920982a251bbb8b916a5c9311e7e2268ad15": "previous 2025101101-only level 20 library (ogfilesi57_c2_v1)",
    "eea0a9460c22ea13eb238e4ff6f772fb2ccb218babc533551120d9caf1e8fd05": "previous 2025101101-only level 19 library (ogfilesih2560p1_c2_v1)",
    "714d83db63147c41abbbd51cba5c19cf1d299f96a278647ea960646b19113e1d": "previous 2025101101-only level 20 library (ogfilesih2560p1_c2_v1)",
    "1094a819de207c25d21bc9339b6cf270f1ddb6d5b6f54c81ddf28bcce45d42aa": "previous 2025101101-only level 19 library (ogfilesih57p1_c2_v1)",
    "933125295c202d57533f4d96ec1594d307c3075b6f86d9f773ae3438700f60e4": "previous 2025101101-only level 20 library (ogfilesih57p1_c2_v1)",
}
REMOVE_HINT = "run the launcher again with --remove-library and that SHA-256"


def library_file(level, design):
    return C2 / ("libJit_c2_level%d_%s.so" % (level, design))


def known_libs():
    out = {sha: "this kit's level %d library (%s)" % (level, design) for (level, design), sha in PINS.items()}
    out.update(EXTRA_LIBS)
    return out


def install():
    """Point the A7 IV runner at the A7C II: its designs and pins, its firmware version, a canned helper on the simulated camera."""
    global _selftest, _known_answer, _make_sim
    import ct1_stage2_service as S
    S.EXPECTED_MODEL = MODEL
    R.DESIGN_LIBS = {}                               # only the A7C II's: an A7 IV design name is refused by --design
    for (level, design), sha in PINS.items():
        R.DESIGN_LIBS.setdefault(design, {})[level] = ("../helper_c2/" + library_file(level, design).name, sha)
    R.DESIGN_BUILD = dict(DESIGN_BUILD)
    c.KIT_INFO = {"name": "a7cii-open-gate-test", "version": KIT_VERSION, "build": KIT_BUILD}
    c.EXPECTED_FIRMWARE = FIRMWARE
    R.run_helper = lambda data: (R.canned_result(), "canned")
    R.KNOWN_LIBS = known_libs()
    R.REMOVE_HINT = REMOVE_HINT
    if VERSION_PATH not in R.PATHS:
        R.PATHS = R.PATHS + (VERSION_PATH,)
    if R.known_answer is not known_answer:
        _known_answer, R.known_answer = R.known_answer, known_answer
    if R.make_sim is not make_sim:
        _make_sim, R.make_sim = R.make_sim, make_sim
    if R.selftest is not selftest:
        _selftest, R.selftest = R.selftest, selftest
    R.post_rejection_check = verify_original_camera_stock_readonly
    R.check_unresolved_recovery = read_unresolved_recovery
    R.record_unresolved_recovery = record_unresolved_recovery


_selftest = None
_known_answer = None
_make_sim = None


def known_answer(session, camera):
    """Verify DeviceInfo.xml first, then require ../../version.txt to match an ILCE-7CM2 2.01 build before any write or deletion."""
    root_results = getattr(session, "parent", session).results
    root_results["known_answer_failed"] = True
    _known_answer(session, camera)
    there, data = R.read(camera, VERSION_PATH)
    if not there:
        raise c.StopTest(
            "version.txt could not be read (the camera returned no file); "
            "cannot verify %s %s build (%s). Nothing else is sent"
            % (MODEL, FIRMWARE, " or ".join(EXPECTED_BUILDS))
        )
    if data not in EXPECTED_VERSION_RAW:
        raise c.StopTest(
            "version.txt raw stamp is %r, expected exact %s %s (%s); "
            "wrong camera model, unsupported firmware build, or unexpected formatting. Nothing else is sent"
            % (data, MODEL, FIRMWARE, " or ".join(EXPECTED_BUILDS))
        )
    build = data.decode("ascii").strip()
    raw_hex = data.hex()
    prev_raw = root_results.get("verified_service_version_raw_hex")
    if prev_raw is not None and prev_raw != raw_hex:
        raise c.StopTest("version.txt raw stamp changed mid-session; refusing. Nothing else is sent")
    root_results["verified_service_version_raw_hex"] = raw_hex
    root_results["known_answer_failed"] = False
    root_results["verified_service_model"] = {"model": MODEL, "build": build, "source": "version.txt"}
    session.say("Known-answer read: version.txt equals %s (%s %s)" % (build, MODEL, FIRMWARE))


# ------------------------------------------------------------ post-rejection read-only verification

READ_ONLY_PATHS = (R.KNOWN_PATH, VERSION_PATH, R.LIB_PATH, R.BUSY_PATH, R.RESULT_PATH)
READ_ONLY_RULES = {
    (c.PFUNC_ADJUST, 0x1001, R.SET_FILE_PATH): ("SET_FILE_PATH", lambda p: p[:1] == b"\x00" and p[1:] in READ_ONLY_PATHS),
    (c.PFUNC_ADJUST, 0x1001, R.GET_FILE2): ("GET_FILE2", lambda p: p == b"\x00\xff\x00"),
}


def readonly_service_session(session, inner, body):
    """Authenticate on the service device under a zero-write ServiceGuard (blocks ALL SET_FILE2 and FILE_DELETE2)."""
    from pmca.usb.sony import SonySenserAuthDevice, SonySenserCamera, SonySenserDevice
    driver = c.GuardedDriver(inner, session, "senser_readonly")
    auth = SonySenserAuthDevice(driver)
    session.say("Post-rejection check: authenticating read-only (0 writes, 0 deletes)")
    auth.start()
    try:
        auth.authenticate()
        device = SonySenserDevice(driver)
        c.ServiceGuard(device, session, READ_ONLY_RULES)
        return body(SonySenserCamera(device))
    finally:
        auth.stop()
        session.say("Post-rejection read-only stop request sent")


def _classify_readcheck_result(data):
    """Classify an existing /tmp_wbshd/readcheck_result.txt strictly read-only: STOCK_RO, NON_STOCK, or UNCERTAIN."""
    head = re.match(rb"readcheck 1 level (\d+)\neuid (\d+)\n", data)
    done = re.search(rb"== done, bytes written before this line: (\d+)\n\Z", data)
    if not head or not done or int(done.group(1)) != done.start(1):
        return "UNCERTAIN", "incomplete or malformed readcheck_result.txt"
    lv = int(head.group(1))
    if lv in (5, 13, 16, 19, 24, 27, 32, 37, 40):
        if b"\nDONE: " in data or b": written and read back" in data or b"UNDO INCOMPLETE" in data:
            return "NON_STOCK", "readcheck_result.txt shows writes at level %d" % lv
        return "UNCERTAIN", "readcheck_result.txt is from write level %d (not a stock verdict)" % lv
    if lv in (6, 14, 17, 20, 25, 38):
        if b"\nNOTHING TO DO: " in data and b": written and read back" not in data:
            return "STOCK_RO", "put-back level %d reported NOTHING TO DO" % lv
        if b": written and read back" in data:
            return "NON_STOCK", "put-back level %d performed writes" % lv
        return "UNCERTAIN", "inconclusive put-back level %d result" % lv
    if lv == 18:
        m = re.search(rb"^== level 18 verdict: (READY|APPLIED|NOT READY):", data, re.M)
        if m and m.group(1) == b"READY":
            return "STOCK_RO", "level 18 read-only verdict READY"
        if m:
            return "NON_STOCK", "level 18 verdict %s" % m.group(1).decode()
        return "UNCERTAIN", "level 18 result has no verdict"
    if lv == 36:
        m = re.search(rb"^== level 36 verdict: (READY|APPLIED|PARTLY APPLIED|NOT READY):", data, re.M)
        if m and m.group(1) == b"READY":
            return "STOCK_RO", "level 36 read-only verdict READY"
        if m:
            return "NON_STOCK", "level 36 verdict %s" % m.group(1).decode()
        return "UNCERTAIN", "level 36 result has no verdict"
    if lv == 23:
        m = re.search(rb"^== level 23 verdict: (READY|APPLIED|NOT FOUND|NOT READY|NOTHING READ)", data, re.M)
        if m and m.group(1) == b"READY":
            return "STOCK_RO", "level 23 read-only verdict READY"
        if m:
            return "NON_STOCK", "level 23 verdict %s" % m.group(1).decode()
        return "UNCERTAIN", "level 23 result has no verdict"
    if lv == 8:
        has_stock_rec = re.search(rb"^stored record, its \d+ bytes: stock$", data, re.M) is not None
        has_nonstock = (re.search(rb"^site 0x[0-9a-f]{8}\n  (?:changed|OTHER)$", data, re.M) is not None
                        or re.search(rb"^stored record, its \d+ bytes: (?!stock)\w+$", data, re.M) is not None)
        if has_nonstock:
            return "NON_STOCK", "level 8 reports non-stock sites or record"
        if has_stock_rec:
            return "STOCK_RO", "level 8 read-only reports stock"
        return "UNCERTAIN", "level 8 result is incomplete"
    return "UNCERTAIN", "readcheck_result.txt level %d is not a stock verification" % lv


def _switch_verified_msc_to_service(session, msc_handle, pre_identity):
    """Switch a verified original MSC camera back to service mode, re-verifying identity afterwards."""
    import ct1_stage2_service as service
    from pmca.usb import MscDevice
    from pmca.usb.driver.generic import libusb
    from pmca.usb.sony import isSonyMscCamera

    cand_id = service.read_usb_identity(msc_handle)
    ok, reason, msg = service.verify_switch_identity(pre_identity, cand_id)
    if not ok:
        return None, cand_id, "MSC identity mismatch (%s: %s)" % (reason, msg)
    inner = libusb.MscContext().openDevice(msc_handle)
    if sys.platform == "darwin":
        service.take_over_from_macos(session, inner)
    elif sys.platform.startswith("linux") and c.OS_NAME != "Android":
        service.take_over_from_linux(session, inner)
    info = service.first_msc_contact(session, inner, MscDevice)
    if not isSonyMscCamera(info):
        return None, cand_id, "mass-storage device does not identify as a Sony camera"
    service.phase_a(session, inner)
    handle = service.wait_for_service_device(session, pre_identity=pre_identity)
    if handle is None:
        return None, cand_id, "original camera did not switch to service mode within timeout"
    post_id = service.read_usb_identity(handle)
    ok, reason, msg = service.verify_switch_identity(pre_identity, post_id)
    if not ok:
        return None, post_id, "post-switch service identity mismatch (%s: %s)" % (reason, msg)
    return libusb.VendorSpecificContext().openDevice(handle), post_id, None


def recovery_lock_path():
    """Host-side path tracking an unresolved recovery stop across launcher restarts (host PC only)."""
    return Path(c.PRIVATE_ROOT) / "unresolved_recovery.json"


def record_unresolved_recovery(post_check, folder=None):
    """Persist host-side lock when post_rejection_check blocks without verified stock state."""
    if not isinstance(post_check, dict) or not post_check.get("blocked") or post_check.get("stock_confirmed"):
        return None
    path = recovery_lock_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "blocked": True,
        "status": post_check.get("status", "UNCERTAIN"),
        "reason": post_check.get("reason", "recovery state unverified"),
        "original_body": post_check.get("original_body"),
        "stock_evidence": post_check.get("stock_evidence"),
        "stock_confirmed": False,
        "pre_mutation": bool(post_check.get("pre_mutation")),
        "writes_sent": post_check.get("writes_sent"),
        "deletes_sent": post_check.get("deletes_sent"),
        "folder": folder,
        "recorded_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    previous = read_unresolved_recovery()
    if previous and previous.get("status") in ("BODY_IDENTITY_UNVERIFIED", "CORRUPT_RECOVERY_STATE"):
        payload["status"] = previous["status"]
        payload["reason"] = previous.get("reason")
        payload["original_body"] = previous.get("original_body")
        payload["pre_mutation"] = bool(previous.get("pre_mutation"))
        payload["writes_sent"] = previous.get("writes_sent")
        payload["deletes_sent"] = previous.get("deletes_sent")
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf8")
    os.replace(tmp, path)
    return payload


def read_unresolved_recovery():
    """Return active unresolved recovery dict or None; fail closed if the host lock file is corrupt/unreadable."""
    path = recovery_lock_path()
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf8"))
    except Exception as exc:
        return {
            "blocked": True,
            "status": "CORRUPT_RECOVERY_STATE",
            "reason": "unresolved_recovery.json is unreadable or malformed (%s: %s)" % (type(exc).__name__, exc),
            "stock_confirmed": False,
        }
    if (not isinstance(data, dict) or data.get("blocked") is not True
            or data.get("stock_confirmed") is not False
            or not isinstance(data.get("status"), str) or not data["status"]):
        return {
            "blocked": True,
            "status": "CORRUPT_RECOVERY_STATE",
            "reason": "unresolved_recovery.json has invalid or non-blocked schema",
            "stock_confirmed": False,
        }
    return data


def clear_unresolved_recovery():
    """Remove host-side unresolved recovery lock after user acknowledges a camera cold boot."""
    path = recovery_lock_path()
    if path.exists():
        lock = read_unresolved_recovery()
        if lock and lock.get("status") in ("BODY_IDENTITY_UNVERIFIED", "CORRUPT_RECOVERY_STATE"):
            if lock.get("status") == "BODY_IDENTITY_UNVERIFIED" and lock.get("pre_mutation") is True:
                raise c.StopTest(
                    "Pre-mutation identity recovery lock is unresolved. A cold-boot acknowledgement alone cannot "
                    "clear this lock; re-run with --recheck-recovery to run a zero-write read-only check."
                )
            raise c.StopTest("Recovery evidence is unresolved. A cold-boot acknowledgement cannot clear this lock.")
        path.unlink()
        return True
    return False


def recheck_pre_mutation_recovery(session=None, service_driver=None, list_devices=None, open_service=None, switch_to_service=None):
    """Inspect pre-mutation recovery evidence without releasing the host lock."""
    lock = read_unresolved_recovery()
    if not lock:
        return {"cleared": False, "reason": "no unresolved recovery lock present"}
    if (lock.get("status") != "BODY_IDENTITY_UNVERIFIED"
            or lock.get("pre_mutation") is not True
            or type(lock.get("writes_sent")) is not int or lock.get("writes_sent") != 0
            or type(lock.get("deletes_sent")) is not int or lock.get("deletes_sent") != 0):
        raise c.StopTest(
            "Recovery lock (%s) is not eligible for --recheck-recovery (requires pre_mutation=True, "
            "explicit integer writes_sent=0 and deletes_sent=0). Lock left intact." % lock.get("status", "UNKNOWN")
        )
    if session is None:
        session = c.Session("recheck_recovery", write=False, test="CT6")

    def _fail(msg):
        raise c.StopTest("Read-only recovery recheck failed: %s. Lock left intact." % msg)

    if service_driver is not None:
        inner = service_driver
    else:
        import ct1_stage2_service as service
        list_fn = list_devices or service.libusb_devices
        try:
            msc, senser = list_fn()
        except Exception as exc:
            _fail("failed to list USB devices (%s: %s)" % (type(exc).__name__, exc))
        if len(senser) > 1 or len(msc) + len(senser) > 1:
            _fail("ambiguous USB bus (%d Sony MSC, %d Sony service)" % (len(msc), len(senser)))
        if len(msc) + len(senser) == 0:
            _fail("camera not present on USB")
        if senser:
            if open_service is not None:
                inner = open_service(senser[0])
            else:
                from pmca.usb.driver.generic import libusb
                inner = libusb.VendorSpecificContext().openDevice(senser[0])
        else:
            if switch_to_service is not None:
                inner = switch_to_service(session, msc[0])
            else:
                inner = service.connect(session, expected_model=MODEL)

    verified = {"build": None}

    def _inspect(camera):
        want_di = (c.EXTRACTED / R.KNOWN_FILE).read_bytes()
        there_di, data_di = R.read(camera, R.KNOWN_PATH)
        if not there_di or data_di != want_di:
            _fail("DeviceInfo.xml unreadable or mismatched")

        there_vt, data_vt = R.read(camera, VERSION_PATH)
        if not there_vt:
            _fail("version.txt unreadable or missing")
        if data_vt not in EXPECTED_VERSION_RAW:
            _fail("version.txt raw stamp %r is not an exact expected %s %s build" % (data_vt, MODEL, FIRMWARE))
        build = data_vt.decode("ascii").strip()
        verified["build"] = build

        there_lib, lib_bytes = R.read(camera, R.LIB_PATH)
        if there_lib:
            _fail("/tmp/jiritsu/libJit.so is present (%d bytes)" % len(lib_bytes))

        there_busy, _busy_bytes = R.read(camera, R.BUSY_PATH)
        if there_busy:
            _fail("/tmp/jbusy is present")

        there_res, res_bytes = R.read(camera, R.RESULT_PATH)
        if there_res:
            r_status, r_detail = _classify_readcheck_result(res_bytes)
            if r_status != "STOCK_RO":
                _fail("readcheck_result.txt is not clean (%s: %s)" % (r_status, r_detail))

    try:
        readonly_service_session(session, inner, _inspect)
    except c.StopTest:
        raise
    except Exception as exc:
        _fail("read-only service session failed (%s: %s)" % (type(exc).__name__, exc))

    session.log("pre_mutation_recovery_inspected", build=verified["build"], lock_retained=True)
    # File checks cannot prove continuity with the original body or a fresh boot.
    raise c.StopTest(
        "Read-only file inspection finished. Original body and recovery remain "
        "unverified. Recovery lock retained."
    )


def _open_readonly_service_driver(session, pre_identity, list_devices=None, open_service=None, switch_to_service=None):
    """Locate the original camera matching pre_identity on USB and open a service driver (or fail closed)."""
    import ct1_stage2_service as service
    list_fn = list_devices or service.libusb_devices
    try:
        msc, senser = list_fn()
    except Exception as exc:
        return None, None, "failed to list USB devices (%s: %s)" % (type(exc).__name__, exc)

    if len(senser) > 1 or len(msc) + len(senser) > 1:
        return None, None, "ambiguous USB bus (%d Sony MSC, %d Sony service)" % (len(msc), len(senser))
    if len(msc) + len(senser) == 0:
        return None, None, "original camera not present on USB"

    if senser:
        handle = senser[0]
        cand_id = service.read_usb_identity(handle)
        ok, reason, msg = service.verify_switch_identity(pre_identity, cand_id)
        if not ok:
            return None, cand_id, "attached service device mismatch (%s: %s)" % (reason, msg)
        if open_service is not None:
            return open_service(handle), cand_id, None
        from pmca.usb.driver.generic import libusb
        return libusb.VendorSpecificContext().openDevice(handle), cand_id, None

    handle = msc[0]
    cand_id = service.read_usb_identity(handle)
    ok, reason, msg = service.verify_switch_identity(pre_identity, cand_id)
    if not ok:
        return None, cand_id, "attached MSC device mismatch (%s: %s)" % (reason, msg)
    if switch_to_service is not None:
        return switch_to_service(session, handle, pre_identity)
    return _switch_verified_msc_to_service(session, handle, pre_identity)


def default_readonly_stock_check(session, camera, pre_identity, result_info):
    """Report service-file evidence while keeping live stock state unverified."""
    writes_sent = sum(1 for e in session.events if e.get("kind") == "service_out" and e.get("name") == "SET_FILE2")
    deletes_sent = sum(1 for e in session.events if e.get("kind") == "service_out" and e.get("name") == "FILE_DELETE2")
    done_steps = (session.results.get("one_session") or {}).get("done", 0)
    if writes_sent or deletes_sent or done_steps:
        return {
            "body_label": pre_identity["body_label"],
            "status": "UNCERTAIN",
            "stock_confirmed": False,
            "stock_evidence": "session_had_writes",
            "live_ram_inspected": False,
            "writes_sent": writes_sent,
            "deletes_sent": deletes_sent,
            "reason": "current session already performed writes/deletes (%d/%d) or completed %d step(s)"
            % (writes_sent, deletes_sent, done_steps),
        }
    r_status = result_info.get("result_status")
    r_detail = result_info.get("result_detail") or ""
    if r_status == "STOCK_RO":
        return {
            "body_label": pre_identity["body_label"],
            "status": "UNCERTAIN",
            "stock_confirmed": False,
            "stock_evidence": "readcheck_result_stock_ro",
            "live_ram_inspected": False,
            "writes_sent": 0,
            "deletes_sent": 0,
            "reason": "Stock state unverified: the saved read-only result does not establish fresh live state.",
        }
    if r_status == "ABSENT":
        return {
            "body_label": pre_identity["body_label"],
            "status": "UNCERTAIN",
            "stock_confirmed": False,
            "stock_evidence": "service_fs_clean_no_result",
            "live_ram_inspected": False,
            "writes_sent": 0,
            "deletes_sent": 0,
            "reason": "Stock state unverified: the service files are clear and no fresh stock result is available.",
        }
    return {
        "body_label": pre_identity["body_label"],
        "status": "UNCERTAIN",
        "stock_confirmed": False,
        "stock_evidence": "inconclusive_result_status",
        "live_ram_inspected": False,
        "writes_sent": 0,
        "deletes_sent": 0,
        "reason": r_detail or "inconclusive read-only stock verdict",
    }


def verify_original_camera_stock_readonly(
    session,
    pre_identity,
    *,
    service_driver=None,
    candidate_identity=None,
    stock_check=None,
    readonly_verdict=None,
    list_devices=None,
    open_service=None,
    switch_to_service=None,
):
    """Strictly read-only (0 writes, 0 deletes) post-rejection verification of the original camera.

    OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
    Always persists session.results['post_rejection_check'] with blocked=True.
    """
    import ct1_stage2_service as service
    original_body = pre_identity.get("body_label") if isinstance(pre_identity, dict) else None

    def finish(status, helper_absent, stock_confirmed, reason, *, busy_absent=None, stock_evidence=None, live_ram_inspected=False):
        writes_sent = sum(1 for e in session.events if e.get("kind") == "service_out" and e.get("name") == "SET_FILE2")
        deletes_sent = sum(1 for e in session.events if e.get("kind") == "service_out" and e.get("name") == "FILE_DELETE2")
        if writes_sent or deletes_sent:
            status = "UNCERTAIN"
            stock_confirmed = False
            reason = "non-zero write/delete count observed (%d writes, %d deletes)" % (writes_sent, deletes_sent)
        res = {
            "blocked": True,
            "status": status,
            "original_body": original_body,
            "helper_absent": helper_absent,
            "busy_absent": busy_absent,
            "stock_confirmed": bool(stock_confirmed),
            "stock_evidence": stock_evidence,
            "live_ram_inspected": bool(live_ram_inspected),
            "writes_sent": writes_sent,
            "deletes_sent": deletes_sent,
            "reason": reason,
        }
        session.results["post_rejection_check"] = res
        session.log("post_rejection_check", **res)
        if res.get("blocked") and not res.get("stock_confirmed"):
            record_unresolved_recovery(res, folder=str(session.dir) if getattr(session, "dir", None) else None)
        return res

    if not isinstance(pre_identity, dict) or not pre_identity.get("readable") or not pre_identity.get("serial_sha256") or not original_body:
        return finish("UNCERTAIN", None, False, "pre-switch body identity is missing or unreadable")

    if service_driver is not None:
        cand_id = candidate_identity
        if cand_id is None:
            if getattr(service_driver, "usb_identity", None) is not None:
                cand_id = service_driver.usb_identity
            elif getattr(service_driver, "dev", None) is not None:
                cand_id = service.read_usb_identity(service_driver.dev)
        if cand_id is not None:
            ok, reason, msg = service.verify_switch_identity(pre_identity, cand_id)
            if not ok:
                return finish("UNCERTAIN", None, False, "attached camera mismatch (%s: %s)" % (reason, msg))
        inner = service_driver
    else:
        try:
            inner, _cand, err = _open_readonly_service_driver(
                session,
                pre_identity,
                list_devices=list_devices,
                open_service=open_service,
                switch_to_service=switch_to_service,
            )
        except Exception as exc:
            return finish("UNCERTAIN", None, False, "camera lookup failed (%s: %s)" % (type(exc).__name__, exc))
        if inner is None:
            return finish("UNCERTAIN", None, False, err or "could not open original camera read-only")

    state = {"helper_absent": None, "busy_absent": None}

    def inspect(camera):
        want_di = (c.EXTRACTED / R.KNOWN_FILE).read_bytes()
        there_di, data_di = R.read(camera, R.KNOWN_PATH)
        if not there_di or data_di != want_di:
            return finish("UNCERTAIN", None, False, "DeviceInfo.xml unreadable or mismatched")

        there_vt, data_vt = R.read(camera, VERSION_PATH)
        if not there_vt:
            return finish("UNCERTAIN", None, False, "version.txt unreadable or missing")
        build = data_vt.decode("ascii", "replace").strip()
        if build not in EXPECTED_BUILDS:
            return finish("UNCERTAIN", None, False, "version.txt %r is not an expected %s %s build" % (build, MODEL, FIRMWARE))

        try:
            there_lib, lib_bytes = R.read(camera, R.LIB_PATH)
        except Exception as exc:
            return finish("UNCERTAIN", None, False, "libJit.so read probe failed (%s: %s)" % (type(exc).__name__, exc))
        if there_lib:
            state["helper_absent"] = False
            return finish(
                "HELPER_PRESENT",
                False,
                False,
                "/tmp/jiritsu/libJit.so is present on the service partition (%d bytes)" % len(lib_bytes),
                stock_evidence="helper_present",
            )
        state["helper_absent"] = True

        try:
            there_busy, _busy_bytes = R.read(camera, R.BUSY_PATH)
        except Exception as exc:
            return finish("UNCERTAIN", True, False, "jbusy read probe failed (%s: %s)" % (type(exc).__name__, exc), busy_absent=None)
        if there_busy:
            state["busy_absent"] = False
            return finish(
                "UNCERTAIN",
                True,
                False,
                "/tmp/jbusy is present; helper execution state is uncertain",
                busy_absent=False,
                stock_evidence="jbusy_present",
            )
        state["busy_absent"] = True

        try:
            there_res, res_bytes = R.read(camera, R.RESULT_PATH)
        except Exception as exc:
            return finish("UNCERTAIN", True, False, "readcheck_result.txt probe failed (%s: %s)" % (type(exc).__name__, exc), busy_absent=True)

        if there_res:
            r_status, r_detail = _classify_readcheck_result(res_bytes)
            if r_status == "NON_STOCK":
                return finish("NON_STOCK", True, False, r_detail, busy_absent=True, stock_evidence="readcheck_result_non_stock")
            if r_status != "STOCK_RO":
                return finish("UNCERTAIN", True, False, r_detail, busy_absent=True, stock_evidence="readcheck_result_uncertain")
        else:
            r_status, r_detail = "ABSENT", "readcheck_result.txt absent"

        info = {"result_status": r_status, "result_detail": r_detail, "busy_absent": True}
        if stock_check is not None:
            try:
                verdict = stock_check(session, camera, pre_identity, info)
            except c.GuardRefusal as exc:
                return finish("UNCERTAIN", True, False, "stock_check attempted disallowed packet (%s)" % exc, busy_absent=True)
            except Exception as exc:
                return finish("UNCERTAIN", True, False, "stock_check failed (%s: %s)" % (type(exc).__name__, exc), busy_absent=True)
        elif readonly_verdict is not None:
            verdict = readonly_verdict
        else:
            verdict = default_readonly_stock_check(session, camera, pre_identity, info)

        if not isinstance(verdict, dict):
            return finish("UNCERTAIN", True, False, "missing or invalid zero-write stock verdict", busy_absent=True)
        if verdict.get("body_label") != original_body:
            return finish("UNCERTAIN", True, False, "stock verdict body_label does not match original camera", busy_absent=True)
        if verdict.get("writes_sent", 0) != 0 or verdict.get("deletes_sent", 0) != 0:
            return finish("UNCERTAIN", True, False, "stock verdict was not produced with 0 writes and 0 deletes", busy_absent=True)
        v_status = str(verdict.get("status") or "").upper()
        v_evidence = verdict.get("stock_evidence")
        v_live_ram = bool(verdict.get("live_ram_inspected", False))
        if v_status == "NON_STOCK" or verdict.get("non_stock") is True:
            return finish(
                "NON_STOCK",
                True,
                False,
                verdict.get("reason") or "camera memory reported non-stock",
                busy_absent=True,
                stock_evidence=v_evidence,
                live_ram_inspected=v_live_ram,
            )
        if verdict.get("stock_confirmed") is True:
            return finish(
                "CONFIRMED_STOCK_NO_HELPER",
                True,
                True,
                verdict.get("reason") or "confirmed stock state and helper absent (0 writes, 0 deletes)",
                busy_absent=True,
                stock_evidence=v_evidence,
                live_ram_inspected=v_live_ram,
            )
        return finish(
            "UNCERTAIN",
            True,
            False,
            verdict.get("reason") or "inconclusive stock verdict",
            busy_absent=True,
            stock_evidence=v_evidence,
            live_ram_inspected=v_live_ram,
        )

    try:
        return readonly_service_session(session, inner, inspect)
    except Exception as exc:
        return finish(
            "UNCERTAIN",
            state["helper_absent"],
            False,
            "read-only session failed (%s: %s)" % (type(exc).__name__, exc),
            busy_absent=state["busy_absent"],
        )


def make_sim(lib, files=None, fault=None):
    """Populate ../../version.txt (normalized to /version.txt in Sim.fs) by default unless overridden or set to None."""
    import posixpath
    base_dir = posixpath.dirname(R.LIB_PATH.decode())
    norm_files = {}
    removed = set()
    for k, v in (files or {}).items():
        nk = k if k.startswith("/") else posixpath.normpath(posixpath.join(base_dir, k))
        if v is None:
            removed.add(nk)
        else:
            norm_files[nk] = v
    sim = _make_sim(lib, norm_files, fault)
    for k in removed:
        sim.fs.pop(k, None)
    if "/version.txt" not in norm_files and "/version.txt" not in removed:
        sim.fs["/version.txt"] = b"32014_05.2025101101\n"
    return sim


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
    for vt in (b"32014_05.2025101101\n", b"32014_05.2025092301\n"):
        s, sim, stopped = R.simulate(lib, R.body_run, files={"/version.txt": vt})
        check(not stopped and R.sent(s).count(W) == 1, "version.txt %s passes preflight" % vt.decode().strip())
    for label, files in (
        ("wrong camera model (A7 IV 30181)", {"/version.txt": b"30181_18.2026041801\n", lp: other}),
        ("unknown A7C II build", {"/version.txt": b"32014_05.2026010101\n", lp: other}),
        ("missing version.txt", {"/version.txt": None, lp: other}),
    ):
        for body_fn, bname in ((R.body_run, "body_run"), (R.body_remove_only, "body_remove_only")):
            s, sim, stopped = R.simulate(lib, body_fn, files=files)
            check(stopped and W not in R.sent(s) and D not in R.sent(s) and sim.fs.get(lp) == other,
                  "%s in %s: stops before leftover delete or write (0 writes, 0 deletes)" % (label, bname))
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
