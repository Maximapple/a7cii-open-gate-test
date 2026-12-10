# A7C II 2.01 — Clean 3:2 HDMI & HDMI Cinema OSD 3:2 (`hdmi32_c2_v1` / `hdmi32_pro_c2_v1`)

> **Status: OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.**
>
> All changes are **100% volatile RAM-only** in coprocessor memory (`cpapp-b.bin`, load base `0x108000`).
> Zero flash, NVRAM, or `Backup` writes are performed. A cold boot (battery out for 10 seconds) returns the camera to stock.

## Overview

Ports `hdmi32` and `hdmi32_pro` (from ZV-E1 PR #53 / FX3 PR #32) to Sony **ILCE-7CM2 (A7C II) firmware 2.01**:

1. **`hdmi32_c2_v1`** (`level 16` apply / `level 17` putback, `WORDS_ORDERED=1`, 18 ordered writes across 16 aligned 32-bit words, 12 guards):
   - **`picture_ratio` (`0x1f9194..0x1f91ac`, 6 distinct words / 8 ordered two-phase writes)**: Phase-1 trampolines at `0x1f91a0` (`acf80000 -> 080c1ce0`, `lsrs r0, r1, #16; b #0x1f91de`) and `0x1f9198` (`acf80410 -> 080c20e0`, `lsrs r0, r1, #16; b #0x1f91de`), followed by `0x1f9194`, `0x1f9198` final, `0x1f91a4..0x1f91a8`, `0x1f919c`, and `0x1f91a0` final (`f9d1002b`). Pillarboxes 16:9 live view on HDMI (`panel_code == 2` or `> 5`) to clean 3:2 (`1620x1080` on 1080p HDMI / `3240x2160` on 4K HDMI). Leaves the rear 3:2 LCD (`panel_code == 1`) untouched.
   - **`hdmi_desqueeze_ratio` (`0x1f9534..0x1f953c`, `0x1f95dc..0x1f95e4`, 4 words)**: Uncropped 3:2 anamorphic HDMI de-squeeze (`2.0x`: `3/8 -> 1/3`; `1.3x`: `45/104 -> 20/39`).
   - **`desqueeze_ratio` (`0x6ce38c..0x6ce39c`, 4 words)**: Matching uncropped 3:2 anamorphic ratio (`2.0x`: `1/3`; `1.3x`: `20/39`).
   - **2.0x 4:3 centre crop (`0x6d018c`, `0x6d01c0`, 2 words)**: Disables the 4:3 centre crop (`cmp r0, #2` -> `cmp r0, #3`).

2. **`hdmi32_pro_c2_v1`** (`level 16` apply / `level 17` putback, `WORDS_ORDERED=1`, 60 aligned 32-bit words, 6 guards):
   - **Thumb-2 cave (`0xc2f410..0xc2f4f8`, 232 bytes = 58 words)** inside dead-zero `.text` tail (`< 0xc30000`, pre-guard `0xc2f400`, allocation `0xc2f410..0xc2f600`, disjoint from `ddxbase` `0xc2ff40..`).
   - **Hook 1 (`0x1f9338`, `b.w 0xc2f480`)**: VDF HDMI Cinema OSD / Info Display rect preservation (`pillarbox_rect_3x2` on `sp+0x48` when `should_apply_3x2()` is true and `is_desqueeze_active` at `0x6e3134` is false; passes through to `0x1f93ca` when De-Squeeze is active).
   - **Hook 2 (`0x6ce104`, `bl 0xc2f4b4`)**: VDF chunk `0x17` HDMI OSD layout 3:2 pillarbox preservation (`picture_code == 2` and `is_desqueeze_active != 1`).
   - **Open-gate drive mode check (`0x18af350 = ctrl 0x18aee1c + 0x534`)**: `ubfx r0, r0, #0, #13` matches both NTSC `0x08c0` (`0x28c0` Active) and PAL `0x0880` (`0x2880` Active); stock drive modes pass through untouched.
   - **Ordering (`WORDS_ORDERED=1`)**: Apply writes the 58 cave words before the 2 hook words; putback and undo restore the 2 hook words before zeroing the cave.

## Compatibility with `dsqmenu_c2_v1` & `lcdfill_c2_v2`

- Verified empirically against A7C II 2.01 `cpapp-b.bin` and `windows/tools/modding/designs/dsqmenu_c2_v1.json`:
  - `dsqmenu_c2_v1` writes `0x1f8efc`, `0x1f8f4c`, `0x1f913c`, `0x1f9154..0x1f9160`, and `0xec43xx..0xec44xx`.
  - `hdmi32_c2_v1` writes `0x1f9194..0x1f91ac` (disjoint from `dsqmenu_c2_v1` `0x1f913c..0x1f9160`), `0x1f9534..`, `0x1f95dc..`, `0x6ce38c..`, `0x6d018c`, `0x6d01c0`.
  - Zero address or guard overlap with `dsqmenu_c2_v1`, `lcdfill_c2_v2`, or `ddxbase_a7cii_v1`.
  - At runtime, `dsqmenu_c2_v1` turns Sony's hidden native De-Squeeze setting (`0x7e8` / `BKID 0x02cf1744`) Off on each menu choice so layout uses `picture_ratio`, where `hdmi32_c2_v1` handles HDMI (`panel != 1`) while `dsqmenu_c2_v1` handles the rear LCD (`panel == 1`).

## Build & Emulate Offline

```bash
export A7CII_CPAPP_B=/path/to/cpapp-b.bin
python -B contrib/a7cii/hdmi32/gen_c2_hdmi32.py --cpapp "$A7CII_CPAPP_B"
python -m pytest tests/test_hdmi32_c2.py -v
```

## Usage (Not Yet Tested on Physical Hardware)

- Standalone: `--hdmi32-only`, `--hdmi32-pro-only` (with `--putback`, `--dry-run`, `--selftest`).
- Combined with open gate: `--hdmi32`, `--hdmi32-pro`.
