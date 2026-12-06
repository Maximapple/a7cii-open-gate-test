# A7C II 2.01 — De-Squeeze AF/Tracking Fix & 1.7x/1.8x Anamorphic Ratios (`desqueeze_af_c2_v1` / `anamorphic_17_18x_c2_v1`)

> **Status: OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.**
>
> All changes are **100% volatile RAM-only** in coprocessor memory (`cpapp-b.bin`, load base `0x108000`).
> Zero flash, NVRAM, or `Backup` writes are performed (`BKID 0x02cf1744` is never written). A cold boot (battery out for 10 seconds) returns the camera to stock.

## Stock vs. Missing Ratios on A7C II 2.01 (Empirical Verification)

Verified directly in A7C II 2.01 `cpapp-b.bin` (`sha256: f5a477588698ef965748903b8959a39ce4f59ffd4aee4d4234ef1670f56a1428`):

- **`VdfInputCmdSetDeSqueeze` validator (`0x6c9be2`, vtable `0xd24af8`)**:
  - Stock instruction at `0x6c9bf4`: `cmp r1, #3; it lo` (`0329 38bf`), accepting only codes `0 = Off`, `1 = 1.3x`, `2 = 2.0x`.
- **`hdmi_desqueeze_ratio` (`0x1f9514`) & `desqueeze_ratio` (`0x6ce33e`)**:
  - Stock A7C II 2.01 implements ONLY `1 = 1.3x` (`45/104` on 16:9, `675/1664` on 17:9) and `2 = 2.0x` (`3/8` on 16:9).
  - **`1.7x` and `1.8x` are missing** in stock A7C II 2.01 (as are `1.5x` / `1.65x`, matching ZV-E1 2.02).

## Overview

1. **`desqueeze_af_c2_v1`** (`level 16` apply / `level 17` putback, `WORDS_ORDERED=1`, 88 aligned 32-bit words, 6 guards):
   - **Thumb-2/VFPv3-D16 cave (`0xc2f620..0xc2f778`, 344 bytes)** inside dead-zero `.text` tail (`< 0xc30000`, pre-guard `0xc2f610`, allocation `0xc2f620..0xc2f920`).
   - **Hook 1 (`0x12853c`, `bl d_hook_af`)**: `cpActAfWindow` (`0x128438`) — rescales Y/H coordinates by `480.0 / src_h`, checks EVF/LCD against `0xec4310` (mapped via `0xccb8a0`) with relaxed Y/H bounds (`y >= -5, h >= 160, y+h <= 485`) and Cinema OSD `2b` fallback (`60 <= x <= 120, 430 <= w <= 500, 632 <= 2*x+w <= 648, y >= 100, h >= 200, y+h <= 380`), and adds the HDMI `r0 == 2` overlay gate (`[-5..645] x [-5..485]`, min `160x160`).
   - **Hook 2 (`0x12997c`, `bl d_hook_trk`)**: `cpActTrackingFrame` (`0x129830`) — shares `d_check_common_m1` against `0xec4400`.

2. **`anamorphic_17_18x_c2_v1`** (`level 16` apply / `level 17` putback, `WORDS_ORDERED=1`, 79 aligned 32-bit words, 8 guards):
   - **Thumb-2 cave (`0xc2f940..0xc2fa70`, 304 bytes)** inside dead-zero `.text` tail (`< 0xc30000`, pre-guard `0xc2f930`, allocation `0xc2f940..0xc2fc00`).
   - **`VdfInputCmdSetDeSqueeze` (`0x6c9bf4`)**: `cmp r1, #3 -> cmp r1, #5` (`032938bf` -> `052938bf`), accepting codes `3 = 1.7x` and `4 = 1.8x` alongside stock `0 = Off, 1 = 1.3x, 2 = 2.0x`.
   - **`desqueeze_ratio` (`0x6ce358`, `bl x_hook_lcd`)**: Handles `3` (`1.7x`) and `4` (`1.8x`) for 16:9 (`45/136`, `5/16`), 3:2 (`20/51`, `10/27` when `lcdfill_c2_v2` `0x1f8f4c == 0` or open-gate drive mode `0x8c0`/`0x880`), and 17:9 (`90/289`, `5/17`), leaving stock `1.3x`/`2.0x` and `hdmi32_c2_v1` sites (`0x6ce38c..0x6ce39c`) untouched.
   - **`hdmi_desqueeze_ratio` (`0x1f951c`, `bl x_hook_hdmi`)**: Hooked at `0x1f951c` (`0x1f9514` prologue, `0x1f9520` post-guard) so it has zero overlap with `hdmi32_c2_v1`'s guard at `0x1f9524..0x1f9534`; checks `0x1f9536 != 0x03` (`hdmi32_c2_v1`) or open-gate drive mode `0x8c0`/`0x880` (`0x18af350`).

## Compatibility & Disjointness

- Disjoint from `hdmi32_c2_v1`, `hdmi32_pro_c2_v1` (`0xc2f410..0xc2f600`), `ddxbase_cave_c2_v1` (`0xc2ff40..`), `lcdfill_c2_v2`, and `dsqmenu_c2_v1`.
- Ordering (`WORDS_ORDERED=1`): Apply writes all cave words before hook branches; putback/undo restores hook branches before zeroing cave words.

## Build & Emulate Offline

```bash
export A7CII_CPAPP_B=/path/to/cpapp-b.bin
python -B contrib/a7cii/desqueeze_osd/gen_c2_desqueeze_osd.py --cpapp "$A7CII_CPAPP_B"
python -m pytest tests/test_desqueeze_osd_c2.py -v
```

## Usage (Not Yet Tested on Physical Hardware)

- Standalone: `--desqueeze-af-only`, `--anamorphic-17-18x-only` (with `--putback`, `--dry-run`, `--selftest`).
- Combined with open gate: `--desqueeze-af`, `--anamorphic-17-18x`.
