# Higher Bitrates (`hbr_c2_v1`, levels `19` / `20`)

Status: **Offline-emulated only in Unicorn ARM64 (ALL PASS); NOT YET RUN ON PHYSICAL A7C II HARDWARE.**
Ported from the hardware-proven ZV-E1 `og_highbitrate_zv_v1` design (ZV-E1 PR `#38`: `140M -> 299.5 Mbps` actual video bitrate, 0 decode errors).

## What It Does
RAM-only, data-only step (**160 `av-cam.bin` data sites, 0 code sites**, 43 `av-cam.bin` guards + 1 `libmpr.so` ELF guard) that raises the bitrate and codec level of all **40 4K Long-GOP movie profiles** (XAVC HS 4K and XAVC S 4K at **23.98p**, **25p**, and **29.97p**) on the Sony A7C II (ILCE-7CM2, firmware 2.01):
- **16 high-tier profiles** (`qc` 21, 24, 26 — stock 97M / 140M / 200M): raised to **300.0 Mbps** (`339.97M max`, `340.0M buf`), Level 6.1 (AVC `0x3d`, HEVC `0xb7`) — byte-identical to `ogfile57r300m1_c2_v4` on all 60 overlapping sites (`60/60 identical, 0 different`).
- **24 mid/low-tier profiles** (`qc` 32, 33, 34, 36, 39, 41 — stock 33M–70M): raised to **200.0 Mbps** (AVC `200M max / 200M buf` Level 6.0 `0x3c`; HEVC `204M max / 204M buf` Level 6.0 `0xb4`).

## Compatibility & Stacking
- Works standalone on stock firmware **or** stacked on top of `3840x2560` open gate (`ogfile2560_hs_s_c2_v1/v2`), `ogfilesi2560_c2_v1`, `ogfilesih2560p1_c2_v1`, `hevc25_c2_v1`, `ddxbase`, `xml3x2`, and `cardspeed` — **0 overlapping sites** with any of them.
- **Refuses cleanly (0 writes)** if `5.7K`, `6.9K`, or `beyond-5.7K` (`5760x4224`..`6528x4288`) is already applied (`width == 3840` guard on profile key 3 at `0x3aa020`, plus those modes already raise 100M settings to 300 Mbps).
- Use a fast SD card (V60 / V90) for sustained ~300 Mbps writes.

## Usage
```bash
python windows/tools/camera_tests/CT6_memory_read_check/open_gate_apply_c2.py --hbr-only
python windows/tools/camera_tests/CT6_memory_read_check/open_gate_apply_c2.py --hbr-putback
# Or combined with 3840x2560 open gate:
python windows/tools/camera_tests/CT6_memory_read_check/open_gate_apply_c2.py --hbr
```
Or use `macos/hbr_{apply,putback}.command`, `windows/hbr_{apply,putback}.cmd`, or `linux/hbr_{apply,putback}.sh`. A cold boot (10-second battery pull) also returns all sites to stock.

## Verification
- **Offline Unicorn ARM64 emulation (ALL PASS)** in `emulation_result_hbr.txt` (reproducible with `A7CII_FW_DIR=/path/to/0700_part_image/dev python -I -B contrib/a7cii/hbr/build_hbr.py --verify-only`):
  - **A1:** All 40 4K Long-GOP profiles verified against A7C II 2.01 `av-cam.bin`, `60/60` byte-identical to `ogfile57r300m1_c2_v4`.
  - **B1–B3:** Compiled `libJit_c2_level19_hbr_c2_v1.so` / `libJit_c2_level20_hbr_c2_v1.so` apply (160 sites, 0 `libmpr.so` writes), re-apply no-op, bit-exact putback on both stock and `ogfile2560_hs_s_c2_v2`-applied memory, `5.7K`/`6.9K`/`beyond-5.7K` conflict refusals + all 204/204 1-bit guard/site refusals (0 writes), and `pread64` pass-1 refusal + post-write readback mismatch rollback (apply & putback).
- **Not yet run on physical A7C II hardware.** Hardware proof exists on ZV-E1 2.02 (PR `#38`: `299.5 Mbps` actual video bitrate, 0 decode errors).
