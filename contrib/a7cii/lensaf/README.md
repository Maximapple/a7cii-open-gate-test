# lensaf_c2_v1 — Third-Party E-Mount Lens Filter Bypass (ILCE-7CM2 2.01)

> **Status: OFFLINE-EMULATED ONLY — not yet tested on physical hardware.**

Optional, strictly RAM-only coprocessor patch (`readcheck.c` LEVEL 16 apply / LEVEL 17 put back) that makes `cp_Mount_IsModelIdFiltered` always return `0` in volatile DMA RAM. Zero flash writes; cleared on battery pull / cold boot.

Reference: `xcsilent/a7iv-video-extensions` commit `ad4f4d63` (`feature=lens-af`).
Background: `Erlla/sony-a7m4-custom-firmware` (`methods/05-third-party-lens-af/`).

## Verified site (`cpapp-b.bin`, load base `0x108000`)

| Field | Value |
|---|---|
| Firmware | `ILCE-7CM2` `2.01` |
| `cpapp-b.bin` SHA-256 | `f5a477588698ef965748903b8959a39ce4f59ffd4aee4d4234ef1670f56a1428` |
| Classifier VA (`UpdateModelIdFilter`) | `0xa98fe8` (2 callers) |
| Getter VA (`IsModelIdFiltered`) | `0xa9902a` (12 callers) |
| Filter flag VA | `0x1b1ad1d` |
| Config byte VA | `0x1211317` |
| Aligned 4-byte DMA site | `0xa99030` (file offset `0x991030`, mode `ldrb_at_plus6`) |
| Stock / Patched hex | `b1100078` -> `b1100020` |

## Built helpers

| Level | File | Size | SHA-256 |
|---|---|---:|---|
| 16 (apply) | `windows/tools/camera_tests/CT6_memory_read_check/helper_c2/libJit_c2_level16_lensaf_c2_v1.so` | 16384 | `018e68a5d39d02199392f551555aec53b85f35d357be1fa9e057a151254483ba` |
| 17 (put back) | `windows/tools/camera_tests/CT6_memory_read_check/helper_c2/libJit_c2_level17_lensaf_c2_v1.so` | 16400 | `91b957bd8b30963e213b7d1b81d428073bddb1af93dc6b2ba0374039e8ff5855` |

## Scope and safety

- Single atomic 4-byte aligned DMA write, strictly within one 64-byte cache line.
- Non-overlapping bracketing guards verify exact firmware bytes before any write.
- Classifier (`UpdateModelIdFilter`) is untouched and continues recording the raw `model_id >= 0xC000 && (model_id & 0xFFF) != 0xFFF` classification in RAM.
- This bypasses Mechanism 1 (the numeric lens-ID compatibility filter) only. It does not remove separate category/capability/profile-based AF range gates.
- No physical AF speed, tracking, or burst claims are made until tested on real hardware.
