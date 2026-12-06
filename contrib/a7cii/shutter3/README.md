# Shutter Angle 3 (`shutterangle3_c2_v1`) for Sony A7C II (ILCE-7CM2) Firmware 2.01

> **STATUS: OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.**
> 100% volatile RAM-only patch (`appFw.so` in memory). A cold boot (battery out for 10 seconds) or running `--putback` returns the camera to stock. Zero flash, NVRAM, or `Backup.bin` writes.

Ports ZV-E1 PR #39 / A7S III PR #24 (`shutterangle3`) to Sony A7C II firmware 2.01 (`appFw.so` SHA-256 `2ea02f7ecbc5bb917316fe8ef4ce5ffd87eb66efaae78ba2ce11420552df539b`).

## Features & Behavior
- **180-degree default shutter angle** (`ANGLES_MDEG` in millidegrees, `180000` at index `6` = `180°`) and full angle table (`360°` down to `5.6°`).
- **C1 key toggle**: toggling in movie/flex-TV mode switches shutter angle ON/OFF and consumes `C1_OFF` cleanly; stills mode passes through untouched.
- **FPS / FileFormat / S&Q sync**: tracks movie frame rates (`MOVIE_FPS_X100` across indices `0..7` with A7C II `8 == REC_FRAME_RATE_INVALID` reading `[x0, #8]`), FileFormat=12 attribute indirection, and `SQ_FPS_LIST` (`0..15`, `16 == INVALID`), calling real `ADDR_BUILD_VALID_LIST` (`0x02d4c500`) to pick the nearest stock shutter speed.
- **Dual-plane lock-free OSD**: formats raw `"180°"` (no `ADDR_LOCK_ACQUIRE` inside OSD/key-gate paths), sets sentinel `0x41` for `OSD_VIEW_MP` (`0x0181cf84`) and `OSD_LV1/2/3`, hides child widget at `x19 + 0x5a8`, and supports `FooterTouch` (`< 180° >`).

## Memory Map (Disjoint from Open Gate, `dsqmenu_c2_v1`, `ddxbase`, and `lcdcycle_c2_v1`)
- **RX Cave (`.rela.dyn`, zero-ADRP):** `0x01648000..0x01648e00`
- **RW State Page (`.bss`, zero-ADRP):** `0x09880000..0x09881000` (`STATE_MAGIC = 0x53413231` `"SA21"`)
- **Total write sites:** `174` (14 hooks + cave chunks; applied cave-first, hooks-last; putback reverses hooks-first, cave-zeroed).

## Pinned Shared Libraries
| Level | Role | File | Size | SHA-256 |
|---:|---|---|---:|---|
| 36 | Check (read-only) | `helper_c2/libJit_c2_level36_shutterangle3_c2_v1.so` | 22824 | `a59104869e100924c8cf72cd4f38b4af8c54c780a57849460fe20b10221dfb51` |
| 37 | Apply (RAM-only) | `helper_c2/libJit_c2_level37_shutterangle3_c2_v1.so` | 24400 | `f647c709bd88854e6a3c3616489cbd649dcbf74da0074a4f6ed7e5393a18ee61` |
| 38 | Put back (RAM-only) | `helper_c2/libJit_c2_level38_shutterangle3_c2_v1.so` | 24480 | `84c4cdf49ae48a216228e1763398031934ee90ac3c39b43d6d060510131362e1` |

## Emulation & Reproduction
Full real-binary AArch64 Unicorn checks (`A1..A5` functional hooks + `B1..B3` ELF lifecycle, refusals, and rollback) pass and are recorded in `emulation_result_shutter3_a7cii.txt`.

```sh
A7C2_APPFW=/path/to/appFw.so python3 contrib/a7cii/shutter3/build_shutter3_a7cii.py --verify-only
python3 windows/tools/camera_tests/CT6_memory_read_check/open_gate_apply_c2.py --shutterangle3-only --dry-run
python3 windows/tools/camera_tests/CT6_memory_read_check/open_gate_apply_c2.py --shutterangle3-only --selftest
```
