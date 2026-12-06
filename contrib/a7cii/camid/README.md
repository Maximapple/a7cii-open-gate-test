# camid_c2_v1: Camera ID, Reel Number, Camera Position, and Cam ID + Reel# Naming (A7C II 2.01)

**OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.**

Port of ZV-E1 `camid_zv_v1` / A7S III `camid_s3_v1` (v2) to Sony A7C II (`ILCE-7CM2`, firmware `2.01`, `appFw.so` SHA-256 `2ea02f7ecbc5bb917316fe8ef4ce5ffd87eb66efaae78ba2ce11420552df539b`).
100% volatile RAM-only (zero flash, NVRAM, or Backup writes; a 10-second cold boot returns the camera to stock).

## Firmware details (A7C II 2.01)

1. **Menu table stride / column offset**: A7C II `appFw.so` uses model class column `9` (source model column `0`, leaf `File Settings` at `0x5a8f9e8` with 8 items `0xd7..0xde`), `cols` starting at `leaf + 0x2c` and `item + 0x2c` (column `9` at `item + 0x3e`).
2. **Choice records in `.data.rel.ro` (`PT_LOAD 1`)**: Menu choice records are `0xb8`-byte entries in `.data.rel.ro` (`va == file_off + 0x10000`) with `u16` class words starting at `record + 0x20` (column `9` at `record + 0x32`). All 30 hidden choice records reside in `mp_ld`.
3. **File Name Format support table (`pid = 0x5ae`)**: `PRED_TABLE` (`0x56c4118`) entry `0x5ae` at `0x56cc968` points to lookup function `0x28bbad4` and support array `0x4b2df20 = { 1, 0, 1, 1, 1 }`. Choice 1 (`Cam ID + Reel#`) support byte is at `0x4b2df21` (`00 -> 01`, in `mp_lm`).
4. **Choice 1 inhibit `.bss` state byte**: Choice record 1 (`0x5a47158`, option `709`) uses inhibit function `0x1bd6dd8` (relocated at `record + 0x98`), which calls getter `0x28678d8` (`0x7e6e9f0`) and reads `ldrb w20, [x0, #0x16]` (`0x7e6ea06`, `.bss` `kind 4`, `01 -> 00`).
5. **Prevent `0x3400` (`UNSETTLED`) Movie REC lockout**: Two guarded branch skips (`0x33761e8: b.ne -> b #0x3376214` and `0x337bea4: b.ne -> b #0x337bedc`) prevent setting property `0x3400` (`BKID_APP_UPDATE_REQUIRED_XAVCS_FILE_NAME_REEL_NUMBER`, `0x02cf1945`) to `0` (`UNSETTLED`), which otherwise blocks Movie REC across `appFw.so` gates (`0x289fb28`).

## Patch Sites (`camid_c2_v1`: 38 total, all-or-none) + `camid_bkclamp_c2_v1`

| Count | Segment / Table | What | Change |
|---|---|---|---|
| 2 | `.text` (`mp_lm`) | Skip `0x3400 = 0` (`BKID 0x02cf1945 UNSETTLED`) setters at `0x33761e8` and `0x337bea4` (`b.ne -> b`) | `61010054 -> 0b000014`, `c1010054 -> 0e000014` |
| 1 | `.rodata` (`mp_lm`) | Support array `0x4b2df21` (property `0x5ae` choice 1) | `00 -> 01` |
| 4 | `.data.rel.ro` (`mp_ld`) | Item `col[9]` words at `item + 0x3e`: `0xda` (`0x5ad0b2e`), `0xdb` (`0x5a6ac66`), `0xdc` (`0x5a65426`), `0xdd` (`0x5ab8e8e`) | `0000 -> 0100` |
| 30 | `.data.rel.ro` (`mp_ld`) | Choice `col[9]` words at `rec + 0x32`: File Name Format `0xd9` rec 1 (`0x5a4718a`), Camera ID `0xdb` rec `0..25` (`0x5a07f12..0x5a0910a`), Camera Position `0xdd` rec `0..2` (`0x5a3e15a..0x5a3e2ca`) | `0000 -> 0100` |
| 1 | `.bss` (`mp_ld`, `kind 4`) | Inhibit state byte `0x7e6ea06` read by `0x1bd6dd8` (`0x7e6e9f0 + 0x16`) | `01 -> 00` |

Guarded by 2 `av-cam.bin` guards (`mp_av`), 17 `.rodata`/`.text` guards (`mp_lm`), and 79 `.data.rel.ro` guards including relocated pointer `kind 2` verification (`mp_ld`).

### Persistence Safety Clamp (`camid_bkclamp_c2_v1`, levels `36` / `37` / `38`)

Prevents `BKID_APP_UPDATE_REQUIRED_XAVCS_FILE_NAME_REEL_NUMBER` (`0x02cf1945`, `attr=0x0040`) from ever persisting `0x00` (`UNSETTLED`) or `0x01` (`RUNNING`) into `Backup.bin`, and keeps `BKID_APP_SETTING_XAVCS_AUTO_NAMING` (`0x02cf02a3`) at `0x00` (`STANDARD`) on `Backup_write`:
- Hooks `Backup_write` PLT stub (`0x0165eb40`) via dead `.rela.dyn` ABS64 RX cave `0x0164e000..0x0164e0c0` (`172/192`B, strictly disjoint from `shutterangle3_c2_v1` `0x01648000..0x01648e00`, `cineei2_c2_v1` `0x0164c008..0x0164c0c8`, `bkclamp3_c2_v1` `0x0164d010..0x0164d0a0`, and `lcdcycle_c2_v1` `0x01656000..0x01657000`).
- Writes clamped 8-byte payloads to private `.bss` slots `0x09882400` (`WORKER_RET 0x02ff0aec`) and `0x09882408` (`THREAD_RET 0x035aa854`) without touching the caller buffer (`shutterangle3` uses `0x09880000`, `cineei2` uses `0x09882000`, `bkclamp3` uses `0x09882200/0x09882208`).
- **Mutual exclusion with `bkclamp3_c2_v1` (`--cineei-only`)**: both designs hook `Backup_write@PLT[0]` (`0x0165eb40`). `camid_bkclamp_c2_v1` also guards `bkclamp3`'s cave head (`0x0164d010`), so each refuses cleanly if the other is active.

## Libraries & Steps

- `level 36`: `libJit_c2_level36_camid_bkclamp_c2_v1.so` — read-only check for `camid_bkclamp_c2_v1`
- `level 37`: `libJit_c2_level37_camid_bkclamp_c2_v1.so` — apply `camid_bkclamp_c2_v1` (`12` sites: `11` cave chunks + `0x0165eb40` hook)
- `level 38`: `libJit_c2_level38_camid_bkclamp_c2_v1.so` — put back `camid_bkclamp_c2_v1`
- `level 18`: `libJit_c2_level18_camid_c2_v1.so` — read-only check (`O_RDONLY /dev/mem`, zero writes)
- `level 19`: `libJit_c2_level19_camid_c2_v1.so` — atomic apply of all 38 sites (`camid_c2_v1`, with read-back & reverse rollback)
- `level 20`: `libJit_c2_level20_camid_c2_v1.so` — atomic put back to stock (`camid_c2_v1`)

## Emulation & Reproduction

```bash
python -B contrib/a7cii/camid/gen_camid_c2.py APPFW_SO AV_CAM_BIN \
  windows/tools/camera_tests/CT6_memory_read_check/helper/expected_mp_lcdcycle_c2_v1.h \
  windows/tools/camera_tests/CT6_memory_read_check/helper \
  windows/tools/modding/designs
python -B contrib/a7cii/camid/gen_camid_bkclamp_c2.py APPFW_SO
python -B contrib/a7cii/camid/build_camid_c2.py
python -B contrib/a7cii/camid/emu_camid_bkclamp_c2.py APPFW_SO
python -B contrib/a7cii/camid/emu_camid_c2.py \
  windows/tools/camera_tests/CT6_memory_read_check/helper_c2/libJit_c2_level18_camid_c2_v1.so \
  windows/tools/camera_tests/CT6_memory_read_check/helper_c2/libJit_c2_level19_camid_c2_v1.so \
  windows/tools/camera_tests/CT6_memory_read_check/helper_c2/libJit_c2_level20_camid_c2_v1.so \
  APPFW_SO AV_CAM_BIN \
  windows/tools/camera_tests/CT6_memory_read_check/helper/expected_mp_camid_c2_v1.h
```

Recorded result: `contrib/a7cii/camid/emulation_result_camid_c2.txt`.

## Risks (plainly)

- **Not yet run on physical hardware**: run `--camid-only --check` first to confirm live `.bss` byte `0x7e6ea06` is `1` at stock before applying.
- **Set File Name Format back to Standard before putting back**: before running putback (`--putback` or `--camid-only --putback`), set **MENU > Shooting > File > File Name Format** back to **Standard**.
- **Mutually excluded with `bkclamp3_c2_v1` (Cine EI)**: both hook `0x0165eb40` (`Backup_write@PLT`); do not combine on the same power-on.
- **Volatile RAM-only**: patch code writes zero bytes to flash, NVRAM, or Backup.
