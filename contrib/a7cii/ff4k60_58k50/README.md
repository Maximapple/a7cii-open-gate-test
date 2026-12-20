# A7C II (Firmware 2.01) — Uncropped FF 4K 60p/50p, 3.5K OG/HD & 5.8K PAL 50p

**Status: OFFLINE-EMULATED ONLY — not yet tested on physical hardware.**

100% volatile RAM-only implementation for the Sony A7C II (`ILCE-7CM2`, firmware `2.01`):
- **Uncropped Full-Frame 4K 60p / 50p (`0x5002`, plan `0xA6`)**: full-sensor readout for 60p/50p 4K (3840x2160) with Erlla SplitEE (`hs4k_splitee.c`) and full DDX defect-pixel projection (`hs4k_ddx.c`).
- **3.5K Open Gate 60p / 50p (`0x5002`, plan `0xA7`)**: 3456x2304 (3:2) active readout, 3456px `libmpr.so` container width rewrite, and tracking LCD 3:2 gate (`0x12D13C`).
- **3.5K High-Definition 60p / 50p (`0x5002`, plan `0xA8`)**: 1920x1080 (16:9) oversampled output from 3504x1972 full-width readout (`0x04380780` in `cpapp-b.bin`).
- **5.8K PAL 50p (`0x0882`, plan `0xA9`) & 5.8K PAL C60 50p (`0x0882`, plan `0xAA`)**: catalog attachment (`hs58k_catalog.c`), `ZafSgcTable`, and SLVS-EC policy hook (`0x34BD28`).

## Safety & RAM-Only Guarantees

- **Zero persistent writes:** zero flash, NAND, `Backup.bin`, `sdboot-loader`, or `/log/ext_fmt.bin` sidecar writes.
- **Zero `BKID 0x00030072` (`CamShadow + 0x10`) NVRAM writes:** any high-speed `HsTypeToIndex` branch remains volatile in `.text`.
- **Dual-build `libmpr.so` safety:** `og35k_mpr_av_c2_v1` and `extfmt_c2_v1` guard on `32014_05.2025101101` (`PT_LOAD[1].p_vaddr = 0x2F53A8`, `p_memsz = 0x163E18`, `0xD2CBC`) and fail closed with 0 writes on earlier `2025092301` builds.
- **Cold boot restores stock:** powering off with battery removal (~10 s) clears every RAM edit.
- **Standalone / reversible in reverse order:** `--ff4k60-58k50-only` applies steps 1->4; `--ff4k60-58k50-putback` restores steps 4->1 (`appFw.so` -> `av-cam/libmpr` -> `cpapp-b` commit -> `cpapp-b` cave).

## Four Atomic Steps & Pinned Libraries

| Step | Design | Level | Apply SHA-256 / Size | Putback Level & SHA-256 / Size | Target |
|---:|---|---|---:|---:|---|
| 1 | `ff4k60_58k50_a7cii_cave_v1` | 16 | `a3a96dcd...60a` (55104 B) | 17 `805e2a5b...c09` (55104 B) | `cpapp-b.bin`: 18 dead UART shell RX cave chunks + 16 B `.bss.bound` (`0x1051160..0x1051170`) |
| 2 | `ff4k60_58k50_a7cii_commit_v1` | 16 | `4b1502ee...dc0` (13440 B) | 17 `580a6a9d...835` (13424 B) | `cpapp-b.bin`: 61 Thumb-2 hook/branch words (`0xC11CF4`, `0xC11DA8`, `0xCB7DF4`, `0x7EB74E`, etc.) |
| 3 | `og35k_mpr_av_c2_v1` | 19 | `6822428a...cc0` (23024 B) | 20 `f0a3a227...a63` (23048 B) | `av-cam.bin` (17 sites) + `libmpr.so` (37 sites incl. mapped `LOAD[0]` `0x9CA28`/`0x2E4538` reloc) |
| 4 | `extfmt_c2_v1` | 37 (36 check) | `ddba6097...d05` (28544 B) | 38 `eadf546d...094` (28632 B) | `appFw.so` Extended Format UI (`Menu > Shooting > Image Quality > File Format`, `.rela.dyn` cave `0x01650000`, lazy `mmap` state via `0x098A1E00`) |

## Build & Offline Verification

```bash
python3 contrib/a7cii/ff4k60_58k50/build_cp_a7cii.py /path/to/cpapp-b.bin
python3 contrib/a7cii/ff4k60_58k50/emu_cp_a7cii.py /path/to/cpapp-b.bin
python3 contrib/a7cii/ff4k60_58k50/build_og35k_mpr_av_a7cii.py /path/to/av-cam.bin /path/to/libmpr.so
python3 contrib/a7cii/ff4k60_58k50/build_extfmt_a7cii.py /path/to/appFw.so
python3 windows/tools/camera_tests/CT6_memory_read_check/open_gate_apply_c2.py --ff4k60-58k50-only --selftest
python3 windows/tools/camera_tests/CT6_memory_read_check/open_gate_apply_c2.py --ff4k60-58k50-putback --selftest
pytest tests/
```
