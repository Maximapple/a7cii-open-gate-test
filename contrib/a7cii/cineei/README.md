# Sony A7C II 2.01 Cine EI / Cine EI Quick / Base ISO (800/3200) / Exposure Index

**OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.**

100% volatile RAM-only port of the ZV-E1 Cine EI bundle (`pr50-cineei`: `cineei2` + `ceiiso` + `bkclamp3`) to Sony ILCE-7CM2 (A7C II) firmware **2.01** (`appFw.so` SHA-256 `2ea02f7ecbc5bb917316fe8ef4ce5ffd87eb66efaae78ba2ce11420552df539b`). Zero flash, NVRAM, or `Backup.bin` writes; a cold boot (battery out for 10 seconds) restores stock.

## Components (apply order)

1. **`cineei2_c2_v1`** (`contrib/a7cii/cineei/cineei2/`)
   - RX cave in dead `.rela.dyn` `R_AARCH64_ABS64` tail at `0x0164c008..0x0164c0c8` (192 bytes).
   - Undo record at `0x09882000..0x09882100` (`.bss`, `CIE2` magic + bitmasks).
   - 4 hooks in `.text`:
     - `0x01c202d4` (`bk4_clamp_1`), `0x026a5d74` (`bk4_clamp_2`): clamp `0x585` (Log Shooting) backup stack payload `> 1 -> 1` while keeping live mirror intact.
     - `0x0310b7dc` (`step8_seq_1`), `0x0310bf9c` (`step8_seq_2`): force sequence ISO speed rate index `7` (800) or `0xd` (3200) from `RAM_BASE_ISO_VA` (`0x07e6fef0`) when Log Shooting is `2` (`Cine EI Quick`) or `3` (`Cine EI`).
   - 6 Support table (`0x056c4118 + 24*pid`) predicate pointers for `{0x585, 0x63f..0x643}` -> `ALWAYS_YES` (`0x028bbd50`).
   - 57 column-9 (`PP`) UI visibility bytes in `.data.rel.ro` (`PT_GNU_RELRO`), copied from column `0` (`DOC`, dual base ISO 800/3200) plus `0x585` rows `[3, 4]` (`Cine EI Quick`, `Cine EI`).
   - 75 HAITA inhibit counters (`0x07e18d28 + 4*id`) and 7 cell flag spans (`111` bytes across `{0x585, 0x63f..0x643}`).

2. **`ceiiso_c2_v1`** (`contrib/a7cii/cineei/ceiiso/`)
   - Single 8-byte data pointer write at `0x05ce7238` (`PP` class-map slot `[9]` in writable `.data`, rule object `0x052867c0` -> table `0x05ce71f0`), populated live from `0x05ce7280` (`DOC` slot `[18]`, dual base ISO 800/3200, `lo + 0x52d7430`), checked against 9 guards.

3. **`bkclamp3_c2_v1`** (`contrib/a7cii/cineei/bkclamp3/`)
   - Built from `windows/tools/camera_tests/CT6_memory_read_check/helper/readcheck.c` (levels 36/37/38, `PB_H="expected_pb_bkclamp3_c2_v1.h"`).
   - 144-byte RX cave in dead `.rela.dyn` tail at `0x0164d010..0x0164d0a0` hooking `Backup_write@PLT[0]` (`0x0165eb40`).
   - Private `.bss` slots `0x09882200` (request worker `0x02ff0aec` via `0x035aa890`) and `0x09882208` (Backup thread `0x035aa854`).
   - Clamps saved Log Shooting backup payload `2/3 -> 1` for BKIDs `0x02cf101d` / `0x02cf101e` from the two known callers only; original caller buffer and live state are never modified.

## Putback order (reverse)

`--cineei-only --putback` runs `bkclamp3_c2_v1` (38) -> `ceiiso_c2_v1` (38) -> `cineei2_c2_v1` (38, clamps live `RAM_LOG_VA` and `PU_PTR_VA` target `<= 1` first, restores hooks first).

## Pinned `helper_c2` Libraries (SHA-256)

| Level | Design | SHA-256 |
|---|---|---|
| 36 | `cineei2_c2_v1` | `5995e36027f2f79299364cde71ce8a525c3b8c91397c13d5d5ded670b098c3dd` |
| 37 | `cineei2_c2_v1` | `5b3951859ff59d7db480c20cd57371bab468cc82f65a5bd5cdbcce91acb3cd4b` |
| 38 | `cineei2_c2_v1` | `1ac094f699499b7e2449e10354ca480069f0599bef346e8624e6f1130c481951` |
| 36 | `ceiiso_c2_v1` | `bae2b60450ea73821ebaef0ace98de32dc013dccd09d5b381588110dea376463` |
| 37 | `ceiiso_c2_v1` | `31f3f75a7d7a885fecd6eb4ad84b200d9d85e5ba368ef59dc0e2f085d41aa60f` |
| 38 | `ceiiso_c2_v1` | `2cbb2335684d31a81fe9cb754aebf16ac6d63228b52d1596172e287fc67b7805` |
| 36 | `bkclamp3_c2_v1` | `4046d78d8300f6780b1be6022b3484fb788db03c844080d114b0eb7c3aedce37` |
| 37 | `bkclamp3_c2_v1` | `1929eeceb69ba4b4146eb336e91b40f09efdb073ed5284d08b730dedb8dffb5a` |
| 38 | `bkclamp3_c2_v1` | `a7478be4b3de7016b802130c766b1855efb69b4a50d8a3fc25d609a79d29b15b` |

## Offline Verification Summary

- `emu_ceiiso_c2.py`: **34/34 checks passed** (ELF lifecycle, 72 single-byte guard refusals, invalid slot refusals, rollback, UNDO INCOMPLETE).
- `emu_bkw3_c2.py`: **25/25 checks passed** (ELF lifecycle, guard refusal, rollback, real-binary Unicorn hook tests for `BKID_A/B`, wrapper/thread callers, passthrough).
- `emu_cineei2_c2.py`: **50/50 checks passed** (ELF lifecycle, Log Shooting `<= 1` putback clamp, selective undo, guard/counter/flag/undo refusals, rollback, all 6 `Support` predicates, `step8_seq_1/2` 800/3200 ISO forcing, `bk4_clamp_1/2`).
- `open_gate_apply_c2.py --cineei-only`: `--dry-run`, `--selftest`, `--putback`, and `--check` pass.
