# ILCE-7CM2 2.01 One-Button Dual Base ISO Toggle (`dualbaseiso_c2_v1`)

> **Status: OFFLINE-EMULATED ONLY — not yet tested on physical hardware. ILCE-7CM2 `2.01` only.**

Volatile RAM-only patch for Sony ILCE-7CM2 firmware `2.01` (`appFw.so`, SHA-256 `2ea02f7ecbc5bb917316fe8ef4ce5ffd87eb66efaae78ba2ce11420552df539b`). No flash, NAND, `Backup.bin`, or bootloader files are modified; a 10-second battery pull (cold boot) or putback (`q38`) restores stock behavior bit-for-bit.

## Behavior

- **Active mode**: Movie mode (`*appfw_system_mode() == 3`) when Cine EI is **not** active (`*get_log_shooting() not in (2, 3)`).
- **Triggers**:
  - Physical **Trash / Delete** button (`0x02030000` ON / OFF / REPEAT), or
  - Any Custom Key remapped to **Switch Base ISO** (`EVENT_FUNC_CUSTOM_BASE_ISO_SELECT_ON` `0x021A005A` / `_OFF` `0x021A005B`).
- **Toggle rule**: Reads current Movie/shared ISO property (`get_is_separate_movie_iso() ? *get_movie_iso_prop() : *get_iso_prop()`). If at Low Base ISO (`800`, enum `0x0E`), switches to High Base ISO (`3200`, enum `0x14`); otherwise switches to `800` (`0x0E`). Swallows trigger events with `KEY_NONE` (`0x20000001`).
  - **Base ISO provenance**: S-Log3 dual base ISO 800/3200 (0x0E/0x14). Verified by appFw.so play_string_list.cpp (ISO 3200/12800/2500/800) and cineei2_c2 DOC column (800/3200).
- **Pass-through**: Stills (`mode == 2`), Playback (`mode == 4`), and active Cine EI (`log_shooting in (2, 3)`) pass straight through untouched.
- **Zero-NVRAM guarantee**:
  - Skips `write_backup_shadow` (`0x01BFE624` at `0x0260954C` and `0x0260958C`) while `state.in_toggle == 1`.
  - Chains into `Backup_write@PLT` at `0x0165EB48` (`add x16, x16, #0xda8` -> `PLT+12`) to return `0` without writing `BKID_ISO` (`0x02CF0332`) or `BKID_MOVIE_ISO` (`0x02CF109D`) once toggled (`state.active == 1`).
- **Disjoint cave / RW state / PLT chain**:
  - RX cave: `0x01653010..0x01653810` (dead `.rela.dyn` `R_AARCH64_RELATIVE` `0x101` 0-addend records).
  - RW state: `0x098A1400..0x098A1440` (64 B inside `PT_LOAD[1]` zero-BSS).
  - Sibling chain: PLT+8 (`0x0165eb48`), non-overlapping write from cine-ei (`PLT+0`, `0x0165eb40`) and camid (`PLT+4`); cave disjoint from aspect-markers (`0x01638010`), cine-ei (`0x0164c008`/`0x0164d010`), camid (`0x0164e000`).
  - **Strict LIFO ordering with `bkclamp3` (`cineei`):** `bkclamp3` carries a read-only `kind=0` guard over `0x0165eb44..0x0165eb50` (expecting stock bytes), whereas `dualbaseiso` does not guard `0x0165eb40`. Apply **`cineei` (`bkclamp3`) first, then `dualbaseiso` (`q37`)**; put back **`dualbaseiso` (`q38`) first, then `cineei-putback` (`bkclamp3`)**.
- **Pinned steps**: `libJit_c2_q36.so` (check), `libJit_c2_q37.so` (apply), `libJit_c2_q38.so` (putback).

## Verify

```sh
A7CII_APPFW=/path/to/appFw.so pytest tests/test_dualbaseiso_c2.py -q
A7CII_APPFW=/path/to/appFw.so python3 contrib/c2/dualbaseiso/build_dualbaseiso.py
```
