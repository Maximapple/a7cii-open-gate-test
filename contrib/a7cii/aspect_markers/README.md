# A7C II Full 16-Option Movie Aspect Markers (`aspect16_c2_v1` + `aspect_bkclamp_c2_v1`)

**OFFLINE-EMULATED ONLY — not yet tested on physical hardware.**

100% volatile RAM-only `appFw.so` step modules (zero flash, NAND, `Backup.bin`, or `sdboot-loader` writes; a 10-second cold boot / battery pull restores 100% stock).

## Stock Parity Audit (ILCE-7CM2 / A7C II firmware 2.01)

- **Variable Shutter (`HIGH_RES_SS`, `sid=0x5F1`, `BKID 0x02CF02E6` / `0x02CF02E7`):** **ALREADY 100% ENABLED IN STOCK A7C II 2.01** (`0x59A7358` options `[1, 1]` + `HAITA[0x5F1] = [1, 1]` + `cpapp-b.bin` `HighRes`). No Variable Shutter modification is needed or applied.
- **Movie Aspect Markers (`sid=0x625`, `BKID_APP_SETTING_CENTER = 0x02CF0323`, `BKID_APP_MR_SETTING_CENTER = 0x02CF0324`):** A7C II 2.01 defines all **16 options (`val = 0..15`)** (`0x59E7D88`), with 15/16 enabled stock and only **`val = 8` (`16:9`)** gated (`row[8].c13=0`, `HAITA[0x625][8]=0`, `inh[row8]`, and guard branch `0x026B060C`). OSD functions `0x02DFDCBC` & `0x02E0016C` natively support `val = 8`.

## Steps

| Step | Design | Sites | Notes |
|---|---|---|---|
| `level 36/37/38` | `aspect_bkclamp_c2_v1` | Cave `0x01638010..0x01638148` (dead `.rela.dyn` ABS64) + `0x035AA84C` (`THREAD_PRE`) & `0x035AA890` (`WRAPPER`), RW `.bss` slots `0x098A0100` / `0x098A0108` | Applied FIRST (`37`), put back LAST (`38`). Disjoint from `camid`, `bkclamp3`, `cineei2`, `shutterangle3`, and chains cleanly into `STUB+0`. Clamps `0x02CF0323`/`0x02CF0324` `val == 8` (`mask 0x0100`) and `>= 16` to `0` (`Off`) before `Backup.bin`. |
| `level 36/37/38` | `aspect16_c2_v1` | `row[8].c13` (`0x059E837E`: `0 -> 1`) + `row[8].inh` (`0x01BC5D2C`: `-> [ASP_obj + #0x19]`) + `HAITA[0x625][8]` (`0x04B2F9F8`: `0 -> 1`) + `0x026B060C` (`41030054 -> 1a000014`) | Unlocks `16:9` (`val=8`) for 16/16 total Aspect Marker ratios while preserving `4:3` live inhibit gating. |
