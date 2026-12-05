# A7C II 2.01: Focus Magnifier during Bright Monitoring (`brightmag_c2_v1`)

**Status:** `OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE`
100% volatile RAM-only write into `appFw.so` `PT_LOAD[0]` via `/proc/self/mem` (levels `36` check, `37` apply, `38` put back via `PB_H` / `readcheck.c`).

## How it works

In A7C II 2.01 `appFw.so`, the Focus Magnifier handler (`0x1af9c1c`) queries `feature_manager::exclusive_focus_mag_during_bright_monitoring` (`0x179859c`), which reads table `0x370fbe0` at `PRODUCT_MODEL_PP` index `16` (`0x370fc20`). Stock holds `1` (`TYPE_EXCLUSION`), preventing Focus Magnifier from opening while Bright Monitoring (`0x1ae2b90 == 2`) is active.

Clearing `0x370fc20` (`01000000` -> `00000000`) returns `0`, allowing Focus Magnifier during Bright Monitoring. Four bytes total, bracketed by 5 non-overlapping 16-byte guards in `appFw.so` `PT_LOAD[0]`.
