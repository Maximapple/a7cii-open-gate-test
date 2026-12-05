# A7C II 2.01: Third-Party Battery Percentage & Non-InfoLITHIUM Caution Suppression (`battpct_c2_v1`)

**Status:** `OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE`
100% volatile RAM-only writes into `appFw.so` `PT_LOAD[0]` via `/proc/self/mem` (levels `36` check, `37` apply, `38` put back via `PB_H` / `readcheck.c`).

## How it works

20 ARM64 instruction sites (80 bytes total) + 12 non-overlapping 16-byte guards in `appFw.so` `PT_LOAD[0]`:

- **12 percentage display sites** (`translator_battery_using`, `translator_battery_sub`, `translator_battery_total_amount`): forces third-party battery NG flag reads (`ldrb wN, [...]`) to `mov wN, #0`, allowing live battery percentage to display normally.
- **8 non-InfoLITHIUM caution suppression sites** (`0x1896068` central caution handler + `0x1afbdfc`, `0x1afe6e0`, `0x1afe7c4`, `0x20db850`, `0x20db9e4`, `0x20dbaec`, `0x20f33fc`): each gated strictly under `battery_auth_state == 4` (third-party battery), clearing the `0x2862aa8` non-InfoLITHIUM caution flag read to `mov wN, #0` while keeping genuine battery and empty-battery (`0x10`/`0x13`) warnings intact.
