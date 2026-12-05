# A7C II 2.01: Tiered Safe Card-Speed Cap (`cardspeed400_c2_v1`, `<= 400 Mbps`)

**Status:** `OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE`
100% volatile RAM-only main-processor memory writes (`libmpr.so` via `/proc/self/mem`, levels `18` / `19` / `20`); cold boot (battery out for 10s) or `--cardspeed400-putback` restores stock.

Port of ZV-E1 `cardspeed400_zv_v1` (replaces hard V60/V90 card-speed blocks for single-card `<= 400 Mbps` modes while preserving Sony's card-speed gates for `500M–1200M`, S&Q 120p, and dual-slot recording).

## Sites in `libmpr.so` (disjoint from `cardspeed_c2_v1`)

- **Code sites** (inside `RateCheck::GetMediaTransferRateInh` `0x1056d0..0x10592c`, guarded together with compare helper `0x1056b0` as 636 bytes):
  - `0x105890`: `mov w0, #0x190` (`00328052`) -> `mov w0, #0x78` (`000f8052`) (reduces `rateClass 3` threshold from `400` Mbps to `120` Mbps = V30)
  - `0x1058a0`: `cset w1, eq` (`e1179f1a`) -> `mov w1, #1` (`21008052`) (`rateClass 3` accepts UHS-I as well as UHS-II)
- **Data table sites** (inside `Normal_AVC_Intra_4K` at VA `0x30a890` / file off `0x2fa890` and `Normal_AVC_Intra_FHD` at VA `0x30ab78` / file off `0x2fab78`, each 120-byte guarded):
  - `Normal_AVC_Intra_4K` `24p 240M`, `30p 300M`, `25p 250M`: `rateClass` `4` -> `3` (`60p 600M` and `50p 500M` stay `4`)
  - `Normal_AVC_Intra_FHD` `60p 222M`, `50p 185M`, `24p 89M`, `30p 111M`, `25p 93M`: `rateClass` `4` -> `3`

`cardspeed_c2_v1` sites (`0x105810`, `0x1058b0`) lie inside the guarded range as stock bytes, so both mods safely refuse to double-patch on top of each other.
