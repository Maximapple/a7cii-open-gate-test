# A7C II (ILCE-7CM2) 2.01 — Volatile Movie-Only `HsTypeToIndex` & Drop-In Volatile `og57cp`

> **Status:** **OFFLINE-EMULATED ONLY — not yet tested on physical hardware.** Verified via Capstone disassembly and Unicorn ARM32 Thumb-2 + ARM64 emulation on A7C II 2.01 (`2025101101`) `cpapp-b.bin`. Cold boot / battery pull restores stock `.text` and RAM tables.

Offline-designed and Unicorn-verified 100% volatile coprocessor `.text` RAM patch (`cpapp-b.bin`) that returns `idx = 4` (4 scaler units for 5.76K) in Movie 4K (`r0 == 1`, `r6 in {2, 3}`), while keeping **Still AND S&Q (`r0 != 1`) 100% stock** with **ZERO writes to `0x01a533b4` (`CamShadow` NVRAM `BKID 0x00030072`)**.

Ported from `@jeromykovatana`'s FX30 6.01 (`fx30#48`) and ZV-E10 II 1.02 (`zve10ii#15`) volatile Movie-only `HsTypeToIndex` pattern and A6700 2.00 (`feat/volatile-hstype-a6700`).

## Patch (`0x004c0e14..0x004c0e24`)

In A7C II 2.01 `HsTypeToIndex` (`0x004c0dbc`), `hs_type` (`arg1`) is held in `r6` (`0x004c0dc4: mov r6, r1`). The 16 bytes at `0x004c0e14..0x004c0e24` replace the `0x01a533b4` CamShadow read directly:

```text
0x004c0e14: 0128       cmp   r0, #1          ; Movie (1) vs Still / S&Q (0)
0x004c0e16: 0ad1       bne   #0x4c0e2e       ; r0 != 1 -> leave stock r1 untouched
0x004c0e18: b21e       subs  r2, r6, #2
0x004c0e1a: 012a       cmp   r2, #1          ; r6 in {2, 3} (Movie 4K)?
0x004c0e1c: 98bf       it    ls
0x004c0e1e: 0421       movls r1, #4          ; Movie 4K -> 4 scaler units (idx = 4)
0x004c0e20: 00f005b8   b.w   #0x4c0e2e       ; jump over dead CamShadow lookup
```

- **Movie 4K (`r0 == 1`, `r6 in {2, 3}`):** `r1 = 4` -> returns `idx = 4` (4 scaler units for 5.76K).
- **Movie HD (`r0 == 1`, `r6 not in {1, 2, 3}`):** keeps stock `r1` -> returns stock `idx = 3`.
- **Still & S&Q (`r0 != 1`):** branches straight to `0x004c0e2e` -> 100% stock (`idx = 0`/`1`), never hits `0x004c0e50` FATAL (`0x4a0`).
- **NVRAM (`0x01a533b4`):** zero writes; guarded to verify `0x01a533b4 == 0x00000000` before applying.

## Offline Verification

```bash
A7CII_CPAPP_B=/path/to/a7cii/cpapp-b.bin python3 verify_volatile_hstype_c2.py
shasum -a 256 -c SHA256SUMS
```
