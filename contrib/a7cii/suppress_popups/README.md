# suppress_popups (A7C II 2.01 — Erlla Method 13)

**Status:** OFFLINE-EMULATED ONLY — not yet tested on physical hardware.

Two independent 100% volatile RAM-only `appFw.so` step modules (zero flash, NAND, `Backup.bin`, or `sdboot-loader` writes):

1. **`hs10bit_a7cii_v1`** (31 sites, 124 bytes, levels 36/37/38):
   Suppresses *"A corresponding environment is required for playback of movies recorded in XAVC HS 4:2:2 10bit."* (`0x44a` → `0x4b7` `CAUTION_ID_NO_CAUTION_DISPLAY`) across Rec Setting (`0x01aa2358`), File Format `0xe8` (`0x01aa50b0`), 12 menu/Fn/S&Q/Timelapse caution getters (`0x01c2f808..0x01c2fda4`), and 17 Recording Setting `.data.rel.ro` (`seg1`) option-row `caution_id` fields (`va 0x05ab7340..0x05aed948`, `file_off 0x05aa7340..0x05add948`).
   - **Behavior:** `hs10bit` takes effect **immediately in RAM**; a cold boot (battery out 10 s) or level-38 putback restores stock.

2. **`ntscpal_a7cii_v1`** (2 sites, 8 bytes, levels 36/37/38):
   Patches both conditional branches (`0x020617dc`, `0x02061d34`) in `rep_boot_controller::init` to skip `"Running on NTSC."` (`0x36b`) / `"Running on PAL."` (`0x373`) modal popups.
   - **Behavior:** `ntsc-pal` applies to **warm standby/resume cycles only** (not cold boot, because a cold boot reloads `appFw.so` from flash).

## CLI Usage

```sh
# Check both (read-only, level 36)
python windows/tools/camera_tests/CT6_memory_read_check/open_gate_apply_c2.py --suppress-popups-check

# Apply individually or together (RAM-only, level 37)
python windows/tools/camera_tests/CT6_memory_read_check/open_gate_apply_c2.py --suppress-hs10bit-only
python windows/tools/camera_tests/CT6_memory_read_check/open_gate_apply_c2.py --suppress-ntsc-pal-only
python windows/tools/camera_tests/CT6_memory_read_check/open_gate_apply_c2.py --suppress-popups-only --popup-mode both

# Put back (level 38)
python windows/tools/camera_tests/CT6_memory_read_check/open_gate_apply_c2.py --suppress-popups-putback
```
