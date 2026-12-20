# RAM-Only Live Exposure Waveform V2 (`waveform2_a7cii_v1`) — Sony ILCE-7CM2 2.01

> **Status: NOT CALLABLE YET over USB / OFFLINE-EMULATED ONLY — not yet tested on physical hardware.**
> **Scope:** Strictly 100% RAM-only. Zero flash writes, zero `/setting`, zero `Backup.bin`, zero UXC edits.
> **Apply guard:** `libJit_a7cii_wfm2_apply.so` runs Phase 1 read-only guard/zero-cave checks only and unconditionally refuses with 0 bytes written until a live-USB mechanism to invoke `wfm2_cp_mmu_stub` (`XN=1 -> XN=0`) on the CP is implemented and hardware-verified.

## Source Attribution
- Adapted from `waveform2_a7rv_v1` (ported from `hearts-ace/sony-a7r5-custom-firmware`, `firmware/r5/waveform/`) and Erlla Method 20 (`waveform-display-v2`).
- Flash-only pieces (UXC string banks, `appFw.so` `PH[28..29]` rebuild, `.rela.dyn` menu swaps, `ASP2`, `DCAL`, `LensWB`, cold-boot loader) are completely excluded.

## Binary-Proven Globals Resolved on ILCE-7CM2 2.01
| Global | Address | Proof |
|---|---|---|
| `CP_GFW_ASPECT_VA` | `0x0165A800` | `[0x0165A720 + 0xE0]`; exact getter (`0x00353FF2`) & setter (`0x003561D8`) match vs A7R V `+0xCC` |
| `CP_GFW_EXEC_MODE_VA` | `0x0165B474` | `[0x0165A720 + 0xD54]`; exact writer (`0x00B203BE` via `0x008DB1B8`) match vs A7R V `+0xDAC` (`0x00AEFD0E`) |
| AP `direction_ptr` | `0x07F612C8` | 1-of-1 unique match at table `0x0561B0B8` idx `844` (matching A7R V `0x054A35D0` / A7 IV `0x0554FBD0` idx `844` + L1/B/O/L1/L1 markers) |
| AP `mapping_ptr` | `0x07E670D8` | 1-of-1 unique match at table `0x0558D3F8` idx `5` (397-slot table matching A7R V/A7 IV 391-slot table; replaces prior unverified `0x07E89F80` candidate) |

## Disjoint Zero Caves (0 Overlap Verified)
| Side | Region | Size | Stock Zero / Ref Audit |
|---|---|---|---|
| CP code | `0x00D02000..0x00D03000` | 4,096 B | 0 nonzero, 0 lit/movw/movt refs |
| CP MMU stub | `0x00C2FA00..0x00C2FA78` | 120 B | 0 nonzero, 0 lit/movw/movt refs |
| CP RW state | `0x00118800..0x00119800` | 4,096 B | 0 nonzero, 0 lit/movw/movt refs |
| AP `PH[0]` relays | `0x051A6D80..0x051A6DD0` | 80 B | Inside 769 B pure-zero RX tail (`0x051A6CFF..0x051A7000`), past `cineei2` (`0x051A6D00`) |

Disjoint from `hdmi32_pro_c2_v1` (`0x00C2F410..0x00C2F600`), `desqueeze_af_c2` (`0x00C2F620..0x00C2F920`), `ddxbase_c2_v1` (`0x00C2FF40..0x00C30000`), `desqueeze_af` act/trk (`0x0012852C`, `0x00129924`), and `cineei2_c2_v1` (`..0x051A6D00`).

## A7C II 2.01 Specifics
- `lcd_disp` (`0x020E39D0`, 5-col `x19 - x0 == 30`) and `evf_disp` (`0x020F4604`, 8-col `w1 == 5`) MUST branch to stock epilogues (`0x020E39B0` and `0x020F45B0`) rather than bare `ret`, to restore callee-saved registers and pop the caller frame.
- `opd_publish` (`0x0030398C`) uses `r5` (controller) and `r4` (displaced byte) with `current_completed` at `ctrl + 0x1D0`.

## Build & Verify
```bash
A7CII_CPAPP_B=/path/to/cpapp-b.bin A7CII_APPFW_SO=/path/to/appFw.so A7CII_SENCORE_SO=/path/to/libsencore.so \
  python3 contrib/a7cii/waveform2_ram/build_waveform2_ram_a7cii.py
A7CII_CPAPP_B=/path/to/cpapp-b.bin A7CII_APPFW_SO=/path/to/appFw.so \
  python3 contrib/a7cii/waveform2_ram/emu_waveform2_ram_a7cii.py
A7CII_CPAPP_B=/path/to/cpapp-b.bin A7CII_APPFW_SO=/path/to/appFw.so \
  pytest -q tests/test_waveform2_ram_a7cii.py
```

## Opt-In `.text`-Tail One-Shot `mmu_map` Trampoline (`waveform2_a7cii_tramp_v1`)

> **Status: OFFLINE-EMULATED ONLY (opt-in) — not yet tested on physical hardware. NOT wired into default `open_gate_apply_c2.py`.**

Separate opt-in artifacts keep the default `waveform2_a7cii_v1` refusal posture (`libJit_a7cii_wfm2_apply.so`) untouched:
- `wfm2_cp_tramp.S` → `out/wfm2_cp_tramp.bin` (`408 B` @ `0x00C2FB00..0x00C2FC98`, 616 B headroom inside `0x00C2FB00..0x00C2FF00`; disjoint from `hdmi32_pro`, `desqueeze_af`, legacy `0x00C2FA00..0x00C2FA78`, and `ddxbase`).
- All 5 CP hooks branch into the already-RX (`XN=0`) `.text` zero tail, never directly into `0x00D02000`.
- `notify` (`0x001B8106`, task context) runs an atomic `ldrex`/`strex` one-shot claim (`0 -> 1`) on `0x00118FF0` (offset `0x7F0` inside the zeroed RW state region), calls stock ARM `mmu_map(0x01A93D44, 0x00D02000, 0x1000, 0x00D02000, 0x0F, 1, -1)` at `0x0061A81C`, runs `ICIALLU` + `BPIALL` + `DSB SY` + `ISB SY`, and publishes `flag=2` (or permanent fail-closed `flag=3`).
- The other 4 gates (`opd_publish`, `vsync_arm`, `vdf_div`, `orient_rx`) check `flag==2` and execute their exact displaced stock instruction until unlocked.
- `libJit_a7cii_wfm2_tramp_putback.so` restores all 5 AP + 5 CP hooks first, then zeroes AP relays, CP payload, CP trampoline, and CP RW state (including `flag`) without unmapping `0x00D02000`.

```bash
A7CII_CPAPP_B=/path/to/cpapp-b.bin A7CII_APPFW_SO=/path/to/appFw.so A7CII_SENCORE_SO=/path/to/libsencore.so \
  python3 contrib/a7cii/waveform2_ram/build_waveform2_ram_a7cii_tramp.py
A7CII_CPAPP_B=/path/to/cpapp-b.bin A7CII_APPFW_SO=/path/to/appFw.so \
  python3 contrib/a7cii/waveform2_ram/emu_waveform2_ram_a7cii_tramp.py
A7CII_CPAPP_B=/path/to/cpapp-b.bin A7CII_APPFW_SO=/path/to/appFw.so \
  pytest -q tests/test_waveform2_ram_a7cii_tramp.py
```

## Honest Hardware Caveats
- Live Cortex-A9 MPCore `XN=1 -> XN=0` transition via `mmu_map(0x01A93D44, 0x00D02000, 0x1000, ...)` from `0x00C2FA00` has **not** yet been run on physical hardware.
- `libJit_a7cii_wfm2_{apply,putback}.so` has **not** yet been loaded over USB on a physical ILCE-7CM2.
- No UI menu entry exists in RAM-only mode (control via volatile RAM words `enable_waveform` and `enable_level_hist` in `wfm2_ap_env`).
