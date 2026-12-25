# RAM-Only USB-C 3.0 SSD Slot-1 Redirection (`A7C II 2.01`)

> **Status: OFFLINE-EMULATED ONLY — not yet tested on physical hardware.**

Clean, hardened, **100% RAM-only** port of USB-C 3.0 SuperSpeed Host + Slot-1 (`0x1000`) redirection to `/dev/sda` for Sony **ILCE-7CM2 (Ver. 2.01)**, audited from `SonyHax/fx3-open-gate-research/usb-ssd-standalone/`.

This is an ordinary USB RAM-only kit tool (not a start-up loader installed on flash). Pulling the battery reverts everything to factory stock.

## Operational Notes (single-slot Slot 1 — adapted from offline FX2 1.01 emulation)
- **Dummy SD card required in Slot 1:** with Slot 1 empty, Sony's firmware never opens `/dev/sda`.
- **Re-insert the dummy card after `OUTCOME: USB_SSD_RAM_ARMED`:** the redirected disk was only picked up after a "card inserted" event following arming, so on a real camera the dummy card in Slot 1 likely has to be pulled out and re-inserted.
- **Already-open Slot 1 stays on SD:** if Slot 1 is already open when the patch runs, it stays on the SD card until it is closed and reopened.
- **Separate loader vs daemon outcomes:** the USB loader emits `OUTCOME: USB_SSD_DAEMON_STARTED` when launching the daemon; only the daemon emits `OUTCOME: USB_SSD_RAM_ARMED` (written to `/tmp_wbshd/usb_ssd_ram.log`) after USB host mode, strict exFAT validation, all 5 instruction patches, and the Slot 1 redirect all succeed.

## Single-Slot Safety & Hardening
- **Slot policy:** Single-slot body: targets Slot 1 (`0x1000`) strictly via live `InfraMediaConfig` match; **NO** blind `TARGET_SLOT_FALLBACK` (aborts safely if `0x1000` is not found in live `MCFG`).
- **Zero `/dev/mem` RW mapping** and **zero `/proc/udm/*` writes**. Logs go to `/tmp_wbshd/usb_ssd_ram.log` (re-run over USB with `--clear-result` to fetch and clear).
- **Stock-only `ensure_stock_usb_kmods()`**: loads only the 7 allowlisted Sony `/usr/kmod/*.ko` modules if absent from `/proc/modules` (`lstat` regular-file + `<= 4 MB` check). All 7 `.ko` files verified present with zero `nflash`/`/setting`/`Backup.bin`/`dmode`/`mmcb` references.
- **Strict old-value guards, starting-state refusal & restore on exit:** validates unique `devinfo` match, classifies starting state (`VERIFIED_STOCK`, `PRE_MODIFIED_FULL`, `PRE_MODIFIED_PARTIAL`, `UNEXPECTED`), **requires `VERIFIED_STOCK`** before any RAM write (refusing `PRE_MODIFIED_FULL` / `PRE_MODIFIED_PARTIAL` with `OUTCOME: REFUSED_NON_STOCK_START` and zero writes), reads back all 5 `mcmn_drv_scsi_open` words before flipping `devinfo[i].open`, and on `SIGTERM`/disconnect/partial failure restores `devinfo[target].open -> mcmn_drv_rm_open` (`0x3c474`) and all 5 patched words (guarded against external changes).
- **Separated exit summary & recovery status:** every daemon exit path logs `STARTING_STATE`, `END_REASON`, `RECOVERY_RAM`, `RECOVERY_USB`, `RECOVERY_STATUS` (`Verified` / `Failed` / `Unknown` / `Nothing to restore`), and `EXIT_CODE` (`0` clean/verified or nothing to restore, `1`–`4` failure/refusal, `5` recovery failed, `6` recovery unknown due to external RAM modification).
- **Strict exFAT validation (`O_RDONLY`):** accepts only superfloppy exFAT (`EXFAT   ` at LBA 0 + 3), MBR partition with exFAT VBR, or protective MBR (`0xEE`) + GPT (bounded to `<= 128` entries) with exFAT VBR. Unreadable LBA 0 or non-exFAT disks abort with `OUTCOME: REFUSED_NON_EXFAT_SSD` and tear down USB host mode cleanly.
- **UDC cable-disconnect check:** polls `/sys/class/udc/*/state` before switching to USB host mode and refuses with `OUTCOME: REFUSED_USB_HOST_CABLE_ATTACHED` if still `configured` or `attached` (gracefully continues when no UDC state file exists).
- **Hardened `ptrace` remote `ioctl` + remote `STOP` teardown:** explicitly handles `WIFEXITED`/`WIFSIGNALED` vs `WIFSTOPPED`, distinguishes `SIGTRAP|0x80` syscall stops from unrelated signals, checks `PTRACE_SETREGSET`/`PTRACE_DETACH` safely without touching dead tracees, and issues best-effort remote `OTGCORE_IOCTL_STOP` on failure or exit when `im.elf` holds `/dev/usb/otgcore`.
- **Hold-loop disconnect & re-enumeration monitor:** polls `/sys/block/sda/size` and scans `/sys/block/sd*`, logging `WARN: SSD_DISCONNECTED` / `WARN: SSD_RENUMBERED` and restoring Slot 1 + tearing down USB host mode on disconnect.
- **Storage identity continuity (OFFLINE-EMULATED ONLY):** captures `size_bytes`, exFAT `vbr_lba`, `vol_serial` (VBR `+0x64`), `vendor`, `model`, and `/sys/block/sda` devpath at arming (`SSD_IDENTITY:`). During recording, the 2s hold loop checks sysfs metadata only (zero block I/O during normal ticks); on change it optionally reads the VBR once (`O_RDONLY`), logs `WARN: SSD_IDENTITY_CHANGED`, and cleanly restores RAM and tears down USB (`END_REASON: SSD_IDENTITY_CHANGED`).
- **Sync checkpoints & operator log assessment (OFFLINE-EMULATED ONLY):** flushes `CHECKPOINT:` markers via `fsync(fileno(stderr))` at `PRE_USB_HOST`, `PRE_RAM_PATCH`, `POST_RAM_PATCH`, `PRE_RECOVERY`, and `POST_RECOVERY`. `assess_operator_log_report()` treats any log truncated after entering `PRE_USB_HOST` or `PRE_RAM_PATCH` (missing `CHECKPOINT: POST_RECOVERY`, `RECOVERY_STATUS: `, or `EXIT_CODE: `) as `Unknown` rather than assuming clean recovery.
- **Exclusive `flock()` lockfile** in RAM (no substring `SIGKILL`).
- **Tally IPC disabled** on A7C II 2.01 (queue ID not independently verified on `2.01`).
- **Verified FW hashes:** `libInfraMediaCommon.so` `d7cd602e9348e517...`, `libInfraMediaConfig.so` `756aa62554f970b7...` (`mp_infraIns` @ `0x1c478`).

## Disassembly Note on `0x3f35c` and `0x3f364` (`+0x170`)
Auditing A7C II 2.01 `libInfraMediaCommon.so` `0x3f348..0x3f430` (with `add x20, x19, #0xa0` at `0x3f138`):
- `0x3f35c` (`mov x0, #0x20000`) is divided by sector size (`x1`, loaded from `[x29, #0x50]`) via `udiv x0, x0, x1` at `0x3f360` and stored to `[x20, #0x28]` == **`[x19, #0xc8]`** (with `x2 = 1` stored at `[x20, #0x30]` == `[x19, #0xd0]`). Patching it to `#0x100000` increases the reported block-count numerator (`1 MiB / sector_size`) rather than programming a DMA ring directly.
- `0x3f364` (`mov w1, #3`) is stored to `[x20, #0x50]` == **`[x19, #0xf0]`** (`0x3f368`) **and** reused for **`[x19, #0x170]`** (`0x3f3c0`). Patching `w1` to `0x2d0` therefore writes `0x2d0` into **both** `[x19, #0xf0]` and `[x19, #0x170]` — the same register-reuse quirk inherited from upstream (matching FX2 1.01), documented here rather than silently altering the pinned patch set without another full emulation pass.

## Re-running to Fetch the Log (`--clear-result`)
Because `readcheck_result.txt` stays on the RAM disk after the first run, pass `--clear-result` (optionally with an explicit 64-hex SHA-256, or omit it to auto-read the latest saved `out/CT6_*/manifest.json`) to delete the saved result and fetch `/tmp_wbshd/usb_ssd_ram.log` without a cold boot:
```bash
python run_usb_ssd_ram.py --go --clear-result
python run_usb_ssd_ram.py --go --clear-result <SHA256> --clear-only
```

## Limitations & Recovery
- **100% RAM-only:** zero flash writes (`/usr`, `/etc`, `/var`, `/setting`, `Backup.bin` untouched). Pulling the battery reverts everything to factory stock.
- **No suspend/hibernation re-arm:** power-switch suspend/resume may drop USB host mode.
- **Open hardware validation item:** live A7C II 2.01 USB-C PD VBUS source current, real SSD sustained write speed/heat, and `MCFG` slot ID `0x1000` path have not yet been observed on physical hardware.

## Build & Offline Verification
```bash
python build_usb_ssd_ram.py
python run_usb_ssd_ram.py --selftest
python -m pytest test_usb_ssd_ram.py -v
```
