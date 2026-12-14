<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>; Copyright (C) 2026 Maximapple (contributor; see NOTICE) -->
# Sony A7C II (`ILCE-7CM2` 2.01) Start-Up Loader (`c2boot`)

> **WARNING: OFFLINE-EMULATED ONLY — NOT RUN RAM-ONLY OR ON CAMERA HARDWARE.**
>
> All verification of this loader has been performed exclusively offline inside Unicorn AArch64 + Linux VFS emulation (`emu/emu_c2boot.py`, `emu/emu_c2cp_diff.py`, `emu/emu_c2read_out.py`) and host `/bin/dash` flow checks (`tests/test_sdboot_rules_c2.py`). It has **NOT** been run RAM-only on a physical A7C II and has **NOT** been installed on flash. Never install on flash without first reviewing `AGENTS.md` Section 5 and completing RAM-only verification on hardware.

## Summary (Addressing `a7cii#27`)

- **Firmware gate (fail-closed):** Strictly requires `/version.txt == 32014_05.2025101101` (Sony A7C II `2.01`). Other builds (e.g., `32014_05.2025092301`) refuse cleanly before any write.
- **SD-card-selected open gate (`C2BOOT/SETTINGS.TXT` or `C2BOOT.TXT`, raw read-only `O_RDONLY`, `<= 256 B`, no mount):**
  - Supports MBR and superfloppy `/dev/mmcb1` / `/dev/mmcb` across FAT16, FAT32, and exFAT.
  - Card absent on two consecutive cold boots (`nosd` x2) -> self-removes (`/etc/ld.so.preload` unlinked first, then `/etc/c2boot/` removed).
  - Card present without `SETTINGS.TXT` / `C2BOOT.TXT` -> clears `nosd`, applies nothing, runs stock, stays installed.
  - Unrecognized or `> 256 B` settings file -> behaves as absent (runs stock, stays installed).
  - Valid settings file (`plan=<name>` or `gate=4k|57k|69k|squeeze|off`, `family=ntsc|pal`, `ddx=on|off`, `ibis=on|off`) -> executes the compiled-in allowlisted RAM-only step sequence using SHA-256-pinned step libraries.
- **Rule B (`try1`, `try2` 0-byte files):** Created atomically before the first step; cleared **only** after the same `im.elf` PID remains alive 60 s after the last step. Two uncleared attempts trigger immediate self-removal before any step runs.
- **Rule C / D / E compliance:** Counters are strictly 0-byte regular files; any non-empty, symlink, directory, unreadable, or unwritable counter removes the loader. `c2boot_hook.so` only performs the atomic RAM claim (`O_CREAT|O_EXCL`) and spawns the static freestanding binary `c2boot_helper` (no `PT_INTERP`, unaffected by `/etc/ld.so.preload`).
