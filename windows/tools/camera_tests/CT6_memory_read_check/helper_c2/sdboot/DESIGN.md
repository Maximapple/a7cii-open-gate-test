<!-- SPDX-License-Identifier: GPL-3.0-only -->
<!-- Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>; Copyright (C) 2026 Maximapple (contributor; see NOTICE) -->
# Design & Compliance Notes (`c2boot`, `AGENTS.md` Sections 1–6)

**Status:** OFFLINE-EMULATED ONLY — NOT RUN RAM-ONLY OR ON CAMERA HARDWARE.

## Compliance Mapping

1. **Section 1 (Allowed operations):**
   - Reads firmware identity, `/sys/kernel/debug/suspend_stats`, SD block nodes (`O_RDONLY`), and `/proc/<im.elf>/maps` + `/proc/<im.elf>/mem`.
   - Writes ephemeral runtime files (`c2boot.log`, `c2boot.g*`, `c2boot.lock.*`, `c2boot.busy`, `c2boot.last_plan`, `c2boot.kitresult`, `c2boot_<step>.txt`) only under `/tmp_wbshd/`.
   - Writes camera memory exclusively through SHA-256-pinned step libraries (`L13`, `H5`, `P5`, `K5`, `J5`, `M5`, `N5`, `L16`, `K16`, `M16`, `S16`, `D16`, `C16`, `I16`, and outside encoder steps `X18..X25`).
   - Creates and deletes only 0-byte empty counter files (`nosd`, `try1`, `try2`) inside `/etc/c2boot/`.
   - Self-removal always unlinks `/etc/ld.so.preload` + `fsync("/etc")` **first**, then deletes `/etc/c2boot/*` and removes `/etc/c2boot/`.

2. **Section 2 (Unreachable operations):**
   - No `mount`/`umount`, no format tools, no `/setting/*` or `Backup.bin` access, no raw block writes, no kernel module / reboot / kill / sysrq calls, no execution of anything read from SD card.

3. **Section 3 (Rules A–E):**
   - **Rule A:** Two consecutive cold boots (`suspend_stats == 0`) with no SD card self-removes via 0-byte `nosd`. Any boot with a card clears `nosd`. Card present without `SETTINGS.TXT` / `C2BOOT.TXT` runs stock and keeps loader installed.
   - **Rule B:** `try1` / `try2` created (`O_CREAT|O_EXCL`) before first step; cleared only if `im.elf` preserves the exact same PID for 60 s (`12 x 5 s`) after the last step.
   - **Rule C:** Damaged, non-empty, symlink, directory, orphaned `try2`, unexpected counter names, or unreadable/unwritable counters/folder trigger immediate self-removal.
   - **Rule D & E:** `c2boot_hook.so` claims `/tmp_wbshd/c2boot.g<n>` (`O_CREAT|O_EXCL`), double-forks, checks manifest, and execs static `c2boot_helper`. `c2boot_helper` acquires `/tmp_wbshd/c2boot.lock.<n>` (`O_CREAT|O_EXCL`); a second helper in the same boot triggers self-removal.

4. **Section 4 (SD card is data, never command):**
   - `SD_FILE_CAP = 256` bytes. Matched strictly against `c2boot_plans[]`. Unrecognized or oversized settings behave as absent (stock, no removal).

5. **Section 5 (Offline emulation gates):**
   - Verified via `tests/test_sdboot_rules_c2.py` -> `emu/emu_c2boot.py` (Gates 5.1–5.5), `emu/emu_c2cp_diff.py`, and `emu/emu_c2read_out.py`.
