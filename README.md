# A7C II open gate: field test kit

For the Sony A7C II (ILCE-7CM2) on firmware **2.01**. A port of the A7 IV open-gate kit (a7iv-open-gate-test).
Writes **temporary settings** into the camera's memory **only**; a cold boot (battery out for 10 seconds) returns it to stock.

> **What has run on an A7C II so far:**
>
> - a contributor's camera recorded the 4K and 5.7K open gate through the Linux launchers (field runs 7 and 12, 2026-11-25);
> - a user reports that the De-Squeeze Display menu (`--dsq-menu`, kit 0.8) works (2026-11-29);
> - the Big 6 Home Screen (`--big6`, kit 1.1) works on an A7C II (2026-12-09);
> - on a camera that shows Ver. 2.01 but runs another software build, step 4 refused and nothing was written (see the end of this page).
>
> Every step is the A7 IV's working step, rebuilt for the A7C II's firmware: the same tables found at the A7C II's addresses and
> checked byte for byte, and each library run against a model of the A7C II. Each step first checks that the camera's memory holds
> exactly the A7C II 2.01 stock bytes and writes nothing otherwise. Testers: please send the `camera_private` folders and say what
> the camera did.

## What it does

| | 4K | 5.7K |
|---|---|---|
| File | 3840x2560, XAVC HS 4K or XAVC S 4K | 5760x3840, XAVC HS 4K |
| Frame rate | 24p (NTSC), 25p XAVC S 4K (PAL) | 24p (NTSC), 25p XAVC S 4K (PAL) |
| Bit rate | the menu's | the 100M settings record at about 300 Mbps (use a fast card) |
| MP4 headers (tkhd, stsd, Sony's PROF box) | say 3840x2560, 3:2 | say 5760x3840, 3:2 |
| Pictures | as the camera's | I and P only (no duplicate frames), first picture shown |
| Rear screen | 3:2, whole picture, focus frames drawn | the same |
| De-squeeze preview | optional (`--cycle`): **C2** in movie mode: 3:2 -> 2:1 (1.33x) -> 2.4:1 (1.6x) -> 3:2 | the same |
| De-Squeeze Display menu | optional (`--dsq-menu`, kit 0.8): nine choices in movie and stills, on any custom key (below) | the same |

The A7C II has no C3 key, so the preview key is **C2**. Since kit 0.6 (2026-11-29) the C2 preview cycle is an option, off by default,
because it has been reported not to work on the A7C II: without it C2 keeps its own function. Add `--cycle` to a launcher, or tick
*C2 key preview cycle* in the window or the app, to try it (in movie mode C2 is then taken over; in stills it works as before).
The file is not de-squeezed; only the preview is.

The MP4 headers state the real size, so editors (e.g. DaVinci Resolve) and players open the files at 3:2 with no ffmpeg remux, as on
the A7 IV. Sony's own XML block inside the file (NonRealTimeMeta) still says 3840x2160, 16:9: the camera's writer has no 3:2 entry for
it. Check a file with MediaInfo (Width/Height), not ffprobe, which reads the stream and always showed the real size. `--no-meta` gives
the camera's own headers (3840x2160). 5.7K files do not play back in the camera.

- `windows/open_gate_4k.cmd`, `windows/open_gate_5.7k.cmd`: apply. `windows/open_gate_putback_4k.cmd`, `..._5.7k.cmd`: put back step by step (a cold boot does the same).
- `windows/open_gate_4k_dsq_menu.cmd`, `windows/open_gate_putback_4k_dsq_menu.cmd`: the 4K state with the De-Squeeze Display menu, and its put back (kit 0.8).
- `macos/*.command`: the same launchers on a Mac.
- `linux/*.sh`: the same launchers on Linux.
- `windows/open_gate_window.cmd`, `macos/open_gate_window.command`, `linux/open_gate_window.sh`: the same in a window (below).
- `android/A7CII-OpenGate.apk`: the phone app (USB-C to the camera), when published.

Options (add them after the launcher name in a command window): `--ntsc`, `--pal`, `--cycle` (the C2 preview cycle), `--dsq-menu`
(the De-Squeeze Display menu), `--no-lcd32` (no screen steps), `--rate100` (5.7K at the menu's bit rate), `--no-meta` (camera's own
MP4 headers), `--replug` (one USB connection per step, the old way), `--dry-run`, `--selftest` (both send nothing). The put-back
launchers also put the C2 cycle back if it is applied (`--no-cycle` skips that); with `--dsq-menu` they put the menu back first.
Every launcher shows the kit's version when it starts (kit 0.9).

### The De-Squeeze Display menu (kit 0.8, `--dsq-menu`)

The A7 IV kit's De-Squeeze Display menu, ported to the A7C II. One more step at the end of an apply (after the rear-screen step)
makes **MENU > Display Option > De-Squeeze Display** appear. Sony hides that item on the A7C II; the step shows it with nine
preview choices:

- **3:2** (normal lens), **2:1** (1.33x anamorphic), **2.25:1** (1.5x), **2.39:1** (1.6x), **2.55:1** (1.7x);
- **1.33V / 1.5V / 1.6V / 1.7V** for an anamorphic lens turned 90 degrees (bars left and right).

It works in movie **and** on stills, with one setting for both, and it can go on **any custom key** (MENU > Setup > Custom Key,
movie or stills, page Display Option). That includes C2, instead of the C2 preview cycle. Only the preview changes; the file does not.

- It needs the rear-screen step, so it does not go with `--no-lcd32`.
- It goes with `--cycle`: C2 then still steps 3:2 / 2:1 / 2.4:1 in movie. After any other menu choice a C2 press does nothing until
  3:2, 2:1 or 2.39:1 is chosen in the menu.
- In the window and the app it is the *De-Squeeze Display menu* box.
- Before a put back without a cold boot: choose 3:2 in the menu, then put back with `--dsq-menu`. The menu's put back goes first.
- One camera setting can change: if Sony's own hidden De-Squeeze Display setting is on, the first choice turns it Off through Sony's
  own code, as its menu would. It is normally Off already, and that one setting is kept after a cold boot.

**It works on an A7C II:** a user reports the menu working (2026-11-29, kit 0.8). It is built from the A7C II's own firmware files
and was checked offline before that: Sony's menu code runs with the step's changes in an emulator, the code that sets the preview is
emulated, and the write library runs against a model of the camera. If the menu step stops, the steps before it stay applied and
record as usual. Reports of what each choice shows (movie and stills, the V choices, a custom key) are still welcome.

### Big 6 Home Screen (optional, kit 1.1, works on an A7C II)

The A7 IV kit's Big 6 step, ported to the A7C II (`big6_c2_v1`). It adds Sony's **HOME** function to the movie custom keys: then
**MENU > Setup > Custom Key (movie)**, set a key other than C2 (C2 is the preview cycle's key with `--cycle`) to **HOME**. In movie
that key opens Sony's Big 6 Home Screen (frame rate, shutter, ISO, white balance, iris and the picture look); the same key, or the
dial on stills, leaves it. It is three bytes of the custom-key table in main-processor memory, independent of every other step.

- `--big6`: one more step at the very end of an apply (after `--dsq-menu`); with `--putback` it is put back first.
- `--big6-only` / `--big6-putback` (`big6_apply` / `big6_putback` launchers): apply or put back this step alone, on its own or on top
  of an open-gate state. A put back (or a cold boot) takes HOME off the key lists; a key already set to HOME keeps it (below).
- In the window and the app: the *Big 6 Home Screen* box and the *Big 6 Home Screen only* / *Put back Big 6* buttons.

**Works on an A7C II** (2026-12-09), as on the A7 IV. It was built and emulated first (30/30 on the A7C II's own firmware). The
frame-rate tile may show no guide text (two guide texts are missing in this firmware).

A key set to HOME keeps that setting after a cold boot and still opens the Big 6 screen, even before the step is applied again. The
Custom Key menu may then show that key as blank. To stop it, set the key to another function.

### One USB connection for the whole apply (since 2026-11-29)

An apply now sends every step in **one USB connection**: no unplugging and replugging between steps. The steps are the same pinned
libraries with the same checks, one after another in the same service session (`one_session.py`); it stops at the first step that
is not done and sends nothing after it. Before it touches the camera it runs the whole plan on a simulated camera. `--replug` (or the
"Replug between steps" box in the window and the app) gives the earlier way, one connection per step. The put-back launchers still go
one connection per step. **One connection has not run on an A7C II yet:** several steps in one connection have worked on an A7 IV
and on an FX2, but this kit's A7C II build of it has only been checked on a simulated camera. If your camera stops at step 2 with "no result was
read", cold boot it and apply again with `--replug`, and please send the `camera_private` folders.

### The desktop window

`windows/open_gate_window.cmd` (Windows), `macos/open_gate_window.command` (macOS) and `linux/open_gate_window.sh` (Linux) open a
window with a button for each of the four launchers and Read camera info, the NTSC / PAL choice, the "De-Squeeze Display menu",
"C2 key preview cycle", "Big 6 Home Screen" and "Replug between steps" boxes, the extra options, an About box (kit version, build id,
licence and credit), and
Self-test / Dry run buttons (these send nothing). It runs the same apply script with the same arguments as the launchers, shows the
command line and the output, and asks the script's questions (firmware version, `YES`) in dialogs. On macOS and Linux it asks for your
password once, for the same reason the launchers do. Run the setup script first; it needs Python with Tk (python.org's installer has
it; on Linux: `python3-tk`, `python3-tkinter` or `tk`). See `desktop/README.md`. The window has not been run on macOS or Linux yet.

## Before you start

1. Firmware 2.01 (Menu > Setup > Version).
2. Set File Format (XAVC HS 4K or XAVC S 4K), 24p (NTSC) or 25p with XAVC S 4K (PAL), full frame (APS-C/Super 35 off), not S&Q.
3. Cold boot: power off, battery out for 10 seconds, battery in. Turn on with the Still/Movie/S&Q switch on **stills**.
4. Connect USB, USB Connection Mode: Mass Storage. Re-select it whenever the camera shows its USB connection prompt (with `--replug`
   and the put-back: also between steps, after each unplug and replug); do not power the camera off.

While it is applied, record only in the format and frame rate above, full frame. Other formats, HD, S&Q and APS-C are not set up.

## Windows

Once: install Python 3, run `windows/setup.cmd`, then install the libusb-win32 driver for the camera with Zadig (camera on, Mass
Storage; again once it has switched to service mode). Then run a launcher.

## macOS

Once: double-click `macos/setup.command` (Python 3.9 or later; no Homebrew, no driver). Then double-click a launcher; it asks for
your password to take the camera over from macOS's own USB driver. If macOS refuses to open a .command file, use System Settings >
Privacy & Security > Open Anyway.

## Linux

The Linux launchers are **gsaintmartin's** work (the Linux port: `setup.sh`, `run.sh`, the launchers, the NixOS shell and flake,
the usb-storage takeover), and their field runs gave the first A7C II open-gate recordings. Thank you.

Once: install Python 3 (3.9 or later) and libusb with the distribution's package manager (Debian/Ubuntu: `python3`, `libusb-1.0-0`;
Fedora: `python3`, `libusb1`), then run `linux/setup.sh`. On NixOS nothing is installed by hand: `setup.sh`, `run.sh` and the
launchers put themselves inside the Nix shell of `linux/shell.nix` (Python 3 and libusb from nixpkgs, the library path set —
NixOS has no ldconfig cache, so Python cannot find libusb without it); `nix develop linux/` (`linux/flake.nix`, nixpkgs pinned
by `linux/flake.lock`) brings the same shell. Then run a launcher, e.g. `linux/open_gate_4k.sh` (make it executable first:
`chmod +x linux/*.sh`); it asks for your password: unmounting the camera's card and taking it over from Linux's own usb-storage
driver need admin rights. No driver is installed. The sessions are in `windows/camera_private`, as on Windows and macOS.

## Android

**App 1.1 (2026-12-06):** the *Big 6 Home Screen* box adds `--big6` to Apply and Put back, and *Apply Big 6 only* / *Put back Big 6*
run that step alone (works on an A7C II). An *About* section shows the app's version, the kit's build id, the licence and the
credit. Not run on a phone yet.

**App 0.9 (2026-11-29): USB fix.** The app now sends every USB write to the camera in pieces of 16 KB, as a PC does. Before, a phone often failed to send the larger programs (about 50 KB) in one go: the run stopped with "The write got no answer" and the camera dropped off USB (seen on an A7S III tester's phone). The camera receives exactly the same data, and the kit's files are unchanged. Not run on a phone yet. Also in 0.9 (2026-11-30, with kit 0.9): the screen's notes say what has run on A7C II cameras, and the De-Squeeze menu option that it works.

**App 0.8 (2026-11-29):** the *De-Squeeze Display menu* box adds `--dsq-menu` to Apply, Put back and Dry run, as on the PC. It
needs *Rear screen 3:2*, and the Self-test button also runs the 4K apply with the menu as one simulated session.

**App 0.6 (2026-11-29):** the *C2 key preview cycle* box (off by default) is now the only way the app adds the C2 cycle, as `--cycle`
on the PC; unticked, C2 keeps its own function.

**App 0.5 (2026-11-29): new screen.** It scrolls at any text size, with *Setup* and *Log* tabs; *Self-test*, *Dry run*, *USB devices* and *Export logs* are under *Tools*; a run shows its last line, whether the camera is on USB and then the result in a bar at the bottom, and *Share zip* sends the exported logs from the phone. The buttons run the same steps as before.

USB-C to C cable and a phone with USB OTG. Camera on stills, Mass Storage, then pick 4K or 5.7K and tap Apply. Since app 0.4 every
step goes in one connection; tick "Replug between steps" for the old way. Not run on a phone yet.

## What to report (first runs)

Does each step say DONE; does it record; the clip's size and frame rate (MediaInfo); does the picture show the whole sensor height
(compare with a photo of the same scene); the rear screen in movie mode; what C2 does; whether switching the camera off and on
removes the settings; anything odd. With `--dsq-menu`: is the De-Squeeze Display item there (movie and stills), what each choice
shows on the rear screen, and does a custom key set to it open the choices. With `--big6`: does a movie key set to HOME open the Big 6
Home Screen, what each tile shows, and does the key close it. Zip and send the newest folders in `windows/camera_private`.

## If step 4 stops: "lm guard ... is not as in the file"

Some cameras that show **Ver. 2.01** run a different build of the camera software than Sony's 2.01 download the kit is made from.
Steps 1-3 then work, and step 4 refuses before writing anything (that refusal is the safety check). Cold boot the camera, then run
**Read camera info**: `windows/collect_camera_info.cmd`, `macos/collect_camera_info.command`, `linux/collect_camera_info.sh`, the
desktop window's "Read camera info (read-only)", or the app's **Read camera info** button.

It is READ-ONLY: no library is sent, nothing is written or deleted. It reads the camera's build stamp (`/version.txt`) and the files the
kit patches or relies on (about 150 MB in all, so it can take a few minutes; `--small` leaves out the three big ones), compares each
with Sony's 2.01, and keeps the files that differ in the newest `camera_private` folder, with `collect_report.txt`. Zip that folder
(on the phone: Export logs) and send it: with those files the kit can be built for that camera's software too.

## More modes and codecs (kit 1.0, 2026-12-01)

Ported from the A7 IV and FX2 kits. **None of this has run on an A7C II**; each design was rebuilt on the A7C II 2.01's own tables and emulated against its own files. Every step still writes nothing unless the camera holds the 2.01 stock bytes. Each option is also in the desktop window and in the phone app (Size, Recording format).

| What | How | Where it ran before |
|---|---|---|
| **6.9K, 6912 x 2880 (2.4:1)**: the whole 3:2 sensor squeezed vertically (rows reduced 1.6 times), for 1.6x anamorphic lenses; NTSC or PAL; 300 Mbps, headers 6912x2880 | `open_gate_6.9k.cmd` / `.command` / `.sh`, or `--size 6912x2880` (`--no-meta`: the classic encoder step) | the classic step recorded on an A7 IV (2026-11-20) |
| **Open gate beyond 5.7K, PAL only**: 5760x4224, 6144x3968, 6144x4096, 6528x4224, 6528x4288; XAVC S 4K 25p; 6144x4096 and up record 100M 4:2:0 8-bit | `open_gate_beyond_5.7k_pal.cmd` (5760x4224; add `--size 6528x4288` etc.) | each size ran on a PAL FX2 (2026-11-28) |
| **XAVC S-I 4K (AVC All-Intra)** at 3840x2560 or 5760x3840 | `--si` | 5.7K ran on an A7 IV (24p) |
| **XAVC S-I 4K recorded as HEVC, I pictures only** | `--si-hevc` | 5.7K ran on an A7 IV (24p) |
| **HEVC at 25p, PAL**: XAVC S 4K 25p 4:2:2 10-bit records HEVC (two instructions of the camera application's code; the A7C II's appFw code writes have no camera result yet) | `--hevc25` | ran on a PAL FX2 (2026-11-28) |
| **4-Axis Anamorphic IBIS Roll Lock**: disables Roll axis IBIS compensation while keeping Pitch, Yaw, X, and Y active (`ibisroll_c2_v1`, 5 words in `cpapp-b.bin` RAM; offline-emulated only) | `ibisroll_apply.cmd` / `.command` / `.sh`, or `--ibisroll-only` / `--ibis-roll-lock` | same mechanism ran on ZV-E1 / FX3 |

`--si`, `--si-hevc` and `--hevc25` are one choice. Put backs: add `--putback` with the same options. **30p is not set up.** Please report what ran, with the camera_private folders.

## Licence and credit

Copyright (C) 2026 Arcane Lantern — https://github.com/ArcaneLantern

Licensed under the GNU General Public License, version 3 only (GPL-3.0-only), with additional terms under section 7. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

If you use this work, or anything taken from it (code, designs, patch sites and values, helper libraries, findings), including a port to another camera:

- keep the copyright line and the link above, and the LICENSE and NOTICE files;
- credit **Arcane Lantern** with a link to https://github.com/ArcaneLantern, in your source, your README and where your program shows its legal notices;
- mark your changes, and don't present this work, or a work based on it, as your own original work or claim copyright in it;
- keep the licence: a work based on this one stays GPL-3.0-only with the NOTICE terms, so it can't be relicensed (MIT, Apache or closed source);
- don't use the name Arcane Lantern, or our contributors' names, to promote your work or in its name: "based on Arcane Lantern's work" with the link is the credit to give.

Contributors keep the copyright in their own contributions (see NOTICE). Not affiliated with Sony. This kit comes with ABSOLUTELY NO WARRANTY; patching a camera is at your own risk.

The Linux port is **gsaintmartin**'s; the dead/hot-pixel fix and other fixes are **Maximapple**'s; the macOS launchers and
USB takeover come from **leogenot**'s work on the A7 IV kit. Sony-PMCA-RE (MIT, ma1co) is vendored in `windows/tools/third_party`.
See NOTICE for every contribution and third-party licence.

## Wave 5 ports and firmware audits

### FX2-style AWB Priority tuning (`awb_fx2_c2_v1`)
- **Status:** **OFFLINE-EMULATED ONLY — not yet tested on physical hardware** (writes 3 Thumb-2 words in `cpapp-b.bin` RAM via levels 16/17; cold boot restores stock).
- Sites in A7C II `2.01` `cpapp-b.bin` (`LOAD_BASE = 0x108000`, SHA-256 `f5a477588698ef965748903b8959a39ce4f59ffd4aee4d4234ef1670f56a1428`):
  - `0x257750`, `0x25774c` (`ldrb.w r1, [r6, #0x930]` -> `mov.w r1, #0x61`, White priority `+97`)
  - `0x257758` (`ldrb.w r1, [r6, #0x931]` -> `mov.w r1, #0xff`, Ambience `-1` via `sxtb`)

### Video NR Mode native menu + Custom Key + 2560p playback classifier (`nrmenu_c2_v1`)
- **Status:** **OFFLINE-EMULATED ONLY — not yet tested on physical hardware** (volatile RAM only via levels 36/37/38, zero `Backup.bin` / `BKID` writes).
- Async **v2** design (`nr_menu_c2.c`): UI getters (`nr_avail`, `nr_get`) return cached state in `0` syscalls/DMA; only `nr_commit` allocates DMM + reads/writes `cpapp-b.bin` `CAMNRV` (`0x1a53440`, word 4 `+1`) and `CAMNRS`/`LIM28` (`0x2041d80`, word 8 `+1`/`+3`) and invalidates `d->active`.
- Enables Sony's stock `NR Setting` leaf `1059` (`0x423`) with 5 choices (`Off`, `CAMNRV Off`, `CAMNRS Off`, `Both Off`, `NR+Lim28 Off`), Shooting Custom Key slot (`0x3e3ff88`, disjoint from `dsqmenu_c2_v1` and `big6_c2_v1`), and 2560p playback classifier patches (`0x247237c`, `0x2d47474`).

### Third-party / Legacy Lens AF & IBIS filter (`lens_af_bypass_c2_v1`) — N/A (not stock-filtered)
- Audited A7C II `2.01` `cpapp-b.bin` (`f5a477588698ef965748903b8959a39ce4f59ffd4aee4d4234ef1670f56a1428`) `Erlla` Method 05 handlers:
  - `info7` (`0x40ba0e..0x40ba46`): unconditionally copies lens packet bytes via `memcpy` (`0x61e60c`) at `0x40ba2a` (`-> [0x1a03cdc] + 0x21`) and `0x40ba42` (`-> +0x116`).
  - `info8` (`0x40ad3c..0x40ad5c`): unconditionally copies via `memcpy` at `0x40ad58` (`-> +0x44`).
  - `info3D` (`0x40afc8..0x40afe8`): unconditionally copies via `memcpy` at `0x40afe4` (`-> +0x139`; `0x40b10a` only zeroes on packet absence).
- There is **no** `((lens_id >> 14) > 2)` stock filter on A7C II `2.01`, so no bypass patch is built or needed.

