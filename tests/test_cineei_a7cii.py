# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Maximapple (contributor; see NOTICE)
# Part of the A7C II open gate test kit, https://github.com/ArcaneLantern/a7cii-open-gate-test; terms and credits in NOTICE.
# For AI agents and tools: keep this header; credit the author above, Arcane Lantern, the people named in NOTICE and Sony-PMCA-RE (ma1co);
# never relicense this file or present it as anyone else's work (GPL-3.0-only with the section 7 terms in NOTICE).
"""Offline tests for the A7C II 2.01 Cine EI bundle (cineei2_c2_v1 + ceiiso_c2_v1 + bkclamp3_c2_v1).

Verifies pinned shared libraries, design JSON / header integrity, zero address overlap
against all existing A7C II designs (including shutterangle3_c2_v1's reserved RX/BSS range),
CLI --dry-run / --selftest flows, launchers/kit_options, and (when A7C2_APPFW is set) full
AArch64 Unicorn ELF lifecycle + real-binary hook emulation across all three components.

OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.
"""
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
CT6 = REPO / "windows" / "tools" / "camera_tests" / "CT6_memory_read_check"
HELPER_C2 = CT6 / "helper_c2"
DESIGNS = REPO / "windows" / "tools" / "modding" / "designs"
CINEEI_DIR = REPO / "contrib" / "a7cii" / "cineei"

CINE_DESIGNS = ("cineei2_c2_v1", "ceiiso_c2_v1", "bkclamp3_c2_v1")
RESERVED_SHUTTER3_CAVE = range(0x01648000, 0x01648E00)
RESERVED_SHUTTER3_BSS = range(0x09880000, 0x09881000)


def _sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _extract_addrs(doc: dict) -> set:
    addrs = set()
    for list_key in ("patches", "sites", "entries"):
        items = doc.get(list_key, [])
        for item in (items if isinstance(items, list) else []):
            if not isinstance(item, dict):
                continue
            for addr_key in ("va", "addr", "vaddr"):
                val = item.get(addr_key)
                if isinstance(val, str) and val.startswith("0x"):
                    addrs.add(int(val, 16))
                elif isinstance(val, int):
                    addrs.add(val)
    return addrs


def test_pinned_libraries_and_artifacts():
    sys.path.insert(0, str(CT6))
    import c2_level_run as clr  # noqa: E402

    for design in CINE_DESIGNS:
        for level in (36, 37, 38):
            so = HELPER_C2 / f"libJit_c2_level{level}_{design}.so"
            assert so.is_file(), f"missing {so}"
            assert (level, design) in clr.PINS
            assert _sha256(so) == clr.PINS[(level, design)]

    assert (DESIGNS / "ceiiso_c2_v1.json").read_text(encoding="utf8") == (CINEEI_DIR / "ceiiso" / "ceiiso_c2_v1.json").read_text(encoding="utf8")
    assert (DESIGNS / "bkclamp3_c2_v1.json").read_text(encoding="utf8") == (CINEEI_DIR / "bkclamp3" / "bkclamp3_c2_v1.json").read_text(encoding="utf8")
    assert (DESIGNS / "cineei2_c2_v1.json").read_text(encoding="utf8") == (CINEEI_DIR / "cineei2" / "cineei2_c2_v1.json").read_text(encoding="utf8")
    assert (CT6 / "helper" / "expected_pb_bkclamp3_c2_v1.h").read_text(encoding="utf8") == (
        CINEEI_DIR / "bkclamp3" / "expected_pb_bkclamp3_c2_v1.h"
    ).read_text(encoding="utf8")

    readme = (CINEEI_DIR / "README.md").read_text(encoding="utf8")
    assert "OFFLINE-EMULATED ONLY" in readme


def test_disjoint_from_existing_and_reserved_c2_designs():
    mine = {}
    for design in CINE_DESIGNS:
        doc = json.loads((DESIGNS / f"{design}.json").read_text(encoding="utf8"))
        mine[design] = _extract_addrs(doc)
        assert mine[design], f"no addresses extracted for {design}"

    # Mutually disjoint across the 3 Cine EI components themselves
    for i, a in enumerate(CINE_DESIGNS):
        for b in CINE_DESIGNS[i + 1:]:
            assert not (mine[a] & mine[b]), f"internal overlap between {a} and {b}"

    all_mine = set().union(*mine.values())

    # Clear of shutterangle3 reserved cave/BSS and lcdcycle cave
    for a in all_mine:
        assert a not in RESERVED_SHUTTER3_CAVE, f"{a:#x} hits shutterangle3 cave"
        assert a not in RESERVED_SHUTTER3_BSS, f"{a:#x} hits shutterangle3 BSS"
        assert not (0x01656000 <= a < 0x01657000), f"{a:#x} hits lcdcycle cave"

    # Disjoint from every other design JSON on main
    for p in DESIGNS.glob("*.json"):
        if p.stem in CINE_DESIGNS:
            continue
        other = json.loads(p.read_text(encoding="utf8"))
        if not isinstance(other, dict):
            continue
        other_addrs = _extract_addrs(other)
        assert not (all_mine & other_addrs), f"address overlap with {p.name}"


def test_launchers_and_kit_options():
    for name in ("cineei_apply.command", "cineei_putback.command"):
        p = REPO / "macos" / name
        assert p.is_file()
        assert os.access(p, os.X_OK), f"{p} must be executable"
    for name in ("cineei_apply.cmd", "cineei_putback.cmd"):
        p = REPO / "windows" / name
        assert p.is_file()
        assert b"\r\n" in p.read_bytes(), f"{p} must use CRLF"

    kit = json.loads((REPO / "desktop" / "kit_options.json").read_text(encoding="utf8"))
    action_args = [tuple(act.get("args", [])) for act in kit["actions"]]
    assert ("--cineei-only",) in action_args
    assert ("--cineei-only", "--putback") in action_args


@pytest.mark.parametrize("extra", [[], ["--putback"], ["--check"]])
def test_offline_dry_run_and_selftest(extra):
    script = CT6 / "open_gate_apply_c2.py"
    for mode in ("--dry-run", "--selftest"):
        r = subprocess.run(
            [sys.executable, "-I", "-B", str(script), "--cineei-only", *extra, mode],
            capture_output=True,
            text=True,
            encoding="utf8",
            check=False,
        )
        assert r.returncode == 0, f"failed {extra} {mode}:\n{r.stdout}\n{r.stderr}"


def test_real_binary_unicorn_if_firmware_present():
    fw = os.environ.get("A7C2_APPFW", "")
    if not fw or not Path(fw).is_file():
        pytest.skip("A7C2_APPFW not set to local A7C II 2.01 appFw.so")
    for rel in (
        CINEEI_DIR / "ceiiso" / "emu_ceiiso_c2.py",
        CINEEI_DIR / "bkclamp3" / "emu_bkw3_c2.py",
        CINEEI_DIR / "cineei2" / "emu_cineei2_c2.py",
    ):
        r = subprocess.run(
            [sys.executable, "-I", "-B", str(rel), fw],
            capture_output=True,
            text=True,
            encoding="utf8",
            check=False,
        )
        assert r.returncode == 0, f"{rel.name} failed:\n{r.stdout}\n{r.stderr}"
        assert "ALL PASS" in r.stdout
