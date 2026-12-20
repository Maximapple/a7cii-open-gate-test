"""Offline tests for OPT-IN Waveform V2 `.text`-tail one-shot trampoline (`waveform2_a7cii_tramp_v1`).

Status: OFFLINE-EMULATED ONLY (opt-in) — not yet tested on physical hardware.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
MOD = REPO / "contrib" / "a7cii" / "waveform2_ram"
OUT = MOD / "out"


def test_tramp_manifest_invariants():
    m = json.loads((OUT / "waveform2_a7cii_tramp_v1.json").read_text(encoding="utf-8"))
    assert m["opt_in"] is True
    assert m["default_all_apply"] is False
    assert m["ram_only"] is True
    assert m["flash_writes"] == 0
    assert m["uxc_edits"] == 0
    assert m["setting_writes"] == 0
    assert m["cp"]["tramp_va"] == "0xc2fb00"
    assert int(m["cp"]["tramp_end_va"], 16) <= 0x00C2FF00
    assert m["cp"]["tramp_size_bytes"] <= m["cp"]["tramp_max_bytes"] == 1024
    assert m["cp"]["unlock_flag_va"] == "0x118ff0"
    assert len(m["cp"]["hooks"]) == 5
    assert len(m["ap"]["hooks"]) == 5
    assert "OFFLINE-EMULATED ONLY" in m["status"]
    for nm in ("libJit_a7cii_wfm2_tramp_apply.so", "libJit_a7cii_wfm2_tramp_putback.so"):
        assert nm in m["helpers"]
        assert m["helpers"][nm]["size_bytes"] <= 65520


def test_tramp_zero_leaks():
    banned = (b"/Us" + b"ers/", b".para" + b"dev", b"D08D601F" + b"53D9")
    for p in (
        MOD / "wfm2_cp_tramp.S",
        MOD / "libJit_a7cii_wfm2_tramp.c",
        MOD / "build_waveform2_ram_a7cii_tramp.py",
        MOD / "emu_waveform2_ram_a7cii_tramp.py",
        OUT / "wfm2_cp_tramp.bin",
        OUT / "waveform2_a7cii_tramp_v1.json",
        OUT / "libJit_a7cii_wfm2_tramp_apply.so",
        OUT / "libJit_a7cii_wfm2_tramp_putback.so",
    ):
        d = p.read_bytes()
        for tok in banned:
            assert tok not in d, f"Leak {tok!r} in {p.relative_to(REPO)}"


def test_tramp_unicorn_end_to_end():
    cp_env = os.environ.get("A7CII_CPAPP_B", "")
    ap_env = os.environ.get("A7CII_APPFW_SO", "")
    if not cp_env or not ap_env:
        pytest.skip("Set A7CII_CPAPP_B and A7CII_APPFW_SO to run Unicorn emulation tests")
    sys.path.insert(0, str(MOD))
    import emu_waveform2_ram_a7cii_tramp as emu

    res = emu.run_all(Path(cp_env), Path(ap_env))
    assert len(res) == 9
