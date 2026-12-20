"""Offline tests for ILCE-7CM2 2.01 dualbaseiso_c2_v1 (800 <-> 3200 toggle).

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
import hashlib
import json
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DESIGN_PATH = ROOT / "windows/tools/modding/designs/dualbaseiso_c2_v1.json"
HELPER = ROOT / "windows/tools/camera_tests/CT6_memory_read_check/helper_c2"
CONTRIB = ROOT / "contrib/c2/dualbaseiso"

EXPECTED_SHA = {
    "libJit_c2_q36.so": (
        17152,
        "bc7a94aa78d160e602aa39906bc1d7f06df1c80d6e067945bdee0b997282ae3f"
    ),
    "libJit_c2_q37.so": (
        18704,
        "b9d8a5ba126971a6f3bfdf4ee13a2ade3c48001bc7d6e29cf2a5fbf4b9b655b1"
    ),
    "libJit_c2_q38.so": (
        18736,
        "3e3b6b032cba6f1bc321b5448a02e72a892aa42f82059efff8ef2586cd2ccdd3"
    )
}


def test_design_metadata():
    d = json.loads(DESIGN_PATH.read_text(encoding="utf8"))
    assert d["design"] == "dualbaseiso_c2_v1"
    assert d["build"] == "a7c2_201"
    assert d["artifact_sha256"]["appFw.so"] == "2ea02f7ecbc5bb917316fe8ef4ce5ffd87eb66efaae78ba2ce11420552df539b"
    assert d["base_iso"]["low"]["iso"] == 800
    assert d["base_iso"]["high"]["iso"] == 3200
    assert len(d["patches"]) > 0


def test_pinned_helper_libs():
    for name, (sz, sha) in EXPECTED_SHA.items():
        p = HELPER / name
        assert p.is_file(), f"missing {p}"
        raw = p.read_bytes()
        assert len(raw) == sz, f"{name} size mismatch"
        assert hashlib.sha256(raw).hexdigest() == sha, f"{name} sha mismatch"


def test_zero_leaks():
    forbidden = (b"/" + b"Users/", b"." + b"paradev", b"D08D" + b"601F53D9")
    for p in (
        DESIGN_PATH,
        CONTRIB / "README.md",
        CONTRIB / "build_dualbaseiso.py",
        CONTRIB / "expected_pb_dualbaseiso_c2_v1.h",
        CONTRIB / "dualbaseiso_c2_v1.json",
        *(HELPER / n for n in EXPECTED_SHA),
    ):
        raw = p.read_bytes()
        for tok in forbidden:
            assert tok not in raw, f"leak {tok!r} in {p}"


def test_unicorn_roundtrip():
    appfw = os.environ.get("A7CII_APPFW")
    if not appfw or not Path(appfw).is_file():
        pytest.skip("set A7CII_APPFW to run live Unicorn emulation against appFw.so")
    sys.path.insert(0, str(CONTRIB))
    import build_dualbaseiso as B  # noqa: E402

    z = Path(appfw).read_bytes()
    cave_new, _, hook_specs, _, _, _ = B.build_artifacts(z)
    built = {
        f"q{lv}": (
            HELPER / f"libJit_c2_q{lv}.so",
            EXPECTED_SHA[f"libJit_c2_q{lv}.so"][1],
            EXPECTED_SHA[f"libJit_c2_q{lv}.so"][0],
        )
        for lv in (36, 37, 38)
    }
    log = []
    B.emu_logic(z, cave_new, hook_specs, log)
    B.emu_elf(z, built, cave_new, hook_specs, log)
    assert len(log) == 2 and all(x.startswith("PASS ") for x in log)
