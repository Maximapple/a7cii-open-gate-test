"""Offline tests for A7C II (ILCE-7CM2) 2.01 volatile Movie-only HsTypeToIndex & volatile og57cp (OFFLINE-EMULATED ONLY — not yet tested on physical hardware)."""
from __future__ import annotations

import json
import os
import subprocess
import sys
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows" / "tools" / "camera_tests" / "CT6_memory_read_check"
CONTRIB = ROOT / "contrib" / "a7cii" / "volatile_hstype"
DESIGNS = ROOT / "windows" / "tools" / "modding" / "designs"
sys.path.insert(0, str(CT6))
sys.path.insert(0, str(CT6.parent / "CT1_usb_first_contact"))
sys.path.insert(0, str(CONTRIB))

import c2_level_run as P  # noqa: E402
import ct1_common as c  # noqa: E402
import verify_volatile_hstype_c2 as vvh  # noqa: E402


class VolatileHsTypeA7CIITests(unittest.TestCase):
    def test_libraries_pinned_elf_size_and_sync(self):
        expected = [
            ("volatile_hstype_c2_201", 16, "libJit_c2_level16_volatile_hstype_c2_201.so"),
            ("volatile_hstype_c2_201", 17, "libJit_c2_level17_volatile_hstype_c2_201.so"),
            ("og57cp_volatile_c2_v1", 16, "libJit_c2_level16_og57cp_volatile_c2_v1.so"),
            ("og57cp_volatile_c2_v1", 17, "libJit_c2_level17_og57cp_volatile_c2_v1.so"),
        ]
        for design, lvl, fname in expected:
            sha = P.PINS[(lvl, design)]
            lib_helper = P.library_file(lvl, design)
            lib_contrib = CONTRIB / fname
            self.assertEqual(lib_helper.name, fname)
            self.assertTrue(lib_helper.is_file(), f"missing {lib_helper}")
            self.assertTrue(lib_contrib.is_file(), f"missing {lib_contrib}")
            raw = lib_helper.read_bytes()
            self.assertEqual(raw, lib_contrib.read_bytes())
            self.assertLessEqual(len(raw), 65520)
            self.assertEqual(c.sha256(raw), sha)
            with open(lib_helper, "rb") as f:
                ef = ELFFile(f)
                self.assertEqual(ef["e_machine"], "EM_AARCH64")
                self.assertEqual(ef["e_type"], "ET_DYN")
                dyn = ef.get_section_by_name(".dynamic")
                needed = [t.needed for t in dyn.iter_tags("DT_NEEDED")] if dyn else []
                soname = [t.soname for t in dyn.iter_tags("DT_SONAME")] if dyn else []
                self.assertEqual(needed, ["libsencore.so"])
                self.assertEqual(soname, ["libJit.so"])

    def test_designs_synced_and_disjoint(self):
        for name in ("volatile_hstype_c2_201.json", "og57cp_volatile_c2_v1.json"):
            self.assertEqual(
                (CONTRIB / name).read_text(encoding="utf8"),
                (DESIGNS / name).read_text(encoding="utf8"),
                name,
            )
        standalone = json.loads((CONTRIB / "volatile_hstype_c2_201.json").read_text(encoding="utf8"))
        combined = json.loads((CONTRIB / "og57cp_volatile_c2_v1.json").read_text(encoding="utf8"))
        vvh.verify_design_metadata(standalone, combined)
        text_spans = [(int(p["ram_address"], 16), 4) for p in standalone["patches"]]
        for jf in sorted(DESIGNS.glob("*.json")):
            if jf.name in ("volatile_hstype_c2_201.json", "og57cp_volatile_c2_v1.json"):
                continue
            data = json.loads(jf.read_text(encoding="utf8"))
            for key in ("sites", "patches"):
                for p in data.get(key, []):
                    if isinstance(p, dict) and "ram_address" in p:
                        a = int(p["ram_address"], 16)
                        n = p.get("length", len(p.get("old", "")) // 2 or 4)
                        self.assertFalse(any(a < s + m and s < a + n for s, m in text_spans), f"{jf.name} overlaps {a:#x}")

    def test_launchers_kit_options_and_selftests(self):
        for stem in (
            "vol_hstype_apply",
            "vol_hstype_putback",
            "open_gate_5.7k_vol_apply",
            "open_gate_5.7k_vol_putback",
        ):
            lin = ROOT / "linux" / f"{stem}.sh"
            mac = ROOT / "macos" / f"{stem}.command"
            win = ROOT / "windows" / f"{stem}.cmd"
            self.assertTrue(lin.is_file() and os.access(lin, os.X_OK), lin)
            self.assertTrue(mac.is_file() and os.access(mac, os.X_OK), mac)
            self.assertTrue(win.is_file() and b"\r\n" in win.read_bytes(), win)

        opts = json.loads((ROOT / "desktop" / "kit_options.json").read_text(encoding="utf8"))
        by_name = {entry["name"]: entry for entry in opts["actions"]}
        self.assertEqual(by_name["5.7K open gate volatile apply"]["args"], ["--real57-vol"])
        self.assertEqual(by_name["5.7K open gate volatile putback"]["args"], ["--real57-vol-putback"])
        self.assertEqual(by_name["Volatile HsTypeToIndex apply"]["args"], ["--vol-hstype"])
        self.assertEqual(by_name["Volatile HsTypeToIndex putback"]["args"], ["--vol-hstype-putback"])
        self.assertIn("OFFLINE-EMULATED ONLY", by_name["5.7K open gate volatile apply"]["text"])
        self.assertIn("OFFLINE-EMULATED ONLY", by_name["Volatile HsTypeToIndex apply"]["text"])

        for flags in (
            ["--vol-hstype", "--selftest"],
            ["--vol-hstype-putback", "--selftest"],
            ["--real57-vol", "--ntsc", "--selftest"],
            ["--real57-vol-putback", "--selftest"],
            ["--vol-hstype", "--dry-run"],
            ["--real57-vol", "--ntsc", "--dry-run"],
        ):
            subprocess.run(
                [sys.executable, "-I", "-B", str(CT6 / "open_gate_apply_c2.py")] + flags,
                capture_output=True,
                text=True,
                check=True,
                cwd=str(CT6.parent.parent),
            )

        for design in ("volatile_hstype_c2_201", "og57cp_volatile_c2_v1"):
            for lvl in ("16", "17"):
                subprocess.run(
                    [sys.executable, "-I", "-B", str(CT6 / "c2_level_run.py"), "--selftest", "--level", lvl, "--design", design],
                    capture_output=True,
                    text=True,
                    check=True,
                    cwd=str(CT6.parent.parent),
                )

    def test_unicorn_emulation_and_repro(self):
        standalone = json.loads((CONTRIB / "volatile_hstype_c2_201.json").read_text(encoding="utf8"))
        combined = json.loads((CONTRIB / "og57cp_volatile_c2_v1.json").read_text(encoding="utf8"))
        cp_path = vvh.find_cpapp(None)
        cp_bytes = cp_path.read_bytes() if cp_path is not None else None
        if cp_bytes is not None:
            vvh.verify_firmware_and_designs(cp_bytes, standalone, combined)
            vvh.verify_arm32_unicorn(cp_bytes, standalone)
        vvh.verify_arm64_helpers(standalone, combined, cp_bytes)
        vvh.verify_reproducibility()


if __name__ == "__main__":
    unittest.main()
