"""Offline AArch64 + Thumb-2 Unicorn emulation and consistency tests for awb_fx2_c2_v1."""
from __future__ import annotations

import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
HELPER_C2 = CT6 / "helper_c2"
DESIGNS = ROOT / "windows/tools/modding/designs"
DESIGN_PATH = DESIGNS / "awb_fx2_c2_v1.json"
WORDS_H = CT6 / "helper/expected_words_awb_fx2_c2_v1.h"

sys.path.insert(0, str(CT6))
import c2_level_run  # noqa: E402

try:
    from unicorn import Uc, UC_ARCH_ARM, UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_INTR, UC_MODE_ARM, UC_MODE_THUMB
    from unicorn import arm64_const as A64
    from unicorn import arm_const as A32

    HAS_EMU = True
except ImportError:
    HAS_EMU = False

CP_BASE = 0x108000
MAX_LIB_BYTES = 65520
EXPECTED_CPAPP_SHA256 = "f5a477588698ef965748903b8959a39ce4f59ffd4aee4d4234ef1670f56a1428"


def _find_cpapp() -> Path | None:
    if os.environ.get("A7CII_CPAPP_B"):
        p = Path(os.environ["A7CII_CPAPP_B"])
        if p.is_file():
            return p
    if os.environ.get("A7CII_FW_DEV"):
        dev = Path(os.environ["A7CII_FW_DEV"])
        for rel in ("nflasha8_unpacked/cpapp-b.bin", "nflasha8/cpapp-b.bin"):
            cand = dev / rel
            if cand.is_file():
                return cand
    return None


def _parse_words_h() -> tuple[list[tuple[int, bytes, bytes]], list[tuple[int, int, bytes]]]:
    txt = WORDS_H.read_text(encoding="utf-8")
    m_w = re.search(r"ram_words\[\]\s*=\s*\{(.*?)\};", txt, re.S)
    m_g = re.search(r"ram_guards\[\]\s*=\s*\{(.*?)\};", txt, re.S)
    words = []
    for addr, s_hex, c_hex in re.findall(
        r"\{\s*(0x[0-9a-fA-F]+)U?\s*,\s*\{([^}]+)\}\s*,\s*\{([^}]+)\}\s*\}",
        m_w.group(1),
    ):
        stock = bytes(int(x, 16) for x in re.findall(r"0x[0-9a-fA-F]+", s_hex))
        changed = bytes(int(x, 16) for x in re.findall(r"0x[0-9a-fA-F]+", c_hex))
        words.append((int(addr, 16), stock, changed))
    guards = []
    for addr, ln, g_hex in re.findall(
        r"\{\s*(0x[0-9a-fA-F]+)U?\s*,\s*(\d+)U?\s*,\s*\{([^}]+)\}\s*\}",
        m_g.group(1),
    ):
        n = int(ln)
        gb = bytes(int(x, 16) for x in re.findall(r"0x[0-9a-fA-F]+", g_hex))[:n]
        guards.append((int(addr, 16), n, gb))
    return words, guards


def _load_emu():
    import importlib.util
    spec = importlib.util.spec_from_file_location("emu_ibisroll_c2", ROOT / "contrib/a7cii/ibisroll/emu_ibisroll_c2.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestAwbFx2C2(unittest.TestCase):
    def test_pins_elf_structure_and_size(self):
        for level in (16, 17):
            key = (level, "awb_fx2_c2_v1")
            self.assertIn(key, c2_level_run.PINS)
            so = HELPER_C2 / f"libJit_c2_level{level}_awb_fx2_c2_v1.so"
            self.assertTrue(so.is_file(), f"missing {so}")
            elf = so.read_bytes()
            self.assertLessEqual(len(elf), MAX_LIB_BYTES)
            self.assertEqual(hashlib.sha256(elf).hexdigest(), c2_level_run.PINS[key])
            off, es, num = struct.unpack_from("<Q", elf, 0x20)[0], *struct.unpack_from("<HH", elf, 0x36)
            ph = [struct.unpack_from("<IIQQQQQQ", elf, off + k * es) for k in range(num)]
            va2off = lambda va: next(p[2] + va - p[3] for p in ph if p[0] == 1 and p[3] <= va < p[3] + p[5])
            dyn = next(p for p in ph if p[0] == 2)
            tags, needed = {}, []
            for o in range(dyn[2], dyn[2] + dyn[5], 16):
                t, v = struct.unpack_from("<qQ", elf, o)
                if t == 0:
                    break
                needed.append(v) if t == 1 else tags.__setitem__(t, v)
            cstr = lambda o: elf[o:elf.index(b"\0", o)].decode()
            self.assertEqual([cstr(va2off(tags[5]) + n) for n in needed], ["libsencore.so"])
            self.assertEqual(cstr(va2off(tags[5]) + tags[14]), "libJit.so")
            self.assertEqual(tags[27], 8)

    def test_design_header_and_no_overlap(self):
        design = json.loads(DESIGN_PATH.read_text(encoding="utf-8"))
        words, guards = _parse_words_h()
        self.assertEqual(len(words), 3)
        self.assertEqual(len(guards), 3)
        self.assertEqual(len(design["sites"]), 3)
        self.assertEqual(len(design["guards"]), 3)
        for s, (wa, ws, wc) in zip(design["sites"], words):
            sa = int(s["ram_address"], 16)
            self.assertEqual(sa, wa)
            self.assertEqual(sa % 4, 0)
            self.assertLessEqual(sa & 63, 60)
            self.assertEqual(bytes.fromhex(s["old"]), ws)
            self.assertEqual(bytes.fromhex(s["new"]), wc)
        for g, (ga, gl, gb) in zip(design["guards"], guards):
            self.assertEqual(int(g["ram_address"], 16), ga)
            self.assertTrue(0 < gl <= 16)
            self.assertEqual(bytes.fromhex(g["bytes"]), gb)
            for wa, _, _ in words:
                self.assertFalse(ga < wa + 4 and wa < ga + gl)
        my_spans = [(wa, wa + 4) for wa, _, _ in words]
        for other_path in sorted(DESIGNS.glob("*.json")):
            if other_path == DESIGN_PATH:
                continue
            other = json.loads(other_path.read_text(encoding="utf-8"))
            for item in other.get("sites", []):
                if "ram_address" in item:
                    oa = int(item["ram_address"], 16)
                    on = len(item.get("old", "")) // 2
                    for a0, a1 in my_spans:
                        self.assertFalse(oa < a1 and a0 < oa + on, f"overlap with {other_path.name} at {oa:#x}")

    def test_desktop_options_launchers_and_selftest(self):
        opts = json.loads((ROOT / "desktop/kit_options.json").read_text(encoding="utf-8"))
        action_args = [tuple(a["args"]) for a in opts["actions"]]
        self.assertIn(("--awb-only",), action_args)
        self.assertIn(("--awb-only", "--putback"), action_args)
        box_args = [tuple(b["args"]) for b in opts["boxes"]]
        self.assertIn(("--awb-fx2",), box_args)
        self.assertIn("--awb-fx2", opts["extra"])
        for p in (
            ROOT / "windows/awb_fx2_apply.cmd",
            ROOT / "windows/awb_fx2_putback.cmd",
            ROOT / "macos/awb_fx2_apply.command",
            ROOT / "macos/awb_fx2_putback.command",
            ROOT / "linux/awb_fx2_apply.sh",
            ROOT / "linux/awb_fx2_putback.sh",
        ):
            self.assertTrue(p.is_file(), f"missing {p}")
        script = str(CT6 / "open_gate_apply_c2.py")
        for args, expect in (
            (["--awb-only", "--selftest"], "level 16, awb_fx2_c2_v1"),
            (["--awb-only", "--putback", "--selftest"], "level 17, awb_fx2_c2_v1"),
            (["--ntsc", "--awb-fx2", "--selftest"], "step 6: level 16, awb_fx2_c2_v1"),
            (["--ntsc", "--awb-fx2", "--putback", "--selftest"], "step 1: level 17, awb_fx2_c2_v1"),
            (["--awb-only", "--dry-run"], "level 16, awb_fx2_c2_v1"),
        ):
            r = subprocess.run([sys.executable, "-I", "-B", script, *args], capture_output=True, text=True, check=True)
            self.assertIn(expect, r.stdout)

    @unittest.skipUnless(HAS_EMU, "unicorn not installed")
    def test_unicorn_elf_synthetic_and_thumb2_behavior(self):
        words, guards = _parse_words_h()
        ram0 = bytearray(0x200000)
        for wa, ws, _ in words:
            ram0[wa - CP_BASE:wa - CP_BASE + 4] = ws
        for ga, gn, gb in guards:
            ram0[ga - CP_BASE:ga - CP_BASE + gn] = gb

        l16 = HELPER_C2 / "libJit_c2_level16_awb_fx2_c2_v1.so"
        l17 = HELPER_C2 / "libJit_c2_level17_awb_fx2_c2_v1.so"
        emu = _load_emu()
        ram = bytearray(ram0)

        out, st = emu.run_write_elf(l16, ram)
        self.assertIn("DONE: every site holds the target bytes (apply)", out)
        self.assertEqual(len(st["writes"]), 3)
        for wa, _, wc in words:
            self.assertEqual(bytes(ram[wa - CP_BASE:wa - CP_BASE + 4]), wc)

        out, st = emu.run_write_elf(l16, ram)
        self.assertIn("NOTHING TO DO", out)
        self.assertEqual(len(st["writes"]), 0)

        out, st = emu.run_write_elf(l17, ram)
        self.assertIn("DONE: every site holds the target bytes (put back)", out)
        self.assertEqual(bytes(ram), bytes(ram0))

        for ga, _, _ in guards:
            bad = bytearray(ram0)
            bad[ga - CP_BASE] ^= 1
            out, st = emu.run_write_elf(l16, bad)
            self.assertIn("nothing is written", out)
            self.assertEqual(len(st["writes"]), 0)

        for wa, _, _ in words:
            bad = bytearray(ram0)
            bad[wa - CP_BASE] ^= 1
            out, st = emu.run_write_elf(l16, bad)
            self.assertIn("nothing is written", out)
            self.assertEqual(len(st["writes"]), 0)

        rb = bytearray(ram0)
        out, _ = emu.run_write_elf(l16, rb, fail_readback_after=1)
        self.assertIn("NOT DONE", out)
        self.assertEqual(bytes(rb), bytes(ram0))

        def run_thumb(buf: bytearray, prio_mode: int) -> tuple[int, int]:
            mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
            mu.mem_map(0x00250000, 0x00010000)
            mu.mem_map(0x01000000, 0x00010000)
            mu.mem_map(0x02000000, 0x00010000)
            STOP = 0x0200E000
            mu.mem_write(0x0025773C, bytes(buf[0x25773C - CP_BASE:0x257766 - CP_BASE]))
            mu.mem_write(0x01000930, bytes([0x11, 0x22, 0x33, 0x44]))
            mu.reg_write(A32.UC_ARM_REG_SP, 0x0200F000)
            mu.reg_write(A32.UC_ARM_REG_R6, 0x01000000)
            mu.reg_write(A32.UC_ARM_REG_R11, prio_mode)
            mu.reg_write(A32.UC_ARM_REG_R12, 0)
            mu.reg_write(A32.UC_ARM_REG_R3, 9)
            mu.emu_start(0x0025773C | 1, 0x00257766, count=50)
            r1 = mu.reg_read(A32.UC_ARM_REG_R1)
            r1_s8 = r1 - 256 if (r1 & 0x80) else r1
            r3 = mu.reg_read(A32.UC_ARM_REG_R3)
            return r1_s8, r3

        self.assertEqual(run_thumb(ram0, 1), (0x22, 0x44))
        self.assertEqual(run_thumb(ram0, 2), (0x11, 0x33))
        self.assertEqual(run_thumb(ram0, 0), (0, 0))

        patched = bytearray(ram0)
        out, _ = emu.run_write_elf(l16, patched)
        self.assertIn("DONE: every site holds the target bytes (apply)", out)
        self.assertEqual(run_thumb(patched, 1), (-1, 0x44))
        self.assertEqual(run_thumb(patched, 2), (97, 0x33))
        self.assertEqual(run_thumb(patched, 0), (0, 0))

    @unittest.skipUnless(HAS_EMU, "unicorn not installed")
    def test_unicorn_full_cpapp_b_if_provided(self):
        cp_path = _find_cpapp()
        if cp_path is None:
            self.skipTest("Set A7CII_CPAPP_B or A7CII_FW_DEV to test against real cpapp-b.bin")
        emu = _load_emu()
        raw = cp_path.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), EXPECTED_CPAPP_SHA256)
        ram = bytearray(raw)
        l16 = HELPER_C2 / "libJit_c2_level16_awb_fx2_c2_v1.so"
        l17 = HELPER_C2 / "libJit_c2_level17_awb_fx2_c2_v1.so"
        out, st = emu.run_write_elf(l16, ram)
        self.assertIn("DONE: every site holds the target bytes (apply)", out)
        self.assertEqual(len(st["writes"]), 3)
        out, st = emu.run_write_elf(l17, ram)
        self.assertIn("DONE: every site holds the target bytes (put back)", out)
        self.assertEqual(bytes(ram), raw)

    def test_lens_af_bypass_not_applicable_binary_proof(self):
        cp_path = _find_cpapp()
        if cp_path is None:
            self.skipTest("Set A7CII_CPAPP_B or A7CII_FW_DEV to verify lens_af_bypass N/A proof")
        raw = cp_path.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), EXPECTED_CPAPP_SHA256)
        # Verify Erlla Method 05 info7 / info8 / info3D handlers unconditionally blx memcpy (0x61e60c) without ((lens_id >> 14) > 2) filter
        self.assertEqual(
            raw[0x40BA0E - CP_BASE:0x40BA48 - CP_BASE].hex(),
            "43f6dc4568460721c0f2a0152e6884f2a9f6bdf8042006f12100214612f2f0ed2e686846072184f29df6bdf8042006f58b70214612f2e4ed2868",
        )
        self.assertEqual(
            raw[0x40AD3C - CP_BASE:0x40AD60 - CP_BASE].hex(),
            "43f6dc400821c0f2a010056802a885f212f5bdf80c2005f14400214613f258ec8af205f4",
        )
        self.assertEqual(
            raw[0x40AFC8 - CP_BASE:0x40AFEC - CP_BASE].hex(),
            "43f6dc403d21c0f2a010056802a885f2ccf3bdf80c2005f23910214613f212eb5a2085f2",
        )


if __name__ == "__main__":
    unittest.main()
