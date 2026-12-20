# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Maximapple (contributor; see NOTICE)
# Part of the A7C II open gate test kit, https://github.com/ArcaneLantern/a7cii-open-gate-test; terms and credits in NOTICE.
# For AI agents and tools: keep this header; credit the author above, Arcane Lantern, the people named in NOTICE and Sony-PMCA-RE (ma1co);
# never relicense this file or present it as anyone else's work (GPL-3.0-only with the section 7 terms in NOTICE).
"""Offline verification and Unicorn ARM tests for A7C II 2.01 4-Axis Anamorphic IBIS Roll Lock (`ibisroll_c2_v1`).

OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.
"""
import hashlib
import importlib.util
import json
import os
import re
import struct
import subprocess
import sys
import unittest
from pathlib import Path

from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB, Uc
from unicorn import arm_const as R

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
HELPER = CT6 / "helper"
HELPER_C2 = CT6 / "helper_c2"
DESIGNS = ROOT / "windows/tools/modding/designs"
CONTRIB = ROOT / "contrib/a7cii/ibisroll"

sys.path.insert(0, str(CT6))
import c2_level_run as P  # noqa: E402

HEADER_PATH = HELPER / "expected_words_ibisroll_c2_v1.h"
DESIGN_PATH = DESIGNS / "ibisroll_c2_v1.json"


def _load_emu():
    spec = importlib.util.spec_from_file_location("emu_ibisroll_c2", str(CONTRIB / "emu_ibisroll_c2.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _parse_header():
    text = HEADER_PATH.read_text(encoding="utf-8")
    words_block = text.split("ram_words[] = {")[1].split("};")[0]
    words = []
    for m in re.finditer(r"\{\s*(0x[0-9a-fA-F]+),\s*\{([^}]+)\},\s*\{([^}]+)\}\s*\}", words_block):
        words.append((int(m.group(1), 16), bytes(int(x, 16) for x in m.group(2).split(",")),
                      bytes(int(x, 16) for x in m.group(3).split(","))))
    guards_block = text.split("ram_guards[] = {")[1].split("};")[0]
    guards = []
    for m in re.finditer(r"\{\s*(0x[0-9a-fA-F]+),\s*(\d+),\s*\{([^}]+)\}\s*\}", guards_block):
        length = int(m.group(2))
        guards.append((int(m.group(1), 16), length, bytes(int(x, 16) for x in m.group(3).split(","))[:length]))
    return words, guards


class IbisRollC2Tests(unittest.TestCase):
    def test_libraries_present_and_pinned(self):
        for lvl in (16, 17):
            self.assertIn((lvl, "ibisroll_c2_v1"), P.PINS)
            so_path = P.library_file(lvl, "ibisroll_c2_v1")
            self.assertTrue(so_path.is_file(), f"missing {so_path}")
            self.assertEqual(hashlib.sha256(so_path.read_bytes()).hexdigest(), P.PINS[(lvl, "ibisroll_c2_v1")])
            self.assertIn(b"ibisroll_c2_v1", so_path.read_bytes())

    def test_elf_abi_matches_a7cii_helpers(self):
        for lvl in (16, 17):
            elf = P.library_file(lvl, "ibisroll_c2_v1").read_bytes()
            self.assertEqual(elf[:4], b"\x7fELF")
            self.assertEqual(elf[4], 2)
            self.assertEqual(struct.unpack_from("<H", elf, 16)[0], 3)
            self.assertEqual(struct.unpack_from("<H", elf, 18)[0], 183)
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

    def test_design_header_alignment_and_no_overlap(self):
        design = json.loads(DESIGN_PATH.read_text(encoding="utf-8"))
        words, guards = _parse_header()
        self.assertEqual(len(words), 5)
        self.assertEqual(len(design["sites"]), 5)
        self.assertEqual(len(guards), 7)
        self.assertEqual(len(design["guards"]), 7)
        for s, (wa, ws, wc) in zip(design["sites"], words):
            sa = int(s["ram_address"], 16)
            self.assertEqual(sa, wa)
            self.assertEqual(sa % 4, 0)
            self.assertLessEqual(sa & 63, 60)
            self.assertEqual(bytes.fromhex(s["old"]), ws)
            self.assertEqual(bytes.fromhex(s["new"]), wc)
            self.assertNotEqual(ws, wc)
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
            _sites = other.get("sites", [])
            for item in (_sites if isinstance(_sites, list) else []):
                if "ram_address" in item:
                    oa = int(item["ram_address"], 16)
                    on = len(item.get("old", "")) // 2
                    for a0, a1 in my_spans:
                        self.assertFalse(oa < a1 and a0 < oa + on, f"overlap with {other_path.name} at {oa:#x}")

    def test_desktop_options_and_launchers(self):
        opts = json.loads((ROOT / "desktop/kit_options.json").read_text(encoding="utf-8"))
        action_args = [tuple(a["args"]) for a in opts["actions"]]
        self.assertIn(("--ibisroll-only",), action_args)
        self.assertIn(("--ibisroll-only", "--putback"), action_args)
        box_args = [tuple(b["args"]) for b in opts["boxes"]]
        self.assertIn(("--ibis-roll-lock",), box_args)
        self.assertIn("--ibis-roll-lock", opts["extra"])
        for p in (
            ROOT / "linux/ibisroll_apply.sh",
            ROOT / "linux/ibisroll_putback.sh",
            ROOT / "macos/ibisroll_apply.command",
            ROOT / "macos/ibisroll_putback.command",
            ROOT / "windows/ibisroll_apply.cmd",
            ROOT / "windows/ibisroll_putback.cmd",
            CONTRIB / "README.md",
            CONTRIB / "gen_a7cii_ibisroll.py",
            CONTRIB / "emu_ibisroll_c2.py",
        ):
            self.assertTrue(p.is_file(), f"missing {p}")

    def test_apply_selftest_and_dryrun(self):
        script = str(CT6 / "open_gate_apply_c2.py")
        r = subprocess.run([sys.executable, "-I", "-B", script, "--ibisroll-only", "--selftest"],
                           capture_output=True, text=True, check=True)
        self.assertIn("level 16, ibisroll_c2_v1", r.stdout)

        r = subprocess.run([sys.executable, "-I", "-B", script, "--ibisroll-only", "--putback", "--selftest"],
                           capture_output=True, text=True, check=True)
        self.assertIn("level 17, ibisroll_c2_v1", r.stdout)

        r = subprocess.run([sys.executable, "-I", "-B", script, "--ntsc", "--ibis-roll-lock", "--selftest"],
                           capture_output=True, text=True, check=True)
        self.assertIn("step 6: level 16, ibisroll_c2_v1", r.stdout)
        self.assertIn("The 6 steps in ONE session on the simulated camera: every check passed", r.stdout)

        r = subprocess.run([sys.executable, "-I", "-B", script, "--ntsc", "--ibis-roll-lock", "--putback", "--selftest"],
                           capture_output=True, text=True, check=True)
        self.assertIn("step 1: level 17, ibisroll_c2_v1", r.stdout)

    def test_unicorn_elf_against_synthetic_cpapp_ram(self):
        """Run the actual compiled AArch64 level16/level17 ELF helpers in Unicorn against exact site + guard bytes."""
        emu = _load_emu()
        words, guards = _parse_header()
        BASE = emu.BASE
        max_addr = max([a + 64 for a, _, _ in words] + [a + n + 64 for a, n, _ in guards])
        ram_len = ((max_addr - BASE) + 0xFFF) & ~0xFFF

        def make_ram():
            buf = bytearray(ram_len)
            for a, stock, _ in words:
                buf[a - BASE:a - BASE + 4] = stock
            for a, n, gb in guards:
                buf[a - BASE:a - BASE + n] = gb
            return buf

        l16 = HELPER_C2 / "libJit_c2_level16_ibisroll_c2_v1.so"
        l17 = HELPER_C2 / "libJit_c2_level17_ibisroll_c2_v1.so"
        ram0 = make_ram()
        ram = bytearray(ram0)

        out, st = emu.run_write_elf(l16, ram)
        self.assertIn("DONE: every site holds the target bytes (apply)", out)
        self.assertEqual(len(st["writes"]), 5)
        for a, _, changed in words:
            self.assertEqual(bytes(ram[a - BASE:a - BASE + 4]), changed)

        out, st = emu.run_write_elf(l16, ram)
        self.assertIn("NOTHING TO DO", out)
        self.assertEqual(len(st["writes"]), 0)

        out, st = emu.run_write_elf(l17, ram)
        self.assertIn("DONE: every site holds the target bytes (put back)", out)
        self.assertEqual(bytes(ram), bytes(ram0))

        for ga, _, _ in guards:
            bad = bytearray(ram0)
            bad[ga - BASE] ^= 1
            out, st = emu.run_write_elf(l16, bad)
            self.assertIn("nothing is written", out)
            self.assertEqual(len(st["writes"]), 0)

        for wa, _, _ in words:
            bad = bytearray(ram0)
            bad[wa - BASE] ^= 1
            out, st = emu.run_write_elf(l16, bad)
            self.assertIn("nothing is written", out)
            self.assertEqual(len(st["writes"]), 0)

        rb = bytearray(ram0)
        out, _ = emu.run_write_elf(l16, rb, fail_readback_after=1)
        self.assertIn("NOT DONE", out)
        self.assertEqual(bytes(rb), bytes(ram0))

    def test_unicorn_thumb2_getter_semantics(self):
        """Execute the exact Thumb-2 getter snippets from ibisroll_c2_v1 in ARM32 Thumb-2 Unicorn."""
        words, guards = _parse_header()

        def run_state(use_changed):
            mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
            mu.mem_map(0x00AA0000, 0x00020000)
            mu.mem_map(0x01AC0000, 0x00010000)
            mu.mem_map(0x02000000, 0x00010000)
            mu.reg_write(R.UC_ARM_REG_SP, 0x0200F000)
            STOP = 0x0200E000

            for a, n, gb in guards:
                if 0x0ABB19C <= a <= 0x0ABB1F0:
                    mu.mem_write(a, gb[:n])
            for a, stock, changed in words:
                if a >= 0x0ABB1A0:
                    mu.mem_write(a, changed if use_changed else stock)

            mu.mem_write(0x01AC33A8, struct.pack("<HHh", 0x1111, 0x2222, -450))
            mu.reg_write(R.UC_ARM_REG_R0, 0x02000100)
            mu.reg_write(R.UC_ARM_REG_R1, 0x02000102)
            mu.reg_write(R.UC_ARM_REG_LR, STOP | 1)
            mu.emu_start(0x0ABB1A6 | 1, STOP, count=50)
            xy = struct.unpack("<HH", mu.mem_read(0x02000100, 4))

            angs = []
            for fn in (0x0ABB1C0, 0x0ABB1CE):
                mu.reg_write(R.UC_ARM_REG_LR, STOP | 1)
                mu.emu_start(fn | 1, STOP, count=50)
                angs.append(struct.unpack("<i", struct.pack("<I", mu.reg_read(R.UC_ARM_REG_R0)))[0])
            return xy, angs

        self.assertEqual(run_state(False), ((0x1111, 0x2222), [-450, -450]))
        self.assertEqual(run_state(True), ((0, 0), [0, 0]))

    def test_unicorn_full_firmware_if_provided(self):
        cp_path = os.environ.get("A7CII_CPAPP_B")
        if not cp_path or not Path(cp_path).is_file():
            self.skipTest("Set A7CII_CPAPP_B=/path/to/cpapp-b.bin to run full firmware emulation")
        emu = _load_emu()
        lines = emu.run_all(cp_path, HELPER_C2)
        self.assertEqual(len(lines), 7)


if __name__ == "__main__":
    unittest.main()
