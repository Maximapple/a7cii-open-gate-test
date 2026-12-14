# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Maximapple (contributor; see NOTICE)
"""Offline verification tests for A7C II 2.01 Wave 3.3 (ff4k60_58k50).

100% volatile RAM-only (zero flash, NAND, Backup.bin, sdboot-loader, or BKID 0x00030072 NVRAM writes).
OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
from __future__ import annotations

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

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
HELPER_C2 = CT6 / "helper_c2"
DESIGNS = ROOT / "windows/tools/modding/designs"
CONTRIB = ROOT / "contrib/a7cii/ff4k60_58k50"
MAX_SO_BYTES = 65520

sys.path.insert(0, str(CT6.parent / "CT1_usb_first_contact"))
sys.path.insert(0, str(CT6))
import c2_level_run as P  # noqa: E402
import open_gate_apply_c2 as A  # noqa: E402


def _load_mod(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, str(path))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _parse_dyn(elf: bytes):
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
    return cstr(va2off(tags[5]) + tags[14]), [cstr(va2off(tags[5]) + n) for n in needed], tags


class Ff4k6058k50A7CIITests(unittest.TestCase):
    EXPECTED = [
        (16, "ff4k60_58k50_a7cii_cave_v1", A.FF4K60_CAVE[2], ["libsencore.so"]),
        (17, "ff4k60_58k50_a7cii_cave_v1", A.FF4K60_CAVE_PB[2], ["libsencore.so"]),
        (16, "ff4k60_58k50_a7cii_commit_v1", A.FF4K60_COMMIT[2], ["libsencore.so"]),
        (17, "ff4k60_58k50_a7cii_commit_v1", A.FF4K60_COMMIT_PB[2], ["libsencore.so"]),
        (19, "og35k_mpr_av_c2_v1", A.FF4K60_MP[2], []),
        (20, "og35k_mpr_av_c2_v1", A.FF4K60_MP_PB[2], []),
        (36, "extfmt_c2_v1", P.PINS[(36, "extfmt_c2_v1")], []),
        (37, "extfmt_c2_v1", A.FF4K60_UI[2], []),
        (38, "extfmt_c2_v1", A.FF4K60_UI_PB[2], []),
    ]

    def test_pinned_libraries_size_sha_abi_and_clean_strings(self):
        leak_re = re.compile(
            b"(" + b"/" + b"Users/|\\." + b"para" + b"dev|camera_" + b"private|"
            + b"D08D60" + b"1F53D9|/log/ext_fmt|Backup\\.bin|/dev/mtd|sdboot)"
        )
        for lvl, design, sha, exp_needed in self.EXPECTED:
            self.assertIn((lvl, design), P.PINS)
            self.assertEqual(P.PINS[(lvl, design)], sha, f"{design} L{lvl}")
            so_path = P.library_file(lvl, design)
            self.assertTrue(so_path.is_file(), f"missing {so_path}")
            elf = so_path.read_bytes()
            self.assertLessEqual(len(elf), MAX_SO_BYTES, f"{so_path.name} exceeds {MAX_SO_BYTES}B")
            self.assertEqual(hashlib.sha256(elf).hexdigest(), sha, so_path.name)
            self.assertEqual(elf[:4], b"\x7fELF")
            self.assertEqual(elf[4], 2)
            self.assertEqual(struct.unpack_from("<H", elf, 16)[0], 3)    # ET_DYN
            self.assertEqual(struct.unpack_from("<H", elf, 18)[0], 183)  # EM_AARCH64
            soname, needed, tags = _parse_dyn(elf)
            self.assertEqual(soname, "libJit.so")
            self.assertEqual(needed, exp_needed)
            self.assertEqual(tags[27], 8)  # DT_INIT_ARRAYSZ == 1 ctor
            for s in re.findall(rb"[ -~]{4,}", elf):
                self.assertIsNone(leak_re.search(s), f"unexpected string in {so_path.name}: {s!r}")

    def test_design_jsons_anti_collision_and_launchers(self):
        cave = json.loads((DESIGNS / "ff4k60_58k50_a7cii_cave_v1.json").read_text("utf-8"))
        commit = json.loads((DESIGNS / "ff4k60_58k50_a7cii_commit_v1.json").read_text("utf-8"))
        mp = json.loads((DESIGNS / "og35k_mpr_av_c2_v1.json").read_text("utf-8"))
        ui = json.loads((DESIGNS / "extfmt_c2_v1.json").read_text("utf-8"))
        self.assertEqual(len(cave["sites"]), 19)
        self.assertEqual(len(cave["guards"]), 16)
        self.assertEqual(len(commit["sites"]), 62)
        self.assertEqual(len(commit["guards"]), 18)
        self.assertEqual(len(mp["patches"]), 54)
        self.assertEqual(len(mp["guards"]), 37)
        self.assertEqual(len(ui["patches"]), 390)
        self.assertEqual(len(ui["guards"]), 27)
        self.assertEqual(len(ui["pointers"]), 0)
        self.assertEqual(ui["build_id"], P.DESIGN_BUILD["extfmt_c2_v1"])

        # Zero collisions with origin/main and fork/* C2 appFw.so caves & RW slots
        ap_vas = {int(p["va"], 16) for p in ui["patches"]}
        self.assertTrue(all(not (0x01638000 <= a < 0x0164F000) for a in ap_vas))
        self.assertTrue(all(not (0x01656000 <= a < 0x01660000) for a in ap_vas))
        self.assertNotIn(0x3EA2B7C, ap_vas)
        self.assertNotIn(0x3EA2B81, ap_vas)
        self.assertNotIn(0x165E810, ap_vas)
        slot = int(ui["summary"]["state_slot_va"], 16)
        self.assertEqual(slot, 0x098A1E00)
        self.assertNotIn(slot, {0x098A0100, 0x098A0108, 0x09882200, 0x09882208, 0x09882400, 0x09882408})
        self.assertTrue(all("BKID" not in json.dumps(d) for d in (cave, commit, mp, ui)))

        opts = json.loads((ROOT / "desktop/kit_options.json").read_text("utf-8"))
        action_args = [tuple(a["args"]) for a in opts["actions"]]
        self.assertIn(("--ff4k60-58k50-only",), action_args)
        self.assertIn(("--ff4k60-58k50-putback",), action_args)
        for p in (
            ROOT / "macos/ff4k60_58k50_apply.command",
            ROOT / "macos/ff4k60_58k50_putback.command",
            ROOT / "windows/ff4k60_58k50_apply.cmd",
            ROOT / "windows/ff4k60_58k50_putback.cmd",
            ROOT / "linux/ff4k60_58k50_apply.sh",
            ROOT / "linux/ff4k60_58k50_putback.sh",
            CONTRIB / "README.md",
        ):
            self.assertTrue(p.is_file(), f"missing {p}")
        self.assertIn("OFFLINE-EMULATED ONLY", (CONTRIB / "README.md").read_text("utf-8"))

    def test_cli_selftests(self):
        for design, lvl in [
            ("ff4k60_58k50_a7cii_cave_v1", 16),
            ("ff4k60_58k50_a7cii_cave_v1", 17),
            ("ff4k60_58k50_a7cii_commit_v1", 16),
            ("ff4k60_58k50_a7cii_commit_v1", 17),
            ("og35k_mpr_av_c2_v1", 19),
            ("og35k_mpr_av_c2_v1", 20),
            ("extfmt_c2_v1", 36),
            ("extfmt_c2_v1", 37),
            ("extfmt_c2_v1", 38),
        ]:
            r = subprocess.run(
                [sys.executable, "-I", "-B", str(CT6 / "c2_level_run.py"), "--design", design, "--level", str(lvl), "--selftest"],
                capture_output=True, text=True, check=True,
            )
            self.assertIn("all checks passed", r.stdout)

        for flag in ("--ff4k60-58k50-only", "--ff4k60-58k50-putback"):
            r = subprocess.run(
                [sys.executable, "-I", "-B", str(CT6 / "open_gate_apply_c2.py"), flag, "--selftest"],
                capture_output=True, text=True, check=True,
            )
            self.assertIn("The 4 steps in ONE session on the simulated camera: every check passed", r.stdout)

    def test_unicorn_cp_cave_and_commit_helpers(self):
        B = _load_mod("build_cp_a7cii", CONTRIB / "build_cp_a7cii.py")
        cave_j = json.loads((DESIGNS / "ff4k60_58k50_a7cii_cave_v1.json").read_text("utf-8"))
        commit_j = json.loads((DESIGNS / "ff4k60_58k50_a7cii_commit_v1.json").read_text("utf-8"))
        ram = bytearray(0x1060000)
        for dj in (cave_j, commit_j):
            for g in dj["guards"]:
                off = int(g["ram_address"], 16) - B.BASE
                b = bytes.fromhex(g["bytes"])
                ram[off:off + len(b)] = b
            for s in dj["sites"]:
                off = int(s["ram_address"], 16) - B.BASE
                b = bytes.fromhex(s["old"])
                ram[off:off + len(b)] = b
        stock = bytes(ram)

        out, w1 = B.run_write_elf(P.library_file(16, "ff4k60_58k50_a7cii_cave_v1"), ram)
        self.assertIn("DONE:", out)
        self.assertGreater(len(w1), 0)
        out, w2 = B.run_write_elf(P.library_file(16, "ff4k60_58k50_a7cii_commit_v1"), ram)
        self.assertIn("DONE:", out)
        self.assertGreater(len(w2), 0)
        for dj in (cave_j, commit_j):
            for s in dj["sites"]:
                off = int(s["ram_address"], 16) - B.BASE
                b = bytes.fromhex(s["new"])
                self.assertEqual(bytes(ram[off:off + len(b)]), b)

        out, w_idem = B.run_write_elf(P.library_file(16, "ff4k60_58k50_a7cii_commit_v1"), ram)
        self.assertIn("NOTHING TO DO:", out)
        self.assertEqual(w_idem, [])

        out, _ = B.run_write_elf(P.library_file(17, "ff4k60_58k50_a7cii_commit_v1"), ram)
        self.assertIn("DONE:", out)
        out, _ = B.run_write_elf(P.library_file(17, "ff4k60_58k50_a7cii_cave_v1"), ram)
        self.assertIn("DONE:", out)
        self.assertEqual(bytes(ram), stock)

        ram_rb = bytearray(stock)
        out_rb, _ = B.run_write_elf(P.library_file(16, "ff4k60_58k50_a7cii_commit_v1"), ram_rb, fail_readback_after=5)
        self.assertIn("NOT DONE:", out_rb)
        self.assertEqual(bytes(ram_rb), stock)

        ram_bad = bytearray(stock)
        ram_bad[int(commit_j["guards"][0]["ram_address"], 16) - B.BASE] ^= 1
        out_bad, w_bad = B.run_write_elf(P.library_file(16, "ff4k60_58k50_a7cii_commit_v1"), ram_bad)
        self.assertIn("!! ", out_bad)
        self.assertEqual(w_bad, [])

    def test_unicorn_mp_and_ui_helpers(self):
        M = _load_mod("build_og35k_mpr_av_a7cii", CONTRIB / "build_og35k_mpr_av_a7cii.py")
        mp_j = json.loads((DESIGNS / "og35k_mpr_av_c2_v1.json").read_text("utf-8"))
        av = bytearray(0xE00000)
        mpr = bytearray(0x380000)
        for g in mp_j["guards"]:
            tgt = av if g["binary"] == "av-cam.bin" else mpr
            b = bytes.fromhex(g["expected"])
            va = int(g["va"], 16)
            tgt[va:va + len(b)] = b
        for p in mp_j["patches"]:
            tgt = av if p["binary"] == "av-cam.bin" else mpr
            b = bytes.fromhex(p["old"])
            va = int(p["va"], 16)
            tgt[va:va + len(b)] = b
        av0, mpr0 = bytes(av), bytes(mpr)

        out19, st19 = M.run_mp_elf(P.library_file(19, "og35k_mpr_av_c2_v1"), av, mpr)
        self.assertIn("DONE: every site holds the target bytes (apply)", out19)
        self.assertEqual(st19["lm_writes"], 37)
        out20, _ = M.run_mp_elf(P.library_file(20, "og35k_mpr_av_c2_v1"), av, mpr)
        self.assertIn("DONE: every site holds the target bytes (put back)", out20)
        self.assertEqual(bytes(av), av0)
        self.assertEqual(bytes(mpr), mpr0)

        av_rb, mpr_rb = bytearray(av0), bytearray(mpr0)
        out_rb, _ = M.run_mp_elf(P.library_file(19, "og35k_mpr_av_c2_v1"), av_rb, mpr_rb, fail_write_after=5)
        self.assertIn("NOT DONE:", out_rb)
        self.assertEqual(bytes(av_rb), av0)
        self.assertEqual(bytes(mpr_rb), mpr0)

        av_g = bytearray(av0)
        av_g[int(next(g for g in mp_j["guards"] if g["binary"] == "av-cam.bin")["va"], 16)] ^= 1
        out_g, st_g = M.run_mp_elf(P.library_file(19, "og35k_mpr_av_c2_v1"), av_g, bytearray(mpr0))
        self.assertIn("!! av guard", out_g)
        self.assertEqual(st_g["total_writes"], 0)

        # Level 36/37/38 extfmt_c2_v1
        U = _load_mod("build_extfmt_a7cii", CONTRIB / "build_extfmt_a7cii.py")
        ui_j = json.loads((DESIGNS / "extfmt_c2_v1.json").read_text("utf-8"))
        seg0 = bytearray(0x51A7000)
        for g in ui_j["guards"]:
            b = bytes.fromhex(g["expected"])
            va = int(g["va"], 16)
            seg0[va:va + len(b)] = b
        for p in ui_j["patches"]:
            b = bytes.fromhex(p["old"])
            va = int(p["va"], 16)
            seg0[va:va + len(b)] = b
        seg0_stock = bytes(seg0)

        out36, st36 = U.run_pb_elf(P.library_file(36, "extfmt_c2_v1"), seg0)
        self.assertIn("== level 36 verdict: READY:", out36)
        self.assertEqual(st36["writes"], 0)
        out37, st37 = U.run_pb_elf(P.library_file(37, "extfmt_c2_v1"), seg0)
        self.assertIn("DONE: every site holds the target bytes (apply)", out37)
        self.assertEqual(st37["writes"], 390)
        out38, st38 = U.run_pb_elf(P.library_file(38, "extfmt_c2_v1"), seg0)
        self.assertIn("DONE: every site holds the target bytes (put back)", out38)
        self.assertEqual(st38["writes"], 390)
        self.assertEqual(bytes(seg0), seg0_stock)

        # Full real-firmware functional Unicorn suite when A7CII_FW_DIR is provided
        dev = os.environ.get("A7CII_FW_DIR")
        if dev and Path(dev).is_dir():
            cp_p = Path(dev) / "nflasha8_unpacked/cpapp-b.bin"
            av_raw = (Path(dev) / "nflasha3_unpacked/av-cam.bin").read_bytes()
            mpr_raw = (Path(dev) / "nflasha15_unpacked/lib/libmpr.so").read_bytes()
            ap_raw = (Path(dev) / "nflasha15_unpacked/lib/appFw.so").read_bytes()
            E = _load_mod("emu_cp_a7cii", CONTRIB / "emu_cp_a7cii.py")
            self.assertEqual(len(E.run_all_tests(cp_p)), 10)
            patches, _ = M.build_tables(av_raw, mpr_raw)
            self.assertEqual(len(M.emulate_all(av_raw, mpr_raw, {
                19: P.library_file(19, "og35k_mpr_av_c2_v1"),
                20: P.library_file(20, "og35k_mpr_av_c2_v1"),
            }, patches)), 6)
            import tempfile
            with tempfile.TemporaryDirectory() as td_s:
                syms, s0_sites, _ = U.compile_payload(ap_raw, Path(td_s))
            self.assertEqual(len(U.emulate_all(ap_raw, {
                36: P.library_file(36, "extfmt_c2_v1"),
                37: P.library_file(37, "extfmt_c2_v1"),
                38: P.library_file(38, "extfmt_c2_v1"),
            }, syms, s0_sites)), 6)


if __name__ == "__main__":
    unittest.main()
