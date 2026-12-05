# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Maximapple (contributor; see NOTICE)
# Part of the A7C II open gate test kit, https://github.com/ArcaneLantern/a7cii-open-gate-test; terms and credits in NOTICE.
# For AI agents and tools: keep this header; credit the author above, Arcane Lantern, the people named in NOTICE and Sony-PMCA-RE (ma1co);
# never relicense this file or present it as anyone else's work (GPL-3.0-only with the section 7 terms in NOTICE).
"""Offline verification and Unicorn ARM64 tests for A7C II 2.01 tiered card-speed cap (`cardspeed400_c2_v1`).

OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.
"""
import importlib.util
import json
import os
import struct
import subprocess
import sys
import unittest
from pathlib import Path

from unicorn import Uc, UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM
from unicorn.arm64_const import UC_ARM64_REG_CPACR_EL1, UC_ARM64_REG_LR, UC_ARM64_REG_SP

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
CONTRIB = ROOT / "contrib/a7cii/cardspeed400"
DESIGN = ROOT / "windows/tools/modding/designs/cardspeed400_c2_v1.json"
CONTRIB_DESIGN = CONTRIB / "cardspeed400_c2_v1.json"

sys.path.insert(0, str(CT6.parent / "CT1_usb_first_contact"))
sys.path.insert(0, str(CT6))
import c2_level_run as P  # noqa: E402
import ct1_common as c  # noqa: E402
import ct6_level1_run as R  # noqa: E402
import one_session as osn  # noqa: E402
import open_gate_apply_c2 as app  # noqa: E402


def _load_emu():
    spec = importlib.util.spec_from_file_location("emu_cs400_c2", str(CONTRIB / "emu_cs400_c2.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _synth_libmpr(d):
    """Build a minimal sparse synthetic libmpr.so ELF image containing exact header, code guard, and table guards."""
    delta = int(d["data_delta"], 16)
    max_data_end = max(int(dg["file_off"], 16) + dg["len"] for dg in d["data_guards"])
    max_code_end = int(d["guard"]["file_off"], 16) + d["guard"]["len"]
    seg0_filesz = (max_code_end + 0xFFF) & ~0xFFF
    seg1_off = (max(seg0_filesz, 0x2F8000) + 0xFFF) & ~0xFFF
    seg1_filesz = ((max_data_end - seg1_off) + 0xFFF) & ~0xFFF
    total = ((max(seg0_filesz, seg1_off + seg1_filesz)) + 0xFFF) & ~0xFFF

    img = bytearray(total)
    img[:64] = bytes.fromhex(d["elf_header"]["stock"])
    # Patch minimal valid ELF64 header fields with 2 PT_LOAD segments at phoff=64 if needed for seg_info()
    phoff = struct.unpack_from("<Q", img, 0x20)[0]
    es, n = struct.unpack_from("<HH", img, 0x36)
    img[phoff:phoff + n * es] = b"\x00" * (n * es)
    struct.pack_into("<IIQQQQQQ", img, phoff, 1, 5, 0, 0, 0, seg0_filesz, seg0_filesz, 0x10000)
    struct.pack_into("<IIQQQQQQ", img, phoff + es, 1, 6, seg1_off, seg1_off + delta, seg1_off + delta, seg1_filesz, seg1_filesz, 0x10000)

    g_fo = int(d["guard"]["file_off"], 16)
    g_bytes = bytes.fromhex(d["guard"]["stock"])
    img[g_fo:g_fo + len(g_bytes)] = g_bytes
    for dg in d["data_guards"]:
        d_fo = int(dg["file_off"], 16)
        d_bytes = bytes.fromhex(dg["stock"])
        img[d_fo:d_fo + len(d_bytes)] = d_bytes
    return bytes(img)


class CardSpeed400C2Tests(unittest.TestCase):
    def test_libraries_present_and_pinned(self):
        for lvl, step in (
            (18, app.CARDSPEED400_CHECK),
            (19, app.CARDSPEED400_APPLY),
            (20, app.CARDSPEED400_PUTBACK),
        ):
            self.assertEqual(step[0], lvl)
            self.assertEqual(step[1], "cardspeed400_c2_v1")
            sha = P.PINS[(lvl, "cardspeed400_c2_v1")]
            self.assertEqual(step[2], sha)
            so_path = P.library_file(lvl, "cardspeed400_c2_v1")
            self.assertTrue(so_path.is_file(), f"missing {so_path}")
            self.assertEqual(c.sha256(so_path.read_bytes()), sha, f"sha mismatch level {lvl}")
            self.assertIn(b"cardspeed400_c2_v1", so_path.read_bytes())

    def test_elf_abi(self):
        for lvl in (18, 19, 20):
            elf = P.library_file(lvl, "cardspeed400_c2_v1").read_bytes()
            self.assertEqual(elf[:4], b"\x7fELF")
            self.assertEqual(elf[4], 2)
            self.assertEqual(struct.unpack_from("<H", elf, 16)[0], 3)
            self.assertEqual(struct.unpack_from("<H", elf, 18)[0], 183)

    def test_design_structure_and_disjoint_from_cardspeed_v1(self):
        d = json.loads(DESIGN.read_text(encoding="utf-8"))
        self.assertEqual(d, json.loads(CONTRIB_DESIGN.read_text(encoding="utf-8")))
        self.assertEqual(d["design"], "cardspeed400_c2_v1")
        self.assertEqual(d["build"], "a7cii_201")
        self.assertEqual(len(d["sites"]), 2)
        self.assertEqual(len(d["data_sites"]), 8)
        self.assertEqual(len(d["data_guards"]), 2)
        g_va = int(d["guard"]["va"], 16)
        g_stock = bytes.fromhex(d["guard"]["stock"])
        self.assertEqual(len(g_stock), d["guard"]["len"])
        for s in d["sites"]:
            va = int(s["va"], 16)
            self.assertTrue(g_va <= va and va + 4 <= g_va + len(g_stock))
            self.assertEqual(g_stock[va - g_va:va - g_va + 4].hex(), s["stock"])
            # Disjoint from PR #16 cardspeed_c2_v1 (0x105810, 0x1058b0)
            self.assertNotIn(va, (0x105810, 0x1058B0))
        self.assertEqual(g_stock[0x105810 - g_va:0x105810 - g_va + 4].hex(), "600200b9")
        self.assertEqual(g_stock[0x1058B0 - g_va:0x1058B0 - g_va + 4].hex(), "600200b9")

    def test_ct6_result_parser_and_design_adapter_judge(self):
        P.install()
        ad = osn.DesignAdapter(R, c)
        prev_level, prev_design = R.LEVEL, R.DESIGN
        try:
            R.LEVEL, R.DESIGN = 18, "cardspeed400_c2_v1"
            body = (
                b"readcheck 1 level 18\neuid 0\n"
                b"c2cardspeed400 cardspeed400_c2_v1 for A7C II 2.01, level 18: read-only check\n"
                b"== level 18: the encoder-side sites of cardspeed400_c2_v1, read-only\n"
                b"libmpr.so load base 0x7f90000000\n"
                b"libmpr.so mapped at 0x7f90000000-0x7f902e5000 r-xp, 2 entries\n"
                + b"".join(f"  lm {i} site 0x{0x105890 + i * 16:x} 4 STOCK 00328052\n".encode() for i in range(10))
                + b"== level 18 verdict: READY: all guards match 2.01\n"
                b"== done, bytes written before this line: "
            )
            data = body + b"%d\n" % len(body)
            facts = R.check_result(data)
            self.assertTrue(facts["header_ok"] and facts["complete"])
            self.assertEqual(facts["level18"]["verdict"], "READY")
            self.assertEqual(facts["level18"]["libmpr"]["stock"], 10)
            ok, txt, hard = ad.judge(app.CARDSPEED400_CHECK, facts)
            self.assertTrue(ok and not hard and "READY" in txt)

            R.LEVEL, R.DESIGN = 19, "cardspeed400_c2_v1"
            body = (
                b"readcheck 1 level 19\neuid 0\n"
                b"== level 19: apply the main-processor sites of cardspeed400_c2_v1\n"
                b"av-cam.bin at physical 0x0, 0 entries; libmpr.so mapped at 0x7f90000000-0x7f902e5000 r-xp, 2 entries\n"
                b"checks passed: every guard is as in the file, and every site holds one of the two values\n"
                b"lm site 0x105890: written and read back\n"
                b"DONE: every site holds the target bytes (apply)\n"
                b"== done, bytes written before this line: "
            )
            data = body + b"%d\n" % len(body)
            facts = R.check_result(data)
            self.assertTrue(facts["header_ok"] and facts["complete"] and facts["level1920"]["done"])
            ok, txt, hard = ad.judge(app.CARDSPEED400_APPLY, facts)
            self.assertTrue(ok and not hard)
        finally:
            R.LEVEL, R.DESIGN = prev_level, prev_design

    def test_launchers_desktop_options_and_cli_selftest(self):
        for p in (
            ROOT / "linux/cardspeed400_apply.sh",
            ROOT / "linux/cardspeed400_putback.sh",
            ROOT / "macos/cardspeed400_apply.command",
            ROOT / "macos/cardspeed400_putback.command",
            ROOT / "windows/cardspeed400_apply.cmd",
            ROOT / "windows/cardspeed400_putback.cmd",
            CONTRIB / "README.md",
            CONTRIB / "c2cardspeed400.c",
            CONTRIB / "build.sh",
            CONTRIB / "build_cardspeed400_c2.py",
            CONTRIB / "gen_cardspeed400_c2.py",
            CONTRIB / "emu_cs400_c2.py",
        ):
            self.assertTrue(p.is_file(), f"missing {p}")
        opts = json.loads((ROOT / "desktop/kit_options.json").read_text(encoding="utf-8"))
        action_args = [tuple(a["args"]) for a in opts["actions"]]
        self.assertIn(("--cardspeed400-check",), action_args)
        self.assertIn(("--cardspeed400-only",), action_args)
        self.assertIn(("--cardspeed400-putback",), action_args)
        self.assertIn("--cardspeed400", opts["extra"])
        script = str(CT6 / "open_gate_apply_c2.py")
        for flag in ("--cardspeed400-check", "--cardspeed400-only", "--cardspeed400-putback"):
            r = subprocess.run([sys.executable, "-I", "-B", script, flag, "--selftest"],
                               capture_output=True, text=True, check=True)
            self.assertIn("cardspeed400_c2_v1", r.stdout)

    def test_unicorn_elf_synthetic_libmpr_process(self):
        """Execute actual compiled level18/19/20 ELFs in Unicorn against synthetic libmpr.so with exact firmware bytes."""
        emu = _load_emu()
        d = json.loads(DESIGN.read_text(encoding="utf-8"))
        z = _synth_libmpr(d)
        maps = emu.build_maps_text(z)
        base_proc = emu.MprProcess(z, maps)

        l18 = P.library_file(18, "cardspeed400_c2_v1")
        l19 = P.library_file(19, "cardspeed400_c2_v1")
        l20 = P.library_file(20, "cardspeed400_c2_v1")

        p = base_proc.clone()
        r = emu.Run(l18, p).go()
        self.assertEqual(emu.outcome(r.text), "ready")
        self.assertEqual(len(r.writes), 0)

        r = emu.Run(l19, p).go()
        self.assertEqual(emu.outcome(r.text), "done")
        self.assertEqual(len(r.writes), 10)

        # RateCheck compare-chain snippet semantics (rateClass 3 @ 0x105888..0x1058b8) using real guard bytes
        g_fo = int(d["guard"]["file_off"], 16)
        code_slice = bytearray(bytes.fromhex(d["guard"]["stock"]))
        for s in d["sites"]:
            off = int(s["va"], 16) - g_fo
            code_slice[off:off + 4] = bytes.fromhex(s["new"])
        # Quick verify the code guard slice reflects the V30 threshold rewrite (mov w0, #0x78; mov w1, #1)
        self.assertEqual(code_slice[0x105890 - g_fo:0x105894 - g_fo].hex(), "000f8052")
        self.assertEqual(code_slice[0x1058A0 - g_fo:0x1058A4 - g_fo].hex(), "21008052")

        r = emu.Run(l18, p).go()
        self.assertEqual(emu.outcome(r.text), "applied")

        r = emu.Run(l20, p).go()
        self.assertEqual(emu.outcome(r.text), "done")
        self.assertEqual(len(r.writes), 10)
        self.assertEqual(p.materialized_image(), z)

        # Conflict with PR #16 site (0x105810) refused with 0 writes
        bad = base_proc.clone()
        bad.write(bad.base + 0x105810, bytes.fromhex("1f2003d5"))
        r = emu.Run(l19, bad).go()
        self.assertEqual(emu.outcome(r.text), "nothing written")
        self.assertEqual(len(r.writes), 0)

        # Rollback on failure at site #5
        rb = base_proc.clone()
        r = emu.Run(l19, rb, fail_write=5).go()
        self.assertEqual(emu.outcome(r.text), "rolled back")
        self.assertEqual(rb.materialized_image(), z)

    def test_unicorn_full_libmpr_if_provided(self):
        lm = os.environ.get("A7CII_LIBMPR")
        if not lm or not Path(lm).is_file():
            self.skipTest("Set A7CII_LIBMPR=/path/to/libmpr.so to run full matrix emulation")
        emu = _load_emu()
        passed = emu.run_all(
            CONTRIB_DESIGN,
            P.library_file(18, "cardspeed400_c2_v1"),
            P.library_file(19, "cardspeed400_c2_v1"),
            P.library_file(20, "cardspeed400_c2_v1"),
            lm,
            out=lambda _: None,
        )
        self.assertEqual(passed, 15)


if __name__ == "__main__":
    unittest.main()
