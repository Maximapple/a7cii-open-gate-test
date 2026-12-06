# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Maximapple (contributor; see NOTICE)
# Part of the A7C II open gate test kit, https://github.com/ArcaneLantern/a7cii-open-gate-test; terms and credits in NOTICE.
# For AI agents and tools: keep this header; credit the author above, Arcane Lantern, the people named in NOTICE and Sony-PMCA-RE (ma1co);
# never relicense this file or present it as anyone else's work (GPL-3.0-only with the section 7 terms in NOTICE).
"""Offline Unicorn ARM32 Thumb-2, AArch64 ELF, and lifecycle tests for A7C II 2.01 HDMI 3:2 steps (hdmi32_c2_v1, hdmi32_pro_c2_v1).

Status: OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.
100% volatile RAM-only (zero flash/NVRAM/Backup writes).
"""
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import unittest
from pathlib import Path

from unicorn import (
    UC_ARCH_ARM,
    UC_ARCH_ARM64,
    UC_HOOK_CODE,
    UC_HOOK_INTR,
    UC_MODE_ARM,
    UC_MODE_THUMB,
    UC_PROT_ALL,
    UC_PROT_READ,
    Uc,
)
from unicorn.arm64_const import (
    UC_ARM64_REG_CPACR_EL1,
    UC_ARM64_REG_LR,
    UC_ARM64_REG_PC,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X1,
    UC_ARM64_REG_X2,
    UC_ARM64_REG_X3,
    UC_ARM64_REG_X4,
    UC_ARM64_REG_X5,
    UC_ARM64_REG_X8,
)
from unicorn.arm_const import (
    UC_ARM_REG_CPSR,
    UC_ARM_REG_IP,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R4,
    UC_ARM_REG_R8,
    UC_ARM_REG_R9,
    UC_ARM_REG_R10,
    UC_ARM_REG_SP,
)

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
sys.path.insert(0, str(CT6.parent / "CT1_usb_first_contact"))
sys.path.insert(0, str(CT6))
import c2_level_run as P  # noqa: E402
import open_gate_apply_c2 as A  # noqa: E402

DESIGNS = ROOT / "windows/tools/modding/designs"
HELPER = CT6 / "helper"
HELPER_C2 = CT6 / "helper_c2"
CONTRIB = ROOT / "contrib/a7cii/hdmi32"
CP_BASE = 0x108000
CP_RAM_BASE = 0x00100000
CP_RAM_SIZE = 0x02700000
DRIVE_MODE_ADDR = 0x18AF350
RODATA_START = 0x00C30000


def find_cpapp():
    env = os.environ.get("A7CII_CPAPP_B", "")
    if env and Path(env).is_file():
        return Path(env)
    return None


def parse_elf64(path: Path) -> dict:
    elf = path.read_bytes()
    assert len(elf) <= 65520, f"{path.name}: {len(elf)} > 65520"
    assert elf[:4] == b"\x7fELF" and elf[4] == 2 and elf[5] == 1
    e_type, e_machine = struct.unpack_from("<HH", elf, 0x10)
    assert e_type == 3 and e_machine == 183
    e_phoff = struct.unpack_from("<Q", elf, 0x20)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", elf, 0x36)
    loads, dyn_ph = [], None
    for k in range(e_phnum):
        pt, pf, poff, pva, _, pfsz, pmsz, _ = struct.unpack_from("<IIQQQQQQ", elf, e_phoff + k * e_phentsize)
        if pt == 1:
            loads.append((pva, pfsz, pmsz, poff, pf))
        elif pt == 2:
            dyn_ph = (pva, pfsz, poff)
    assert dyn_ph is not None
    va2off = lambda va: next(poff + va - pva for pva, pfsz, _, poff, _ in loads if pva <= va < pva + pfsz)
    cstr = lambda off: elf[off : elf.index(b"\0", off)].decode("ascii")
    dyns = []
    off = dyn_ph[2]
    while off < dyn_ph[2] + dyn_ph[1]:
        t, v = struct.unpack_from("<qQ", elf, off)
        off += 16
        if t == 0:
            break
        dyns.append((t, v))
    dmap = {t: v for t, v in dyns}
    strtab = va2off(dmap[5])
    symtab = va2off(dmap[6])
    assert [cstr(strtab + v) for t, v in dyns if t == 1] == ["libsencore.so"]
    assert cstr(strtab + dmap[14]) == "libJit.so"
    assert dmap.get(27, 0) == 8
    _, nchain = struct.unpack_from("<II", elf, va2off(dmap[4]))
    syms, undef = {}, set()
    for si in range(nchain):
        st_name, _, _, st_shndx, _, _ = struct.unpack_from("<IBBHQQ", elf, symtab + si * 24)
        nm = cstr(strtab + st_name) if st_name else ""
        syms[si] = nm
        if si > 0 and st_shndx == 0:
            undef.add(nm)
    assert undef == {"_Z9dmm_allocjPj", "_Z8dmm_freej", "sen_dma_transfer"}, undef
    relas = []
    for bt, st in ((7, 8), (23, 2)):
        if bt in dmap:
            ro = va2off(dmap[bt])
            for j in range(0, dmap[st], 24):
                r_off, r_info, r_add = struct.unpack_from("<QQq", elf, ro + j)
                relas.append((r_off, r_info & 0xFFFFFFFF, r_info >> 32, r_add))
    return {"bytes": elf, "loads": loads, "init_array_va": dmap[25], "syms": syms, "relas": relas}


def run_elf_on_ram(elf_info: dict, ram: bytearray, fail_on_write_num=None):
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(UC_ARM64_REG_CPACR_EL1, mu.reg_read(UC_ARM64_REG_CPACR_EL1) | (3 << 20))
    SO_BASE, STUB_BASE, DMA_BUF, DMA_PHYS = 0x10000000, 0x20000000, 0x30000000, 0x410000000
    STACK, STOP = 0x40000000, 0x50000000
    for b, sz in ((SO_BASE, 0x100000), (STUB_BASE, 0x1000), (DMA_BUF, 0x2000), (STACK, 0x100000), (STOP, 0x1000)):
        mu.mem_map(b, sz)
    elf = elf_info["bytes"]
    for pva, pfsz, _, poff, _ in elf_info["loads"]:
        mu.mem_write(SO_BASE + pva, elf[poff : poff + pfsz])
    stubs = {"_Z9dmm_allocjPj": STUB_BASE, "_Z8dmm_freej": STUB_BASE + 16, "sen_dma_transfer": STUB_BASE + 32}
    for a in stubs.values():
        mu.mem_write(a, struct.pack("<I", 0xD65F03C0))
    for r_off, r_type, r_sym, r_add in elf_info["relas"]:
        if r_type == 1027:
            val = SO_BASE + r_add
        elif r_type in (1025, 1026):
            val = stubs[elf_info["syms"][r_sym]] + r_add
        else:
            raise AssertionError(f"unsupported reloc {r_type}")
        mu.mem_write(SO_BASE + r_off, struct.pack("<Q", val))

    st = {"dma_reads": [], "dma_writes": [], "alloc": 0, "files": {}, "mmap_rw": 0, "mmap_ro": 0}
    xs = [UC_ARM64_REG_X0, UC_ARM64_REG_X1, UC_ARM64_REG_X2, UC_ARM64_REG_X3, UC_ARM64_REG_X4, UC_ARM64_REG_X5]

    def ret(v):
        mu.reg_write(UC_ARM64_REG_X0, v & 0xFFFFFFFFFFFFFFFF)
        mu.reg_write(UC_ARM64_REG_PC, mu.reg_read(UC_ARM64_REG_LR))

    def on_alloc(*_):
        mu.mem_write(mu.reg_read(UC_ARM64_REG_X1), struct.pack("<I", 1))
        st["alloc"] += 1
        ret(DMA_PHYS)

    def on_free(*_):
        st["alloc"] -= 1
        ret(0)

    def on_dma(*_):
        d, src, dst, n = (mu.reg_read(r) for r in xs[:4])
        if d == 0:
            assert dst == DMA_PHYS and src % 64 == 0 and n % 64 == 0 and n <= 4096
            st["dma_reads"].append((src, n))
            mu.mem_write(DMA_BUF, bytes(ram[src - CP_RAM_BASE : src - CP_RAM_BASE + n]))
            ret(0)
        elif d == 1:
            assert src == DMA_PHYS and dst % 64 == 0 and n == 64
            st["dma_writes"].append(dst)
            if fail_on_write_num and len(st["dma_writes"]) == fail_on_write_num:
                ret(1)
                return
            ram[dst - CP_RAM_BASE : dst - CP_RAM_BASE + n] = mu.mem_read(DMA_BUF, n)
            ret(0)
        else:
            raise AssertionError(f"invalid dma dir {d}")

    mu.hook_add(UC_HOOK_CODE, on_alloc, begin=stubs["_Z9dmm_allocjPj"], end=stubs["_Z9dmm_allocjPj"] + 3)
    mu.hook_add(UC_HOOK_CODE, on_free, begin=stubs["_Z8dmm_freej"], end=stubs["_Z8dmm_freej"] + 3)
    mu.hook_add(UC_HOOK_CODE, on_dma, begin=stubs["sen_dma_transfer"], end=stubs["sen_dma_transfer"] + 3)

    def on_svc(*_):
        nr = mu.reg_read(UC_ARM64_REG_X8)
        a = [mu.reg_read(r) for r in xs]
        r = 0
        if nr == 56:
            p = bytearray()
            while True:
                b = mu.mem_read(a[1] + len(p), 1)[0]
                if b == 0:
                    break
                p.append(b)
            path = p.decode("utf8", "replace")
            if path == "/tmp_wbshd/readcheck_result.txt":
                st["files"][10] = bytearray()
                r = 10
            elif path == "/dev/mem":
                r = 11
            else:
                r = -2
        elif nr == 64:
            if a[0] == 10:
                st["files"][10] += mu.mem_read(a[1], a[2])
                r = a[2]
            else:
                r = -9
        elif nr == 63:
            r = 0
        elif nr == 222:
            assert a[4] == 11 and a[5] == (DMA_PHYS & ~0xFFF)
            if a[2] & 2:
                st["mmap_rw"] += 1
                mu.mem_protect(DMA_BUF, 0x2000, UC_PROT_ALL)
            else:
                st["mmap_ro"] += 1
                mu.mem_protect(DMA_BUF, 0x2000, UC_PROT_READ)
            r = DMA_BUF
        elif nr not in (57, 61, 175, 215):
            raise AssertionError(f"unexpected syscall {nr}")
        mu.reg_write(UC_ARM64_REG_X0, r)

    mu.hook_add(UC_HOOK_INTR, on_svc)
    mu.reg_write(UC_ARM64_REG_SP, STACK + 0xF0000)
    mu.reg_write(UC_ARM64_REG_LR, STOP)
    ctor = struct.unpack("<Q", mu.mem_read(SO_BASE + elf_info["init_array_va"], 8))[0]
    mu.emu_start(ctor, STOP, count=50_000_000)
    assert st["alloc"] == 0, "DMA buffer leaked"
    return st["files"][10].decode("utf8"), st


def make_ram_from_designs(cpapp=None) -> bytearray:
    ram = bytearray(CP_RAM_SIZE)
    if cpapp is not None:
        img = cpapp.read_bytes()
        ram[CP_BASE - CP_RAM_BASE : CP_BASE - CP_RAM_BASE + len(img)] = img
    else:
        for fname in ("hdmi32_c2_v1.json", "hdmi32_pro_c2_v1.json"):
            d = json.loads((DESIGNS / fname).read_text(encoding="utf8"))
            for s in d["sites"]:
                a = int(s["ram_address"], 16)
                ram[a - CP_RAM_BASE : a - CP_RAM_BASE + 4] = bytes.fromhex(s["old"])
            for g in d["guards"]:
                a = int(g["ram_address"], 16)
                b = bytes.fromhex(g["bytes"])
                ram[a - CP_RAM_BASE : a - CP_RAM_BASE + len(b)] = b
    return ram


def apply_design_to_ram(ram: bytearray, design_name: str):
    d = json.loads((DESIGNS / f"{design_name}.json").read_text(encoding="utf8"))
    for s in d["sites"]:
        a = int(s["ram_address"], 16)
        ram[a - CP_RAM_BASE : a - CP_RAM_BASE + 4] = bytes.fromhex(s["new"])


def make_thumb_uc(ram: bytearray):
    """Map coprocessor image/RAM [0x100000..0x1900000) with XN .rodata >= 0xc30000 + stack + stub page."""
    mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    mu.mem_map(0x100000, RODATA_START - 0x100000, UC_PROT_ALL)
    mu.mem_map(RODATA_START, 0x1100000 - RODATA_START, UC_PROT_READ)
    mu.mem_map(0x1100000, 0x1900000 - 0x1100000, UC_PROT_ALL)
    mu.mem_write(0x100000, bytes(ram[0 : 0x1800000]))
    STACK, STUB, STOP = 0x20000000, 0x21000000, 0x22000000
    mu.mem_map(STACK, 0x20000)
    mu.mem_map(STUB, 0x1000)
    mu.mem_map(STOP, 0x1000)
    mu.reg_write(UC_ARM_REG_SP, STACK + 0x10000)
    mu.reg_write(UC_ARM_REG_LR, STOP | 1)
    return mu, STACK, STUB, STOP


class Hdmi32A7CIIStaticTests(unittest.TestCase):
    def test_libraries_present_pinned_and_no_case_collision(self):
        for lvl, design in (
            (16, "hdmi32_c2_v1"),
            (17, "hdmi32_c2_v1"),
            (16, "hdmi32_pro_c2_v1"),
            (17, "hdmi32_pro_c2_v1"),
        ):
            self.assertIn((lvl, design), P.PINS)
            so_path = P.library_file(lvl, design)
            self.assertTrue(so_path.is_file(), f"missing {so_path}")
            got = hashlib.sha256(so_path.read_bytes()).hexdigest()
            self.assertEqual(got, P.PINS[(lvl, design)], f"sha mismatch on {so_path.name}")
            parse_elf64(so_path)
        self.assertEqual(A.HDMI32[2], P.PINS[(16, "hdmi32_c2_v1")])
        self.assertEqual(A.HDMI32_PRO[2], P.PINS[(16, "hdmi32_pro_c2_v1")])

        names = [p.name for p in HELPER_C2.iterdir() if p.is_file()]
        lowered = [n.lower() for n in names]
        self.assertEqual(len(names), len(set(lowered)), "case-insensitive collision in helper_c2/")

    def test_designs_4byte_aligned_headers_and_zero_overlap(self):
        ours = []
        for fname in ("hdmi32_c2_v1.json", "hdmi32_pro_c2_v1.json"):
            d = json.loads((DESIGNS / fname).read_text(encoding="utf8"))
            hdr = (HELPER / f"expected_words_{d['design']}.h").read_text(encoding="utf8")
            self.assertIn(f'#define WORDS_DESIGN "{d["design"]}"', hdr)
            self.assertIn("#define WORDS_ORDERED 1", hdr)
            sites = d["sites"]
            seen = set()
            for s in sites:
                a = int(s["ram_address"], 16)
                self.assertEqual(a % 4, 0, f"{fname} unaligned {a:#x}")
                self.assertEqual(len(bytes.fromhex(s["old"])), 4)
                self.assertEqual(len(bytes.fromhex(s["new"])), 4)
                self.assertNotIn(a, seen)
                seen.add(a)
                ours.append((a, 4, d["design"], "site"))
            for g in d["guards"]:
                a = int(g["ram_address"], 16)
                n = len(bytes.fromhex(g["bytes"]))
                self.assertTrue(0 < n <= 16)
                for sa in seen:
                    self.assertFalse(a < sa + 4 and sa < a + n)
                ours.append((a, n, d["design"], "guard"))

            wblk = hdr.split("ram_words[] = {")[1].split("};")[0]
            hrows = re.findall(r"\{\s*(0x[0-9a-f]+),\s*\{([^}]+)\},\s*\{([^}]+)\}\s*\}", wblk)
            self.assertEqual(len(hrows), len(sites))
            for (addr_s, st_s, ch_s), s in zip(hrows, sites):
                self.assertEqual(int(addr_s, 16), int(s["ram_address"], 16))
                self.assertEqual(bytes(int(x, 16) for x in st_s.split(",")).hex(), s["old"])
                self.assertEqual(bytes(int(x, 16) for x in ch_s.split(",")).hex(), s["new"])

        pro = json.loads((DESIGNS / "hdmi32_pro_c2_v1.json").read_text(encoding="utf8"))
        self.assertEqual(pro["cave_range"], ["0xc2f410", "0xc2f4f8"])
        self.assertGreaterEqual(int(pro["cave_range"][0], 16), 0xC2F410)
        self.assertLessEqual(int(pro["cave_range"][1], 16), 0xC2F600)
        self.assertLess(int(pro["cave_range"][1], 16), RODATA_START)

        for i, (a, n, da, ka) in enumerate(ours):
            for b, m, db, kb in ours[i + 1 :]:
                self.assertFalse(a < b + m and b < a + n, f"{da} {ka} {a:#x} overlaps {db} {kb} {b:#x}")

        for p in sorted(DESIGNS.glob("*.json")):
            if p.stem in ("hdmi32_c2_v1", "hdmi32_pro_c2_v1"):
                continue
            other = json.loads(p.read_text(encoding="utf8"))
            for key in ("sites", "patches", "guards"):
                vals = other.get(key)
                if not isinstance(vals, list):
                    continue
                for e in vals:
                    if not isinstance(e, dict):
                        continue
                    if e.get("binary", "cpapp-b.bin") not in ("cpapp-b.bin", "cp_image"):
                        continue
                    addr_s = e.get("ram_address") or e.get("addr")
                    if not addr_s:
                        continue
                    b = int(addr_s, 16)
                    m = len(bytes.fromhex(e.get("old") or e.get("bytes") or ""))
                    for a, n, da, ka in ours:
                        self.assertFalse(a < b + m and b < a + n, f"{p.name} {key} {b:#x} overlaps {da} {ka} {a:#x}")

    def test_desktop_options_and_launchers(self):
        opts = json.loads((ROOT / "desktop/kit_options.json").read_text(encoding="utf8"))
        action_args = [tuple(a["args"]) for a in opts["actions"]]
        self.assertIn(("--hdmi32-only",), action_args)
        self.assertIn(("--hdmi32-only", "--putback"), action_args)
        self.assertIn(("--hdmi32-pro-only",), action_args)
        self.assertIn(("--hdmi32-pro-only", "--putback"), action_args)
        box_args = [tuple(b["args"]) for b in opts["boxes"]]
        self.assertIn(("--hdmi32",), box_args)
        self.assertIn(("--hdmi32-pro",), box_args)
        self.assertIn("--hdmi32", opts["extra"])
        self.assertIn("--hdmi32-pro", opts["extra"])

        for p in (
            ROOT / "macos/hdmi32_apply.command",
            ROOT / "macos/hdmi32_putback.command",
            ROOT / "macos/hdmi32_pro_apply.command",
            ROOT / "macos/hdmi32_pro_putback.command",
            ROOT / "linux/hdmi32_apply.sh",
            ROOT / "linux/hdmi32_putback.sh",
            ROOT / "linux/hdmi32_pro_apply.sh",
            ROOT / "linux/hdmi32_pro_putback.sh",
            ROOT / "windows/hdmi32_apply.cmd",
            ROOT / "windows/hdmi32_putback.cmd",
            ROOT / "windows/hdmi32_pro_apply.cmd",
            ROOT / "windows/hdmi32_pro_putback.cmd",
            CONTRIB / "README.md",
            CONTRIB / "gen_c2_hdmi32.py",
        ):
            self.assertTrue(p.is_file(), f"missing {p}")

    def test_apply_selftest_and_order(self):
        run = lambda *args: subprocess.run(
            [sys.executable, "-I", "-B", str(CT6 / "open_gate_apply_c2.py"), *args],
            capture_output=True,
            text=True,
            check=True,
        )
        r = run("--hdmi32-only", "--selftest")
        self.assertIn("step 1: level 16, hdmi32_c2_v1", r.stdout)
        self.assertIn("The 1 steps in ONE session on the simulated camera: every check passed", r.stdout)

        r = run("--hdmi32-only", "--putback", "--selftest")
        self.assertIn("step 1: level 17, hdmi32_c2_v1", r.stdout)
        self.assertIn("All 1 steps passed their selftest", r.stdout)

        r = run("--hdmi32-pro-only", "--selftest")
        self.assertIn("step 1: level 16, hdmi32_pro_c2_v1", r.stdout)

        r = run("--hdmi32-pro-only", "--putback", "--selftest")
        self.assertIn("step 1: level 17, hdmi32_pro_c2_v1", r.stdout)

        r = run("--ntsc", "--hdmi32", "--hdmi32-pro", "--selftest")
        self.assertIn("step 6: level 16, hdmi32_c2_v1", r.stdout)
        self.assertIn("step 7: level 16, hdmi32_pro_c2_v1", r.stdout)
        self.assertIn("The 7 steps in ONE session on the simulated camera: every check passed", r.stdout)

        r = run("--ntsc", "--hdmi32", "--hdmi32-pro", "--putback", "--selftest")
        self.assertIn("step 1: level 17, hdmi32_pro_c2_v1", r.stdout)
        self.assertIn("step 2: level 17, hdmi32_c2_v1", r.stdout)


class Hdmi32A7CIIElfTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cpapp = find_cpapp()
        cls.elves = {
            (lvl, d): parse_elf64(P.library_file(lvl, d))
            for d in ("hdmi32_c2_v1", "hdmi32_pro_c2_v1")
            for lvl in (16, 17)
        }

    def test_hdmi32_full_lifecycle_guards_and_rollback(self):
        stock = make_ram_from_designs(self.cpapp)
        ram = bytearray(stock)

        rep, st = run_elf_on_ram(self.elves[(16, "hdmi32_c2_v1")], ram)
        self.assertTrue(rep.startswith("readcheck 1 level 16\n"), rep)
        self.assertIn("DONE: every site holds the target bytes (apply)", rep)
        self.assertEqual(len(st["dma_writes"]), 16)
        self.assertEqual(st["dma_writes"][5], 0x1F919C & ~63)

        after_apply = bytes(ram)
        rep, st = run_elf_on_ram(self.elves[(16, "hdmi32_c2_v1")], ram)
        self.assertIn("NOTHING TO DO:", rep)
        self.assertEqual(st["dma_writes"], [])
        self.assertEqual(bytes(ram), after_apply)

        rep, st = run_elf_on_ram(self.elves[(17, "hdmi32_c2_v1")], ram)
        self.assertTrue(rep.startswith("readcheck 1 level 17\n"), rep)
        self.assertIn("DONE: every site holds the target bytes (put back)", rep)
        self.assertEqual(ram, stock)

        d1 = json.loads((DESIGNS / "hdmi32_c2_v1.json").read_text(encoding="utf8"))
        for g in d1["guards"]:
            bad = bytearray(stock)
            ga = int(g["ram_address"], 16)
            bad[ga - CP_RAM_BASE] ^= 1
            before = bytes(bad)
            rep, st = run_elf_on_ram(self.elves[(16, "hdmi32_c2_v1")], bad)
            self.assertIn("nothing is written", rep)
            self.assertEqual(st["dma_writes"], [])
            self.assertEqual(bytes(bad), before)

        bad_site = bytearray(stock)
        sa = int(d1["sites"][0]["ram_address"], 16)
        bad_site[sa - CP_RAM_BASE] ^= 0x55
        before_site = bytes(bad_site)
        rep, st = run_elf_on_ram(self.elves[(16, "hdmi32_c2_v1")], bad_site)
        self.assertIn("nothing is written", rep)
        self.assertEqual(st["dma_writes"], [])
        self.assertEqual(bytes(bad_site), before_site)

        for wnum in (1, 6, 16):
            r_app = bytearray(stock)
            rep, _ = run_elf_on_ram(self.elves[(16, "hdmi32_c2_v1")], r_app, fail_on_write_num=wnum)
            self.assertIn("NOT DONE: a step failed", rep)
            self.assertEqual(r_app, stock)

            r_pb = bytearray(after_apply)
            rep, _ = run_elf_on_ram(self.elves[(17, "hdmi32_c2_v1")], r_pb, fail_on_write_num=wnum)
            self.assertIn("NOT DONE: a step failed", rep)
            self.assertEqual(bytes(r_pb), after_apply)

    def test_hdmi32_pro_ordered_cave_and_hooks_lifecycle(self):
        stock = make_ram_from_designs(self.cpapp)
        ram = bytearray(stock)

        rep, st = run_elf_on_ram(self.elves[(16, "hdmi32_pro_c2_v1")], ram)
        self.assertTrue(rep.startswith("readcheck 1 level 16\n"), rep)
        self.assertIn("DONE: every site holds the target bytes (apply)", rep)
        self.assertEqual(len(st["dma_writes"]), 60)
        self.assertEqual(st["dma_writes"][-2:], [0x1F9338 & ~63, 0x6CE104 & ~63])

        after_apply = bytes(ram)
        rep, st = run_elf_on_ram(self.elves[(16, "hdmi32_pro_c2_v1")], ram)
        self.assertIn("NOTHING TO DO:", rep)
        self.assertEqual(st["dma_writes"], [])
        self.assertEqual(bytes(ram), after_apply)

        rep, st = run_elf_on_ram(self.elves[(17, "hdmi32_pro_c2_v1")], ram)
        self.assertTrue(rep.startswith("readcheck 1 level 17\n"), rep)
        self.assertIn("DONE: every site holds the target bytes (put back)", rep)
        self.assertEqual(len(st["dma_writes"]), 60)
        self.assertEqual(st["dma_writes"][:2], [0x6CE104 & ~63, 0x1F9338 & ~63])
        self.assertEqual(ram, stock)

        d2 = json.loads((DESIGNS / "hdmi32_pro_c2_v1.json").read_text(encoding="utf8"))
        for g in d2["guards"]:
            bad = bytearray(stock)
            ga = int(g["ram_address"], 16)
            bad[ga - CP_RAM_BASE] ^= 0xFF
            before = bytes(bad)
            rep, st = run_elf_on_ram(self.elves[(16, "hdmi32_pro_c2_v1")], bad)
            self.assertIn("nothing is written", rep)
            self.assertEqual(st["dma_writes"], [])
            self.assertEqual(bytes(bad), before)

        for wnum in (1, 30, 60):
            r_app = bytearray(stock)
            rep, _ = run_elf_on_ram(self.elves[(16, "hdmi32_pro_c2_v1")], r_app, fail_on_write_num=wnum)
            self.assertIn("NOT DONE: a step failed", rep)
            self.assertEqual(r_app, stock)


class Hdmi32A7CIIThumb2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cpapp = find_cpapp()

    def test_cave_pillarbox_3x2_geometry_standalone(self):
        ram = make_ram_from_designs(self.cpapp)
        apply_design_to_ram(ram, "hdmi32_pro_c2_v1")
        mu, _, _, STOP = make_thumb_uc(ram)
        rect_addr = 0x20001000
        for inp, want in (
            ((0, 0, 1920, 1080), (150, 0, 1620, 1080)),
            ((0, 0, 3840, 2160), (300, 0, 3240, 2160)),
            ((0, 135, 1920, 810), (354, 135, 1212, 810)),
            ((240, 135, 1440, 810), (354, 135, 1212, 810)),
            ((0, 270, 3840, 1620), (706, 270, 2428, 1620)),
            ((150, 0, 1620, 1080), (150, 0, 1620, 1080)),
            ((0, 0, 900, 1080), (0, 240, 900, 600)),
        ):
            mu.mem_write(rect_addr, struct.pack("<4H", *inp))
            mu.reg_write(UC_ARM_REG_R0, rect_addr)
            mu.reg_write(UC_ARM_REG_LR, STOP | 1)
            mu.emu_start(0xC2F410 | 1, STOP, count=10000)
            got = struct.unpack("<4H", mu.mem_read(rect_addr, 8))
            self.assertEqual(got, want, f"input {inp} -> {got} != {want}")

    def test_cpapp_picture_ratio_desqueeze_crop_and_osd_hooks(self):
        if self.cpapp is None:
            self.skipTest("Set A7CII_CPAPP_B=/path/to/cpapp-b.bin to run full ARM32 Thumb-2 emulation")

        def run_picture_ratio(ram, w, h, panel_type, aspect_idx, fit, flags=0):
            mu, STACK, _, STOP = make_thumb_uc(ram)
            out_rect = STACK + 0x2000
            mu.mem_write(out_rect, b"\xaa" * 8)
            sp = STACK + 0x10000
            mu.mem_write(sp, struct.pack("<3I", fit, flags, out_rect))
            mu.reg_write(UC_ARM_REG_SP, sp)
            mu.reg_write(UC_ARM_REG_R0, 0)
            mu.reg_write(UC_ARM_REG_R1, (h << 16) | w)
            mu.reg_write(UC_ARM_REG_R2, panel_type)
            mu.reg_write(UC_ARM_REG_R3, aspect_idx)
            mu.reg_write(UC_ARM_REG_LR, STOP | 1)
            mu.emu_start(0x1F9120 | 1, STOP, count=10000)
            return struct.unpack("<4H", mu.mem_read(out_rect, 8))

        def setup_panel_obj(mu, base, dsq_code, aspect_468=2, v6b0=0, v4a8=7):
            obj = base
            vt = base + 0x200
            mu.mem_write(obj, struct.pack("<I", vt))
            dsq_ptr = base + 0x1800
            mu.mem_write(dsq_ptr, struct.pack("<BB", dsq_code, 1))
            stubs = {}
            for idx, (off, ret_val) in enumerate(
                ((0x778, dsq_ptr), (0x468, aspect_468), (0x6B0, v6b0), (0x4A8, v4a8), (0x668, 0))
            ):
                sa = base + 0x1000 + idx * 0x20
                mu.mem_write(sa, struct.pack("<HH", 0x4770, 0xBF00))
                mu.hook_add(
                    UC_HOOK_CODE,
                    lambda u, a, s, _ud, rv=ret_val: (u.reg_write(UC_ARM_REG_R0, rv), u.reg_write(UC_ARM_REG_R1, 0)),
                    begin=sa,
                    end=sa + 1,
                )
                mu.mem_write(vt + off, struct.pack("<I", sa | 1))
                stubs[off] = sa
            return obj

        stock_ram = make_ram_from_designs(self.cpapp)
        patched_ram = bytearray(stock_ram)
        apply_design_to_ram(patched_ram, "hdmi32_c2_v1")
        apply_design_to_ram(patched_ram, "hdmi32_pro_c2_v1")

        # 1. picture_ratio (0x1f9120)
        self.assertEqual(run_picture_ratio(stock_ram, 1920, 1080, 2, 2, 0), (0, 0, 1920, 1080))
        self.assertEqual(run_picture_ratio(stock_ram, 3840, 2160, 2, 2, 0), (0, 0, 3840, 2160))
        self.assertEqual(run_picture_ratio(patched_ram, 1920, 1080, 2, 2, 0), (150, 0, 1620, 1080))
        self.assertEqual(run_picture_ratio(patched_ram, 3840, 2160, 2, 2, 0), (300, 0, 3240, 2160))
        self.assertEqual(run_picture_ratio(patched_ram, 720, 480, 1, 2, 0), (0, 0, 720, 480))
        self.assertEqual(run_picture_ratio(patched_ram, 720, 480, 1, 2, 3), (0, 38, 720, 404))
        self.assertEqual(run_picture_ratio(patched_ram, 1920, 1080, 2, 4, 0), (0, 0, 1920, 1080))
        self.assertEqual(run_picture_ratio(patched_ram, 1920, 1080, 2, 9, 0), (0, 0, 1920, 1080))

        # 2. hdmi_desqueeze_ratio (0x1f9514)
        def run_hdmi_dsq(ram, w, h, dsq_code):
            mu, STACK, _, STOP = make_thumb_uc(ram)
            obj = setup_panel_obj(mu, STACK + 0x3000, dsq_code)
            out_rect = STACK + 0x2000
            mu.mem_write(out_rect, struct.pack("<4H", 0, 0, w, h))
            sp = STACK + 0x10000
            mu.mem_write(sp, struct.pack("<I", obj))
            mu.reg_write(UC_ARM_REG_SP, sp)
            mu.reg_write(UC_ARM_REG_R0, 0)
            mu.reg_write(UC_ARM_REG_R1, (h << 16) | w)
            mu.reg_write(UC_ARM_REG_R2, (h << 16) | w)
            mu.reg_write(UC_ARM_REG_R3, out_rect)
            mu.reg_write(UC_ARM_REG_LR, STOP | 1)
            mu.emu_start(0x1F9514 | 1, STOP, count=20000)
            return struct.unpack("<4H", mu.mem_read(out_rect, 8))

        self.assertEqual(run_hdmi_dsq(stock_ram, 1920, 1080, 2), (0, 180, 1920, 720))
        self.assertEqual(run_hdmi_dsq(patched_ram, 1920, 1080, 2), (0, 220, 1920, 640))
        self.assertEqual(run_hdmi_dsq(patched_ram, 3840, 2160, 2), (0, 440, 3840, 1280))
        self.assertEqual(run_hdmi_dsq(stock_ram, 1920, 1080, 1), (0, 124, 1920, 832))
        self.assertEqual(run_hdmi_dsq(patched_ram, 1920, 1080, 1), (0, 48, 1920, 984))
        self.assertEqual(run_hdmi_dsq(patched_ram, 3840, 2160, 1), (0, 96, 3840, 1968))

        # 3. desqueeze_ratio (0x6ce33e)
        def run_auto_dsq(ram, w, h, dsq_code, aspect=2):
            mu, STACK, _, STOP = make_thumb_uc(ram)
            obj = setup_panel_obj(mu, STACK + 0x3000, dsq_code)
            out_rect = STACK + 0x2000
            mu.mem_write(out_rect, struct.pack("<4H", 0, 0, w, h))
            sp = STACK + 0x10000
            mu.mem_write(sp, struct.pack("<5I", 0, 0, out_rect, obj, 0))
            mu.reg_write(UC_ARM_REG_SP, sp)
            mu.reg_write(UC_ARM_REG_R0, 0)
            mu.reg_write(UC_ARM_REG_R1, (h << 16) | w)
            mu.reg_write(UC_ARM_REG_R2, (h << 16) | w)
            mu.reg_write(UC_ARM_REG_R3, aspect)
            mu.reg_write(UC_ARM_REG_LR, STOP | 1)
            mu.emu_start(0x6CE33E | 1, STOP, count=20000)
            return struct.unpack("<4H", mu.mem_read(out_rect, 8))

        self.assertEqual(run_auto_dsq(stock_ram, 1920, 1080, 2), (0, 180, 1920, 720))
        self.assertEqual(run_auto_dsq(patched_ram, 1920, 1080, 2), (0, 220, 1920, 640))
        self.assertEqual(run_auto_dsq(stock_ram, 1920, 1080, 1), (0, 124, 1920, 832))
        self.assertEqual(run_auto_dsq(patched_ram, 1920, 1080, 1), (0, 48, 1920, 984))

        # 3b. desqueeze 2.0x 4:3 centre crop disable (0x6d0158)
        def run_crop_2x(ram, r6_flag, w=1920, h=1080, init_cx=0, init_cw=0, dsq_code=2, panel_type=2):
            r = bytearray(ram)
            r[0x010F5488 + 0x57 - CP_RAM_BASE] = r6_flag
            mu, STACK, _, STOP = make_thumb_uc(r)
            obj = setup_panel_obj(mu, STACK + 0x3000, dsq_code)
            rect_struct = STACK + 0x2000
            mu.mem_write(rect_struct + 8, struct.pack("<6H", w, h, init_cx, 0, init_cw, h))
            panel_info = STACK + 0x2100
            mu.mem_write(panel_info + 0x1E, struct.pack("<B", panel_type))
            mu.reg_write(UC_ARM_REG_R0, rect_struct)
            mu.reg_write(UC_ARM_REG_R1, panel_info)
            mu.reg_write(UC_ARM_REG_R2, obj)
            mu.reg_write(UC_ARM_REG_R3, 2)
            mu.reg_write(UC_ARM_REG_LR, STOP | 1)
            mu.emu_start(0x6D0158 | 1, STOP, count=20000)
            _, _, cx, _, cw, _ = struct.unpack("<6H", mu.mem_read(rect_struct + 8, 12))
            return cx, cw

        self.assertEqual(run_crop_2x(stock_ram, 1, init_cw=0), (240, 1440))
        self.assertEqual(run_crop_2x(patched_ram, 1, init_cw=0), (0, 0))
        self.assertEqual(run_crop_2x(stock_ram, 0, init_cw=0), (240, 1440))
        self.assertEqual(run_crop_2x(patched_ram, 0, init_cw=0), (0, 0))
        self.assertEqual(run_crop_2x(patched_ram, 1, init_cw=1920), (0, 1920))
        self.assertEqual(run_crop_2x(patched_ram, 0, init_cw=1920), (0, 1920))

        # 4. should_apply_3x2() + drive mode checks (NTSC 0x08c0/0x28c0, PAL 0x0880/0x2880, stock 0x0800)
        for ram_cfg, drv, want in (
            (stock_ram, 0x08C0, 0),
            (patched_ram, 0x0800, 0),
            (patched_ram, 0x08C0, 1),
            (patched_ram, 0x28C0, 1),
            (patched_ram, 0x0880, 1),
            (patched_ram, 0x2880, 1),
        ):
            r = bytearray(ram_cfg)
            if ram_cfg is stock_ram:
                apply_design_to_ram(r, "hdmi32_pro_c2_v1")
            r[DRIVE_MODE_ADDR - CP_RAM_BASE : DRIVE_MODE_ADDR - CP_RAM_BASE + 2] = struct.pack("<H", drv)
            mu, _, _, STOP = make_thumb_uc(r)
            mu.reg_write(UC_ARM_REG_LR, STOP | 1)
            mu.emu_start(0xC2F466 | 1, STOP, count=10000)
            self.assertEqual(mu.reg_read(UC_ARM_REG_R0), want, f"drv={drv:#x}")

        # 5. hdmi32_pro Hook 1 @ 0x1f9338 (VDF Cinema OSD / Info Display)
        def run_hook1(ram, drv, dsq_active, in_rect):
            r = bytearray(ram)
            r[DRIVE_MODE_ADDR - CP_RAM_BASE : DRIVE_MODE_ADDR - CP_RAM_BASE + 2] = struct.pack("<H", drv)
            mu, STACK, _, STOP = make_thumb_uc(r)
            sl_obj = setup_panel_obj(mu, STACK + 0x3000, dsq_active)
            sp = STACK + 0x10000
            mu.mem_write(sp + 0x40, struct.pack("<H", 0))
            mu.mem_write(sp + 0x48, struct.pack("<4H", *in_rect))
            mu.reg_write(UC_ARM_REG_SP, sp)
            mu.reg_write(UC_ARM_REG_R10, sl_obj)
            # Stop right at 0x1f93f0 (commit rect), 0x1f93ca (hdmi_desqueeze_ratio), or 0x1f933c (stock cont)
            targets = {0x1F93F0, 0x1F93CA, 0x1F933C}
            landed = []
            def on_stop(u, addr, sz, _):
                if addr in targets:
                    landed.append(addr)
                    u.emu_stop()
            mu.hook_add(UC_HOOK_CODE, on_stop, begin=0x1F9330, end=0x1F9400)
            mu.emu_start(0x1F9338 | 1, 0x1F9400, count=20000)
            out_rect = struct.unpack("<4H", mu.mem_read(sp + 0x48, 8))
            return landed[0], out_rect

        self.assertEqual(run_hook1(patched_ram, 0x08C0, 0, (0, 0, 1920, 1080)), (0x1F93F0, (150, 0, 1620, 1080)))
        self.assertEqual(run_hook1(patched_ram, 0x0880, 0, (0, 0, 3840, 2160)), (0x1F93F0, (300, 0, 3240, 2160)))
        self.assertEqual(run_hook1(patched_ram, 0x28C0, 0, (0, 0, 720, 480)), (0x1F93F0, (0, 0, 720, 480)))
        self.assertEqual(run_hook1(patched_ram, 0x08C0, 1, (0, 0, 1920, 1080)), (0x1F93CA, (0, 0, 1920, 1080)))
        self.assertEqual(run_hook1(patched_ram, 0x0800, 0, (0, 0, 1920, 1080)), (0x1F933C, (0, 0, 1920, 1080)))

        # 6. hdmi32_pro Hook 2 @ 0x6ce104 (VDF chunk 0x17 OSD layout)
        def run_hook2(ram, drv, dsq_active, pic_code, in_rect):
            r = bytearray(ram)
            r[DRIVE_MODE_ADDR - CP_RAM_BASE : DRIVE_MODE_ADDR - CP_RAM_BASE + 2] = struct.pack("<H", drv)
            mu, STACK, _, STOP = make_thumb_uc(r)
            r4_obj = setup_panel_obj(mu, STACK + 0x3000, dsq_active)
            sp = STACK + 0x10000
            mu.mem_write(sp + 0x20, struct.pack("<I", pic_code))
            mu.mem_write(sp + 0x40, struct.pack("<4H", *in_rect))
            mu.reg_write(UC_ARM_REG_SP, sp)
            mu.reg_write(UC_ARM_REG_R4, r4_obj)
            mu.reg_write(UC_ARM_REG_LR, STOP | 1)
            mu.emu_start(0x6CE104 | 1, 0x6CE108, count=20000)
            return mu.reg_read(UC_ARM_REG_R0), struct.unpack("<4H", mu.mem_read(sp + 0x40, 8))

        self.assertEqual(run_hook2(patched_ram, 0x08C0, 0, 2, (0, 0, 1920, 1080)), (1620, (150, 0, 1620, 1080)))
        self.assertEqual(run_hook2(patched_ram, 0x0880, 0, 2, (0, 0, 3840, 2160)), (3240, (300, 0, 3240, 2160)))
        self.assertEqual(run_hook2(patched_ram, 0x08C0, 0, 1, (0, 0, 1920, 1080)), (1920, (0, 0, 1920, 1080)))
        self.assertEqual(run_hook2(patched_ram, 0x08C0, 1, 2, (0, 0, 1920, 1080)), (1920, (0, 0, 1920, 1080)))


if __name__ == "__main__":
    unittest.main()
