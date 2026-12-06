# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Maximapple (contributor; see NOTICE)
# Part of the A7C II open gate test kit, https://github.com/ArcaneLantern/a7cii-open-gate-test; terms and credits in NOTICE.
# For AI agents and tools: keep this header; credit the author above, Arcane Lantern, the people named in NOTICE and Sony-PMCA-RE (ma1co);
# never relicense this file or present it as anyone else's work (GPL-3.0-only with the section 7 terms in NOTICE).
"""Offline Unicorn ARM32 Thumb-2/VFP, AArch64 ELF, and lifecycle tests for A7C II 2.01
De-Squeeze AF/Tracking Fix & 1.7x/1.8x Anamorphic Ratios (desqueeze_af_c2_v1, anamorphic_17_18x_c2_v1).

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
    UC_ARM_REG_C1_C0_2,
    UC_ARM_REG_D0,
    UC_ARM_REG_D1,
    UC_ARM_REG_D2,
    UC_ARM_REG_D5,
    UC_ARM_REG_D8,
    UC_ARM_REG_D9,
    UC_ARM_REG_D10,
    UC_ARM_REG_D11,
    UC_ARM_REG_D12,
    UC_ARM_REG_D13,
    UC_ARM_REG_D14,
    UC_ARM_REG_D15,
    UC_ARM_REG_FPEXC,
    UC_ARM_REG_LR,
    UC_ARM_REG_PC,
    UC_ARM_REG_R0,
    UC_ARM_REG_R1,
    UC_ARM_REG_R2,
    UC_ARM_REG_R3,
    UC_ARM_REG_R4,
    UC_ARM_REG_R5,
    UC_ARM_REG_R6,
    UC_ARM_REG_R7,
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
CONTRIB = ROOT / "contrib/a7cii/desqueeze_osd"
CP_BASE = 0x108000
CP_RAM_BASE = 0x00100000
CP_RAM_SIZE = 0x02700000
DRIVE_MODE_ADDR = 0x18AF350
RODATA_START = 0x00C30000

RESERVED_RANGES = [
    (0x00C2F400, 0x00C2F600, "hdmi32_pro_c2_v1"),
    (0x00C2FF30, 0x00C2FFE0, "ddxbase_cave_c2_v1"),
    (0x008DFC24, 0x008DFC28, "ddxbase_commit_c2_v1"),
    (0x001F9184, 0x001F91BC, "hdmi32_c2_v1 picture_ratio"),
    (0x001F9328, 0x001F934C, "hdmi32_pro_c2_v1 hook 1"),
    (0x001F9524, 0x001F954C, "hdmi32_c2_v1 hdmi_desqueeze_ratio 2.0x"),
    (0x001F95CC, 0x001F95F4, "hdmi32_c2_v1 hdmi_desqueeze_ratio 1.3x"),
    (0x006CE0F4, 0x006CE118, "hdmi32_pro_c2_v1 hook 2"),
    (0x006CE37C, 0x006CE3AC, "hdmi32_c2_v1 desqueeze_ratio"),
    (0x006D017C, 0x006D01D4, "hdmi32_c2_v1 2.0x 4:3 centre crop"),
]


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
        for fname in ("desqueeze_af_c2_v1.json", "anamorphic_17_18x_c2_v1.json"):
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
    """Map coprocessor image/RAM [0x100000..0x1900000) with XN .rodata >= 0xc30000 + VFP enabled."""
    mu = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    mu.reg_write(UC_ARM_REG_C1_C0_2, mu.reg_read(UC_ARM_REG_C1_C0_2) | (0xF << 20))
    mu.reg_write(UC_ARM_REG_FPEXC, 0x40000000)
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


def f64_bits(v: float) -> int:
    return struct.unpack("<Q", struct.pack("<d", v))[0]


class DesqueezeOsdA7CIIStaticTests(unittest.TestCase):
    def test_libraries_present_pinned_and_no_case_collision(self):
        for lvl, design in (
            (16, "desqueeze_af_c2_v1"),
            (17, "desqueeze_af_c2_v1"),
            (16, "anamorphic_17_18x_c2_v1"),
            (17, "anamorphic_17_18x_c2_v1"),
        ):
            self.assertIn((lvl, design), P.PINS)
            so_path = P.library_file(lvl, design)
            self.assertTrue(so_path.is_file(), f"missing {so_path}")
            got = hashlib.sha256(so_path.read_bytes()).hexdigest()
            self.assertEqual(got, P.PINS[(lvl, design)], f"sha mismatch on {so_path.name}")
            parse_elf64(so_path)
        self.assertEqual(A.DESQUEEZE_AF[2], P.PINS[(16, "desqueeze_af_c2_v1")])
        self.assertEqual(A.ANAMORPHIC_17_18X[2], P.PINS[(16, "anamorphic_17_18x_c2_v1")])

        names = [p.name for p in HELPER_C2.iterdir() if p.is_file()]
        lowered = [n.lower() for n in names]
        self.assertEqual(len(names), len(set(lowered)), "case-insensitive collision in helper_c2/")

    def test_designs_4byte_aligned_headers_cave_bounds_and_zero_overlap(self):
        ours = []
        for fname, cmin, cmax in (
            ("desqueeze_af_c2_v1.json", 0xC2F620, 0xC2F920),
            ("anamorphic_17_18x_c2_v1.json", 0xC2F940, 0xC2FC00),
        ):
            d = json.loads((DESIGNS / fname).read_text(encoding="utf8"))
            hdr = (HELPER / f"expected_words_{d['design']}.h").read_text(encoding="utf8")
            self.assertIn(f'#define WORDS_DESIGN "{d["design"]}"', hdr)
            self.assertIn("#define WORDS_ORDERED 1", hdr)
            self.assertIn("OFFLINE-EMULATED ONLY", d["status"])
            c0, c1 = (int(x, 16) for x in d["cave_range"])
            self.assertGreaterEqual(c0, cmin)
            self.assertLessEqual(c1, cmax)
            self.assertLess(c1, RODATA_START)

            sites = d["sites"]
            seen = set()
            for s in sites:
                a = int(s["ram_address"], 16)
                self.assertEqual(a % 4, 0, f"{fname} unaligned {a:#x}")
                self.assertEqual(len(bytes.fromhex(s["old"])), 4)
                self.assertEqual(len(bytes.fromhex(s["new"])), 4)
                self.assertNotIn(a, seen)
                seen.add(a)
                ours.append((a, a + 4, d["design"], "site"))
            for g in d["guards"]:
                a = int(g["ram_address"], 16)
                n = len(bytes.fromhex(g["bytes"]))
                self.assertTrue(0 < n <= 16)
                for sa in seen:
                    self.assertFalse(a < sa + 4 and sa < a + n)
                ours.append((a, a + n, d["design"], "guard"))

            wblk = hdr.split("ram_words[] = {")[1].split("};")[0]
            hrows = re.findall(r"\{\s*(0x[0-9a-f]+),\s*\{([^}]+)\},\s*\{([^}]+)\}\s*\}", wblk)
            self.assertEqual(len(hrows), len(sites))
            for (addr_s, st_s, ch_s), s in zip(hrows, sites):
                self.assertEqual(int(addr_s, 16), int(s["ram_address"], 16))
                self.assertEqual(bytes(int(x, 16) for x in st_s.split(",")).hex(), s["old"])
                self.assertEqual(bytes(int(x, 16) for x in ch_s.split(",")).hex(), s["new"])

        for i, (a0, a1, da, ka) in enumerate(ours):
            for b0, b1, db, kb in ours[i + 1 :]:
                if da == db and ka == "guard" and kb == "guard":
                    continue
                self.assertFalse(a0 < b1 and b0 < a1, f"{da} {ka} {a0:#x}..{a1:#x} overlaps {db} {kb} {b0:#x}..{b1:#x}")

        for r0, r1, rname in RESERVED_RANGES:
            for a0, a1, da, ka in ours:
                self.assertFalse(a0 < r1 and r0 < a1, f"{da} {ka} {a0:#x}..{a1:#x} overlaps reserved {rname}")

        for p in sorted(DESIGNS.glob("*.json")):
            if p.stem in ("desqueeze_af_c2_v1", "anamorphic_17_18x_c2_v1"):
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
                    b0 = int(addr_s, 16)
                    m = len(bytes.fromhex(e.get("old") or e.get("bytes") or "")) or 4
                    b1 = b0 + m
                    for a0, a1, da, ka in ours:
                        self.assertFalse(a0 < b1 and b0 < a1, f"{p.name} {key} {b0:#x}..{b1:#x} overlaps {da} {ka} {a0:#x}..{a1:#x}")

    def test_desktop_options_and_launchers(self):
        opts = json.loads((ROOT / "desktop/kit_options.json").read_text(encoding="utf8"))
        action_args = [tuple(a["args"]) for a in opts["actions"]]
        self.assertIn(("--desqueeze-af-only",), action_args)
        self.assertIn(("--desqueeze-af-only", "--putback"), action_args)
        self.assertIn(("--anamorphic-17-18x-only",), action_args)
        self.assertIn(("--anamorphic-17-18x-only", "--putback"), action_args)
        box_args = [tuple(b["args"]) for b in opts["boxes"]]
        self.assertIn(("--desqueeze-af",), box_args)
        self.assertIn(("--anamorphic-17-18x",), box_args)
        self.assertIn("--desqueeze-af", opts["extra"])
        self.assertIn("--anamorphic-17-18x", opts["extra"])

        for p in (
            ROOT / "macos/desqueeze_af_apply.command",
            ROOT / "macos/desqueeze_af_putback.command",
            ROOT / "macos/anamorphic_17_18x_apply.command",
            ROOT / "macos/anamorphic_17_18x_putback.command",
            ROOT / "linux/desqueeze_af_apply.sh",
            ROOT / "linux/desqueeze_af_putback.sh",
            ROOT / "linux/anamorphic_17_18x_apply.sh",
            ROOT / "linux/anamorphic_17_18x_putback.sh",
            ROOT / "windows/desqueeze_af_apply.cmd",
            ROOT / "windows/desqueeze_af_putback.cmd",
            ROOT / "windows/anamorphic_17_18x_apply.cmd",
            ROOT / "windows/anamorphic_17_18x_putback.cmd",
            CONTRIB / "README.md",
            CONTRIB / "gen_c2_desqueeze_osd.py",
        ):
            self.assertTrue(p.is_file(), f"missing {p}")

    def test_apply_selftest_and_order(self):
        run = lambda *args: subprocess.run(
            [sys.executable, "-I", "-B", str(CT6 / "open_gate_apply_c2.py"), *args],
            capture_output=True,
            text=True,
            check=True,
        )
        r = run("--desqueeze-af-only", "--selftest")
        self.assertIn("step 1: level 16, desqueeze_af_c2_v1", r.stdout)
        self.assertIn("The 1 steps in ONE session on the simulated camera: every check passed", r.stdout)

        r = run("--desqueeze-af-only", "--putback", "--selftest")
        self.assertIn("step 1: level 17, desqueeze_af_c2_v1", r.stdout)
        self.assertIn("All 1 steps passed their selftest", r.stdout)

        r = run("--anamorphic-17-18x-only", "--selftest")
        self.assertIn("step 1: level 16, anamorphic_17_18x_c2_v1", r.stdout)

        r = run("--anamorphic-17-18x-only", "--putback", "--selftest")
        self.assertIn("step 1: level 17, anamorphic_17_18x_c2_v1", r.stdout)

        r = run("--ntsc", "--desqueeze-af", "--anamorphic-17-18x", "--selftest")
        self.assertIn("step 6: level 16, desqueeze_af_c2_v1", r.stdout)
        self.assertIn("step 7: level 16, anamorphic_17_18x_c2_v1", r.stdout)
        self.assertIn("The 7 steps in ONE session on the simulated camera: every check passed", r.stdout)

        r = run("--ntsc", "--desqueeze-af", "--anamorphic-17-18x", "--putback", "--selftest")
        self.assertIn("step 1: level 17, anamorphic_17_18x_c2_v1", r.stdout)
        self.assertIn("step 2: level 17, desqueeze_af_c2_v1", r.stdout)


class DesqueezeOsdA7CIIElfTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cpapp = find_cpapp()
        cls.elves = {
            (lvl, d): parse_elf64(P.library_file(lvl, d))
            for d in ("desqueeze_af_c2_v1", "anamorphic_17_18x_c2_v1")
            for lvl in (16, 17)
        }

    def test_desqueeze_af_and_anamorphic_elf_lifecycle_guards_and_rollback(self):
        stock = make_ram_from_designs(self.cpapp)

        for design, expected_hooks in (
            ("desqueeze_af_c2_v1", [0x12853C & ~63, 0x12997C & ~63]),
            ("anamorphic_17_18x_c2_v1", [0x6C9BF4 & ~63, 0x6CE358 & ~63, 0x1F951C & ~63]),
        ):
            d = json.loads((DESIGNS / f"{design}.json").read_text(encoding="utf8"))
            n_sites = len(d["sites"])
            ram = bytearray(stock)

            rep, st = run_elf_on_ram(self.elves[(16, design)], ram)
            self.assertTrue(rep.startswith("readcheck 1 level 16\n"), rep)
            self.assertIn("DONE: every site holds the target bytes (apply)", rep)
            self.assertEqual(len(st["dma_writes"]), n_sites)
            self.assertEqual(st["dma_writes"][-len(expected_hooks) :], expected_hooks)

            after_apply = bytes(ram)
            rep, st = run_elf_on_ram(self.elves[(16, design)], ram)
            self.assertIn("NOTHING TO DO:", rep)
            self.assertEqual(st["dma_writes"], [])
            self.assertEqual(bytes(ram), after_apply)

            rep, st = run_elf_on_ram(self.elves[(17, design)], ram)
            self.assertTrue(rep.startswith("readcheck 1 level 17\n"), rep)
            self.assertIn("DONE: every site holds the target bytes (put back)", rep)
            self.assertEqual(len(st["dma_writes"]), n_sites)
            self.assertEqual(st["dma_writes"][: len(expected_hooks)], list(reversed(expected_hooks)))
            self.assertEqual(ram, stock)

            for g in d["guards"]:
                bad = bytearray(stock)
                ga = int(g["ram_address"], 16)
                bad[ga - CP_RAM_BASE] ^= 0xFF
                before = bytes(bad)
                rep, st = run_elf_on_ram(self.elves[(16, design)], bad)
                self.assertIn("nothing is written", rep)
                self.assertEqual(st["dma_writes"], [])
                self.assertEqual(bytes(bad), before)

            bad_site = bytearray(stock)
            sa = int(d["sites"][-1]["ram_address"], 16)
            bad_site[sa - CP_RAM_BASE] ^= 0x55
            before_site = bytes(bad_site)
            rep, st = run_elf_on_ram(self.elves[(16, design)], bad_site)
            self.assertIn("nothing is written", rep)
            self.assertEqual(st["dma_writes"], [])
            self.assertEqual(bytes(bad_site), before_site)

            for wnum in (1, n_sites // 2, n_sites):
                r_app = bytearray(stock)
                rep, _ = run_elf_on_ram(self.elves[(16, design)], r_app, fail_on_write_num=wnum)
                self.assertIn("NOT DONE: a step failed", rep)
                self.assertEqual(r_app, stock)

                r_pb = bytearray(after_apply)
                rep, _ = run_elf_on_ram(self.elves[(17, design)], r_pb, fail_on_write_num=wnum)
                self.assertIn("NOT DONE: a step failed", rep)
                self.assertEqual(bytes(r_pb), after_apply)


class DesqueezeOsdA7CIIThumb2Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cpapp = find_cpapp()

    def test_cpapp_desqueeze_af_and_tracking_hooks(self):
        if self.cpapp is None:
            self.skipTest("Set A7CII_CPAPP_B=/path/to/cpapp-b.bin to run full ARM32 Thumb-2/VFP emulation")

        stock_ram = make_ram_from_designs(self.cpapp)
        patched_ram = bytearray(stock_ram)
        apply_design_to_ram(patched_ram, "desqueeze_af_c2_v1")

        def run_af_window(ram, panel_idx, aspect_idx, rect, panel_wh=(640, 480)):
            x, y, w, h = rect
            pw, ph = panel_wh
            mu, _, _, STOP = make_thumb_uc(ram)
            mu.reg_write(UC_ARM_REG_R0, panel_idx)
            mu.reg_write(UC_ARM_REG_R1, (aspect_idx - 1) & 0xFFFFFFFF)
            mu.reg_write(UC_ARM_REG_D0, f64_bits(640.0))
            mu.reg_write(UC_ARM_REG_D5, f64_bits(0.0))
            mu.reg_write(UC_ARM_REG_D8, f64_bits(float(ph)))
            mu.reg_write(UC_ARM_REG_D9, f64_bits(float(h)))
            mu.reg_write(UC_ARM_REG_D10, f64_bits(float(y)))
            mu.reg_write(UC_ARM_REG_D1, f64_bits(float(w) / pw))
            mu.reg_write(UC_ARM_REG_D2, f64_bits(float(x) * 640.0 / pw))
            mu.reg_write(UC_ARM_REG_LR, STOP | 1)
            mu.emu_start(0x12853C | 1, 0x128616, count=5000)
            self.assertEqual(mu.reg_read(UC_ARM_REG_PC), 0x128616)
            return mu.reg_read(UC_ARM_REG_R0)

        def run_trk_frame(ram, panel_idx, aspect_idx, rect, panel_wh=(640, 480)):
            x, y, w, h = rect
            pw, ph = panel_wh
            mu, _, _, STOP = make_thumb_uc(ram)
            mu.reg_write(UC_ARM_REG_R0, aspect_idx)
            mu.reg_write(UC_ARM_REG_R5, panel_idx)
            mu.reg_write(UC_ARM_REG_D14, f64_bits(640.0))
            mu.reg_write(UC_ARM_REG_D15, f64_bits(0.0))
            mu.reg_write(UC_ARM_REG_D8, f64_bits(float(ph)))
            mu.reg_write(UC_ARM_REG_D9, f64_bits(float(y)))
            mu.reg_write(UC_ARM_REG_D10, f64_bits(float(h)))
            mu.reg_write(UC_ARM_REG_D13, f64_bits(float(w) / pw))
            mu.reg_write(UC_ARM_REG_D11, f64_bits(float(x) * 640.0 / pw))
            mu.reg_write(UC_ARM_REG_LR, STOP | 1)
            mu.emu_start(0x12997C | 1, 0x129A52, count=5000)
            self.assertEqual(mu.reg_read(UC_ARM_REG_PC), 0x129A52)
            return mu.reg_read(UC_ARM_REG_R0)

        # Stock rejects HDMI r0==2 3:2 pillarbox (150, 0, 1620, 1080) on 1920x1080; patched accepts it!
        self.assertEqual(run_af_window(stock_ram, 2, 4, (150, 0, 1620, 1080), (1920, 1080)), 0)
        self.assertEqual(run_trk_frame(stock_ram, 2, 4, (150, 0, 1620, 1080), (1920, 1080)), 0)

        for runner in (run_af_window, run_trk_frame):
            # Panel 1 (Rear 3:2 LCD): 16:9 letterbox, 3:2 open gate, de-squeezed heights, rescaled 720x480, Cinema OSD 2b, 1:1
            self.assertEqual(runner(patched_ram, 1, 4, (0, 38, 640, 404)), 1)
            self.assertEqual(runner(patched_ram, 1, 4, (0, 0, 640, 480)), 1)
            self.assertEqual(runner(patched_ram, 1, 4, (0, 120, 640, 240)), 1)
            self.assertEqual(runner(patched_ram, 1, 4, (0, 136, 640, 208)), 1)
            self.assertEqual(runner(patched_ram, 1, 4, (0, 140, 640, 200)), 1)
            self.assertEqual(runner(patched_ram, 1, 4, (0, 136, 720, 208), (720, 480)), 1)
            self.assertEqual(runner(patched_ram, 1, 4, (90, 140, 460, 200)), 1)
            self.assertEqual(runner(patched_ram, 1, 1, (107, 0, 426, 480)), 1)
            # Panel 0 (EVF): 3:2 (0, 0, 640, 428) and 16:9 (0, 60, 640, 360)
            self.assertEqual(runner(patched_ram, 0, 3, (0, 0, 640, 428)), 1)
            self.assertEqual(runner(patched_ram, 0, 4, (0, 60, 640, 360)), 1)
            # Panel 2 (HDMI r0 == 2): full 1080p, 3:2 pillarbox, 2.0x desqueeze
            self.assertEqual(runner(patched_ram, 2, 4, (0, 0, 1920, 1080), (1920, 1080)), 1)
            self.assertEqual(runner(patched_ram, 2, 4, (150, 0, 1620, 1080), (1920, 1080)), 1)
            self.assertEqual(runner(patched_ram, 2, 4, (150, 270, 1620, 540), (1920, 1080)), 1)
            # Negative rejections
            self.assertEqual(runner(patched_ram, 1, 4, (0, 0, 160, 120)), 0)
            self.assertEqual(runner(patched_ram, 2, 4, (0, 0, 160, 120)), 0)
            self.assertEqual(runner(patched_ram, 2, 4, (600, 0, 100, 480)), 0)
            self.assertEqual(runner(patched_ram, 2, 4, (0, 0, 0, 0)), 0)

    def test_cpapp_anamorphic_17_18x_setdsq_lcd_and_hdmi(self):
        if self.cpapp is None:
            self.skipTest("Set A7CII_CPAPP_B=/path/to/cpapp-b.bin to run full ARM32 Thumb-2/VFP emulation")

        stock_ram = make_ram_from_designs(self.cpapp)
        patched_ram = bytearray(stock_ram)
        apply_design_to_ram(patched_ram, "anamorphic_17_18x_c2_v1")

        # 1. VdfInputCmdSetDeSqueeze (0x6c9bf2): stock allows 0..2, patched allows 0..4 and rejects >=5
        def check_set_dsq(ram, code):
            mu, _, _, _ = make_thumb_uc(ram)
            mu.reg_write(UC_ARM_REG_R1, code)
            mu.reg_write(UC_ARM_REG_R0, 0x20001000)
            mu.mem_write(0x20001000, bytes([code, 0, 0, 0]))
            landed = []
            mu.hook_add(
                UC_HOOK_CODE,
                lambda u, a, s, _: (landed.append(a), u.emu_stop()) if a in (0x6C9C00, 0x6C9C1C) else None,
                begin=0x6C9C00,
                end=0x6C9C20,
            )
            mu.emu_start(0x6C9BF2 | 1, 0x6C9C20, count=50)
            return landed[0] == 0x6C9C1C

        for c, want in ((0, True), (1, True), (2, True), (3, False), (4, False)):
            self.assertEqual(check_set_dsq(stock_ram, c), want, f"stock code={c}")
        for c, want in ((0, True), (1, True), (2, True), (3, True), (4, True), (5, False)):
            self.assertEqual(check_set_dsq(patched_ram, c), want, f"patched code={c}")

        def setup_panel_obj(mu, base, dsq_code, aspect_468=2, v6b0=0, v4a8=7):
            obj = base
            vt = base + 0x200
            mu.mem_write(obj, struct.pack("<I", vt))
            dsq_ptr = base + 0x1800
            mu.mem_write(dsq_ptr, struct.pack("<BB", dsq_code, 1))
            for idx, (off, ret_val) in enumerate(((0x778, dsq_ptr), (0x468, aspect_468), (0x6B0, v6b0), (0x4A8, v4a8))):
                sa = base + 0x1000 + idx * 0x20
                mu.mem_write(sa, struct.pack("<HH", 0x4770, 0xBF00))
                mu.hook_add(
                    UC_HOOK_CODE,
                    lambda u, a, s, _ud, rv=ret_val: (u.reg_write(UC_ARM_REG_R0, rv), u.reg_write(UC_ARM_REG_R1, 0)),
                    begin=sa,
                    end=sa + 1,
                )
                mu.mem_write(vt + off, struct.pack("<I", sa | 1))
            return obj

        def call_lcd(ram, dsq_code, aspect, drv, lcdfill_applied, w, h):
            r = bytearray(ram)
            r[DRIVE_MODE_ADDR - CP_RAM_BASE : DRIVE_MODE_ADDR - CP_RAM_BASE + 2] = struct.pack("<H", drv)
            if lcdfill_applied:
                r[0x1F8F4C - CP_RAM_BASE : 0x1F8F50 - CP_RAM_BASE] = b"\x00\x00\x00\x00"
            mu, STACK, _, STOP = make_thumb_uc(r)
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

        # 2. LCD desqueeze_ratio (0x6ce33e): 1.7x (3) & 1.8x (4), stock 1.3x (1) & 2.0x (2) untouched
        for code, asp, drv, lfill, w, h, want_h in (
            (3, 2, 0x0800, False, 720, 480, 240),   # 1.7x 16:9 stock: 720*45/136
            (3, 2, 0x08C0, False, 720, 480, 284),   # 1.7x 3:2 NTSC open gate: 720*20/51
            (3, 2, 0x0880, False, 720, 480, 284),   # 1.7x 3:2 PAL open gate
            (3, 2, 0x0800, True,  800, 600, 312),   # 1.7x 3:2 via lcdfill_c2_v2: 800*20/51
            (4, 2, 0x0800, False, 720, 480, 224),   # 1.8x 16:9 stock: 720*5/16
            (4, 2, 0x28C0, False, 720, 480, 268),   # 1.8x 3:2 active NTSC: 720*10/27
            (4, 2, 0x2880, False, 800, 600, 296),   # 1.8x 3:2 active PAL: 800*10/27
            (3, 5, 0x08C0, False, 720, 480, 224),   # 1.7x 17:9: 720*90/289
            (4, 5, 0x08C0, False, 720, 480, 212),   # 1.8x 17:9: 720*5/17
            (1, 2, 0x08C0, False, 720, 480, 312),   # stock 1.3x: 720*45/104
            (2, 2, 0x08C0, False, 720, 480, 272),   # stock 2.0x: 720*3/8
        ):
            self.assertEqual(call_lcd(patched_ram, code, asp, drv, lfill, w, h)[3], want_h, f"LCD c={code} a={asp} d={drv:#x}")
        self.assertEqual(call_lcd(stock_ram, 3, 2, 0x08C0, False, 720, 480)[3], 480)
        self.assertEqual(call_lcd(stock_ram, 4, 2, 0x08C0, False, 720, 480)[3], 480)

        def call_hdmi(ram, dsq_code, asp468, v4a8, drv, w, h, hdmi32_applied=False):
            r = bytearray(ram)
            r[DRIVE_MODE_ADDR - CP_RAM_BASE : DRIVE_MODE_ADDR - CP_RAM_BASE + 2] = struct.pack("<H", drv)
            if hdmi32_applied:
                r[0x1F9536 - CP_RAM_BASE : 0x1F9538 - CP_RAM_BASE] = bytes.fromhex("0124")
            mu, STACK, _, STOP = make_thumb_uc(r)
            obj = setup_panel_obj(mu, STACK + 0x3000, dsq_code, aspect_468=asp468, v4a8=v4a8)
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

        # 3. HDMI hdmi_desqueeze_ratio (0x1f9514): 1.7x (3) & 1.8x (4), stock 1.3x (1) & 2.0x (2) untouched
        for code, asp468, v4a8, drv, h32, w, h, want_h in (
            (3, 2, 7, 0x0800, False, 1920, 1080, 636),   # 1.7x 16:9 stock
            (3, 2, 7, 0x08C0, False, 1920, 1080, 752),   # 1.7x 3:2 NTSC open gate
            (3, 2, 7, 0x0880, False, 3840, 2160, 1504),  # 1.7x 3:2 PAL 4K open gate
            (3, 2, 1, 0x0800, True,  1920, 1080, 752),   # 1.7x 3:2 via hdmi32_c2_v1
            (4, 2, 7, 0x0800, False, 1920, 1080, 600),   # 1.8x 16:9 stock
            (4, 2, 7, 0x28C0, False, 1920, 1080, 712),   # 1.8x 3:2 active NTSC
            (4, 2, 7, 0x2880, False, 3840, 2160, 1424),  # 1.8x 3:2 active PAL 4K
            (3, 5, 7, 0x08C0, False, 1920, 1080, 596),   # 1.7x 17:9
            (4, 5, 6, 0x08C0, False, 1920, 1080, 564),   # 1.8x 17:9 (v4a8=6)
            (1, 2, 7, 0x08C0, False, 1920, 1080, 832),   # stock 1.3x
            (2, 2, 7, 0x08C0, False, 1920, 1080, 720),   # stock 2.0x
        ):
            self.assertEqual(call_hdmi(patched_ram, code, asp468, v4a8, drv, w, h, h32)[3], want_h, f"HDMI c={code} a={asp468} d={drv:#x}")
        self.assertEqual(call_hdmi(stock_ram, 3, 2, 7, 0x08C0, 1920, 1080)[3], 1080)
        self.assertEqual(call_hdmi(stock_ram, 4, 2, 7, 0x08C0, 1920, 1080)[3], 1080)


if __name__ == "__main__":
    unittest.main()
