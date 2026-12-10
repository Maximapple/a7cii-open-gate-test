"""Offline AArch64 Unicorn emulation and consistency tests for nrmenu_c2_v1."""
from __future__ import annotations

import hashlib
import io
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
HC2 = CT6 / "helper_c2"
DES = ROOT / "windows/tools/modding/designs"
DESIGN = DES / "nrmenu_c2_v1.json"
HEADER = CT6 / "helper/expected_pb_nrmenu_c2_v1.h"

sys.path.insert(0, str(CT6))
import c2_level_run  # noqa: E402

try:
    from elftools.elf.elffile import ELFFile
    from unicorn import Uc, UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_INTR, UC_MODE_ARM
    from unicorn.arm64_const import *  # noqa: F403

    HAS_EMU = True
except ImportError:
    HAS_EMU = False

RW_DELTA = 0x10000
LINE_NRV = 0x01A53440
LINE_NRS = 0x02041D80
MAX_LIB_BYTES = 65520
EXPECTED_APPFW_SHA256 = "2ea02f7ecbc5bb917316fe8ef4ce5ffd87eb66efaae78ba2ce11420552df539b"
EXPECTED_LIBOBJ_SHA256 = "c0897d72a40bf0a161fa7f89e9a34eef4d19e0506c7817a5c11a6f53897cdbbc"
EXPECTED_CPAPP_SHA256 = "f5a477588698ef965748903b8959a39ce4f59ffd4aee4d4234ef1670f56a1428"


def _align_up(val: int, align: int = 0x1000) -> int:
    return (val + align - 1) & ~(align - 1)


def _find_fw_file(*rel_candidates: str, env_override: str | None = None) -> Path | None:
    if env_override and os.environ.get(env_override):
        p = Path(os.environ[env_override])
        if p.is_file():
            return p
    if os.environ.get("A7CII_FW_DEV"):
        dev = Path(os.environ["A7CII_FW_DEV"])
        for rel in rel_candidates:
            cand = dev / rel
            if cand.is_file():
                return cand
    return None


def _parse_pb_block_from_header() -> bytes:
    txt = HEADER.read_text(encoding="utf-8")
    m = re.search(r"pb_block\[PB_BLOCK_BYTES\]\s*=\s*\{(.*?)\};", txt, re.S)
    assert m, "pb_block not found in header"
    return bytes(int(x, 16) for x in re.findall(r"0x[0-9a-fA-F]+", m.group(1)))


def _build_sparse_appfw(design: dict) -> tuple[bytearray, bytearray, dict[int, int]]:
    seg0_size = 0x3E50000
    seg1_base, seg1_size = 0x59F0000, 0x60000
    seg0 = bytearray(seg0_size)
    seg1 = bytearray(seg1_size)

    def wr(va: int, data: bytes) -> None:
        if va < seg0_size:
            seg0[va:va + len(data)] = data
        else:
            off = va - seg1_base
            assert 0 <= off and off + len(data) <= seg1_size, hex(va)
            seg1[off:off + len(data)] = data

    for g in design["s0_guards"]:
        wr(int(g["va"], 16), bytes.fromhex(g["bytes"]))
    for p in design["s0_patches"]:
        wr(int(p["va"], 16), bytes.fromhex(p["old"]))
    for g in design["ds_guards"]:
        wr(int(g["va"], 16), bytes.fromhex(g["bytes"]))
    for p in design["ds_patches"]:
        wr(int(p["va"], 16), bytes.fromhex(p["old"]))
    for lb in design["label_slots"]:
        wr(int(lb["va"], 16), bytes.fromhex(lb["old"]))
    ptr_targets = {int(ptr["va"], 16): int(ptr["old_target"], 16) for ptr in design["pointers"]}
    app_base = 0x10000000
    for va, tgt in ptr_targets.items():
        val = (app_base + tgt) if tgt < 0x10000000 else tgt
        struct.pack_into("<Q", seg1, va - seg1_base, val)
    return seg0, seg1, ptr_targets


def _run_pb_elf(
    lib_path: Path,
    seg0: bytearray,
    seg1: bytearray,
    ptr_targets: dict[int, int],
    tree_vals: dict[tuple[int, int], int],
    *,
    include_maps: bool = True,
    fail_pwrite_nth: int | None = None,
    extra_maps: dict[int, bytes] | None = None,
) -> tuple[str, int, dict[int, bytes]]:
    raw = lib_path.read_bytes()
    ef = ELFFile(io.BytesIO(raw))

    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.reg_write(UC_ARM64_REG_CPACR_EL1, 3 << 20)

    lib_base = 0x40000000
    app_base = 0x10000000
    seg1_base = 0x59F0000
    seg1_va = app_base + seg1_base
    seg1_size = len(seg1)

    max_v = max(s["p_vaddr"] + s["p_memsz"] for s in ef.iter_segments() if s["p_type"] == "PT_LOAD")
    uc.mem_map(lib_base, _align_up(max_v + 0x10000))
    for s in ef.iter_segments():
        if s["p_type"] == "PT_LOAD":
            uc.mem_write(lib_base + s["p_vaddr"], s.data())

    rela = ef.get_section_by_name(".rela.dyn")
    if rela is not None:
        for rel in rela.iter_relocations():
            if rel["r_info_type"] == 1027:
                uc.mem_write(lib_base + rel["r_offset"], struct.pack("<Q", lib_base + rel["r_addend"]))

    uc.mem_map(app_base, _align_up(len(seg0)))
    uc.mem_write(app_base, bytes(seg0))
    uc.mem_map(seg1_va, _align_up(seg1_size))
    uc.mem_write(seg1_va, bytes(seg1))
    for va, tgt in ptr_targets.items():
        val = (app_base + tgt) if tgt < 0x10000000 else tgt
        uc.mem_write(app_base + va, struct.pack("<Q", val))

    # Map RB-tree containers: 0x7602f40 (ckey_grp) & 0x7603030 (event)
    uc.mem_map(app_base + 0x7602000, 0x2000)
    tree_base = 0x60000000
    uc.mem_map(tree_base, 0x2000)
    n1 = tree_base + 0x100
    n2 = tree_base + 0x200
    n3 = tree_base + 0x300
    uc.mem_write(app_base + 0x7603030 + 0x10, struct.pack("<Q", n1))
    uc.mem_write(n1 + 0x10, struct.pack("<QQII", 0, n2, 0x216007a, tree_vals[(0x7603030, 0x216007a)]))
    uc.mem_write(n2 + 0x10, struct.pack("<QQII", 0, 0, 0x216007b, tree_vals[(0x7603030, 0x216007b)]))
    uc.mem_write(app_base + 0x7602F40 + 0x10, struct.pack("<Q", n3))
    uc.mem_write(n3 + 0x10, struct.pack("<QQII", 0, 0, 0x423, tree_vals[(0x7602F40, 0x423)]))

    mapped_extra: dict[int, int] = {}
    if extra_maps:
        for addr, blob in extra_maps.items():
            uc.mem_map(addr, _align_up(len(blob)))
            uc.mem_write(addr, blob)
            mapped_extra[addr] = len(blob)
    mmap_next = [max([0x70000000] + [a + _align_up(sz) + 0x1000 for a, sz in mapped_extra.items()])]

    if include_maps:
        maps_text = (
            f"{app_base:x}-{app_base + len(seg0):x} r-xp 00000000 00:00 0 /usr/lib/appFw.so\n"
            f"{seg1_va:x}-{seg1_va + seg1_size:x} rw-p {seg1_base - RW_DELTA:08x} 00:00 0 /usr/lib/appFw.so\n"
        ).encode("ascii")
    else:
        maps_text = b"7f000000-7f010000 r-xp 00000000 00:00 0 /usr/lib/libsencore.so\n"

    fds: dict[int, dict] = {}
    next_fd = [10]
    pwrite_count = [0]
    out_chunks: list[bytes] = []
    halt_addr = 0x50000000
    uc.mem_map(halt_addr, 0x1000)
    stack_base = 0x51000000
    uc.mem_map(stack_base, 0x20000)
    uc.reg_write(UC_ARM64_REG_SP, stack_base + 0x1F000)

    def _hook_intr(uc_, intno, _):
        if intno != 2:
            return
        nr = uc_.reg_read(UC_ARM64_REG_X8)
        x0 = uc_.reg_read(UC_ARM64_REG_X0)
        x1 = uc_.reg_read(UC_ARM64_REG_X1)
        x2 = uc_.reg_read(UC_ARM64_REG_X2)
        x3 = uc_.reg_read(UC_ARM64_REG_X3)

        if nr == 56:
            raw_p = bytearray()
            while True:
                b = bytes(uc_.mem_read(x1 + len(raw_p), 1))
                if b == b"\x00" or len(raw_p) > 256:
                    break
                raw_p.extend(b)
            path = raw_p.decode("latin1")
            if path in ("/proc/self/maps", "/proc/self/mem") or path.endswith("readcheck_result.txt"):
                fd = next_fd[0]
                next_fd[0] += 1
                fds[fd] = {"path": path, "pos": 0}
                uc_.reg_write(UC_ARM64_REG_X0, fd)
            else:
                uc_.reg_write(UC_ARM64_REG_X0, (-2) & 0xFFFFFFFFFFFFFFFF)
        elif nr == 57:
            fds.pop(x0, None)
            uc_.reg_write(UC_ARM64_REG_X0, 0)
        elif nr == 63:
            info = fds.get(x0)
            if info and info["path"] == "/proc/self/maps":
                pos = info["pos"]
                chunk = maps_text[pos:pos + x2]
                uc_.mem_write(x1, chunk)
                info["pos"] += len(chunk)
                uc_.reg_write(UC_ARM64_REG_X0, len(chunk))
            else:
                uc_.reg_write(UC_ARM64_REG_X0, 0)
        elif nr == 64:
            info = fds.get(x0)
            if info and info["path"].endswith("readcheck_result.txt"):
                out_chunks.append(bytes(uc_.mem_read(x1, x2)))
            uc_.reg_write(UC_ARM64_REG_X0, x2)
        elif nr == 67:  # pread64
            info = fds.get(x0)
            if info and info["path"] == "/proc/self/mem":
                try:
                    uc_.mem_write(x1, bytes(uc_.mem_read(x3, x2)))
                    uc_.reg_write(UC_ARM64_REG_X0, x2)
                except Exception:
                    uc_.reg_write(UC_ARM64_REG_X0, (-14) & 0xFFFFFFFFFFFFFFFF)
            else:
                uc_.reg_write(UC_ARM64_REG_X0, (-9) & 0xFFFFFFFFFFFFFFFF)
        elif nr == 68:  # pwrite64
            pwrite_count[0] += 1
            if fail_pwrite_nth is not None and pwrite_count[0] == fail_pwrite_nth:
                uc_.reg_write(UC_ARM64_REG_X0, (-5) & 0xFFFFFFFFFFFFFFFF)
                return
            info = fds.get(x0)
            if info and info["path"] == "/proc/self/mem":
                uc_.mem_write(x3, bytes(uc_.mem_read(x1, x2)))
                uc_.reg_write(UC_ARM64_REG_X0, x2)
            else:
                uc_.reg_write(UC_ARM64_REG_X0, (-9) & 0xFFFFFFFFFFFFFFFF)
        elif nr == 222:  # mmap
            sz = _align_up(x1)
            addr = mmap_next[0]
            mmap_next[0] += sz + 0x1000
            uc_.mem_map(addr, sz)
            mapped_extra[addr] = sz
            uc_.reg_write(UC_ARM64_REG_X0, addr)
        elif nr in (61, 78, 160, 172, 173, 174, 175, 176, 177, 215):
            uc_.reg_write(UC_ARM64_REG_X0, 0 if nr != 172 else 100)
        else:
            raise AssertionError(f"unexpected syscall {nr}")

    uc.hook_add(UC_HOOK_INTR, _hook_intr)
    init_sec = ef.get_section_by_name(".init_array")
    for idx in range(init_sec.header["sh_size"] // 8):
        fn = struct.unpack_from("<Q", uc.mem_read(lib_base + init_sec.header["sh_addr"] + idx * 8, 8))[0]
        uc.reg_write(UC_ARM64_REG_LR, halt_addr)
        uc.emu_start(fn, halt_addr, count=20_000_000)

    seg0[:] = bytes(uc.mem_read(app_base, len(seg0)))
    seg1[:] = bytes(uc.mem_read(seg1_va, len(seg1)))
    for va in ptr_targets:
        ptr_targets[va] = struct.unpack("<Q", uc.mem_read(app_base + va, 8))[0]
    tree_vals[(0x7603030, 0x216007a)] = struct.unpack("<I", uc.mem_read(n1 + 0x24, 4))[0]
    tree_vals[(0x7603030, 0x216007b)] = struct.unpack("<I", uc.mem_read(n2 + 0x24, 4))[0]
    tree_vals[(0x7602F40, 0x423)] = struct.unpack("<I", uc.mem_read(n3 + 0x24, 4))[0]
    after_extra = {a: bytes(uc.mem_read(a, sz)) for a, sz in mapped_extra.items()}
    return b"".join(out_chunks).decode("utf-8", "replace"), pwrite_count[0], after_extra


def _run_pb_block(
    block_blob: bytes,
    *,
    sysmode_val: int = 3,
    init_active: int = 0,
    init_label: int = 0,
    nrv_line_init: bytes | None = None,
    nrs_line_init: bytes | None = None,
    mktext_fail: bool = False,
):
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.reg_write(UC_ARM64_REG_CPACR_EL1, 3 << 20)
    APP = 0x10000000
    BLK = 0x40000000
    DATA = 0x40100000
    OBJ = 0x40200000
    BUF = 0x40700000
    STK = 0x50000000
    HALT = 0x60000000
    PHYS = 0x410000000
    for b, sz in ((APP, 0x5B00000), (BLK, 0x4000), (DATA, 0x2000), (OBJ, 0x400000), (BUF, 0x2000), (STK, 0x20000), (HALT, 0x1000)):
        uc.mem_map(b, sz)

    blk = bytearray(block_blob)
    struct.pack_into("<QQ", blk, 8, APP, DATA)
    uc.mem_write(BLK, bytes(blk))
    struct.pack_into("<I", blk, 0, 0)
    data_init = bytearray(0x200)
    struct.pack_into("<II", data_init, 16, init_label, init_active)  # label at +0x10? Wait: check offsets!
    # struct data: staged(+0), gets(+4), commits(+8), last(+12), label(+16), label_id(+20), active(+24), reserved1(+28)
    data_init = bytearray(0x200)
    struct.pack_into("<II", data_init, 16, init_label, 0)
    struct.pack_into("<I", data_init, 24, init_active)
    uc.mem_write(DATA, bytes(data_init))

    # G_INST & G_MKTEXT at libObj + LIBOBJ_INST / LIBOBJ_MKTEXT
    g_inst = bytes(struct.pack("<7I", 0x90000bc0, 0xf944dc00, 0xf100001f, 0x90000bc0, 0x91270000, 0x9a9f1000, 0xd65f03c0))
    g_mktext = bytes(struct.pack("<8I", 0xa9bb7bfd, 0x910003fd, 0xa90153f3, 0xaa0003f4, 0xaa0103e0, 0xa9025bf5, 0xaa0103f5, 0xaa0203f6))
    uc.mem_write(OBJ + 0x174F78, g_inst)
    uc.mem_write(OBJ + 0x12459C, g_mktext)
    uc.mem_write(OBJ + 0x2EC9B8, struct.pack("<Q", OBJ + 0x350000))
    uc.mem_write(OBJ + 0x350000 + 0x20, struct.pack("<Q", OBJ + 0x360000))

    # Original label slot IDs in appFw data
    for k, old_id in enumerate((0x021C63D0, 0x021C63D2, 0x021C63D4, 0x021C63D6, 0x021C63D8)):
        uc.mem_write(APP + 0x59F1AC8 + k * 0xB8, struct.pack("<I", old_id))

    # sysmode variable + stub at APPFW_SYSTEM_MODE (0x285f040)
    mode_var = APP + 0x3000000
    uc.mem_write(mode_var, struct.pack("<I", sysmode_val))
    uc.mem_write(APP + 0x285F040, struct.pack("<I", 0xD65F03C0))

    # dlsym at APPFW_DLSYM (0x165e810) and stubs
    STUB_ALLOC = BLK + 0x3000
    STUB_FREE = BLK + 0x3010
    STUB_XFER = BLK + 0x3020
    for s in (APP + 0x165E810, STUB_ALLOC, STUB_FREE, STUB_XFER):
        uc.mem_write(s, struct.pack("<I", 0xD65F03C0))

    cp_lines = {
        LINE_NRV: bytearray(nrv_line_init if nrv_line_init is not None else 64),
        LINE_NRS: bytearray(nrs_line_init if nrs_line_init is not None else 64),
    }
    stats = {"dlsym": [], "alloc": 0, "free": 0, "dma_r": 0, "dma_w": 0, "devmem_open": 0, "mktext": []}
    next_id = [0x01900001]

    def hook_code(u, addr, _sz, _):
        if addr == APP + 0x285F040:
            u.reg_write(UC_ARM64_REG_X0, mode_var)
        elif addr == APP + 0x165E810:
            p = b""
            ptr = u.reg_read(UC_ARM64_REG_X1)
            while True:
                b = bytes(u.mem_read(ptr + len(p), 1))
                if b == b"\0":
                    break
                p += b
            name = p.decode()
            stats["dlsym"].append(name)
            mapping = {
                "_ZN2ux6resmgr15ResourceManager15sys_getInstanceEv": OBJ + 0x174F78,
                "_Z9dmm_allocjPj": STUB_ALLOC,
                "_Z8dmm_freej": STUB_FREE,
                "sen_dma_transfer": STUB_XFER,
            }
            u.reg_write(UC_ARM64_REG_X0, mapping.get(name, 0))
        elif addr == STUB_ALLOC:
            stats["alloc"] += 1
            u.mem_write(u.reg_read(UC_ARM64_REG_X1), struct.pack("<I", 7))
            u.reg_write(UC_ARM64_REG_X0, PHYS)
        elif addr == STUB_FREE:
            stats["free"] += 1
            u.reg_write(UC_ARM64_REG_X0, 0)
        elif addr == STUB_XFER:
            d, src, dst, sz = (u.reg_read(UC_ARM64_REG_X0 + i) for i in range(4))
            assert sz == 64
            if d == 0:
                stats["dma_r"] += 1
                u.mem_write(BUF, bytes(cp_lines[src]))
            elif d == 1:
                stats["dma_w"] += 1
                cp_lines[dst][:] = bytes(uc.mem_read(BUF, 64))
            else:
                raise AssertionError(f"bad dir {d}")
            u.reg_write(UC_ARM64_REG_X0, 0)
        elif addr == OBJ + 0x12459C:
            sptr = u.reg_read(UC_ARM64_REG_X1)
            s = b""
            while True:
                b = bytes(u.mem_read(sptr + len(s), 1))
                if b == b"\0":
                    break
                s += b
            stats["mktext"].append(s.decode())
            if mktext_fail:
                u.reg_write(UC_ARM64_REG_X0, 0xFFFFFFFFFFFFFFFF)
            else:
                tid = next_id[0]
                next_id[0] += 1
                u.reg_write(UC_ARM64_REG_X0, tid)
            u.reg_write(UC_ARM64_REG_PC, u.reg_read(UC_ARM64_REG_LR))

    def hook_intr(u, intno, _):
        nr = u.reg_read(UC_ARM64_REG_X8)
        x0, x1, x2, x3, x4, x5 = (u.reg_read(UC_ARM64_REG_X0 + i) for i in range(6))
        if nr == 56:
            raw_p = b""
            while True:
                b = bytes(u.mem_read(x1 + len(raw_p), 1))
                if b == b"\0":
                    break
                raw_p += b
            path = raw_p.decode()
            if path == "/dev/mem":
                stats["devmem_open"] += 1
                u.reg_write(UC_ARM64_REG_X0, 3)
            elif path == "/proc/self/mem":
                u.reg_write(UC_ARM64_REG_X0, 4)
            else:
                u.reg_write(UC_ARM64_REG_X0, (-2) & 0xFFFFFFFFFFFFFFFF)
        elif nr == 57:
            u.reg_write(UC_ARM64_REG_X0, 0)
        elif nr == 68:
            u.mem_write(x3, bytes(uc.mem_read(x1, x2)))
            u.reg_write(UC_ARM64_REG_X0, x2)
        elif nr == 222:
            assert x5 == PHYS
            u.reg_write(UC_ARM64_REG_X0, BUF)
        elif nr == 215:
            u.reg_write(UC_ARM64_REG_X0, 0)
        else:
            raise AssertionError(f"unexpected svc {nr}")

    for a in (APP + 0x285F040, APP + 0x165E810, STUB_ALLOC, STUB_FREE, STUB_XFER, OBJ + 0x12459C):
        uc.hook_add(UC_HOOK_CODE, hook_code, begin=a, end=a)
    uc.hook_add(UC_HOOK_INTR, hook_intr)

    magic, ver, _, _, e_avail, e_get, e_set, e_commit, _, _, e_cond = struct.unpack_from("<IIQQIIIIIII", block_blob, 0)
    assert magic == 0x554E524E and ver == 1

    def call_off(off: int, *args: int) -> int:
        for i, a in enumerate(args):
            uc.reg_write(UC_ARM64_REG_X0 + i, a & 0xFFFFFFFFFFFFFFFF)
        uc.reg_write(UC_ARM64_REG_SP, STK + 0x1F000)
        uc.reg_write(UC_ARM64_REG_LR, HALT)
        uc.emu_start(BLK + off, HALT, count=2_000_000)
        return uc.reg_read(UC_ARM64_REG_X0) & 0xFFFFFFFF

    return uc, call_off, {"avail": e_avail, "get": e_get, "set": e_set, "commit": e_commit, "cond": e_cond}, stats, cp_lines, mode_var, DATA, APP


class TestNrMenuC2(unittest.TestCase):
    def test_pins_elf_size_and_build_id(self):
        design = json.loads(DESIGN.read_text(encoding="utf-8"))
        self.assertEqual(design["build"], c2_level_run.DESIGN_BUILD["nrmenu_c2_v1"])
        for level in (36, 37, 38):
            key = (level, "nrmenu_c2_v1")
            self.assertIn(key, c2_level_run.PINS)
            so = HC2 / f"libJit_c2_level{level}_nrmenu_c2_v1.so"
            self.assertTrue(so.is_file(), f"missing {so}")
            elf = so.read_bytes()
            self.assertLessEqual(len(elf), MAX_LIB_BYTES)
            self.assertEqual(hashlib.sha256(elf).hexdigest(), c2_level_run.PINS[key])
            for bad in (b"/setting/mode", b"Backup.bin", b"Backup_write", b"ld.so.preload", b"/dev/pcidma"):
                self.assertNotIn(bad, elf)

    def test_ckey_disjoint_and_zero_design_overlap(self):
        design = json.loads(DESIGN.read_text(encoding="utf-8"))
        self.assertFalse(design["persistent_writes"])
        my_spans: list[tuple[int, int]] = []
        for s in design["s0_patches"] + design["ds_patches"] + design["label_slots"]:
            va = int(s["va"], 16)
            my_spans.append((va, va + len(bytes.fromhex(s["old"]))))
        for p in design["pointers"]:
            va = int(p["va"], 16)
            my_spans.append((va, va + 8))

        # Verify Custom Key slot explicitly disjoint from dsqmenu_c2_v1 and big6_c2_v1
        dsq = json.loads((DES / "dsqmenu_c2_v1.json").read_text(encoding="utf-8"))
        big6 = json.loads((DES / "big6_c2_v1.json").read_text(encoding="utf-8"))
        nrm_s0_vas = {int(s["va"], 16) for s in design["s0_patches"]}
        self.assertIn(0x3E3FF88, nrm_s0_vas)
        self.assertIn(0x3E4000A, nrm_s0_vas)
        self.assertIn(0x3E3FA34, nrm_s0_vas)
        for dsq_p in dsq["patches"]:
            if "0x3ead" in dsq_p["va"]:
                self.assertNotIn(int(dsq_p["va"], 16), nrm_s0_vas)
        for b6_p in big6["patches"]:
            self.assertNotIn(int(b6_p["va"], 16), nrm_s0_vas)

        for other_path in sorted(DES.glob("*.json")):
            if other_path == DESIGN:
                continue
            other = json.loads(other_path.read_text(encoding="utf-8"))
            for item in (other.get("patches", []) or []) + (other.get("sites", []) or []) + (
                other.get("s0_patches", []) + other.get("ds_patches", []) + other.get("label_slots", [])
            ):
                if "va" in item:
                    ova = int(item["va"], 16)
                    olen = len(bytes.fromhex(item["old"])) if item.get("old") and re.fullmatch(r"[0-9a-fA-F]+", item["old"]) else 4
                    for a0, a1 in my_spans:
                        self.assertFalse(ova < a1 and a0 < ova + olen, f"overlap with {other_path.name} at {ova:#x}")
            for ptr in other.get("pointers", []) or []:
                ova = int(ptr["va"], 16)
                for a0, a1 in my_spans:
                    self.assertFalse(ova < a1 and a0 < ova + 8, f"pointer overlap with {other_path.name} at {ova:#x}")

    def test_desktop_launchers_and_selftest(self):
        opts = json.loads((ROOT / "desktop/kit_options.json").read_text(encoding="utf-8"))
        action_args = [tuple(a["args"]) for a in opts["actions"]]
        self.assertIn(("--nrmenu-check",), action_args)
        self.assertIn(("--nrmenu-only",), action_args)
        self.assertIn(("--nrmenu-putback",), action_args)
        self.assertIn(("--nrmenu",), [tuple(b["args"]) for b in opts["boxes"]])
        self.assertIn("--nrmenu", opts["extra"])
        for p in (
            ROOT / "windows/nrmenu_check.cmd",
            ROOT / "windows/nrmenu_apply.cmd",
            ROOT / "windows/nrmenu_putback.cmd",
            ROOT / "macos/nrmenu_check.command",
            ROOT / "macos/nrmenu_apply.command",
            ROOT / "macos/nrmenu_putback.command",
            ROOT / "linux/nrmenu_check.sh",
            ROOT / "linux/nrmenu_apply.sh",
            ROOT / "linux/nrmenu_putback.sh",
        ):
            self.assertTrue(p.is_file(), f"missing {p}")
        script = str(CT6 / "open_gate_apply_c2.py")
        for args, expect in (
            (["--nrmenu-check", "--selftest"], "level 36, nrmenu_c2_v1"),
            (["--nrmenu-only", "--selftest"], "level 37, nrmenu_c2_v1"),
            (["--nrmenu-putback", "--selftest"], "level 38, nrmenu_c2_v1"),
            (["--ntsc", "--nrmenu", "--selftest"], "step 6: level 37, nrmenu_c2_v1"),
            (["--ntsc", "--nrmenu", "--putback", "--selftest"], "step 1: level 38, nrmenu_c2_v1"),
        ):
            r = subprocess.run([sys.executable, "-I", "-B", script, *args], capture_output=True, text=True, check=True)
            self.assertIn(expect, r.stdout)

    @unittest.skipUnless(HAS_EMU, "unicorn not installed")
    def test_unicorn_level36_37_38_lifecycle(self):
        design = json.loads(DESIGN.read_text(encoding="utf-8"))
        seg0_0, seg1_0, ptr0 = _build_sparse_appfw(design)
        trees0 = {(0x7603030, 0x216007a): 1070, (0x7603030, 0x216007b): 1070, (0x7602F40, 0x423): 0x38}

        l36 = HC2 / "libJit_c2_level36_nrmenu_c2_v1.so"
        l37 = HC2 / "libJit_c2_level37_nrmenu_c2_v1.so"
        l38 = HC2 / "libJit_c2_level38_nrmenu_c2_v1.so"

        seg0, seg1, ptrs, trees = bytearray(seg0_0), bytearray(seg1_0), dict(ptr0), dict(trees0)
        out, pw, _ = _run_pb_elf(l36, seg0, seg1, ptrs, trees)
        self.assertIn("verdict: READY", out)
        self.assertEqual(pw, 0)

        out, pw, maps = _run_pb_elf(l37, seg0, seg1, ptrs, trees)
        self.assertIn("DONE: every site holds the target bytes", out)
        self.assertEqual(trees[(0x7603030, 0x216007a)], 1046)
        self.assertEqual(trees[(0x7603030, 0x216007b)], 1046)
        self.assertEqual(trees[(0x7602F40, 0x423)], 0x3)

        out, pw2, _ = _run_pb_elf(l36, seg0, seg1, ptrs, trees, extra_maps=maps)
        self.assertIn("verdict: PARTLY APPLIED", out)
        self.assertEqual(out.count(" FILE "), 5)
        self.assertEqual(pw2, 0)

        # Simulate runtime label allocation by the C block
        for idx, lb in enumerate(design["label_slots"]):
            off = int(lb["va"], 16) - 0x59F0000
            struct.pack_into("<I", seg1, off, 0x01900001 + idx)

        out, pw2b, _ = _run_pb_elf(l36, seg0, seg1, ptrs, trees, extra_maps=maps)
        self.assertIn("verdict: APPLIED", out)
        self.assertEqual(out.count(" RUNTIME "), 5)
        self.assertEqual(pw2b, 0)

        out, pw3, _ = _run_pb_elf(l37, seg0, seg1, ptrs, trees, extra_maps=maps)
        self.assertIn("NOTHING TO DO", out)
        self.assertEqual(pw3, 0)

        out, _, _ = _run_pb_elf(l38, seg0, seg1, ptrs, trees, extra_maps=maps)
        self.assertIn("DONE: every site holds the target bytes", out)
        self.assertEqual(bytes(seg0), bytes(seg0_0))
        self.assertEqual(bytes(seg1), bytes(seg1_0))
        self.assertEqual(trees, trees0)

        out, pw4, _ = _run_pb_elf(l36, seg0, seg1, ptrs, trees, extra_maps=maps)
        self.assertIn("verdict: READY", out)
        self.assertEqual(pw4, 0)

        # Bad maps refused without writing
        s0b, s1b, pb, tb = bytearray(seg0_0), bytearray(seg1_0), dict(ptr0), dict(trees0)
        out, pwb, _ = _run_pb_elf(l37, s0b, s1b, pb, tb, include_maps=False)
        self.assertIn("nothing is written", out)
        self.assertEqual(pwb, 0)

        # Atomic undo on pwrite fault
        s0u, s1u, pu, tu = bytearray(seg0_0), bytearray(seg1_0), dict(ptr0), dict(trees0)
        out, _, _ = _run_pb_elf(l37, s0u, s1u, pu, tu, fail_pwrite_nth=4)
        self.assertIn("NOT DONE", out)
        self.assertEqual(bytes(s0u), bytes(seg0_0))
        self.assertEqual(bytes(s1u), bytes(seg1_0))
        self.assertEqual(tu, trees0)

    @unittest.skipUnless(HAS_EMU, "unicorn not installed")
    def test_unicorn_v2_async_zero_dma_in_getters_and_commits(self):
        blob = _parse_pb_block_from_header()
        uc, call, e, st, lines, mode_var, DATA, APP = _run_pb_block(blob, sysmode_val=3)

        # UI open: nr_avail() & nr_get() MUST do ZERO dmm_alloc/DMA//dev/mem!
        self.assertEqual(call(e["avail"]), 0)  # shooting=1 -> inhibit=0 (available)
        self.assertEqual(call(e["cond"]), 1)
        self.assertEqual(call(e["get"]), 0)    # cached active=0
        self.assertEqual(st["alloc"], 0)
        self.assertEqual(st["free"], 0)
        self.assertEqual(st["dma_r"], 0)
        self.assertEqual(st["dma_w"], 0)
        self.assertEqual(st["devmem_open"], 0)
        self.assertEqual(st["mktext"], ["Stock NR", "NR Off", "NR+LIM Off", "3DNR Off", "Spatial Off"])

        # Label slots in appFw memory updated once
        for k in range(5):
            lid = struct.unpack("<I", uc.mem_read(APP + 0x59F1AC8 + k * 0xB8, 4))[0]
            self.assertEqual(lid >> 24, 1)

        # Set + commit all 5 states (aliases 3168..3172)
        expected = [
            (3168, 0, 0x00000000, 0x00000000),
            (3169, 1, 0x00000100, 0x00000100),
            (3170, 2, 0x00000100, 0x01000100),
            (3171, 3, 0x00000100, 0x00000000),
            (3172, 4, 0x00000000, 0x00000100),
        ]
        for alias, idx, nrv_u32, nrs_u32 in expected:
            call(e["set"], idx)
            self.assertEqual(call(e["get"]), idx)
            self.assertEqual(call(e["commit"], alias), 1)
            self.assertEqual(call(e["get"]), idx)
            got_nrv = struct.unpack_from("<I", lines[LINE_NRV], 4 * 4)[0]
            got_nrs = struct.unpack_from("<I", lines[LINE_NRS], 8 * 4)[0]
            self.assertEqual(got_nrv, nrv_u32)
            self.assertEqual(got_nrs, nrs_u32)

        # Non-shooting blocks commit and marks item unavailable
        uc.mem_write(mode_var, struct.pack("<I", 0))
        self.assertEqual(call(e["avail"]), 1)
        self.assertEqual(call(e["commit"], 3168), 0)

        # Guarded NR adjacent word prevents write
        uc2, call2, e2, st2, lines2, _, _, _ = _run_pb_block(
            blob, sysmode_val=3, nrv_line_init=struct.pack("<16I", *([0]*3 + [0x11223344] + [0]*12))
        )
        self.assertEqual(call2(e2["commit"], 3169), 0)
        self.assertEqual(st2["dma_w"], 0)

    @unittest.skipUnless(HAS_EMU, "unicorn not installed")
    def test_unicorn_full_a7cii_appfw_and_cpapp_if_provided(self):
        appfw_p = _find_fw_file("nflasha15_unpacked/lib/appFw.so", "nflasha15/lib/appFw.so", env_override="A7CII_APPFW")
        libobj_p = _find_fw_file("nflasha15_unpacked/lib/libObj.so", "nflasha15/lib/libObj.so")
        cpapp_p = _find_fw_file("nflasha8_unpacked/cpapp-b.bin", "nflasha8/cpapp-b.bin", env_override="A7CII_CPAPP_B")
        if appfw_p is None or libobj_p is None:
            self.skipTest("Set A7CII_FW_DEV to test against real A7C II appFw.so + libObj.so")

        libobj = libobj_p.read_bytes()
        self.assertEqual(hashlib.sha256(libobj).hexdigest(), EXPECTED_LIBOBJ_SHA256)
        g_inst = bytes(struct.pack("<7I", 0x90000bc0, 0xf944dc00, 0xf100001f, 0x90000bc0, 0x91270000, 0x9a9f1000, 0xd65f03c0))
        g_mktext = bytes(struct.pack("<8I", 0xa9bb7bfd, 0x910003fd, 0xa90153f3, 0xaa0003f4, 0xaa0103e0, 0xa9025bf5, 0xaa0103f5, 0xaa0203f6))
        self.assertEqual(libobj[0x174F78:0x174F78 + len(g_inst)], g_inst)
        self.assertEqual(libobj[0x12459C:0x12459C + len(g_mktext)], g_mktext)

        if cpapp_p is not None:
            cpapp = cpapp_p.read_bytes()
            self.assertEqual(hashlib.sha256(cpapp).hexdigest(), EXPECTED_CPAPP_SHA256)
            # Confirm A7C II NRV consumer references 0x01a533a4 + 0xad = 0x01a53451
            self.assertEqual(cpapp[0x4BE6B0 - 0x108000:0x4BE6BE - 0x108000].hex(), "43f2a4325844c0f2a51292f8ad20")

        appfw = appfw_p.read_bytes()
        self.assertEqual(hashlib.sha256(appfw).hexdigest(), EXPECTED_APPFW_SHA256)
        design = json.loads(DESIGN.read_text(encoding="utf-8"))

        ef = ELFFile(io.BytesIO(appfw))
        segs = [(s["p_vaddr"], s["p_offset"], s["p_filesz"], s["p_memsz"]) for s in ef.iter_segments() if s["p_type"] == "PT_LOAD"]
        plt = ef.get_section_by_name(".plt")
        rela_plt = ef.get_section_by_name(".rela.plt")
        dynsym = ef.get_section(rela_plt["sh_link"])
        plt_names = {plt["sh_addr"] + 0x20 + 0x10 * idx: dynsym.get_symbol(r["r_info_sym"]).name for idx, r in enumerate(rela_plt.iter_relocations())}

        uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        uc.reg_write(UC_ARM64_REG_CPACR_EL1, 3 << 20)
        top = max(va + msz for va, _, _, msz in segs)
        uc.mem_map(0, _align_up(top, 0x10000))
        for va, off, fsz, _ in segs:
            uc.mem_write(va, appfw[off:off + fsz])
        for rel in ef.get_section_by_name(".rela.dyn").iter_relocations():
            if rel["r_info_type"] == 1027:
                uc.mem_write(rel["r_offset"], struct.pack("<Q", rel["r_addend"] & 0xFFFFFFFFFFFFFFFF))

        HEAP, STACK, RET = 0x10000000, 0x19080000, 0x190F0000
        BLOCK, DATA_PAGE = 0x40000000, 0x40100000
        uc.mem_map(HEAP, 0x4000000)
        uc.mem_map(STACK - 0x80000, 0x100000)
        uc.mem_map(BLOCK, 0x4000)
        uc.mem_map(DATA_PAGE, 0x1000)
        brk = [HEAP + 0x1000]
        r64 = lambda a: struct.unpack("<Q", uc.mem_read(a, 8))[0]
        r32 = lambda a: struct.unpack("<I", uc.mem_read(a, 4))[0]
        w64 = lambda a, v: uc.mem_write(a, struct.pack("<Q", v & 0xFFFFFFFFFFFFFFFF))
        w32 = lambda a, v: uc.mem_write(a, struct.pack("<I", v & 0xFFFFFFFF))

        def ret(val: int | None = None) -> None:
            if val is not None:
                uc.reg_write(UC_ARM64_REG_X0, val & 0xFFFFFFFFFFFFFFFF)
            uc.reg_write(UC_ARM64_REG_PC, uc.reg_read(UC_ARM64_REG_LR))

        uc.hook_add(UC_HOOK_CODE, lambda u, a, s, _: u.emu_stop(), begin=RET, end=RET)
        for lock_va in (0x2E06CC0, 0x2E068CC, 0x2507894):
            uc.hook_add(UC_HOOK_CODE, lambda u, a, s, _: ret(), begin=lock_va, end=lock_va)

        def _plt_hook(u, addr, _sz, _):
            if (addr - plt["sh_addr"]) % 0x10 or addr < plt["sh_addr"] + 0x20:
                return
            name = plt_names.get(addr, "")
            if addr == 0x165E810 or name == "dlsym":
                return ret(0)
            if name in ("_Znwm", "_Znam"):
                p = brk[0]
                brk[0] += (u.reg_read(UC_ARM64_REG_X0) + 0x1F) & ~0xF
                return ret(p)
            if name in ("__cxa_atexit", "_ZdlPv", "_ZdaPv", "_ZdlPvm", "_ZNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEED1Ev"):
                return ret(0)
            if name in ("memcpy", "memmove"):
                sz = u.reg_read(UC_ARM64_REG_X2)
                if sz:
                    u.mem_write(u.reg_read(UC_ARM64_REG_X0), bytes(u.mem_read(u.reg_read(UC_ARM64_REG_X1), sz)))
                return ret(u.reg_read(UC_ARM64_REG_X0))
            if name == "memset":
                sz = u.reg_read(UC_ARM64_REG_X2)
                u.mem_write(u.reg_read(UC_ARM64_REG_X0), bytes([u.reg_read(UC_ARM64_REG_X1) & 0xFF]) * sz)
                return ret(u.reg_read(UC_ARM64_REG_X0))
            if name == "_ZSt29_Rb_tree_insert_and_rebalancebPSt18_Rb_tree_node_baseS0_RS_":
                left, n, p, h = u.reg_read(UC_ARM64_REG_X0) & 1, u.reg_read(UC_ARM64_REG_X1), u.reg_read(UC_ARM64_REG_X2), u.reg_read(UC_ARM64_REG_X3)
                w32(n, 1)
                w64(n + 8, p); w64(n + 0x10, 0); w64(n + 0x18, 0)
                if left:
                    w64(p + 0x10, n)
                    if p == h:
                        w64(h + 8, n); w64(h + 0x18, n)
                    elif p == r64(h + 0x10):
                        w64(h + 0x10, n)
                else:
                    w64(p + 0x18, n)
                    if p == r64(h + 0x18):
                        w64(h + 0x18, n)
                return ret()
            if "_Rb_tree_increment" in name:
                n = u.reg_read(UC_ARM64_REG_X0)
                if r64(n + 0x18):
                    n = r64(n + 0x18)
                    while r64(n + 0x10):
                        n = r64(n + 0x10)
                else:
                    y = r64(n + 8)
                    while n == r64(y + 0x18):
                        n, y = y, r64(y + 8)
                    if r64(n + 0x18) != y:
                        n = y
                return ret(n)
            if "_Rb_tree_decrement" in name:
                n = u.reg_read(UC_ARM64_REG_X0)
                if r32(n) == 0 and r64(r64(n + 8) + 8) == n:
                    n = r64(n + 0x18)
                elif r64(n + 0x10):
                    y = r64(n + 0x10)
                    while r64(y + 0x18):
                        y = r64(y + 0x18)
                    n = y
                else:
                    y = r64(n + 8)
                    while n == r64(y + 0x10):
                        n, y = y, r64(y + 8)
                    n = y
                return ret(n)
            if re.fullmatch(r"__(float|trunc|extend|fix|mul|add|sub|div|lt|le|gt|ge|eq|ne|unord|cmp)\w*(tf|df|sf|di|si)\w*", name):
                return ret(0)
            if "_M_next_bkt" in name:
                return ret(13)
            if "_M_need_rehash" in name:
                u.reg_write(UC_ARM64_REG_X1, 0)
                return ret(0)
            if "unordered_map" in name or "_M_rehash" in name or "__prime_list" in name:
                return ret(0)
            raise AssertionError(f"Unhandled PLT: {name} at {addr:#x}")

        uc.hook_add(UC_HOOK_CODE, _plt_hook, begin=plt["sh_addr"], end=plt["sh_addr"] + plt["sh_size"])

        def call(fn: int, *args: int) -> int:
            for idx, arg in enumerate(args):
                uc.reg_write(UC_ARM64_REG_X0 + idx, arg & 0xFFFFFFFFFFFFFFFF)
            uc.reg_write(UC_ARM64_REG_SP, STACK)
            uc.reg_write(UC_ARM64_REG_LR, RET)
            uc.emu_start(fn, RET, count=200_000_000)
            return uc.reg_read(UC_ARM64_REG_X0)

        # Stock 2560p classifiers reject 2560p before patching
        self.assertEqual(call(0x247237C, 2160) & 0xFFFFFFFF, 1)
        self.assertEqual(call(0x247237C, 2560) & 0xFFFFFFFF, 0)
        self.assertEqual(call(0x2472388, 2161) & 0xFFFFFFFF, 1)
        self.assertEqual(call(0x2D47448, 0, 3840, 2160) & 0xFFFFFFFF, 2)
        self.assertEqual(call(0x2D47448, 0, 3840, 2560) & 0xFFFFFFFF, 3)

        # Run menu_tables_static_init
        call(0x16790DC)

        for p in design["s0_patches"] + design["ds_patches"]:
            uc.mem_write(int(p["va"], 16), bytes.fromhex(p["new"]))
        uc.ctl_remove_cache(0x2472000, 0x2473000)
        uc.ctl_remove_cache(0x2D47000, 0x2D48000)
        for tv in design["trees"]:
            root, stack, matches = r64(int(tv["container"], 16) + 0x10), [], []
            n = root
            while stack or n:
                while n:
                    stack.append(n)
                    n = r64(n + 0x10)
                n = stack.pop()
                if struct.unpack("<i", uc.mem_read(n + 0x20, 4))[0] == tv["key"]:
                    matches.append(n)
                n = r64(n + 0x18)
            self.assertEqual(len(matches), 1)
            self.assertEqual(r32(matches[0] + 0x24), tv["old"])
            w32(matches[0] + 0x24, tv["new"])

        blk = bytearray(_parse_pb_block_from_header())
        struct.pack_into("<QQ", blk, 8, 0, DATA_PAGE)
        uc.mem_write(BLOCK, bytes(blk))
        uc.mem_write(DATA_PAGE, bytes(0x200))
        syms = {k: int(v, 16) for k, v in design["block"]["symbols"].items()}
        for ptr in design["pointers"]:
            va = int(ptr["va"], 16)
            self.assertEqual(r64(va), int(ptr["old_target"], 16))
            w64(va, BLOCK + syms[ptr["sym"]])

        for h, want_4k, want_gt4k, want_cls in ((2159, 0, 0, 1), (2160, 1, 0, 2), (2560, 1, 0, 2), (2561, 0, 1, 3)):
            self.assertEqual(call(0x247237C, h) & 0xFFFFFFFF, want_4k, f"h={h}")
            self.assertEqual(call(0x2472388, h) & 0xFFFFFFFF, want_gt4k, f"h={h}")
            self.assertEqual(call(0x2D47448, 0, 3840, h) & 0xFFFFFFFF, want_cls, f"h={h}")

        # Construct A7C II util_instance (VTABLE=0x597D578, PRODUCT_INDEX=0x5BC35B0=16 -> column 9)
        obj = brk[0]
        brk[0] += 0x400
        VTABLE = 0x597D578
        w64(obj, VTABLE)
        w32(0x5BC35B0, 16)
        vt = lambda slot: r64(VTABLE + 8 * slot)

        self.assertEqual(call(vt(156), obj) & 0xFF, 9)
        self.assertEqual(call(vt(2), obj, 1046), 0x5A3C578)
        out = brk[0]
        brk[0] += 0x200
        n_rows = call(vt(92), obj, 1046, out, 0x4B) & 0xFFFFFFFF
        self.assertEqual(n_rows, 5)
        self.assertEqual(list(struct.unpack(f"<{n_rows}i", uc.mem_read(out, 4 * n_rows))), [3168, 3169, 3170, 3171, 3172])
        self.assertEqual(call(vt(136), obj, 1046) & 0xFFFFFFFF, 0x216007A)
        self.assertEqual(call(vt(34), obj, 1046) & 0xFFFFFFFF, 0xD4)
        self.assertEqual(call(vt(140), obj, 0x216007A) & 0xFFFFFFFF, 1046)
        self.assertEqual(call(vt(140), obj, 0x216007B) & 0xFFFFFFFF, 1046)

        # Custom Key list builder (slot 250) includes group 1046 for Shooting key types (0xe, 0xf, 0x13)
        for kt in (0xE, 0xF, 0x13):
            cbuf = brk[0]
            brk[0] += 0x40000
            uc.mem_write(cbuf, bytes(0x40000))
            call(vt(250), obj, kt, cbuf)
            mids = []
            for t in range(6):
                for g in range(13):
                    gb = cbuf + t * 0xEC8 + g * 0xFC
                    n = r32(gb + 0x14)
                    if 0 < n <= 26:
                        mids.extend(r32(gb + 0x18 + 8 * k) for k in range(n))
            self.assertIn(1046, mids, f"group 1046 missing from Custom Key list for type {kt:#x}")


if __name__ == "__main__":
    unittest.main()
