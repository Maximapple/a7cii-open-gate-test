#!/usr/bin/env python3
"""End-to-end Unicorn ARM32 (real stock mmu_map) + AArch64 (apply -> putback) verification
for opt-in `waveform2_a7cii_tramp_v1` on Sony ILCE-7CM2 2.01.

Status: OFFLINE-EMULATED ONLY (opt-in) — not yet tested on physical hardware.
"""
from __future__ import annotations

import io
import json
import os
import struct
from pathlib import Path

from unicorn import Uc, UC_ARCH_ARM, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE, UC_HOOK_INTR
from unicorn import arm_const as AR
from unicorn import arm64_const as A64

HERE = Path(__file__).resolve().parent
OUT = HERE / "out"
CP_BASE = 0x00108000
CP_CAVE = 0x00D02000
CP_RW = 0x00118800
CP_TRAMP = 0x00C2FB00
CP_TRAMP_END = 0x00C2FF00
CP_UNLOCK_FLAG = 0x00118FF0
MMU_CTX_VA = 0x01A93D44
MMU_MAP_VA = 0x0061A81C
CACHE_MAINT_VA = 0x0061C424
L1_TTB = 0x01B88000
L2_POOL = 0x01B8C000

OPD_RUN_STATE_VA = 0x01A6AEB0
OPD_SCALE_B2C_VA = 0x0201BEFE
VFX_HIST_INTERLACE_VA = 0x02269CE8
VFX_HIST_CONT_VA = 0x02269CEC
CP_GFW_ASPECT_VA = 0x0165A800
CP_GFW_EXEC_MODE_VA = 0x0165B474
WFM2_MAGIC = 0x334D4657


def _setup_cp_uc(cp_img: bytes, manifest: dict) -> Uc:
    mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    cp_end = (CP_BASE + len(cp_img) + 0xFFF) & ~0xFFF
    mu.mem_map(CP_BASE, cp_end - CP_BASE)
    mu.mem_write(CP_BASE, cp_img)
    mu.mem_map(0x01500000, 0x00E00000)
    mu.mem_map(0x20000000, 0x00100000)

    # Seed mmu_ctx + L1 1MB section covering 0x00D02000 (XN=1)
    ctx = bytearray(0x240)
    struct.pack_into("<IIII", ctx, 0, L1_TTB, L2_POOL, 0x20, 0x000000FF)
    struct.pack_into("<I", ctx, 0x210, L2_POOL)
    mu.mem_write(MMU_CTX_VA, bytes(ctx))
    sec_idx = CP_CAVE >> 20
    mu.mem_write(L1_TTB + sec_idx * 4, struct.pack("<I", (CP_CAVE & 0xFFF00000) | 0x00018C1E))

    tramp_bin = (OUT / manifest["cp"]["tramp_bin"]).read_bytes()
    cp_bin = (OUT / manifest["cp"]["bin"]).read_bytes()
    assert CP_TRAMP + len(tramp_bin) <= CP_TRAMP_END
    assert not any(mu.mem_read(CP_TRAMP, CP_TRAMP_END - CP_TRAMP))
    mu.mem_write(CP_TRAMP, tramp_bin)
    mu.mem_write(CP_CAVE, cp_bin)
    mu.mem_write(CP_UNLOCK_FLAG, struct.pack("<I", 0))
    for h in manifest["cp"]["hooks"]:
        va = int(h["va"], 16)
        assert bytes(mu.mem_read(va, 4)) == bytes.fromhex(h["old_hex"])
        mu.mem_write(va, bytes.fromhex(h["new_hex"]))
    return mu


def run_cp_tramp_tests(cp_img: bytes, manifest: dict) -> list[str]:
    passed = []
    stop = 0x20000100
    mu = _setup_cp_uc(cp_img, manifest)

    events = {"mmu_map_calls": 0, "iciallu": 0, "bpiall": 0, "notify_payload": 0}
    mu.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: events.__setitem__("mmu_map_calls", events["mmu_map_calls"] + 1),
                begin=MMU_MAP_VA, end=MMU_MAP_VA)
    notify_payload_va = int(next(h["payload_target_va"] for h in manifest["cp"]["hooks"] if h["name"] == "notify"), 16) & ~1
    mu.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: events.__setitem__("notify_payload", events["notify_payload"] + 1),
                begin=notify_payload_va, end=notify_payload_va)
    # Stub cache_maint (PL310 MMIO not mapped in Unicorn)
    mu.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: uc.reg_write(AR.UC_ARM_REG_PC, uc.reg_read(AR.UC_ARM_REG_LR)),
                begin=CACHE_MAINT_VA, end=CACHE_MAINT_VA)

    # Intercept CP15 ICIALLU / BPIALL in Thumb-2 (4B encoding: 0xEE07 / 0x0F15 or 0x0FD5)
    def on_cp15(uc, a, s, u):
        if s == 4:
            hw1, hw2 = struct.unpack("<HH", uc.mem_read(a, 4))
            if hw1 == 0xEE07 and (hw2 & 0x0FFF) == 0x0F15:
                events["iciallu"] += 1
                uc.reg_write(AR.UC_ARM_REG_PC, a + 4 | 1)
            elif hw1 == 0xEE07 and (hw2 & 0x0FFF) == 0x0FD5:
                events["bpiall"] += 1
                uc.reg_write(AR.UC_ARM_REG_PC, a + 4 | 1)
            elif (hw1 & 0xFF00) == 0xEE00 and (hw2 & 0x0F10) == 0x0F10:
                uc.reg_write(AR.UC_ARM_REG_PC, a + 4 | 1)

    mu.hook_add(UC_HOOK_CODE, on_cp15, begin=CP_TRAMP, end=CP_TRAMP_END)

    # 1. Verify ALL 5 hooks point into RX tail [0x00C2FB00..0x00C2FF00) and disjoint from legacy stub/ddxbase
    for h in manifest["cp"]["hooks"]:
        tgt = int(h["tramp_target_va"], 16) & ~1
        assert CP_TRAMP <= tgt < CP_TRAMP_END
    assert not any(mu.mem_read(0x00C2FA00, 0x78))
    assert not any(mu.mem_read(0x00C2FF30, 0xD0))
    passed.append("tramp_rx_tail_disjoint_bounds")

    # 2. Pre-unlock gates (flag==0): ALL 4 non-notify hooks MUST execute displaced stock insn & skip 0x00D02000
    mu.mem_write(0x200407E8, b"\x00")
    mu.reg_write(AR.UC_ARM_REG_R5, 0x20040000)
    mu.reg_write(AR.UC_ARM_REG_R4, 0x55)
    mu.reg_write(AR.UC_ARM_REG_SP, 0x20010000)
    mu.reg_write(AR.UC_ARM_REG_LR, stop | 1)
    mu.emu_start(0x0030398C | 1, 0x00303990, count=10000)
    assert mu.mem_read(0x200407E8, 1) == b"\x55"

    mu.reg_write(AR.UC_ARM_REG_R4, 0x99)
    mu.reg_write(AR.UC_ARM_REG_R5, 0)
    mu.reg_write(AR.UC_ARM_REG_R1, 1)
    mu.reg_write(AR.UC_ARM_REG_SP, 0x20010000)
    mu.emu_start(0x00BC7544 | 1, 0x00BC7548, count=10000)
    assert mu.reg_read(AR.UC_ARM_REG_R4) == 1

    mu.mem_write(0x200701CD, b"\x3C")
    mu.reg_write(AR.UC_ARM_REG_R5, 5)
    mu.reg_write(AR.UC_ARM_REG_R9, 0x20070000)
    mu.reg_write(AR.UC_ARM_REG_SP, 0x20010000)
    mu.reg_write(AR.UC_ARM_REG_LR, stop | 1)
    mu.emu_start(0x006D242A | 1, 0x006D242E, count=10000)
    assert mu.reg_read(AR.UC_ARM_REG_R5) == 5 and mu.reg_read(AR.UC_ARM_REG_R0) == 0x3C

    mu.reg_write(AR.UC_ARM_REG_R5, 0x80020002)
    mu.reg_write(AR.UC_ARM_REG_R0, 0)
    mu.reg_write(AR.UC_ARM_REG_SP, 0x20010000)
    mu.emu_start(0x004B3AC6 | 1, 0x004B3ACA, count=10000)
    assert mu.reg_read(AR.UC_ARM_REG_R0) == 0x00020002
    assert events["mmu_map_calls"] == 0 and struct.unpack("<I", mu.mem_read(CP_UNLOCK_FLAG, 4))[0] == 0
    passed.append("tramp_pre_unlock_gates_stock_behavior")

    # 3. Cold notify call (flag==0): runs real stock mmu_map once, clears XN=0, sets flag=2, calls payload!
    y_va, pkt_va = 0x20050000, 0x20060000
    y_src = b"".join(struct.pack("<H", i * 5) for i in range(128))
    mu.mem_write(y_va, y_src)
    mu.mem_write(pkt_va, b"\xAA" * 0x410)
    mu.mem_write(OPD_RUN_STATE_VA, struct.pack("<I", 2))
    mu.reg_write(AR.UC_ARM_REG_R0, y_va)
    mu.reg_write(AR.UC_ARM_REG_R11, pkt_va)
    mu.reg_write(AR.UC_ARM_REG_SP, 0x20010000)
    mu.emu_start(0x001B8106 | 1, 0x001B811A, count=200000)
    fl = struct.unpack("<I", mu.mem_read(CP_UNLOCK_FLAG, 4))[0]
    l1e = struct.unpack("<I", mu.mem_read(L1_TTB + (CP_CAVE >> 20) * 4, 4))[0]
    l2_base = l1e & ~0x3FF
    l2e = struct.unpack("<I", mu.mem_read(l2_base + ((CP_CAVE >> 12) & 0xFF) * 4, 4))[0]
    assert fl == 2, f"Expected flag=2, got {fl}"
    assert (l2e & 1) == 0 and (l2e & 0xFFF) == 0x63E, f"Expected XN=0 small page 0x63E, got {l2e:#x}"
    assert events["mmu_map_calls"] == 1 and events["notify_payload"] == 1
    assert bytes(mu.mem_read(pkt_va + 0x0A, 0x100)) == y_src
    assert events["iciallu"] == 1 and events["bpiall"] == 1, events
    passed.append("tramp_cold_notify_mmu_map_xn0")

    # 4. Warm notify + OPD publish + VDF clamp (flag==2 -> skips mmu_map, enters 0x00D02000 payload!)
    smap_va, item_va, ctrl_va = 0x20020000, 0x20030000, 0x20040000
    cells = b"".join(struct.pack("<H", 0 if x == 0 else (4095 if x == 47 else 800)) for _ in range(30) for x in range(48))
    mu.mem_write(smap_va, cells)
    item = bytearray(0x40)
    struct.pack_into("<IIHHHH", item, 0, smap_va, 8, 0, 0, 48, 30)
    struct.pack_into("<HH", item, 0x20, 3000, 2000)
    mu.mem_write(item_va, bytes(item))
    ctrl = bytearray(0x820)
    struct.pack_into("<I", ctrl, 0x1D0, item_va)
    mu.mem_write(ctrl_va, bytes(ctrl))
    mu.mem_write(OPD_SCALE_B2C_VA, struct.pack("<H", 113))
    mu.mem_write(VFX_HIST_CONT_VA, struct.pack("<I", 1))
    mu.mem_write(CP_GFW_ASPECT_VA, struct.pack("<I", 2))
    mu.mem_write(CP_GFW_EXEC_MODE_VA, struct.pack("<I", 1))
    mu.reg_write(AR.UC_ARM_REG_R5, ctrl_va)
    mu.reg_write(AR.UC_ARM_REG_R4, 0x77)
    mu.reg_write(AR.UC_ARM_REG_SP, 0x20010000)
    mu.reg_write(AR.UC_ARM_REG_LR, stop | 1)
    mu.emu_start(0x0030398C | 1, 0x00303990, count=200000)
    assert mu.mem_read(ctrl_va + 0x7E8, 1) == b"\x77"

    mu.reg_write(AR.UC_ARM_REG_R0, y_va)
    mu.reg_write(AR.UC_ARM_REG_R11, pkt_va)
    mu.reg_write(AR.UC_ARM_REG_SP, 0x20010000)
    mu.emu_start(0x001B8106 | 1, 0x001B811A, count=200000)
    assert events["mmu_map_calls"] == 1 and events["notify_payload"] == 2
    magic = struct.unpack("<I", mu.mem_read(pkt_va + 0x10A, 4))[0]
    assert magic == WFM2_MAGIC, f"Expected WFM3 magic, got {magic:#x}"

    mu.reg_write(AR.UC_ARM_REG_R5, 5)
    mu.reg_write(AR.UC_ARM_REG_R9, 0x20070000)
    mu.reg_write(AR.UC_ARM_REG_SP, 0x20010000)
    mu.reg_write(AR.UC_ARM_REG_LR, stop | 1)
    mu.emu_start(0x006D242A | 1, 0x006D242E, count=10000)
    assert mu.reg_read(AR.UC_ARM_REG_R5) == 2
    passed.append("tramp_warm_payload_execution")

    # 5. Concurrent flag==1 skips payload & executes stock copy loop
    mu.mem_write(CP_UNLOCK_FLAG, struct.pack("<I", 1))
    mu.mem_write(pkt_va, b"\xBB" * 0x410)
    mu.reg_write(AR.UC_ARM_REG_R0, y_va)
    mu.reg_write(AR.UC_ARM_REG_R11, pkt_va)
    mu.reg_write(AR.UC_ARM_REG_SP, 0x20010000)
    mu.emu_start(0x001B8106 | 1, 0x001B811A, count=50000)
    assert events["mmu_map_calls"] == 1 and events["notify_payload"] == 2
    assert bytes(mu.mem_read(pkt_va + 0x0A, 0x100)) == y_src
    assert bytes(mu.mem_read(pkt_va + 0x10A, 4)) == b"\xBB\xBB\xBB\xBB"
    passed.append("tramp_concurrent_flag1_skips_safely")

    # 6. Fail-closed: mmu_map returns -1 -> flag==3, stock copy loop runs
    mu.mem_write(CP_UNLOCK_FLAG, struct.pack("<I", 0))
    mu.mem_write(pkt_va, b"\xCC" * 0x410)
    hf = mu.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: (
        uc.reg_write(AR.UC_ARM_REG_R0, 0xFFFFFFFF),
        uc.reg_write(AR.UC_ARM_REG_PC, uc.reg_read(AR.UC_ARM_REG_LR)),
    ), begin=MMU_MAP_VA, end=MMU_MAP_VA)
    mu.reg_write(AR.UC_ARM_REG_R0, y_va)
    mu.reg_write(AR.UC_ARM_REG_R11, pkt_va)
    mu.reg_write(AR.UC_ARM_REG_SP, 0x20010000)
    mu.emu_start(0x001B8106 | 1, 0x001B811A, count=50000)
    mu.hook_del(hf)
    assert struct.unpack("<I", mu.mem_read(CP_UNLOCK_FLAG, 4))[0] == 3
    assert events["notify_payload"] == 2
    assert bytes(mu.mem_read(pkt_va + 0x0A, 0x100)) == y_src
    passed.append("tramp_fail_closed_flag3")
    return passed


def _emu_libjit_so(so_path: Path, cp_mem: bytearray, ap_mem: bytearray, ap_base: int) -> str:
    from elftools.elf.elffile import ELFFile

    data = so_path.read_bytes()
    elf = ELFFile(io.BytesIO(data))
    load_base = 0x50000000
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(load_base, 0x00200000)
    for seg in elf.iter_segments():
        if seg["p_type"] == "PT_LOAD":
            mu.mem_write(load_base + seg["p_vaddr"], seg.data())

    stack_base = 0x60000000
    mu.mem_map(stack_base, 0x00020000)
    stop_va = 0x60000100
    mu.mem_write(stop_va, struct.pack("<I", 0xD65F03C0))
    stub_va = 0x60010000
    dmm_alloc_va, dmm_free_va, sen_dma_va = stub_va, stub_va + 0x10, stub_va + 0x20
    for a in (dmm_alloc_va, dmm_free_va, sen_dma_va):
        mu.mem_write(a, struct.pack("<I", 0xD65F03C0))
    dmm_phys = 0x410000000
    devmem_va, anon_va = 0x61000000, 0x62000000
    mu.mem_map(devmem_va, 0x00002000)
    mu.mem_map(anon_va, 0x00010000)
    mu.reg_write(A64.UC_ARM64_REG_SP, stack_base + 0x0001F000)
    mu.reg_write(A64.UC_ARM64_REG_X30, stop_va)

    sym_targets = {"_Z9dmm_allocjPj": dmm_alloc_va, "_Z8dmm_freej": dmm_free_va, "sen_dma_transfer": sen_dma_va}
    dyn = elf.get_section_by_name(".dynamic")
    dynsym = elf.get_section_by_name(".dynsym")
    init_array_va = next(t.entry.d_val for t in dyn.iter_tags() if t.entry.d_tag == "DT_INIT_ARRAY")
    for sec_nm in (".rela.plt", ".rela.dyn"):
        sec = elf.get_section_by_name(sec_nm)
        if not sec:
            continue
        for rel in sec.iter_relocations():
            rt = rel["r_info_type"]
            if rt == 1027:
                mu.mem_write(load_base + rel["r_offset"], struct.pack("<Q", load_base + rel["r_addend"]))
            elif rt in (1025, 1026):
                nm = dynsym.get_symbol(rel["r_info_sym"]).name
                if nm in sym_targets:
                    mu.mem_write(load_base + rel["r_offset"], struct.pack("<Q", sym_targets[nm]))
    ctor_va = struct.unpack("<Q", mu.mem_read(load_base + init_array_va, 8))[0]

    log_buf = bytearray()
    maps_bytes = f"{ap_base:x}-{ap_base + 0x06000000:x} r-xp 00000000 00:00 0 /appFw.so\n".encode("ascii")
    fds: dict[int, tuple[str, int]] = {}
    next_fd = 10
    dmm_state = {"freed": False, "unmapped": False}

    def read_cstr(va: int) -> str:
        out = bytearray()
        while True:
            b = bytes(mu.mem_read(va + len(out), 1))
            if b == b"\x00":
                return out.decode("utf-8", errors="replace")
            out += b

    def on_sencore(uc, addr, size, ud):
        if addr == dmm_alloc_va:
            uc.mem_write(uc.reg_read(A64.UC_ARM64_REG_X1), struct.pack("<I", 42))
            uc.reg_write(A64.UC_ARM64_REG_X0, dmm_phys)
        elif addr == dmm_free_va:
            dmm_state["freed"] = True
            uc.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif addr == sen_dma_va:
            d, src, dst, sz = (uc.reg_read(r) for r in (A64.UC_ARM64_REG_X0, A64.UC_ARM64_REG_X1, A64.UC_ARM64_REG_X2, A64.UC_ARM64_REG_X3))
            if d == 0:
                uc.mem_write(devmem_va + (dst - dmm_phys), bytes(cp_mem[src - CP_BASE:src - CP_BASE + sz]))
            elif d == 1:
                cp_mem[dst - CP_BASE:dst - CP_BASE + sz] = bytes(uc.mem_read(devmem_va + (src - dmm_phys), sz))
            uc.reg_write(A64.UC_ARM64_REG_X0, 0)
        uc.reg_write(A64.UC_ARM64_REG_PC, uc.reg_read(A64.UC_ARM64_REG_X30))

    def on_intr(uc, intno, ud):
        nonlocal next_fd
        nr = uc.reg_read(A64.UC_ARM64_REG_X8)
        a0, a1, a2, a3 = (uc.reg_read(r) for r in (A64.UC_ARM64_REG_X0, A64.UC_ARM64_REG_X1, A64.UC_ARM64_REG_X2, A64.UC_ARM64_REG_X3))
        if nr == 56:
            fd = next_fd; next_fd += 1
            fds[fd] = (read_cstr(a1), 0)
            uc.reg_write(A64.UC_ARM64_REG_X0, fd)
        elif nr == 57:
            fds.pop(a0, None)
            uc.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif nr == 63:
            path, pos = fds[a0]
            chunk = maps_bytes[pos:pos + a2] if path == "/proc/self/maps" else b""
            uc.mem_write(a1, chunk)
            fds[a0] = (path, pos + len(chunk))
            uc.reg_write(A64.UC_ARM64_REG_X0, len(chunk))
        elif nr == 64:
            assert fds[a0][0] == "/tmp/jiritsu/result.txt"
            log_buf.extend(bytes(uc.mem_read(a1, a2)))
            uc.reg_write(A64.UC_ARM64_REG_X0, a2)
        elif nr == 67:
            uc.mem_write(a1, bytes(ap_mem[a3 - ap_base:a3 - ap_base + a2]))
            uc.reg_write(A64.UC_ARM64_REG_X0, a2)
        elif nr == 68:
            ap_mem[a3 - ap_base:a3 - ap_base + a2] = bytes(uc.mem_read(a1, a2))
            uc.reg_write(A64.UC_ARM64_REG_X0, a2)
        elif nr == 222:
            uc.reg_write(A64.UC_ARM64_REG_X0, devmem_va if a3 == 1 else anon_va)
        elif nr == 215:
            if a0 == devmem_va:
                dmm_state["unmapped"] = True
            uc.reg_write(A64.UC_ARM64_REG_X0, 0)
        else:
            raise AssertionError(f"Unexpected syscall {nr}")

    mu.hook_add(UC_HOOK_CODE, on_sencore, begin=stub_va, end=stub_va + 0x100)
    mu.hook_add(UC_HOOK_INTR, on_intr)
    mu.emu_start(ctor_va, stop_va, count=500000)
    assert dmm_state["freed"] and dmm_state["unmapped"]
    return log_buf.decode("utf-8")


def run_so_roundtrip_tests(cp_img: bytes, ap_img: bytes, manifest: dict) -> list[str]:
    from elftools.elf.elffile import ELFFile

    passed = []
    allowed_imports = {"_Z9dmm_allocjPj", "_Z8dmm_freej", "sen_dma_transfer"}
    banned_tokens = (b"/setting", b"Backup.bin", b"mkdosfs", b"/dev/nflash", b"/dev/mmcb", b"ld.so.preload", b"system", b"popen")
    for nm in ("libJit_a7cii_wfm2_tramp_apply.so", "libJit_a7cii_wfm2_tramp_putback.so"):
        d = (OUT / nm).read_bytes()
        assert len(d) <= 65520
        for tok in banned_tokens:
            assert tok not in d
        elf = ELFFile(io.BytesIO(d))
        needed = [t.needed for t in elf.get_section_by_name(".dynamic").iter_tags() if t.entry.d_tag == "DT_NEEDED"]
        assert needed == ["libsencore.so"]
        undefs = {s.name for s in elf.get_section_by_name(".dynsym").iter_symbols() if s["st_shndx"] == "SHN_UNDEF" and s.name}
        assert undefs <= allowed_imports
        vs = elf.get_section_by_name(".gnu.version_r")
        if vs:
            for _, aux in vs.iter_versions():
                for a in aux:
                    if a.name.startswith("GLIBC_"):
                        assert tuple(int(x) for x in a.name[6:].split(".")) <= (2, 17)
        passed.append(f"tramp_so_static_{nm}")

    cp_mem = bytearray(cp_img)
    ap_mem = bytearray(ap_img[:0x05200000])
    ap_stock = bytes(ap_mem)
    cp_bin = (OUT / manifest["cp"]["bin"]).read_bytes()
    tramp_bin = (OUT / manifest["cp"]["tramp_bin"]).read_bytes()

    log_a = _emu_libjit_so(OUT / "libJit_a7cii_wfm2_tramp_apply.so", cp_mem, ap_mem, 0x7000000000)
    assert "OK: waveform2_a7cii_tramp_v1 applied in RAM (opt-in, 0 flash writes)" in log_a, log_a
    assert bytes(cp_mem[CP_CAVE - CP_BASE:CP_CAVE - CP_BASE + len(cp_bin)]) == cp_bin
    assert bytes(cp_mem[CP_TRAMP - CP_BASE:CP_TRAMP - CP_BASE + len(tramp_bin)]) == tramp_bin
    assert not any(cp_mem[0x00C2FA00 - CP_BASE:0x00C2FA78 - CP_BASE])
    assert not any(cp_mem[0x00C2FF30 - CP_BASE:0x00C30000 - CP_BASE])
    for h in manifest["cp"]["hooks"]:
        va = int(h["va"], 16)
        assert bytes(cp_mem[va - CP_BASE:va - CP_BASE + 4]) == bytes.fromhex(h["new_hex"])
    for h in manifest["ap"]["hooks"]:
        va = int(h["va"], 16)
        assert bytes(ap_mem[va:va + 4]) == bytes.fromhex(h["new_hex"])

    # Simulate runtime flag=2 before putback to prove putback clears it cleanly too!
    cp_mem[CP_UNLOCK_FLAG - CP_BASE:CP_UNLOCK_FLAG - CP_BASE + 4] = struct.pack("<I", 2)
    log_p = _emu_libjit_so(OUT / "libJit_a7cii_wfm2_tramp_putback.so", cp_mem, ap_mem, 0x7000000000)
    assert "OK: waveform2_a7cii_tramp_v1 restored to stock bytes (0 flash writes)" in log_p, log_p
    assert bytes(cp_mem) == cp_img, "CP memory not restored byte-for-byte to stock!"
    assert bytes(ap_mem) == ap_stock, "AP memory not restored byte-for-byte to stock!"
    passed.append("tramp_so_apply_and_putback_exact_stock")
    return passed


def run_all(cp_path: Path, ap_path: Path) -> list[str]:
    manifest = json.loads((OUT / "waveform2_a7cii_tramp_v1.json").read_text())
    cp_img = cp_path.read_bytes()
    ap_img = ap_path.read_bytes()
    res = []
    res.extend(run_cp_tramp_tests(cp_img, manifest))
    res.extend(run_so_roundtrip_tests(cp_img, ap_img, manifest))
    return res


def main() -> int:
    res = run_all(Path(os.environ["A7CII_CPAPP_B"]), Path(os.environ["A7CII_APPFW_SO"]))
    for r in res:
        print(f"PASS: {r}")
    print(f"TOTAL: {len(res)}/{len(res)} PASS (OFFLINE-EMULATED ONLY — opt-in)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
