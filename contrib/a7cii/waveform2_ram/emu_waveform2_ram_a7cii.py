#!/usr/bin/env python3
"""End-to-end ARM32/Thumb-2 + dual-ASLR AArch64 + CT6 refusal verification for `waveform2_a7cii_v1`.

Status: OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
from __future__ import annotations

import io
import json
import os
import struct
from pathlib import Path

from unicorn import Uc, UC_ARCH_ARM, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_CODE
from unicorn import arm_const as AR
from unicorn import arm64_const as A64

HERE = Path(__file__).resolve().parent
OUT = HERE / "out"
CP_BASE = 0x00108000
CP_CAVE = 0x00D02000
CP_RW = 0x00118800
CP_STUB = 0x00C2FA00

WFM2_MAGIC = 0x334D4657
WFM2_IPC_MAGIC = 0x4F4D4657
WFM2_IPC_XOR = 0x5A
WFM2_IPC_SRC = 0x80020002
WFM2_IPC_Q = 0x90030001
WFM2_FLAG_VALID = 0x01
WFM2_FLAG_CLIP_HI = 0x02
WFM2_FLAG_CRUSH_LO = 0x04
WFM2_FLAG_ASPECT_CROPPED = 0x10
WFM2_TOTAL_RECTS = 2938

OPD_RUN_STATE_VA = 0x01A6AEB0
OPD_SCALE_B2C_VA = 0x0201BEFE
VFX_HIST_INTERLACE_VA = 0x02269CE8
VFX_HIST_CONT_VA = 0x02269CEC
CP_GFW_ASPECT_VA = 0x0165A800
CP_GFW_EXEC_MODE_VA = 0x0165B474


def _make_cp_uc(cp_img: bytes, manifest: dict) -> Uc:
    mu = Uc(UC_ARCH_ARM, UC_MODE_ARM)
    cp_end = (CP_BASE + len(cp_img) + 0xFFF) & ~0xFFF
    mu.mem_map(CP_BASE, cp_end - CP_BASE)
    mu.mem_write(CP_BASE, cp_img)
    mu.mem_map(0x01500000, 0x00E00000)
    mu.mem_map(0x20000000, 0x00100000)
    mu.mem_write(CP_CAVE, (OUT / manifest["cp"]["bin"]).read_bytes())
    mu.mem_write(CP_STUB, (OUT / manifest["cp"]["mmu_stub_bin"]).read_bytes())
    for h in manifest["cp"]["hooks"]:
        va = int(h["va"], 16)
        assert bytes(mu.mem_read(va, 4)) == bytes.fromhex(h["old_hex"]), f"CP hook old mismatch {h['name']}"
        mu.mem_write(va, bytes.fromhex(h["new_hex"]))
    mu.reg_write(AR.UC_ARM_REG_SP, 0x20010000)
    return mu


def _fill_smap(mu: Uc, smap_va: int, item_va: int, ctrl_va: int, w: int = 48, h: int = 30):
    cells = bytearray()
    for _y in range(h):
        for x in range(w):
            v = 0 if x == 0 else (4095 if x == w - 1 else (200 if x == w // 2 else min(4095, int((x / (w - 1)) * 4095))))
            cells += struct.pack("<H", v)
    mu.mem_write(smap_va, bytes(cells))
    item = bytearray(0x40)
    struct.pack_into("<II", item, 0x00, smap_va, 8)
    struct.pack_into("<HHHH", item, 0x0C, w, h, 3000, 2000)
    struct.pack_into("<HH", item, 0x20, 3000, 2000)
    mu.mem_write(item_va, bytes(item))
    ctrl = bytearray(0x820)
    struct.pack_into("<I", ctrl, 0x1D0, item_va)
    mu.mem_write(ctrl_va, bytes(ctrl))


def run_cp_tests(cp_img: bytes, manifest: dict) -> list[str]:
    passed = []
    stop = 0x20000100
    mu = _make_cp_uc(cp_img, manifest)

    # 1. mmu_unlock_stub args (ctx=0x01A93D44, va=0x00D02000, sz=0x1000, pa=0x00D02000, attr=0x0F, tlbi=1, ttb=-1)
    captured = {}

    def on_mmu_map(uc, addr, size, ud):
        sp = uc.reg_read(AR.UC_ARM_REG_SP)
        captured.update({
            "r0": uc.reg_read(AR.UC_ARM_REG_R0), "r1": uc.reg_read(AR.UC_ARM_REG_R1),
            "r2": uc.reg_read(AR.UC_ARM_REG_R2), "r3": uc.reg_read(AR.UC_ARM_REG_R3),
            "a4": struct.unpack("<I", uc.mem_read(sp + 0, 4))[0],
            "a5": struct.unpack("<I", uc.mem_read(sp + 4, 4))[0],
            "a6": struct.unpack("<i", uc.mem_read(sp + 8, 4))[0],
        })
        uc.reg_write(AR.UC_ARM_REG_R0, 0)
        uc.reg_write(AR.UC_ARM_REG_PC, uc.reg_read(AR.UC_ARM_REG_LR))

    hh = mu.hook_add(UC_HOOK_CODE, on_mmu_map, begin=0x0061A81C, end=0x0061A820)
    ici = mu.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: uc.reg_write(AR.UC_ARM_REG_PC, a + 4),
                      begin=CP_STUB + 0x44, end=CP_STUB + 0x4C)
    mu.reg_write(AR.UC_ARM_REG_LR, stop)
    mu.emu_start(CP_STUB, stop)
    mu.hook_del(hh)
    mu.hook_del(ici)
    assert captured == {
        "r0": 0x01A93D44, "r1": 0x00D02000, "r2": 0x1000, "r3": 0x00D02000,
        "a4": 0x0F, "a5": 1, "a6": -1,
    }, f"mmu_map args mismatch: {captured}"
    passed.append("cp_hooks_and_mmu_unlock_stub")

    def run_opd(gfw_aspect=2, exec_mode=1, run_state=2, bad_sa=False):
        smap_va, item_va, ctrl_va = 0x20020000, 0x20030000, 0x20040000
        _fill_smap(mu, smap_va, item_va, ctrl_va)
        if bad_sa:
            mu.mem_write(item_va + 4, struct.pack("<I", 0x99))
        mu.mem_write(OPD_RUN_STATE_VA, struct.pack("<I", run_state))
        mu.mem_write(OPD_SCALE_B2C_VA, struct.pack("<H", 113))
        mu.mem_write(VFX_HIST_CONT_VA, struct.pack("<I", 1))
        mu.mem_write(CP_GFW_ASPECT_VA, struct.pack("<I", gfw_aspect))
        mu.mem_write(CP_GFW_EXEC_MODE_VA, struct.pack("<I", exec_mode))
        mu.reg_write(AR.UC_ARM_REG_R5, ctrl_va)
        mu.reg_write(AR.UC_ARM_REG_R4, 0x77)
        mu.reg_write(AR.UC_ARM_REG_SP, 0x20010000)
        mu.reg_write(AR.UC_ARM_REG_LR, stop | 1)
        mu.emu_start(0x0030398C | 1, 0x00303990, count=200000)
        assert mu.mem_read(ctrl_va + 0x7E8, 1) == b"\x77"

    def run_notify(run_state=2):
        y_va, pkt_va = 0x20050000, 0x20060000
        mu.mem_write(OPD_RUN_STATE_VA, struct.pack("<I", run_state))
        y_src = b"".join(struct.pack("<H", i * 3) for i in range(128))
        mu.mem_write(y_va, y_src)
        mu.mem_write(pkt_va, b"\xAA" * 0x410)
        mu.reg_write(AR.UC_ARM_REG_R0, y_va)
        mu.reg_write(AR.UC_ARM_REG_R11, pkt_va)
        mu.reg_write(AR.UC_ARM_REG_SP, 0x20010000)
        mu.reg_write(AR.UC_ARM_REG_LR, stop | 1)
        mu.emu_start(0x001B8106 | 1, 0x001B811A, count=200000)
        pkt = bytes(mu.mem_read(pkt_va, 0x40A))
        assert pkt[0x0A:0x10A] == y_src
        return pkt[0x10A:0x40A]

    # 2. OPD publish + WFM3 notify pack + clip/crush flags
    run_opd(gfw_aspect=2, exec_mode=1)
    t = run_notify()
    magic, seq, cols, bins, flags, active_rows, cs, ce, peak, floor, aspect_id, orient = struct.unpack_from("<IHBBBBBBBBBB", t, 0)
    assert magic == WFM2_MAGIC and cols == 48 and bins == 89 and aspect_id == 0 and orient == 0
    assert (flags & (WFM2_FLAG_VALID | WFM2_FLAG_CLIP_HI | WFM2_FLAG_CRUSH_LO)) == (WFM2_FLAG_VALID | WFM2_FLAG_CLIP_HI | WFM2_FLAG_CRUSH_LO)
    assert peak == 100 and floor == 0 and cs == 0 and ce == 48 and active_rows == 30
    assert t[748:] == b"\x00" * 20
    passed.append("cp_opd_publish_and_wfm3_pack")

    # 3. All 4 native still aspects + movie 16:9
    for gfw, mode, exp_aid, exp_crop in [
        (0, 1, 2, True), (1, 1, 1, True), (2, 1, 0, False), (3, 1, 3, True),
        (2, 2, 2, True), (2, 3, 2, True),
    ]:
        run_opd(gfw_aspect=gfw, exec_mode=mode)
        tt = run_notify()
        assert tt[14] == exp_aid and bool(tt[8] & WFM2_FLAG_ASPECT_CROPPED) == exp_crop
    passed.append("cp_native_aspects_still_and_movie")

    # 4. VSYNC arm override @ 0x00BC7544
    for cont, ilace, r5, r1, exp in [(1, 0, 0, 0, 1), (0, 0, 0, 0, 0), (1, 1, 0, 0, 0), (0, 1, 1, 0, 1)]:
        mu.mem_write(VFX_HIST_CONT_VA, struct.pack("<I", cont))
        mu.mem_write(VFX_HIST_INTERLACE_VA, struct.pack("<I", ilace))
        mu.reg_write(AR.UC_ARM_REG_R4, 0x99)
        mu.reg_write(AR.UC_ARM_REG_R5, r5)
        mu.reg_write(AR.UC_ARM_REG_R1, r1)
        mu.reg_write(AR.UC_ARM_REG_SP, 0x20010000)
        mu.emu_start(0x00BC7544 | 1, 0x00BC7548, count=10000)
        assert mu.reg_read(AR.UC_ARM_REG_R4) == exp
    passed.append("cp_vsync_arm_override")

    # 5. VDF div clamp @ 0x006D242A
    for val, exp in [(0, 0), (1, 1), (2, 2), (5, 2)]:
        mu.mem_write(0x200701CD, b"\x5A")
        mu.reg_write(AR.UC_ARM_REG_R5, val)
        mu.reg_write(AR.UC_ARM_REG_R9, 0x20070000)
        mu.reg_write(AR.UC_ARM_REG_LR, stop | 1)
        mu.emu_start(0x006D242A | 1, 0x006D242E, count=1000)
        assert mu.reg_read(AR.UC_ARM_REG_R5) == exp and mu.reg_read(AR.UC_ARM_REG_R0) == 0x5A
    passed.append("cp_vdf_div_clamp")

    # 6. Stale tick auto-zero
    for _ in range(8):
        tt = run_notify()
    assert tt == b"\x00" * 768
    passed.append("cp_stale_tick_auto_zero")

    # 7. Orient RX hook @ 0x004B3AC6 (valid CW90/CCW90 + rejected bad packets)
    def send_orient(msg: bytes, src: int):
        msg_va = 0x20080010
        mu.mem_write(msg_va - 8, struct.pack("<I", len(msg)))
        mu.mem_write(msg_va, msg)
        mu.reg_write(AR.UC_ARM_REG_R6, msg_va)
        mu.reg_write(AR.UC_ARM_REG_R5, src)
        mu.reg_write(AR.UC_ARM_REG_SP, 0x20010000)
        fh, ch = [False], [False]
        h1 = mu.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: (fh.__setitem__(0, True), uc.emu_stop()), begin=0x004B3B36, end=0x004B3B38)
        h2 = mu.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: (ch.__setitem__(0, True), uc.emu_stop()), begin=0x004B3ACA, end=0x004B3ACC)
        mu.emu_start(0x004B3AC6 | 1, stop, count=20000)
        mu.hook_del(h1)
        mu.hook_del(h2)
        return fh[0], ch[0]

    for orient in (1, 2):
        pkt = struct.pack("<BBBBII", 0xE8, 1, orient, orient ^ WFM2_IPC_XOR, WFM2_IPC_MAGIC, WFM2_IPC_MAGIC ^ orient)
        f_hit, c_hit = send_orient(pkt, WFM2_IPC_SRC)
        assert f_hit and not c_hit
        run_opd()
        assert run_notify()[15] == orient
    assert send_orient(b"\x99" + b"\x00" * 11, WFM2_IPC_SRC) == (False, True)
    assert send_orient(struct.pack("<BBBBII", 0xE8, 1, 0, 0x5A, WFM2_IPC_MAGIC, WFM2_IPC_MAGIC), 0x12345678) == (False, True)
    passed.append("cp_orient_rx_and_portrait_rotate")

    # 8. Negative guards
    run_opd(bad_sa=True)
    assert run_notify(run_state=0) == b"\x00" * 768
    passed.append("cp_negative_guards")
    return passed


def run_ap_tests(ap_img: bytes, manifest: dict, aslr_base: int) -> list[str]:
    passed = []
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    ap_bin = (OUT / manifest["ap"]["bin"]).read_bytes()
    env_off = int(manifest["ap"]["env_offset"], 16)
    tot_memsz = (manifest["ap"]["total_memsz"] + 0xFFF) & ~0xFFF
    body_base = aslr_base + 0x40000000
    mu.mem_map(body_base, tot_memsz)
    mu.mem_write(body_base, ap_bin)

    e_phoff = struct.unpack_from("<Q", ap_img, 32)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", ap_img, 54)
    segs = [struct.unpack_from("<IIQQQQQQ", ap_img, e_phoff + k * e_phentsize) for k in range(e_phnum)]

    def v2o(va: int) -> int:
        for pt, fl, off, v, p, fsz, msz, al in segs:
            if pt == 1 and v <= va < v + fsz:
                return off + (va - v)
        raise RuntimeError(hex(va))

    mapped = set()

    def ensure_pg(va: int):
        pg = va & ~0xFFF
        if pg not in mapped:
            mu.mem_map(pg, 0x1000)
            mapped.add(pg)

    for h in manifest["ap"]["hooks"]:
        va_off = int(h["va"], 16)
        va = aslr_base + va_off
        ensure_pg(va)
        assert ap_img[v2o(va_off):v2o(va_off) + 4].hex() == h["old_hex"]
        mu.mem_write(va, bytes.fromhex(h["new_hex"]))
        r_va = aslr_base + int(h["relay_va"], 16)
        ensure_pg(r_va)
        mu.mem_write(r_va, struct.pack("<IIQ", 0x58000050, 0xD61F0200, body_base + int(h["vec_offset"], 16)))

    # Map stock epilogues for lcd_disp (0x020E39B0) and evf_disp (0x020F45B0)!
    for ep_off in (0x020E39B0, 0x020F45B0):
        ep_va = aslr_base + ep_off
        ensure_pg(ep_va)
        mu.mem_write(ep_va, ap_img[v2o(ep_off):v2o(ep_off) + 16])

    dir_va = aslr_base + int(manifest["ap"]["appfw_offsets"]["direction_ptr"], 16)
    map_va = aslr_base + int(manifest["ap"]["appfw_offsets"]["mapping_ptr"], 16)
    ensure_pg(dir_va)
    ensure_pg(map_va)
    stub_base = aslr_base + 0x20000000
    mu.mem_map(stub_base, 0x1000)
    mu.mem_map(0x30000000, 0x00200000)
    mu.reg_write(A64.UC_ARM64_REG_SP, 0x30040000)
    mu.reg_write(A64.UC_ARM64_REG_CPACR_EL1, 3 << 20)
    stop = 0x30000100

    names = [
        "plt_memcpy", "plt_init_sprite", "plt_vec2_init", "plt_set_rect_pos",
        "plt_set_rect_size", "plt_ccolor_init", "plt_set_rect_color",
        "plt_osal_alloc", "plt_osal_send", "plt_osal_free", "plt_osal_set_src",
        "native_setup_cont", "native_update_cont",
    ]
    stubs = {nm: stub_base + i * 16 for i, nm in enumerate(names)}
    for a in stubs.values():
        mu.mem_write(a, struct.pack("<I", 0xD65F03C0))

    env_va = body_base + env_off
    mu.mem_write(env_va, struct.pack(
        "<IIIIQQQQQQQQQQQQQQQQQ",
        0x31454657, 1, 0, 0, dir_va, map_va, stubs["native_setup_cont"], stubs["native_update_cont"],
        stubs["plt_memcpy"], stubs["plt_init_sprite"], stubs["plt_vec2_init"],
        stubs["plt_set_rect_pos"], stubs["plt_set_rect_size"],
        stubs["plt_ccolor_init"], stubs["plt_set_rect_color"],
        stubs["plt_osal_alloc"], stubs["plt_osal_send"],
        stubs["plt_osal_free"], stubs["plt_osal_set_src"],
        aslr_base + 0x020E39B0, aslr_base + 0x020F45B0,
    ))

    st = {"memcpy": 0, "init": 0, "rects": 0, "max_idx": -1, "ns": 0, "nu": 0, "icons": [], "ipc": [], "src": None}

    def on_stub(uc, addr, size, ud):
        nm = next((k for k, v in stubs.items() if v == addr), None)
        if nm == "plt_memcpy":
            d, s, l = uc.reg_read(A64.UC_ARM64_REG_X0), uc.reg_read(A64.UC_ARM64_REG_X1), uc.reg_read(A64.UC_ARM64_REG_X2)
            uc.mem_write(d, bytes(uc.mem_read(s, l)))
            st["memcpy"] += 1
        elif nm == "plt_init_sprite":
            spr, cnt = uc.reg_read(A64.UC_ARM64_REG_X1), uc.reg_read(A64.UC_ARM64_REG_X2) & 0xFFFF
            st["init"] += 1
            st["rects"] = cnt
            uc.mem_write(spr + 0xD0, struct.pack("<Q", 0x30100000))
            uc.mem_write(spr + 0xD8, struct.pack("<I", (cnt << 16) | cnt))
        elif nm == "plt_vec2_init":
            uc.mem_write(uc.reg_read(A64.UC_ARM64_REG_X0),
                         struct.pack("<II", uc.reg_read(A64.UC_ARM64_REG_S0) & 0xFFFFFFFF,
                                     uc.reg_read(A64.UC_ARM64_REG_S1) & 0xFFFFFFFF))
        elif nm in ("plt_set_rect_pos", "plt_set_rect_size"):
            idx = uc.reg_read(A64.UC_ARM64_REG_X1) & 0xFFFF
            if idx > st["max_idx"]:
                st["max_idx"] = idx
        elif nm == "plt_ccolor_init":
            uc.mem_write(uc.reg_read(A64.UC_ARM64_REG_X0), struct.pack(
                "<BBBB4x", uc.reg_read(A64.UC_ARM64_REG_X1) & 0xFF, uc.reg_read(A64.UC_ARM64_REG_X2) & 0xFF,
                uc.reg_read(A64.UC_ARM64_REG_X3) & 0xFF, uc.reg_read(A64.UC_ARM64_REG_X4) & 0xFF))
        elif nm == "plt_osal_alloc":
            uc.mem_write(uc.reg_read(A64.UC_ARM64_REG_X1), struct.pack("<Q", 0x30080000))
            uc.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif nm == "plt_osal_set_src":
            st["src"] = uc.reg_read(A64.UC_ARM64_REG_X1) & 0xFFFFFFFF
        elif nm == "plt_osal_send":
            st["ipc"].append((uc.reg_read(A64.UC_ARM64_REG_X0) & 0xFFFFFFFF, st["src"],
                              bytes(uc.mem_read(uc.reg_read(A64.UC_ARM64_REG_X1), 12))))
            uc.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif nm == "plt_osal_free":
            uc.reg_write(A64.UC_ARM64_REG_X0, 0)
        elif nm == "native_setup_cont":
            st["ns"] += 1
            uc.reg_write(A64.UC_ARM64_REG_PC, stop)
            return
        elif nm == "native_update_cont":
            st["nu"] += 1
            uc.reg_write(A64.UC_ARM64_REG_PC, stop)
            return
        uc.reg_write(A64.UC_ARM64_REG_PC, uc.reg_read(A64.UC_ARM64_REG_X30))

    mu.hook_add(UC_HOOK_CODE, on_stub, begin=stub_base, end=stub_base + 0x1000)

    vt_noop, vt_icon = stub_base + 0x200, stub_base + 0x208
    mu.mem_write(vt_noop, struct.pack("<I", 0xD65F03C0))
    mu.mem_write(vt_icon, struct.pack("<I", 0xD65F03C0))
    mu.hook_add(UC_HOOK_CODE, lambda uc, a, s, u: (st["icons"].append(uc.reg_read(A64.UC_ARM64_REG_X1) & 0xFFFFFFFF),
                                                   uc.reg_write(A64.UC_ARM64_REG_PC, uc.reg_read(A64.UC_ARM64_REG_X30))),
                begin=vt_icon, end=vt_icon + 4)
    vh_vt, icon_vt = 0x30050000, 0x30050100
    mu.mem_write(vh_vt + 0x40, struct.pack("<Q", vt_noop))
    mu.mem_write(vh_vt + 0x58, struct.pack("<Q", vt_noop))
    mu.mem_write(icon_vt + 0x30, struct.pack("<Q", vt_icon))

    def mk_widget(gi: int) -> int:
        vh = 0x30060000
        td = vh + 0x670
        ic = td - 0x360
        mu.mem_write(vh, struct.pack("<Q", vh_vt))
        mu.mem_write(vh + 0x1F0, struct.pack("<ii", 250, 120))
        mu.mem_write(vh + 0x208, struct.pack("<I", gi))
        mu.mem_write(ic, struct.pack("<Q", icon_vt))
        mu.mem_write(ic + 0x204, b"\x01")
        mu.mem_write(ic + 0x214, struct.pack("<i", 1))
        mu.mem_write(td, struct.pack("<Q", vh_vt))
        mu.mem_write(td + 0x1F0, struct.pack("<iiii", 0, 0, 217, 101))
        mu.mem_write(td + 0x210, struct.pack("<Q", 0x30070000))
        mu.mem_write(td + 0x218 + 0xD0, struct.pack("<QQ", 0, 0))
        return td

    def mk_wfm3(seq: int, aid: int = 0) -> bytes:
        wf = bytearray(748)
        struct.pack_into("<IHBBBBBBBBBB", wf, 0, WFM2_MAGIC, seq, 48, 89,
                         WFM2_FLAG_VALID | WFM2_FLAG_CLIP_HI | WFM2_FLAG_CRUSH_LO,
                         30, 0, 48, 100, 0, aid, 0)
        wf[0x10] = 0x0F
        wf[0x16] = 0xF0
        for c in range(48):
            bit = 40 + (c % 20)
            wf[0x1C + c * 15 + (bit >> 3)] |= 1 << (bit & 7)
        return bytes(wf)

    def send_notify(wf_b: bytes):
        pkt = bytearray(0x40A)
        struct.pack_into("<HH", pkt, 4, 0x040A, 0)
        pkt[0x0A:0x10A] = b"\x33" * 0x100
        pkt[0x10A:0x10A + len(wf_b)] = wf_b
        mu.mem_write(0x30090000, bytes(pkt))
        mu.reg_write(A64.UC_ARM64_REG_X0, 0x30091000)
        mu.reg_write(A64.UC_ARM64_REG_X1, 0x3009000A)
        mu.reg_write(A64.UC_ARM64_REG_X2, 0x100)
        mu.reg_write(A64.UC_ARM64_REG_X30, stop)
        mu.reg_write(A64.UC_ARM64_REG_SP, 0x30040000)
        mu.emu_start(aslr_base + 0x034F384C, aslr_base + 0x034F3850, count=200000)
        assert bytes(mu.mem_read(0x30091000, 0x100)) == b"\x33" * 0x100

    # 1. Relay + on_notify
    send_notify(mk_wfm3(1))
    assert st["memcpy"] >= 2
    passed.append(f"ap_relay_and_on_notify@{aslr_base:#x}")

    # 2. Playback bypass 5..8
    for gi in (5, 6, 7, 8):
        td = mk_widget(gi)
        ps, pu = st["ns"], st["nu"]
        mu.reg_write(A64.UC_ARM64_REG_X0, td)
        mu.reg_write(A64.UC_ARM64_REG_X30, stop)
        mu.reg_write(A64.UC_ARM64_REG_SP, 0x30040000)
        mu.emu_start(aslr_base + 0x017E93EC, stop, count=100000)
        mu.reg_write(A64.UC_ARM64_REG_X0, td)
        mu.reg_write(A64.UC_ARM64_REG_X30, stop)
        mu.reg_write(A64.UC_ARM64_REG_SP, 0x30040000)
        mu.emu_start(aslr_base + 0x017E94C4, stop, count=100000)
        assert st["ns"] == ps + 1 and st["nu"] == pu + 1 and st["init"] == 0
    passed.append(f"ap_playback_bypass_5_8@{aslr_base:#x}")

    # 3. LiveView setup + update across native aspects
    td = mk_widget(0)
    mu.reg_write(A64.UC_ARM64_REG_X0, td)
    mu.reg_write(A64.UC_ARM64_REG_X30, stop)
    mu.reg_write(A64.UC_ARM64_REG_SP, 0x30040000)
    mu.emu_start(aslr_base + 0x017E93EC, stop, count=500000)
    assert st["init"] == 1 and st["rects"] == WFM2_TOTAL_RECTS and st["icons"][-1] == 3
    for seq, aid in enumerate((0, 1, 2, 3), start=2):
        send_notify(mk_wfm3(seq, aid))
        mu.reg_write(A64.UC_ARM64_REG_X0, td)
        mu.reg_write(A64.UC_ARM64_REG_X30, stop)
        mu.reg_write(A64.UC_ARM64_REG_SP, 0x30040000)
        mu.emu_start(aslr_base + 0x017E94C4, stop, count=500000)
    assert 0 < st["max_idx"] < WFM2_TOTAL_RECTS
    passed.append(f"ap_liveview_draw_aspects@{aslr_base:#x}")

    # 4. Flip-screen mirror IPC
    mu.mem_write(dir_va, struct.pack("<I", 1))
    mu.mem_write(map_va, struct.pack("<I", 4))
    send_notify(mk_wfm3(10))
    mu.reg_write(A64.UC_ARM64_REG_X0, td)
    mu.reg_write(A64.UC_ARM64_REG_X30, stop)
    mu.reg_write(A64.UC_ARM64_REG_SP, 0x30040000)
    mu.emu_start(aslr_base + 0x017E94C4, stop, count=500000)
    q, src, pl = st["ipc"][-1]
    tag, ver, ori, chk, mgc, tok = struct.unpack("<BBBBII", pl)
    assert q == WFM2_IPC_Q and src == WFM2_IPC_SRC and tag == 0xE8 and ori == 2 and chk == (2 ^ WFM2_IPC_XOR) and mgc == WFM2_IPC_MAGIC and tok == (WFM2_IPC_MAGIC ^ 2)
    passed.append(f"ap_flip_mirror_wfmo_ipc@{aslr_base:#x}")

    # 5. Hot toggle ON -> OFF -> ON
    mu.mem_write(env_va + 0x08, struct.pack("<I", 1))
    ps = st["ns"]
    mu.reg_write(A64.UC_ARM64_REG_X0, td)
    mu.reg_write(A64.UC_ARM64_REG_X30, stop)
    mu.reg_write(A64.UC_ARM64_REG_SP, 0x30040000)
    mu.emu_start(aslr_base + 0x017E93EC, stop, count=200000)
    assert st["ns"] == ps + 1 and st["icons"][-1] == 2
    mu.mem_write(env_va + 0x08, struct.pack("<I", 0))
    mu.reg_write(A64.UC_ARM64_REG_X0, td)
    mu.reg_write(A64.UC_ARM64_REG_X30, stop)
    mu.reg_write(A64.UC_ARM64_REG_SP, 0x30040000)
    mu.emu_start(aslr_base + 0x017E93EC, stop, count=500000)
    assert st["icons"][-1] == 3
    passed.append(f"ap_hot_toggle_on_off_on@{aslr_base:#x}")

    # 6. LCD (0x020E39D0, 5-col x19-x0==30, epilogue 0x020E39B0) & EVF (0x020F4604, 8-col w1==5, epilogue 0x020F45B0)
    tbl = bytearray(128)
    tbl[30 + 3] = 0
    tbl[25 + 3] = 7
    tbl[5 * 8 + 3] = 0
    tbl[4 * 8 + 3] = 9
    mu.mem_write(0x300A0000, bytes(tbl))

    def call_lcd(off_row: int) -> int:
        # Simulate caller frame for epilogue ldp x19,x20,[sp,#0x10]; ldr x21,[sp,#0x20]; ldp x29,x30,[sp],#0x30; ret
        sp0 = 0x30040000 - 0x30
        mu.mem_write(sp0, struct.pack("<QQQQQQ", 0x1111, stop, 0x2222, 0x3333, 0x4444, 0))
        mu.reg_write(A64.UC_ARM64_REG_SP, sp0)
        mu.reg_write(A64.UC_ARM64_REG_X0, 0x300A0000)
        mu.reg_write(A64.UC_ARM64_REG_X19, 0x300A0000 + off_row)
        mu.emu_start(aslr_base + 0x020E39D0, stop, count=1000)
        assert mu.reg_read(A64.UC_ARM64_REG_SP) == 0x30040000
        assert mu.reg_read(A64.UC_ARM64_REG_X19) == 0x2222
        assert mu.reg_read(A64.UC_ARM64_REG_X21) == 0x4444
        return mu.reg_read(A64.UC_ARM64_REG_W0)

    def call_evf(w1_v: int) -> int:
        # Simulate caller frame for epilogue ldp x19,x20,[sp,#0x10]; ldp x29,x30,[sp],#0x20; ret
        sp0 = 0x30040000 - 0x20
        mu.mem_write(sp0, struct.pack("<QQQQ", 0x5555, stop, 0x6666, 0x7777))
        mu.reg_write(A64.UC_ARM64_REG_SP, sp0)
        mu.reg_write(A64.UC_ARM64_REG_X0, 0x300A0000)
        mu.reg_write(A64.UC_ARM64_REG_X1, w1_v)
        mu.emu_start(aslr_base + 0x020F4604, stop, count=1000)
        assert mu.reg_read(A64.UC_ARM64_REG_SP) == 0x30040000
        assert mu.reg_read(A64.UC_ARM64_REG_X19) == 0x6666
        assert mu.reg_read(A64.UC_ARM64_REG_X20) == 0x7777
        return mu.reg_read(A64.UC_ARM64_REG_W0)

    mu.mem_write(env_va + 0x0C, struct.pack("<I", 0))
    assert call_lcd(30) == 0 and call_lcd(25) == 7
    assert call_evf(5) == 0 and call_evf(4) == 9
    mu.mem_write(env_va + 0x0C, struct.pack("<I", 1))
    assert call_lcd(30) == 1 and call_lcd(25) == 7
    assert call_evf(5) == 1 and call_evf(4) == 9
    passed.append(f"ap_lcd_evf_level_overlay@{aslr_base:#x}")
    return passed


def run_ct6_refusal_tests(manifest: dict) -> list[str]:
    """Static + contract CT6 refusal checks on built libJit_a7cii_wfm2_{apply,putback}.so."""
    passed = []
    from elftools.elf.elffile import ELFFile

    allowed_imports = {"_Z9dmm_allocjPj", "_Z8dmm_freej", "sen_dma_transfer"}
    banned_tokens = (b"/setting", b"Backup.bin", b"mkdosfs", b"/dev/nflash", b"/dev/mmcb", b"ld.so.preload", b"system", b"popen")
    for so_name in ("libJit_a7cii_wfm2_apply.so", "libJit_a7cii_wfm2_putback.so"):
        p = OUT / so_name
        data = p.read_bytes()
        assert len(data) <= 65520, f"{so_name} too large: {len(data)}"
        for tok in banned_tokens:
            assert tok not in data, f"Forbidden token {tok!r} in {so_name}"
        elf = ELFFile(io.BytesIO(data))
        assert elf["e_machine"] == "EM_AARCH64"
        dynsym = elf.get_section_by_name(".dynsym")
        undefs = {s.name for s in dynsym.iter_symbols() if s["st_shndx"] == "SHN_UNDEF" and s.name}
        assert undefs <= allowed_imports, f"{so_name} unexpected imports: {undefs}"
        assert b"REFUSED: cp hook guard mismatch" in data
        assert b"REFUSED: ap hook guard mismatch" in data
        if "apply" in so_name:
            assert b"REFUSED: cp cave not pure zero" in data
            assert b"REFUSED: ap relay cave not pure zero" in data
            assert b"REFUSED: cp mmu unlock not yet callable" in data
        vs = elf.get_section_by_name(".gnu.version_r")
        if vs:
            for _, aux in vs.iter_versions():
                for a in aux:
                    nm = a.name
                    if nm.startswith("GLIBC_"):
                        ver = tuple(int(x) for x in nm[6:].split("."))
                        assert ver <= (2, 17), f"{so_name} requires {nm} > GLIBC_2.17"
        passed.append(f"ct6_helper_static_refusal_{so_name}")
    apply_b = (OUT / "libJit_a7cii_wfm2_apply.so").read_bytes()
    pb_b = (OUT / "libJit_a7cii_wfm2_putback.so").read_bytes()
    for h in manifest["cp"]["hooks"] + manifest["ap"]["hooks"]:
        ob = bytes.fromhex(h["old_hex"])
        nb = bytes.fromhex(h["new_hex"])
        assert ob in apply_b and ob in pb_b and nb in pb_b, f"Missing hook bytes {h['name']}"
    passed.append("ct6_helper_embedded_guards_match_manifest")
    return passed


def run_all(cp_path: Path, ap_path: Path) -> list[str]:
    manifest = json.loads((OUT / "waveform2_a7cii_v1.json").read_text())
    cp_img = cp_path.read_bytes()
    ap_img = ap_path.read_bytes()
    res = []
    res.extend(run_cp_tests(cp_img, manifest))
    for base in (0x7000000000, 0x7F12340000):
        res.extend(run_ap_tests(ap_img, manifest, base))
    res.extend(run_ct6_refusal_tests(manifest))
    banned = (b"/Us" + b"ers/", b".para" + b"dev", b"D08D601F" + b"53D9")
    for p in OUT.iterdir():
        if p.is_file():
            d = p.read_bytes()
            for tok in banned:
                assert tok not in d, f"Leak {tok!r} in {p.name}"
    res.append("zero_leaks_and_zero_flash_manifest")
    return res


def main() -> int:
    res = run_all(Path(os.environ["A7CII_CPAPP_B"]), Path(os.environ["A7CII_APPFW_SO"]))
    for r in res:
        print(f"PASS: {r}")
    print(f"TOTAL: {len(res)}/{len(res)} PASS (OFFLINE-EMULATED ONLY — not yet tested on physical hardware)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
