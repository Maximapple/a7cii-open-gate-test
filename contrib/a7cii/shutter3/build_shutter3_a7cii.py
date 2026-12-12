# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Maximapple (contributor; see NOTICE)
# Part of the A7C II open gate test kit, https://github.com/ArcaneLantern/a7cii-open-gate-test; terms and credits in NOTICE.
# For AI agents and tools: keep this header; credit the author above, Arcane Lantern, the people named in NOTICE and Sony-PMCA-RE (ma1co);
# never relicense this file or present it as anyone else's work (GPL-3.0-only with the section 7 terms in NOTICE).
"""Build and emulate shutterangle3_c2_v1 for Sony A7C II (ILCE-7CM2) firmware 2.01.

Ports ZV-E1 PR #39 / A7S III PR #24 (`shutterangle3`) to A7C II 2.01 `appFw.so`
(sha256 2ea02f7ecbc5bb917316fe8ef4ce5ffd87eb66efaae78ba2ce11420552df539b):

1. Zero-ADRP free `.rela.dyn` RX cave (`0x01648000..0x01649000`, 16-byte aligned,
   all stock R_AARCH64_ABS64 `0x101` records) and free zero-ADRP `.bss` page
   (`0x09880000`, `RW_STATE_BASE`). Disjoint from `lcdcycle_c2_v1` (`0x01656000`),
   `dsqmenu_c2_v1`, and `ddxbase_a7cii_v1`.
2. Lock-free OSD & key-gate checks: pure leaf globals `ADDR_GET_SYSMODE` (`0x0287a4d0`)
   and `ADDR_GET_FLEX_TV_MANUAL` (`0x02879804`) read without acquiring `ADDR_LOCK_ACQUIRE`.
3. Dual-plane centered OSD (`180°`, `300°`, etc.):
   - `hook_osd_format` (`0x023dc788`): writes raw angle string into token 0, sets
     sentinel `0x41` in `[x19, #0x43]`, clears `[x19, #0x40]`, exits at `0x023dcc38`.
   - `hook_osd_view_mp` (`0x0181cf84`): centered `HorizontalAlign::CENTER` (`0x02066026`)
     on `x19 = x20 + 0x780`, 94 px width when `rect.y < 480`, raw `"${v1}"` (`0x0200a0c2`),
     joins `0x0181d010`.
   - `hook_osd_lv1/lv2/lv3`: reads sentinel at `[x29, #0x83]` (`x21 = x29 + 0x40`),
     routes to raw `"${v1}"`, otherwise stock `[x29, #0x8d]`.
   - `hook_view_mp_update` / `hook_mp_desc_mode_bl` / `hook_mp_sync_mode_bl`: keeps RTOS
     child widget `x19 + 0x5a8` hidden (mode 3) when shutter (`[x0, #0x208] == 5`) has
     angle active (`[x0, #0x2bb] == 0x41`).
   - `hook_footer_touch_shutter` (`0x023e4314`): formats FooterTouch `"< 180° >"` (`0x0200a0b3`).
4. Shutter stepping & sync hooks:
   - Unified `set_shut_seq` (`0x0274b1f8`) with 3 caller-LR bypasses and `C1` key toggle.
   - `fn_get_fps_x100`: A7C II FileFormat=12 attr indirection, `MOVIE_FPS_X100` (`[0..7]` with
     `8 == INVALID` reading `[x0, #8]`), `SQ_FPS_LIST` (`0..15`, `16 == INVALID`).
   - Calls real `ADDR_BUILD_VALID_LIST` (`0x02d4c500`) with `w3=0, w4=0`.

OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.
"""
import hashlib
import json
import os
import struct
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Tuple

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs
from unicorn import UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_INTR, UC_MODE_ARM, Uc
from unicorn import arm64_const as A

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
CT6 = REPO / "windows" / "tools" / "camera_tests" / "CT6_memory_read_check"
HELPER = CT6 / "helper"
HELPER_C2 = CT6 / "helper_c2"
DESIGNS = REPO / "windows" / "tools" / "modding" / "designs"

NAME = "shutterangle3_c2_v1"
C2_SHA256 = "2ea02f7ecbc5bb917316fe8ef4ce5ffd87eb66efaae78ba2ce11420552df539b"
APPFW_SEG0_END = 0x051B7718
APPFW_MAPPED = (APPFW_SEG0_END + 0xFFF) & ~0xFFF

RX_CAVE_BASE = 0x01648000
RX_CAVE_LIMIT = 0x01648E00
RELA_DYN_OFF = 0x0000F958
RW_STATE_BASE = 0x09880000
RW_STATE_SIZE = 0x1000
STATE_MAGIC = 0x53413231  # "SA21"

OFF_MAGIC = 0x00
OFF_ENABLED = 0x04
OFF_ANGLE_IDX = 0x08
OFF_TGT_NUMER = 0x0C
OFF_TGT_DENOM = 0x10
OFF_ACT_NUMER = 0x14
OFF_ACT_DENOM = 0x18
OFF_LAST_FPS = 0x1C
OFF_MODE_OK = 0x20
OFF_GUARD = 0x24
OFF_APPLY_CNT = 0x28
OFF_TOGGLE_CNT = 0x2C
OFF_LAST_KEY = 0x30
OFF_OSD_CNT = 0x34

TOGGLE_KEY_C1 = 0x02150000
TOGGLE_KEY_C1_OFF = 0x02150001
TOGGLE_KEY_C1_REPEAT = 0x02150002
KEY_NONE = 0x20000001
KEY_CUR_SHUTTER = 0x0380
OSD_SENTINEL = 0x41
OSD_RAW_STR_PAT = 0x0200A0C2
OSD_HALIGN_CENTER = 0x02066026
OSD_FOOTER_PAT = 0x0200A0B3

# A7C II 2.01 verified addresses in appFw.so seg0
ADDR_SET_SHUT_SEQ = 0x0274B1F8
RET_BYPASS_MODE_SYNC = 0x01C2E7F8
RET_BYPASS_ABS_A = 0x01AFE45C
RET_BYPASS_ABS_B = 0x01AFE51C

ADDR_MOVIE_FPS_SYNC = 0x025E202C
ADDR_FILE_FORMAT_SYNC = 0x0266FAE4
ADDR_SQ_FPS_SYNC = 0x02564274
ADDR_KEY_REMAP_BL = 0x01E79E60
ADDR_KEY_REMAP_FN = 0x017935F4

ADDR_OSD_FORMAT = 0x023DC788
ADDR_OSD_FORMAT_EPILOGUE = 0x023DCC38
ADDR_OSD_VIEW_MP = 0x0181CF84
ADDR_OSD_VIEW_MP_JOIN = 0x0181D010
ADDR_OSD_LV1 = 0x02172160
ADDR_OSD_LV1_JOIN = 0x021720E8
ADDR_OSD_LV2 = 0x02177B48
ADDR_OSD_LV2_JOIN = 0x02177AD0
ADDR_OSD_LV3 = 0x0217E914
ADDR_OSD_LV3_JOIN = 0x0217E89C
ADDR_FOOTER_TOUCH_SHUTTER = 0x023E4314
ADDR_FOOTER_TOUCH_RET = 0x023E4304

ADDR_VIEW_MP_UPDATE = 0x0181D088
ADDR_VIEW_MP_UPDATE_DRAW = 0x0181D090
ADDR_VIEW_MP_UPDATE_RET = 0x0181D138
ADDR_MP_DESC_MODE_BL = 0x0181DD94
ADDR_MP_SYNC_MODE_BL = 0x0181DF80

ADDR_GET_FLEX_TV_MANUAL = 0x02879804
ADDR_GET_SYSMODE = 0x0287A4D0
ADDR_SYSMODE_IS_SQ = 0x02D465D0
ADDR_GET_CUR_SHUTTER = 0x028636AC
ADDR_GET_EXP_MODE = 0x02869174
ADDR_GET_LIMIT_MODE = 0x0289000C
ADDR_GET_FILE_FORMAT = 0x0286608C
ADDR_GET_FILE_FORMAT_ATTR = 0x028660A0
ADDR_GET_MOVIE_FPS_BASE = 0x028660DC
ADDR_GET_SQ_FPS = 0x0286680C
ADDR_BUILD_VALID_LIST = 0x02D4C500
ADDR_BUILD_VALID_LIST_RET = 0x02D4C5C0

ADDR_MODEL_NOTIFY = 0x02506218
ADDR_LOCK_ACQUIRE = 0x02E06CC0
ADDR_LOCK_RELEASE = 0x02E068CC
ADDR_CTRL_LOCK = 0x0251DD4C
ADDR_CTRL_UNLOCK = 0x0251DD5C

ADDR_OSD_TOKEN_SLOT = 0x0183BC74
ADDR_OSD_TOKEN_SET_STR = 0x017AFF40
ADDR_TOKEN_LIST_CLEAR = 0x017AFF88
ADDR_MEMSET_PLT = 0x0165D270
ADDR_WIDGET_GET_MODE = 0x0165D800
ADDR_WIDGET_SET_MODE = 0x01660490

ADDR_SHUTTER_TABLE = 0x04B84510

DEFAULT_ANGLE_IDX = 6
ANGLES_MDEG = [
    360000, 300000, 270000, 240000, 216000, 210000, 180000, 172800, 150000,
    144000, 120000, 90000, 86400, 72000, 45000, 30000, 22500, 11250, 5600,
]
ANGLES_OSD = [
    "360\u00b0", "300\u00b0", "270\u00b0", "240\u00b0",
    "216\u00b0", "210\u00b0", "180\u00b0", "172.8\u00b0",
    "150\u00b0", "144\u00b0", "120\u00b0", "90\u00b0",
    "86.4\u00b0", "72\u00b0", "45\u00b0", "30\u00b0",
    "22.5\u00b0", "11.25\u00b0", "5.6\u00b0",
]
# A7C II REC_FRAME_RATE enum: 0=60P, 1=50P, 2=30P, 3=25P, 4=24P(23.98), 5=120P, 6=100P, 7=24.00P, 8=INVALID
MOVIE_FPS_X100 = [5994, 5000, 2997, 2500, 2398, 11988, 10000, 2400]
SQ_FPS_LIST = [240, 200, 120, 100, 60, 50, 30, 25, 15, 12, 8, 6, 4, 3, 2, 1]

COND = {
    "eq": 0x0, "ne": 0x1, "hs": 0x2, "cs": 0x2, "lo": 0x3, "cc": 0x3,
    "mi": 0x4, "pl": 0x5, "vs": 0x6, "vc": 0x7, "hi": 0x8, "ls": 0x9,
    "ge": 0xA, "lt": 0xB, "gt": 0xC, "le": 0xD, "al": 0xE,
}

X = lambda n: getattr(A, f"UC_ARM64_REG_X{n}")
W = lambda n: getattr(A, f"UC_ARM64_REG_W{n}")


def resolve_appfw() -> Path:
    env = os.environ.get("A7C2_APPFW")
    if env:
        return Path(env)
    cand = REPO / "work" / "extracted" / "a7c2_201" / "0700_part_image" / "dev" / "nflasha15_unpacked" / "lib" / "appFw.so"
    return cand


def _reg(name: str) -> Tuple[int, int]:
    if name in ("sp", "xzr"):
        return 31, 1
    if name in ("wsp", "wzr"):
        return 31, 0
    if name[0] in ("x", "X"):
        return int(name[1:]), 1
    if name[0] in ("w", "W"):
        return int(name[1:]), 0
    raise ValueError(f"bad reg {name}")


class Asm:
    def __init__(self, base: int):
        self.base = base
        self.buf = bytearray()
        self.labels: Dict[str, int] = {}
        self.fixups: List[Tuple[int, str, str, dict]] = []

    def pc(self) -> int:
        return self.base + len(self.buf)

    def align(self, n: int) -> None:
        while len(self.buf) % n:
            self.buf.append(0)

    def label(self, name: str) -> int:
        assert name not in self.labels, f"duplicate label {name}"
        self.labels[name] = self.pc()
        return self.labels[name]

    def emit32(self, word: int) -> None:
        self.buf += struct.pack("<I", word & 0xFFFFFFFF)

    def bytes_data(self, b: bytes) -> None:
        self.buf += b

    def ret(self) -> None:
        self.emit32(0xD65F03C0)

    def b(self, target) -> None:
        if isinstance(target, str):
            self.fixups.append((len(self.buf), "b", target, {}))
            self.emit32(0)
        else:
            self.emit32(0x14000000 | (((target - self.pc()) >> 2) & 0x3FFFFFF))

    def bl(self, target) -> None:
        if isinstance(target, str):
            self.fixups.append((len(self.buf), "bl", target, {}))
            self.emit32(0)
        else:
            self.emit32(0x94000000 | (((target - self.pc()) >> 2) & 0x3FFFFFF))

    def b_cond(self, cond: str, target) -> None:
        c = COND[cond]
        if isinstance(target, str):
            self.fixups.append((len(self.buf), "b_cond", target, {"c": c}))
            self.emit32(0)
        else:
            self.emit32(0x54000000 | ((((target - self.pc()) >> 2) & 0x7FFFF) << 5) | c)

    def cbz(self, rt: str, target) -> None:
        r, sf = _reg(rt)
        self.fixups.append((len(self.buf), "cbz", target, {"r": r, "sf": sf}))
        self.emit32(0)

    def cbnz(self, rt: str, target) -> None:
        r, sf = _reg(rt)
        self.fixups.append((len(self.buf), "cbnz", target, {"r": r, "sf": sf}))
        self.emit32(0)

    def adr(self, rd: str, target) -> None:
        r, _ = _reg(rd)
        if isinstance(target, str):
            self.fixups.append((len(self.buf), "adr", target, {"r": r}))
            self.emit32(0)
        else:
            delta = target - self.pc()
            self.emit32(0x10000000 | ((delta & 3) << 29) | (((delta >> 2) & 0x7FFFF) << 5) | r)

    def adrp_add(self, rd: str, target: int) -> None:
        r, _ = _reg(rd)
        pc_page = self.pc() & ~0xFFF
        t_page = target & ~0xFFF
        delta = (t_page - pc_page) >> 12
        self.emit32(0x90000000 | ((delta & 3) << 29) | (((delta >> 2) & 0x7FFFF) << 5) | r)
        lo = target & 0xFFF
        if lo:
            self.add_imm(rd, rd, lo)

    def mov_reg(self, rd: str, rm: str) -> None:
        d, sf = _reg(rd)
        m, _ = _reg(rm)
        if rd == "sp" or rm == "sp":
            self.add_imm(rd, rm, 0)
        else:
            self.emit32((sf << 31) | 0x2A0003E0 | (m << 16) | d)

    def movz(self, rd: str, imm16: int, shift: int = 0) -> None:
        d, sf = _reg(rd)
        self.emit32((sf << 31) | 0x52800000 | ((shift // 16) << 21) | ((imm16 & 0xFFFF) << 5) | d)

    def movk(self, rd: str, imm16: int, shift: int = 0) -> None:
        d, sf = _reg(rd)
        self.emit32((sf << 31) | 0x72800000 | ((shift // 16) << 21) | ((imm16 & 0xFFFF) << 5) | d)

    def mov_imm(self, rd: str, val: int) -> None:
        _, sf = _reg(rd)
        bits = 64 if sf else 32
        val &= (1 << bits) - 1
        self.movz(rd, val & 0xFFFF, 0)
        for sh in range(16, bits, 16):
            part = (val >> sh) & 0xFFFF
            if part:
                self.movk(rd, part, sh)

    def add_imm(self, rd: str, rn: str, imm12: int, lsl12: int = 0) -> None:
        d, sf = _reg(rd)
        n, _ = _reg(rn)
        self.emit32((sf << 31) | 0x11000000 | (lsl12 << 22) | ((imm12 & 0xFFF) << 10) | (n << 5) | d)

    def sub_imm(self, rd: str, rn: str, imm12: int, lsl12: int = 0) -> None:
        d, sf = _reg(rd)
        n, _ = _reg(rn)
        self.emit32((sf << 31) | 0x51000000 | (lsl12 << 22) | ((imm12 & 0xFFF) << 10) | (n << 5) | d)

    def add_reg(self, rd: str, rn: str, rm: str, lsl: int = 0) -> None:
        d, sf = _reg(rd)
        n, _ = _reg(rn)
        m, _ = _reg(rm)
        self.emit32((sf << 31) | 0x0B000000 | (m << 16) | ((lsl & 0x3F) << 10) | (n << 5) | d)

    def add_uxtw(self, rd: str, rn: str, rm: str, lsl: int = 0) -> None:
        d, sf = _reg(rd)
        n, _ = _reg(rn)
        m, _ = _reg(rm)
        self.emit32((sf << 31) | 0x0B204000 | (m << 16) | ((lsl & 7) << 10) | (n << 5) | d)

    def sub_reg(self, rd: str, rn: str, rm: str) -> None:
        d, sf = _reg(rd)
        n, _ = _reg(rn)
        m, _ = _reg(rm)
        self.emit32((sf << 31) | 0x4B000000 | (m << 16) | (n << 5) | d)

    def cmp_imm(self, rn: str, imm12: int) -> None:
        n, sf = _reg(rn)
        self.emit32((sf << 31) | 0x7100001F | ((imm12 & 0xFFF) << 10) | (n << 5))

    def cmp_reg(self, rn: str, rm: str) -> None:
        n, sf = _reg(rn)
        m, _ = _reg(rm)
        self.emit32((sf << 31) | 0x6B00001F | (m << 16) | (n << 5))

    def tst_low8(self, rn: str) -> None:
        n, sf = _reg(rn)
        assert sf == 0
        self.emit32(0x72001C1F | (n << 5))

    def eor_imm1(self, rd: str, rn: str) -> None:
        d, sf = _reg(rd)
        n, _ = _reg(rn)
        assert sf == 0
        self.emit32(0x52000000 | (n << 5) | d)

    def mul(self, rd: str, rn: str, rm: str) -> None:
        d, sf = _reg(rd)
        n, _ = _reg(rn)
        m, _ = _reg(rm)
        self.emit32((sf << 31) | 0x1B007C00 | (m << 16) | (n << 5) | d)

    def umull(self, xd: str, wn: str, wm: str) -> None:
        d, _ = _reg(xd)
        n, _ = _reg(wn)
        m, _ = _reg(wm)
        self.emit32(0x9BA07C00 | (m << 16) | (n << 5) | d)

    def udiv(self, rd: str, rn: str, rm: str) -> None:
        d, sf = _reg(rd)
        n, _ = _reg(rn)
        m, _ = _reg(rm)
        self.emit32((sf << 31) | 0x1AC00800 | (m << 16) | (n << 5) | d)

    def lsr_imm(self, rd: str, rn: str, sh: int) -> None:
        d, sf = _reg(rd)
        n, _ = _reg(rn)
        imms = 63 if sf else 31
        self.emit32((sf << 31) | 0x53000000 | (sf << 22) | ((sh & 0x3F) << 16) | (imms << 10) | (n << 5) | d)

    def lsl_imm(self, rd: str, rn: str, sh: int) -> None:
        d, sf = _reg(rd)
        n, _ = _reg(rn)
        bits = 64 if sf else 32
        immr = (-sh) & (bits - 1)
        imms = (bits - 1) - sh
        self.emit32((sf << 31) | 0x53000000 | (sf << 22) | (immr << 16) | (imms << 10) | (n << 5) | d)

    def csel(self, rd: str, rn: str, rm: str, cond: str) -> None:
        d, sf = _reg(rd)
        n, _ = _reg(rn)
        m, _ = _reg(rm)
        self.emit32((sf << 31) | 0x1A800000 | (m << 16) | (COND[cond] << 12) | (n << 5) | d)

    def ldr_uoff(self, rt: str, rn: str, imm: int = 0) -> None:
        t, sf = _reg(rt)
        n, _ = _reg(rn)
        sc = 3 if sf else 2
        assert imm % (1 << sc) == 0
        self.emit32((0xF9400000 if sf else 0xB9400000) | ((imm >> sc) << 10) | (n << 5) | t)

    def str_uoff(self, rt: str, rn: str, imm: int = 0) -> None:
        t, sf = _reg(rt)
        n, _ = _reg(rn)
        sc = 3 if sf else 2
        assert imm % (1 << sc) == 0
        self.emit32((0xF9000000 if sf else 0xB9000000) | ((imm >> sc) << 10) | (n << 5) | t)

    def ldrh_idx(self, wt: str, xn: str, wm: str) -> None:
        t, _ = _reg(wt)
        n, _ = _reg(xn)
        m, _ = _reg(wm)
        self.emit32(0x78605800 | (m << 16) | (n << 5) | t)

    def ldrb_uoff(self, wt: str, rn: str, imm: int = 0) -> None:
        t, _ = _reg(wt)
        n, _ = _reg(rn)
        self.emit32(0x39400000 | ((imm & 0xFFF) << 10) | (n << 5) | t)

    def ldrb_idx(self, wt: str, xn: str, wm: str) -> None:
        t, _ = _reg(wt)
        n, _ = _reg(xn)
        m, _ = _reg(wm)
        self.emit32(0x38604800 | (m << 16) | (n << 5) | t)

    def strb_uoff(self, wt: str, rn: str, imm: int = 0) -> None:
        t, _ = _reg(wt)
        n, _ = _reg(rn)
        self.emit32(0x39000000 | ((imm & 0xFFF) << 10) | (n << 5) | t)

    def ldr_w_idx(self, wt: str, xn: str, wm: str) -> None:
        t, _ = _reg(wt)
        n, _ = _reg(xn)
        m, _ = _reg(wm)
        self.emit32(0xB8605800 | (m << 16) | (n << 5) | t)

    def ldr_x_idx(self, xt: str, xn: str, xm: str) -> None:
        t, _ = _reg(xt)
        n, _ = _reg(xn)
        m, _ = _reg(xm)
        self.emit32(0xF8607800 | (m << 16) | (n << 5) | t)

    def stp_pre(self, rt1: str, rt2: str, rn: str, imm: int) -> None:
        t1, sf = _reg(rt1)
        t2, _ = _reg(rt2)
        n, _ = _reg(rn)
        sc = 3 if sf else 2
        self.emit32((0xA9800000 if sf else 0x29800000) | (((imm >> sc) & 0x7F) << 15) | (t2 << 10) | (n << 5) | t1)

    def ldp_post(self, rt1: str, rt2: str, rn: str, imm: int) -> None:
        t1, sf = _reg(rt1)
        t2, _ = _reg(rt2)
        n, _ = _reg(rn)
        sc = 3 if sf else 2
        self.emit32((0xA8C00000 if sf else 0x28C00000) | (((imm >> sc) & 0x7F) << 15) | (t2 << 10) | (n << 5) | t1)

    def stp_uoff(self, rt1: str, rt2: str, rn: str, imm: int) -> None:
        t1, sf = _reg(rt1)
        t2, _ = _reg(rt2)
        n, _ = _reg(rn)
        sc = 3 if sf else 2
        self.emit32((0xA9000000 if sf else 0x29000000) | (((imm >> sc) & 0x7F) << 15) | (t2 << 10) | (n << 5) | t1)

    def ldp_uoff(self, rt1: str, rt2: str, rn: str, imm: int) -> None:
        t1, sf = _reg(rt1)
        t2, _ = _reg(rt2)
        n, _ = _reg(rn)
        sc = 3 if sf else 2
        self.emit32((0xA9400000 if sf else 0x29400000) | (((imm >> sc) & 0x7F) << 15) | (t2 << 10) | (n << 5) | t1)

    def finalize(self) -> bytes:
        for off, kind, target, info in self.fixups:
            pc = self.base + off
            t = self.labels[target]
            delta = t - pc
            if kind == "b":
                w = 0x14000000 | ((delta >> 2) & 0x3FFFFFF)
            elif kind == "bl":
                w = 0x94000000 | ((delta >> 2) & 0x3FFFFFF)
            elif kind == "b_cond":
                w = 0x54000000 | (((delta >> 2) & 0x7FFFF) << 5) | info["c"]
            elif kind in ("cbz", "cbnz"):
                op = 0x34000000 if kind == "cbz" else 0x35000000
                w = (info["sf"] << 31) | op | (((delta >> 2) & 0x7FFFF) << 5) | info["r"]
            elif kind == "adr":
                w = 0x10000000 | ((delta & 3) << 29) | (((delta >> 2) & 0x7FFFF) << 5) | info["r"]
            else:
                raise ValueError(kind)
            struct.pack_into("<I", self.buf, off, w)
        return bytes(self.buf)


def encode_b(from_va: int, to_va: int) -> bytes:
    return struct.pack("<I", 0x14000000 | (((to_va - from_va) >> 2) & 0x3FFFFFF))


def encode_bl(from_va: int, to_va: int) -> bytes:
    return struct.pack("<I", 0x94000000 | (((to_va - from_va) >> 2) & 0x3FFFFFF))


def build_cave() -> Tuple[bytes, Dict[str, int]]:
    a = Asm(RX_CAVE_BASE)

    a.label("tbl_angles_mdeg")
    for mdeg in ANGLES_MDEG:
        a.bytes_data(struct.pack("<I", mdeg))

    a.label("tbl_movie_fps_x100")
    for fps in MOVIE_FPS_X100:
        a.bytes_data(struct.pack("<H", fps))

    a.label("tbl_sq_fps")
    a.bytes_data(bytes(SQ_FPS_LIST))

    a.align(4)
    a.label("tbl_angles_osd")
    for s in ANGLES_OSD:
        raw = s.encode("utf-8")
        assert len(raw) < 12
        a.bytes_data(raw.ljust(12, b"\x00"))
    a.align(4)

    # fn_get_state() -> x0 = RW_STATE_BASE (lazy init via STATE_MAGIC)
    a.label("fn_get_state")
    a.adrp_add("x0", RW_STATE_BASE)
    a.ldr_uoff("w1", "x0", OFF_MAGIC)
    a.mov_imm("w2", STATE_MAGIC)
    a.cmp_reg("w1", "w2")
    a.b_cond("eq", "get_state_ok")
    a.str_uoff("w2", "x0", OFF_MAGIC)
    a.movz("w1", 1)
    a.str_uoff("w1", "x0", OFF_ENABLED)
    a.movz("w1", DEFAULT_ANGLE_IDX)
    a.str_uoff("w1", "x0", OFF_ANGLE_IDX)
    a.str_uoff("wzr", "x0", OFF_GUARD)
    a.str_uoff("wzr", "x0", OFF_OSD_CNT)
    a.label("get_state_ok")
    a.ret()

    # fn_is_movie_manual_tv_lockfree() -> w0 = 0/1
    a.label("fn_is_movie_manual_tv_lockfree")
    a.stp_pre("x29", "x30", "sp", -0x20)
    a.mov_reg("x29", "sp")
    a.stp_uoff("x19", "x20", "sp", 0x10)
    a.bl(ADDR_GET_SYSMODE)
    a.ldr_uoff("w19", "x0", 0)
    a.bl(ADDR_GET_FLEX_TV_MANUAL)
    a.ldr_uoff("w20", "x0", 0)

    a.cmp_imm("w19", 15)
    a.b_cond("eq", "mtv_true")
    a.cmp_imm("w19", 16)
    a.b_cond("eq", "mtv_true")
    a.cmp_imm("w19", 20)
    a.b_cond("eq", "mtv_true")
    a.cmp_imm("w19", 21)
    a.b_cond("eq", "mtv_true")
    a.cmp_imm("w19", 27)
    a.b_cond("eq", "mtv_flex")
    a.cmp_imm("w19", 28)
    a.b_cond("ne", "mtv_false")
    a.label("mtv_flex")
    a.cmp_imm("w20", 1)
    a.b_cond("eq", "mtv_true")

    a.label("mtv_false")
    a.movz("w0", 0)
    a.b("mtv_done")
    a.label("mtv_true")
    a.movz("w0", 1)
    a.label("mtv_done")
    a.adrp_add("x1", RW_STATE_BASE)
    a.str_uoff("w0", "x1", OFF_MODE_OK)
    a.ldp_uoff("x19", "x20", "sp", 0x10)
    a.ldp_post("x29", "x30", "sp", 0x20)
    a.ret()

    # fn_get_fps_x100() -> w0 = fps_x100
    a.label("fn_get_fps_x100")
    a.stp_pre("x29", "x30", "sp", -0x40)
    a.mov_reg("x29", "sp")
    a.stp_uoff("x19", "x20", "sp", 0x10)
    a.stp_uoff("x21", "x22", "sp", 0x20)
    a.add_imm("x19", "x29", 0x30)
    a.mov_reg("x0", "x19")
    a.bl(ADDR_LOCK_ACQUIRE)
    a.bl(ADDR_GET_SYSMODE)
    a.ldr_uoff("w20", "x0", 0)
    a.bl(ADDR_GET_FILE_FORMAT)
    a.ldr_uoff("w21", "x0", 0)
    a.cmp_imm("w21", 0xC)
    a.b_cond("ne", "fps_ff_ok")
    a.bl(ADDR_GET_FILE_FORMAT_ATTR)
    a.ldr_uoff("w21", "x0", 0)
    a.label("fps_ff_ok")
    a.mov_reg("x0", "x19")
    a.bl(ADDR_LOCK_RELEASE)

    a.mov_reg("w0", "w20")
    a.bl(ADDR_SYSMODE_IS_SQ)
    a.tst_low8("w0")
    a.b_cond("eq", "fps_is_movie")

    # S&Q path (0..15, 16=INVALID)
    a.mov_reg("x0", "x19")
    a.bl(ADDR_LOCK_ACQUIRE)
    a.bl(ADDR_GET_SQ_FPS)
    a.ldr_uoff("w20", "x0", 0)
    a.cmp_imm("w20", 16)
    a.b_cond("ne", "sq_fps_val_ok")
    a.ldr_uoff("w20", "x0", 8)
    a.label("sq_fps_val_ok")
    a.mov_reg("x0", "x19")
    a.bl(ADDR_LOCK_RELEASE)
    a.cmp_imm("w20", 15)
    a.b_cond("hi", "fps_fallback_2398")
    a.adr("x1", "tbl_sq_fps")
    a.ldrb_idx("w0", "x1", "w20")
    a.movz("w1", 100)
    a.mul("w0", "w0", "w1")
    a.b("fps_done")

    # Movie path (file_format 5..11 -> 0..6, FPS 0..7, 8=INVALID)
    a.label("fps_is_movie")
    a.sub_imm("w21", "w21", 5)
    a.cmp_imm("w21", 6)
    a.b_cond("hi", "fps_fallback_2398")
    a.mov_reg("x0", "x19")
    a.bl(ADDR_LOCK_ACQUIRE)
    a.bl(ADDR_GET_MOVIE_FPS_BASE)
    a.movz("w1", 0x28)
    a.mul("w1", "w21", "w1")
    a.add_uxtw("x0", "x0", "w1")
    a.ldr_uoff("w20", "x0", 0)
    a.cmp_imm("w20", 8)
    a.b_cond("ne", "movie_fps_val_ok")
    a.ldr_uoff("w20", "x0", 8)
    a.label("movie_fps_val_ok")
    a.mov_reg("x0", "x19")
    a.bl(ADDR_LOCK_RELEASE)
    a.cmp_imm("w20", 7)
    a.b_cond("hi", "fps_fallback_2398")
    a.adr("x1", "tbl_movie_fps_x100")
    a.ldrh_idx("w0", "x1", "w20")
    a.b("fps_done")

    a.label("fps_fallback_2398")
    a.movz("w0", 2398)
    a.label("fps_done")
    a.ldp_uoff("x21", "x22", "sp", 0x20)
    a.ldp_uoff("x19", "x20", "sp", 0x10)
    a.ldp_post("x29", "x30", "sp", 0x40)
    a.ret()

    # fn_apply_shutter()
    a.label("fn_apply_shutter")
    a.stp_pre("x29", "x30", "sp", -0x70)
    a.mov_reg("x29", "sp")
    a.stp_uoff("x19", "x20", "sp", 0x10)
    a.stp_uoff("x21", "x22", "sp", 0x20)
    a.stp_uoff("x23", "x24", "sp", 0x30)
    a.stp_uoff("x25", "x26", "sp", 0x40)
    a.stp_uoff("x27", "x28", "sp", 0x50)
    a.sub_imm("sp", "sp", 0x490)

    a.bl("fn_get_state")
    a.mov_reg("x19", "x0")
    a.ldr_uoff("w0", "x19", OFF_GUARD)
    a.cbnz("w0", "apply_ret")
    a.ldr_uoff("w0", "x19", OFF_ENABLED)
    a.cbz("w0", "apply_ret")

    a.bl("fn_is_movie_manual_tv_lockfree")
    a.cbz("w0", "apply_ret")

    a.movz("w0", 1)
    a.str_uoff("w0", "x19", OFF_GUARD)

    a.bl("fn_get_fps_x100")
    a.mov_reg("w20", "w0")
    a.str_uoff("w20", "x19", OFF_LAST_FPS)
    a.ldr_uoff("w21", "x19", OFF_ANGLE_IDX)
    a.cmp_imm("w21", 18)
    a.b_cond("ls", "apply_idx_ok")
    a.movz("w21", DEFAULT_ANGLE_IDX)
    a.str_uoff("w21", "x19", OFF_ANGLE_IDX)
    a.label("apply_idx_ok")
    a.adr("x0", "tbl_angles_mdeg")
    a.ldr_w_idx("w21", "x0", "w21")
    a.movz("w0", 3600)
    a.umull("x22", "w20", "w0")

    a.lsr_imm("x0", "x21", 1)
    a.add_reg("x0", "x22", "x0")
    a.udiv("x0", "x0", "x21")
    a.movz("w1", 1)
    a.str_uoff("w1", "x19", OFF_TGT_NUMER)
    a.str_uoff("w0", "x19", OFF_TGT_DENOM)

    a.add_imm("x20", "sp", 0x470)
    a.mov_reg("x0", "x20")
    a.bl(ADDR_LOCK_ACQUIRE)
    a.bl(ADDR_GET_CUR_SHUTTER)
    a.ldp_uoff("x2", "x3", "x0", 0)
    a.str_uoff("x2", "sp", 0x440)
    a.str_uoff("x3", "sp", 0x448)
    a.ldp_uoff("x4", "x5", "x0", 0x10)
    a.str_uoff("x4", "sp", 0x450)
    a.str_uoff("x5", "sp", 0x458)
    a.ldr_uoff("w23", "x0", 0)
    a.ldr_uoff("w24", "x0", 4)
    a.bl(ADDR_GET_EXP_MODE)
    a.ldr_uoff("w25", "x0", 0)
    a.bl(ADDR_GET_LIMIT_MODE)
    a.ldr_uoff("w26", "x0", 0)
    a.mov_reg("x0", "x20")
    a.bl(ADDR_LOCK_RELEASE)

    a.movz("x27", 0)
    a.mov_imm("w0", 0xFFFF)
    a.cmp_reg("w23", "w0")
    a.b_cond("eq", "cur_norm_done")
    a.add_reg("w0", "w23", "w23", lsl=1)
    a.cmp_reg("w0", "w24")
    a.b_cond("hi", "cur_gt_third")
    a.lsl_imm("x0", "x23", 32)
    a.add_reg("x27", "x24", "x0")
    a.b("cur_norm_done")
    a.label("cur_gt_third")
    a.movz("w0", 10)
    a.umull("x0", "w23", "w0")
    a.udiv("x0", "x0", "w24")
    a.lsl_imm("x0", "x0", 32)
    a.add_imm("x27", "x0", 10)
    a.label("cur_norm_done")

    a.movz("w3", 0)
    a.movz("w4", 0)
    a.mov_reg("w1", "w25")
    a.mov_reg("w2", "w26")
    a.mov_reg("x8", "sp")
    a.add_imm("x0", "sp", 0x440)
    a.bl(ADDR_BUILD_VALID_LIST)

    a.ldr_uoff("x20", "sp", 8)
    a.cbz("x20", "apply_notify_and_clear")
    a.add_imm("x23", "sp", 0x158)
    a.movz("x24", 0)
    a.mov_imm("w25", 0xFFFFFFFF)
    a.movz("w26", 0)
    a.mov_imm("x10", 0x7FFFFFFFFFFFFFFF)
    a.movz("x11", 10000)
    a.mov_imm("x12", 0x7FFFFFFFFFFFFFFF)
    a.mov_imm("w13", 0xFFFFFFFF)
    a.lsr_imm("x14", "x27", 32)
    a.mov_reg("w15", "w27")

    a.label("scan_loop")
    a.ldr_x_idx("x0", "x23", "x24")
    a.cmp_reg("x0", "x27")
    a.b_cond("ne", "scan_not_cur")
    a.mov_reg("w25", "w24")
    a.label("scan_not_cur")
    a.lsr_imm("x1", "x0", 32)
    a.mov_reg("w2", "w0")
    a.mul("x3", "x1", "x22")
    a.mul("x4", "x2", "x21")
    a.cbz("x3", "scan_next")
    a.cbz("x4", "scan_next")
    a.cmp_reg("x3", "x4")
    a.csel("x5", "x3", "x4", "hs")
    a.csel("x6", "x4", "x3", "hs")
    a.mul("x5", "x5", "x11")
    a.udiv("x5", "x5", "x6")
    a.cmp_reg("x5", "x10")
    a.b_cond("hs", "scan_check_cur_near")
    a.mov_reg("x10", "x5")
    a.mov_reg("w26", "w24")
    a.str_uoff("w1", "x19", OFF_ACT_NUMER)
    a.str_uoff("w2", "x19", OFF_ACT_DENOM)

    a.label("scan_check_cur_near")
    a.mul("x3", "x1", "x15")
    a.mul("x4", "x2", "x14")
    a.cbz("x3", "scan_next")
    a.cbz("x4", "scan_next")
    a.cmp_reg("x3", "x4")
    a.csel("x5", "x3", "x4", "hs")
    a.csel("x6", "x4", "x3", "hs")
    a.mul("x5", "x5", "x11")
    a.udiv("x5", "x5", "x6")
    a.cmp_reg("x5", "x12")
    a.b_cond("hs", "scan_next")
    a.mov_reg("x12", "x5")
    a.mov_reg("w13", "w24")

    a.label("scan_next")
    a.add_imm("x24", "x24", 1)
    a.cmp_reg("x24", "x20")
    a.b_cond("lo", "scan_loop")

    a.cmp_imm("w25", 0)
    a.b_cond("ge", "apply_have_cur")
    a.mov_reg("w25", "w13")
    a.cmp_imm("w25", 0)
    a.b_cond("lt", "apply_notify_and_clear")
    a.label("apply_have_cur")
    a.sub_reg("w1", "w26", "w25")
    a.cbz("w1", "apply_notify_and_clear")
    a.mov_reg("x20", "x1")
    a.add_imm("x28", "sp", 0x460)
    a.str_uoff("xzr", "sp", 0x460)
    a.mov_reg("x0", "x28")
    a.bl(ADDR_CTRL_LOCK)
    a.mov_reg("x0", "x28")
    a.mov_reg("w1", "w20")
    a.movz("w2", 0)
    a.bl("tramp_set_shut_seq")
    a.mov_reg("x0", "x28")
    a.bl(ADDR_CTRL_UNLOCK)

    a.ldr_uoff("w0", "x19", OFF_APPLY_CNT)
    a.add_imm("w0", "w0", 1)
    a.str_uoff("w0", "x19", OFF_APPLY_CNT)

    a.label("apply_notify_and_clear")
    a.movz("w0", KEY_CUR_SHUTTER)
    a.bl(ADDR_MODEL_NOTIFY)
    a.str_uoff("wzr", "x19", OFF_GUARD)
    a.label("apply_ret")
    a.add_imm("sp", "sp", 0x490)
    a.ldp_uoff("x19", "x20", "sp", 0x10)
    a.ldp_uoff("x21", "x22", "sp", 0x20)
    a.ldp_uoff("x23", "x24", "sp", 0x30)
    a.ldp_uoff("x25", "x26", "sp", 0x40)
    a.ldp_uoff("x27", "x28", "sp", 0x50)
    a.ldp_post("x29", "x30", "sp", 0x70)
    a.ret()

    # HOOK 1: ADDR_SET_SHUT_SEQ (0x0274b1f8)
    a.label("tramp_set_shut_seq")
    a.stp_pre("x29", "x30", "sp", -0x70)
    a.b(ADDR_SET_SHUT_SEQ + 4)

    a.label("hook_set_shut_seq")
    # Note: do NOT bypass on w2 != 0; A7C II dial callers (0x01b0eb34, 0x022e72e4, 0x022e840c) pass w2=1 wrap flag.
    a.adrp_add("x9", RET_BYPASS_MODE_SYNC)
    a.cmp_reg("x30", "x9")
    a.b_cond("eq", "tramp_set_shut_seq")
    a.adrp_add("x9", RET_BYPASS_ABS_A)
    a.cmp_reg("x30", "x9")
    a.b_cond("eq", "tramp_set_shut_seq")
    a.adrp_add("x9", RET_BYPASS_ABS_B)
    a.cmp_reg("x30", "x9")
    a.b_cond("eq", "tramp_set_shut_seq")

    a.adrp_add("x9", RW_STATE_BASE)
    a.ldr_uoff("w10", "x9", OFF_MAGIC)
    a.mov_imm("w11", STATE_MAGIC)
    a.cmp_reg("w10", "w11")
    a.b_cond("ne", "shut_seq_slow")
    a.ldr_uoff("w10", "x9", OFF_GUARD)
    a.cbnz("w10", "tramp_set_shut_seq")
    a.ldr_uoff("w10", "x9", OFF_ENABLED)
    a.cbz("w10", "tramp_set_shut_seq")

    a.label("shut_seq_slow")
    a.stp_pre("x29", "x30", "sp", -0x30)
    a.mov_reg("x29", "sp")
    a.stp_uoff("x19", "x20", "sp", 0x10)
    a.str_uoff("w2", "sp", 0x20)
    a.mov_reg("x19", "x0")
    a.mov_reg("w20", "w1")

    a.bl("fn_get_state")
    a.ldr_uoff("w1", "x0", OFF_GUARD)
    a.cbnz("w1", "shut_seq_restore_tramp")
    a.ldr_uoff("w1", "x0", OFF_ENABLED)
    a.cbz("w1", "shut_seq_restore_tramp")
    a.bl("fn_is_movie_manual_tv_lockfree")
    a.cbz("w0", "shut_seq_restore_tramp")

    a.bl("fn_get_state")
    a.ldr_uoff("w2", "x0", OFF_ANGLE_IDX)
    a.cmp_imm("w2", 18)
    a.b_cond("ls", "shut_seq_idx_ok")
    a.movz("w2", DEFAULT_ANGLE_IDX)
    a.label("shut_seq_idx_ok")
    a.cmp_imm("w20", 0)
    a.b_cond("lt", "shut_seq_slower")
    a.cmp_imm("w20", 18)
    a.b_cond("ls", "shut_seq_add_ok")
    a.movz("w20", 18)
    a.label("shut_seq_add_ok")
    a.add_reg("w2", "w2", "w20")
    a.cmp_imm("w2", 18)
    a.b_cond("ls", "shut_seq_store")
    a.movz("w2", 18)
    a.b("shut_seq_store")

    a.label("shut_seq_slower")
    a.sub_reg("w20", "wzr", "w20")
    a.cmp_imm("w20", 18)
    a.b_cond("ls", "shut_seq_sub_ok")
    a.movz("w20", 18)
    a.label("shut_seq_sub_ok")
    a.cmp_reg("w2", "w20")
    a.b_cond("lo", "shut_seq_zero")
    a.sub_reg("w2", "w2", "w20")
    a.b("shut_seq_store")
    a.label("shut_seq_zero")
    a.movz("w2", 0)

    a.label("shut_seq_store")
    a.str_uoff("w2", "x0", OFF_ANGLE_IDX)
    a.bl("fn_apply_shutter")
    a.movz("w0", 1)
    a.ldp_uoff("x19", "x20", "sp", 0x10)
    a.ldp_post("x29", "x30", "sp", 0x30)
    a.ret()

    a.label("shut_seq_restore_tramp")
    a.mov_reg("x0", "x19")
    a.mov_reg("w1", "w20")
    a.ldr_uoff("w2", "sp", 0x20)
    a.ldp_uoff("x19", "x20", "sp", 0x10)
    a.ldp_post("x29", "x30", "sp", 0x30)
    a.b("tramp_set_shut_seq")

    # HOOKS 2-4: FPS / File-format / S&Q FPS sync (A7C II stack frames: -0x90, -0x90, -0x70)
    a.label("tramp_movie_fps_sync")
    a.stp_pre("x29", "x30", "sp", -0x90)
    a.b(ADDR_MOVIE_FPS_SYNC + 4)

    a.label("hook_movie_fps_sync")
    a.stp_pre("x29", "x30", "sp", -0x20)
    a.mov_reg("x29", "sp")
    a.bl("tramp_movie_fps_sync")
    a.bl("fn_get_state")
    a.ldr_uoff("w0", "x0", OFF_ENABLED)
    a.cbz("w0", "movie_fps_sync_ret")
    a.bl("fn_apply_shutter")
    a.label("movie_fps_sync_ret")
    a.ldp_post("x29", "x30", "sp", 0x20)
    a.ret()

    a.label("tramp_file_format_sync")
    a.stp_pre("x29", "x30", "sp", -0x90)
    a.b(ADDR_FILE_FORMAT_SYNC + 4)

    a.label("hook_file_format_sync")
    a.stp_pre("x29", "x30", "sp", -0x20)
    a.mov_reg("x29", "sp")
    a.bl("tramp_file_format_sync")
    a.bl("fn_get_state")
    a.ldr_uoff("w0", "x0", OFF_ENABLED)
    a.cbz("w0", "file_format_sync_ret")
    a.bl("fn_apply_shutter")
    a.label("file_format_sync_ret")
    a.ldp_post("x29", "x30", "sp", 0x20)
    a.ret()

    a.label("tramp_sq_fps_sync")
    a.stp_pre("x29", "x30", "sp", -0x70)
    a.b(ADDR_SQ_FPS_SYNC + 4)

    a.label("hook_sq_fps_sync")
    a.stp_pre("x29", "x30", "sp", -0x20)
    a.mov_reg("x29", "sp")
    a.bl("tramp_sq_fps_sync")
    a.str_uoff("w0", "sp", 0x10)
    a.bl("fn_get_state")
    a.ldr_uoff("w0", "x0", OFF_ENABLED)
    a.cbz("w0", "sq_fps_ret")
    a.bl("fn_apply_shutter")
    a.label("sq_fps_ret")
    a.ldr_uoff("w0", "sp", 0x10)
    a.ldp_post("x29", "x30", "sp", 0x20)
    a.ret()

    # HOOK 5: ADDR_KEY_REMAP_BL (0x01e79e60): C1 toggle
    a.label("hook_key_remap")
    a.ldr_uoff("w9", "x1", 0)
    a.mov_imm("w10", TOGGLE_KEY_C1)
    a.sub_reg("w11", "w9", "w10")
    a.cmp_imm("w11", 2)
    a.b_cond("hi", "key_pass_fast")

    a.stp_pre("x29", "x30", "sp", -0x40)
    a.mov_reg("x29", "sp")
    a.stp_uoff("x19", "x20", "sp", 0x10)
    a.stp_uoff("x21", "x22", "sp", 0x20)
    a.str_uoff("w4", "sp", 0x30)
    a.str_uoff("w11", "sp", 0x34)
    a.mov_reg("x19", "x0")
    a.mov_reg("x20", "x1")
    a.mov_reg("x21", "x2")
    a.mov_reg("x22", "x3")

    a.bl("fn_is_movie_manual_tv_lockfree")
    a.cbz("w0", "key_pass_restore")

    a.ldr_uoff("w11", "sp", 0x34)
    a.cbnz("w11", "key_consumed")

    a.bl("fn_get_state")
    a.mov_imm("w3", TOGGLE_KEY_C1)
    a.str_uoff("w3", "x0", OFF_LAST_KEY)
    a.ldr_uoff("w1", "x0", OFF_ENABLED)
    a.eor_imm1("w1", "w1")
    a.str_uoff("w1", "x0", OFF_ENABLED)
    a.ldr_uoff("w2", "x0", OFF_TOGGLE_CNT)
    a.add_imm("w2", "w2", 1)
    a.str_uoff("w2", "x0", OFF_TOGGLE_CNT)
    a.cbz("w1", "key_toggled_off")
    a.bl("fn_apply_shutter")
    a.b("key_consumed")

    a.label("key_toggled_off")
    a.movz("w0", KEY_CUR_SHUTTER)
    a.bl(ADDR_MODEL_NOTIFY)

    a.label("key_consumed")
    a.mov_imm("w1", KEY_NONE)
    a.str_uoff("w1", "x20", 0)
    a.str_uoff("w1", "x21", 0)
    a.ldp_uoff("x21", "x22", "sp", 0x20)
    a.ldp_uoff("x19", "x20", "sp", 0x10)
    a.ldp_post("x29", "x30", "sp", 0x40)
    a.movz("w0", 1)
    a.ret()

    a.label("key_pass_restore")
    a.mov_reg("x0", "x19")
    a.mov_reg("x1", "x20")
    a.mov_reg("x2", "x21")
    a.mov_reg("x3", "x22")
    a.ldr_uoff("w4", "sp", 0x30)
    a.ldp_uoff("x21", "x22", "sp", 0x20)
    a.ldp_uoff("x19", "x20", "sp", 0x10)
    a.ldp_post("x29", "x30", "sp", 0x40)
    a.label("key_pass_fast")
    a.b(ADDR_KEY_REMAP_FN)

    # HOOK 6: ADDR_OSD_FORMAT (0x023dc788)
    a.label("hook_osd_format")
    a.stp_pre("x29", "x30", "sp", -0x20)
    a.mov_reg("x29", "sp")
    a.str_uoff("x20", "sp", 0x10)

    a.strb_uoff("wzr", "x19", 0x43)
    a.bl("fn_get_state")
    a.mov_reg("x20", "x0")
    a.ldr_uoff("w0", "x20", OFF_ENABLED)
    a.cbz("w0", "osd_fmt_stock")
    a.bl("fn_is_movie_manual_tv_lockfree")
    a.cbz("w0", "osd_fmt_stock")

    a.ldr_uoff("w1", "x20", OFF_ANGLE_IDX)
    a.cmp_imm("w1", 18)
    a.b_cond("ls", "osd_idx_ok")
    a.movz("w1", DEFAULT_ANGLE_IDX)
    a.label("osd_idx_ok")
    a.adr("x2", "tbl_angles_osd")
    a.movz("w3", 12)
    a.mul("w1", "w1", "w3")
    a.add_uxtw("x20", "x2", "w1")

    a.add_imm("x0", "x19", 0x50)
    a.movz("w1", 0)
    a.bl(ADDR_OSD_TOKEN_SLOT)
    a.mov_reg("x1", "x20")
    a.bl(ADDR_OSD_TOKEN_SET_STR)

    a.adrp_add("x20", RW_STATE_BASE)
    a.ldr_uoff("w0", "x20", OFF_OSD_CNT)
    a.add_imm("w0", "w0", 1)
    a.str_uoff("w0", "x20", OFF_OSD_CNT)

    a.strb_uoff("wzr", "x19", 0x40)
    a.movz("w0", OSD_SENTINEL)
    a.strb_uoff("w0", "x19", 0x43)

    a.ldr_uoff("x20", "sp", 0x10)
    a.ldp_post("x29", "x30", "sp", 0x20)
    a.b(ADDR_OSD_FORMAT_EPILOGUE)

    a.label("osd_fmt_stock")
    a.ldr_uoff("x20", "sp", 0x10)
    a.ldp_post("x29", "x30", "sp", 0x20)
    a.ldrb_uoff("w0", "x19", 0x4D)
    a.b(ADDR_OSD_FORMAT + 4)

    # HOOK 7: ADDR_OSD_VIEW_MP (0x0181cf84) -- raw "${v1}" + CENTER align + 94px box width
    a.label("hook_osd_view_mp")
    a.ldrb_uoff("w0", "x20", 0x2BB)
    a.cmp_imm("w0", OSD_SENTINEL)
    a.b_cond("ne", "view_mp_stock")
    a.mov_imm("w1", OSD_HALIGN_CENTER)
    a.str_uoff("w1", "x19", 0x4C)
    a.ldr_uoff("w1", "x20", 0x294)
    a.cmp_imm("w1", 480)
    a.b_cond("hs", "view_mp_keep_w")
    a.movz("w1", 94)
    a.str_uoff("w1", "x19", 0x20)
    a.label("view_mp_keep_w")
    a.movz("w0", OSD_RAW_STR_PAT & 0xFFFF)
    a.b(ADDR_OSD_VIEW_MP_JOIN)
    a.label("view_mp_stock")
    a.ldrb_uoff("w0", "x20", 0x2C5)
    a.b(ADDR_OSD_VIEW_MP + 4)

    # HOOKS 8-10: LiveView widgets 1/2/3 (A7C II stack sentinel [x29, #0x83], stock [x29, #0x8d])
    for lbl, va, join_va in (
        ("lv1", ADDR_OSD_LV1, ADDR_OSD_LV1_JOIN),
        ("lv2", ADDR_OSD_LV2, ADDR_OSD_LV2_JOIN),
        ("lv3", ADDR_OSD_LV3, ADDR_OSD_LV3_JOIN),
    ):
        a.label(f"hook_osd_{lbl}")
        a.ldrb_uoff("w0", "x29", 0x83)
        a.cmp_imm("w0", OSD_SENTINEL)
        a.b_cond("ne", f"{lbl}_stock")
        a.movz("w0", OSD_RAW_STR_PAT & 0xFFFF)
        a.b(join_va)
        a.label(f"{lbl}_stock")
        a.ldrb_uoff("w0", "x29", 0x8D)
        a.b(va + 4)

    # HOOK 11: ADDR_VIEW_MP_UPDATE (0x0181d088) -- child widget x19 + 0x5a8 on A7C II
    a.label("hook_view_mp_update")
    a.ldrb_uoff("w0", "x19", 0x2A4)
    a.cbz("w0", "view_mp_update_hide")
    a.ldrb_uoff("w0", "x19", 0x2B8)
    a.cbz("w0", "view_mp_update_draw")
    a.label("view_mp_update_hide")
    a.add_imm("x0", "x19", 0x5A8)
    a.movz("w1", 3)
    a.bl(ADDR_WIDGET_SET_MODE)
    a.b(ADDR_VIEW_MP_UPDATE_RET)
    a.label("view_mp_update_draw")
    a.b(ADDR_VIEW_MP_UPDATE_DRAW)

    # HOOKS 12-13: ADDR_MP_DESC_MODE_BL (0x0181dd94) & ADDR_MP_SYNC_MODE_BL (0x0181df80)
    a.label("hook_mp_get_mode")
    a.ldr_uoff("w9", "x0", 0x208)
    a.cmp_imm("w9", 5)
    a.b_cond("ne", "mp_get_mode_stock")
    a.ldrb_uoff("w9", "x0", 0x2BB)
    a.cmp_imm("w9", OSD_SENTINEL)
    a.b_cond("ne", "mp_get_mode_stock")
    a.movz("w0", 3)
    a.ret()
    a.label("mp_get_mode_stock")
    a.b(ADDR_WIDGET_GET_MODE)

    # HOOK 14: ADDR_FOOTER_TOUCH_SHUTTER (0x023e4314)
    a.label("hook_footer_touch_shutter")
    a.ldr_uoff("w4", "x3", 0)
    a.cbz("w4", "footer_touch_ret")
    a.mov_reg("x19", "x1")
    a.bl("fn_get_state")
    a.ldr_uoff("w0", "x0", OFF_ENABLED)
    a.cbz("w0", "footer_touch_stock")
    a.bl("fn_is_movie_manual_tv_lockfree")
    a.cbz("w0", "footer_touch_stock")
    a.bl("fn_get_state")
    a.ldr_uoff("w1", "x0", OFF_ANGLE_IDX)
    a.cmp_imm("w1", 18)
    a.b_cond("ls", "footer_idx_ok")
    a.movz("w1", DEFAULT_ANGLE_IDX)
    a.label("footer_idx_ok")
    a.adr("x2", "tbl_angles_osd")
    a.movz("w3", 12)
    a.mul("w1", "w1", "w3")
    a.add_uxtw("x21", "x2", "w1")
    a.mov_imm("w2", OSD_FOOTER_PAT)
    a.str_uoff("w2", "x19", 0x30)
    a.add_imm("x0", "x19", 0x58)
    a.bl(ADDR_TOKEN_LIST_CLEAR)
    a.add_imm("x0", "x19", 0x58)
    a.movz("w1", 0)
    a.bl(ADDR_OSD_TOKEN_SLOT)
    a.mov_reg("x1", "x21")
    a.bl(ADDR_OSD_TOKEN_SET_STR)
    a.label("footer_touch_ret")
    a.b(ADDR_FOOTER_TOUCH_RET)
    a.label("footer_touch_stock")
    a.mov_reg("x1", "x19")
    a.mov_reg("x3", "x20")
    a.ldr_uoff("w4", "x3", 0)
    a.b(ADDR_FOOTER_TOUCH_SHUTTER + 4)

    cave_bytes = a.finalize()
    assert len(cave_bytes) <= (RX_CAVE_LIMIT - RX_CAVE_BASE), (
        f"RX cave overflow: {len(cave_bytes)} > {RX_CAVE_LIMIT - RX_CAVE_BASE}"
    )
    return cave_bytes, a.labels


def build_artifacts(z: bytes):
    cave_bytes, labels = build_cave()
    cave_sz = (len(cave_bytes) + 15) & ~15
    assert RX_CAVE_BASE + cave_sz <= RX_CAVE_LIMIT
    assert (RX_CAVE_BASE - RELA_DYN_OFF) % 24 == 0
    for k in range((cave_sz + 23) // 24):
        assert struct.unpack_from("<I", z, RX_CAVE_BASE + 8 + 24 * k)[0] == 0x101

    cave_new = cave_bytes.ljust(cave_sz, b"\x00")
    cave_old = z[RX_CAVE_BASE:RX_CAVE_BASE + cave_sz]

    hook_specs = [
        ("hook_set_shut_seq",         ADDR_SET_SHUT_SEQ,         encode_b(ADDR_SET_SHUT_SEQ,         labels["hook_set_shut_seq"])),
        ("hook_movie_fps_sync",       ADDR_MOVIE_FPS_SYNC,       encode_b(ADDR_MOVIE_FPS_SYNC,       labels["hook_movie_fps_sync"])),
        ("hook_file_format_sync",     ADDR_FILE_FORMAT_SYNC,     encode_b(ADDR_FILE_FORMAT_SYNC,     labels["hook_file_format_sync"])),
        ("hook_sq_fps_sync",          ADDR_SQ_FPS_SYNC,          encode_b(ADDR_SQ_FPS_SYNC,          labels["hook_sq_fps_sync"])),
        ("hook_key_remap_bl",         ADDR_KEY_REMAP_BL,         encode_bl(ADDR_KEY_REMAP_BL,        labels["hook_key_remap"])),
        ("hook_osd_format",           ADDR_OSD_FORMAT,           encode_b(ADDR_OSD_FORMAT,           labels["hook_osd_format"])),
        ("hook_osd_view_mp",          ADDR_OSD_VIEW_MP,          encode_b(ADDR_OSD_VIEW_MP,          labels["hook_osd_view_mp"])),
        ("hook_osd_lv1",              ADDR_OSD_LV1,              encode_b(ADDR_OSD_LV1,              labels["hook_osd_lv1"])),
        ("hook_osd_lv2",              ADDR_OSD_LV2,              encode_b(ADDR_OSD_LV2,              labels["hook_osd_lv2"])),
        ("hook_osd_lv3",              ADDR_OSD_LV3,              encode_b(ADDR_OSD_LV3,              labels["hook_osd_lv3"])),
        ("hook_view_mp_update",       ADDR_VIEW_MP_UPDATE,       encode_b(ADDR_VIEW_MP_UPDATE,       labels["hook_view_mp_update"])),
        ("hook_mp_desc_mode_bl",      ADDR_MP_DESC_MODE_BL,      encode_bl(ADDR_MP_DESC_MODE_BL,     labels["hook_mp_get_mode"])),
        ("hook_mp_sync_mode_bl",      ADDR_MP_SYNC_MODE_BL,      encode_bl(ADDR_MP_SYNC_MODE_BL,     labels["hook_mp_get_mode"])),
        ("hook_footer_touch_shutter", ADDR_FOOTER_TOUCH_SHUTTER, encode_b(ADDR_FOOTER_TOUCH_SHUTTER, labels["hook_footer_touch_shutter"])),
    ]

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    expected_mnem = {
        "hook_set_shut_seq": ("stp", "x29, x30, [sp, #-0x70]!"),
        "hook_movie_fps_sync": ("stp", "x29, x30, [sp, #-0x90]!"),
        "hook_file_format_sync": ("stp", "x29, x30, [sp, #-0x90]!"),
        "hook_sq_fps_sync": ("stp", "x29, x30, [sp, #-0x70]!"),
        "hook_key_remap_bl": ("bl", "#0x17935f4"),
        "hook_osd_format": ("ldrb", "w0, [x19, #0x4d]"),
        "hook_osd_view_mp": ("ldrb", "w0, [x20, #0x2c5]"),
        "hook_osd_lv1": ("ldrb", "w0, [x29, #0x8d]"),
        "hook_osd_lv2": ("ldrb", "w0, [x29, #0x8d]"),
        "hook_osd_lv3": ("ldrb", "w0, [x29, #0x8d]"),
        "hook_view_mp_update": ("ldrb", "w0, [x19, #0x2b8]"),
        "hook_mp_desc_mode_bl": ("bl", "#0x165d800"),
        "hook_mp_sync_mode_bl": ("bl", "#0x165d800"),
        "hook_footer_touch_shutter": ("ldr", "w4, [x3]"),
    }
    sites = []
    patches = []
    sites.append((0, 16, 0, z[0:16], b""))
    for _, hva, _ in hook_specs:
        g_off = hva + 4
        sites.append((g_off, 12, 0, z[g_off:g_off + 12], b""))
    for o in range(0, cave_sz, 16):
        n = min(16, cave_sz - o)
        s, c = cave_old[o:o + n], cave_new[o:o + n]
        sites.append((RX_CAVE_BASE + o, n, 1 if s != c else 0, s, c if s != c else b""))
        if s != c:
            patches.append({
                "binary": "appFw.so", "kind": "S-cave",
                "file_off": hex(RX_CAVE_BASE + o), "va": hex(RX_CAVE_BASE + o),
                "old": s.hex(), "new": c.hex(), "code": True,
                "note": "code area chunk (dead .rela.dyn ABS64 records)",
            })
    for name, va, new_b in hook_specs:
        old_b = z[va:va + 4]
        ins = list(md.disasm(old_b, va))
        assert len(ins) == 1 and (ins[0].mnemonic, ins[0].op_str) == expected_mnem[name], (name, ins)
        assert old_b != new_b and len(new_b) == 4
        sites.append((va, 4, 1, old_b, new_b))
        patches.append({
            "binary": "appFw.so", "kind": "S-hook",
            "file_off": hex(va), "va": hex(va),
            "old": old_b.hex(), "new": new_b.hex(), "code": True,
            "note": name,
        })
    assert len(sites) <= 256, f"pb_s0 too large: {len(sites)} > 256"

    hx16 = lambda b: ", ".join("0x%02x" % x for x in b.ljust(16, b"\0"))
    h = [
        f"/* Generated by contrib/a7cii/shutter3/build_shutter3_a7cii.py ({NAME}, GPL-3.0 derived from OpenGate Studio shutter_angle_zv_202). Do not edit. */",
        f"/* appFw.so {C2_SHA256[:16]}... (A7C II 2.01). kind 1: site, kind 0: guard. Cave chunks first, 14 hooks last. OFFLINE-EMULATED ONLY. */",
        f'#define PB_DESIGN "{NAME}"',
        '#define PB_LIB "appFw.so"',
        f"#define PB_N_S0 {len(sites)}",
        "#define PB_N_DS 0",
        "#define PB_N_PTR 0",
        "#define PB_N_TREE 0",
        "#define PB_MAX 256",
        f"static const struct pb_site pb_s0[{len(sites)}] = {{",
    ]
    for v, n, k, s, c in sites:
        h.append(f"    {{ 0x{v:x}, {n}, {k}, {{ {hx16(s)} }}, {{ {hx16(c)} }} }},")
    h += [
        "};",
        "static const struct pb_site pb_ds[1] = { { 0, 0, 0, { 0 }, { 0 } } };",
        "static const volatile u32 pb_ds_foff[1] = { 0 };",
        "static const struct pb_ptr pb_ptr[1] = { { 0, 0, 0, 0 } };",
        "static const volatile struct pb_treev pb_trees[1] = { { 0, 0, 0, 0 } };",
        "#define PB_BLOCK_BYTES 8UL",
        "static const u8 pb_block[8] = { 0 };",
    ]
    hdr_text = "\n".join(h) + "\n"

    design = {
        "design": NAME,
        "build": "a7c2_201",
        "camera": "ILCE-7CM2 (A7C II), firmware 2.01",
        "title": "Shutter angle 3 (field test kit): lock-free dual-plane 180-deg OSD + unified set_shut_seq hook + PAL/NTSC/S&Q/Flex-Exp support",
        "license": "GPL-3.0 (derived from OpenGate Studio shutter_angle_zv_202)",
        "generated_by": "contrib/a7cii/shutter3/build_shutter3_a7cii.py",
        "artifact_sha256": {"appFw.so": C2_SHA256},
        "rx_cave": {"base": hex(RX_CAVE_BASE), "used_bytes": len(cave_bytes), "padded_bytes": cave_sz},
        "rw_state": {"base": hex(RW_STATE_BASE), "size": RW_STATE_SIZE},
        "hooks": len(hook_specs),
        "pb_entries": len(sites),
        "labels": {k: hex(v) for k, v in labels.items()},
        "patches": patches,
        "status": "OFFLINE-EMULATED ONLY — not yet tested on physical hardware (built from A7C II 2.01 appFw.so and emulated in Unicorn ARM64)",
    }
    return cave_new, labels, hook_specs, sites, design, hdr_text


def compile_libs(hdr_path: Path):
    cc = [
        sys.executable, "-m", "ziglang", "cc",
        "-target", "aarch64-linux-gnu", "-std=gnu11", "-O1",
        "-Wall", "-Wextra", "-Werror", "-fPIC", "-shared",
        "-nostdlib", "-ffreestanding", "-fno-stack-protector", "-fno-builtin",
        "-fno-asynchronous-unwind-tables", "-Wl,-soname,libJit.so",
        "-Wl,--no-undefined", "-Wl,-z,now", "-g0", "-s", "-Wl,-z,max-page-size=4096",
    ]
    built = {}
    for lv in (36, 37, 38):
        out = HELPER_C2 / f"libJit_c2_level{lv}_{NAME}.so"
        subprocess.run(
            cc + [f"-DLEVEL={lv}", "-DPB_MAX=256", f'-DPB_H="{hdr_path}"', "-I", str(HELPER), str(HELPER / "readcheck.c"), "-o", str(out)],
            check=True,
        )
        raw = out.read_bytes()
        assert len(raw) <= 65520, f"{out.name} too large: {len(raw)}"
        built[lv] = (out, hashlib.sha256(raw).hexdigest(), len(raw))
    return built


def emu_logic(z: bytes, cave_new: bytes, labels: Dict[str, int], hook_specs, log: List[str]):
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(A.UC_ARM64_REG_CPACR_EL1, mu.reg_read(A.UC_ARM64_REG_CPACR_EL1) | (3 << 20))

    code_regions = [
        (0x01647000, 0x00004000),  # .rela.dyn RX cave (0x01648000)
        (0x0165D000, 0x00004000),  # ADDR_WIDGET_GET_MODE (0x165d800), ADDR_WIDGET_SET_MODE (0x1660490)
        (0x01790000, 0x00020000),  # ADDR_KEY_REMAP_FN (0x17935f4), 0x17913ac, 0x1792118, 0x179a518, ADDR_OSD_TOKEN_SET_STR, ADDR_TOKEN_LIST_CLEAR
        (0x0181C000, 0x00003000),  # view_mp_shutter_speed, update, fill_mp_descriptor
        (0x0183B000, 0x00002000),  # ADDR_OSD_TOKEN_SLOT (0x183bc74)
        (0x01AFE000, 0x00002000),  # bypass ABS A/B
        (0x01C2E000, 0x00002000),  # bypass mode sync
        (0x01E79000, 0x00002000),  # ADDR_KEY_REMAP_BL (0x1e79e60)
        (0x02172000, 0x00002000),  # LV1
        (0x02177000, 0x00002000),  # LV2
        (0x0217E000, 0x00002000),  # LV3
        (0x023DC000, 0x00002000),  # ADDR_OSD_FORMAT
        (0x023E4000, 0x00002000),  # ADDR_FOOTER_TOUCH_SHUTTER
        (0x02506000, 0x00002000),  # ADDR_MODEL_NOTIFY
        (0x0251D000, 0x00002000),  # ADDR_CTRL_LOCK/UNLOCK
        (0x02564000, 0x00002000),  # ADDR_SQ_FPS_SYNC
        (0x025E2000, 0x00002000),  # ADDR_MOVIE_FPS_SYNC
        (0x0266F000, 0x00002000),  # ADDR_FILE_FORMAT_SYNC
        (0x0274B000, 0x00002000),  # ADDR_SET_SHUT_SEQ
        (0x02863000, 0x0002E000),  # pure leaf getters (0x028636ac..0x0289000c)
        (0x02D46000, 0x00007000),  # sysmode_is_sq + real ADDR_BUILD_VALID_LIST (0x02d4c500)
        (0x02E06000, 0x00002000),  # lock acquire/release
        (0x04B84000, 0x00002000),  # real A7C II 2.01 shutter table (0x04b84510)
    ]
    for base, sz in code_regions:
        mu.mem_map(base, sz)
        mu.mem_write(base, z[base:base + sz])
    mu.mem_write(RX_CAVE_BASE, cave_new)
    for _, va, new_b in hook_specs:
        mu.mem_write(va, new_b)

    mu.mem_map(RW_STATE_BASE, 0x2000)
    mu.mem_map(0x07E60000, 0xA0000)
    mu.mem_map(0x10000000, 0x40000)
    STOP = 0x1003F000
    STACK = 0x1002F000
    mu.mem_write(0x10000000, bytes(0x20000))

    G_CUR_SHUT = 0x07E685F0
    G_FILE_FORMAT = 0x07E6CBD8
    G_FILE_FORMAT_ATTR = 0x07E6CBE0
    G_MOVIE_FPS_BASE = 0x07E6CC28
    G_SQ_FPS = 0x07E6D5F8
    G_EXP_MODE = 0x07E70120
    G_FLEX_TV = 0x07E81AF0
    G_SYSMODE = 0x07E825F0
    G_LIMIT_MODE = 0x07EF3CF8

    def extract_hw_shutters(exp_mode: int) -> List[Tuple[int, int]]:
        out = []
        in_range = False
        for i in range(0x5B):
            off = ADDR_SHUTTER_TABLE + i * 0x20
            w0, w4, _, _, q10 = struct.unpack_from("<IIIIQ", z, off)
            f18, f19, f1a = z[off + 0x18], z[off + 0x19], z[off + 0x1A]
            if (w0, w4) == (1, 4):
                in_range = True
            if not in_range:
                continue
            step_ok = (f18 != 0) if exp_mode != 0 else (f19 != 0)
            if (w0, w4) in ((1, 4), (1, 8000)) or (step_ok and f1a == 0):
                out.append((q10 >> 32, q10 & 0xFFFFFFFF))
            if (w0, w4) == (1, 8000):
                break
        return out

    HW_SHUTTERS = {1: extract_hw_shutters(1), 0: extract_hw_shutters(0)}
    for em in (0, 1):
        for phantom in ((1, 24), (1, 48), (1, 96)):
            assert phantom not in HW_SHUTTERS[em]

    events = {
        "locks": 0, "ctrl_locks": 0, "shut_seq_calls": [], "key_remap_calls": 0,
        "key_post_remap": 0, "key_exit": 0,
        "token_str": None, "token_clears": 0, "set_mode": [], "get_mode_calls": 0,
        "fps_sync": 0, "ff_sync": 0, "sq_sync": 0, "notifies": [],
    }
    stubs = {
        ADDR_LOCK_ACQUIRE, ADDR_LOCK_RELEASE, ADDR_CTRL_LOCK, ADDR_CTRL_UNLOCK,
        ADDR_MODEL_NOTIFY, ADDR_MEMSET_PLT, ADDR_SET_SHUT_SEQ + 4,
        0x01792118, 0x017913AC, 0x0179A518, 0x01E79F78, 0x01E79E7C,
        ADDR_OSD_TOKEN_SLOT, ADDR_OSD_TOKEN_SET_STR, ADDR_TOKEN_LIST_CLEAR,
        ADDR_WIDGET_SET_MODE, ADDR_WIDGET_GET_MODE,
        ADDR_MOVIE_FPS_SYNC + 4, ADDR_FILE_FORMAT_SYNC + 4, ADDR_SQ_FPS_SYNC + 4,
    }
    token_buf = 0x1001A000

    def pop_frame_and_ret(uc, frame_sz: int, val: int) -> None:
        sp = uc.reg_read(A.UC_ARM64_REG_SP)
        x29, lr = struct.unpack("<QQ", uc.mem_read(sp, 16))
        uc.reg_write(A.UC_ARM64_REG_X29, x29)
        uc.reg_write(A.UC_ARM64_REG_LR, lr)
        uc.reg_write(A.UC_ARM64_REG_SP, sp + frame_sz)
        uc.reg_write(W(0), val)
        uc.reg_write(A.UC_ARM64_REG_PC, lr)

    def on_code(uc, addr, size, _):
        if addr not in stubs:
            return
        if addr in (ADDR_LOCK_ACQUIRE, ADDR_LOCK_RELEASE):
            events["locks"] += 1
        elif addr in (ADDR_CTRL_LOCK, ADDR_CTRL_UNLOCK):
            events["ctrl_locks"] += 1
        elif addr == ADDR_MODEL_NOTIFY:
            events["notifies"].append(uc.reg_read(W(0)))
        elif addr == ADDR_MEMSET_PLT:
            dst, val, n = uc.reg_read(X(0)), uc.reg_read(W(1)) & 0xFF, uc.reg_read(X(2))
            uc.mem_write(dst, bytes([val]) * n)
            uc.reg_write(X(0), dst)
        elif addr == 0x01792118:
            uc.reg_write(X(0), 0)
        elif addr == 0x017913AC:
            events["key_remap_calls"] += 1
            out_ptr = uc.reg_read(X(1))
            in_ptr = uc.reg_read(X(2))
            kc = struct.unpack("<I", uc.mem_read(in_ptr, 4))[0]
            uc.mem_write(out_ptr, struct.pack("<I", 0x02070001 if kc == TOGGLE_KEY_C1 else KEY_NONE))
        elif addr == 0x0179A518:
            events["key_post_remap"] += 1
            uc.reg_write(X(0), 0)
        elif addr in (0x01E79F78, 0x01E79E7C):
            events["key_exit"] += 1
            uc.reg_write(A.UC_ARM64_REG_PC, STOP)
            return
        elif addr == ADDR_OSD_TOKEN_SLOT:
            uc.reg_write(X(0), token_buf)
            uc.reg_write(A.UC_ARM64_REG_PC, uc.reg_read(A.UC_ARM64_REG_LR))
            return
        elif addr == ADDR_OSD_TOKEN_SET_STR:
            p = uc.reg_read(X(1))
            raw = bytes(uc.mem_read(p, 24)).split(b"\0", 1)[0]
            events["token_str"] = raw.decode("utf-8", "replace")
        elif addr == ADDR_TOKEN_LIST_CLEAR:
            events["token_clears"] += 1
        elif addr == ADDR_WIDGET_SET_MODE:
            events["set_mode"].append((uc.reg_read(X(0)), uc.reg_read(W(1))))
        elif addr == ADDR_WIDGET_GET_MODE:
            events["get_mode_calls"] += 1
            uc.reg_write(W(0), 0)
            uc.reg_write(A.UC_ARM64_REG_PC, uc.reg_read(A.UC_ARM64_REG_LR))
            return
        elif addr == ADDR_MOVIE_FPS_SYNC + 4:
            events["fps_sync"] += 1
            return pop_frame_and_ret(uc, 0x90, 0)
        elif addr == ADDR_FILE_FORMAT_SYNC + 4:
            events["ff_sync"] += 1
            return pop_frame_and_ret(uc, 0x90, 0)
        elif addr == ADDR_SQ_FPS_SYNC + 4:
            events["sq_sync"] += 1
            return pop_frame_and_ret(uc, 0x70, 7)
        elif addr == ADDR_SET_SHUT_SEQ + 4:
            steps = struct.unpack("<i", struct.pack("<I", uc.reg_read(W(1))))[0]
            events["shut_seq_calls"].append(steps)
            em = 1 if struct.unpack("<I", uc.mem_read(G_EXP_MODE, 4))[0] != 0 else 0
            hw_list = HW_SHUTTERS[em]
            cur_n, cur_d = struct.unpack("<II", uc.mem_read(G_CUR_SHUT, 8))
            if (cur_n, cur_d) in hw_list:
                ni = max(0, min(len(hw_list) - 1, hw_list.index((cur_n, cur_d)) + steps))
                mu.mem_write(G_CUR_SHUT, struct.pack("<II", *hw_list[ni]))
            return pop_frame_and_ret(uc, 0x70, 1)
        uc.reg_write(A.UC_ARM64_REG_PC, uc.reg_read(A.UC_ARM64_REG_LR))

    mu.hook_add(UC_HOOK_CODE, on_code)

    def reset_events():
        for k in events:
            events[k] = 0 if isinstance(events[k], int) else ([] if isinstance(events[k], list) else None)

    def set_cam(sysmode=16, flex_tv=0, ff=7, ffa=7, movie_fps_idx=4, sq_fps_idx=3, shut=(1, 100), exp_mode=1, limit=1):
        mu.mem_write(G_SYSMODE, struct.pack("<I", sysmode))
        mu.mem_write(G_FLEX_TV, struct.pack("<I", flex_tv))
        mu.mem_write(G_FILE_FORMAT, struct.pack("<I", ff))
        mu.mem_write(G_FILE_FORMAT_ATTR, struct.pack("<I", ffa))
        for i in range(7):
            mu.mem_write(G_MOVIE_FPS_BASE + i * 0x28, struct.pack("<I", movie_fps_idx))
        mu.mem_write(G_SQ_FPS, struct.pack("<I", sq_fps_idx))
        # G_CUR_SHUT 32-byte range struct: +0 cur, +0x10 min (1/8000), +0x18 max (1/4)
        mu.mem_write(G_CUR_SHUT, struct.pack("<IIIIIIII", shut[0], shut[1], 0, 0, 1, 8000, 1, 4))
        mu.mem_write(G_EXP_MODE, struct.pack("<I", exp_mode))
        mu.mem_write(G_LIMIT_MODE, struct.pack("<I", limit))

    # A1: Hook entry (both w2=0 and w2=1 dial/button callers) + lazy init + mode gate + 3 bypasses
    set_cam(sysmode=16, flex_tv=0, ff=7, movie_fps_idx=4, shut=(1, 100))
    reset_events()
    mu.reg_write(A.UC_ARM64_REG_SP, STACK)
    mu.reg_write(A.UC_ARM64_REG_LR, STOP)
    mu.reg_write(X(0), 0x1001B000)
    mu.reg_write(W(1), 1)
    mu.reg_write(W(2), 1)  # w2=1 wrap flag must step angle too!
    mu.emu_start(ADDR_SET_SHUT_SEQ, STOP, count=200000)
    assert mu.reg_read(A.UC_ARM64_REG_PC) == STOP
    st_magic, st_en, st_idx = struct.unpack("<III", mu.mem_read(RW_STATE_BASE, 12))
    act_n, act_d = struct.unpack("<II", mu.mem_read(RW_STATE_BASE + OFF_ACT_NUMER, 8))
    cur_n, cur_d = struct.unpack("<II", mu.mem_read(G_CUR_SHUT, 8))
    assert (st_magic, st_en, st_idx) == (STATE_MAGIC, 1, 7)
    assert (act_n, act_d) == (1, 50) and (cur_n, cur_d) == (1, 50)
    assert KEY_CUR_SHUTTER in events["notifies"]
    # Step back with w2=0 to restore idx=6 (180 deg)
    mu.reg_write(A.UC_ARM64_REG_SP, STACK)
    mu.reg_write(A.UC_ARM64_REG_LR, STOP)
    mu.reg_write(X(0), 0x1001B000)
    mu.reg_write(W(1), 0xFFFFFFFF)
    mu.reg_write(W(2), 0)
    mu.emu_start(ADDR_SET_SHUT_SEQ, STOP, count=200000)
    assert struct.unpack("<I", mu.mem_read(RW_STATE_BASE + OFF_ANGLE_IDX, 4))[0] == 6

    for bypass_lr in (RET_BYPASS_MODE_SYNC, RET_BYPASS_ABS_A, RET_BYPASS_ABS_B):
        reset_events()
        mu.reg_write(A.UC_ARM64_REG_SP, STACK)
        mu.reg_write(A.UC_ARM64_REG_LR, bypass_lr)
        mu.reg_write(X(0), 0x1001B000)
        mu.reg_write(W(1), 1)
        mu.reg_write(W(2), 0)
        mu.emu_start(ADDR_SET_SHUT_SEQ, bypass_lr, count=1000)
        assert events["shut_seq_calls"] == [1]

    for label, sm, ftv, want in (
        ("Stills M", 0, 0, 0), ("Movie M", 16, 0, 1), ("Movie S", 15, 0, 1),
        ("S&Q S", 20, 0, 1), ("S&Q M", 21, 0, 1),
        ("Movie Flex ManualTv", 27, 1, 1), ("Movie Flex AutoTv", 27, 0, 0),
        ("S&Q Flex ManualTv", 28, 1, 1), ("S&Q Flex AutoTv", 28, 0, 0),
    ):
        set_cam(sysmode=sm, flex_tv=ftv)
        reset_events()
        mu.reg_write(A.UC_ARM64_REG_SP, STACK)
        mu.reg_write(A.UC_ARM64_REG_LR, STOP)
        mu.emu_start(labels["fn_is_movie_manual_tv_lockfree"], STOP, count=500)
        assert mu.reg_read(W(0)) == want and events["locks"] == 0, (label, mu.reg_read(W(0)), want)
    log.append("PASS A1 hook entry + 3 internal bypasses + lock-free sysmode/flex-tv gate across 9 modes")

    # A2: Real ADDR_BUILD_VALID_LIST check for 23.98p (1/24 skipped, 1/50 selected)
    out_buf = 0x10010000
    req = 0x10012000
    mu.mem_write(out_buf, bytes(0x400))
    mu.mem_write(req, struct.pack("<IIIIIIII", 1, 50, 0, 0, 1, 8000, 1, 4))
    mu.reg_write(A.UC_ARM64_REG_SP, STACK)
    mu.reg_write(A.UC_ARM64_REG_LR, STOP)
    mu.reg_write(X(0), req)
    mu.reg_write(W(1), 1)
    mu.reg_write(W(2), 1)
    mu.reg_write(W(3), 0)
    mu.reg_write(W(4), 0)
    mu.reg_write(X(8), out_buf)
    mu.emu_start(ADDR_BUILD_VALID_LIST, STOP, count=100000)
    cnt = struct.unpack("<Q", mu.mem_read(out_buf + 8, 8))[0]
    pairs = [struct.unpack("<II", mu.mem_read(out_buf + 0x158 + 8 * k, 8))[::-1] for k in range(cnt)]
    assert (1, 24) not in pairs and (1, 50) in pairs
    log.append(f"PASS A2 real A7C II ADDR_BUILD_VALID_LIST ({cnt} speeds): 1/24 excluded (w3=w4=0), 1/50 present")

    # A3: PAL / NTSC / S&Q / FileFormat=12 attr sync hooks
    cases = [
        ("movie HS 4K 25p",   16,  6, 0, 3, 7, ADDR_MOVIE_FPS_SYNC,   (1, 50)),
        ("movie S 4K 29.97p", 16,  7, 0, 2, 7, ADDR_MOVIE_FPS_SYNC,   (1, 60)),
        ("movie HS 4K 50p",   16, 12, 6, 1, 7, ADDR_MOVIE_FPS_SYNC,   (1, 100)),
        ("movie S-I DCI 25p", 16, 11, 0, 3, 7, ADDR_MOVIE_FPS_SYNC,   (1, 50)),
        ("movie 59.94p",      16,  7, 0, 0, 7, ADDR_MOVIE_FPS_SYNC,   (1, 125)),
        ("movie 119.88p",     16,  7, 0, 5, 7, ADDR_MOVIE_FPS_SYNC,   (1, 250)),
        ("movie 24.00p",      16, 11, 0, 7, 7, ADDR_MOVIE_FPS_SYNC,   (1, 50)),
        ("movie 23.98p",      16,  7, 0, 4, 7, ADDR_FILE_FORMAT_SYNC, (1, 50)),
        ("S&Q 100fps",        21,  7, 0, 3, 3, ADDR_SQ_FPS_SYNC,      (1, 200)),
    ]
    for label, sm, ff, ffa, mfps, sqfps, sync_va, want_shut in cases:
        mu.mem_write(RW_STATE_BASE + OFF_ENABLED, struct.pack("<I", 1))
        mu.mem_write(RW_STATE_BASE + OFF_ANGLE_IDX, struct.pack("<I", DEFAULT_ANGLE_IDX))
        set_cam(sysmode=sm, flex_tv=0, ff=ff, ffa=ffa, movie_fps_idx=mfps, sq_fps_idx=sqfps, shut=(1, 1000))
        reset_events()
        mu.reg_write(A.UC_ARM64_REG_SP, STACK)
        mu.reg_write(A.UC_ARM64_REG_LR, STOP)
        mu.reg_write(X(0), 0x1001C000)
        mu.reg_write(W(1), mfps if sync_va != ADDR_SQ_FPS_SYNC else sqfps)
        mu.emu_start(sync_va, STOP, count=200000)
        got = struct.unpack("<II", mu.mem_read(RW_STATE_BASE + OFF_ACT_NUMER, 8))
        assert got == want_shut, (label, got, want_shut)
    # Test MOVIE_FPS fallback slot (index 8 == INVALID reads [x0, #8])
    mu.mem_write(RW_STATE_BASE + OFF_ENABLED, struct.pack("<I", 1))
    mu.mem_write(RW_STATE_BASE + OFF_ANGLE_IDX, struct.pack("<I", DEFAULT_ANGLE_IDX))
    set_cam(sysmode=16, flex_tv=0, ff=7, movie_fps_idx=8, shut=(1, 1000))
    mu.mem_write(G_MOVIE_FPS_BASE + 2 * 0x28 + 8, struct.pack("<I", 1))  # 50p in fallback slot
    mu.reg_write(A.UC_ARM64_REG_SP, STACK)
    mu.reg_write(A.UC_ARM64_REG_LR, STOP)
    mu.emu_start(labels["fn_get_fps_x100"], STOP, count=2000)
    assert mu.reg_read(W(0)) == 5000
    log.append(f"PASS A3 FPS/format sync ({len(cases)} scenarios + A7C II MovieFPS INVALID=8 fallback)")

    # A4: Real key dispatch (0x01E79E18..0x01E79F78 + 0x017935F4) C1 toggle ON -> OFF -> ON + stills pass-through
    key_buf = 0x1001D000
    key_out = 0x1001D200
    key_raw = 0x1001D400
    set_cam(sysmode=16, flex_tv=0, ff=7, movie_fps_idx=4, shut=(1, 1000))
    mu.mem_write(RW_STATE_BASE + OFF_ENABLED, struct.pack("<I", 1))
    mu.mem_write(RW_STATE_BASE + OFF_ANGLE_IDX, struct.pack("<I", DEFAULT_ANGLE_IDX))

    def run_key_dispatch(kc: int):
        mu.mem_write(key_raw, struct.pack("<IIII", 1, 0, kc, 0))
        x29_base = STACK - 0x2E0
        mu.mem_write(x29_base + 0x1F0, struct.pack("<I", 0))
        mu.mem_write(x29_base + 0x1F8, struct.pack("<I", kc))
        mu.mem_write(x29_base + 0x80, struct.pack("<I", KEY_NONE))
        mu.reg_write(A.UC_ARM64_REG_SP, x29_base)
        mu.reg_write(X(29), x29_base)
        mu.reg_write(X(19), KEY_NONE)
        mu.reg_write(X(20), x29_base + 0x1F0)
        mu.reg_write(X(21), 0)
        mu.reg_write(X(24), key_raw - 8)
        mu.reg_write(X(25), 0)
        mu.reg_write(X(27), 0x1001E000)
        mu.reg_write(A.UC_ARM64_REG_LR, STOP)
        mu.emu_start(0x01E79E18, STOP, count=200000)
        assert mu.reg_read(A.UC_ARM64_REG_PC) == STOP
        buf_k = struct.unpack("<I", mu.mem_read(x29_base + 0x1F8, 4))[0]
        out_k = struct.unpack("<I", mu.mem_read(x29_base + 0x80, 4))[0]
        return buf_k, out_k

    # Regression check: stock 0x017935F4 would remap C1 -> 0x02070001 if not intercepted before 0x01E79E60
    mu.mem_write(key_buf, struct.pack("<I", TOGGLE_KEY_C1))
    mu.mem_write(key_out, struct.pack("<I", KEY_NONE))
    mu.mem_write(key_raw, struct.pack("<I", TOGGLE_KEY_C1))
    mu.reg_write(A.UC_ARM64_REG_SP, STACK)
    mu.reg_write(A.UC_ARM64_REG_LR, STOP)
    mu.reg_write(X(0), 0x1001E058)
    mu.reg_write(X(1), key_buf)
    mu.reg_write(X(2), key_out)
    mu.reg_write(X(3), key_raw)
    mu.emu_start(ADDR_KEY_REMAP_FN, STOP, count=20000)
    assert struct.unpack("<I", mu.mem_read(key_buf, 4))[0] == 0x02070001

    # Other key passes through to 0x017935F4
    reset_events()
    run_key_dispatch(0x01010001)
    assert events["key_remap_calls"] == 1

    # Movie manual: C1 press toggles OFF and suppresses both buf_key & out_key to KEY_NONE
    reset_events()
    buf_k, out_k = run_key_dispatch(TOGGLE_KEY_C1)
    assert buf_k == KEY_NONE and out_k == KEY_NONE
    assert struct.unpack("<I", mu.mem_read(RW_STATE_BASE + OFF_ENABLED, 4))[0] == 0
    assert KEY_CUR_SHUTTER in events["notifies"]
    assert events["key_remap_calls"] == 0 and events["key_post_remap"] == 0

    for k_extra in (TOGGLE_KEY_C1_OFF, TOGGLE_KEY_C1_REPEAT):
        buf_k, out_k = run_key_dispatch(k_extra)
        assert buf_k == KEY_NONE and out_k == KEY_NONE

    # Movie manual: C1 toggles back ON -> 180 deg @ 23.98p -> 1/50
    reset_events()
    buf_k, out_k = run_key_dispatch(TOGGLE_KEY_C1)
    assert buf_k == KEY_NONE and out_k == KEY_NONE
    assert struct.unpack("<I", mu.mem_read(RW_STATE_BASE + OFF_ENABLED, 4))[0] == 1
    assert struct.unpack("<II", mu.mem_read(RW_STATE_BASE + OFF_ACT_NUMER, 8)) == (1, 50)

    # Stills mode: C1 passes straight through to 0x017935F4 custom remapper (0x02070001)
    set_cam(sysmode=0, flex_tv=0)
    reset_events()
    buf_k, _ = run_key_dispatch(TOGGLE_KEY_C1)
    assert events["key_remap_calls"] == 1 and buf_k == 0x02070001
    log.append("PASS A4 real-dispatch C1 key toggle (ON->OFF->ON), C1_OFF/REPEAT consume, stills remapper passthrough")

    # A5: Dual-plane OSD (osd_format + view_mp + LV1..3 + view_mp_update + mp_desc/sync + FooterTouch)
    fmt_obj = 0x10020000
    mu.mem_write(fmt_obj, bytes(0x400))
    mu.mem_write(fmt_obj + 0x40, b"\x01")
    mu.mem_write(RW_STATE_BASE + OFF_ENABLED, struct.pack("<I", 1))
    mu.mem_write(RW_STATE_BASE + OFF_ANGLE_IDX, struct.pack("<I", DEFAULT_ANGLE_IDX))
    set_cam(sysmode=16, flex_tv=0, ff=7, movie_fps_idx=4)
    reset_events()
    mu.reg_write(A.UC_ARM64_REG_SP, STACK)
    mu.reg_write(X(19), fmt_obj)
    mu.reg_write(W(20), 0)
    mu.emu_start(ADDR_OSD_FORMAT, ADDR_OSD_FORMAT_EPILOGUE, count=2000)
    assert events["locks"] == 0 and events["token_str"] == "180\u00b0"
    assert mu.mem_read(fmt_obj + 0x43, 1)[0] == OSD_SENTINEL
    assert mu.mem_read(fmt_obj + 0x40, 1)[0] == 0

    wobj = 0x10021000
    mu.mem_write(wobj, bytes(0x900))
    mu.mem_write(wobj + 0x294, struct.pack("<I", 360))
    mu.mem_write(wobj + 0x2BB, bytes([OSD_SENTINEL]))
    mu.reg_write(A.UC_ARM64_REG_SP, STACK)
    mu.reg_write(X(19), wobj + 0x780)
    mu.reg_write(X(20), wobj)
    mu.emu_start(ADDR_OSD_VIEW_MP, ADDR_OSD_VIEW_MP_JOIN, count=50)
    assert mu.reg_read(W(0)) == (OSD_RAW_STR_PAT & 0xFFFF)
    assert struct.unpack("<I", mu.mem_read(wobj + 0x780 + 0x4C, 4))[0] == OSD_HALIGN_CENTER
    assert struct.unpack("<I", mu.mem_read(wobj + 0x780 + 0x20, 4))[0] == 94

    for lv_va, lv_join in ((ADDR_OSD_LV1, ADDR_OSD_LV1_JOIN), (ADDR_OSD_LV2, ADDR_OSD_LV2_JOIN), (ADDR_OSD_LV3, ADDR_OSD_LV3_JOIN)):
        mu.mem_write(STACK + 0x83, bytes([OSD_SENTINEL]))
        mu.reg_write(A.UC_ARM64_REG_SP, STACK)
        mu.reg_write(A.UC_ARM64_REG_X29, STACK)
        mu.emu_start(lv_va, lv_join, count=50)
        assert mu.reg_read(W(0)) == (OSD_RAW_STR_PAT & 0xFFFF)
        mu.mem_write(STACK + 0x83, b"\x00")
        mu.mem_write(STACK + 0x8D, b"\x00")
        mu.mem_write(STACK + 0x8E, b"\x00")
        mu.reg_write(A.UC_ARM64_REG_SP, STACK)
        mu.reg_write(A.UC_ARM64_REG_X29, STACK)
        mu.emu_start(lv_va, lv_va + 4, count=50)
        assert mu.reg_read(W(0)) == 0

    fparam, fmodel = 0x10022000, 0x10023000
    mu.mem_write(fparam, bytes(0x400))
    mu.mem_write(fmodel, struct.pack("<II", 1, 60))
    mu.mem_write(RW_STATE_BASE + OFF_ANGLE_IDX, struct.pack("<I", 1))
    reset_events()
    mu.reg_write(A.UC_ARM64_REG_SP, STACK)
    mu.reg_write(X(1), fparam)
    mu.reg_write(X(3), fmodel)
    mu.reg_write(X(20), fmodel)
    mu.emu_start(ADDR_FOOTER_TOUCH_SHUTTER, ADDR_FOOTER_TOUCH_RET, count=2000)
    assert events["token_str"] == "300\u00b0"
    assert struct.unpack("<I", mu.mem_read(fparam + 0x30, 4))[0] == OSD_FOOTER_PAT

    for vis, hide in ((0, 0), (1, 1)):
        reset_events()
        mu.mem_write(wobj + 0x2A4, bytes([vis]))
        mu.mem_write(wobj + 0x2B8, bytes([hide]))
        mu.reg_write(X(19), wobj)
        mu.reg_write(A.UC_ARM64_REG_SP, STACK)
        mu.emu_start(ADDR_VIEW_MP_UPDATE, ADDR_VIEW_MP_UPDATE_RET, count=100)
        assert events["set_mode"] == [(wobj + 0x5A8, 3)]

    for bl_va in (ADDR_MP_DESC_MODE_BL, ADDR_MP_SYNC_MODE_BL):
        reset_events()
        mu.mem_write(wobj + 0x208, struct.pack("<I", 5))
        mu.mem_write(wobj + 0x2BB, bytes([OSD_SENTINEL]))
        mu.reg_write(X(0), wobj)
        mu.reg_write(A.UC_ARM64_REG_SP, STACK)
        mu.emu_start(bl_va, bl_va + 4, count=100)
        assert mu.reg_read(W(0)) == 3 and events["get_mode_calls"] == 0

        reset_events()
        mu.mem_write(wobj + 0x208, struct.pack("<I", 0xC))
        mu.reg_write(X(0), wobj)
        mu.emu_start(bl_va, bl_va + 4, count=100)
        assert mu.reg_read(W(0)) == 0 and events["get_mode_calls"] == 1

    assert OSD_RAW_STR_PAT == 0x0200A0C2 and OSD_FOOTER_PAT == 0x0200A0B3
    log.append("PASS A5 dual-plane OSD: lock-free osd_format ('180\u00b0', 0 locks), view_mp/LV1-3, FooterTouch, child hide at +0x5a8, pure ${v1} IDs")


def run_pb_so(so_path: Path, app_mem: bytearray, fail_write=None):
    elf = so_path.read_bytes()
    assert elf[:4] == b"\x7fELF" and struct.unpack_from("<H", elf, 0x12)[0] == 183 and len(elf) <= 65520
    off, es, num = struct.unpack_from("<Q", elf, 0x20)[0], *struct.unpack_from("<HH", elf, 0x36)
    ph = [struct.unpack_from("<IIQQQQQQ", elf, off + k * es) for k in range(num)]
    SO, APP, STACK, STOP = 0x10000000, 0x7F00000000, 0x40000000, 0x50000000
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(A.UC_ARM64_REG_CPACR_EL1, mu.reg_read(A.UC_ARM64_REG_CPACR_EL1) | (3 << 20))
    for base, size in ((SO, 0x100000), (STACK, 0x100000), (STOP, 0x1000)):
        mu.mem_map(base, size)
    mu.mem_map(APP, APPFW_MAPPED)
    mu.mem_write(APP, bytes(app_mem[:APPFW_MAPPED]))
    for p in ph:
        if p[0] == 1:
            mu.mem_write(SO + p[3], elf[p[2]:p[2] + p[5]])
    dyn = next(p for p in ph if p[0] == 2)
    dt = {}
    for pos in range(dyn[2], dyn[2] + dyn[5], 16):
        t, v = struct.unpack_from("<qQ", elf, pos)
        if t == 0:
            break
        dt.setdefault(t, v)
    rela_v, rela_sz = dt.get(7, 0), dt.get(8, 0)
    for pos in range(rela_v, rela_v + rela_sz, 24):
        r_off, r_info, r_add = struct.unpack_from("<QQq", mu.mem_read(SO + pos, 24))
        if (r_info & 0xFFFFFFFF) == 1027:
            mu.mem_write(SO + r_off, struct.pack("<Q", SO + r_add))
    ctor = struct.unpack_from("<Q", mu.mem_read(SO + dt[25], 8))[0]
    maps = f"{APP:x}-{APP + APPFW_MAPPED:x} r-xp 00000000 00:00 0 /usr/lib/appFw.so\n".encode()
    st = {"nxt": 10, "files": {}, "out": bytearray(), "writes": []}

    def rd_cstr(a):
        b = bytearray()
        while len(b) < 256:
            c = mu.mem_read(a + len(b), 1)[0]
            if c == 0:
                return b.decode("ascii", "replace")
            b.append(c)
        raise ValueError("unterminated path")

    def svc(uc, intno, _):
        nr = uc.reg_read(X(8))
        a = [uc.reg_read(X(k)) for k in range(6)]
        ret = -38
        if nr == 56:
            p = rd_cstr(a[1])
            fd = st["nxt"]
            st["nxt"] += 1
            if p == "/tmp_wbshd/readcheck_result.txt":
                st["files"][fd] = [p, None, 0]
            elif p == "/proc/self/maps":
                st["files"][fd] = [p, maps, 0]
            elif p == "/proc/self/mem":
                st["files"][fd] = [p, None, 0]
            else:
                ret = -2
                fd = -1
            if fd >= 0:
                ret = fd
        elif nr == 57:
            st["files"].pop(a[0], None)
            ret = 0
        elif nr == 63:
            f = st["files"][a[0]]
            buf = f[1]
            c = buf[f[2]:f[2] + a[2]]
            uc.mem_write(a[1], c)
            f[2] += len(c)
            ret = len(c)
        elif nr == 64:
            assert st["files"][a[0]][0] == "/tmp_wbshd/readcheck_result.txt"
            st["out"] += bytes(uc.mem_read(a[1], a[2]))
            ret = a[2]
        elif nr == 67:
            assert st["files"][a[0]][0] == "/proc/self/mem" and APP <= a[3] and a[3] + a[2] <= APP + APPFW_MAPPED
            uc.mem_write(a[1], bytes(app_mem[a[3] - APP:a[3] - APP + a[2]]))
            ret = a[2]
        elif nr == 68:
            assert st["files"][a[0]][0] == "/proc/self/mem" and APP <= a[3] and a[3] + a[2] <= APP + APPFW_MAPPED
            st["writes"].append(a[3] - APP)
            if fail_write is not None and len(st["writes"]) == fail_write:
                ret = -5
            else:
                data = bytes(uc.mem_read(a[1], a[2]))
                uc.mem_write(a[3], data)
                app_mem[a[3] - APP:a[3] - APP + a[2]] = data
                ret = a[2]
        elif nr in (61, 175):
            ret = 0
        else:
            raise AssertionError(f"unhandled syscall {nr}")
        uc.reg_write(X(0), ret & 0xFFFFFFFFFFFFFFFF)

    mu.hook_add(UC_HOOK_INTR, svc)
    mu.reg_write(A.UC_ARM64_REG_SP, STACK + 0xF0000)
    mu.reg_write(A.UC_ARM64_REG_LR, STOP)
    mu.emu_start(ctor, STOP, count=200_000_000)
    assert mu.reg_read(A.UC_ARM64_REG_PC) == STOP and not st["files"]
    return st["out"].decode(), st["writes"]


def emu_libs(z: bytes, sites, built: Dict[int, Tuple[Path, str, int]], log: List[str]):
    u36, u37, u38 = built[36][0], built[37][0], built[38][0]
    write_offs = [v for v, _, k, _, _ in sites if k == 1]

    mem = bytearray(z[:APPFW_MAPPED])
    rep, w = run_pb_so(u36, mem)
    assert "verdict: READY:" in rep and not w and mem == z[:APPFW_MAPPED], rep
    rep, w = run_pb_so(u37, mem)
    assert "DONE" in rep and w == write_offs, (rep, len(w))
    assert all(off >= 0x0181C000 for off in w[-14:]) and all(RX_CAVE_BASE <= off < RX_CAVE_LIMIT for off in w[:-14])
    applied_snap = bytes(mem)
    rep, w = run_pb_so(u37, mem)
    assert "NOTHING TO DO" in rep and not w and mem == applied_snap, rep
    rep, w = run_pb_so(u38, mem)
    assert "DONE" in rep and w == write_offs[::-1] and mem == z[:APPFW_MAPPED], rep
    rep, w = run_pb_so(u38, mem)
    assert "NOTHING TO DO" in rep and not w, rep
    log.append(f"PASS B1 levels 36/37/38 lifecycle: check 0 writes, apply {len(write_offs)} sites (cave first, 14 hooks last), re-apply no-op, putback reverse bit-exact")

    for what, at in (
        ("ELF guard", 0x04),
        ("cave byte", RX_CAVE_BASE + 0x40),
        ("hook byte (osd_format)", ADDR_OSD_FORMAT),
        ("hook byte (mp_desc)", ADDR_MP_DESC_MODE_BL),
    ):
        bad = bytearray(z[:APPFW_MAPPED])
        bad[at] ^= 1
        snap = bytes(bad)
        rep, w = run_pb_so(u37, bad)
        assert "nothing is written" in rep and not w and bad == snap, (what, rep)
    log.append("PASS B2 refusals: 4 corrupted guard/cave/hook cases refused with 0 writes")

    n_tot = len(write_offs)
    for tag, so, start_img in (("apply", u37, z[:APPFW_MAPPED]), ("putback", u38, applied_snap)):
        for pos in (1, 10, n_tot - 14, n_tot - 13, n_tot):
            m = bytearray(start_img)
            rep, _ = run_pb_so(so, m, fail_write=pos)
            assert "NOT DONE" in rep and m == start_img, (tag, pos, rep)
    log.append("PASS B3 rollback: pwrite failures across cave & hooks roll back bit-exact (apply & putback)")


def main():
    verify_only = "--verify-only" in sys.argv
    app_path = resolve_appfw()
    z = app_path.read_bytes()
    assert hashlib.sha256(z).hexdigest() == C2_SHA256, f"appFw.so SHA-256 mismatch: {app_path}"
    cave_new, labels, hook_specs, sites, design, hdr_text = build_artifacts(z)

    hdr_path = HELPER / f"expected_pb_{NAME}.h"
    if not verify_only:
        hdr_path.write_bytes(hdr_text.encode("ascii"))
        (HERE / f"expected_pb_{NAME}.h").write_bytes(hdr_text.encode("ascii"))
        jtxt = (json.dumps(design, indent=2) + "\n").encode("utf8")
        (HERE / f"{NAME}.json").write_bytes(jtxt)
        (DESIGNS / f"{NAME}.json").write_bytes(jtxt)
        built = compile_libs(hdr_path)
        for lv, (p, sha, sz) in built.items():
            print(f"BUILT {p.name} (level {lv}): {sz} bytes, sha256={sha}")
    else:
        assert hdr_path.exists()
        built = {
            lv: (HELPER_C2 / f"libJit_c2_level{lv}_{NAME}.so", "", 0)
            for lv in (36, 37, 38)
        }

    log = [f"=== Emulation of {NAME} (libJit_c2_level36/37/38_{NAME}.so, OFFLINE-EMULATED ONLY) ==="]
    emu_logic(z, cave_new, labels, hook_specs, log)
    emu_libs(z, sites, built, log)
    log.append("ALL PASS")
    out = "\n".join(log) + "\n"
    print(out, end="")
    if not verify_only:
        (HERE / "emulation_result_shutter3_a7cii.txt").write_bytes(out.encode("utf8"))


if __name__ == "__main__":
    main()
