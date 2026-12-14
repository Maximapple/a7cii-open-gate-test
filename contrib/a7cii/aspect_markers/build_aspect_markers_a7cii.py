#!/usr/bin/env python3
"""Generate aspect16_c2_v1 and aspect_bkclamp_c2_v1 designs, PB headers, and libJit_c2_level{36,37,38}_*.so.

100% volatile RAM-only appFw.so step modules for Sony A7C II (ILCE-7CM2) firmware 2.01:
  1. aspect_bkclamp_c2_v1 (levels 36/37/38): clamps un-stock BKID_APP_SETTING_CENTER /
     BKID_APP_MR_SETTING_CENTER (0x02CF0323 / 0x02CF0324) val == 8 (16:9, mask 0x0100)
     and >= 16 -> 0 (Off) before reaching Backup.bin.
     Hooks THREAD_PRE (0x035AA84C) and WRAPPER (0x035AA890) into dead .rela.dyn ABS64 cave
     0x01638010..0x01638148 with private .bss slots 0x098A0100 / 0x098A0108, chaining cleanly
     into STUB (0x0165EB40) and ALL existing Backup_write hooks on fork/* (camid/bkclamp3 at
     STUB+0) without collision.
  2. aspect16_c2_v1 (levels 36/37/38): unlocks the single stock-gated 16:9 option (val=8)
     for full 16/16 Aspect Marker parity:
       - row[8].c13 at 0x059E837E (file_off 0x059D837E): 0 -> 1
       - row[8] inh_0x1bc5d10 + 0x1C (0x01BC5D2C): ldrb w20, [x0, #0x1d] -> [x0, #0x19] (inherit 4:3)
       - HAITA[0x625][8] at 0x04B2F9F8: 0 -> 1
       - Guard branch 0x026B060C (cmp w21, #8; b.ne #0x26b0674) -> b #0x26b0674

Stock parity notes:
  - A7C II 2.01 defines all 16 Aspect Marker options (val=0..15) and enables 15/16 stock,
    hiding only val=8 (16:9). OSD functions 0x02DFDCBC and 0x02E0016C natively support val=8.
  - Variable Shutter (HIGH_RES_SS, sid=0x5F1, BKID 0x02CF02E6/0x02CF02E7) is already 100% enabled
    in stock A7C II 2.01 firmware.

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
from __future__ import annotations

import argparse
import hashlib
import io
import json
import struct
import subprocess
import sys
from pathlib import Path

from capstone import CS_ARCH_ARM64, CS_MODE_ARM, Cs
from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
CT6 = REPO / "windows/tools/camera_tests/CT6_memory_read_check"
HELPER_C2 = CT6 / "helper_c2"
DESIGNS = REPO / "windows/tools/modding/designs"
PB_C = HERE / "aspect_pb.c"

APPFW_SHA256 = "2ea02f7ecbc5bb917316fe8ef4ce5ffd87eb66efaae78ba2ce11420552df539b"
SEG1_VA_START = 0x051B7718
SEG1_FOFF_START = 0x051A7718
SEG1_DELTA = SEG1_VA_START - SEG1_FOFF_START

STUB = 0x0165EB40
THREAD_PRE = 0x035AA84C
THREAD_CALL = 0x035AA850
WRAPPER = 0x035AA890
WRAPPER_TAIL = 0x035AA89C
WRAPPER_RETS = (0x02F9B130, 0x02F9BC28, 0x02FADB44, 0x02FF0778, 0x02FF0AEC)

CAVE_START = 0x01638010
CAVE_SIZE = 0x138  # 312 B = 13 contiguous 24-byte dead .rela.dyn ABS64 entries
SLOT_PAGE = 0x098A0000
SLOT_WRK = 0x100
SLOT_THR = 0x108
BKID_CENTER = 0x02CF0323
BKID_MR_CENTER = 0x02CF0324
UNSTOCK_MASK = 0x0100  # bit 8 (val=8, 16:9)

ROW8_C13_VA = 0x059E837E
INH8_LDRB_VA = 0x01BC5D2C
HAITA8_VA = 0x04B2F9F8
GUARD_BR_VA = 0x026B060C


def va_to_foff(va: int) -> int:
    return va if va < SEG1_VA_START else va - SEG1_DELTA


def fmt_c_bytes(data: bytes) -> str:
    padded = list(data) + [0] * (16 - len(data))
    return "{ " + ", ".join(f"0x{b:02x}" for b in padded) + " }"


def adr(rd: int, pc: int, to: int) -> int:
    d = to - pc
    assert -(1 << 20) <= d < (1 << 20)
    return 0x10000000 | ((d & 3) << 29) | (((d >> 2) & 0x7FFFF) << 5) | rd


def adrp(rd: int, pc: int, to_page: int) -> int:
    assert (to_page & 0xFFF) == 0
    d = (to_page - (pc & ~0xFFF)) >> 12
    assert -(1 << 20) <= d < (1 << 20)
    return 0x90000000 | ((d & 3) << 29) | (((d >> 2) & 0x7FFFF) << 5) | rd


def b(pc: int, to: int) -> int:
    d = (to - pc) // 4
    assert (to - pc) % 4 == 0 and -(1 << 25) <= d < (1 << 25)
    return 0x14000000 | (d & 0x3FFFFFF)


def bcond(pc: int, to: int, cond: int) -> int:
    d = (to - pc) // 4
    assert (to - pc) % 4 == 0 and -(1 << 18) <= d < (1 << 18)
    return 0x54000000 | ((d & 0x7FFFF) << 5) | cond


def cbz(rt: int, pc: int, to: int) -> int:
    d = (to - pc) // 4
    assert (to - pc) % 4 == 0 and -(1 << 18) <= d < (1 << 18)
    return 0xB4000000 | ((d & 0x7FFFF) << 5) | rt


def tbz_w(rt: int, bit: int, pc: int, to: int) -> int:
    d = (to - pc) // 4
    assert (to - pc) % 4 == 0 and -(1 << 13) <= d < (1 << 13)
    return 0x36000000 | ((bit >> 5) << 31) | ((bit & 0x1F) << 19) | ((d & 0x3FFF) << 5) | rt


def movz_w(rd: int, imm: int) -> int:
    assert 0 <= imm < 0x10000
    return 0x52800000 | (imm << 5) | rd


def movk_w16(rd: int, imm: int) -> int:
    assert 0 <= imm < 0x10000
    return 0x72A00000 | (imm << 5) | rd


def sub_w_imm(rd: int, rn: int, imm: int) -> int:
    assert 0 <= imm < 0x1000
    return 0x51000000 | (imm << 10) | (rn << 5) | rd


def cmp_w_imm(rn: int, imm: int) -> int:
    assert 0 <= imm < 0x1000
    return 0x7100001F | (imm << 10) | (rn << 5)


def ldr_x(rt: int, rn: int, off: int = 0) -> int:
    assert off % 8 == 0 and 0 <= off < 0x8000
    return 0xF9400000 | ((off // 8) << 10) | (rn << 5) | rt


def str_x(rt: int, rn: int, off: int = 0) -> int:
    assert off % 8 == 0 and 0 <= off < 0x8000
    return 0xF9000000 | ((off // 8) << 10) | (rn << 5) | rt


CC_EQ, CC_NE, CC_HS, CC_HI = 0, 1, 2, 8


def assemble_bkclamp_islands(base: int) -> tuple[list[int], int, int]:
    """Assemble CAVE_WRP (0x035AA890 -> 0x035AA89C) and CAVE_THR (0x035AA84C -> 0x035AA850)."""
    w: list[int] = []
    fix: dict[int, tuple[str, int | None, int | None, int | None]] = {}
    lab: dict[str, int] = {}
    pc = lambda: base + 4 * len(w)

    def br(name: str, cond: int | None = None, rt: int | None = None, tbz_bit: int | None = None) -> None:
        fix[len(w)] = (name, cond, rt, tbz_bit)
        w.append(0)

    # ---- CAVE_WRP: w0=bkid, x1=buf, x30=caller_ret ----
    wrp_va = pc()
    br("WRP_END", rt=1)                            # cbz x1, WRP_END
    w.append(0x53107C00 | (0 << 5) | 14)           # lsr w14, w0, #16
    w.append(movz_w(15, 0x02CF))                   # movz w15, #0x02cf
    w.append(0x6B0F01DF)                           # cmp w14, w15
    br("WRP_END", CC_NE)

    w.append(0x53003C00 | (0 << 5) | 14)           # uxth w14, w0
    w.append(sub_w_imm(15, 14, 0x0323))            # sub w15, w14, #0x323
    w.append(cmp_w_imm(15, 1))                     # cmp w15, #1
    br("WRP_END", CC_HI)

    w.append(0x3940002E)                           # ldrb w14, [x1]
    w.append(cmp_w_imm(14, 16))                    # cmp w14, #16
    br("WRP_CHK_CALLER", CC_HS)
    w.append(movz_w(15, UNSTOCK_MASK))             # movz w15, #0x0100
    w.append(0x1ACE25EE)                           # lsr w14, w15, w14
    br("WRP_END", rt=14, tbz_bit=0)                # tbz w14, #0, WRP_END

    lab["WRP_CHK_CALLER"] = len(w)
    link = pc()
    w.append(adr(15, link, link))
    w.append(movz_w(14, link & 0xFFFF))
    w.append(movk_w16(14, link >> 16))
    w.append(0xCB0E01EF)                           # sub x15, x15, x14 (appFw base)
    w.append(0xCB0F03CE)                           # sub x14, x30, x15 (caller offset)
    for ret_va in WRAPPER_RETS:
        w.append(movz_w(15, ret_va & 0xFFFF))
        w.append(movk_w16(15, ret_va >> 16))
        w.append(0xEB0F01DF)                       # cmp x14, x15
        br("WRP_CLAMP", CC_EQ)
    br("WRP_END")

    lab["WRP_CLAMP"] = len(w)
    w.append(adrp(15, pc(), SLOT_PAGE))
    w.append(0x910001F0 | (SLOT_WRK << 10))        # add x16, x15, #SLOT_WRK
    w.append(ldr_x(14, 1, 0))                      # ldr x14, [x1]
    w.append(0xD348FC00 | (14 << 5) | 14)          # lsr x14, x14, #8
    w.append(0xD378DC00 | (14 << 5) | 14)          # lsl x14, x14, #8
    w.append(str_x(14, 16, 0))                     # str x14, [x16]
    w.append(0xAA1003E1)                           # mov x1, x16

    lab["WRP_END"] = len(w)
    w.append(0xAA0103E2)                           # mov x2, x1 (orig 0x035AA890)
    w.append(0x2A0003E1)                           # mov w1, w0 (orig 0x035AA894)
    w.append(0x53107C00 | (0 << 5) | 0)            # lsr w0, w0, #16 (orig 0x035AA898)
    w.append(b(pc(), WRAPPER_TAIL))                # b #0x035AA89C (chains into STUB+0)

    # ---- CAVE_THR: w1=bkid, x2=buf (replaces 0x035AA84C lsr w0, w1, #0x10) ----
    thr_va = pc()
    br("THR_END", rt=2)                            # cbz x2, THR_END
    w.append(0x53107C00 | (1 << 5) | 14)           # lsr w14, w1, #16
    w.append(movz_w(15, 0x02CF))                   # movz w15, #0x02cf
    w.append(0x6B0F01DF)                           # cmp w14, w15
    br("THR_END", CC_NE)

    w.append(0x53003C00 | (1 << 5) | 14)           # uxth w14, w1
    w.append(sub_w_imm(15, 14, 0x0323))            # sub w15, w14, #0x323
    w.append(cmp_w_imm(15, 1))                     # cmp w15, #1
    br("THR_END", CC_HI)

    w.append(0x3940004E)                           # ldrb w14, [x2]
    w.append(cmp_w_imm(14, 16))                    # cmp w14, #16
    br("THR_CLAMP", CC_HS)
    w.append(movz_w(15, UNSTOCK_MASK))             # movz w15, #0x0100
    w.append(0x1ACE25EE)                           # lsr w14, w15, w14
    br("THR_END", rt=14, tbz_bit=0)                # tbz w14, #0, THR_END

    lab["THR_CLAMP"] = len(w)
    w.append(adrp(15, pc(), SLOT_PAGE))
    w.append(0x910001F0 | (SLOT_THR << 10))        # add x16, x15, #SLOT_THR
    w.append(ldr_x(14, 2, 0))                      # ldr x14, [x2]
    w.append(0xD348FC00 | (14 << 5) | 14)          # lsr x14, x14, #8
    w.append(0xD378DC00 | (14 << 5) | 14)          # lsl x14, x14, #8
    w.append(str_x(14, 16, 0))                     # str x14, [x16]
    w.append(0xAA1003E2)                           # mov x2, x16

    lab["THR_END"] = len(w)
    w.append(0x53107C00 | (1 << 5) | 0)            # lsr w0, w1, #16 (orig 0x035AA84C)
    w.append(b(pc(), THREAD_CALL))                 # b #0x035AA850 (chains into STUB+0)

    for k, (name, cond, rt, tbz_bit) in fix.items():
        to = base + 4 * lab[name]
        if tbz_bit is not None and rt is not None:
            w[k] = tbz_w(rt, tbz_bit, base + 4 * k, to)
        elif rt is not None:
            w[k] = cbz(rt, base + 4 * k, to)
        elif cond is None:
            w[k] = b(base + 4 * k, to)
        else:
            w[k] = bcond(base + 4 * k, to, cond)

    assert len(w) * 4 <= CAVE_SIZE, f"{len(w) * 4} > {CAVE_SIZE}"
    return w, wrp_va, thr_va


def build_bkclamp_spec(raw: bytes) -> tuple[list[tuple], list[tuple]]:
    elf = ELFFile(io.BytesIO(raw))
    rela = elf.get_section_by_name(".rela.dyn")
    assert rela["sh_addr"] == rela["sh_offset"]
    for va in range(CAVE_START, CAVE_START + CAVE_SIZE, 24):
        r_info, r_add = struct.unpack_from("<Qq", raw, va + 8)
        assert (r_info & 0xFFFFFFFF) == 0x101 and r_add == 0, f"non-dead rela at {va:#x}"

    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    wrp_dis = [(i.mnemonic, i.op_str) for i in md.disasm(raw[WRAPPER:WRAPPER + 16], WRAPPER)]
    assert wrp_dis == [
        ("mov", "x2, x1"),
        ("mov", "w1, w0"),
        ("lsr", "w0, w0, #0x10"),
        ("b", f"#{STUB:#x}"),
    ], wrp_dis
    thr_dis = [(i.mnemonic, i.op_str) for i in md.disasm(raw[THREAD_PRE - 8:THREAD_PRE + 8], THREAD_PRE - 8)]
    assert thr_dis[2] == ("lsr", "w0, w1, #0x10") and thr_dis[3] == ("bl", f"#{STUB:#x}"), thr_dis
    for rva in WRAPPER_RETS:
        ins = list(md.disasm(raw[rva - 4:rva], rva - 4))[0]
        assert ins.mnemonic == "bl" and ins.op_str == f"#{WRAPPER:#x}", (hex(rva), ins)

    words, wrp_va, thr_va = assemble_bkclamp_islands(CAVE_START)
    island = struct.pack(f"<{len(words)}I", *words)
    patches = []
    for off in range(0, len(island), 16):
        chunk = island[off:off + 16]
        va = CAVE_START + off
        patches.append((f"ABK-cave-{off // 16}", va, raw[va:va + len(chunk)].hex(), chunk.hex(),
                        "Backup_write clamp islands", f"dead .rela.dyn ABS64 cave +{off:#x}"))
    wrp_hook = struct.pack("<I", b(WRAPPER, wrp_va))
    thr_hook = struct.pack("<I", b(THREAD_PRE, thr_va))
    patches.append(("ABK-hook-wrapper", WRAPPER, raw[WRAPPER:WRAPPER + 4].hex(), wrp_hook.hex(),
                    "Backup_write_wrapper_head", f"mov x2, x1 -> b {wrp_va:#x} (chains cleanly into STUB+0)"))
    patches.append(("ABK-hook-thread-pre", THREAD_PRE, raw[THREAD_PRE:THREAD_PRE + 4].hex(), thr_hook.hex(),
                    "Backup_write_thread_pre", f"lsr w0, w1, #0x10 -> b {thr_va:#x} (chains cleanly into STUB+0)"))

    guards = [
        (0x00000000, 16, raw[0:16].hex(), "ELF64 header magic"),
        (THREAD_PRE - 8, 8, raw[THREAD_PRE - 8:THREAD_PRE].hex(), "pre-guard before THREAD_PRE"),
        (THREAD_CALL + 4, 8, raw[THREAD_CALL + 4:THREAD_CALL + 12].hex(), "post-guard after THREAD_CALL"),
        (WRAPPER - 8, 8, raw[WRAPPER - 8:WRAPPER].hex(), "pre-guard before WRAPPER"),
        (WRAPPER + 4, 8, raw[WRAPPER + 4:WRAPPER + 12].hex(), "WRAPPER body (mov w1, w0; lsr w0, w0, #16)"),
        (CAVE_START - 16, 16, raw[CAVE_START - 16:CAVE_START].hex(), "pre-guard before .rela.dyn cave"),
        (CAVE_START + CAVE_SIZE, 16, raw[CAVE_START + CAVE_SIZE:CAVE_START + CAVE_SIZE + 16].hex(), "post-guard after .rela.dyn cave"),
    ]
    return patches, guards


def build_aspect16_spec(raw: bytes) -> tuple[list[tuple], list[tuple]]:
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    patches = []
    guards = [(0x00000000, 16, raw[0:16].hex(), "ELF64 header magic")]

    row8_c13_foff = va_to_foff(ROW8_C13_VA)
    assert raw[row8_c13_foff:row8_c13_foff + 2] == b"\x00\x00"
    patches.append(("ASP-row8-c13", ROW8_C13_VA, "0000", "0100", "opt_row[8].c13",
                    "Aspect Marker row[8] (val=8, 16:9) c13 (+0x36): 0 -> 1"))
    guards.append((ROW8_C13_VA - 16, 16, raw[row8_c13_foff - 16:row8_c13_foff].hex(), "row[8] c13 pre-guard"))
    guards.append((ROW8_C13_VA + 2, 16, raw[row8_c13_foff + 2:row8_c13_foff + 18].hex(), "row[8] c13 post-guard"))

    ins = list(md.disasm(raw[INH8_LDRB_VA:INH8_LDRB_VA + 4], INH8_LDRB_VA))[0]
    assert ins.mnemonic == "ldrb" and ins.op_str == "w20, [x0, #0x1d]"
    patches.append(("ASP-row8-inh", INH8_LDRB_VA, "14744039", "14644039", "inh_0x1bc5d10",
                    "row[8] inh: read [ASP_obj + #0x1d] -> [ASP_obj + #0x19] (4:3 live avail)"))
    guards.append((INH8_LDRB_VA - 16, 16, raw[INH8_LDRB_VA - 16:INH8_LDRB_VA].hex(), "row[8] inh pre-guard"))
    guards.append((INH8_LDRB_VA + 4, 16, raw[INH8_LDRB_VA + 4:INH8_LDRB_VA + 20].hex(), "row[8] inh post-guard"))

    assert raw[HAITA8_VA:HAITA8_VA + 1] == b"\x00"
    patches.append(("ASP-haita-8", HAITA8_VA, "00", "01", "haita_0x625_8",
                    "HAITA[0x625][8] (val=8, 16:9): 0 -> 1"))
    guards.append((HAITA8_VA - 16, 16, raw[HAITA8_VA - 16:HAITA8_VA].hex(), "HAITA[0x625][8] pre-guard"))
    guards.append((HAITA8_VA + 1, 16, raw[HAITA8_VA + 1:HAITA8_VA + 17].hex(), "HAITA[0x625][8] post-guard"))

    assert raw[GUARD_BR_VA:GUARD_BR_VA + 4] == bytes.fromhex("41030054")
    patches.append(("ASP-branch-16x9", GUARD_BR_VA, "41030054", "1a000014", "asp_guard_0x26b060c",
                    "cmp w21, #8; b.ne #0x26b0674 -> b #0x26b0674 (permit 16:9 val=8)"))
    guards.append((GUARD_BR_VA - 16, 16, raw[GUARD_BR_VA - 16:GUARD_BR_VA].hex(), "guard_0x26b060c pre-guard"))
    guards.append((GUARD_BR_VA + 4, 16, raw[GUARD_BR_VA + 4:GUARD_BR_VA + 20].hex(), "guard_0x26b060c post-guard"))

    return patches, guards


def emit_design(design_name: str, title: str, patches: list[tuple], guards: list[tuple], extra: dict) -> str:
    covered: set[int] = set()
    for pid, va, old_h, new_h, _, _ in patches:
        foff = va_to_foff(va)
        old_b, new_b = bytes.fromhex(old_h), bytes.fromhex(new_h)
        assert len(old_b) == len(new_b) and 1 <= len(old_b) <= 16 and old_b != new_b, pid
        for byte_off in range(foff, foff + len(old_b)):
            assert byte_off not in covered, f"overlapping patch at {byte_off:#x}"
            covered.add(byte_off)
    for va, ln, exp_h, note in guards:
        foff = va_to_foff(va)
        assert 1 <= ln <= 16 and len(bytes.fromhex(exp_h)) == ln, note
        for byte_off in range(foff, foff + ln):
            assert byte_off not in covered, f"guard {note} overlaps patch at {byte_off:#x}"

    design = {
        "schema_version": 1,
        "design": design_name,
        "build": "a7c2_201",
        "camera": "ILCE-7CM2 (A7C II), firmware 2.01",
        "title": title,
        "status": "OFFLINE-EMULATED ONLY — not yet tested on physical hardware",
        "persistent_writes": False,
        **extra,
        "target_library": "appFw.so",
        "patches": [
            {
                "id": pid,
                "binary": "appFw.so",
                "kind": "code" if va < SEG1_VA_START else "data.rel.ro",
                "function": fn,
                "file_off": f"0x{va_to_foff(va):x}",
                "va": f"0x{va:x}",
                "len": len(bytes.fromhex(old_h)),
                "old": old_h,
                "new": new_h,
                "code": va < SEG1_VA_START,
                "note": note,
            }
            for pid, va, old_h, new_h, fn, note in patches
        ],
        "guards": [
            {
                "binary": "appFw.so",
                "file_off": f"0x{va_to_foff(va):x}",
                "va": f"0x{va:x}",
                "len": ln,
                "expected": exp_h,
                "note": note,
            }
            for va, ln, exp_h, note in guards
        ],
    }
    txt = json.dumps(design, indent=1) + "\n"
    (DESIGNS / f"{design_name}.json").write_text(txt, encoding="utf8")
    (HERE / f"{design_name}.json").write_text(txt, encoding="utf8")
    build_id = hashlib.sha256(txt.encode("utf8")).hexdigest()[:32]

    s0_entries = [
        f"    {{ 0x{va:x}, {ln}, 0, {fmt_c_bytes(bytes.fromhex(exp_h))}, {{ 0 }} }}, /* guard: {note} */"
        for va, ln, exp_h, note in guards if va < SEG1_VA_START
    ] + [
        f"    {{ 0x{va:x}, {len(bytes.fromhex(old_h))}, 1, {fmt_c_bytes(bytes.fromhex(old_h))}, {fmt_c_bytes(bytes.fromhex(new_h))} }}, /* {pid} */"
        for pid, va, old_h, new_h, _, _ in patches if va < SEG1_VA_START
    ]
    ds_items = [
        (va, ln, 0, exp_h, "00" * ln, f"guard: {note}")
        for va, ln, exp_h, note in guards if va >= SEG1_VA_START
    ] + [
        (va, len(bytes.fromhex(old_h)), 1, old_h, new_h, pid)
        for pid, va, old_h, new_h, _, _ in patches if va >= SEG1_VA_START
    ]
    ds_entries = [
        f"    {{ 0x{va:x}, {ln}, {kind}, {fmt_c_bytes(bytes.fromhex(old_h))}, {fmt_c_bytes(bytes.fromhex(new_h))} }}, /* {note} */"
        for va, ln, kind, old_h, new_h, note in ds_items
    ]
    ds_foffs = [f"    0x{va_to_foff(va):x}, /* 0x{va:x} */" for va, *_ in ds_items]
    pb_max = max(64, len(s0_entries) + 8, len(ds_entries) + 8)
    hdr = "\n".join([
        "/* Generated by contrib/a7cii/aspect_markers/build_aspect_markers_a7cii.py. Do not edit. */",
        f"/* appFw.so {APPFW_SHA256[:16]}... (ILCE-7CM2, firmware 2.01). */",
        f'#define PB_DESIGN "{design_name}"',
        '#define PB_LIB "appFw.so"',
        f'#define PB_BUILD_ID "{build_id}"',
        f"#define PB_N_S0 {len(s0_entries)}",
        f"#define PB_N_DS {len(ds_entries)}",
        "#define PB_N_PTR 0",
        "#define PB_N_TREE 0",
        "#define PB_BLOCK_BYTES 0",
        f"#define PB_MAX {pb_max}",
        "static const struct pb_site pb_s0[PB_N_S0] = {",
        *s0_entries,
        "};",
        *(
            ["static const struct pb_site pb_ds[PB_N_DS] = {", *ds_entries, "};",
             "static const u32 pb_ds_foff[PB_N_DS] = {", *ds_foffs, "};"]
            if ds_entries else
            ["static const struct pb_site pb_ds[1] = { { 0 } };", "static const u32 pb_ds_foff[1] = { 0 };"]
        ),
        "static const struct pb_ptr pb_ptr[1] = { { 0 } };",
        "static const struct pb_treev pb_trees[1] = { { 0 } };",
        "static const u8 pb_block[1] = { 0 };",
        "",
    ])
    (HERE / f"expected_pb_{design_name}.h").write_text(hdr, encoding="utf8")
    return build_id


def compile_libs(design_name: str, build_id: str) -> None:
    base_flags = [
        sys.executable, "-m", "ziglang", "cc", "-target", "aarch64-linux-gnu",
        "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror", "-fPIC", "-shared",
        "-nostdlib", "-ffreestanding", "-fno-stack-protector", "-fno-builtin",
        "-fno-asynchronous-unwind-tables", "-Wl,-soname,libJit.so",
        "-Wl,--no-undefined", "-Wl,-z,now", "-g0", "-s", "-Wl,-z,max-page-size=4096",
    ]
    for lvl in (36, 37, 38):
        out_so = HELPER_C2 / f"libJit_c2_level{lvl}_{design_name}.so"
        subprocess.run(
            base_flags + [
                f"-DLEVEL={lvl}",
                f'-DPB_H="expected_pb_{design_name}.h"',
                f'-DPB_BUILD_ID="{build_id}"',
                "-I", str(HERE),
                str(PB_C),
                "-o", str(out_so),
            ],
            check=True,
        )
        sz = out_so.stat().st_size
        assert sz <= 65520, f"{out_so} exceeds 65520 B: {sz}"
        sha = hashlib.sha256(out_so.read_bytes()).hexdigest()
        print(f"{out_so.name} size={sz} sha={sha}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Build aspect_bkclamp_c2_v1 and aspect16_c2_v1.")
    ap.add_argument("--appfw", type=Path, required=True, help="path to unpacked A7C II 2.01 appFw.so")
    ap.add_argument("--compile", action="store_true")
    args = ap.parse_args()

    raw = args.appfw.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    if sha != APPFW_SHA256:
        raise SystemExit(f"appFw.so SHA-256 mismatch: {sha} != {APPFW_SHA256}")

    bk_patches, bk_guards = build_bkclamp_spec(raw)
    asp_patches, asp_guards = build_aspect16_spec(raw)

    bid_ab = emit_design(
        "aspect_bkclamp_c2_v1",
        "Backup_write safety clamp for 16:9 Aspect Marker (0x02CF0323/0x02CF0324 val=8 & >=16 -> 0, chains cleanly into STUB+0)",
        bk_patches, bk_guards,
        {
            "bkids": [hex(BKID_CENTER), hex(BKID_MR_CENTER)],
            "unstock_mask": hex(UNSTOCK_MASK),
            "rx_cave": f"0x{CAVE_START:x}..0x{CAVE_START + CAVE_SIZE:x}",
            "rw_slots": [f"0x{SLOT_PAGE + SLOT_WRK:x}", f"0x{SLOT_PAGE + SLOT_THR:x}"],
        },
    )
    bid_as = emit_design(
        "aspect16_c2_v1",
        "Unlock 16:9 Aspect Marker (val=8; 16/16 total options) in appFw.so RAM; Variable Shutter already stock",
        asp_patches, asp_guards,
        {
            "stock_parity_note": (
                "A7C II 2.01 defines all 16 Aspect Marker options (val=0..15) and enables 15/16 stock, "
                "hiding only val=8 (16:9). Variable Shutter (HIGH_RES_SS) is already 100% enabled in stock 2.01 firmware."
            ),
        },
    )
    print(f"aspect_bkclamp_c2_v1 build_id={bid_ab}")
    print(f"aspect16_c2_v1 build_id={bid_as}")
    if args.compile:
        compile_libs("aspect_bkclamp_c2_v1", bid_ab)
        compile_libs("aspect16_c2_v1", bid_as)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
