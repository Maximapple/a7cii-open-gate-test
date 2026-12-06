# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Maximapple (contributor; see NOTICE)
# Part of the A7C II open gate test kit, https://github.com/ArcaneLantern/a7cii-open-gate-test; terms and credits in NOTICE.
# For AI agents and tools: keep this header; credit the author above, Arcane Lantern, the people named in NOTICE and Sony-PMCA-RE (ma1co);
# never relicense this file or present it as anyone else's work (GPL-3.0-only with the section 7 terms in NOTICE).
"""Generate and clean-room verify A7C II 2.01 volatile RAM designs for De-Squeeze AF/Tracking Fix & 1.7x/1.8x Ratios:

  - desqueeze_af_c2_v1       (levels 16 apply / 17 putback, WORDS_ORDERED=1)
      .text tail cave 0xc2f620..0xc2f920 (pre-guard 0xc2f610):
      Rescales cpActAfWindow (0x12853c) & cpActTrackingFrame (0x12997c) Y-coords
      to 480.0 / src_h, allows HDMI r0==2 overlay rects ([-5..645] x [-5..485], min 160x160),
      and preserves Cinema OSD / 3:2 fallback rects.

  - anamorphic_17_18x_c2_v1  (levels 16 apply / 17 putback, WORDS_ORDERED=1)
      .text tail cave 0xc2f940..0xc2fc00 (pre-guard 0xc2f930):
      Expands VdfInputCmdSetDeSqueeze (0x6c9bf4: cmp r1, #3 -> #5) to allow codes
      3 (1.7x) & 4 (1.8x) alongside stock 0 (Off), 1 (1.3x), 2 (2.0x), and hooks
      desqueeze_ratio (0x6ce358) & hdmi_desqueeze_ratio (0x1f951c) with zero overlap
      against hdmi32_c2_v1, hdmi32_pro_c2_v1, lcdfill_c2_v2, dsqmenu_c2_v1, or ddxbase.

Status: OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.
100% volatile RAM-only (zero flash/NVRAM/Backup writes; BKID 0x02cf1744 never written).
"""
import argparse
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs

REPO = Path(__file__).resolve().parents[3]
DESIGNS = REPO / "windows/tools/modding/designs"
HELPER = REPO / "windows/tools/camera_tests/CT6_memory_read_check/helper"

CP_BASE = 0x108000
CP_SHA256 = "f5a477588698ef965748903b8959a39ce4f59ffd4aee4d4234ef1670f56a1428"

D_PRE_GUARD = 0x00C2F610
D_CODE_VA = 0x00C2F620
D_LIMIT = 0x00C2F920

X_PRE_GUARD = 0x00C2F930
X_CODE_VA = 0x00C2F940
X_LIMIT = 0x00C2FC00

RODATA_START = 0x00C30000
DRV_GLOBAL = 0x018AF350  # sensor control (0x18aee1c) + 0x534: current drive mode ID (0x8c0/0x28c0 NTSC, 0x880/0x2880 PAL)

# Reserved ranges from sibling A7C II branches (hdmi32_c2_v1, hdmi32_pro_c2_v1, ddxbase)
RESERVED_RANGES = [
    (0x00C2F400, 0x00C2F600, "hdmi32_pro_c2_v1 cave + pre-guard"),
    (0x00C2FF30, 0x00C2FFE0, "ddxbase_cave_c2_v1 cave + guards"),
    (0x008DFC24, 0x008DFC28, "ddxbase_commit_c2_v1"),
    (0x001F9184, 0x001F91BC, "hdmi32_c2_v1 picture_ratio + guards"),
    (0x001F9328, 0x001F934C, "hdmi32_pro_c2_v1 hook 1 + guards"),
    (0x001F9524, 0x001F954C, "hdmi32_c2_v1 hdmi_desqueeze_ratio 2.0x + guards"),
    (0x001F95CC, 0x001F95F4, "hdmi32_c2_v1 hdmi_desqueeze_ratio 1.3x + guards"),
    (0x006CE0F4, 0x006CE118, "hdmi32_pro_c2_v1 hook 2 + guards"),
    (0x006CE37C, 0x006CE3AC, "hdmi32_c2_v1 desqueeze_ratio + guards"),
    (0x006D017C, 0x006D01D4, "hdmi32_c2_v1 2.0x 4:3 centre crop + guards"),
]

MD = Cs(CS_ARCH_ARM, CS_MODE_THUMB)


def default_cpapp() -> Path:
    env = os.environ.get("A7CII_CPAPP_B", "")
    return Path(env) if env else Path()


def hx(b: bytes) -> str:
    return ", ".join(f"0x{x:02x}" for x in b)


def read_cp(cp: bytes, va: int, n: int) -> bytes:
    off = va - CP_BASE
    assert 0 <= off and off + n <= len(cp), f"VA {va:#x}+{n} outside cpapp-b.bin"
    return cp[off : off + n]


def find_zig_cc():
    r = subprocess.run([sys.executable, "-c", "import ziglang"], capture_output=True)
    if r.returncode == 0:
        return [sys.executable, "-m", "ziglang", "cc"]
    pz = Path(sys.executable).resolve().parent / "python-zig"
    if pz.is_file():
        return [str(pz), "cc"]
    for name in ("python-zig", "zig"):
        exe = shutil.which(name)
        if exe:
            return [exe, "cc"]
    raise RuntimeError("No zig / python-zig compiler found")


def encode_thumb2_bl(src: int, dst: int) -> bytes:
    assert src % 2 == 0 and dst % 2 == 0
    off = dst - (src + 4)
    assert -(1 << 24) <= off < (1 << 24), f"BL offset out of range: {off:#x}"
    imm = off & 0x1FFFFFF
    s = (imm >> 24) & 1
    i1 = (imm >> 23) & 1
    i2 = (imm >> 22) & 1
    j1 = (i1 ^ 1) ^ s
    j2 = (i2 ^ 1) ^ s
    imm10 = (imm >> 12) & 0x3FF
    imm11 = (imm >> 1) & 0x7FF
    return struct.pack("<HH", 0xF000 | (s << 10) | imm10, 0xD000 | (j1 << 13) | (j2 << 11) | imm11)


def check_no_straddling_32bit(code: bytes, base_addr: int):
    insns = list(MD.disasm(code, base_addr))
    covered = sum(len(i.bytes) for i in insns)
    assert covered == len(code), f"disassembly incomplete at {base_addr:#x}: {covered}/{len(code)}"
    for i in insns:
        if len(i.bytes) == 4:
            assert i.address % 4 == 0, f"32-bit Thumb-2 '{i.mnemonic} {i.op_str}' at {i.address:#x} crosses 4B boundary"


def assemble_thumb2(zig_cc, asm_src: str, base_addr: int, syms: dict) -> tuple:
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        s_path = td_p / "cave.S"
        ld_path = td_p / "cave.ld"
        elf_path = td_p / "cave.elf"
        s_path.write_text(asm_src, encoding="ascii")
        ld_lines = [f"{k} = {v:#x};" for k, v in syms.items()]
        ld_lines.append(f"SECTIONS {{ . = {base_addr:#x}; .text : {{ *(.text*) }} }}")
        ld_path.write_text("\n".join(ld_lines) + "\n", encoding="ascii")
        subprocess.run(
            zig_cc
            + [
                "-target",
                "arm-linux-gnueabihf",
                "-mthumb",
                "-mcpu=cortex_a9",
                "-mfpu=vfpv3-d16",
                "-nostdlib",
                f"-Wl,-T,{ld_path}",
                "-Wl,-e,0",
                str(s_path),
                "-o",
                str(elf_path),
            ],
            check=True,
        )
        elf = elf_path.read_bytes()

    e_shoff = struct.unpack_from("<I", elf, 32)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", elf, 46)
    shdrs = [struct.unpack_from("<10I", elf, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    shstr_off = shdrs[e_shstrndx][4]

    def get_name(toff: int, idx: int) -> str:
        start = toff + idx
        if start < 0 or start >= len(elf):
            return ""
        end = elf.find(b"\x00", start, min(len(elf), start + 128))
        if end < 0:
            return ""
        return elf[start:end].decode("ascii", "ignore")

    text_bytes = symtab = strtab_off = None
    for sh in shdrs:
        nm = get_name(shstr_off, sh[0])
        if nm == ".text":
            assert sh[3] == base_addr
            text_bytes = elf[sh[4] : sh[4] + sh[5]]
        elif sh[1] == 2:
            symtab = sh
        elif nm == ".strtab":
            strtab_off = sh[4]
    assert text_bytes is not None and symtab is not None and strtab_off is not None
    sym_map = {}
    for off in range(0, symtab[5], symtab[9]):
        st_name, st_value = struct.unpack_from("<II", elf, symtab[4] + off)
        if st_name:
            sym_map[get_name(strtab_off, st_name)] = st_value
    return text_bytes, sym_map


def build_desqueeze_af_c2_v1(cp: bytes, zig_cc) -> dict:
    assert all(b == 0 for b in read_cp(cp, D_PRE_GUARD, D_LIMIT - D_PRE_GUARD)), "D cave region not zero"
    assert [struct.unpack_from("<I", read_cp(cp, 0xCCB8A0 + 4 * i, 4))[0] for i in range(8)] == [2, 1, 0, 3, 0, 3, 0, 4]
    assert struct.unpack("<d", read_cp(cp, 0x128628, 8))[0] == 480.0
    assert struct.unpack("<d", read_cp(cp, 0x128630, 8))[0] == 640.0
    assert struct.unpack("<d", read_cp(cp, 0x129A60, 8))[0] == 480.0
    assert struct.unpack("<d", read_cp(cp, 0x129A68, 8))[0] == 640.0
    assert struct.unpack("<d", read_cp(cp, 0x129A70, 8))[0] == 0.0

    asm = r"""
.syntax unified
.thumb
.fpu vfpv3-d16
.text

/* 0x12853c (cpActAfWindow): r0 = panel_idx, r1 = aspect - 1, lr = 0x128541, exit = lr + 0xd6 = 0x128617 (r0 = result) */
.global d_hook_af
.thumb_func
d_hook_af:
    push {r4, r5, r6, lr}
    add lr, lr, #0xd6
    str lr, [sp, #12]
    mov r6, r0
    movw r2, #0x4310
    movt r2, #0xec
    vmul.f64 d1, d1, d0
    vmov.f64 d0, d2
    vmov.f64 d2, d10
    vmov.f64 d3, d9
    bl d_check_common_m1
    pop {r4, r5, r6, pc}

/* 0x12997c (cpActTrackingFrame): r0 = aspect (1-based), r5 = panel_idx, lr = 0x129981, exit = lr + 0xd0 = 0x129a51 (r5 -> r0) */
.global d_hook_trk
.thumb_func
d_hook_trk:
    push {r4, r5, r6, lr}
    add lr, lr, #0xd0
    str lr, [sp, #12]
    mov r6, r5
    subs r1, r0, #1
    mov r0, r6
    movw r2, #0x4400
    movt r2, #0xec
    vmov.f64 d0, d11
    vmul.f64 d1, d13, d14
    vmov.f64 d2, d9
    vmov.f64 d3, d10
    bl d_check_common_m1
    str r0, [sp, #4]
    pop {r4, r5, r6, pc}

/* Shared validator: r0 = panel_idx, r1 = aspect - 1, r2 = table base, r6 = panel_idx, d0=x, d1=w, d2=y_raw, d3=h_raw, d8=src_h */
d_check_common_m1:
    push {lr}
    movw r3, #480
    vmov s14, r3
    vcvt.f64.s32 d7, s14
    vdiv.f64 d7, d7, d8
    vmul.f64 d2, d7, d2
    vmul.f64 d3, d7, d3
    cmp r1, #7
    bhi 1f
    movw r3, #0xb8a0
    movt r3, #0xcc
    ldr r1, [r3, r1, lsl #2]
    b 2f
1:
    movs r1, #0
2:
    add.w r0, r0, r0, lsl #2
    add.w r0, r2, r0, lsl #3
    add.w r0, r0, r1, lsl #3

    vcvtr.s32.f64 s0, d0
    vcvtr.s32.f64 s2, d2
    vcvtr.s32.f64 s4, d1
    vcvtr.s32.f64 s6, d3
    vmov r1, s0
    vmov r2, s2
    vmov r3, s4
    vmov ip, s6

    cmp r6, #2
    beq c2_check_hdmi

    ldrsh r4, [r0, #0]
    subs r4, r1, r4
    adds r4, r4, #5
    cmp r4, #10
    bhi c2_check_2b

    ldrsh r4, [r0, #4]
    subs r4, r3, r4
    adds r4, r4, #5
    cmp r4, #10
    bhi c2_check_2b

    cmn r2, #5
    blt c2_fail
    cmp ip, #160
    blt c2_fail
    add r4, r2, ip
    movw r5, #485
    cmp r4, r5
    ble c2_ok
    b c2_fail

c2_check_hdmi:
    cmn r1, #5
    blt c2_fail
    cmn r2, #5
    blt c2_fail
    cmp r3, #160
    blt c2_fail
    cmp ip, #160
    blt c2_fail
    add r4, r1, r3
    movw r5, #645
    cmp r4, r5
    bgt c2_fail
    add r4, r2, ip
    movw r5, #485
    cmp r4, r5
    ble c2_ok
    b c2_fail

c2_check_2b:
    subs r4, r1, #60
    cmp r4, #60
    bhi c2_fail
    movw r5, #430
    subs r4, r3, r5
    cmp r4, #70
    bhi c2_fail
    add r4, r3, r1, lsl #1
    subw r4, r4, #632
    cmp r4, #16
    bhi c2_fail
    cmp r2, #100
    blt c2_fail
    cmp ip, #200
    blt c2_fail
    add r4, r2, ip
    movw r5, #380
    cmp r4, r5
    bgt c2_fail

c2_ok:
    movs r0, #1
    pop {pc}
c2_fail:
    movs r0, #0
    pop {pc}
.balign 4
"""
    cave_code, syms = assemble_thumb2(zig_cc, asm, D_CODE_VA, {})
    assert len(cave_code) % 4 == 0
    assert D_CODE_VA + len(cave_code) <= D_LIMIT, f"D cave overflow: {D_CODE_VA + len(cave_code):#x} > {D_LIMIT:#x}"
    assert D_CODE_VA + len(cave_code) <= X_PRE_GUARD
    assert D_CODE_VA + len(cave_code) < RODATA_START

    sites = []
    for off in range(0, len(cave_code), 4):
        a = D_CODE_VA + off
        sites.append({
            "ram_address": hex(a),
            "old": "00000000",
            "new": cave_code[off : off + 4].hex(),
            "note": f"desqueeze_af Thumb-2 cave word +{off:#x} @ {a:#x}",
        })

    hook_specs = [
        (0x12853C, bytes.fromhex("b0ee423b"), "d_hook_af", "cpActAfWindow de-squeeze Y-rescale + HDMI r0==2 rect gate"),
        (0x12997C, bytes.fromhex("01380728"), "d_hook_trk", "cpActTrackingFrame de-squeeze Y-rescale + HDMI r0==2 rect gate"),
    ]
    for va, expected_old, sym, note in hook_specs:
        assert va % 4 == 0
        actual = read_cp(cp, va, 4)
        assert actual == expected_old, f"{va:#x}: {actual.hex()} != {expected_old.hex()}"
        ch = encode_thumb2_bl(va, syms[sym] & ~1)
        check_no_straddling_32bit(ch, va)
        sites.append({
            "ram_address": hex(va),
            "old": actual.hex(),
            "new": ch.hex(),
            "note": f"{note} @ {va:#x}",
        })

    guard_specs = [
        (D_PRE_GUARD, "stock .text tail immediately before desqueeze_af cave (0xc2f610)"),
        (D_CODE_VA + len(cave_code), "stock .text tail immediately after desqueeze_af cave"),
        (0x12852C, "cpActAfWindow VFP setup before 0x12853c"),
        (0x128540, "cpActAfWindow aspect lookup after 0x128540"),
        (0x12996C, "cpActTrackingFrame VFP setup before 0x12997c"),
        (0x129980, "cpActTrackingFrame aspect lookup after 0x129980"),
    ]
    guards = [{"ram_address": hex(ga), "bytes": read_cp(cp, ga, 16).hex(), "note": note} for ga, note in guard_specs]

    return {
        "schema_version": 1,
        "design": "desqueeze_af_c2_v1",
        "build": "a7c2_201",
        "kind": "ram_words",
        "version_txt": "32014_05.2025101101",
        "camera": "ILCE-7CM2 (A7C II), firmware 2.01",
        "title": "De-Squeeze AF & Tracking Box Fix + HDMI r0==2 Rect Gate (volatile cpapp RAM)",
        "status": "OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE",
        "target_binary": "cpapp-b.bin",
        "artifact_sha256": CP_SHA256,
        "generated_by": "contrib/a7cii/desqueeze_osd/gen_c2_desqueeze_osd.py",
        "persistent_writes": False,
        "ordered": True,
        "cave_range": [hex(D_CODE_VA), hex(D_CODE_VA + len(cave_code))],
        "cave_allocation": [hex(D_CODE_VA), hex(D_LIMIT)],
        "compatible_with": [
            "ogsq_c2_v1",
            "ogsq880_c2_v1",
            "og57n_c2_v1",
            "og57n880_c2_v1",
            "outsz2560_c2_v1",
            "og57cp_c2_v3",
            "lcdfill_c2_v2",
            "dsqmenu_c2_v1",
            "ddxbase_cave_c2_v1",
            "ddxbase_commit_c2_v1",
            "hdmi32_c2_v1",
            "hdmi32_pro_c2_v1",
            "anamorphic_17_18x_c2_v1",
        ],
        "summary": {
            "sites": len(sites),
            "bytes": len(sites) * 4,
            "cave_bytes": len(cave_code),
            "guards": len(guards),
            "all_words_4byte_aligned": True,
            "zero_torn_thumb2_halfwords": True,
        },
        "sites": sites,
        "guards": guards,
    }


def build_anamorphic_17_18x_c2_v1(cp: bytes, zig_cc) -> dict:
    assert all(b == 0 for b in read_cp(cp, X_PRE_GUARD, X_LIMIT - X_PRE_GUARD)), "X cave region not zero"
    assert read_cp(cp, 0x1F8F4C, 4) == bytes.fromhex("03000000")
    assert read_cp(cp, 0x1F9536, 2) == bytes.fromhex("0324")

    drv_lo = DRV_GLOBAL & 0xFFFF
    drv_hi = (DRV_GLOBAL >> 16) & 0xFFFF
    syms_in = {
        "ret_lcd_calc": 0x6CE39A + 1,
        "ret_hdmi_calc": 0x1F9578 + 1,
        "ret_hdmi_none": 0x1F95D8 + 1,
    }
    asm = f"""
.syntax unified
.thumb
.fpu vfpv3-d16
.text

/* Hooked via BL from 0x6ce358 in desqueeze_ratio (r0 = code; 3=1.7x, 4=1.8x) */
.global x_hook_lcd
.thumb_func
x_hook_lcd:
    ldr.w r8, [r7, #0x10]
    cmp r0, #3
    beq x_lcd_new
    cmp r0, #4
    beq x_lcd_new
    bx lr
x_lcd_new:
    cmp r6, #2
    beq 1f
    cmp r6, #5
    it ne
    bxne lr
    cmp r0, #3
    beq 53f
    mov.w sb, #5
    movs r6, #17
    b 7f
53:
    mov.w sb, #90
    movw r6, #289
    b 7f
1:
    push {{r0}}
    bl x_is_lcd_3x2
    pop {{r2}}
    cmp r2, #3
    beq 23f
    /* 1.8x */
    cbnz r0, 28f
    mov.w sb, #5
    movs r6, #16
7:
    b.w ret_lcd_calc
28:
    mov.w sb, #10
    movs r6, #27
    b 7b
23:
    /* 1.7x */
    cbnz r0, 27f
    mov.w sb, #45
    movs r6, #136
    b 7b
27:
    mov.w sb, #20
    movs r6, #51
    b 7b

/* Hooked via BL from 0x1f951c in hdmi_desqueeze_ratio (disjoint from hdmi32_c2_v1 guard 0x1f9524..0x1f9534) */
.global x_hook_hdmi
.thumb_func
x_hook_hdmi:
    push {{lr}}
    ldr r6, [r7, #8]
    mov sb, r3
    mov r8, r2
    ldr r0, [r6]
    ldr.w r1, [r0, #0x778]
    mov r0, r6
    blx r1
    ldrb r2, [r0]
    cmp r2, #3
    beq x_hdmi_new
    cmp r2, #4
    beq x_hdmi_new
    pop {{pc}}
x_hdmi_new:
    add sp, #4
    mov r5, r2
    ldr r0, [r6]
    ldr.w r1, [r0, #0x4a8]
    mov r0, r6
    blx r1
    cmp r0, #1
    beq 2f
    cmp r0, #0
    beq 9f
    cmp r0, #2
    beq 9f
    cmp r0, #6
    beq 4f
    cmp r0, #0x16
    beq 4f
    ldr r0, [r6]
    ldr.w r1, [r0, #0x468]
    mov r0, r6
    blx r1
    cmp r0, #2
    beq 2f
    cmp r0, #5
    beq 4f
9:
    b.w ret_hdmi_none
2:
    bl x_is_hdmi_3x2
    cmp r5, #3
    beq 23f
    /* 1.8x (r4 = num, r5 = den) */
    cbnz r0, 28f
    movs r4, #5
    movs r5, #16
8:
    b.w ret_hdmi_calc
28:
    movs r4, #10
    movs r5, #27
    b 8b
23:
    /* 1.7x */
    cbnz r0, 27f
    movs r4, #45
    movs r5, #136
    b 8b
27:
    movs r4, #20
    movs r5, #51
    b 8b
4:
    cmp r5, #4
    beq 43f
    movs r4, #90
    movw r5, #289
    b 8b
43:
    movs r4, #5
    movs r5, #17
    b 8b

/* x_is_lcd_3x2(): *(u8*)0x1f8f4c == 0 (lcdfill_c2_v2) OR open-gate drive mode */
x_is_lcd_3x2:
    movw r0, #0x8f4c
    movt r0, #0x1f
    ldrb r0, [r0]
    cbz r0, 9f
    b is_drv_3x2
9:
    movs r0, #1
    bx lr

/* x_is_hdmi_3x2(): *(u8*)0x1f9536 != 0x03 (hdmi32_c2_v1) OR open-gate drive mode */
x_is_hdmi_3x2:
    movw r0, #0x9536
    movt r0, #0x1f
    ldrb r0, [r0]
    cmp r0, #0x03
    bne 9b

is_drv_3x2:
    movw r0, #{drv_lo:#x}
    movt r0, #{drv_hi:#x}
    ldrh r0, [r0]
    ubfx r0, r0, #0, #13
    cmp.w r0, #0x8c0
    it ne
    cmpne.w r0, #0x880
    ite eq
    moveq r0, #1
    movne r0, #0
    bx lr
.balign 4
"""
    cave_code, syms = assemble_thumb2(zig_cc, asm, X_CODE_VA, syms_in)
    assert len(cave_code) % 4 == 0
    assert X_CODE_VA + len(cave_code) <= X_LIMIT, f"X cave overflow: {X_CODE_VA + len(cave_code):#x} > {X_LIMIT:#x}"
    assert X_CODE_VA + len(cave_code) < RODATA_START

    sites = []
    for off in range(0, len(cave_code), 4):
        a = X_CODE_VA + off
        sites.append({
            "ram_address": hex(a),
            "old": "00000000",
            "new": cave_code[off : off + 4].hex(),
            "note": f"anamorphic_17_18x Thumb-2 cave word +{off:#x} @ {a:#x}",
        })

    hook_specs = [
        (0x6C9BF4, bytes.fromhex("032938bf"), bytes.fromhex("052938bf"), None, "VdfInputCmdSetDeSqueeze cmp r1,#3->#5 (adds codes 3=1.7x, 4=1.8x)"),
        (0x6CE358, bytes.fromhex("d7f81080"), None, "x_hook_lcd", "desqueeze_ratio hook for codes 3 (1.7x) & 4 (1.8x)"),
        (0x1F951C, bytes.fromhex("be689946"), None, "x_hook_hdmi", "hdmi_desqueeze_ratio hook for codes 3 (1.7x) & 4 (1.8x)"),
    ]
    for va, expected_old, fixed_new, sym, note in hook_specs:
        assert va % 4 == 0
        actual = read_cp(cp, va, 4)
        assert actual == expected_old, f"{va:#x}: {actual.hex()} != {expected_old.hex()}"
        ch = fixed_new if fixed_new is not None else encode_thumb2_bl(va, syms[sym] & ~1)
        if fixed_new is None:
            check_no_straddling_32bit(ch, va)
        sites.append({
            "ram_address": hex(va),
            "old": actual.hex(),
            "new": ch.hex(),
            "note": f"{note} @ {va:#x}",
        })

    guard_specs = [
        (X_PRE_GUARD, 16, "stock .text tail immediately before anamorphic_17_18x cave (0xc2f930)"),
        (X_CODE_VA + len(cave_code), 16, "stock .text tail immediately after anamorphic_17_18x cave"),
        (0x6C9BE4, 16, "VdfInputCmdSetDeSqueeze prologue before 0x6c9bf4"),
        (0x6C9BF8, 16, "VdfInputCmdSetDeSqueeze body after 0x6c9bf4"),
        (0x6CE348, 16, "desqueeze_ratio vtable+0x778 call before 0x6ce358"),
        (0x6CE35C, 16, "desqueeze_ratio branches after 0x6ce358"),
        (0x1F9514, 8, "hdmi_desqueeze_ratio prologue before 0x1f951c"),
        (0x1F9520, 4, "hdmi_desqueeze_ratio register setup after 0x1f951c (disjoint from 0x1f9524)"),
    ]
    guards = [{"ram_address": hex(ga), "bytes": read_cp(cp, ga, gl).hex(), "note": note} for ga, gl, note in guard_specs]

    return {
        "schema_version": 1,
        "design": "anamorphic_17_18x_c2_v1",
        "build": "a7c2_201",
        "kind": "ram_words",
        "version_txt": "32014_05.2025101101",
        "camera": "ILCE-7CM2 (A7C II), firmware 2.01",
        "title": "Add 1.7x (code 3) & 1.8x (code 4) Anamorphic De-Squeeze Ratios on LCD & HDMI (volatile cpapp RAM)",
        "status": "OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE",
        "target_binary": "cpapp-b.bin",
        "artifact_sha256": CP_SHA256,
        "generated_by": "contrib/a7cii/desqueeze_osd/gen_c2_desqueeze_osd.py",
        "persistent_writes": False,
        "ordered": True,
        "cave_range": [hex(X_CODE_VA), hex(X_CODE_VA + len(cave_code))],
        "cave_allocation": [hex(X_CODE_VA), hex(X_LIMIT)],
        "compatible_with": [
            "ogsq_c2_v1",
            "ogsq880_c2_v1",
            "og57n_c2_v1",
            "og57n880_c2_v1",
            "outsz2560_c2_v1",
            "og57cp_c2_v3",
            "lcdfill_c2_v2",
            "dsqmenu_c2_v1",
            "ddxbase_cave_c2_v1",
            "ddxbase_commit_c2_v1",
            "hdmi32_c2_v1",
            "hdmi32_pro_c2_v1",
            "desqueeze_af_c2_v1",
        ],
        "summary": {
            "sites": len(sites),
            "bytes": len(sites) * 4,
            "cave_bytes": len(cave_code),
            "guards": len(guards),
            "all_words_4byte_aligned": True,
        },
        "sites": sites,
        "guards": guards,
    }


def validate_and_check_overlaps(designs_list: list, cp: bytes):
    ours = []
    for d in designs_list:
        name = d["design"]
        seen = set()
        for s in d["sites"]:
            a = int(s["ram_address"], 16)
            old, new = bytes.fromhex(s["old"]), bytes.fromhex(s["new"])
            assert a % 4 == 0, f"{name}: unaligned {a:#x}"
            assert len(old) == len(new) == 4 and old != new
            assert read_cp(cp, a, 4) == old, f"{name}: cpapp mismatch at {a:#x}"
            assert a not in seen
            seen.add(a)
            ours.append((a, a + 4, name, "site"))
        for g in d["guards"]:
            a = int(g["ram_address"], 16)
            b = bytes.fromhex(g["bytes"])
            assert 0 < len(b) <= 16
            assert read_cp(cp, a, len(b)) == b, f"{name}: guard mismatch at {a:#x}"
            for sa in seen:
                assert not (a < sa + 4 and sa < a + len(b)), f"{name}: guard {a:#x} overlaps site {sa:#x}"
            ours.append((a, a + len(b), name, "guard"))

    for i, (a0, a1, da, ka) in enumerate(ours):
        for b0, b1, db, kb in ours[i + 1 :]:
            if da == db and ka == "guard" and kb == "guard":
                continue
            assert not (a0 < b1 and b0 < a1), f"internal overlap: {da} {ka} {a0:#x}..{a1:#x} vs {db} {kb} {b0:#x}..{b1:#x}"

    for r0, r1, rname in RESERVED_RANGES:
        for a0, a1, da, ka in ours:
            assert not (a0 < r1 and r0 < a1), f"{da} {ka} {a0:#x}..{a1:#x} overlaps reserved {rname} {r0:#x}..{r1:#x}"

    our_names = {d["design"] for d in designs_list}
    for p in sorted(DESIGNS.glob("*.json")):
        if p.stem in our_names:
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
                    assert not (a0 < b1 and b0 < a1), f"overlap with {p.name} {key} {b0:#x}..{b1:#x} vs {da} {ka} {a0:#x}..{a1:#x}"


def write_outputs(design: dict):
    name = design["design"]
    DESIGNS.mkdir(parents=True, exist_ok=True)
    HELPER.mkdir(parents=True, exist_ok=True)
    (DESIGNS / f"{name}.json").write_bytes((json.dumps(design, indent=1) + "\n").encode("utf8"))

    sites = [(int(s["ram_address"], 16), bytes.fromhex(s["old"]), bytes.fromhex(s["new"])) for s in design["sites"]]
    guards = [(int(g["ram_address"], 16), bytes.fromhex(g["bytes"])) for g in design["guards"]]
    out = [
        f"/* Generated by contrib/a7cii/desqueeze_osd/gen_c2_desqueeze_osd.py from modding/designs/{name}.json (A7C II 2.01). Do not edit. */",
        f"/* Words of cpapp-b.bin 2.01: {len(sites)} site(s), {len(guards)} guard(s). OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE. */",
        f'#define WORDS_DESIGN "{name}"',
        "#define WORDS_ORDERED 1",
        "struct ram_word { u32 address; u8 stock[4]; u8 changed[4]; };",
        "static const struct ram_word ram_words[] = {",
    ]
    out += [f"    {{ 0x{a:x}, {{ {hx(o)} }}, {{ {hx(n)} }} }}," for a, o, n in sites]
    out += [
        "};",
        "/* bytes beside the sites that must be as listed before anything is written */",
        "struct ram_guard { u32 address; u32 len; u8 bytes[16]; };",
        "static const struct ram_guard ram_guards[] = {",
    ]
    out += ["    { 0x%x, %d, { %s } }," % (a, len(b), hx(b.ljust(16, b"\0"))) for a, b in guards]
    out += ["};"]
    (HELPER / f"expected_words_{name}.h").write_bytes(("\n".join(out) + "\n").encode("utf8"))


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--cpapp", type=Path, default=default_cpapp(), help="A7C II 2.01 cpapp-b.bin path (or set A7CII_CPAPP_B)")
    args = ap.parse_args()
    if not str(args.cpapp) or not args.cpapp.is_file():
        raise SystemExit("Pass --cpapp <path/to/cpapp-b.bin> or set A7CII_CPAPP_B")
    cp = args.cpapp.read_bytes()
    sha = hashlib.sha256(cp).hexdigest()
    assert sha == CP_SHA256, f"cpapp-b.bin SHA-256 mismatch: {sha} != {CP_SHA256}"

    zig_cc = find_zig_cc()
    d1 = build_desqueeze_af_c2_v1(cp, zig_cc)
    d2 = build_anamorphic_17_18x_c2_v1(cp, zig_cc)
    validate_and_check_overlaps([d1, d2], cp)
    for d in (d1, d2):
        write_outputs(d)
        print(f"wrote {d['design']}: {len(d['sites'])} aligned 32-bit words ({d['summary']['cave_bytes']}B cave), {len(d['guards'])} guards, cave {d['cave_range']}")


if __name__ == "__main__":
    main()
