#!/usr/bin/env python3
"""Build 100% RAM-only Live Exposure Waveform V2 (`waveform2_a7cii_v1`) for Sony ILCE-7CM2 2.01.

Status: OFFLINE-EMULATED ONLY — not yet tested on physical hardware.

Strictly RAM-only:
  - ZERO flash writes, ZERO /setting, ZERO Backup.bin, ZERO UXC string edits.
  - ZERO appFw.so PH[28..29] rebuilds, ZERO .rela.dyn menu-table edits.
  - ZERO cpapp-b.bin cold-boot / .stream flash edits.

Disjoint zero caves (0 overlap with hdmi32, hdmi32_pro, desqueeze_af, ddxbase, cineei2):
  - CP code cave:     0x00D02000..0x00D03000 (4,096 B, 0 nonzero, 0 lit/movw/movt refs)
  - CP MMU stub cave: 0x00C2FA00..0x00C2FA78 (120 B, 0 nonzero, 0 lit/movw/movt refs)
  - CP RW state cave: 0x00118800..0x00119800 (4,096 B, 0 nonzero, 0 lit/movw/movt refs)
  - AP PH[0] relays:  0x051A6D80..0x051A6DD0 (80 B inside 769 B pure-zero RX tail)

Outputs:
  - out/wfm2_cp_ram.bin
  - out/wfm2_cp_mmu_stub.bin
  - out/wfm2_ap_ram.bin
  - out/waveform2_a7cii_v1.json
  - out/libJit_a7cii_wfm2_apply.so   (GLIBC <= 2.17, <= 65,520 B)
  - out/libJit_a7cii_wfm2_putback.so (GLIBC <= 2.17, <= 65,520 B)
"""
from __future__ import annotations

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

HERE = Path(__file__).resolve().parent
CP_BASE = 0x00108000
CP_CAVE_VA = 0x00D02000
CP_CAVE_MAX = 0x1000
CP_RW_VA = 0x00118800
CP_RW_HI = 0x00119800
CP_MMU_STUB_VA = 0x00C2FA00
CP_MMU_STUB_MAX = 0x78

AP_RELAY_VA = 0x051A6D80  # inside appFw.so PH[0] mapped pure-zero RX tail (0x051A6CFF..0x051A7000)

EXPECTED_CP_SHA256 = "f5a477588698ef965748903b8959a39ce4f59ffd4aee4d4234ef1670f56a1428"
EXPECTED_AP_SHA256 = "2ea02f7ecbc5bb917316fe8ef4ce5ffd87eb66efaae78ba2ce11420552df539b"

CP_HOOKS = (
    ("opd_publish", 0x0030398C, True,  "85f8e847", "wfm2_cp_opd_publish_hook"),
    ("vsync_arm",   0x00BC7544, False, "45ea0104", "wfm2_cp_vsync_arm_hook"),
    ("vdf_div",     0x006D242A, True,  "99f8cd01", "wfm2_cp_vdf_div_hook"),
    ("notify",      0x001B8106, False, "0bf10a01", "wfm2_cp_notify_hook"),
    ("orient_rx",   0x004B3AC6, False, "25f07040", "wfm2_cp_orient_rx_hook"),
)

AP_HOOKS = (
    ("on_notify", 0x034F384C, True,  "e5a68597", "wfm2_ap_on_notify",       0x00),
    ("setup",     0x017E93EC, False, "fd7bbba9", "wfm2_ap_setup_entry",     0x04),
    ("update",    0x017E94C4, False, "010841f9", "wfm2_ap_update_entry",    0x08),
    ("lcd_disp",  0x020E39D0, False, "600e4039", "wfm2_lcd_hist_disp_hook", 0x0C),
    ("evf_disp",  0x020F4604, False, "010c018b", "wfm2_evf_hist_disp_hook", 0x10),
)

AP_OFFSETS = {
    "plt_memcpy":         0x0165D3E0,
    "plt_init_sprite":    0x0165E2B0,
    "plt_vec2_init":      0x0165E480,
    "plt_set_rect_pos":   0x0165E500,
    "plt_set_rect_size":  0x0165F6C0,
    "plt_ccolor_init":    0x0165DEF0,
    "plt_set_rect_color": 0x0165DC50,
    "plt_osal_alloc":     0x01660060,
    "plt_osal_send":      0x0165EAD0,
    "plt_osal_free":      0x01660350,
    "plt_osal_set_src":   0x0165D600,
    "native_setup_cont":  0x017E93F0,
    "native_update_cont": 0x017E94C8,
    "lcd_epilogue":       0x020E39B0,
    "evf_epilogue":       0x020F45B0,
    "direction_ptr":      0x07F612C8,
    "mapping_ptr":        0x07E670D8,
}

# Known caves claimed by sibling A7C II 2.01 feature branches (must remain disjoint).
DISJOINT_CAVES_CP = (
    ("hdmi32_pro_c2_v1",  0x00C2F410, 0x00C2F600),
    ("desqueeze_af_c2",   0x00C2F620, 0x00C2F920),
    ("ddxbase_c2_v1",     0x00C2FF40, 0x00C30000),
    ("desqueeze_af_act",  0x0012852C, 0x00128618),
    ("desqueeze_af_trk",  0x00129924, 0x00129A0A),
)
DISJOINT_CAVES_AP = (
    ("cineei2_c2_v1_end", 0x051A6000, 0x051A6D00),
)

LSE_PREFIXES = ("ldadd", "ldclr", "ldeor", "ldset", "ldsmax", "ldsmin", "ldumax", "ldumin", "swp", "cas")
MAX_SO_BYTES = 65520


def find_zig() -> list[str]:
    env = os.environ.get("ZIG")
    if env:
        return [env]
    pz = Path(sys.executable).parent / "python-zig"
    if pz.exists():
        return [str(pz)]
    w = shutil.which("zig") or shutil.which("python-zig")
    if w:
        return [w]
    return [sys.executable, "-m", "ziglang"]


def run_cmd(cmd: list[str]) -> None:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"Command failed ({res.returncode}): {' '.join(cmd)}\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}")


def parse_elf_sections_and_syms(data: bytes):
    e_ident = data[:16]
    is64 = e_ident[4] == 2
    if is64:
        e_shoff = struct.unpack_from("<Q", data, 40)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
        sh_fmt = "<IIQQQQIIQQ"
    else:
        e_shoff = struct.unpack_from("<I", data, 32)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 46)
        sh_fmt = "<IIIIIIIIII"
    shdrs = [struct.unpack_from(sh_fmt, data, e_shoff + i * e_shentsize) for i in range(e_shnum)]
    shstr_off = shdrs[e_shstrndx][4]

    def sname(off: int) -> str:
        end = data.index(b"\x00", shstr_off + off)
        return data[shstr_off + off:end].decode("ascii")

    secs = {}
    for s in shdrs:
        secs[sname(s[0])] = {
            "type": s[1], "flags": s[2], "addr": s[3], "offset": s[4], "size": s[5],
            "link": s[6], "info": s[7], "align": s[8], "entsize": s[9],
        }

    syms = {}
    undefs = []
    if ".symtab" in secs and ".strtab" in secs:
        st = secs[".symtab"]
        str_off = secs[".strtab"]["offset"]
        cnt = st["size"] // st["entsize"]
        for i in range(cnt):
            o = st["offset"] + i * st["entsize"]
            if is64:
                nm_o, info, other, shndx, val, sz = struct.unpack_from("<IBBHQQ", data, o)
            else:
                nm_o, val, sz, info, other, shndx = struct.unpack_from("<IIIBBH", data, o)
            end = data.index(b"\x00", str_off + nm_o)
            nm = data[str_off + nm_o:end].decode("ascii")
            if not nm:
                continue
            if shndx == 0:
                undefs.append(nm)
            else:
                syms[nm] = val
    return secs, syms, undefs


def extract_flat_image(data: bytes, secs: dict, base_va: int) -> tuple[bytes, int]:
    alloc = [
        (nm, s) for nm, s in secs.items()
        if (s["flags"] & 0x2) and s["size"] > 0 and s["type"] != 8
    ]
    if not alloc:
        raise RuntimeError("No alloc sections found")
    end_va = max(s["addr"] + s["size"] for _, s in alloc)
    buf = bytearray(end_va - base_va)
    for nm, s in alloc:
        off = s["addr"] - base_va
        if off < 0:
            raise RuntimeError(f"Section {nm} at {s['addr']:#x} precedes base {base_va:#x}")
        buf[off:off + s["size"]] = data[s["offset"]:s["offset"] + s["size"]]
    bss_end = max(
        (s["addr"] + s["size"] for _, s in secs.items() if (s["flags"] & 0x2) and s["size"] > 0),
        default=end_va,
    )
    return bytes(buf), bss_end - end_va


def encode_thumb_bw(src_va: int, dst_va: int, link: bool) -> bytes:
    off = (dst_va & ~1) - (src_va + 4)
    if off < -(1 << 24) or off >= (1 << 24) or (off & 1):
        raise ValueError(f"Thumb-2 branch out of range: {src_va:#x} -> {dst_va:#x} (delta {off:#x})")
    s = (off >> 24) & 1
    i1 = (off >> 23) & 1
    i2 = (off >> 22) & 1
    imm10 = (off >> 12) & 0x3FF
    imm11 = (off >> 1) & 0x7FF
    j1 = (~i1 ^ s) & 1
    j2 = (~i2 ^ s) & 1
    hw1 = 0xF000 | (s << 10) | imm10
    hw2 = (0xD000 if link else 0x9000) | (j1 << 13) | (j2 << 11) | imm11
    return struct.pack("<HH", hw1, hw2)


def encode_a64_branch(src_va: int, dst_va: int, link: bool) -> bytes:
    delta = dst_va - src_va
    if (delta & 3) or delta < -(1 << 27) or delta >= (1 << 27):
        raise ValueError(f"AArch64 branch out of range: {src_va:#x} -> {dst_va:#x} (delta {delta:#x})")
    imm26 = (delta >> 2) & 0x03FFFFFF
    op = 0x94000000 if link else 0x14000000
    return struct.pack("<I", op | imm26)


def check_a64_no_lse(ap_bytes: bytes, text_size: int) -> None:
    try:
        from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
    except ImportError:
        return
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    for ins in md.disasm(ap_bytes[:text_size], 0):
        mn = ins.mnemonic.lower()
        if any(mn.startswith(p) for p in LSE_PREFIXES):
            raise RuntimeError(f"Forbidden Cortex-A53 LSE atomic @ {ins.address:#x}: {ins.mnemonic} {ins.op_str}")


def check_zero_overlap() -> None:
    ours_cp = [
        ("cp_code", CP_CAVE_VA, CP_CAVE_VA + CP_CAVE_MAX),
        ("cp_stub", CP_MMU_STUB_VA, CP_MMU_STUB_VA + CP_MMU_STUB_MAX),
        ("cp_rw",   CP_RW_VA, CP_RW_HI),
    ]
    for onm, os_, oe in ours_cp:
        for nm, s, e in DISJOINT_CAVES_CP:
            if os_ < e and s < oe:
                raise RuntimeError(f"CP overlap: {onm} [{os_:#x}..{oe:#x}) vs {nm} [{s:#x}..{e:#x})")
    ours_ap = [("ap_relays", AP_RELAY_VA, AP_RELAY_VA + 5 * 16)]
    for onm, os_, oe in ours_ap:
        for nm, s, e in DISJOINT_CAVES_AP:
            if os_ < e and s < oe:
                raise RuntimeError(f"AP overlap: {onm} [{os_:#x}..{oe:#x}) vs {nm} [{s:#x}..{e:#x})")


def verify_stock_guards(cp_path: Path | None, ap_path: Path | None) -> dict:
    verified = {"cp_guards": False, "ap_guards": False}
    if cp_path and cp_path.exists():
        cp = cp_path.read_bytes()
        sha = hashlib.sha256(cp).hexdigest()
        if sha != EXPECTED_CP_SHA256:
            raise RuntimeError(f"CP SHA-256 mismatch: {sha}")
        for name, va, _, old_hex, _ in CP_HOOKS:
            off = va - CP_BASE
            got = cp[off:off + 4].hex()
            if got != old_hex:
                raise RuntimeError(f"CP guard mismatch {name} @ {va:#x}: got {got}, expected {old_hex}")
        if any(cp[CP_CAVE_VA - CP_BASE:CP_CAVE_VA - CP_BASE + CP_CAVE_MAX]):
            raise RuntimeError(f"CP cave {CP_CAVE_VA:#x} not pure zero!")
        if any(cp[CP_RW_VA - CP_BASE:CP_RW_HI - CP_BASE]):
            raise RuntimeError(f"CP RW cave {CP_RW_VA:#x} not pure zero!")
        if any(cp[CP_MMU_STUB_VA - CP_BASE:CP_MMU_STUB_VA - CP_BASE + CP_MMU_STUB_MAX]):
            raise RuntimeError(f"CP MMU stub cave {CP_MMU_STUB_VA:#x} not pure zero!")
        verified["cp_guards"] = True
        verified["cp_sha256_prefix"] = sha[:16]

    if ap_path and ap_path.exists():
        ap = ap_path.read_bytes()
        sha = hashlib.sha256(ap).hexdigest()
        if sha != EXPECTED_AP_SHA256:
            raise RuntimeError(f"AP SHA-256 mismatch: {sha}")
        e_phoff = struct.unpack_from("<Q", ap, 32)[0]
        e_phentsize, e_phnum = struct.unpack_from("<HH", ap, 54)
        segs = [struct.unpack_from("<IIQQQQQQ", ap, e_phoff + k * e_phentsize) for k in range(e_phnum)]

        def v2o(va: int) -> int:
            for pt, fl, off, v, p, fsz, msz, al in segs:
                if pt == 1 and v <= va < v + fsz:
                    return off + (va - v)
            raise RuntimeError(f"AP VA {va:#x} unmapped")

        for name, va, _, old_hex, _, _ in AP_HOOKS:
            o = v2o(va)
            got = ap[o:o + 4].hex()
            if got != old_hex:
                raise RuntimeError(f"AP guard mismatch {name} @ {va:#x}: got {got}, expected {old_hex}")
        p0 = [s for s in segs if s[0] == 1][0]
        p0_end = p0[2] + p0[5]
        pg_end = (p0_end + 0xFFF) & ~0xFFF
        if not (p0_end <= AP_RELAY_VA and AP_RELAY_VA + 5 * 16 <= pg_end):
            raise RuntimeError(f"AP relay cave {AP_RELAY_VA:#x} outside PH[0] zero tail [{p0_end:#x}..{pg_end:#x}]")
        if any(ap[AP_RELAY_VA:AP_RELAY_VA + 5 * 16]):
            raise RuntimeError(f"AP relay cave {AP_RELAY_VA:#x} not pure zero!")
        verified["ap_guards"] = True
        verified["ap_sha256_prefix"] = sha[:16]
    return verified


def emit_c_header(header_path: Path, cp_bin: bytes, stub_bin: bytes, ap_bin: bytes,
                  ap_total_memsz: int, ap_env_off: int, ap_syms: dict,
                  cp_hooks: list[dict], ap_hooks: list[dict]) -> None:
    def fmt_bytes(b: bytes, cols: int = 16) -> str:
        lines = []
        for i in range(0, len(b), cols):
            lines.append("    " + ", ".join(f"0x{x:02x}" for x in b[i:i + cols]) + ",")
        return "\n".join(lines)

    cp_hook_rows = []
    for h in cp_hooks:
        ob = bytes.fromhex(h["old_hex"])
        nb = bytes.fromhex(h["new_hex"])
        cp_hook_rows.append(
            f'    {{ {h["va"]}u, {{ {", ".join(f"0x{x:02x}" for x in ob)} }}, '
            f'{{ {", ".join(f"0x{x:02x}" for x in nb)} }} }}, /* {h["name"]} */'
        )
    ap_hook_rows = []
    for h in ap_hooks:
        ob = bytes.fromhex(h["old_hex"])
        nb = bytes.fromhex(h["new_hex"])
        ap_hook_rows.append(
            f'    {{ {h["va"]}u, {h["relay_va"]}u, {h["vec_offset"]}u, '
            f'{{ {", ".join(f"0x{x:02x}" for x in ob)} }}, '
            f'{{ {", ".join(f"0x{x:02x}" for x in nb)} }} }}, /* {h["name"]} */'
        )

    txt = f"""/* Auto-generated by build_waveform2_ram_a7cii.py - DO NOT EDIT. */
#ifndef WFM2_A7CII_PAYLOAD_H
#define WFM2_A7CII_PAYLOAD_H

#include <stdint.h>

#define WFM2_CP_CAVE_VA      {CP_CAVE_VA:#x}u
#define WFM2_CP_CAVE_SIZE    {len(cp_bin)}u
#define WFM2_CP_STUB_VA      {CP_MMU_STUB_VA:#x}u
#define WFM2_CP_STUB_SIZE    {len(stub_bin)}u
#define WFM2_CP_RW_VA        {CP_RW_VA:#x}u
#define WFM2_CP_RW_SIZE      {CP_RW_HI - CP_RW_VA}u

#define WFM2_AP_BODY_SIZE    {len(ap_bin)}u
#define WFM2_AP_BODY_MEMSZ   {((ap_total_memsz + 0xFFF) & ~0xFFF)}u
#define WFM2_AP_ENV_OFF      {ap_env_off:#x}u
#define WFM2_AP_RELAY_VA     {AP_RELAY_VA:#x}u

#define WFM2_OFF_DIR          {AP_OFFSETS["direction_ptr"]:#x}u
#define WFM2_OFF_MAP          {AP_OFFSETS["mapping_ptr"]:#x}u
#define WFM2_OFF_SETUP_CONT   {AP_OFFSETS["native_setup_cont"]:#x}u
#define WFM2_OFF_UPDATE_CONT  {AP_OFFSETS["native_update_cont"]:#x}u
#define WFM2_OFF_LCD_EPILOGUE {AP_OFFSETS["lcd_epilogue"]:#x}u
#define WFM2_OFF_EVF_EPILOGUE {AP_OFFSETS["evf_epilogue"]:#x}u
#define WFM2_OFF_MEMCPY       {AP_OFFSETS["plt_memcpy"]:#x}u
#define WFM2_OFF_INIT_SPRITE  {AP_OFFSETS["plt_init_sprite"]:#x}u
#define WFM2_OFF_VEC2_INIT    {AP_OFFSETS["plt_vec2_init"]:#x}u
#define WFM2_OFF_RECT_POS     {AP_OFFSETS["plt_set_rect_pos"]:#x}u
#define WFM2_OFF_RECT_SIZE    {AP_OFFSETS["plt_set_rect_size"]:#x}u
#define WFM2_OFF_CCOLOR_INIT  {AP_OFFSETS["plt_ccolor_init"]:#x}u
#define WFM2_OFF_RECT_COLOR   {AP_OFFSETS["plt_set_rect_color"]:#x}u
#define WFM2_OFF_OSAL_ALLOC   {AP_OFFSETS["plt_osal_alloc"]:#x}u
#define WFM2_OFF_OSAL_SEND    {AP_OFFSETS["plt_osal_send"]:#x}u
#define WFM2_OFF_OSAL_FREE    {AP_OFFSETS["plt_osal_free"]:#x}u
#define WFM2_OFF_OSAL_SETSRC  {AP_OFFSETS["plt_osal_set_src"]:#x}u

struct wfm2_cp_hook_spec {{ uint32_t va; uint8_t old_b[4]; uint8_t new_b[4]; }};
struct wfm2_ap_hook_spec {{ uint32_t va; uint32_t relay_va; uint32_t vec_off; uint8_t old_b[4]; uint8_t new_b[4]; }};

static const struct wfm2_cp_hook_spec k_wfm2_cp_hooks[5] = {{
{chr(10).join(cp_hook_rows)}
}};

static const struct wfm2_ap_hook_spec k_wfm2_ap_hooks[5] = {{
{chr(10).join(ap_hook_rows)}
}};

static const uint8_t k_wfm2_cp_bin[{len(cp_bin)}] = {{
{fmt_bytes(cp_bin)}
}};

static const uint8_t k_wfm2_stub_bin[{len(stub_bin)}] = {{
{fmt_bytes(stub_bin)}
}};

static const uint8_t k_wfm2_ap_bin[{len(ap_bin)}] = {{
{fmt_bytes(ap_bin)}
}};

#endif
"""
    header_path.write_text(txt, encoding="ascii")


def build(out_dir: Path, cp_path: Path | None, ap_path: Path | None, sencore_path: Path | None) -> dict:
    zig = find_zig()
    out_dir.mkdir(parents=True, exist_ok=True)
    check_zero_overlap()
    guards = verify_stock_guards(cp_path, ap_path)

    with tempfile.TemporaryDirectory(prefix="wfm2_a7cii_") as td:
        tmp = Path(td)

        # 1. Build CP Thumb-2 flat image @ 0x00D02000
        cp_ld = tmp / "wfm2_cp_ram.ld"
        cp_ld.write_text(f"""
SECTIONS {{
  . = {CP_CAVE_VA:#x};
  .text : ALIGN(4) {{
    *(.text.wfm2_cp_opd_publish_hook)
    *(.text.wfm2_cp_vsync_arm_hook)
    *(.text.wfm2_cp_vdf_div_hook)
    *(.text.wfm2_cp_notify_hook)
    *(.text.wfm2_cp_orient_rx_hook)
    *(.text .text.*)
  }}
  .rodata : ALIGN(4) {{ *(.rodata .rodata.*) }}
  .data : ALIGN(4) {{ *(.data .data.*) }}
  .bss : ALIGN(4) {{ *(.bss .bss.* COMMON) }}
  ASSERT(. <= {CP_CAVE_VA + CP_CAVE_MAX:#x}, "wfm2_cp_ram overflow > 4096 B")
  /DISCARD/ : {{ *(.ARM.attributes) *(.note*) *(.comment*) }}
}}
""", encoding="ascii")
        cp_elf = tmp / "wfm2_cp_ram.elf"
        run_cmd(zig + [
            "cc", "-target", "thumb-freestanding-eabi", "-mcpu=cortex_a9-neon-vfp3",
            "-Os", "-g", "-fno-pic", "-fno-pie",
            "-fno-unwind-tables", "-fno-asynchronous-unwind-tables", "-fno-jump-tables",
            "-ffunction-sections", "-fdata-sections", "-Wall", "-Wextra", "-Werror",
            "-I", str(HERE), "-nostdlib",
            "-Wl,--gc-sections", "-Wl,--build-id=none",
            *(f"-Wl,-u,{sym}" for _, _, _, _, sym in CP_HOOKS),
            "-Wl,-T," + str(cp_ld),
            str(HERE / "wfm2_cp_ram.c"),
            str(HERE / "wfm2_cp_ram_hooks.S"),
            "-o", str(cp_elf),
        ])
        cp_elf_bytes = cp_elf.read_bytes()
        cp_secs, cp_syms, cp_undefs = parse_elf_sections_and_syms(cp_elf_bytes)
        if cp_undefs:
            raise RuntimeError(f"CP undefined symbols: {cp_undefs}")
        cp_bin, cp_bss_sz = extract_flat_image(cp_elf_bytes, cp_secs, CP_CAVE_VA)
        if len(cp_bin) > CP_CAVE_MAX or cp_bss_sz != 0:
            raise RuntimeError(f"CP image invalid: size={len(cp_bin)} bss={cp_bss_sz}")
        (out_dir / "wfm2_cp_ram.bin").write_bytes(cp_bin)

        # 2. Build CP ARM-mode one-shot mmu_map unlock stub @ 0x00C2FA00
        stub_ld = tmp / "wfm2_cp_mmu_stub.ld"
        stub_ld.write_text(f"""
SECTIONS {{
  . = {CP_MMU_STUB_VA:#x};
  .text : ALIGN(4) {{ *(.text.wfm2_cp_mmu_unlock_stub) }}
  ASSERT(. <= {CP_MMU_STUB_VA + CP_MMU_STUB_MAX:#x}, "mmu stub overflow > 120 B")
  /DISCARD/ : {{ *(.ARM.attributes) *(.note*) *(.comment*) }}
}}
""", encoding="ascii")
        stub_elf = tmp / "wfm2_cp_mmu_stub.elf"
        run_cmd(zig + [
            "cc", "-target", "arm-freestanding-eabi", "-mcpu=cortex_a9-neon-vfp3", "-marm", "-g",
            "-nostdlib", "-Wl,--build-id=none", "-Wl,-u,wfm2_cp_mmu_unlock_stub",
            "-Wl,-T," + str(stub_ld),
            str(HERE / "wfm2_cp_mmu_stub.S"),
            "-o", str(stub_elf),
        ])
        stub_elf_bytes = stub_elf.read_bytes()
        stub_secs, stub_syms, stub_undefs = parse_elf_sections_and_syms(stub_elf_bytes)
        if stub_undefs:
            raise RuntimeError(f"MMU stub undefined symbols: {stub_undefs}")
        stub_bin, _ = extract_flat_image(stub_elf_bytes, stub_secs, CP_MMU_STUB_VA)
        (out_dir / "wfm2_cp_mmu_stub.bin").write_bytes(stub_bin)

        # 3. Build AP AArch64 position-independent flat image (base-relative 0x0)
        ap_ld = tmp / "wfm2_ap_ram.ld"
        ap_ld.write_text("""
SECTIONS {
  . = 0x0;
  .text : ALIGN(16) {
    *(.text.wfm2_entry_vec)
    *(.text.wfm2_ap_get_env)
    *(.text .text.*)
  }
  .rodata : ALIGN(16) { *(.rodata .rodata.*) }
  . = ALIGN(0x1000);
  __wfm2_data_start = .;
  .data : ALIGN(16) {
    *(.data.wfm2_ap_env)
    *(.data .data.*)
  }
  .bss : ALIGN(16) {
    *(.bss.wfm2_ap_state)
    *(.bss .bss.* COMMON)
  }
  __wfm2_end = .;
  /DISCARD/ : { *(.note*) *(.comment*) *(.eh_frame*) }
}
""", encoding="ascii")
        ap_elf = tmp / "wfm2_ap_ram.elf"
        run_cmd(zig + [
            "cc", "-target", "aarch64-freestanding-none", "-mcpu=cortex_a53",
            "-mno-outline-atomics", "-mstrict-align",
            "-Os", "-g", "-fPIC",
            "-fno-unwind-tables", "-fno-asynchronous-unwind-tables", "-fno-jump-tables",
            "-ffunction-sections", "-fdata-sections", "-Wall", "-Wextra", "-Werror",
            "-I", str(HERE), "-nostdlib",
            "-Wl,--gc-sections", "-Wl,--build-id=none",
            "-Wl,-u,wfm2_entry_vec",
            "-Wl,-T," + str(ap_ld),
            str(HERE / "wfm2_ap_ram.c"),
            str(HERE / "wfm2_ap_ram_hooks.S"),
            "-o", str(ap_elf),
        ])
        ap_elf_bytes = ap_elf.read_bytes()
        ap_secs, ap_syms, ap_undefs = parse_elf_sections_and_syms(ap_elf_bytes)
        if ap_undefs:
            raise RuntimeError(f"AP undefined symbols: {ap_undefs}")
        for bad_sec in (".got", ".got.plt", ".rela.dyn", ".rela.plt"):
            if bad_sec in ap_secs and ap_secs[bad_sec]["size"] > 0:
                raise RuntimeError(f"AP image contains forbidden reloc/GOT section {bad_sec}")
        ap_bin, ap_bss_sz = extract_flat_image(ap_elf_bytes, ap_secs, 0)
        ap_text_sz = ap_secs[".text"]["size"]
        check_a64_no_lse(ap_bin, ap_text_sz)
        (out_dir / "wfm2_ap_ram.bin").write_bytes(ap_bin)

        cp_patch_entries = []
        for name, va, is_bl, old_hex, sym in CP_HOOKS:
            tgt = cp_syms[sym]
            new_bytes = encode_thumb_bw(va, tgt, link=is_bl)
            cp_patch_entries.append({
                "name": name, "va": hex(va), "type": "BL" if is_bl else "B.W",
                "old_hex": old_hex, "new_hex": new_bytes.hex(), "target_va": hex(tgt),
            })

        ap_patch_entries = []
        for idx, (name, va, is_bl, old_hex, sym, vec_off) in enumerate(AP_HOOKS):
            relay_va = AP_RELAY_VA + idx * 16
            new_bytes = encode_a64_branch(va, relay_va, link=is_bl)
            ap_patch_entries.append({
                "name": name, "va": hex(va), "type": "BL" if is_bl else "B",
                "old_hex": old_hex, "new_hex": new_bytes.hex(),
                "relay_va": hex(relay_va), "vec_offset": hex(vec_off),
                "symbol_offset": hex(ap_syms[sym]),
            })

        # 4. Generate payload header and build live USB libJit_a7cii_wfm2_{apply,putback}.so
        so_info = {}
        hdr = tmp / "wfm2_a7cii_payload.h"
        emit_c_header(
            hdr, cp_bin, stub_bin, ap_bin,
            ap_syms["__wfm2_end"], ap_syms["g_wfm2_ap_env"], ap_syms,
            cp_patch_entries, ap_patch_entries,
        )
        helper_src = HERE / "libJit_a7cii_wfm2.c"
        if helper_src.exists() and sencore_path and sencore_path.exists():
            for mode, nm in ((1, "libJit_a7cii_wfm2_apply.so"), (0, "libJit_a7cii_wfm2_putback.so")):
                out_so = out_dir / nm
                run_cmd(zig + [
                    "cc", "-target", "aarch64-linux-gnu.2.17",
                    "-std=gnu11", "-Os", "-Wall", "-Wextra", "-Werror",
                    "-fPIC", "-shared", "-nostdlib", "-ffreestanding",
                    "-fno-stack-protector", "-fno-builtin", "-fno-asynchronous-unwind-tables",
                    "-mno-outline-atomics",
                    f"-DWFM2_MODE_APPLY={mode}",
                    "-I", str(tmp), "-I", str(HERE),
                    "-Wl,-soname,libJit.so", "-Wl,--no-undefined", "-Wl,-z,now",
                    "-g0", "-s", "-Wl,-z,max-page-size=4096",
                    str(helper_src), str(sencore_path),
                    "-o", str(out_so),
                ])
                sz = out_so.stat().st_size
                if sz > MAX_SO_BYTES:
                    raise RuntimeError(f"{nm} exceeds {MAX_SO_BYTES} B ({sz} B)")
                so_info[nm] = {
                    "size_bytes": sz,
                    "sha256": hashlib.sha256(out_so.read_bytes()).hexdigest(),
                }

    manifest = {
        "schema": 1,
        "design": "waveform2_a7cii_v1",
        "target": "Sony ILCE-7CM2 (A7C II) firmware 2.01",
        "status": "NOT CALLABLE YET over USB (CP XN=1->XN=0 unlock uninvoked) — OFFLINE-EMULATED ONLY — not yet tested on physical hardware",
        "ram_only": True,
        "flash_writes": 0,
        "uxc_edits": 0,
        "setting_writes": 0,
        "guards_verified": guards,
        "disjoint_caves_verified": {
            "cp": [f"{nm}:{s:#x}..{e:#x}" for nm, s, e in DISJOINT_CAVES_CP],
            "ap": [f"{nm}:{s:#x}..{e:#x}" for nm, s, e in DISJOINT_CAVES_AP],
        },
        "toolchain": {"zig": Path(zig[0]).name if len(zig) == 1 else "python -m ziglang"},
        "cp": {
            "bin": "wfm2_cp_ram.bin",
            "size_bytes": len(cp_bin),
            "sha256": hashlib.sha256(cp_bin).hexdigest(),
            "load_va": hex(CP_CAVE_VA),
            "max_bytes": CP_CAVE_MAX,
            "rw_state_va": hex(CP_RW_VA),
            "rw_state_hi": hex(CP_RW_HI),
            "mmu_stub_bin": "wfm2_cp_mmu_stub.bin",
            "mmu_stub_va": hex(CP_MMU_STUB_VA),
            "mmu_stub_size_bytes": len(stub_bin),
            "mmu_stub_sha256": hashlib.sha256(stub_bin).hexdigest(),
            "mmu_ctx_va": "0x1a93d44",
            "mmu_map_va": "0x61a81c",
            "gfw_aspect_va": "0x165a800",
            "gfw_exec_mode_va": "0x165b474",
            "hooks": cp_patch_entries,
            "symbols": {k: hex(v) for k, v in sorted(cp_syms.items()) if k.startswith("wfm2_")},
        },
        "ap": {
            "bin": "wfm2_ap_ram.bin",
            "size_bytes": len(ap_bin),
            "bss_bytes": ap_bss_sz,
            "text_bytes": ap_text_sz,
            "rodata_bytes": ap_secs[".rodata"]["size"],
            "total_memsz": ap_syms["__wfm2_end"],
            "sha256": hashlib.sha256(ap_bin).hexdigest(),
            "env_offset": hex(ap_syms["g_wfm2_ap_env"]),
            "state_offset": hex(ap_syms["g_wfm2_ap_state"]),
            "relay_base_va": hex(AP_RELAY_VA),
            "relay_size_bytes": 5 * 16,
            "appfw_offsets": {k: hex(v) for k, v in AP_OFFSETS.items()},
            "hooks": ap_patch_entries,
            "symbols": {k: hex(v) for k, v in sorted(ap_syms.items()) if k.startswith("wfm2_")},
        },
        "helpers": so_info,
    }
    (out_dir / "waveform2_a7cii_v1.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out-dir", type=Path, default=HERE / "out")
    ap.add_argument("--cpapp-b", type=Path, default=Path(os.environ.get("A7CII_CPAPP_B", "")))
    ap.add_argument("--appfw-so", type=Path, default=Path(os.environ.get("A7CII_APPFW_SO", "")))
    ap.add_argument("--sencore", type=Path, default=Path(os.environ.get("A7CII_SENCORE_SO", "")))
    args = ap.parse_args()
    cp_p = args.cpapp_b if str(args.cpapp_b) not in ("", ".") else None
    ap_p = args.appfw_so if str(args.appfw_so) not in ("", ".") else None
    sc_p = args.sencore if str(args.sencore) not in ("", ".") else None
    m = build(args.out_dir, cp_p, ap_p, sc_p)
    print(f"Built waveform2_a7cii_v1 -> {args.out_dir}")
    print(f"  CP: {m['cp']['size_bytes']} B (sha256 {m['cp']['sha256'][:16]}), stub: {m['cp']['mmu_stub_size_bytes']} B")
    print(f"  AP: {m['ap']['size_bytes']} B + {m['ap']['bss_bytes']} B bss (sha256 {m['ap']['sha256'][:16]})")
    for nm, info in m["helpers"].items():
        print(f"  SO: {nm} = {info['size_bytes']} B (sha256 {info['sha256'][:16]})")
    print(f"  Guards verified: cp={m['guards_verified']['cp_guards']} ap={m['guards_verified']['ap_guards']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
