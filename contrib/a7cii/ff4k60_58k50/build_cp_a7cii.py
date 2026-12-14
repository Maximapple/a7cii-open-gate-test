#!/usr/bin/env python3
"""
Build and AArch64-Unicorn-emulate A7C II (ILCE-7CM2) 2.01 volatile RAM-only CP helpers:
  - ff4k60_58k50_a7cii_cave_v1   (levels 16/17): resident Thumb-2 payload in 27 verified dead UART shell caves
  - ff4k60_58k50_a7cii_commit_v1 (levels 16/17): atomic ROM hook words + .rodata pointers

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
100% volatile RAM-only: ZERO flash, NAND, Backup.bin, BKID 0x00030072, or sdboot-loader writes.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_INTR, UC_MODE_ARM
from unicorn import arm64_const as A

HERE = Path(__file__).resolve().parent
SRC_DIR = HERE / "src"
REPO = HERE.parents[2]
HELPER_C2_DIR = REPO / "windows/tools/camera_tests/CT6_memory_read_check/helper_c2"
DESIGNS_DIR = REPO / "windows/tools/modding/designs"

BASE = 0x108000
CP_SHA256 = "f5a477588698ef965748903b8959a39ce4f59ffd4aee4d4234ef1670f56a1428"
BSS_BOUND = 0x1B85F5C
MAX_SO_BYTES = 65520
SPAN_CHUNK = 2048

# 27 verified 100%-dead UART shell RX caves (26,864 B total, excl. 16B pre-guards),
# none overlapping any origin/main or fork/* branch.
CAVES = [
    ("c_b7a0d8", 0xB7A0D8, 0xB7A9F4),
    ("c_b8611c", 0xB8611C, 0xB869E8),
    ("c_b8a648", 0xB8A648, 0xB8AE28),
    ("c_b8bee8", 0xB8BEE8, 0xB8C5F4),
    ("c_b8d670", 0xB8D670, 0xB8DBB4),
    ("c_b890e8", 0xB890E8, 0xB895CC),
    ("c_b88ad4", 0xB88AD4, 0xB88F70),
    ("c_b72914", 0xB72914, 0xB72D34),
    ("c_b85c90", 0xB85C90, 0xB86080),
    ("c_b91044", 0xB91044, 0xB91418),
    ("c_b89d58", 0xB89D58, 0xB8A0F4),
    ("c_b9460c", 0xB9460C, 0xB949A0),
    ("c_b83924", 0xB83924, 0xB83C78),
    ("c_b86cf4", 0xB86CF4, 0xB87040),
    ("c_b7b8fc", 0xB7B8FC, 0xB7BC1C),
    ("c_b8ccd8", 0xB8CCD8, 0xB8CFBC),
    ("c_b94d78", 0xB94D78, 0xB95020),
    ("c_b8ea40", 0xB8EA40, 0xB8ECE4),
    ("c_b83f2c", 0xB83F2C, 0xB841D0),
    ("c_b87250", 0xB87250, 0xB874CC),
    ("c_b85400", 0xB85400, 0xB8567C),
    ("c_b8b928", 0xB8B928, 0xB8BB78),
    ("c_b8b510", 0xB8B510, 0xB8B760),
    ("c_b87ae0", 0xB87AE0, 0xB87CEC),
    ("c_b735a4", 0xB735A4, 0xB737B0),
    ("c_b91f34", 0xB91F34, 0xB92134),
    ("c_b91c48", 0xB91C48, 0xB91E48),
]

CORE_BL_SITES = (
    ("k60_stream_select",            0xB2AA8C, True, 0x4C0329),
    ("k60_rc_prepare_call",          0x4D9796, True, 0x4D4299),
    ("k60_preflight_channel_bridge", 0x4D97A4, True, 0x4D5BD5),
    ("k60_terminal_active_bridge",   0x4C7E6A, True, 0xB27557),
    ("k60_sink_local",               0x4D2A60, True, 0x13DC71),
    ("k60_sink_global",              0x4D2A90, True, 0xB2F433),
    ("k60_sink_extra",               0x4D2C56, True, 0x4D54A9),
)

CORE_HEX_SITES = (
    ("k60_full_format_begin",          0x3543BE, True,  "c8e90a15"),
    ("k60_full_format_end",            0x354426, True,  "c8f85c00"),
    ("k60_full_format_copy",           0x8DAD74, True,  "43f54aec"),
    ("k60_full_format_copy",           0xB2E164, True,  "f0f652e2"),
    ("k60_full_rc_size_bridge",        0x4D4364, True,  "d6f89400"),
    ("k60_calcrc_aspect_r3",           0x4D4ADA, True,  "dbf89c30"),
    ("k60_calcrc_aspect_r0",           0x4D4B62, True,  "dbf89c00"),
    ("k60_full_prepared_size_bridge",  0x4BE62E, True,  "dbf8ec04"),
    ("k60_stream_bridge_geometry",     0x4CFA6E, True,  "a4f29cfe"),
    ("k60_stream_bridge_geometry",     0x4E423E, True,  "90f2b4fa"),
    ("k60_stream_bridge_nrv",          0x4D4660, True,  "9ff2c8ff"),
    ("k60_stream_bridge_ipl0",         0x12E2EC, True,  "59f27bf2"),
    ("k60_stream_bridge_coefficients", 0x787CF8, False, "40f04781"),
    ("k60_stream_bridge_subout",       0x4E1CA0, False, "0aae00e0"),
    ("k60_pfr_read_group_row",         0xC1DA5C, True,  "fdf73cf9"),
    ("k60_ddx_load_bridge",            0x8DFC26, True,  "fff779fa"),
    ("k60_ddx_table_update_bridge",    0x8E3B5A, False, "f0b503af"),
    ("k60_ddx_clear_user_bridge",      0x8E072A, True,  "02f084f9"),
)

PROFILES_SITES = (
    ("k60_profile_prepared_wh",          0x4BE734, True,  "d0f89000"),
    ("k60_profile_rc_wh",                0x4D43B8, True,  "d0f89800"),
    ("k60_lcd_aspect_hook",              0x6D8514, True,  "00f075fb"),
    ("k60_mode_plans_equivalent_bridge", 0x4D8ACC, True,  "51f2e4f7"),
    ("k60_pb_lcd_aspect_bridge",         0x1F9EB6, True,  "d6f012f1"),
    ("k60_zpd_hw_table_bridge",          0x512F50, False, "b1f5106f"),
    ("k60_zpd_grid_desc_bridge",         0xB4EF66, False, "80b56f46"),
    ("k60_zpd_area_desc_bridge",         0xB4EED4, False, "f0b503af"),
    ("k60_idt_aspect_r9",                0x4CFE1E, True,  "d9f80405"),
    ("k60_idt_aspect_r9",                0x4D0380, True,  "d9f80405"),
    ("k60_idt_aspect_r5",                0xB30274, True,  "d5f80405"),
    ("k60_af_aspect_bridge",             0x99C99C, False, "4cf6b070"),
    ("k60_tracking_lcd_aspect",          0x129978, True,  "24f142f3"),
)

CACHE_KEY_SITES = (
    ("k60_stream_bridge_receiver", 0x25E52E, 0xF8),
    ("k60_stream_bridge_ipl0key",  0x25E634, 0xEC),
    ("k60_stream_bridge_ipl1key",  0x25E986, 0xF0),
    ("k60_stream_bridge_ipl2key",  0x25ECE8, 0xF4),
)

HS58K_SITES = (
    ("k58_slvsec_policy_bridge",   0x3991B4, "5af2c6ef"),
    ("k58_zpd_scale_bridge",       0xA08CBE, "b0b502af"),
    ("k58_arfocus_window_bridge",  0xA45230, "f0b503af"),
    ("k58_upm_mode_bridge",        0x4E7854, "f0b503af"),
    ("k58_upm_check_bridge",       0xB314B0, "f0b503af"),
    ("k58_zpd_range_bridge",       0xA3BC44, "f0b503af"),
    ("k58_zaf_table_bridge",       0x2736B8, "016845f21f02"),
    ("k58_defaults_bridge",        0x273A3C, "45f22001"),
    ("k58_main_descriptor_bridge", 0x2731F8, "016845f22002"),
    ("k58_log_index_bridge",       0x98D7D8, "41f2c021c0f22111"),
)

ROOT_SYMS = [
    "k60_stream_query", "k60_ddx_project", "k60_ddx_select",
    "k60_stream_select", "k60_rc_prepare_call", "k60_preflight_channel_bridge",
    "k60_terminal_active_bridge", "k60_sink_local", "k60_sink_global", "k60_sink_extra",
    "k60_full_format_begin", "k60_full_format_end", "k60_full_format_copy",
    "k60_full_rc_size_bridge", "k60_calcrc_aspect_r3", "k60_calcrc_aspect_r0",
    "k60_full_prepared_size_bridge", "k60_stream_bridge_geometry", "k60_stream_bridge_nrv",
    "k60_stream_bridge_ipl0", "k60_stream_bridge_coefficients", "k60_stream_bridge_subout",
    "k60_pfr_read_group_row", "k60_ddx_load_bridge", "k60_ddx_table_update_bridge",
    "k60_ddx_clear_user_bridge",
    "k60_stream_bridge_receiver", "k60_stream_bridge_ipl0key",
    "k60_stream_bridge_ipl1key", "k60_stream_bridge_ipl2key",
    "k60_profile_prepared_wh", "k60_profile_rc_wh", "k60_lcd_aspect_hook",
    "k60_mode_plans_equivalent_bridge", "k60_pb_lcd_aspect_bridge",
    "k60_zpd_hw_table_bridge", "k60_zpd_grid_desc_bridge", "k60_zpd_area_desc_bridge",
    "k60_idt_aspect_r9", "k60_idt_aspect_r5", "k60_af_aspect_bridge",
    "k60_tracking_lcd_aspect",
    "k58_slvsec_policy_bridge", "k58_zpd_scale_bridge", "k58_arfocus_window_bridge",
    "k58_upm_mode_bridge", "k58_upm_check_bridge", "k58_zpd_range_bridge",
    "k58_zaf_table_bridge", "k58_defaults_bridge", "k58_main_descriptor_bridge",
    "k58_log_index_bridge", "k58_stage_bytes", "k58_tune",
]


def thumb_branch(va: int, target: int, link: bool = False) -> bytes:
    disp = (target & ~1) - (va + 4)
    if disp & 1 or not -(1 << 24) <= disp < (1 << 24):
        raise ValueError(f"unencodable Thumb branch: {va:#x} -> {target:#x}")
    imm = disp & 0x1FFFFFF
    s, i1, i2 = (imm >> 24) & 1, (imm >> 23) & 1, (imm >> 22) & 1
    j1, j2 = 1 ^ i1 ^ s, 1 ^ i2 ^ s
    hw1 = 0xF000 | (s << 10) | ((imm >> 12) & 0x3FF)
    hw2 = (0xD000 if link else 0x9000) | (j1 << 13) | (j2 << 11) | ((imm >> 1) & 0x7FF)
    return struct.pack("<HH", hw1, hw2)


def compile_cp_caves(raw_cp: bytes, td: Path) -> tuple[dict, list, list]:
    cp_srcs = [
        "hs4k_pipeline.c", "hs4k_splitee.c", "hs4k_ddx.c", "hs58k_catalog.c",
        "hs4k_format.S", "hs4k_hooks.S", "hs58k_hooks.S", "native_trampolines.S",
    ]
    cflags = [
        sys.executable, "-m", "ziglang", "cc",
        "-target", "thumb-freestanding-eabi", "-mcpu=cortex_a9", "-mfloat-abi=soft",
        "-Oz", "-Wall", "-Wextra",
        "-ffreestanding", "-fno-builtin", "-fno-stack-protector",
        "-fno-unwind-tables", "-fno-asynchronous-unwind-tables",
        "-DK60_RT_ABI=1u", "-DK60_RT_BUILD=0x33300002u",
        "-DK60_FORMAT_PROFILES=1", "-DK58_FRONTEND=1",
        "-ffunction-sections", "-fdata-sections", "-fno-jump-tables",
        "-I", str(SRC_DIR), "-c",
    ]
    objs = []
    for name in cp_srcs:
        obj = td / f"{name}.o"
        subprocess.run(cflags + [str(SRC_DIR / name), "-o", str(obj)], check=True)
        objs.append(obj)

    uflags = sum([["-u", s] for s in ROOT_SYMS], [])

    probe_ld = td / "probe.ld"
    probe_ld.write_text(
        f"SECTIONS {{\n"
        f"  . = 0x004c0000;\n"
        f"  .text : {{ *(.text*) *(.rodata*) }}\n"
        f"  . = {BSS_BOUND:#x};\n"
        f"  .bss (NOLOAD) : {{ *(.bss.bound) *(.bss*) *(COMMON) }}\n"
        f"  .data : {{ *(.data*) }}\n"
        f"}}\n",
        encoding="ascii",
    )
    probe_elf = td / "probe.elf"
    probe_map = td / "probe.map"
    subprocess.run(
        [sys.executable, "-m", "ziglang", "ld.lld", "-T", str(probe_ld), "--gc-sections",
         "-e", "0x4c0000", f"-Map={probe_map}"] + uflags + [str(o) for o in objs] + ["-o", str(probe_elf)],
        check=True, capture_output=True, text=True,
    )

    kept = []
    for line in probe_map.read_text().splitlines():
        parts = line.split()
        if len(parts) >= 5 and ".o:(" in parts[4]:
            vma = int(parts[0], 16)
            sz = int(parts[2], 16)
            al = int(parts[3])
            onm, snm = parts[4].split(":(", 1)
            snm = snm.rstrip(")")
            if vma < 0x1000000 and sz > 0 and snm.startswith((".text", ".rodata")):
                kept.append((sz, max(4, al), Path(onm).name, snm))

    kept.sort(key=lambda x: (-x[0], x[2], x[3]))
    bins = [{"name": n, "lo": lo, "hi": hi, "cur": lo, "items": []} for n, lo, hi in CAVES]
    for sz, al, onm, snm in kept:
        placed = False
        for b in bins:
            start = (b["cur"] + al - 1) & ~(al - 1)
            if start + sz <= b["hi"]:
                b["items"].append((onm, snm, start, sz))
                b["cur"] = start + sz
                placed = True
                break
        if not placed:
            raise RuntimeError(f"Could not pack {onm}({snm}) size={sz}")

    used_bins = sorted([b for b in bins if b["items"]], key=lambda b: b["lo"])
    ld_lines = ["SECTIONS {", "  /DISCARD/ : { *(.ARM.attributes) *(.ARM.exidx*) *(.ARM.extab*) *(.note*) *(.comment*) }"]
    for b in used_bins:
        ld_lines.append(f"  .cave_{b['name']} {b['lo']:#x} : {{")
        for onm, snm, _, _ in b["items"]:
            ld_lines.append(f"    KEEP(*{onm}({snm}))")
        ld_lines.append("  }")
    ld_lines.append(f"  .bss {BSS_BOUND:#x} (NOLOAD) : {{ *(.bss.bound) *(.bss*) *(COMMON) }}")
    ld_lines.append("  .data : { *(.data*) }")
    ld_lines.append("}")
    final_ld = td / "final.ld"
    final_ld.write_text("\n".join(ld_lines) + "\n", encoding="ascii")

    final_elf = td / "resident.elf"
    subprocess.run(
        [sys.executable, "-m", "ziglang", "ld.lld", "-T", str(final_ld), "--gc-sections",
         "-e", f"{used_bins[0]['lo']:#x}"] + uflags + [str(o) for o in objs] + ["-o", str(final_elf)],
        check=True,
    )

    with final_elf.open("rb") as f:
        ef = ELFFile(f)
        syms = list(ef.get_section_by_name(".symtab").iter_symbols())
        undef = [s.name for s in syms if s.name and s["st_shndx"] == "SHN_UNDEF"]
        if undef:
            raise RuntimeError(f"Undefined symbols: {undef}")
        symbols = {s.name: s["st_value"] for s in syms if s.name.startswith(("k60_", "k58_"))}
        for req in ROOT_SYMS:
            assert symbols.get(req, 0) != 0, f"Zero/missing symbol: {req}"
        assert symbols["k60_stream_bound"] == BSS_BOUND
        bss = ef.get_section_by_name(".bss")
        assert bss["sh_size"] == 16, f"unexpected .bss size {bss['sh_size']}"
        data_sec = ef.get_section_by_name(".data")
        assert data_sec is None or data_sec["sh_size"] == 0

        cave_blobs = []
        for b in used_bins:
            sec = ef.get_section_by_name(f".cave_{b['name']}")
            addr = sec["sh_addr"]
            blob = sec.data()
            assert addr == b["lo"] and addr + len(blob) <= b["hi"]
            cave_blobs.append((b["name"], addr, blob, b["hi"]))

    spans = []
    cave_guards = []
    for name, addr, blob, cave_hi in cave_blobs:
        pad = (-len(blob)) & 3
        full_len = len(blob) + pad
        assert addr + full_len <= cave_hi
        stock_slice = raw_cp[addr - BASE:addr - BASE + full_len]
        target_slice = blob + stock_slice[len(blob):]
        off = 0
        while off < full_len:
            chunk = min(SPAN_CHUNK, full_len - off)
            s_addr = addr + off
            spans.append((s_addr, stock_slice[off:off + chunk], target_slice[off:off + chunk],
                          f"{name}+{off:#x} ({chunk} B)"))
            off += chunk
        cave_guards.append(addr - 16)
        cave_guards.append(addr + full_len)

    rom_edits = []
    for name, va, is_bl, orig_tgt in CORE_BL_SITES:
        before = thumb_branch(va, orig_tgt, is_bl)
        assert raw_cp[va - BASE:va - BASE + 4] == before, (name, hex(va))
        rom_edits.append((va, thumb_branch(va, symbols[name], is_bl), f"BL {name} -> {symbols[name]:#x}"))

    for name, va, is_bl, old_hex in CORE_HEX_SITES + PROFILES_SITES:
        before = bytes.fromhex(old_hex)
        assert raw_cp[va - BASE:va - BASE + len(before)] == before, (name, hex(va))
        rom_edits.append((va, thumb_branch(va, symbols[name], is_bl), f"hook {name} -> {symbols[name]:#x}"))

    for name, va, off in CACHE_KEY_SITES:
        before = bytes.fromhex("0068c4f8") + bytes((off, 0))
        assert raw_cp[va - BASE:va - BASE + 6] == before, (name, hex(va))
        rom_edits.append((va, thumb_branch(va, symbols[name], False) + b"\x00\xbf", f"cache {name}"))

    for va in (0xD546B8, 0xD54764):
        assert raw_cp[va - BASE:va - BASE + 4] == struct.pack("<I", 0x777A0D)
        rom_edits.append((va, struct.pack("<I", symbols["k60_stream_query"] | 1), f".rodata query@{va:#x}"))

    for name, va, expected in HS58K_SITES:
        old = bytes.fromhex(expected)
        assert raw_cp[va - BASE:va - BASE + len(old)] == old, (name, hex(va))
        nops = b"\x00\xbf" * ((len(old) - 4) // 2)
        rom_edits.append((va, thumb_branch(va, symbols[name]) + nops, f"k58 {name} -> {symbols[name]:#x}"))

    assert raw_cp[0xDE99B0 - BASE:0xDE99B0 - BASE + 4] == struct.pack("<I", 0x98C807)
    rom_edits.append((0xDE99B0, struct.pack("<I", symbols["k58_stage_bytes"] | 1), ".rodata k58_stage_bytes"))

    word_map = {}
    notes = {}
    byte_ranges = []
    for va, new_b, note in rom_edits:
        lo_r, hi_r = va, va + len(new_b)
        for o_lo, o_hi, o_note in byte_ranges:
            assert hi_r <= o_lo or lo_r >= o_hi, f"Overlapping ROM edits {note} ({lo_r:#x}..{hi_r:#x}) vs {o_note}"
        byte_ranges.append((lo_r, hi_r, note))
        for i in range(0, len(new_b), 4):
            w_addr = va + i
            w_new = new_b[i:i + 4]
            w_old = raw_cp[w_addr - BASE:w_addr - BASE + 4]
            if len(w_new) < 4:
                w_new = w_new + w_old[len(w_new):]
            assert w_addr not in word_map, f"Duplicate edit addr {w_addr:#x}"
            word_map[w_addr] = (w_old, w_new)
            notes[w_addr] = note

    commit_rows = [(a, word_map[a][0], word_map[a][1], notes[a]) for a in sorted(word_map)]
    return symbols, spans, cave_guards, commit_rows


def build_commit_guards(raw_cp: bytes, commit_rows: list) -> list[tuple[int, bytes, str]]:
    patched_ranges = [(a, a + 4) for a, _, _, _ in commit_rows]

    def overlaps_patch(g_addr: int, g_len: int) -> bool:
        return any(not (g_addr + g_len <= lo or g_addr >= hi) for lo, hi in patched_ranges)

    guards = [
        (0x8DFC10, raw_cp[0x8DFC10 - BASE:0x8DFC20 - BASE], "stock 16B pre-ddx"),
        (0x8DFC16, raw_cp[0x8DFC16 - BASE:0x8DFC26 - BASE], "ddxbase conflict guard (covers 0x8dfc24)"),
    ]
    for a, _, _, _ in commit_rows:
        g = a - 16
        if not overlaps_patch(g, 16) and all(x[0] != g for x in guards):
            guards.append((g, raw_cp[g - BASE:g - BASE + 16], f"16B guard before {a:#x}"))
        g2 = a + 4
        if not overlaps_patch(g2, 16) and all(x[0] != g2 for x in guards):
            guards.append((g2, raw_cp[g2 - BASE:g2 - BASE + 16], f"16B guard after {a:#x}"))
    priority = [g for g in guards if g[0] in (0x8DFC10, 0x8DFC16) or any(
        abs(g[0] - x) <= 20 for x in (0xB2AA8C, 0x4D9796, 0x4C7E6A, 0x3543BE, 0x129978, 0x3991B4, 0xD546B8, 0xDE99B0)
    )]
    return priority


def write_headers(raw_cp: bytes, spans: list, cave_guards: list, commit_rows: list, hdr_dir: Path) -> None:
    sha_pre = CP_SHA256[:16]
    stock_blob = bytearray()
    changed_blob = bytearray()
    span_lines = []
    for addr, sb, cb, note in spans:
        off = len(stock_blob)
        assert len(sb) == len(cb)
        stock_blob.extend(sb)
        changed_blob.extend(cb)
        span_lines.append(f"    {{ {addr:#010x}u, {len(sb)}u, {off}u }}, /* {note} */")

    def fmt_arr(name: str, data: bytes) -> str:
        chunks = [", ".join(f"0x{b:02x}" for b in data[i:i + 16]) for i in range(0, len(data), 16)]
        return f"static const u8 {name}[{len(data)}] = {{\n    " + ",\n    ".join(chunks) + "\n};"

    cg_lines = []
    for g in cave_guards[:16]:
        gb = raw_cp[g - BASE:g - BASE + 16]
        cg_lines.append(f"    {{ {g:#010x}u, 16, {{ {', '.join(f'0x{b:02x}' for b in gb)} }} }},")

    cave_h = "\n".join([
        f"/* Generated by build_cp_a7cii.py from cpapp-b.bin sha256 {sha_pre}. */",
        '#define WORDS_DESIGN "ff4k60_58k50_a7cii_cave_v1"',
        "#define USE_SPANS 1",
        "struct ram_span { u32 address; u32 len; u32 offset; };",
        "struct ram_guard { u32 address; u32 len; u8 bytes[16]; };",
        fmt_arr("stock_blob", bytes(stock_blob)),
        fmt_arr("changed_blob", bytes(changed_blob)),
        "static const struct ram_span ram_spans[] = {",
        *span_lines,
        "};",
        "static const struct ram_guard ram_guards[] = {",
        *cg_lines,
        "};",
        "",
    ])
    (hdr_dir / "expected_words_ff4k60_58k50_a7cii_cave_v1.h").write_text(cave_h, encoding="ascii")

    c_guards = build_commit_guards(raw_cp, commit_rows)
    w_lines = []
    for a, s, c, note in commit_rows:
        sb = ", ".join(f"0x{x:02x}" for x in s)
        cb = ", ".join(f"0x{x:02x}" for x in c)
        w_lines.append(f"    {{ {a:#010x}u, {{ {sb} }}, {{ {cb} }} }}, /* {note} */")
    g_lines = []
    for g, gb, note in c_guards:
        g_lines.append(f"    {{ {g:#010x}u, 16, {{ {', '.join(f'0x{x:02x}' for x in gb)} }} }}, /* {note} */")
    commit_h = "\n".join([
        f"/* Generated by build_cp_a7cii.py from cpapp-b.bin sha256 {sha_pre}. */",
        '#define WORDS_DESIGN "ff4k60_58k50_a7cii_commit_v1"',
        "struct ram_word { u32 address; u8 stock[4]; u8 changed[4]; };",
        "struct ram_guard { u32 address; u32 len; u8 bytes[16]; };",
        "static const struct ram_word ram_words[] = {",
        *w_lines,
        "};",
        "static const struct ram_guard ram_guards[] = {",
        *g_lines,
        "};",
        "",
    ])
    (hdr_dir / "expected_words_ff4k60_58k50_a7cii_commit_v1.h").write_text(commit_h, encoding="ascii")


def compile_libs(sen_so: Path, hdr_dir: Path, out_dir: Path) -> dict[str, Path]:
    c_file = SRC_DIR / "ff4k60_58k50_cp_words.c"
    base_flags = [
        sys.executable, "-m", "ziglang", "cc", "-target", "aarch64-linux-gnu",
        "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror", "-fPIC", "-shared",
        "-nostdlib", "-ffreestanding", "-fno-stack-protector", "-fno-builtin",
        "-fno-asynchronous-unwind-tables", "-Wl,-soname,libJit.so",
        "-Wl,--no-undefined", "-Wl,-z,now", "-g0", "-s", "-Wl,-z,max-page-size=4096",
    ]
    specs = [
        ("cave_apply", 16, "ff4k60_58k50_a7cii_cave_v1", "expected_words_ff4k60_58k50_a7cii_cave_v1.h"),
        ("cave_putback", 17, "ff4k60_58k50_a7cii_cave_v1", "expected_words_ff4k60_58k50_a7cii_cave_v1.h"),
        ("commit_apply", 16, "ff4k60_58k50_a7cii_commit_v1", "expected_words_ff4k60_58k50_a7cii_commit_v1.h"),
        ("commit_putback", 17, "ff4k60_58k50_a7cii_commit_v1", "expected_words_ff4k60_58k50_a7cii_commit_v1.h"),
    ]
    built = {}
    for key, lvl, design, hdr in specs:
        so = out_dir / f"libJit_c2_level{lvl}_{design}.so"
        subprocess.run(
            base_flags + [
                f"-DLEVEL={lvl}", f'-DWORDS_H="{hdr}"',
                "-I", str(hdr_dir), str(c_file), str(sen_so), "-o", str(so),
            ],
            check=True, capture_output=True, text=True,
        )
        sz = so.stat().st_size
        assert sz <= MAX_SO_BYTES, f"{so.name} too large: {sz} > {MAX_SO_BYTES}"
        built[key] = so
    return built


def _load_elf(so_path: Path):
    elf = so_path.read_bytes()
    off, es, num = struct.unpack_from("<Q", elf, 0x20)[0], *struct.unpack_from("<HH", elf, 0x36)
    ph = [struct.unpack_from("<IIQQQQQQ", elf, off + k * es) for k in range(num)]
    SOB, STUB, BUF, PHYS, STACK, STOP = 0x10000000, 0x20000000, 0x30000000, 0x410000000, 0x40000000, 0x50000000
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(A.UC_ARM64_REG_CPACR_EL1, mu.reg_read(A.UC_ARM64_REG_CPACR_EL1) | (3 << 20))
    for base, size in ((SOB, 0x100000), (STUB, 0x1000), (BUF, 0x2000), (STACK, 0x100000), (STOP, 0x1000)):
        mu.mem_map(base, size)
    for p in ph:
        if p[0] == 1:
            mu.mem_write(SOB + p[3], elf[p[2]:p[2] + p[5]])
    va2off = lambda va: next(p[2] + va - p[3] for p in ph if p[0] == 1 and p[3] <= va < p[3] + p[5])
    dyn = next(p for p in ph if p[0] == 2)
    tags, needed = {}, []
    for o in range(dyn[2], dyn[2] + dyn[5], 16):
        t, v = struct.unpack_from("<qQ", elf, o)
        if t == 0:
            break
        needed.append(v) if t == 1 else tags.__setitem__(t, v)
    cstr = lambda o: elf[o:elf.index(b"\0", o)].decode()
    assert [cstr(va2off(tags[5]) + n) for n in needed] == ["libsencore.so"]
    name = lambda i: cstr(va2off(tags[5]) + struct.unpack_from("<I", elf, va2off(tags[6]) + 24 * i)[0])
    stubs = {"_Z9dmm_allocjPj": STUB, "_Z8dmm_freej": STUB + 16, "sen_dma_transfer": STUB + 32}
    for a in stubs.values():
        mu.mem_write(a, struct.pack("<I", 0xD65F03C0))
    for t, s in ((7, 8), (23, 2)):
        for o in range(va2off(tags[t]), va2off(tags[t]) + tags[s], 24) if t in tags else ():
            where, info, add = struct.unpack_from("<QQq", elf, o)
            val = SOB + add if info & 0xFFFFFFFF == 1027 else stubs[name(info >> 32)]
            mu.mem_write(SOB + where, struct.pack("<Q", val))
    init = [struct.unpack("<Q", mu.mem_read(SOB + tags[25] + o, 8))[0] for o in range(0, tags[27], 8)]
    return mu, SOB, STUB, BUF, PHYS, STACK, STOP, init


def run_write_elf(so_path: Path, ram: bytearray, fail_readback_after: int | None = None):
    mu, SOB, STUB, BUF, PHYS, STACK, STOP, init = _load_elf(so_path)
    st = {"out": bytearray(), "writes": [], "alloc": 0, "n_writes": 0, "corrupt_next_read": False}
    X = lambda n: getattr(A, "UC_ARM64_REG_X%d" % n)

    def hook_code(uc, addr, _sz, _):
        if addr == STUB:
            uc.mem_write(uc.reg_read(X(1)), struct.pack("<I", 0x42))
            uc.reg_write(X(0), PHYS)
            st["alloc"] += 1
        elif addr == STUB + 16:
            assert uc.reg_read(X(0)) == 0x42
            uc.reg_write(X(0), 0)
            st["alloc"] -= 1
        elif addr == STUB + 32:
            d, src, dst, n = (uc.reg_read(X(i)) for i in range(4))
            if d == 0:
                assert dst == PHYS and src >= BASE and src + n <= BASE + len(ram)
                data = bytearray(ram[src - BASE:src - BASE + n])
                if st["corrupt_next_read"]:
                    for i in range(len(data)):
                        data[i] ^= 0x55
                    st["corrupt_next_read"] = False
                uc.mem_write(BUF, bytes(data))
            elif d == 1:
                assert src == PHYS and n == 64 and (dst & 63) == 0
                st["n_writes"] += 1
                if fail_readback_after is not None and st["n_writes"] == fail_readback_after:
                    uc.reg_write(X(0), 0)
                    return
                old_line = bytes(ram[dst - BASE:dst - BASE + 64])
                new_line = bytes(uc.mem_read(BUF, 64))
                diffs = [i for i in range(64) if old_line[i] != new_line[i]]
                ram[dst - BASE:dst - BASE + 64] = new_line
                st["writes"].append((dst, diffs))
            else:
                raise AssertionError(f"bad DMA dir {d}")
            uc.reg_write(X(0), 0)

    def hook_svc(uc, _i, _):
        nr, a0, a1, a2 = (uc.reg_read(X(i)) for i in (8, 0, 1, 2))
        if nr == 56:
            raw = uc.mem_read(a1, 128)
            path = raw[:raw.index(0)].decode()
            r = 4 if path == "/dev/mem" else 3 if path.endswith("readcheck_result.txt") else -2
        elif nr == 64:
            if a0 == 3:
                st["out"].extend(uc.mem_read(a1, a2))
            r = a2
        elif nr == 57:
            r = 0
        elif nr == 175:
            r = 0
        elif nr == 222:
            r = BUF + (uc.reg_read(X(5)) & 0xFFF)
        elif nr == 215:
            r = 0
        else:
            raise AssertionError(f"unexpected svc {nr}")
        uc.reg_write(X(0), r & 0xFFFFFFFFFFFFFFFF)

    mu.hook_add(UC_HOOK_CODE, hook_code, begin=STUB, end=STUB + 64)
    mu.hook_add(UC_HOOK_INTR, hook_svc)
    for fn in init:
        mu.reg_write(A.UC_ARM64_REG_SP, STACK + 0xF0000)
        mu.reg_write(A.UC_ARM64_REG_X30, STOP)
        mu.emu_start(fn, STOP)
    assert st["alloc"] == 0, f"DMM leak alloc={st['alloc']}"
    return st["out"].decode(), st["writes"]


def _verify_ct6_parse(lvl: int, design: str, out: str) -> None:
    ct6_dir = str(REPO / "windows/tools/camera_tests/CT6_memory_read_check")
    if ct6_dir not in sys.path:
        sys.path.insert(0, ct6_dir)
    import ct6_level1_run as R  # noqa: E402
    old_lvl, old_des = R.LEVEL, R.DESIGN
    try:
        R.LEVEL, R.DESIGN = lvl, design
        res = R.check_result(out.encode("utf-8"))
        assert res["complete"] is True, f"ct6 complete!=True for {design} L{lvl}"
        assert not res["level1617"]["problems"], res["level1617"]["problems"]
    finally:
        R.LEVEL, R.DESIGN = old_lvl, old_des


def emulate_all(cp: bytes, built: dict[str, Path], spans: list, commit_rows: list) -> list[str]:
    ram = bytearray(cp)
    lines = []

    o1, w1 = run_write_elf(built["cave_apply"], ram)
    assert "DONE: every site holds the target bytes (apply)" in o1
    _verify_ct6_parse(16, "ff4k60_58k50_a7cii_cave_v1", o1)
    for a, sb, cb, _ in spans:
        assert bytes(ram[a - BASE:a - BASE + len(cb)]) == cb
    lines.append(f"[1/7] cave apply: {len(spans)} spans ({sum(len(x[2]) for x in spans)} B), {len(w1)} cache-line DMA writes, DONE")

    o2, w2 = run_write_elf(built["commit_apply"], ram)
    assert "DONE: every site holds the target bytes (apply)" in o2
    _verify_ct6_parse(16, "ff4k60_58k50_a7cii_commit_v1", o2)
    for a, s, c, _ in commit_rows:
        assert bytes(ram[a - BASE:a - BASE + 4]) == c
    lines.append(f"[2/7] commit apply: {len(commit_rows)} words, {len(w2)} cache-line DMA writes, DONE")

    patched_ram = bytes(ram)

    for key in ("cave_apply", "commit_apply"):
        o, w = run_write_elf(built[key], ram)
        assert "NOTHING TO DO" in o and not w
        des = "ff4k60_58k50_a7cii_cave_v1" if "cave" in key else "ff4k60_58k50_a7cii_commit_v1"
        _verify_ct6_parse(16, des, o)
    lines.append("[3/7] idempotent re-apply: NOTHING TO DO, 0 writes")

    o3, w3 = run_write_elf(built["commit_putback"], ram)
    assert "DONE: every site holds the target bytes (put back)" in o3
    _verify_ct6_parse(17, "ff4k60_58k50_a7cii_commit_v1", o3)
    o4, w4 = run_write_elf(built["cave_putback"], ram)
    assert "DONE: every site holds the target bytes (put back)" in o4
    _verify_ct6_parse(17, "ff4k60_58k50_a7cii_cave_v1", o4)
    assert bytes(ram) == cp, "putback did not restore bit-exact cpapp-b.bin!"
    lines.append(f"[4/7] reverse putback: commit ({len(w3)} writes) + cave ({len(w4)} writes) -> bit-exact stock cpapp-b.bin")

    for key in ("commit_putback", "cave_putback"):
        o, w = run_write_elf(built[key], ram)
        assert "NOTHING TO DO" in o and not w
        des = "ff4k60_58k50_a7cii_cave_v1" if "cave" in key else "ff4k60_58k50_a7cii_commit_v1"
        _verify_ct6_parse(17, des, o)
    lines.append("[5/7] stock putback idempotence: NOTHING TO DO, 0 writes")

    refusals = 0
    for key, corrupt_addr in (
        ("cave_apply", spans[0][0] - 8),
        ("cave_apply", spans[0][0]),
        ("commit_apply", 0x8DFC24),  # simulate ddxbase already applied!
        ("commit_apply", commit_rows[0][0]),
        ("commit_putback", 0x8DFC18),
        ("cave_putback", spans[0][0] - 8),
    ):
        base_img = cp if "apply" in key else patched_ram
        bad = bytearray(base_img)
        bad[corrupt_addr - BASE] ^= 0xFF
        before = bytes(bad)
        o, w = run_write_elf(built[key], bad)
        assert not w and bytes(bad) == before and "nothing is written" in o
        refusals += 1
    lines.append(f"[6/7] guard & site refusals (incl. ddxbase 0x8dfc24 conflict): {refusals}/{refusals} refused with 0 writes")

    rollbacks = 0
    for key, base_img, fail_pts in (
        ("cave_apply", cp, (1, 10, 50)),
        ("commit_apply", cp, (1, 20)),
        ("commit_putback", patched_ram, (1, 20)),
        ("cave_putback", patched_ram, (1, 10, 50)),
    ):
        for k in fail_pts:
            bad = bytearray(base_img)
            o, _ = run_write_elf(built[key], bad, fail_readback_after=k)
            assert bytes(bad) == base_img, f"{key} rollback at write {k} failed!"
            assert "NOT DONE: a step failed; every site this run touched was put back" in o
            rollbacks += 1
    lines.append(f"[7/7] readback-failure rollbacks: {rollbacks}/{rollbacks} restored bit-exact")
    return lines


def write_design_jsons(raw_cp: bytes, spans: list, cave_guards: list, commit_rows: list,
                       symbols: dict, dest_dir: Path) -> None:
    cave_doc = {
        "design": "ff4k60_58k50_a7cii_cave_v1",
        "build": "a7cii_201",
        "title": "Uncropped FF 4K 60p/50p + 3.5K OG + 3.5K HD (0x5002) & 5.8K PAL 50p (0x0882) step 1 (CP dead UART shell caves)",
        "kind": "ram_spans",
        "status": "OFFLINE-EMULATED ONLY — not yet tested on physical hardware",
        "artifact": "cpapp-b.bin, RAM only (load base 0x108000)",
        "cpapp_sha256": CP_SHA256,
        "sites": [
            {"ram_address": f"{a:#x}", "old": sb.hex(), "new": cb.hex(), "note": note}
            for a, sb, cb, note in spans
        ],
        "guards": [
            {"ram_address": f"{g:#x}", "bytes": raw_cp[g - BASE:g - BASE + 16].hex(),
             "note": "16-byte stock guard bracketing dead UART shell cave"}
            for g in cave_guards[:16]
        ],
        "summary": {
            "spans": len(spans),
            "bytes": sum(len(x[2]) for x in spans),
            "bss_bound": f"{BSS_BOUND:#x}",
            "goes_with": ["ff4k60_58k50_a7cii_commit_v1"],
            "order": "Apply BEFORE ff4k60_58k50_a7cii_commit_v1; put back AFTER ff4k60_58k50_a7cii_commit_v1.",
        },
    }
    commit_guards = build_commit_guards(raw_cp, commit_rows)
    commit_doc = {
        "design": "ff4k60_58k50_a7cii_commit_v1",
        "build": "a7cii_201",
        "title": "Uncropped FF 4K 60p/50p + 3.5K OG + 3.5K HD (0x5002) & 5.8K PAL 50p (0x0882) step 2 (CP ROM hooks)",
        "kind": "ram_words",
        "status": "OFFLINE-EMULATED ONLY — not yet tested on physical hardware",
        "artifact": "cpapp-b.bin, RAM only (load base 0x108000)",
        "cpapp_sha256": CP_SHA256,
        "sites": [
            {"ram_address": f"{a:#x}", "old": s.hex(), "new": c.hex(), "note": note}
            for a, s, c, note in commit_rows
        ],
        "guards": [
            {"ram_address": f"{g:#x}", "bytes": b.hex(), "note": note}
            for g, b, note in commit_guards
        ],
        "summary": {
            "sites": len(commit_rows),
            "bytes": len(commit_rows) * 4,
            "nvram_writes": 0,
            "goes_with": ["ff4k60_58k50_a7cii_cave_v1", "extfmt_c2_v1", "og35k_mpr_av_c2_v1"],
            "order": "Apply AFTER ff4k60_58k50_a7cii_cave_v1; put back BEFORE ff4k60_58k50_a7cii_cave_v1.",
        },
    }
    (dest_dir / "ff4k60_58k50_a7cii_cave_v1.json").write_text(json.dumps(cave_doc, indent=1) + "\n", encoding="utf-8")
    (dest_dir / "ff4k60_58k50_a7cii_commit_v1.json").write_text(json.dumps(commit_doc, indent=1) + "\n", encoding="utf-8")
    sym_doc = {
        "cpapp_sha256": CP_SHA256,
        "bss_bound": hex(BSS_BOUND),
        "symbols": {k: hex(v) for k, v in sorted(symbols.items())},
        "span_bytes": sum(len(x[2]) for x in spans),
        "commit_words": len(commit_rows),
    }
    (HERE / "cp_symbols_a7cii.json").write_text(json.dumps(sym_doc, indent=1) + "\n", encoding="utf-8")


def main() -> None:
    args = [a for a in sys.argv[1:] if a != "--install"]
    install = "--install" in sys.argv[1:]
    if len(args) < 2:
        raise SystemExit("Usage: python build_cp_a7cii.py <cpapp-b.bin> <libsencore.so> [out_dir] [--install]")
    cp_path, sen_path = Path(args[0]), Path(args[1])
    out_dir = Path(args[2]) if len(args) > 2 else HERE / "built"
    out_dir.mkdir(parents=True, exist_ok=True)

    raw_cp = cp_path.read_bytes()
    assert hashlib.sha256(raw_cp).hexdigest() == CP_SHA256, "cpapp-b.bin sha256 mismatch!"

    with tempfile.TemporaryDirectory() as td_s:
        td = Path(td_s)
        symbols, spans, cave_guards, commit_rows = compile_cp_caves(raw_cp, td)
        write_headers(raw_cp, spans, cave_guards, commit_rows, td)
        built = compile_libs(sen_path, td, out_dir)

    elf_lines = emulate_all(raw_cp, built, spans, commit_rows)
    for line in elf_lines:
        print(line)
    for _, p in built.items():
        print(f"BUILT {p.name}: {p.stat().st_size} B sha256={hashlib.sha256(p.read_bytes()).hexdigest()}")

    if install:
        for p in built.values():
            shutil.copy2(p, HELPER_C2_DIR / p.name)
        write_design_jsons(raw_cp, spans, cave_guards, commit_rows, symbols, DESIGNS_DIR)
        print(f"Installed 4 .so files -> {HELPER_C2_DIR.name}/, 2 design JSONs -> {DESIGNS_DIR.name}/")


if __name__ == "__main__":
    main()
