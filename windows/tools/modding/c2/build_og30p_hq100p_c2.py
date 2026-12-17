#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>
# Copyright (C) 2026 Maximapple (contributor; see NOTICE)
"""Build A7C II 2.01 designs and readcheck.c headers for Wave 2.3:
  - og30p (NTSC 29.97p 7K-readout open gate: 3840x2560, 4992x3328, 5248x3456, 5376x3520)
  - hq100p (PAL 1080p 100p 12-bit HQ readout ae0c8pal_c2_v1 + 4:2:2 10-bit hd100pal422_c2_v2)

Offline build/verify only; nothing is sent to a camera.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
HELPER = CT6 / "helper"
HELPER_C2 = CT6 / "helper_c2"
DESIGNS = ROOT / "windows/tools/modding/designs"
ALT_MAP_PATH = HELPER_C2 / "a7c2_20250923_libmpr_map.json"

BASE = 0x108000
REC_BYTES = 0x170
AV_SHIFT = 0xDF50
DESC = 0x38393C + AV_SHIFT
UNIT = 0x38389C + AV_SHIFT
CLIP = 0x38F710
COMB = 0x2D32B8 - 0x57B0
PROFILE_TABLES = ((0x39BCCC + AV_SHIFT, 373), (0x3B32CC + AV_SHIFT, 316))
PROFILE_END = 0x3B32CC + AV_SHIFT + 316 * 0x100

EXPECTED_CPAPP_SHA = "f5a477588698ef965748903b8959a39ce4f59ffd4aee4d4234ef1670f56a1428"
EXPECTED_AV_SHA = "90343f5f2edc0393ad8809d907cfe648dfd3a82ce0ef39cf06167929d8955096"
EXPECTED_LM_SHA = "4fb6d886c1ac620399d09c9c2ffc074315968cf0ada764062913c4e0783fc7f9"

KEEP_WORDS = (0x328, 0x3B8, 0x948, 0x94C, 0x950)
RATE_300_BYTES = struct.pack("<6I", 2, 1171874, 9, 10374, 7, 166014)
RATE_NAMES = ("bit rate", "highest bit rate", "stream buffer")

OG30P_SIZES = (
    ("4992x3328", 4992, 3328, "og4992", "og4992n880_c2_v1", "og4992cp_c2_v1", "ogfile4992_30_c2_v1"),
    ("5248x3456", 5248, 3456, "og5248", "og5248n880_c2_v1", "og5248cp_c2_v1", "ogfile5248_30_c2_v1"),
    ("5376x3520", 5376, 3520, "og5376x3520", "og5376x3520n880_c2_v1", "og5376x3520cp_c2_v1", "ogfile5376x3520_30_c2_v1"),
)

# A7 IV PR37 hd100pal422_v2.json offsets shifted by +AV_SHIFT (0xdf50)
HD100_AV_SITES = [
    (0x383FEE + AV_SHIFT, "0001", "0102", "descriptor #11 chroma 4:2:0 -> 4:2:2"),
    (0x383FF2 + AV_SHIFT, "0105", "0004", "descriptor #11 bit depth 8-bit -> 10-bit"),
    (0x39C75E + AV_SHIFT, "0001", "0102", "profile key 26 chroma 4:2:0 -> 4:2:2"),
    (0x39C762 + AV_SHIFT, "0105", "0004", "profile key 26 bit depth 8-bit -> 10-bit"),
    (0x39C772 + AV_SHIFT, "64", "7a", "profile key 26 profile_idc 100 (High) -> 122 (High 4:2:2)"),
    (0x39C774 + AV_SHIFT, "0100", "0201", "profile key 26 chroma_format/bit_depth_minus8"),
]
HD100_AV_GUARDS = [
    (0x383F6C + AV_SHIFT, "040000000000000008000000"),
    (0x383F7C + AV_SHIFT, "1a0000000000000000000000"),
    (0x383F94 + AV_SHIFT, "33000000"),
    (0x383FE4 + AV_SHIFT, "00000100000080073804"),
    (0x385EDE + AV_SHIFT, "00010102010500010000000000000400"),
    (0x39C6CC + AV_SHIFT, "04000000800738040000000008000000"),
    (0x39C6E0 + AV_SHIFT, "1a000000000000000000000033000000"),
    (0x39C75A + AV_SHIFT, "80073804"),
    (0x39C768 + AV_SHIFT, "30006000"),
    (0x39C773 + AV_SHIFT, "33"),
    (0x39C784 + AV_SHIFT, "07000000ae2f00000500000074190300"),
    (0x39C79E + AV_SHIFT, "b00480a90300"),
    (0x39FE72 + AV_SHIFT, "643401000001905f010002000000a634"),
]
HD100_LM_GUARD_REF = (0x21F2D4, "07e08152")
HD100_LM_GUARD_ALT = (0x21EF64, "07e08152")

# A7C II 2.01 cpapp-b.bin mode 0xae0 -> 12-bit HQ PAL 100p (row 11 of 30; 0xae1 is row 25)
AE0_PATCHES = [
    ("S", 0x10FE90C, "07000000", "08000000", "S0 register-matrix column map, mode 0xae0: 7 -> 8"),
    ("S", 0xDE9DE2, "0b01", "0c01", "table +0x24 field 5 (row 11): 267 -> 268"),
    ("S", 0xDEAA0C, "9201", "0002", "table +0x1c field 2 (row 11): 402 -> 512"),
    ("S", 0xDEAA16, "c041", "1042", "table +0x1c field 7 (row 11): 16832 -> 16912"),
    ("S", 0xEE0D4A, "c409", "4006", "table +0x44 field 6 (row 11): 2500 -> 1600"),
    ("S", 0xDEA52C, "64010000e407000001652c0064010000e407000001652c00",
     "f4010000a005000000000000f4010000a005000000000000",
     "50 Hz timing row of 0xae0 <- 0xae1's (HMAX 500, VMAX 1440 = 100.00p)"),
]


def _hx(data: bytes) -> str:
    return ", ".join(f"0x{b:02x}" for b in data)


def _h16(data: bytes) -> str:
    return _hx(data.ljust(16, b"\0"))


def _dev_file(dev: Path, part: str, *rest: str) -> Path:
    for p in (dev / part / Path(*rest), dev / f"{part}_unpacked" / Path(*rest)):
        if p.is_file():
            return p
    raise FileNotFoundError(f"missing {part}/{'/'.join(rest)} under {dev}")


def _rate_figures(six: tuple[int, ...]) -> list[int]:
    s0, v0, s1, v1, s2, v2 = six
    return [v0 << (6 + s0), v1 << (6 + s1), v2 << (4 + s2)]


def _movz_w(rd: int, imm: int) -> str:
    return (0x52800000 | (imm << 5) | rd).to_bytes(4, "little").hex()


def _emulate_record(
    cp_bytes: bytes,
    mode_id: int,
    patches: list[tuple[int, bytes, bytes]],
    *,
    pal: bool,
    extra: list[dict] | None = None,
) -> tuple[bytes, bytes, list[int]]:
    """Run A7C II 2.01 cpapp-b.bin's Thumb-2 drive-param calculator in Unicorn."""
    from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_HOOK_CODE
    from unicorn import arm_const as A

    CONST = {
        "init": (0x98BD74, 0x98BEB8),
        "calc": 0x39C468,
        "stubs": (0xB4457A,),
        "pobj_off": 0x4EC,
        "cfg_off": 0x54C,
        "modes": 30,
        "fields": {
            0x0: 0xDEAC48, 0x8: 0xDE99D4, 0x10: 0x25DC04C, 0x14: 0xDE9A4C,
            0x18: 0xEE01D2, 0x1C: 0xDEA8D4, 0x20: 0xEE0ABE, 0x24: 0xDE9CA4,
            0x28: 0xDE9FEC, 0x2C: 0xDEA154, 0x30: 0xDEA424, 0x34: 0xEE01D6,
            0x38: 0xEE064A, 0x3C: 0xDEA6F4, 0x40: 0xDEAC1C, 0x44: 0xEE0C62,
        },
    }
    CTRL, STACK_TOP, SCRATCH, RET = 0x2300000, 0x2200000, 0x2320000, 0x2400000
    MAP_LO, MAP_HI = 0x100000, 0x2600000
    row_base_key = 0x30 if pal else 0x2C

    def run_once(patch_list):
        data = bytearray(cp_bytes)
        for addr, old_b, new_b in patch_list:
            assert data[addr - BASE:addr - BASE + len(old_b)] == old_b
            data[addr - BASE:addr - BASE + len(new_b)] = new_b
        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        uc.mem_map(MAP_LO, MAP_HI - MAP_LO)
        uc.mem_write(BASE, bytes(data))
        uc.reg_write(A.UC_ARM_REG_C1_C0_2, uc.reg_read(A.UC_ARM_REG_C1_C0_2) | (0xF << 20))
        uc.reg_write(A.UC_ARM_REG_FPEXC, 0x40000000)

        def on_code(u, address, _sz, _):
            if address in CONST["stubs"]:
                u.reg_write(A.UC_ARM_REG_R0, 0)
                u.reg_write(A.UC_ARM_REG_PC, u.reg_read(A.UC_ARM_REG_LR))
            elif address == RET:
                u.emu_stop()

        uc.hook_add(UC_HOOK_CODE, on_code)

        def call(start, end, regs, stack_args=()):
            sp = STACK_TOP - 0x400
            for i, v in enumerate(stack_args):
                uc.mem_write(sp + 4 * i, struct.pack("<I", v))
            uc.reg_write(A.UC_ARM_REG_SP, sp)
            uc.reg_write(A.UC_ARM_REG_LR, RET | 1)
            for r, v in regs.items():
                uc.reg_write(r, v)
            uc.emu_start(start | 1, end, count=2_000_000)

        call(*CONST["init"], {A.UC_ARM_REG_R4: CTRL, A.UC_ARM_REG_R5: 0})
        cfg, pobj = CTRL + CONST["cfg_off"], CTRL + 0x10000
        for off, v in CONST["fields"].items():
            uc.mem_write(pobj + off, struct.pack("<I", v))
        uc.mem_write(pobj + 4, struct.pack("<I", CONST["modes"]))
        uc.mem_write(pobj + 0xC, b"\x00")
        f = CONST["fields"]
        ids = struct.unpack_from(f"<{CONST['modes']}I", data, f[0x8] - BASE)
        idx = ids.index(mode_id)
        rec = f[0x10] + idx * REC_BYTES
        uc.mem_write(SCRATCH, bytes(uc.mem_read(f[row_base_key] + idx * 24, 24)))
        uc.mem_write(rec, bytes(REC_BYTES))
        call(CONST["calc"], RET,
             {A.UC_ARM_REG_R0: pobj, A.UC_ARM_REG_R1: cfg, A.UC_ARM_REG_R2: SCRATCH, A.UC_ARM_REG_R3: idx},
             stack_args=(rec, SCRATCH + 0x100))
        return bytearray(uc.mem_read(rec, REC_BYTES))

    r_stock = run_once(())
    r_new = run_once(patches)
    for x in (extra or ()):
        o = int(x["offset"], 16)
        r_stock[o] = int(x["old"], 16)
        r_new[o] = int(x["new"], 16)
    offs = [i for i in range(REC_BYTES) if r_stock[i] != r_new[i]]
    return bytes(r_stock), bytes(r_new), offs


def _emulate_ae0_pal_record(cp_bytes: bytes) -> tuple[bytes, bytes, list[int]]:
    """Compute the 50 Hz (PAL) stored drive record for mode 0xae0."""
    patches = [(addr, bytes.fromhex(old_h), bytes.fromhex(new_h)) for _, addr, old_h, new_h, _ in AE0_PATCHES]
    r_stock, r_new, offs = _emulate_record(cp_bytes, 0xAE0, patches, pal=True)
    assert len(offs) == 64 and offs[0] == 0x12, (len(offs), offs[:8])
    return r_stock, r_new, offs


def _write_sites_header(name: str, cp_bytes: bytes, cp_sha: str, sites: list[tuple[int, bytes, bytes]],
                        mode_id: str, r_stock: bytes, r_new: bytes, offs: list[int],
                        note: str) -> None:
    sites = sorted(sites, key=lambda x: x[0])
    assert all(a + len(o) <= b for (a, o, _), (b, _, _) in zip(sites, sites[1:])), f"overlap in {name}"
    out = [
        f"/* Generated by windows/tools/modding/c2/build_og30p_hq100p_c2.py ({name}, A7C II 2.01). Do not edit. */",
        f"/* {note} */",
        f"/* {len(sites)} sites, {sum(len(o) for _, o, _ in sites)} bytes. cpapp-b.bin {cp_sha[:16]}. */",
    ]
    rows = []
    for k, (addr, old_b, new_b) in enumerate(sites):
        assert len(old_b) == len(new_b) and old_b != new_b
        assert cp_bytes[addr - BASE:addr - BASE + len(old_b)] == old_b, f"{name} mismatch @ {addr:#x}"
        lo, hi = addr & ~63, (addr + len(old_b) + 63) & ~63
        assert hi - lo <= 4096 and 0xB11000 <= lo and hi <= BASE + len(cp_bytes)
        out.append(f"static const u8 site{k}_old[{len(old_b)}] = {{ {_hx(old_b)} }};")
        out.append(f"static const u8 site{k}_new[{len(new_b)}] = {{ {_hx(new_b)} }};")
        rows.append(f"    {{ 0x{addr:x}, {len(old_b)}, site{k}_old, site{k}_new, 0, 0 }},")
    rec_s = bytes(r_stock[k] for k in offs)
    rec_n = bytes(r_new[k] for k in offs)
    out += [
        f"static const unsigned short rec_offs[{len(offs)}] = {{ {', '.join(f'0x{k:x}' for k in offs)} }};",
        f"static const u8 rec_stock[{len(offs)}] = {{ {_hx(rec_s)} }};",
        f"static const u8 rec_new[{len(offs)}] = {{ {_hx(rec_n)} }};",
        f"#define REC_BYTES {len(offs)}",
        f'#define SITES_TEXT "{len(sites)}"',
        f'#define ALL_TEXT "{len(sites) + 1}"',
        f"#define MODE_ID {mode_id}U",
        f'#define MODE_TEXT "{mode_id}"',
        "struct cp_site { u64 address; u32 length; const u8 *stock; const u8 *changed; const unsigned short *offs; u32 noffs; };",
        "static const struct cp_site cp_sites[] = {",
        *rows,
        "};",
    ]
    (HELPER / f"expected_sites_{name}.h").write_bytes(("\n".join(out) + "\n").encode("utf8"))


def _write_words_header(name: str, design_dict: dict) -> None:
    sites = [(int(s["ram_address"], 16), bytes.fromhex(s["old"]), bytes.fromhex(s["new"])) for s in design_dict["sites"]]
    guards = [(int(g["ram_address"], 16), len(bytes.fromhex(g["bytes"])), bytes.fromhex(g["bytes"])) for g in design_dict["guards"]]
    out = [
        f"/* Generated by windows/tools/modding/c2/build_og30p_hq100p_c2.py ({name}, A7C II 2.01). Do not edit. */",
        f"/* Words of coprocessor RAM tables: {len(sites)} site(s), {len(guards)} guard(s). */",
        f'#define WORDS_DESIGN "{name}"',
        "struct ram_word { u32 address; u8 stock[4]; u8 changed[4]; };",
        "static const struct ram_word ram_words[] = {",
    ]
    for a, o, n in sites:
        assert len(o) == len(n) == 4 and (a & 3) == 0 and (a & 63) <= 60
        out.append(f"    {{ 0x{a:x}, {{ {_hx(o)} }}, {{ {_hx(n)} }} }},")
    out += [
        "};",
        "struct ram_guard { u32 address; u32 len; u8 bytes[16]; };",
        "static const struct ram_guard ram_guards[] = {",
    ]
    for a, ln, b in guards:
        assert 1 <= ln <= 16 and len(b) == ln
        out.append(f"    {{ 0x{a:x}, {ln}, {{ {_h16(b)} }} }},")
    out.append("};")
    (HELPER / f"expected_words_{name}.h").write_bytes(("\n".join(out) + "\n").encode("utf8"))


def _build_mp_header(name: str, av: bytes, lm: bytes, patches: list[dict], descriptors: list[dict],
                     extra_av_guards: list[tuple[int, bytes]] | None = None,
                     extra_lm_guards_ref: list[tuple[int, bytes]] | None = None,
                     extra_lm_guards_alt: list[tuple[int, bytes]] | None = None,
                     libmpr_code_guards: list[dict] | None = None,
                     include_std_av_guards: bool = True) -> None:
    alt_map = json.loads(ALT_MAP_PATH.read_text(encoding="utf8"))
    code_ok = {int(g["site"], 16): g["guards"] for g in (libmpr_code_guards or [])}
    tabs = {"av-cam.bin": [], "libmpr.so": []}
    for p in patches:
        off, old_b, new_b = int(p["file_off"], 16), bytes.fromhex(p["old"]), bytes.fromhex(p["new"])
        src = av if p["binary"] == "av-cam.bin" else lm
        assert len(old_b) == len(new_b) <= 16 and old_b != new_b and src[off:off + len(old_b)] == old_b, (name, p)
        tabs[p["binary"]].append((off, 1, old_b, new_b))

    g_av: list[tuple[int, bytes]] = []
    if include_std_av_guards:
        g_av += [
            (UNIT + 0x20, av[UNIT + 0x20:UNIT + 0x30]),
            (CLIP + 0x50, av[CLIP + 0x50:CLIP + 0x60]),
        ]
        assert struct.unpack("<4I", g_av[0][1]) == (0x486, 0x474, 0x477, 0x47A)
        assert struct.unpack("<4I", g_av[1][1]) == (1, 3840, 2160, 23)
        for x in descriptors:
            o = DESC + x["descriptor"] * 0x90 + 0x28
            assert struct.unpack_from("<I", av, o)[0] == x["profile_key"]
            g_av.append((o, av[o:o + 4]))
    if extra_av_guards:
        g_av.extend(extra_av_guards)

    g_lm: list[tuple[int, bytes]] = [(0, lm[:16])]
    l0 = alt_map["alt_load0_guard"]
    g_lm_alt: list[tuple[int, bytes]] = [(0, lm[:16]), (int(l0["file_off"], 16), bytes.fromhex(l0["bytes"]))]
    if extra_lm_guards_ref:
        g_lm.extend(extra_lm_guards_ref)
    if extra_lm_guards_alt:
        g_lm_alt.extend(extra_lm_guards_alt)

    sites_alt = []
    for off, _, old_b, new_b in tabs["libmpr.so"]:
        alt_site = alt_map["sites"][hex(off)]
        off_a = int(alt_site["new_off"], 16)
        assert alt_site["len"] == len(old_b)
        sites_alt.append((off_a, 1, old_b, new_b))
        if off in code_ok:
            for g in code_ok[off]:
                a, b = int(g["file_off"], 16), bytes.fromhex(g["bytes"])
                assert lm[a:a + len(b)] == b and len(b) <= 16
                g_lm.append((a, b))
                ag = alt_map["code_guards"][hex(a)]
                a_alt, b_alt = int(ag["new_off"], 16), bytes.fromhex(ag["bytes"])
                assert len(b_alt) == len(b)
                g_lm_alt.append((a_alt, b_alt))
        elif len(old_b) == 4:
            assert (off - 4 - COMB) % 0x18 == 0 and struct.unpack("<HH", old_b) == (3840, 2160)
            g_lm.append((off - 4, lm[off - 4:off]))
            g_lm_alt.append((off_a - 4, lm[off - 4:off]))
        else:
            assert (off - 6 - COMB) % 0x18 == 0 and struct.unpack_from("<H", lm, off - 2)[0] == 3840
            g_lm.append((off - 6, lm[off - 6:off]))
            g_lm_alt.append((off_a - 6, lm[off - 6:off]))

    g_lm = sorted(set(g_lm))
    g_lm_alt = sorted(set(g_lm_alt))
    g_av = sorted(set(g_av))
    for binary, guards in (("av-cam.bin", g_av), ("libmpr.so", g_lm)):
        sites = tabs[binary]
        assert not any(a < s + len(o) and s < a + len(b) for a, b in guards for s, _, o, _ in sites), f"{name} guard overlap in {binary}"
        tabs[binary] = sorted(sites + [(a, 0, b, b"") for a, b in guards])
        assert all(tabs[binary][k][0] + len(tabs[binary][k][2]) <= tabs[binary][k + 1][0] for k in range(len(tabs[binary]) - 1))
    assert not any(a < s + len(o) and s < a + len(b) for a, b in g_lm_alt for s, _, o, _ in sites_alt)
    tabs_alt = sorted(sites_alt + [(a, 0, b, b"") for a, b in g_lm_alt])
    assert all(tabs_alt[k][0] + len(tabs_alt[k][2]) <= tabs_alt[k + 1][0] for k in range(len(tabs_alt) - 1))

    first = tabs["av-cam.bin"][0][0] & ~0xFFF
    last = max(a + len(o) for a, _, o, _ in tabs["av-cam.bin"])
    span = ((last - first) + 0xFFF) & ~0xFFF
    assert (CLIP & ~0xFFF) <= first or first >= (DESC & ~0xFFF)
    assert first + span <= ((PROFILE_END + 0xFFF) & ~0xFFF)

    longest = max(len(tabs["av-cam.bin"]), len(tabs["libmpr.so"]), len(tabs_alt))
    out = [
        f"/* Generated by windows/tools/modding/c2/build_og30p_hq100p_c2.py ({name}, A7C II 2.01). Do not edit. */",
        f"/* av-cam.bin {hashlib.sha256(av).hexdigest()[:16]}..., libmpr.so {hashlib.sha256(lm).hexdigest()[:16]}... (2025101101) / {alt_map['alt_libmpr_sha256'][:16]}... (2025092301). */",
        f'#define MP_DESIGN "{name}"',
        "#define MP_LM_ALT 1                        /* also match earlier 2.01 build 32014_05.2025092301 libmpr.so (Issue #6) */",
        f"#define MP_AV_FIRST 0x{first:x}UL",
        f"#define MP_AV_BYTES 0x{span:x}UL",
    ]
    if longest > 96:
        out.append(f"#define MP_MAX {(longest + 31) & ~31}")
    out.append("struct mp_site { u32 off; u8 len; u8 kind; u8 stock[16]; u8 changed[16]; };")
    for label, var, rows in (
        ("av-cam.bin", "mp_av", tabs["av-cam.bin"]),
        ("libmpr.so (2025101101)", "mp_lm", tabs["libmpr.so"]),
        ("libmpr.so (2025092301)", "mp_lm_alt", tabs_alt),
    ):
        out.append(f"static const struct mp_site {var}[] = {{      /* {label}: file offsets */")
        out.extend(f"    {{ 0x{a:x}, {len(o)}, {kind}, {{ {_h16(o)} }}, {{ {_h16(n)} }} }}," for a, kind, o, n in rows)
        out.append("};")
    (HELPER / f"expected_mp_{name}.h").write_bytes(("\n".join(out) + "\n").encode("utf8"))


def _scan_29_97p_descriptors(av: bytes) -> tuple[list[dict], dict[int, int]]:
    prof_off = {}
    for base, cnt in PROFILE_TABLES:
        for i in range(cnt):
            po = base + i * 0x100
            prof_off[struct.unpack_from("<I", av, po + 0x20)[0]] = po
    found = []
    for k in range(595):
        o = DESC + k * 0x90
        f = struct.unpack_from("<7I", av, o)
        key = struct.unpack_from("<I", av, o + 0x28)[0]
        wh = struct.unpack_from("<HH", av, o + 0x7E)
        if wh == (3840, 2160) and f[1] == 0 and f[2] == 2 and f[0] in (4, 0xE):
            if (f[0] == 4 and (f[5], f[6]) in ((0, 0), (1, 1))) or (f[0] == 0xE and (f[5], f[6]) in ((0, 1), (1, 1))):
                found.append({
                    "descriptor": k,
                    "offset": o,
                    "codec": f[0],
                    "family": "s" if f[0] == 4 else "hs",
                    "format": "4:2:0 8-bit" if (f[5], f[6]) == (0, 0) else ("4:2:0 10-bit" if (f[5], f[6]) == (0, 1) else "4:2:2 10-bit"),
                    "rate": "29.97p",
                    "coding_rate_code": 2,
                    "input_rate": 0,
                    "quality_class": f[4],
                    "f0c": f[3],
                    "profile_key": key,
                    "pred_mode": av[o + 0x85],
                })
    assert len(found) == 14, f"expected 14 29.97p descriptors, got {len(found)}"
    return found, prof_off


def _build_og30p(cp: bytes, cp_sha: str, av: bytes, lm: bytes) -> None:
    ref_a7iv = Path("/tmp/w23_ref_a7iv")
    base_57_sensor = json.loads((DESIGNS / "og57n880_c2_v1.json").read_text(encoding="utf8"))
    base_57_cp = json.loads((DESIGNS / "og57cp_c2_v3.json").read_text(encoding="utf8"))
    base_2560_enc = json.loads((DESIGNS / "ogfile2560_hs_s_c2_v2.json").read_text(encoding="utf8"))
    base_57_enc = json.loads((DESIGNS / "ogfile57r300m1_c2_v4.json").read_text(encoding="utf8"))

    desc30, prof_off = _scan_29_97p_descriptors(av)

    # 1) ogfile2560_hs_s_30_c2_v1 (3840x2560 NTSC 29.97p + 23.98p/25p)
    patches_2560 = list(base_2560_enc["patches"])
    done_keys = {x["profile_key"] for x in base_2560_enc["descriptors"]}
    for x in desc30:
        o = x["offset"]
        patches_2560.append({
            "binary": "av-cam.bin", "kind": "A1-desc",
            "file_off": f"0x{o + 0x80:x}", "va": f"0xffffffc001{o + 0x80:06x}",
            "old": "7008", "new": "000a",
            "note": f"descriptor #{x['descriptor']} ({x['format']}, 29.97p, class {x['quality_class']}, key {x['profile_key']}): height -> 2560",
            "code": False,
        })
        key = x["profile_key"]
        if key not in done_keys:
            done_keys.add(key)
            po = prof_off[key]
            patches_2560.append({
                "binary": "av-cam.bin", "kind": "A2-profile",
                "file_off": f"0x{po + 6:x}", "va": f"0xffffffc001{po + 6:06x}",
                "old": "7008", "new": "000a",
                "note": f"profile key {key}: raster height +0x06 -> 2560", "code": False,
            })
            patches_2560.append({
                "binary": "av-cam.bin", "kind": "A2-profile",
                "file_off": f"0x{po + 0x38:x}", "va": f"0xffffffc001{po + 0x38:06x}",
                "old": "70080000", "new": "000a0000",
                "note": f"profile key {key}: raster height +0x38 -> 2560", "code": False,
            })
            if x["family"] == "hs":
                patches_2560.append({
                    "binary": "av-cam.bin", "kind": "A2-profile",
                    "file_off": f"0x{po + 0x8c:x}", "va": f"0xffffffc001{po + 0x8c:06x}",
                    "old": "7008", "new": "000a",
                    "note": f"profile key {key}: raster height +0x8c -> 2560", "code": False,
                })
    all_desc_2560 = list(base_2560_enc["descriptors"]) + [
        {k: x[k] for k in ("descriptor", "family", "format", "rate", "coding_rate_code", "input_rate", "quality_class", "f0c", "profile_key", "pred_mode")}
        for x in desc30
    ]
    d_2560_30 = {
        "design": "ogfile2560_hs_s_30_c2_v1",
        "based_on": "ogfile2560_hs_s_c2_v2",
        "build": "a7c2_201",
        "status": "OFFLINE-EMULATED ONLY - not yet tested on physical hardware",
        "note": "3840x2560 open gate for XAVC HS 4K and XAVC S 4K including NTSC 29.97p (rate code 2), MP4 headers 3840x2560",
        "artifact_sha256": dict(base_2560_enc["artifact_sha256"]),
        "descriptors": all_desc_2560,
        "libmpr_code_guards": base_2560_enc["libmpr_code_guards"],
        "patches": patches_2560,
    }
    (DESIGNS / "ogfile2560_hs_s_30_c2_v1.json").write_text(json.dumps(d_2560_30, indent=1) + "\n", encoding="utf8")
    _build_mp_header("ogfile2560_hs_s_30_c2_v1", av, lm, patches_2560, all_desc_2560,
                     libmpr_code_guards=base_2560_enc["libmpr_code_guards"])

    row880_addr = 0xDEA154 + 9 * 24  # 0xDEA22C (cache line span 0xDEA200..0xDEA280, 128 B <= 4096 B)
    row880_old = struct.pack("<6I", 500, 2400, 0x10201, 500, 2400, 0x10201)
    assert cp[row880_addr - BASE:row880_addr - BASE + 24] == row880_old
    assert ((row880_addr + 24 + 63) & ~63) - (row880_addr & ~63) == 128
    h488_frac = struct.unpack("<I", bytes((1, 41, 12, 0)))[0]
    assert h488_frac == 0x000C2901 and (488 * 41 + 12) * 2460 == 1_201_200 * 41
    row880_new = struct.pack("<6I", 488, 2460, h488_frac, 488, 2460, h488_frac)
    h488_rate_note = "col-5 stock HMAX=488 + 12/41, even VMAX=2460 (78 lines / 1.06 ms blanking, exact 30000/1001 fps)"
    h488_timing_patch = {
        "kind": "T",
        "addr": f"0x{row880_addr:x}",
        "old": row880_old.hex(),
        "new": row880_new.hex(),
        "note": f"60 Hz timing row of mode 0x880 ({h488_rate_note})",
        "where": "file",
    }

    # Dedicated 60 Hz (NTSC) 0x880 sensor design for 3840x2560 (ogsq880ntsc_c2_v1)
    base_sq_sensor = json.loads((DESIGNS / "ogsq880_c2_v1.json").read_text(encoding="utf8"))
    sq_patches = [dict(p) for p in base_sq_sensor["patches"] if p.get("kind") != "T"] + [dict(h488_timing_patch)]
    pts_sq = [
        (int(p["addr"], 16), bytes.fromhex(p["old"]), bytes.fromhex(p["new"]))
        for p in sq_patches
    ]
    assert len(pts_sq) == 14, len(pts_sq)
    r_stock_sq, r_new_sq, offs_sq = _emulate_record(
        cp, 0x880, pts_sq, pal=False, extra=base_sq_sensor.get("stored_record_extra")
    )
    assert len(offs_sq) == 54 and offs_sq[0] == 0x6, (len(offs_sq), offs_sq[:8])
    d_sq_sens = {
        "design": "ogsq880ntsc_c2_v1",
        "based_on": "ogsq880_c2_v1",
        "build": "a7c2_201",
        "artifact_sha256": cp_sha,
        "status": "OFFLINE-EMULATED ONLY - HMAX=488+12/41, VMAX=2460 exact 29.97p retiming, not yet tested on physical hardware",
        "mode_id": "0x880",
        "patches": sq_patches,
    }
    (DESIGNS / "ogsq880ntsc_c2_v1.json").write_text(json.dumps(d_sq_sens, indent=1) + "\n", encoding="utf8")
    _write_sites_header(
        "ogsq880ntsc_c2_v1", cp, cp_sha,
        pts_sq,
        "0x880", r_stock_sq, r_new_sq, offs_sq,
        "NTSC 29.97p 3840x2560 7K-readout mode 0x880 (60 Hz stored record, HMAX=488+12/41 VMAX=2460)",
    )

    # 2) For each 4992x3328, 5248x3456, 5376x3520:
    for size, W, H, iv_prefix, s_name, cp_name, enc_name in OG30P_SIZES:
        if ref_a7iv.exists():
            # 2a) Sensor design from PR36's R records + A7C II's KEEP words & S0..S10
            iv_sensor = json.loads(
                subprocess.check_output(["git", "-C", str(ref_a7iv), "show", f"pr36:windows/tools/modding/designs/{iv_prefix}n880ntsc_v1.json"]).decode()
            )
            iv_R = [p for p in iv_sensor["patches"] if p["kind"] == "R"]
            assert len(iv_R) == 2
            c2_patches = []
            for idx_p, p in enumerate(base_57_sensor["patches"]):
                if p["kind"] == "S":
                    c2_patches.append(dict(p))
                else:
                    r_idx = idx_p - 11
                    c2_old = bytearray.fromhex(p["old"])
                    iv_new = bytearray.fromhex(iv_R[r_idx]["new"])
                    iv_old = bytearray.fromhex(iv_R[r_idx]["old"])
                    for kw in KEEP_WORDS:
                        assert iv_old[kw:kw + 4] == iv_new[kw:kw + 4]
                        iv_new[kw:kw + 4] = c2_old[kw:kw + 4]
                    np = dict(p)
                    np["new"] = bytes(iv_new).hex()
                    np["note"] = p["note"].replace("5760x3840", size)
                    c2_patches.append(np)
            c2_patches.append(dict(h488_timing_patch))
            d_sens = {
                "design": s_name,
                "based_on": "og57n880_c2_v1",
                "ported_from": f"{iv_prefix}n880ntsc_v1",
                "build": "a7c2_201",
                "artifact_sha256": cp_sha,
                "status": "OFFLINE-EMULATED ONLY - HMAX=488+12/41, VMAX=2460 exact 29.97p retiming, not yet tested on physical hardware",
                "mode_id": "0x880",
                "patches": c2_patches,
            }
            (DESIGNS / f"{s_name}.json").write_text(json.dumps(d_sens, indent=1) + "\n", encoding="utf8")
        else:
            d_sens = json.loads((DESIGNS / f"{s_name}.json").read_text(encoding="utf8"))
            c2_patches = [p for p in d_sens["patches"] if p.get("kind") != "T"] + [dict(h488_timing_patch)]
            d_sens["status"] = "OFFLINE-EMULATED ONLY - HMAX=488+12/41, VMAX=2460 exact 29.97p retiming, not yet tested on physical hardware"
            d_sens["patches"] = c2_patches
            (DESIGNS / f"{s_name}.json").write_text(json.dumps(d_sens, indent=1) + "\n", encoding="utf8")
        c2_pts = [(int(p["addr"], 16), bytes.fromhex(p["old"]), bytes.fromhex(p["new"])) for p in c2_patches]
        assert len(c2_pts) == 14, (s_name, len(c2_pts))
        r_stock_w, r_new_w, offs_w = _emulate_record(
            cp, 0x880, c2_pts, pal=False, extra=base_57_sensor.get("stored_record_extra")
        )
        assert len(offs_w) == 54 and offs_w[0] == 0x6, (s_name, len(offs_w), offs_w[:8])
        _write_sites_header(
            s_name, cp, cp_sha,
            c2_pts,
            "0x880", r_stock_w, r_new_w, offs_w,
            f"Ported from PR36 {iv_prefix}n880ntsc_v1 ({size} NTSC 29.97p 0x880, HMAX=488+12/41 VMAX=2460)",
        )

        # 2b) Scaler / RAM words design (same 30.8 MB unit, size word updated)
        wh_hex = struct.pack("<HH", W, H).hex()
        cp_sites = []
        for s in base_57_cp["sites"]:
            ns = dict(s)
            if ns["ram_address"] == "0x1a531c8":
                ns["new"] = wh_hex
                ns["note"] = f"size class 3, second entry: output width and height -> {size}"
            cp_sites.append(ns)
        d_cp = {
            "kind": "ram_words",
            "design": cp_name,
            "based_on": "og57cp_c2_v3",
            "build": "a7c2_201",
            "status": "OFFLINE-EMULATED ONLY - not yet tested on physical hardware",
            "summary": {"sites": len(cp_sites), "bytes": len(cp_sites) * 4, "output_size": [W, H]},
            "sites": cp_sites,
            "guards": base_57_cp["guards"],
        }
        (DESIGNS / f"{cp_name}.json").write_text(json.dumps(d_cp, indent=1) + "\n", encoding="utf8")
        _write_words_header(cp_name, d_cp)

        # 2c) Encoder design (base 310 sites scaled to W x H + 14 29.97p descriptors/profiles)
        w15 = W * 3 // 2
        rows_first_hs = H // 2
        rows_first_s = H // 2
        assert W % 64 == 0 and H % 64 == 0 and rows_first_hs % 32 == 0
        wh_b = struct.pack("<HH", W, H)
        wh_i = struct.pack("<II", W, H)
        enc_patches = []
        for p in base_57_enc["patches"]:
            np = dict(p)
            kind = np["kind"]
            if kind == "L1-comb":
                np["new"] = wh_b.hex()
            elif kind == "A1-desc" and len(bytes.fromhex(np["new"])) == 10:
                b = bytearray.fromhex(np["new"])
                b[6:10] = wh_b
                np["new"] = bytes(b).hex()
            elif kind == "A2-profile":
                old_len = len(bytes.fromhex(np["old"]))
                if old_len == 4:
                    np["new"] = wh_b.hex()
                elif old_len == 8:
                    np["new"] = wh_i.hex()
                elif old_len == 12:
                    b = bytearray.fromhex(np["new"])
                    struct.pack_into("<H", b, 0, w15)
                    struct.pack_into("<H", b, 10, rows_first_hs)
                    np["new"] = bytes(b).hex()
            elif kind == "A3-clip":
                b = bytearray.fromhex(np["new"])
                struct.pack_into("<II", b, 0, W, H)
                np["new"] = bytes(b).hex()
            elif kind == "L4-mp4size":
                off_lm = int(np["file_off"], 16)
                old_ins = bytes.fromhex(np["old"])
                # Track config mov w6, #H / mov w7, #W, and 7680 compares (mov w1/w0, #W); profile id 3840 constants stay 3840!
                if off_lm in (0x21F284, 0x21F2D0):
                    np["new"] = _movz_w(6, H)
                elif off_lm in (0x21F288, 0x21F2D4):
                    np["new"] = _movz_w(7, W)
                elif off_lm == 0x220868:
                    np["new"] = _movz_w(1, W)
                elif off_lm == 0x22247C:
                    np["new"] = _movz_w(0, W)
            enc_patches.append(np)

        done_keys = {x["profile_key"] for x in base_57_enc["descriptors"]}
        for x in desc30:
            o = x["offset"]
            fam = x["family"]
            rate_off = 0xAC if fam == "hs" else 0xB0
            level_off = 0x9E if fam == "hs" else 0xA7
            mparam_off = 0x97 if fam == "hs" else 0x9B
            raster3 = 0x8A if fam == "hs" else 0x8E
            level6, level61 = (180, 183) if fam == "hs" else (60, 61)
            rows_first = rows_first_hs if fam == "hs" else rows_first_s

            enc_patches.append({
                "binary": "av-cam.bin", "kind": "A1-desc",
                "file_off": f"0x{o + 0x38:x}", "va": f"0xffffffc001{o + 0x38:06x}",
                "old": "0000000001000000", "new": "0200000006000000",
                "note": f"descriptor #{x['descriptor']} 29.97p: +0x38/+0x3c -> 2, 6", "code": False,
            })
            old_78 = av[o + 0x78:o + 0x82]
            new_78 = b"\x02" + old_78[1:6] + wh_b
            enc_patches.append({
                "binary": "av-cam.bin", "kind": "A1-desc",
                "file_off": f"0x{o + 0x78:x}", "va": f"0xffffffc001{o + 0x78:06x}",
                "old": old_78.hex(), "new": new_78.hex(),
                "note": f"descriptor #{x['descriptor']} 29.97p: UseCore -> 2, raster -> {size}", "code": False,
            })
            enc_patches.append({
                "binary": "av-cam.bin", "kind": "A4-pred",
                "file_off": f"0x{o + 0x85:x}", "va": f"0xffffffc001{o + 0x85:06x}",
                "old": f"{av[o + 0x85]:02x}", "new": "01",
                "note": f"descriptor #{x['descriptor']} 29.97p: PredMode 3 -> 1", "code": False,
            })
            key = x["profile_key"]
            if key not in done_keys:
                done_keys.add(key)
                po = prof_off[key]
                enc_patches.append({
                    "binary": "av-cam.bin", "kind": "A2-profile",
                    "file_off": f"0x{po + 4:x}", "va": f"0xffffffc001{po + 4:06x}",
                    "old": "000f7008", "new": wh_b.hex(),
                    "note": f"profile key {key}: +0x04 -> {size}", "code": False,
                })
                enc_patches.append({
                    "binary": "av-cam.bin", "kind": "A2-profile",
                    "file_off": f"0x{po + 0x34:x}", "va": f"0xffffffc001{po + 0x34:06x}",
                    "old": "000f000070080000", "new": wh_i.hex(),
                    "note": f"profile key {key}: +0x34 -> {size}", "code": False,
                })
                enc_patches.append({
                    "binary": "av-cam.bin", "kind": "A2-profile",
                    "file_off": f"0x{po + raster3:x}", "va": f"0xffffffc001{po + raster3:06x}",
                    "old": "000f7008", "new": wh_b.hex(),
                    "note": f"profile key {key}: +{raster3:#x} -> {size}", "code": False,
                })
                old_4c = av[po + 0x4C:po + 0x58]
                new_4c = struct.pack("<H", w15) + old_4c[2:10] + struct.pack("<H", rows_first)
                enc_patches.append({
                    "binary": "av-cam.bin", "kind": "A2-profile",
                    "file_off": f"0x{po + 0x4C:x}", "va": f"0xffffffc001{po + 0x4C:06x}",
                    "old": old_4c.hex(), "new": new_4c.hex(),
                    "note": f"profile key {key}: +0x4c -> {w15}, +0x56 -> {rows_first}", "code": False,
                })
                cur_rate = struct.unpack_from("<6I", av, po + rate_off)
                is_100m = _rate_figures(cur_rate)[0] >= 96_000_000
                if is_100m:
                    for j in range(3):
                        enc_patches.append({
                            "binary": "av-cam.bin", "kind": "A2-rate",
                            "file_off": f"0x{po + rate_off + 8 * j:x}",
                            "va": f"0xffffffc001{po + rate_off + 8 * j:06x}",
                            "old": av[po + rate_off + 8 * j:po + rate_off + 8 * j + 8].hex(),
                            "new": RATE_300_BYTES[8 * j:8 * j + 8].hex(),
                            "note": f"profile key {key}: {RATE_NAMES[j]} -> 300M figures", "code": False,
                        })
                new_lvl = level61 if is_100m else level6
                enc_patches.append({
                    "binary": "av-cam.bin", "kind": "A2-level",
                    "file_off": f"0x{po + level_off:x}", "va": f"0xffffffc001{po + level_off:06x}",
                    "old": f"{av[po + level_off]:02x}", "new": f"{new_lvl:02x}",
                    "note": f"profile key {key}: level -> {new_lvl}", "code": False,
                })
                enc_patches.append({
                    "binary": "av-cam.bin", "kind": "A4-mparam",
                    "file_off": f"0x{po + mparam_off:x}", "va": f"0xffffffc001{po + mparam_off:06x}",
                    "old": f"{av[po + mparam_off]:02x}", "new": "01",
                    "note": f"profile key {key}: MParam -> 1", "code": False,
                })

        all_desc = list(base_57_enc["descriptors"]) + [
            {k: x[k] for k in ("descriptor", "family", "format", "rate", "coding_rate_code", "input_rate", "quality_class", "f0c", "profile_key", "pred_mode")}
            for x in desc30
        ]
        d_enc = {
            "design": enc_name,
            "based_on": "ogfile57r300m1_c2_v4",
            "build": "a7c2_201",
            "status": "OFFLINE-EMULATED ONLY - not yet tested on physical hardware",
            "note": f"{size} open gate (300 Mbps, M=1, edit list 0, MP4 headers {size}, including NTSC 29.97p)",
            "artifact_sha256": dict(base_57_enc["artifact_sha256"]),
            "descriptors": all_desc,
            "libmpr_code_guards": base_57_enc["libmpr_code_guards"],
            "patches": enc_patches,
        }
        (DESIGNS / f"{enc_name}.json").write_text(json.dumps(d_enc, indent=1) + "\n", encoding="utf8")
        _build_mp_header(enc_name, av, lm, enc_patches, all_desc,
                         libmpr_code_guards=base_57_enc["libmpr_code_guards"])


def _build_hq100p(cp: bytes, cp_sha: str, av: bytes, lm: bytes) -> None:
    # 1) ae0c8pal_c2_v1
    r_stock, r_new, offs = _emulate_ae0_pal_record(cp)
    ae_patches = [
        {"kind": kind, "addr": f"0x{addr:x}", "old": old_h, "new": new_h, "note": note, "where": "file"}
        for kind, addr, old_h, new_h, note in AE0_PATCHES
    ]
    d_ae = {
        "design": "ae0c8pal_c2_v1",
        "ported_from": "ae0c8pal_v1",
        "build": "a7c2_201",
        "artifact_sha256": cp_sha,
        "status": "OFFLINE-EMULATED ONLY - not yet tested on physical hardware",
        "note": "PAL 1080p 100p (mode 0xae0) 12-bit HQ readout on column 8 of 0xb20, PAL timing row of 0xae1 (HMAX 500, VMAX 1440).",
        "mode_id": "0xae0",
        "stored_record": {
            "bytes": REC_BYTES,
            "offsets_that_differ": [hex(o) for o in offs],
        },
        "patches": ae_patches,
    }
    (DESIGNS / "ae0c8pal_c2_v1.json").write_text(json.dumps(d_ae, indent=1) + "\n", encoding="utf8")
    _write_sites_header(
        "ae0c8pal_c2_v1", cp, cp_sha,
        [(addr, bytes.fromhex(old_h), bytes.fromhex(new_h)) for _, addr, old_h, new_h, _ in AE0_PATCHES],
        "0xae0", r_stock, r_new, offs,
        "PAL 1080p 100p (mode 0xae0) 12-bit HQ readout, HMAX 500 VMAX 1440",
    )

    # 2) hd100pal422_c2_v2
    hd_patches = [
        {
            "binary": "av-cam.bin",
            "kind": "A1-desc" if off < 0x39B000 else "A2-profile",
            "file_off": f"0x{off:x}",
            "va": f"0xffffffc001{off:06x}",
            "old": old_h,
            "new": new_h,
            "note": note,
            "code": False,
        }
        for off, old_h, new_h, note in HD100_AV_SITES
    ]
    d_hd = {
        "design": "hd100pal422_c2_v2",
        "ported_from": "hd100pal422_v2",
        "build": "a7c2_201",
        "status": "OFFLINE-EMULATED ONLY - not yet tested on physical hardware",
        "note": "PAL XAVC S HD 100p 100M (AVC descriptor #11) upgraded to High 4:2:2 10-bit (14 guards across av-cam.bin + dual-build libmpr.so).",
        "artifact_sha256": {
            "av-cam.bin": hashlib.sha256(av).hexdigest(),
            "libmpr.so": hashlib.sha256(lm).hexdigest(),
        },
        "patches": hd_patches,
        "guards_av_cam": [{"off": f"0x{off:x}", "old": h} for off, h in HD100_AV_GUARDS],
        "guards_libmpr": [{"off": f"0x{HD100_LM_GUARD_REF[0]:x}", "old": HD100_LM_GUARD_REF[1]}],
        "guards_libmpr_alt": [{"off": f"0x{HD100_LM_GUARD_ALT[0]:x}", "old": HD100_LM_GUARD_ALT[1]}],
    }
    (DESIGNS / "hd100pal422_c2_v2.json").write_text(json.dumps(d_hd, indent=1) + "\n", encoding="utf8")
    _build_mp_header(
        "hd100pal422_c2_v2", av, lm, hd_patches, [],
        extra_av_guards=[(off, bytes.fromhex(h)) for off, h in HD100_AV_GUARDS],
        extra_lm_guards_ref=[(HD100_LM_GUARD_REF[0], bytes.fromhex(HD100_LM_GUARD_REF[1]))],
        extra_lm_guards_alt=[(HD100_LM_GUARD_ALT[0], bytes.fromhex(HD100_LM_GUARD_ALT[1]))],
        include_std_av_guards=False,
    )


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--fw-dev", type=Path, default=Path(os.environ.get("A7CII_FW_DEV") or (ROOT / "work/extracted/a7c2_201/0700_part_image/dev")))
    args = ap.parse_args()
    cp = _dev_file(args.fw_dev, "nflasha8", "cpapp-b.bin").read_bytes()
    av = _dev_file(args.fw_dev, "nflasha3", "av-cam.bin").read_bytes()
    lm = _dev_file(args.fw_dev, "nflasha15", "lib", "libmpr.so").read_bytes()
    cp_sha = hashlib.sha256(cp).hexdigest()
    assert cp_sha == EXPECTED_CPAPP_SHA, cp_sha
    assert hashlib.sha256(av).hexdigest() == EXPECTED_AV_SHA
    assert hashlib.sha256(lm).hexdigest() == EXPECTED_LM_SHA

    _build_og30p(cp, cp_sha, av, lm)
    _build_hq100p(cp, cp_sha, av, lm)
    print("Generated all 13 A7C II 2.01 designs and expected_*.h headers.")


if __name__ == "__main__":
    main()
