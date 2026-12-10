#!/usr/bin/env python3
"""Build nrmenu_c2_v1 design JSON and expected_pb_nrmenu_c2_v1.h for A7C II 2.01."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[4]
HERE = Path(__file__).resolve().parent
SRC_C = HERE / "nr_menu_c2.c"
DESIGNS_DIR = ROOT / "windows/tools/modding/designs"
DESIGN_OUT = DESIGNS_DIR / "nrmenu_c2_v1.json"
HEADER_OUT = ROOT / "windows/tools/camera_tests/CT6_memory_read_check/helper/expected_pb_nrmenu_c2_v1.h"

RW_DELTA = 0x10000
APPFW_SHA256 = "2ea02f7ecbc5bb917316fe8ef4ce5ffd87eb66efaae78ba2ce11420552df539b"
PB_BUILD = "a7c2201nrmenuc2v1async00000000001"
FORBIDDEN_U32 = (0x01BA4478, 0x01C133F8, 0x01C273AC, 0x01BA42B8)
FORBIDDEN_STRINGS = (b"/setting/mode", b"Backup.bin", b"Backup_write", b"ld.so.preload", b"/dev/pcidma")

# ---------------------------------------------------------------------------
# A7C II 2.01 verified seg0 (VA == file offset) & seg1 (VA == file offset + 0x10000)
# ---------------------------------------------------------------------------
S0_GUARDS = [
    (0x2472370, "1fdc1f71e0879f1ac0035fd6", "2560p fn1 guard before 0x247237c"),
    (0x247238c, "e10982521f00016be0879f1a", "2560p fn1 guard after 0x2472388"),
    (0x2D4746C, "2000805209010054",         "2560p fn2 guard before 0x2d47474"),
    (0x2D47478, "00e08152",                 "2560p fn2 guard at 0x2d47478"),
    (0x2D47480, "e0079f1a00080011c0035fd6", "2560p fn2 guard after 0x2d4747c"),
    (0x3E3FA2C, "0300000074600002",         "Shooting tab 0 grp 3 gid=3 guard"),
]

S0_PATCHES = [
    (0x247237C, "1fc02171", "00c02151", "2560p fn1: cmp w0,#0x870 -> sub w0,w0,#0x870"),
    (0x2472380, "e0179f1a", "1f400671", "2560p fn1: cset -> cmp w0,#0x190 (<=2560)"),
    (0x2472384, "c0035fd6", "fcffff17", "2560p fn1: ret -> b 0x2472374"),
    (0x2472388, "00c42151", "00042851", "2560p fn1: sub w0,w0,#0x871 -> sub w0,w0,#0xa01"),
    (0x2D47474, "5fc02171", "5f002871", "2560p fn2: cmp w2,#0x870 -> cmp w2,#0xa00"),
    (0x2D4747C, "2000407a", "2090407a", "2560p fn2: ccmp eq -> ccmp ls"),
    (0x3E3FF88, "00000000", "23040000", "Custom Key Shooting grp 3 slot 5 = leaf 0x423 (1059)"),
    (0x3E4000A, "0000000000000000000000000000", "0101000000010101000000010000", "Custom Key slot 5 col-9 key types"),
    (0x3E3FA34, "05000000", "06000000", "Custom Key Shooting grp 3 count 5 -> 6 (last)"),
]

DS_GUARDS = [
    (0x5A3C578, "db631c02", "leaf 1059 +0x00 title id guard"),
    (0x5A3C5DC, "ea070000", "leaf 1059 +0x64 setting 0x7ea guard"),
    (0x59F1B20, "00000000ea070000", "row 3168 +0x60 val=0, setting=0x7ea"),
    (0x59F1BD8, "01000000ea070000", "row 3169 +0x60 val=1, setting=0x7ea"),
    (0x59F1C90, "02000000ea070000", "row 3170 +0x60 val=2, setting=0x7ea"),
    (0x59F1D48, "03000000ea070000", "row 3171 +0x60 val=3, setting=0x7ea"),
    (0x59F1E00, "04000000ea070000", "row 3172 +0x60 val=4, setting=0x7ea"),
]

DS_PATCHES = [
    (0x59F1AF2, "0000", "0100", "row 3168 +0x32 col-9 flag 0 -> 1"),
    (0x59F1BAA, "0000", "0100", "row 3169 +0x32 col-9 flag 0 -> 1"),
    (0x59F1C62, "0000", "0100", "row 3170 +0x32 col-9 flag 0 -> 1"),
    (0x59F1D1A, "0000", "0100", "row 3171 +0x32 col-9 flag 0 -> 1"),
    (0x59F1DD2, "0000", "0100", "row 3172 +0x32 col-9 flag 0 -> 1"),
    (0x5A3C590, "0100002001000020", "7a0016027b001602", "leaf 1059 press/release events -> 0x216007a/0x216007b"),
    (0x5A3C59C, "b7040000", "d4000000", "leaf 1059 key selector screen 0x4b7 -> 0xd4"),
    (0x5A3C5B6, "0000", "0100", "leaf 1059 +0x3e col-9 flag 0 -> 1"),
    (0x5A3C5CC, "07000000", "05000000", "leaf 1059 row count 7 -> 5 (last)"),
]

DS_LABELS = [
    (0x59F1AC8, "d0631c02", "row 3168 +0x8 (text) -> Stock NR"),
    (0x59F1B80, "d2631c02", "row 3169 +0x8 (text) -> NR Off"),
    (0x59F1C38, "d4631c02", "row 3170 +0x8 (text) -> NR+LIM Off"),
    (0x59F1CF0, "d6631c02", "row 3171 +0x8 (text) -> 3DNR Off"),
    (0x59F1DA8, "d8631c02", "row 3172 +0x8 (text) -> Spatial Off"),
]

PTR_SPECS = [
    (0x5A3C5F0, 0x1BA4478, "nr_get",    "leaf 1059 +0x78 getter"),
    (0x5A3C5F8, 0x1C133F8, "nr_set",    "leaf 1059 +0x80 setter"),
    (0x5A3C600, 0x1C273AC, "nr_commit", "leaf 1059 +0x88 commit"),
    (0x5A3C620, 0x1BA42B8, "nr_avail",  "leaf 1059 +0xa8 availability"),
    (0x59F1B58, 0x1BA4440, "nr_avail",  "row 3168 +0x98 inhibit"),
    (0x59F1C10, 0x1BA4408, "nr_avail",  "row 3169 +0x98 inhibit"),
    (0x59F1CC8, 0x1BA43D0, "nr_avail",  "row 3170 +0x98 inhibit"),
    (0x59F1D80, 0x1BA4398, "nr_avail",  "row 3171 +0x98 inhibit"),
    (0x59F1E38, 0x1BA4360, "nr_avail",  "row 3172 +0x98 inhibit"),
]

TREES = [
    (0x7603030, 0x216007a, 1070, 1046, "event->group: press 0x216007a -> Video NR group 1046"),
    (0x7603030, 0x216007b, 1070, 1046, "event->group: release 0x216007b -> Video NR group 1046"),
    (0x7602F40, 0x423,     0x38, 0x3,  "ckey_grp: leaf 0x423 (1059) -> Shooting grp 0x3"),
]


def _zig_cmd() -> list[str]:
    win_py = ROOT / "windows/work/venv_zig/Scripts/python.exe"
    if win_py.is_file():
        return [str(win_py), "-m", "ziglang"]
    return [sys.executable, "-m", "ziglang"]


def compile_block() -> tuple[bytes, dict[str, int]]:
    zig = _zig_cmd()
    with tempfile.TemporaryDirectory() as td:
        td_p = Path(td)
        lds = td_p / "pb.lds"
        lds.write_text(
            "SECTIONS {\n"
            "  . = 0;\n"
            "  .text : { *(.text.0hdr) *(.text*) *(.rodata*) }\n"
            "  /DISCARD/ : { *(.comment) *(.note*) *(.ARM*) *(.eh_frame*) }\n"
            "}\n",
            encoding="utf8",
        )
        obj1 = td_p / "nr_menu_1.o"
        elf1 = td_p / "nr_menu_1.elf"
        obj2 = td_p / "nr_menu_2.o"
        elf2 = td_p / "nr_menu_2.elf"
        bin2 = td_p / "nr_menu.bin"

        base_flags = [
            *zig, "cc", "-target", "aarch64-linux-gnu", "-std=gnu11", "-O2",
            "-Wall", "-Wextra", "-Werror", "-ffreestanding", "-nostdlib",
            "-fno-stack-protector", "-fno-asynchronous-unwind-tables",
            "-fpie", "-c", str(SRC_C),
        ]
        link_flags = [*zig, "ld.lld", "-nostdlib", "-T", str(lds), "--omagic"]

        subprocess.run(
            [*base_flags, "-DNR_E_AVAIL=0", "-DNR_E_GET=0", "-DNR_E_SET=0", "-DNR_E_COMMIT=0", "-DNR_E_COND=0", "-o", str(obj1)],
            check=True,
        )
        subprocess.run([*link_flags, str(obj1), "-o", str(elf1)], check=True)
        sym1 = _parse_elf_symbols(elf1)

        subprocess.run(
            [
                *base_flags,
                f"-DNR_E_AVAIL={sym1['nr_avail']}",
                f"-DNR_E_GET={sym1['nr_get']}",
                f"-DNR_E_SET={sym1['nr_set']}",
                f"-DNR_E_COMMIT={sym1['nr_commit']}",
                f"-DNR_E_COND={sym1['nr_cond']}",
                "-o", str(obj2),
            ],
            check=True,
        )
        subprocess.run([*link_flags, str(obj2), "-o", str(elf2)], check=True)
        sym2 = _parse_elf_symbols(elf2)
        if sym1 != sym2:
            raise SystemExit(f"Symbol shift between pass 1 and pass 2: {sym1} != {sym2}")

        from elftools.elf.elffile import ELFFile
        with elf2.open("rb") as f:
            ef = ELFFile(f)
            text_sec = ef.get_section_by_name(".text")
            blob = text_sec.data()
            for sec in ef.iter_sections():
                if sec.header["sh_type"] in ("SHT_RELA", "SHT_REL") and sec.num_relocations() > 0:
                    raise SystemExit(f"Non-empty relocation section {sec.name} in PIC PB block")
            for sec in ef.iter_sections():
                if sec.name in (".data", ".bss") and sec.header["sh_size"] > 0:
                    raise SystemExit(f"Mutable static section {sec.name} size={sec.header['sh_size']} != 0")
        bin2.write_bytes(blob)

        magic, ver, base_v, data_v, e_av, e_gt, e_st, e_cm, rows, nrows, e_cond = struct.unpack_from("<IIQQIIIIIII", blob, 0)
        assert magic == 0x554E524E and ver == 1 and base_v == 0 and data_v == 0
        assert (e_av, e_gt, e_st, e_cm, rows, nrows, e_cond) == (
            sym2["nr_avail"], sym2["nr_get"], sym2["nr_set"], sym2["nr_commit"], 0, 5, sym2["nr_cond"]
        )
        for uval in FORBIDDEN_U32:
            if struct.pack("<I", uval) in blob:
                raise SystemExit(f"Forbidden stock address 0x{uval:08x} found in compiled PB block")
        for pat in FORBIDDEN_STRINGS:
            if pat in blob:
                raise SystemExit(f"Forbidden string {pat!r} found in compiled PB block")
        return blob, sym2


def _parse_elf_symbols(elf_path: Path) -> dict[str, int]:
    from elftools.elf.elffile import ELFFile
    want = {"nr_avail", "nr_get", "nr_set", "nr_commit", "nr_cond"}
    out = {}
    with elf_path.open("rb") as f:
        ef = ELFFile(f)
        symtab = ef.get_section_by_name(".symtab")
        for sym in symtab.iter_symbols():
            if sym.name in want:
                out[sym.name] = sym["st_value"]
    if set(out) != want:
        raise SystemExit(f"Missing symbols: {want - set(out)}")
    return out


def verify_disjoint_from_other_appfw_designs() -> None:
    my_ranges: list[tuple[int, int]] = []
    for va, old, _, _ in S0_PATCHES:
        my_ranges.append((va, va + len(bytes.fromhex(old))))
    for va, old, _, _ in DS_PATCHES:
        my_ranges.append((va, va + len(bytes.fromhex(old))))
    for va, old, _ in DS_LABELS:
        my_ranges.append((va, va + len(bytes.fromhex(old))))
    for va, _, _, _ in PTR_SPECS:
        my_ranges.append((va, va + 8))

    for p in sorted(DESIGNS_DIR.glob("*.json")):
        if p == DESIGN_OUT:
            continue
        d = json.loads(p.read_text(encoding="utf8"))
        other_ranges: list[tuple[int, int, str]] = []
        for s in d.get("patches", []) or []:
            if "va" in s:
                ova = int(s["va"], 16)
                other_ranges.append((ova, ova + max(len(bytes.fromhex(s.get("old", ""))) if s.get("old") else 4, 4), p.name))
        for s in d.get("sites", []) or []:
            if "va" in s:
                ova = int(s["va"], 16)
                other_ranges.append((ova, ova + 4, p.name))
        for s in d.get("s0_patches", []) + d.get("ds_patches", []) + d.get("label_slots", []):
            ova = int(s["va"], 16)
            other_ranges.append((ova, ova + max(len(bytes.fromhex(s.get("old", ""))) if s.get("old") else 4, 4), p.name))
        for ptr in d.get("pointers", []) or []:
            ova = int(ptr["va"], 16)
            other_ranges.append((ova, ova + 8, p.name))
        for va0, va1 in my_ranges:
            for ova0, ova1, name in other_ranges:
                if max(va0, ova0) < min(va1, ova1):
                    raise SystemExit(f"Range overlap between nrmenu 0x{va0:x}..0x{va1:x} and {name} 0x{ova0:x}..0x{ova1:x}")


def verify_against_appfw(appfw_path: Path | None) -> None:
    if appfw_path is None:
        return
    data = appfw_path.read_bytes()
    sha = hashlib.sha256(data).hexdigest()
    if sha != APPFW_SHA256:
        raise SystemExit(f"appFw.so SHA-256 mismatch: {sha} != {APPFW_SHA256}")

    from elftools.elf.elffile import ELFFile
    rels: dict[int, int] = {}
    with appfw_path.open("rb") as f:
        ef = ELFFile(f)
        for sec in ef.iter_sections():
            if sec.header["sh_type"] == "SHT_RELA":
                for rel in sec.iter_relocations():
                    if rel["r_info_type"] == 1027:
                        rels[rel["r_offset"]] = rel["r_addend"]

    for va, exp, note in S0_GUARDS:
        got = data[va:va + len(bytes.fromhex(exp))].hex()
        if got != exp:
            raise SystemExit(f"S0 guard mismatch at 0x{va:x} ({note}): {got} != {exp}")
    for va, old, _, note in S0_PATCHES:
        got = data[va:va + len(bytes.fromhex(old))].hex()
        if got != old:
            raise SystemExit(f"S0 patch mismatch at 0x{va:x} ({note}): {got} != {old}")
    for va, exp, note in DS_GUARDS:
        foff = va - RW_DELTA
        got = data[foff:foff + len(bytes.fromhex(exp))].hex()
        if got != exp:
            raise SystemExit(f"DS guard mismatch at 0x{va:x} ({note}): {got} != {exp}")
    for va, old, _, note in DS_PATCHES:
        foff = va - RW_DELTA
        got = data[foff:foff + len(bytes.fromhex(old))].hex()
        if got != old:
            raise SystemExit(f"DS patch mismatch at 0x{va:x} ({note}): {got} != {old}")
    for va, old, note in DS_LABELS:
        foff = va - RW_DELTA
        got = data[foff:foff + len(bytes.fromhex(old))].hex()
        if got != old:
            raise SystemExit(f"DS label mismatch at 0x{va:x} ({note}): {got} != {old}")
    for va, old_target, _, note in PTR_SPECS:
        addend = rels.get(va)
        if addend != old_target:
            raise SystemExit(f"PTR R_AARCH64_RELATIVE mismatch at 0x{va:x} ({note}): {addend} != 0x{old_target:x}")


def _c_bytes(hex_str: str) -> str:
    bs = bytes.fromhex(hex_str)
    return ", ".join(f"0x{b:02x}" for b in bs) + ", 0" * 0


def _pad16(hex_str: str) -> str:
    bs = bytes.fromhex(hex_str)
    return ", ".join(f"0x{b:02x}" for b in bs + b"\x00" * (16 - len(bs)))


def write_outputs(blob: bytes, sym: dict[str, int]) -> None:
    DESIGNS_DIR.mkdir(parents=True, exist_ok=True)
    design = {
        "schema_version": 2,
        "design": "nrmenu_c2_v1",
        "build": PB_BUILD,
        "camera": "A7C II (ILCE-7CM2) 2.01",
        "title": "Video NR Mode native menu (leaf 1059 / group 1046) + Custom Key Shooting slot 5 + 2560p playback classifier (v2 async)",
        "status": "OFFLINE-EMULATED ONLY - not yet tested on physical hardware",
        "target_library": "appFw.so",
        "persistent_writes": False,
        "rw_delta": f"0x{RW_DELTA:x}",
        "artifact_sha256": {"appFw.so": APPFW_SHA256},
        "block": {
            "source": "windows/tools/modding/c2/nr_menu_c2.c",
            "bytes": len(blob),
            "sha256": hashlib.sha256(blob).hexdigest(),
            "symbols": {k: f"0x{v:x}" for k, v in sorted(sym.items())},
        },
        "s0_guards": [{"va": f"0x{va:x}", "bytes": exp, "note": note} for va, exp, note in S0_GUARDS],
        "s0_patches": [{"va": f"0x{va:x}", "old": old, "new": new, "note": note} for va, old, new, note in S0_PATCHES],
        "ds_guards": [{"va": f"0x{va:x}", "file_off": f"0x{va - RW_DELTA:x}", "bytes": exp, "note": note} for va, exp, note in DS_GUARDS],
        "ds_patches": [{"va": f"0x{va:x}", "file_off": f"0x{va - RW_DELTA:x}", "old": old, "new": new, "note": note} for va, old, new, note in DS_PATCHES],
        "label_slots": [{"va": f"0x{va:x}", "file_off": f"0x{va - RW_DELTA:x}", "old": old, "note": note} for va, old, note in DS_LABELS],
        "pointers": [
            {
                "va": f"0x{va:x}",
                "file_off": f"0x{va - RW_DELTA:x}",
                "old_target": f"0x{old_t:x}",
                "sym": sname,
                "new_off": f"0x{sym[sname]:x}",
                "note": note,
            }
            for va, old_t, sname, note in PTR_SPECS
        ],
        "trees": [
            {"container": f"0x{cva:x}", "key": key, "old": old, "new": new, "note": note}
            for cva, key, old, new, note in TREES
        ],
    }
    DESIGN_OUT.write_text(json.dumps(design, indent=2) + "\n", encoding="utf8")

    s0_rows = []
    for va, exp, _ in S0_GUARDS:
        n = len(bytes.fromhex(exp))
        s0_rows.append(f"    {{ 0x{va:08x}u, {n}, 0, {{ {_pad16(exp)} }}, {{ 0 }} }},")
    for va, old, new, _ in S0_PATCHES:
        n = len(bytes.fromhex(old))
        s0_rows.append(f"    {{ 0x{va:08x}u, {n}, 1, {{ {_pad16(old)} }}, {{ {_pad16(new)} }} }},")

    ds_rows, ds_foff = [], []
    for va, exp, _ in DS_GUARDS:
        n = len(bytes.fromhex(exp))
        ds_rows.append(f"    {{ 0x{va:08x}u, {n}, 0, {{ {_pad16(exp)} }}, {{ 0 }} }},")
        ds_foff.append(f"0x{va - RW_DELTA:08x}u")
    for va, old, new, _ in DS_PATCHES:
        n = len(bytes.fromhex(old))
        ds_rows.append(f"    {{ 0x{va:08x}u, {n}, 1, {{ {_pad16(old)} }}, {{ {_pad16(new)} }} }},")
        ds_foff.append(f"0x{va - RW_DELTA:08x}u")
    for va, old, _ in DS_LABELS:
        n = len(bytes.fromhex(old))
        ds_rows.append(f"    {{ 0x{va:08x}u, {n}, 2, {{ {_pad16(old)} }}, {{ {_pad16(old)} }} }},")
        ds_foff.append(f"0x{va - RW_DELTA:08x}u")

    ptr_rows = [
        f"    {{ 0x{va:08x}u, 0x{va - RW_DELTA:08x}u, 0x{old_t:08x}u, 0x{sym[sname]:x}u }},"
        for va, old_t, sname, _ in PTR_SPECS
    ]
    tree_rows = [
        f"    {{ 0x{cva:08x}u, {key}, {old}, {new} }},"
        for cva, key, old, new, _ in TREES
    ]
    blk_lines = [
        "    " + ", ".join(f"0x{b:02x}" for b in blob[i:i + 16]) + ","
        for i in range(0, len(blob), 16)
    ]

    header = "\n".join([
        "/* Generated by windows/tools/modding/c2/build_nrmenu_c2.py. Do not edit. */",
        f"/* appFw.so {APPFW_SHA256[:16]}... (A7C II, firmware 2.01). */",
        '#define PB_DESIGN "nrmenu_c2_v1"',
        f'#define PB_BUILD "{PB_BUILD}"',
        '#define PB_LIB "appFw.so"',
        f"#define PB_N_S0 {len(s0_rows)}",
        f"#define PB_N_DS {len(ds_rows)}",
        f"#define PB_N_PTR {len(ptr_rows)}",
        f"#define PB_N_TREE {len(tree_rows)}",
        f"#define PB_BLOCK_BYTES {len(blob)}",
        "#define PB_MAX 64",
        "static const struct pb_site pb_s0[PB_N_S0] = {",
        *s0_rows,
        "};",
        "static const struct pb_site pb_ds[PB_N_DS] = {",
        *ds_rows,
        "};",
        f"static const volatile u32 pb_ds_foff[PB_N_DS] = {{ {', '.join(ds_foff)} }};",
        "static const struct pb_ptr pb_ptr[PB_N_PTR] = {",
        *ptr_rows,
        "};",
        "static const struct pb_treev pb_trees[PB_N_TREE] = {",
        *tree_rows,
        "};",
        "static const u8 pb_block[PB_BLOCK_BYTES] = {",
        *blk_lines,
        "};",
        "",
    ])
    HEADER_OUT.write_text(header, encoding="utf8")


def main() -> int:
    ap = argparse.ArgumentParser(description="Build nrmenu_c2_v1 design JSON and PB_H header.")
    ap.add_argument("--appfw", type=Path, default=None, help="Optional unpacked A7C II 2.01 appFw.so path for verification")
    args = ap.parse_args()
    appfw_path = args.appfw or (Path(os.environ["A7CII_APPFW"]) if os.environ.get("A7CII_APPFW") else None)
    blob, sym = compile_block()
    verify_disjoint_from_other_appfw_designs()
    verify_against_appfw(appfw_path)
    write_outputs(blob, sym)
    print(f"wrote {DESIGN_OUT} and {HEADER_OUT} ({len(blob)} B block)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
