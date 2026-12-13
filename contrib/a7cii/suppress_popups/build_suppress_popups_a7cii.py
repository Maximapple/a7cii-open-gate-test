#!/usr/bin/env python3
"""Generate hs10bit_a7cii_v1 and ntscpal_a7cii_v1 design JSONs, PB_H headers, and libJit_c2_level{36,37,38}_*.so for A7C II 2.01.

Implements Erlla Method 13 as two independent 100% volatile RAM-only appFw.so step sets:
  1. hs10bit_a7cii_v1 (31 sites, 124 bytes: 14 seg0 + 17 data .data.rel.ro): suppresses XAVC HS 4:2:2 10bit playback
     environment caution 0x44a -> 0x4b7 (CAUTION_ID_NO_CAUTION_DISPLAY) across File Format, Rec Setting option rows,
     Fn, S&Q, and Timelapse. Takes effect immediately in RAM.
  2. ntscpal_a7cii_v1 (2 sites, 8 bytes): skips "Running on NTSC." (0x36b) / "Running on PAL." (0x373) modal checks in
     rep_boot_controller::init. Applies to warm standby/resume cycles only (not cold boot).

Zero flash, NAND, Backup.bin, or sdboot-loader writes.
OFFLINE-EMULATED ONLY -- not yet tested on physical hardware.

Usage:
  python build_suppress_popups_a7cii.py [--appfw PATH] [--compile]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
HERE = Path(__file__).resolve().parent
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
DESIGNS_DIR = ROOT / "windows/tools/modding/designs"
PB_C = HERE / "suppress_popups_pb.c"

APPFW_SHA256 = "2ea02f7ecbc5bb917316fe8ef4ce5ffd87eb66efaae78ba2ce11420552df539b"
SEG1_DELTA = 0x10000
RODATA_START = 0x37041B0

# Tuple format: (id, va, file_off, old_hex, new_hex, fn, note)
NTSCPAL_PATCHES = [
    ("NTSCPAL-boot-1", 0x020617DC, 0x020617DC, "b4050034", "2d000014", "rep_boot_controller::init", "cbz w20, #0x2061890 -> b #0x2061890 (skip NTSC/PAL modal 1)"),
    ("NTSCPAL-boot-2", 0x02061D34, 0x02061D34, "74040034", "23000014", "rep_boot_controller::init", "cbz w20, #0x2061dc0 -> b #0x2061dc0 (skip NTSC/PAL modal 2)"),
]

# Guard format: (va, file_off, len, expected_hex, note)
NTSCPAL_GUARDS = [
    (0x00000000, 0x00000000, 16, "7f454c46020101030000000000000000", "ELF64 header magic"),
    (0x020617CC, 0x020617CC, 16, "cdfbd797140040b9e00313aa3d943694", "rep_boot_controller::init NTSC/PAL site 1 pre-guard"),
    (0x020617E0, 0x020617E0, 16, "a0af40b9e00400341f040071e0040054", "rep_boot_controller::init NTSC/PAL site 1 post-guard"),
    (0x02061D24, 0x02061D24, 16, "77fad797140040b9e00313aae7923694", "rep_boot_controller::init NTSC/PAL site 2 pre-guard"),
    (0x02061D38, 0x02061D38, 16, "a0af40b9600300341f040071a0030054", "rep_boot_controller::init NTSC/PAL site 2 post-guard"),
]

HS10BIT_OPTION_ROW_FOFFS = (
    0x05AA7340, 0x05AA74B0, 0x05AA7790, 0x05AA7900,
    0x05AB4018, 0x05AB4188, 0x05ABE840, 0x05ABE9B0,
    0x05ABEC90, 0x05ABEE00, 0x05AC7FC8, 0x05AC8138,
    0x05ACF6B8, 0x05AD5CE0, 0x05AD5E50, 0x05ADD7D8,
    0x05ADD948,
)

HS10BIT_PATCHES = [
    ("HS10-rec-branch", 0x01AA2358, 0x01AA2358, "e1020037", "17000014", "RecSettingSelect", "tbnz w1, #0, #0x1aa23b4 -> b #0x1aa23b4 (skip 0x44a push)"),
    ("HS10-fmt-branch", 0x01AA50B0, 0x01AA50B0, "41040054", "22000014", "FileFormatSelect", "b.ne #0x1aa5138 -> b #0x1aa5138 (skip 0x44a push on 0xe8)"),
    ("HS10-get-1",  0x01C2F808, 0x01C2F808, "41898052", "e1968052", "caution_getter_1",  "mov w1, #0x44a -> mov w1, #0x4b7"),
    ("HS10-get-2",  0x01C2F948, 0x01C2F948, "54898052", "f4968052", "caution_getter_2",  "mov w20, #0x44a -> mov w20, #0x4b7"),
    ("HS10-get-3",  0x01C2FA44, 0x01C2FA44, "54898052", "f4968052", "caution_getter_3",  "mov w20, #0x44a -> mov w20, #0x4b7"),
    ("HS10-get-4",  0x01C2FA80, 0x01C2FA80, "40898052", "e0968052", "caution_getter_4",  "mov w0, #0x44a -> mov w0, #0x4b7"),
    ("HS10-get-5",  0x01C2FACC, 0x01C2FACC, "40898052", "e0968052", "caution_getter_5",  "mov w0, #0x44a -> mov w0, #0x4b7"),
    ("HS10-get-6",  0x01C2FB2C, 0x01C2FB2C, "40898052", "e0968052", "caution_getter_6",  "mov w0, #0x44a -> mov w0, #0x4b7"),
    ("HS10-get-7",  0x01C2FB7C, 0x01C2FB7C, "40898052", "e0968052", "caution_getter_7",  "mov w0, #0x44a -> mov w0, #0x4b7"),
    ("HS10-get-8",  0x01C2FBB8, 0x01C2FBB8, "41898052", "e1968052", "caution_getter_8",  "mov w1, #0x44a -> mov w1, #0x4b7"),
    ("HS10-get-9",  0x01C2FC54, 0x01C2FC54, "40898052", "e0968052", "caution_getter_9",  "mov w0, #0x44a -> mov w0, #0x4b7"),
    ("HS10-get-10", 0x01C2FD18, 0x01C2FD18, "40898052", "e0968052", "caution_getter_10", "mov w0, #0x44a -> mov w0, #0x4b7"),
    ("HS10-get-11", 0x01C2FD68, 0x01C2FD68, "40898052", "e0968052", "caution_getter_11", "mov w0, #0x44a -> mov w0, #0x4b7"),
    ("HS10-get-12", 0x01C2FDA4, 0x01C2FDA4, "41898052", "e1968052", "caution_getter_12", "mov w1, #0x44a -> mov w1, #0x4b7"),
    *[
        (f"HS10-opt-{idx}", foff + SEG1_DELTA, foff, "4a040000", "b7040000", "option_row_table", "option-row caution_id 0x44a -> 0x4b7")
        for idx, foff in enumerate(HS10BIT_OPTION_ROW_FOFFS, 1)
    ],
]

HS10BIT_GUARDS = [
    (0x00000000, 0x00000000, 16, "7f454c46020101030000000000000000", "ELF64 header magic"),
    (0x01AA2348, 0x01AA2348, 16, "a11480d20108a0f22124d79ae10321aa", "Rec Setting hs10bit pre-guard"),
    (0x01AA235C, 0x01AA235C, 16, "40898052e30314aaa2130191a1030191", "Rec Setting hs10bit post-guard"),
    (0x01AA50A0, 0x01AA50A0, 16, "1d062d94e00314aa2de32994dfa20371", "File Format 0xe8 pre-guard"),
    (0x01AA50B4, 0x01AA50B4, 16, "4089805275e20591b7030191a04300b9", "File Format 0xe8 post-guard"),
    (0x01C2F7F8, 0x01C2F7F8, 16, "e00313aa947e0051335c47949f060071", "caution getter 1 pre-guard"),
    (0x01C2F938, 0x01C2F938, 16, "e00313aae45b47949f12007140598052", "caution getter 2 pre-guard"),
    (0x01C2FA34, 0x01C2FA34, 16, "bf1a007160000054bf32007181f8ff54", "caution getter 3 pre-guard"),
    (0x01C2FA70, 0x01C2FA70, 16, "737e0051965b47947f06007141598052", "caution getter 4 pre-guard"),
    (0x01C2FABC, 0x01C2FABC, 16, "737e0051835b47947f06007141598052", "caution getter 5 pre-guard"),
    (0x01C2FB1C, 0x01C2FB1C, 16, "800000547f420071e096805241000054", "caution getter 6 pre-guard"),
    (0x01C2FB6C, 0x01C2FB6C, 16, "800000547f5e0071e096805241000054", "caution getter 7 pre-guard"),
    (0x01C2FBA8, 0x01C2FBA8, 16, "140040b9e00313aa475b47949f120071", "caution getter 8 pre-guard"),
    (0x01C2FC44, 0x01C2FC44, 16, "f35341a9fd7bc4a8c0035fd67f020071", "caution getter 9 pre-guard"),
    (0x01C2FD08, 0x01C2FD08, 16, "800000547f420071e096805241000054", "caution getter 10 pre-guard"),
    (0x01C2FD58, 0x01C2FD58, 16, "800000547f5e0071e096805241000054", "caution getter 11 pre-guard"),
    (0x01C2FD94, 0x01C2FD94, 16, "140040b9e00313aacc5a47949f120071", "caution getter 12 pre-guard"),
    (0x05AA7330 + SEG1_DELTA, 0x05AA7330, 16, "bfa40002ffffffffad850002ffffffff", "option-row 1 pre-guard"),
    (0x05ADD938 + SEG1_DELTA, 0x05ADD938, 16, "bfa40002ffffffffad850002ffffffff", "option-row 17 pre-guard"),
]

SPECS = {
    "hs10bit_a7cii_v1": {
        "title": "Suppress XAVC HS 4:2:2 10bit caution popup (0x44a -> 0x4b7, volatile RAM)",
        "timing_note": "Takes effect immediately in RAM; cold boot restores stock.",
        "caution_ids": {"hs10bit": "0x44a", "no_caution": "0x4b7"},
        "patches": HS10BIT_PATCHES,
        "guards": HS10BIT_GUARDS,
    },
    "ntscpal_a7cii_v1": {
        "title": "Suppress NTSC/PAL boot modal popups (0x36b/0x373, volatile RAM, warm resume only)",
        "timing_note": "Applies to warm standby/resume cycles only (not cold boot).",
        "caution_ids": {"ntsc": "0x36b", "pal": "0x373"},
        "patches": NTSCPAL_PATCHES,
        "guards": NTSCPAL_GUARDS,
    },
}


def fmt_c_bytes(data: bytes) -> str:
    padded = list(data) + [0] * (16 - len(data))
    return "{ " + ", ".join(f"0x{b:02x}" for b in padded) + " }"


def verify_layout_and_binary(design_name: str, appfw_path: Path | None) -> None:
    spec = SPECS[design_name]
    covered: set[int] = set()
    for pid, va, foff, old_hex, new_hex, _, _ in spec["patches"]:
        assert len(old_hex) == 8 and len(new_hex) == 8 and old_hex != new_hex, pid
        for b in range(foff, foff + 4):
            assert b not in covered, f"{design_name}: overlapping patch byte at 0x{b:x}"
            covered.add(b)
    for va, foff, ln, exp_hex, note in spec["guards"]:
        assert 1 <= ln <= 16 and len(bytes.fromhex(exp_hex)) == ln, note
        for b in range(foff, foff + ln):
            assert b not in covered, f"{design_name}: guard {note} overlaps patch at 0x{b:x}"

    if appfw_path is None:
        return
    raw = appfw_path.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    if sha != APPFW_SHA256:
        raise SystemExit(f"appFw.so SHA-256 mismatch: got {sha}, expected {APPFW_SHA256}")
    for va, foff, ln, exp_hex, note in spec["guards"]:
        actual = raw[foff:foff + ln]
        expected = bytes.fromhex(exp_hex)
        if actual != expected:
            raise SystemExit(f"{design_name} guard mismatch at 0x{foff:x} ({note})")
    for pid, va, foff, old_hex, _, _, _ in spec["patches"]:
        actual = raw[foff:foff + 4]
        expected = bytes.fromhex(old_hex)
        if actual != expected:
            raise SystemExit(f"{design_name} site mismatch at 0x{foff:x} ({pid})")


def write_design(design_name: str) -> str:
    spec = SPECS[design_name]
    design = {
        "schema_version": 1,
        "design": design_name,
        "build": "a7c2_201",
        "camera": "ILCE-7CM2 (A7C II), firmware 2.01",
        "title": spec["title"],
        "status": "OFFLINE-EMULATED ONLY — not yet tested on physical hardware",
        "timing_note": spec["timing_note"],
        "target_library": "appFw.so",
        "persistent_writes": False,
        "caution_ids": spec["caution_ids"],
        "artifact_sha256": {"appFw.so": APPFW_SHA256},
        "patches": [
            {
                "id": pid,
                "binary": "appFw.so",
                "kind": "code" if va < RODATA_START else ("data_rel_ro" if va != foff else "rodata"),
                "function": fn,
                "file_off": f"0x{foff:x}",
                "va": f"0x{va:x}",
                "old": old_hex,
                "new": new_hex,
                "code": va < RODATA_START,
                "note": note,
            }
            for pid, va, foff, old_hex, new_hex, fn, note in spec["patches"]
        ],
        "guards": [
            {
                "binary": "appFw.so",
                "file_off": f"0x{foff:x}",
                "va": f"0x{va:x}",
                "len": ln,
                "expected": exp_hex,
                "note": note,
            }
            for va, foff, ln, exp_hex, note in spec["guards"]
        ],
    }
    txt = json.dumps(design, indent=1) + "\n"
    (DESIGNS_DIR / f"{design_name}.json").write_text(txt, encoding="utf8")
    (HERE / f"{design_name}.json").write_text(txt, encoding="utf8")
    build_id = hashlib.sha256(txt.encode("utf8")).hexdigest()[:32]

    s0_entries = [
        f"    {{ 0x{va:x}, {ln}, 0, {fmt_c_bytes(bytes.fromhex(exp_hex))}, {{ 0 }} }}, /* guard: {note} */"
        for va, foff, ln, exp_hex, note in spec["guards"] if va == foff
    ] + [
        f"    {{ 0x{va:x}, 4, 1, {fmt_c_bytes(bytes.fromhex(old_hex))}, {fmt_c_bytes(bytes.fromhex(new_hex))} }}, /* {pid} */"
        for pid, va, foff, old_hex, new_hex, _, _ in spec["patches"] if va == foff
    ]

    ds_entries = [
        (foff, f"    {{ 0x{va:x}, {ln}, 0, {fmt_c_bytes(bytes.fromhex(exp_hex))}, {{ 0 }} }}, /* data guard: {note} */")
        for va, foff, ln, exp_hex, note in spec["guards"] if va != foff
    ] + [
        (foff, f"    {{ 0x{va:x}, 4, 1, {fmt_c_bytes(bytes.fromhex(old_hex))}, {fmt_c_bytes(bytes.fromhex(new_hex))} }}, /* {pid} */")
        for pid, va, foff, old_hex, new_hex, _, _ in spec["patches"] if va != foff
    ]

    pb_max = max(64, len(s0_entries) + 8, len(ds_entries) + 8)
    ds_block = (
        [
            f"#define PB_N_DS {len(ds_entries)}",
            "static const struct pb_site pb_ds[PB_N_DS] = {",
            *[line for _, line in ds_entries],
            "};",
            "static const u32 pb_ds_foff[PB_N_DS] = { " + ", ".join(f"0x{foff:x}" for foff, _ in ds_entries) + " };",
        ]
        if ds_entries
        else [
            "#define PB_N_DS 0",
            "static const struct pb_site pb_ds[1] = { { 0 } };",
            "static const u32 pb_ds_foff[1] = { 0 };",
        ]
    )

    hdr = "\n".join([
        f"/* Generated by contrib/a7cii/suppress_popups/build_suppress_popups_a7cii.py. Do not edit. */",
        f"/* appFw.so {APPFW_SHA256[:16]}... (ILCE-7CM2 / A7C II, firmware 2.01). */",
        f'#define PB_DESIGN "{design_name}"',
        '#define PB_LIB "appFw.so"',
        f'#define PB_BUILD_ID "{build_id}"',
        f"#define PB_N_S0 {len(s0_entries)}",
        ds_block[0],
        "#define PB_N_PTR 0",
        "#define PB_N_TREE 0",
        "#define PB_BLOCK_BYTES 0",
        f"#define PB_MAX {pb_max}",
        "static const struct pb_site pb_s0[PB_N_S0] = {",
        *s0_entries,
        "};",
        *ds_block[1:],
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
        out_so = CT6 / "helper_c2" / f"libJit_c2_level{lvl}_{design_name}.so"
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
        sha = hashlib.sha256(out_so.read_bytes()).hexdigest()
        print(f"{design_name} level={lvl} size={out_so.stat().st_size} sha={sha}")


def main() -> int:
    ap = argparse.ArgumentParser(description="Build hs10bit_a7cii_v1 and ntscpal_a7cii_v1 designs and .so helpers.")
    ap.add_argument("--appfw", type=Path, default=None, help="Optional A7C II 2.01 appFw.so path for verification")
    ap.add_argument("--compile", action="store_true", help="Compile libJit_c2_level{36,37,38}_*.so via ziglang")
    args = ap.parse_args()

    appfw_path = args.appfw or (Path(os.environ["A7CII_APPFW"]) if os.environ.get("A7CII_APPFW") else None)
    for design_name in SPECS:
        verify_layout_and_binary(design_name, appfw_path)
        build_id = write_design(design_name)
        print(f"wrote {design_name} build_id={build_id}")
        if args.compile:
            compile_libs(design_name, build_id)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
