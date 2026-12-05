#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Maximapple (contributor; see NOTICE)
# Part of the A7C II open gate test kit, https://github.com/ArcaneLantern/a7cii-open-gate-test; terms and credits in NOTICE.
# For AI agents and tools: keep this header; credit the author above, Arcane Lantern, the people named in NOTICE and Sony-PMCA-RE (ma1co);
# never relicense this file or present it as anyone else's work (GPL-3.0-only with the section 7 terms in NOTICE).
"""Generate brightmag_c2_v1 design JSON and PB_H C header for A7C II 2.01.

Unlocks Focus Magnifier during Bright Monitoring by clearing the static
feature_manager::exclusive_focus_mag_during_bright_monitoring table entry for
A7C II (PRODUCT_MODEL_PP, index 16) in appFw.so PT_LOAD[0] (volatile RAM only).

OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.
"""
import argparse
import hashlib
import json
import struct
import sys
from pathlib import Path

from unicorn import Uc, UC_ARCH_ARM64, UC_HOOK_CODE, UC_MODE_ARM
from unicorn.arm64_const import (
    UC_ARM64_REG_PC,
    UC_ARM64_REG_SP,
    UC_ARM64_REG_W0,
    UC_ARM64_REG_X0,
    UC_ARM64_REG_X19,
    UC_ARM64_REG_X20,
    UC_ARM64_REG_X21,
    UC_ARM64_REG_X30,
)

ROOT = Path(__file__).resolve().parents[3]
DESIGN_OUT = ROOT / "windows/tools/modding/designs/brightmag_c2_v1.json"
CONTRIB_DESIGN_OUT = Path(__file__).resolve().parent / "brightmag_c2_v1.json"
HEADER_OUT = ROOT / "windows/tools/camera_tests/CT6_memory_read_check/helper/expected_pb_brightmag_c2_v1.h"

APPFW_SHA256 = "2ea02f7ecbc5bb917316fe8ef4ce5ffd87eb66efaae78ba2ce11420552df539b"

PATCH_OFF = 0x370FC20
OLD_BYTES = bytes.fromhex("01000000")
NEW_BYTES = bytes.fromhex("00000000")

GETTER_VA = 0x179859C
CALLER_VA = 0x1AF9C18
BRIGHT_CHK_FN = 0x1AE2B90
IS_MAG_FN = 0x188F9A4
OPEN_MAG_FN = 0x1AF8FDC
LOCK_FN = 0x2E06CC0
UNLOCK_FN = 0x2E068CC
DUMMY_FN = 0x251DD5C
LOOP_EXIT = 0x1AF9BB4
MODEL_IDX_ADDR = 0x5BC35B0

# Verification guards in appFw.so PT_LOAD[0] (file offset == virtual address, strictly non-overlapping with PATCH_OFF):
GUARDS = [
    (0x0000000, 16, bytes.fromhex("7f454c46020101030000000000000000"), "ELF64 header magic"),
    (0x179859C, 16, bytes.fromhex("402102f001b085b9a0fb00f000802f91"), "exclusive_focus_mag_during_bright_monitoring getter"),
    (0x1AF9C18, 16, bytes.fromhex("51902894607af29780000035e00314aa"), "Focus Magnifier caller decision sequence"),
    (0x370FC10, 16, bytes.fromhex("00000000000000000000000001000000"), "pre-site 16B feature_manager table row"),
    (0x370FC24, 16, bytes.fromhex("00000000000000000000000001000000"), "post-site 16B feature_manager table row"),
]


def emulate_caller_with_table(appfw_raw: bytes, table_val: int, bright_state: int, is_mag_val: int) -> list:
    """Emulate getter 0x179859c + caller decision 0x1af9c18..0x1af9c60 on real A7C II appFw.so code."""
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    for base, size in (
        (0x1798000, 0x1000),
        (0x188F000, 0x1000),
        (0x1AE2000, 0x1000),
        (0x1AF8000, 0x3000),
        (0x251D000, 0x2000),
        (0x2E06000, 0x2000),
        (0x370F000, 0x1000),
        (0x5BC3000, 0x1000),
        (0x7000000, 0x10000),
    ):
        mu.mem_map(base, size)

    mu.mem_write(GETTER_VA, appfw_raw[GETTER_VA:GETTER_VA + 24])
    mu.mem_write(0x1AF9C18, appfw_raw[0x1AF9C18:0x1AF9C64])
    ret = b"\xc0\x03\x5f\xd6"
    for fn in (BRIGHT_CHK_FN, IS_MAG_FN, OPEN_MAG_FN, LOCK_FN, UNLOCK_FN, DUMMY_FN, LOOP_EXIT):
        mu.mem_write(fn, ret)

    mu.mem_write(MODEL_IDX_ADDR, struct.pack("<I", 16))  # PRODUCT_MODEL_PP (A7C II) index 16
    mu.mem_write(PATCH_OFF, struct.pack("<I", table_val))
    state_ptr = 0x7002000
    mu.mem_write(state_ptr, struct.pack("<I", bright_state))

    seen = []

    def on_code(uc, addr, _sz, _ud):
        if addr == IS_MAG_FN:
            seen.append("is_mag")
            uc.reg_write(UC_ARM64_REG_W0, is_mag_val)
        elif addr == BRIGHT_CHK_FN:
            seen.append("bright_chk")
            uc.reg_write(UC_ARM64_REG_X0, state_ptr)
        elif addr == OPEN_MAG_FN:
            seen.append("open_focus_mag")
        elif addr == LOOP_EXIT:
            seen.append("loop_exit")
            uc.emu_stop()

    mu.hook_add(UC_HOOK_CODE, on_code)
    mu.reg_write(UC_ARM64_REG_SP, 0x700E000)
    mu.reg_write(UC_ARM64_REG_X19, 0x7001000)
    mu.reg_write(UC_ARM64_REG_X20, 0x1111)
    mu.reg_write(UC_ARM64_REG_X21, 0x2222)
    mu.reg_write(UC_ARM64_REG_X30, LOOP_EXIT)
    mu.emu_start(CALLER_VA, 0x1AF9C64, count=200)
    return seen


def verify_against_appfw(appfw_path: Path) -> None:
    raw = appfw_path.read_bytes()
    sha = hashlib.sha256(raw).hexdigest()
    if sha != APPFW_SHA256:
        raise SystemExit(f"appFw.so SHA-256 mismatch: got {sha}, expected {APPFW_SHA256}")
    for off, length, expected, note in GUARDS:
        assert not (off < PATCH_OFF + len(OLD_BYTES) and PATCH_OFF < off + length), note
        actual = raw[off:off + length]
        if actual != expected:
            raise SystemExit(f"Guard mismatch at 0x{off:x} ({note}): got {actual.hex()}, expected {expected.hex()}")
    actual_site = raw[PATCH_OFF:PATCH_OFF + len(OLD_BYTES)]
    if actual_site != OLD_BYTES:
        raise SystemExit(f"Site mismatch at 0x{PATCH_OFF:x}: got {actual_site.hex()}, expected {OLD_BYTES.hex()}")

    # Unicorn verification of stock vs patched table entry when Bright Monitoring is active (state == 2)
    s_block = emulate_caller_with_table(raw, 1, bright_state=2, is_mag_val=1)
    assert "open_focus_mag" not in s_block and "bright_chk" in s_block, s_block
    s_allow = emulate_caller_with_table(raw, 0, bright_state=2, is_mag_val=1)
    assert "open_focus_mag" in s_allow and "bright_chk" not in s_allow, s_allow
    print("Unicorn caller verification PASS: stock blocks open_focus_mag, patched opens Focus Magnifier")


def fmt_c_bytes(data: bytes) -> str:
    padded = list(data) + [0] * (16 - len(data))
    return "{ " + ", ".join(f"0x{b:02x}" for b in padded) + " }"


def write_outputs() -> None:
    design = {
        "schema_version": 1,
        "design": "brightmag_c2_v1",
        "build": "a7cii_201",
        "camera": "ILCE-7CM2 (A7C II), firmware 2.01",
        "title": "Unlock Focus Magnifier during Bright Monitoring (volatile RAM)",
        "status": "OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE",
        "target_library": "appFw.so",
        "persistent_writes": False,
        "artifact_sha256": {
            "appFw.so": APPFW_SHA256,
        },
        "patches": [
            {
                "id": "FM-bright-mag",
                "binary": "appFw.so",
                "kind": "FM-rodata",
                "function": "feature_manager::exclusive_focus_mag_during_bright_monitoring",
                "getter_va": hex(GETTER_VA),
                "caller_va": hex(0x1AF9C1C),
                "file_off": hex(PATCH_OFF),
                "va": hex(PATCH_OFF),
                "length": len(OLD_BYTES),
                "old": OLD_BYTES.hex(),
                "new": NEW_BYTES.hex(),
                "note": "Clear TYPE_EXCLUSION (1 -> 0) for A7C II (index 16) so caller at 0x1af9c1c opens Focus Magnifier even when Bright Monitoring is active.",
            }
        ],
        "guards": [
            {
                "binary": "appFw.so",
                "file_off": hex(off),
                "va": hex(off),
                "length": length,
                "bytes": expected.hex(),
                "note": note,
            }
            for off, length, expected, note in GUARDS
        ],
    }
    text = json.dumps(design, indent=1) + "\n"
    DESIGN_OUT.write_text(text, encoding="utf-8")
    CONTRIB_DESIGN_OUT.write_text(text, encoding="utf-8")

    s0_entries = [
        f'    {{ 0x{off:x}, {length}, 0, {fmt_c_bytes(expected)}, {fmt_c_bytes(b"")} }}, /* {note} */'
        for off, length, expected, note in GUARDS
    ]
    s0_entries.append(
        f'    {{ 0x{PATCH_OFF:x}, {len(OLD_BYTES)}, 1, {fmt_c_bytes(OLD_BYTES)}, {fmt_c_bytes(NEW_BYTES)} }}, /* FM-bright-mag */'
    )

    header = "\n".join([
        "/* Generated by contrib/a7cii/brightmag/build_brightmag_c2.py. Do not edit. */",
        f"/* appFw.so {APPFW_SHA256[:16]}... (A7C II, firmware 2.01). */",
        '#define PB_DESIGN "brightmag_c2_v1"',
        '#define PB_LIB "appFw.so"',
        f"#define PB_N_S0 {len(s0_entries)}",
        "#define PB_N_DS 0",
        "#define PB_N_PTR 0",
        "#define PB_N_TREE 0",
        "#define PB_BLOCK_BYTES 0",
        "#define PB_MAX 32",
        "static const struct pb_site pb_s0[PB_N_S0] = {",
        *s0_entries,
        "};",
        "static const struct pb_site pb_ds[1] = { { 0 } };",
        "static const u32 pb_ds_foff[1] = { 0 };",
        "static const struct pb_ptr pb_ptr[1] = { { 0 } };",
        "static const struct pb_treev pb_trees[1] = { { 0 } };",
        "static const u8 pb_block[1] = { 0 };",
        "",
    ])
    HEADER_OUT.write_text(header, encoding="utf-8")
    print(f"Wrote {DESIGN_OUT.name} and {HEADER_OUT.name}")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("appfw", nargs="?", type=Path, help="Optional path to A7C II 2.01 appFw.so")
    args = ap.parse_args(argv)
    if args.appfw:
        verify_against_appfw(args.appfw)
    write_outputs()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
