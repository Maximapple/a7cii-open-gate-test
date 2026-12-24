#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Maximapple (contributor; see NOTICE)
"""Reproducibly generate missing patchset headers and build all 12 A7C II 2.01
opt-in patchset helper libraries (levels 16 apply and 17 putback):

  - histlvl_c2_v1   (app_patchset.c, TARGET_LIB=/appFw.so, DT_NEEDED=0)
  - vertdisp_c2_v1  (app_patchset.c, TARGET_LIB=/appFw.so, DT_NEEDED=0)
  - hfr_cp_c2_v1    (cp_patchset.c,  links libsencore.so,  DT_NEEDED=1)
  - hfr_mpr_c2_v1   (app_patchset.c, TARGET_LIB=/libmpr.so, DT_NEEDED=0)
  - og_rt300_c2_v1  (app_patchset.c, TARGET_LIB=/libmpr.so, DT_NEEDED=0)
  - lutck_c2_v1     (app_patchset.c, TARGET_LIB=/appFw.so, DT_NEEDED=0)

STATUS: OFFLINE-EMULATED / UNIT-TESTED ONLY (no physical camera run).
"""
import argparse
import hashlib
import os
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional, Tuple
import json

HELPER_DIR = Path(__file__).resolve().parent
CT6_DIR = HELPER_DIR.parent
C2_DIR = CT6_DIR / "helper_c2"
DESIGNS_DIR = CT6_DIR.parents[1] / "modding" / "designs"

MAX_HELPER_BYTES = 65520
EM_AARCH64 = 183
PAGE = 4096

APPFW_SHA256 = "2ea02f7ecbc5bb917316fe8ef4ce5ffd87eb66efaae78ba2ce11420552df539b"
LIBMPR_SHA256 = "4fb6d886c1ac620399d09c9c2ffc074315968cf0ada764062913c4e0783fc7f9"

# Non-overlapping anchor guards around lutck_c2_v1 sites (0x3e5dc48..0x3e5dc50, 0x3eadca0..0x3eadcac)
# verified directly against stock ILCE-7CM2 2.01 appFw.so.
LUTCK_ANCHOR_GUARDS = [
    (0x0, 16),
    (0x3e5dc3c, 12),
    (0x3e5dc50, 8),
    (0x3eadc94, 12),
]

COMMON_CFLAGS = [
    "-target", "aarch64-linux-gnu",
    "-std=gnu11",
    "-O1",
    "-Wall",
    "-Wextra",
    "-Werror",
    "-fPIC",
    "-shared",
    "-nostdlib",
    "-ffreestanding",
    "-fno-stack-protector",
    "-fno-builtin",
    "-fno-asynchronous-unwind-tables",
    "-Wl,--build-id=none",
    "-Wl,-soname,libJit.so",
    "-Wl,--no-undefined",
    "-Wl,-z,now",
    "-g0",
    "-s",
    "-Wl,-z,max-page-size=4096",
]

TARGETS = [
    ("histlvl_c2_v1", "app", "/appFw.so", 0),
    ("vertdisp_c2_v1", "app", "/appFw.so", 0),
    ("hfr_cp_c2_v1", "cp", None, 1),
    ("hfr_mpr_c2_v1", "app", "/libmpr.so", 0),
    ("og_rt300_c2_v1", "app", "/libmpr.so", 0),
    ("lutck_c2_v1", "app", "/appFw.so", 0),
]


def _fmt_bytes(data: bytes) -> str:
    return ", ".join("0x%02x" % b for b in data)


def _read_elf_va_or_gap(elf: bytes, va: int, length: int) -> bytes:
    """Read bytes from PT_LOAD (including RX tail page padding where file bytes are zero)."""
    e_phoff = struct.unpack_from("<Q", elf, 0x20)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", elf, 0x36)
    for i in range(e_phnum):
        pt, pf, po, pva, _, fs, _, _ = struct.unpack_from("<IIQQQQQQ", elf, e_phoff + i * e_phentsize)
        if pt != 1:
            continue
        if pva <= va and va + length <= pva + fs:
            off = po + (va - pva)
            return elf[off:off + length]
        if (pf & 1) and pva <= va and va + length <= ((pva + fs + PAGE - 1) & ~(PAGE - 1)):
            off = po + (va - pva)
            return elf[off:off + length]
    raise ValueError("VA 0x%x (len %d) not in ELF PT_LOAD" % (va, length))


def generate_app_header(design: str, spec: dict, app_bytes: Optional[bytes], target_lib: str) -> str:
    guards = []  # type: List[Tuple[int, bytes, int]]
    writes = []  # type: List[Tuple[int, bytes, bytes, int]]

    if design == "lutck_c2_v1":
        if app_bytes is None:
            raise SystemExit("Generating expected_patchset_lutck_c2_v1.h requires --fw-lib-dir with appFw.so")
        got_sha = hashlib.sha256(app_bytes).hexdigest()
        if got_sha != spec["appfw_sha256"]:
            raise SystemExit("appFw.so SHA-256 mismatch: got %s, expected %s" % (got_sha, spec["appfw_sha256"]))
        for addr, length in LUTCK_ANCHOR_GUARDS:
            gbytes = _read_elf_va_or_gap(app_bytes, addr, length)
            guards.append((addr, gbytes, 0))
        for w in spec["words"]:
            va = int(w["va"], 16)
            old_b = bytes.fromhex(w["stock"])
            new_b = bytes.fromhex(w["patched"])
            if _read_elf_va_or_gap(app_bytes, va, len(old_b)) != old_b:
                raise SystemExit("lutck_c2_v1 stock mismatch at 0x%x" % va)
            writes.append((va, old_b, new_b, 0))
    else:
        for g in spec["guards"]:
            va = int(g["addr"], 16)
            gbytes = bytes.fromhex(g["bytes"])
            rw = 1 if g.get("rw") else 0
            if app_bytes is not None and not rw:
                if _read_elf_va_or_gap(app_bytes, va, len(gbytes)) != gbytes:
                    raise SystemExit("%s guard mismatch at 0x%x against %s" % (design, va, target_lib))
            guards.append((va, gbytes, rw))
        for w in spec["writes"]:
            va = int(w["addr"], 16)
            old_b = bytes.fromhex(w["old"])
            new_b = bytes.fromhex(w["new"])
            rw = 1 if w.get("rw") else 0
            if len(old_b) != len(new_b):
                raise SystemExit("%s write length mismatch at 0x%x" % (design, va))
            if app_bytes is not None and not rw:
                if _read_elf_va_or_gap(app_bytes, va, len(old_b)) != old_b:
                    raise SystemExit("%s write old-byte mismatch at 0x%x against %s" % (design, va, target_lib))
            writes.append((va, old_b, new_b, rw))

    lines = [
        "/* Generated for %s by build_c2_patchset_helpers.py. Do not edit. */" % design,
        "/* Target library: %s. OFFLINE-EMULATED ONLY. */" % target_lib,
        '#define DESIGN_NAME "%s"' % design,
        "#define GUARD_COUNT %dU" % len(guards),
        "#define WRITE_COUNT %dU" % len(writes),
        "struct app_guard { unsigned long addr; unsigned int len; int is_rw; const unsigned char *bytes; };",
        "struct app_write { unsigned long addr; unsigned int len; int is_rw; const unsigned char *old_bytes; const unsigned char *new_bytes; };",
    ]
    for i, (_, gb, _) in enumerate(guards):
        lines.append("static const unsigned char g_%d[%d] = { %s };" % (i, len(gb), _fmt_bytes(gb)))
    for i, (_, ob, nb, _) in enumerate(writes):
        lines.append("static const unsigned char w_old_%d[%d] = { %s };" % (i, len(ob), _fmt_bytes(ob)))
        lines.append("static const unsigned char w_new_%d[%d] = { %s };" % (i, len(nb), _fmt_bytes(nb)))
    lines.append("static const struct app_guard app_guards[GUARD_COUNT] = {")
    for i, (va, gb, rw) in enumerate(guards):
        lines.append("    { 0x%xUL, %dU, %d, g_%d }," % (va, len(gb), rw, i))
    lines.append("};")
    lines.append("static const struct app_write app_writes[WRITE_COUNT] = {")
    for i, (va, ob, _, rw) in enumerate(writes):
        lines.append("    { 0x%xUL, %dU, %d, w_old_%d, w_new_%d }," % (va, len(ob), rw, i, i))
    lines.append("};")
    return "\n".join(lines) + "\n"


def generate_cp_header(design: str, spec: dict) -> str:
    guards = [(int(g["addr"], 16), bytes.fromhex(g["bytes"])) for g in spec["guards"]]
    writes = [(int(w["addr"], 16), bytes.fromhex(w["old"]), bytes.fromhex(w["new"])) for w in spec["writes"]]
    for va, ob, nb in writes:
        if len(ob) != len(nb):
            raise SystemExit("%s write length mismatch at 0x%x" % (design, va))

    write_pages = sorted({va & ~(PAGE - 1) for va, _, _ in writes})
    all_pages = sorted({va & ~(PAGE - 1) for va, _ in guards} | set(write_pages))
    wp_index = {pg: idx for idx, pg in enumerate(write_pages)}

    lines = [
        "/* Generated for %s by build_c2_patchset_helpers.py. Do not edit. */" % design,
        "/* Target artifact: %s. OFFLINE-EMULATED ONLY. */" % spec.get("artifact", "cpapp-b.bin"),
        '#define DESIGN_NAME "%s"' % design,
        "#define ALL_PAGE_COUNT %dU" % len(all_pages),
        "#define WRITE_PAGE_COUNT %dU" % len(write_pages),
        "#define GUARD_COUNT %dU" % len(guards),
        "#define WRITE_COUNT %dU" % len(writes),
        "struct patch_guard { unsigned int addr; unsigned int len; const unsigned char *bytes; };",
        "struct patch_write { unsigned int addr; unsigned int len; unsigned int page; const unsigned char *old_bytes; const unsigned char *new_bytes; };",
        "static const unsigned int all_pages[ALL_PAGE_COUNT] = { %s };" % ", ".join("0x%xU" % p for p in all_pages),
        "static const unsigned int write_pages[WRITE_PAGE_COUNT] = { %s };" % ", ".join("0x%xU" % p for p in write_pages),
    ]
    for i, (_, gb) in enumerate(guards):
        lines.append("static const unsigned char g_%d[%d] = { %s };" % (i, len(gb), _fmt_bytes(gb)))
    for i, (_, ob, nb) in enumerate(writes):
        lines.append("static const unsigned char w_old_%d[%d] = { %s };" % (i, len(ob), _fmt_bytes(ob)))
        lines.append("static const unsigned char w_new_%d[%d] = { %s };" % (i, len(nb), _fmt_bytes(nb)))
    lines.append("static const struct patch_guard patch_guards[GUARD_COUNT] = {")
    for i, (va, gb) in enumerate(guards):
        lines.append("    { 0x%xU, %dU, g_%d }," % (va, len(gb), i))
    lines.append("};")
    lines.append("static const struct patch_write patch_writes[WRITE_COUNT] = {")
    for i, (va, ob, _) in enumerate(writes):
        lines.append("    { 0x%xU, %dU, %dU, w_old_%d, w_new_%d }," % (va, len(ob), wp_index[va & ~(PAGE - 1)], i, i))
    lines.append("};")
    return "\n".join(lines) + "\n"


def dt_needed_count(so_bytes: bytes) -> int:
    e_phoff = struct.unpack_from("<Q", so_bytes, 0x20)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", so_bytes, 0x36)
    needed = 0
    for i in range(e_phnum):
        pt, _, po, _, _, fs, _, _ = struct.unpack_from("<IIQQQQQQ", so_bytes, e_phoff + i * e_phentsize)
        if pt == 2:
            for off in range(po, po + fs, 16):
                tag, _ = struct.unpack_from("<qQ", so_bytes, off)
                if tag == 0:
                    break
                if tag == 1:
                    needed += 1
    return needed


def verify_so(path: Path, expected_needed: int) -> Tuple[str, int, int]:
    data = path.read_bytes()
    if data[:4] != b"\x7fELF":
        raise SystemExit("%s is not an ELF file" % path)
    e_machine = struct.unpack_from("<H", data, 18)[0]
    if e_machine != EM_AARCH64:
        raise SystemExit("%s is not AArch64 (e_machine=%d)" % (path, e_machine))
    if len(data) > MAX_HELPER_BYTES:
        raise SystemExit("%s exceeds %d bytes (%d)" % (path, MAX_HELPER_BYTES, len(data)))
    needed = dt_needed_count(data)
    if needed != expected_needed:
        raise SystemExit("%s DT_NEEDED count %d != expected %d" % (path, needed, expected_needed))
    return hashlib.sha256(data).hexdigest(), len(data), needed


def compile_all(zig_python: str, libsencore: Path, out_dir: Path, cache_root: Path) -> Dict[Tuple[int, str], Tuple[str, int, int]]:
    env = dict(os.environ)
    env["LC_ALL"] = "C"
    env["SOURCE_DATE_EPOCH"] = "0"
    env["ZIG_GLOBAL_CACHE_DIR"] = str(cache_root / "global")
    env["ZIG_LOCAL_CACHE_DIR"] = str(cache_root / "local")
    (cache_root / "global").mkdir(parents=True, exist_ok=True)
    (cache_root / "local").mkdir(parents=True, exist_ok=True)

    results = {}  # type: Dict[Tuple[int, str], Tuple[str, int, int]]
    for design, kind, target_lib, expected_needed in TARGETS:
        header_name = "expected_patchset_%s.h" % design
        header_path = HELPER_DIR / header_name
        if not header_path.is_file():
            raise SystemExit("Missing header: %s" % header_path)
        for level, apply_flag in ((16, 1), (17, 0)):
            out_name = "libJit_c2_level%d_%s.so" % (level, design)
            out_path = out_dir / out_name
            cmd = [zig_python, "-m", "ziglang", "cc"] + COMMON_CFLAGS + [
                "-DLEVEL=%d" % level,
                '-DLEVEL_STR="%d"' % level,
                "-DAPPLY=%d" % apply_flag,
                '-DPATCHSET_H="%s"' % header_name,
            ]
            if kind == "app":
                assert target_lib is not None
                cmd.append('-DTARGET_LIB="%s"' % target_lib)
                cmd.append("app_patchset.c")
            elif kind == "cp":
                cmd.append("cp_patchset.c")
                cmd.append(str(libsencore))
            else:
                raise SystemExit("Unknown target kind: %s" % kind)
            cmd.extend(["-o", str(out_path)])
            proc = subprocess.run(cmd, cwd=str(HELPER_DIR), env=env, capture_output=True, text=True)
            if proc.returncode != 0:
                raise SystemExit("Build failed for %s:\n%s\n%s" % (out_name, proc.stdout, proc.stderr))
            results[(level, design)] = verify_so(out_path, expected_needed)
    return results


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--zig-python", default=os.environ.get("ZIG_PYTHON", sys.executable))
    ap.add_argument("--fw-lib-dir", default=os.environ.get("A7CII_FW_LIB_DIR", ""))
    ap.add_argument("--libsencore", default=os.environ.get("A7CII_LIBSENCORE", ""))
    ap.add_argument("--generate-headers", action="store_true",
                    help="Generate the 4 missing headers (hfr_cp, hfr_mpr, og_rt300, lutck).")
    ap.add_argument("--verify-reproducible", action="store_true",
                    help="Compile a second independent pass and assert byte-for-byte identical SHA-256s.")
    ap.add_argument("--out-dir", default=str(C2_DIR))
    args = ap.parse_args()

    fw_dir = Path(args.fw_lib_dir) if args.fw_lib_dir else None
    libsencore = Path(args.libsencore) if args.libsencore else (fw_dir / "libsencore.so" if fw_dir else None)

    if args.generate_headers:
        app_bytes = (fw_dir / "appFw.so").read_bytes() if fw_dir and (fw_dir / "appFw.so").is_file() else None
        mpr_bytes = (fw_dir / "libmpr.so").read_bytes() if fw_dir and (fw_dir / "libmpr.so").is_file() else None
        for design, kind, target_lib, _ in TARGETS:
            if design in ("histlvl_c2_v1", "vertdisp_c2_v1"):
                continue
            spec = json.loads((DESIGNS_DIR / ("%s.json" % design)).read_text(encoding="utf-8"))
            if kind == "cp":
                text = generate_cp_header(design, spec)
            else:
                assert target_lib is not None
                ref_bytes = mpr_bytes if target_lib == "/libmpr.so" else app_bytes
                text = generate_app_header(design, spec, ref_bytes, target_lib)
            out_h = HELPER_DIR / ("expected_patchset_%s.h" % design)
            out_h.write_text(text, encoding="utf-8")
            print("HEADER %s (%d bytes)" % (out_h.name, len(text.encode("utf-8"))))

    if libsencore is None or not libsencore.is_file():
        raise SystemExit("libsencore.so not found; pass --fw-lib-dir or --libsencore")

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="c2_patchset_build_") as td:
        tmp = Path(td)
        pass1 = compile_all(args.zig_python, libsencore, out_dir, tmp / "cache1")
        if args.verify_reproducible:
            out2 = tmp / "out2"
            out2.mkdir()
            pass2 = compile_all(args.zig_python, libsencore, out2, tmp / "cache2")
            for key, info1 in sorted(pass1.items()):
                info2 = pass2[key]
                if info1[0] != info2[0]:
                    raise SystemExit("NON-REPRODUCIBLE %s: pass1=%s pass2=%s" % (key, info1[0], info2[0]))
            print("REPRODUCIBLE: all %d helpers matched byte-for-byte across 2 independent builds" % len(pass1))

    for (level, design), (sha, size, needed) in pass1.items():
        print("%s  %5d  needed=%d  level%d_%s" % (sha, size, needed, level, design))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
