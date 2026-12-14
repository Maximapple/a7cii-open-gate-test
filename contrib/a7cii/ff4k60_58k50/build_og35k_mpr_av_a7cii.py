#!/usr/bin/env python3
"""
Build and AArch64-Unicorn-emulate A7C II (ILCE-7CM2) 2.01 3.5K Open Gate MP helper:
  og35k_mpr_av_c2_v1 (levels 19 apply / 20 put back): av-cam.bin + libmpr.so

Relocates the 948 B stub region cleanly inside dead mapped function _ZN3mpr3dbg5agingEiPPc:
  - C2 cave: 0x9CA28..0x9CDDC (948 B of 1112 B available, zero overlap with fork/*)
  - libmpr.so LOAD[1] BSS tail slots: flag=0x459200, pb_wh=0x459204 (page 0x459000..0x45A000)
  - Guards include LOAD[0].p_filesz=0x2e4534 (0x60), LOAD[1].p_vaddr=0x2f53a8 (0x88),
    LOAD[1].p_memsz=0x163e18 (0xa0) so earlier 32014_05.2025092301 libmpr.so fails closed
    with 0 writes (Issue #6).

100% volatile RAM-only; OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM
from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_HOOK_INTR, UC_MODE_ARM
from unicorn import arm64_const as A

HERE = Path(__file__).resolve().parent
SRC_C = HERE / "src/ff4k60_58k50_mp_av_lm.c"
REPO = HERE.parents[2]
HELPER_C2_DIR = REPO / "windows/tools/camera_tests/CT6_memory_read_check/helper_c2"
DESIGNS_DIR = REPO / "windows/tools/modding/designs"
PLAN_AV_IV = HERE / "plans/opengate_av_iso_35k.json"
PLAN_LM_IV = HERE / "plans/opengate_ap_libmpr_iso_35k.json"

AV_SHA256 = "90343f5f2edc0393ad8809d907cfe648dfd3a82ce0ef39cf06167929d8955096"
LM_SHA256 = "4fb6d886c1ac620399d09c9c2ffc074315968cf0ada764062913c4e0783fc7f9"

AV_PHYS = 0x401000000
AV_SPAN = 0xE00000
MAX_SO_BYTES = 65520

C2_LM_LOAD0_END = 0x2E4534
C2_LM_LOAD1_VA = 0x2F53A8
C2_LM_LOAD1_MEMSZ = 0x163E18
C2_LM_FLAG_VA = 0x459200
C2_LM_PBWH_VA = 0x459204

IV_LM_BLOB_LO, SPLIT = 0x2E9E50, 0x250
P1_OLD, P1_LEN, P1_NEW = IV_LM_BLOB_LO, SPLIT, 0x9CA28  # _ZN3mpr3dbg5agingEiPPc (1112 B)
P2_OLD, P2_LEN, P2_NEW = IV_LM_BLOB_LO + SPLIT, 948 - SPLIT, 0x2E4538  # mapped LOAD[0] tail slack (< 0x2e5000)


def iv_to_c2_av(va: int) -> int:
    if va == 0:
        return 0
    if 0x0F0000 <= va < 0x100000:
        return va + (0xFD8B8 - 0x0F7000)
    if 0x200000 <= va < 0x216000:
        return va + 0x71E4
    if 0x21B000 <= va < 0x21C000:
        return va + 0x71E0
    if 0x229000 <= va < 0x240000:
        return va + 0x71A4
    if 0x270000 <= va < 0x280000:
        return va + (0x2798F0 - 0x27274C)
    if 0x380000 <= va < 0x390000:
        return va + 0xDF50
    if 0xBAC000 <= va < 0xBB0000:
        return va + (0xBFE2CC - 0xBACEB4)
    raise ValueError(f"Unmapped IV av-cam VA {va:#x}")


def iv_to_c2_lm(va: int) -> int:
    if P1_OLD <= va < P1_OLD + P1_LEN:
        return va - P1_OLD + P1_NEW
    if P2_OLD <= va < P2_OLD + P2_LEN:
        return va - P2_OLD + P2_NEW
    if 0x0D2000 <= va < 0x0D7000:
        return va + 0x148
    if 0x10C000 <= va < 0x10D800:
        return va - 0x394
    if 0x118000 <= va < 0x119000:
        return va - 0xF04
    if 0x182000 <= va < 0x183800:
        return va - 0x1D8C
    if 0x222000 <= va < 0x226800:
        return va - 0x390C
    if 0x245000 <= va < 0x246000:
        return va - 0x3990
    if 0x2D3000 <= va < 0x2D4000:
        return va - 0x57B0
    if 0x2DD000 <= va < 0x2DE000:
        return va - 0x5970
    raise ValueError(f"Unmapped IV libmpr VA {va:#x}")


def reencode_insn(old_pc: int, new_pc: int, insn: int, mapper, patch_ls_imm: dict[int, int] | None = None) -> int:
    if (insn & 0x9F000000) == 0x90000000:  # ADRP
        immlo = (insn >> 29) & 3
        immhi = (insn >> 5) & 0x7FFFF
        imm = (immhi << 2) | immlo
        if imm & (1 << 20):
            imm -= 1 << 21
        old_page = (old_pc & ~0xFFF) + (imm << 12)
        assert old_page == 0x45E000, f"Unexpected ADRP page {old_page:#x}"
        tgt_page = C2_LM_FLAG_VA & ~0xFFF
        new_imm = (tgt_page - (new_pc & ~0xFFF)) >> 12
        assert -(1 << 20) <= new_imm < (1 << 20)
        u = new_imm & 0x1FFFFF
        return (insn & 0x9F00001F) | ((u & 3) << 29) | (((u >> 2) & 0x7FFFF) << 5)
    if (insn & 0xFFC00000) in (0xB9400000, 0xB9000000) and patch_ls_imm and old_pc in patch_ls_imm:
        new_off12 = patch_ls_imm[old_pc]
        assert (new_off12 & 3) == 0 and 0 <= (new_off12 >> 2) < 0x1000
        return (insn & ~0x003FFC00) | (((new_off12 >> 2) & 0xFFF) << 10)
    if (insn & 0x7C000000) == 0x14000000:  # B / BL
        imm26 = insn & 0x03FFFFFF
        if imm26 & 0x02000000:
            imm26 -= 0x04000000
        tgt = mapper(old_pc + (imm26 << 2))
        new_off = (tgt - new_pc) >> 2
        assert -(1 << 25) <= new_off < (1 << 25)
        return (insn & 0xFC000000) | (new_off & 0x03FFFFFF)
    if (insn & 0xFF000010) == 0x54000000 or (insn & 0x7E000000) == 0x34000000:  # B.cond / CBZ / CBNZ
        imm19 = (insn >> 5) & 0x7FFFF
        if imm19 & 0x40000:
            imm19 -= 0x80000
        tgt = mapper(old_pc + (imm19 << 2))
        new_off = (tgt - new_pc) >> 2
        assert -(1 << 18) <= new_off < (1 << 18)
        return (insn & 0xFF00001F) | ((new_off & 0x7FFFF) << 5)
    if (insn & 0x9F000000) == 0x10000000:  # ADR
        immlo = (insn >> 29) & 3
        immhi = (insn >> 5) & 0x7FFFF
        imm = (immhi << 2) | immlo
        if imm & (1 << 20):
            imm -= 1 << 21
        tgt = mapper(old_pc + imm)
        new_imm = tgt - new_pc
        assert -(1 << 20) <= new_imm < (1 << 20)
        u = new_imm & 0x1FFFFF
        return (insn & 0x9F00001F) | ((u & 3) << 29) | (((u >> 2) & 0x7FFFF) << 5)
    assert (insn & 0x7E000000) != 0x36000000  # TBZ/TBNZ
    assert (insn & 0x3B000000) != 0x18000000  # LDR literal
    return insn


def _relocate_block(iv_va: int, c2_va: int, raw_new: bytes, mapper, cs: Cs, patch_ls: dict[int, int] | None = None) -> bytes:
    assert len(raw_new) % 4 == 0
    out = b"".join(
        struct.pack("<I", reencode_insn(iv_va + o, c2_va + o, struct.unpack_from("<I", raw_new, o)[0], mapper, patch_ls))
        for o in range(0, len(raw_new), 4)
    )
    for oi, ni in zip(cs.disasm(raw_new, iv_va), cs.disasm(out, c2_va)):
        assert oi.mnemonic == ni.mnemonic, (oi.mnemonic, ni.mnemonic)
        if oi.mnemonic in ("b", "bl") or oi.mnemonic.startswith("b."):
            assert mapper(oi.operands[-1].imm) == ni.operands[-1].imm
    return out


def build_tables(av_raw: bytes, mpr_raw: bytes) -> tuple[list[dict], list[dict]]:
    assert hashlib.sha256(av_raw).hexdigest() == AV_SHA256, "av-cam.bin sha256 mismatch"
    assert hashlib.sha256(mpr_raw).hexdigest() == LM_SHA256, "libmpr.so sha256 mismatch"
    av_j = json.loads(PLAN_AV_IV.read_text("utf-8"))
    mpr_j = json.loads(PLAN_LM_IV.read_text("utf-8"))
    cs = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    cs.detail = True

    guards = []
    # 1. av-cam.bin guards (re-anchored from IV -> C2 where ADRP/BL targets shifted)
    for g in av_j["guards"]:
        iv_va = int(g["va"], 16)
        c2_va = iv_to_c2_av(iv_va)
        exp = bytes.fromhex(g["expected"])
        actual = av_raw[c2_va:c2_va + len(exp)]
        # Guards that hold identical data stay byte-equal; ADRP/BL/movk anchors must match mnemonics
        if actual != exp:
            iv_ins = [i.mnemonic for i in cs.disasm(exp, iv_va)]
            c2_ins = [i.mnemonic for i in cs.disasm(actual, c2_va)]
            assert iv_ins == c2_ins and len(iv_ins) >= 2, f"av guard mismatch {c2_va:#x}"
        guards.append({"binary": "av-cam.bin", "va": c2_va, "bytes": actual, "note": g.get("note", "")})

    # 2. libmpr.so ELF build guards (Issue #6: fail closed on 2025092301 0x2e3eb4 vs 2025101101 0x2e4534)
    guards.append({"binary": "libmpr.so", "va": 0x60, "bytes": struct.pack("<Q", C2_LM_LOAD0_END),
                   "note": "LOAD[0].p_filesz == 0x2e4534 (2025101101; fails closed on 2025092301 0x2e3eb4)"})
    guards.append({"binary": "libmpr.so", "va": 0x88, "bytes": struct.pack("<Q", C2_LM_LOAD1_VA),
                   "note": "LOAD[1].p_vaddr == 0x2f53a8"})
    guards.append({"binary": "libmpr.so", "va": 0xA0, "bytes": struct.pack("<Q", C2_LM_LOAD1_MEMSZ),
                   "note": "LOAD[1].p_memsz == 0x163e18"})

    for g in mpr_j["guards"]:
        iv_va = int(g["va"], 16)
        c2_va = iv_to_c2_lm(iv_va)
        exp = bytes.fromhex(g["expected"])
        actual = mpr_raw[c2_va:c2_va + len(exp)]
        if actual != exp:
            iv_ins = [i.mnemonic for i in cs.disasm(exp, iv_va)]
            c2_ins = [i.mnemonic for i in cs.disasm(actual, c2_va)]
            assert iv_ins == c2_ins and len(iv_ins) >= 2, f"lm guard mismatch {c2_va:#x}"
        guards.append({"binary": "libmpr.so", "va": c2_va, "bytes": actual, "note": g.get("note", "")})

    # 16B guards bracketing C2 P1 (0x9CA28) & P2 (0x2E4538) caves in libmpr.so
    guards.append({"binary": "libmpr.so", "va": P1_NEW - 16,
                   "bytes": mpr_raw[P1_NEW - 16:P1_NEW], "note": "pre-aging cave guard"})
    guards.append({"binary": "libmpr.so", "va": P2_NEW + P2_LEN,
                   "bytes": bytes(16), "note": "post-tail cave guard"})

    patches = []
    # 3. av-cam.bin (17 patches)
    for idx, p in enumerate(av_j["patches"]):
        iv_va = int(p["va"], 16)
        c2_va = iv_to_c2_av(iv_va)
        new_iv = bytes.fromhex(p["new"])
        old_c2 = av_raw[c2_va:c2_va + len(new_iv)]
        if p.get("kind") == "data":
            assert av_raw[c2_va:c2_va + len(new_iv)] == bytes.fromhex(p["old"]), f"av data old diff {c2_va:#x}"
            new_c2 = new_iv
        elif idx in (1, 2):  # 256B + 232B contiguous 0x213c64..0x213e4c cave -> 0x21ae48
            new_c2 = _relocate_block(iv_va, c2_va, new_iv, iv_to_c2_av, cs)
        elif idx == 9:  # 164B 0x213f00: first 88B code, last 76B raw ImolaCreateCh(Dec) preset data
            code_c2 = _relocate_block(iv_va, c2_va, new_iv[:88], iv_to_c2_av, cs)
            new_c2 = code_c2 + new_iv[88:]
        elif idx == 16:  # 12B allocator release hook: mov x0, x19; bl 0x21c050; b 0x21bb78
            new_c2 = _relocate_block(iv_va, c2_va, new_iv, iv_to_c2_av, cs)
        else:
            new_c2 = _relocate_block(iv_va, c2_va, new_iv, iv_to_c2_av, cs)
        patches.append({"binary": "av-cam.bin", "kind": p.get("kind", "av"), "va": c2_va,
                        "old": old_c2, "new": new_c2, "note": p.get("note", "")})

    # 4. Relocated libmpr.so P1 (0x9CA28, 592 B) & P2 (0x2E4538, 356 B) FIRST
    blob = bytearray()
    for idx in (0, 1, 3, 4):
        blob.extend(bytes.fromhex(mpr_j["patches"][idx]["new"]))
    assert len(blob) == 948

    # Map [x, #0xe80] (flag) -> [x, #0x200] (0x459200) & [x, #0xe84] (pb_wh) -> [x, #0x204] (0x459204)
    patch_ls = {}
    for o in range(0, len(blob), 4):
        insn = struct.unpack_from("<I", blob, o)[0]
        if (insn & 0xFFC00000) in (0xB9400000, 0xB9000000):
            imm12 = ((insn >> 10) & 0xFFF) << 2
            if imm12 in (0xE80, 0xE84):
                patch_ls[IV_LM_BLOB_LO + o] = (0x200 if imm12 == 0xE80 else 0x204)
    assert len(patch_ls) == 10, f"Expected 10 flag/pb_wh LDR/STR insns, got {len(patch_ls)}"

    p1_new = _relocate_block(P1_OLD, P1_NEW, bytes(blob[:SPLIT]), iv_to_c2_lm, cs, patch_ls)
    p2_new = _relocate_block(P2_OLD, P2_NEW, bytes(blob[SPLIT:]), iv_to_c2_lm, cs, patch_ls)
    for base, new_b, tag in ((P1_NEW, p1_new, "P1 aging cave"), (P2_NEW, p2_new, "P2 mapped tail cave")):
        for off in range(0, len(new_b), 256):
            chunk = new_b[off:off + 256]
            va = base + off
            old_b = mpr_raw[va:va + len(chunk)] if va + len(chunk) <= C2_LM_LOAD0_END else bytes(len(chunk))
            patches.append({"binary": "libmpr.so", "kind": "cave", "va": va,
                            "old": old_b, "new": chunk, "note": f"{tag} +{off:#x}"})

    # 5. Remaining libmpr.so patches ([2] hevc_level_chk cave, [5] NRT data, [6..35] hooks)
    for idx, p in enumerate(mpr_j["patches"]):
        if idx in (0, 1, 3, 4):
            continue
        iv_va = int(p["va"], 16)
        c2_va = iv_to_c2_lm(iv_va)
        old_b = bytes.fromhex(p["old"])
        new_iv = bytes.fromhex(p["new"])
        assert mpr_raw[c2_va:c2_va + len(old_b)] == old_b, f"lm patch old diff [{idx}] {c2_va:#x}"
        if idx == 5:  # NRT "512:389" -> "3:2"
            new_c2 = new_iv
        else:
            new_c2 = _relocate_block(iv_va, c2_va, new_iv, iv_to_c2_lm, cs)
        patches.append({"binary": "libmpr.so", "kind": p.get("kind", "hook"), "va": c2_va,
                        "old": old_b, "new": new_c2, "note": p.get("note", "")})

    return patches, guards


def write_header(patches: list[dict], guards: list[dict], hdr_path: Path) -> None:
    old_blob, new_blob, guard_blob = bytearray(), bytearray(), bytearray()
    s_lines, g_lines = [], []
    for p in patches:
        off = len(old_blob)
        old_blob.extend(p["old"])
        new_blob.extend(p["new"])
        is_av = 1 if p["binary"] == "av-cam.bin" else 0
        s_lines.append(f"    {{ {p['va']:#010x}u, {len(p['old'])}u, {is_av}u, {off}u }},")
    for g in guards:
        off = len(guard_blob)
        guard_blob.extend(g["bytes"])
        is_av = 1 if g["binary"] == "av-cam.bin" else 0
        g_lines.append(f"    {{ {g['va']:#010x}u, {len(g['bytes'])}u, {is_av}u, {off}u }},")

    def fmt_arr(name: str, data: bytes) -> str:
        rows = [", ".join(f"0x{b:02x}" for b in data[i:i + 16]) for i in range(0, len(data), 16)]
        return f"static const u8 {name}[{len(data)}] = {{\n    " + ",\n    ".join(rows) + "\n};"

    hdr_path.write_text("\n".join([
        '#define MP_DESIGN "og35k_mpr_av_c2_v1"',
        f"#define AV_PHYS   {AV_PHYS:#x}ULL",
        f"#define AV_SPAN   {AV_SPAN:#x}ULL",
        fmt_arr("old_blob", bytes(old_blob)),
        fmt_arr("new_blob", bytes(new_blob)),
        fmt_arr("guard_blob", bytes(guard_blob)),
        "static const struct mp_site mp_sites[] = {", *s_lines, "};",
        "static const struct mp_guard mp_guards[] = {", *g_lines, "};", "",
    ]), encoding="ascii")


def compile_libs(hdr_dir: Path, out_dir: Path) -> dict[int, Path]:
    flags = [
        sys.executable, "-m", "ziglang", "cc", "-target", "aarch64-linux-gnu",
        "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror", "-fPIC", "-shared",
        "-nostdlib", "-ffreestanding", "-fno-stack-protector", "-fno-builtin",
        "-fno-asynchronous-unwind-tables", "-Wl,-soname,libJit.so",
        "-Wl,--no-undefined", "-Wl,-z,now", "-g0", "-s", "-Wl,-z,max-page-size=4096",
    ]
    built = {}
    for lvl in (19, 20):
        so = out_dir / f"libJit_c2_level{lvl}_og35k_mpr_av_c2_v1.so"
        subprocess.run(
            flags + [f"-DLEVEL={lvl}", '-DMP_H="expected_mp_og35k_mpr_av_c2_v1.h"',
                     "-I", str(hdr_dir), str(SRC_C), "-o", str(so)],
            check=True, capture_output=True, text=True,
        )
        assert so.stat().st_size <= MAX_SO_BYTES, f"{so.name} > {MAX_SO_BYTES}"
        built[lvl] = so
    return built


def _load_mp_uc(so_path: Path):
    elf = so_path.read_bytes()
    off, es, num = struct.unpack_from("<Q", elf, 0x20)[0], *struct.unpack_from("<HH", elf, 0x36)
    ph = [struct.unpack_from("<IIQQQQQQ", elf, off + k * es) for k in range(num)]
    SOB, AV_VA, MPR_VA, STACK, STOP = 0x10000000, 0x20000000, 0x7F80000000, 0x40000000, 0x50000000
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(A.UC_ARM64_REG_CPACR_EL1, mu.reg_read(A.UC_ARM64_REG_CPACR_EL1) | (3 << 20))
    for base, size in ((SOB, 0x100000), (AV_VA, AV_SPAN), (MPR_VA, 0x500000), (STACK, 0x100000), (STOP, 0x1000)):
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
    assert not needed
    for t, s in ((7, 8), (23, 2)):
        for o in range(va2off(tags[t]), va2off(tags[t]) + tags[s], 24) if t in tags else ():
            where, info, add = struct.unpack_from("<QQq", elf, o)
            assert (info & 0xFFFFFFFF) == 1027
            mu.mem_write(SOB + where, struct.pack("<Q", SOB + add))
    init = [struct.unpack("<Q", mu.mem_read(SOB + tags[25] + o, 8))[0] for o in range(0, tags[27], 8)]
    return mu, SOB, AV_VA, MPR_VA, STACK, STOP, init


def run_mp_elf(so_path: Path, av_ram: bytearray, mpr_ram: bytearray,
               fail_write_after: int | None = None):
    mu, SOB, AV_VA, MPR_VA, STACK, STOP, init = _load_mp_uc(so_path)
    mu.mem_write(AV_VA, bytes(av_ram))
    mu.mem_write(MPR_VA, bytes(mpr_ram[:0x2E5000]))
    mu.mem_write(MPR_VA + C2_LM_LOAD1_VA, bytes(mpr_ram[0x2E53A8:0x2E53A8 + 0x77C88]))
    maps_bytes = (
        f"7f70000000-7f70010000 r-xp 00000000 00:01 10 /lib/libc.so\n"
        f"{MPR_VA:x}-{MPR_VA + 0x2e5000:x} r-xp 00000000 00:01 11 /usr/local/lib/libmpr.so\n"
        f"{MPR_VA + 0x2f5000:x}-{MPR_VA + 0x45a000:x} rw-p 002e5000 00:01 11 /usr/local/lib/libmpr.so\n"
    ).encode()
    st = {"out": bytearray(), "fds": {}, "lm_writes": 0, "total_writes": 0}
    X = lambda n: getattr(A, "UC_ARM64_REG_X%d" % n)

    def hook_svc(uc, _i, _):
        nr, a0, a1, a2, a3 = (uc.reg_read(X(i)) for i in (8, 0, 1, 2, 3))
        if nr == 56:
            p = uc.mem_read(a1, 128).split(b"\x00", 1)[0].decode()
            if p.endswith("readcheck_result.txt"):
                r = 3
            elif p == "/proc/self/maps":
                st["fds"][4] = [maps_bytes, 0]
                r = 4
            elif p == "/proc/self/mem":
                r = 5
            elif p == "/dev/mem":
                r = 6
            else:
                r = -2
        elif nr == 63:
            if a0 in st["fds"]:
                b, pos = st["fds"][a0]
                chunk = b[pos:pos + a2]
                if chunk:
                    uc.mem_write(a1, chunk)
                st["fds"][a0][1] = pos + len(chunk)
                r = len(chunk)
            else:
                r = 0
        elif nr == 64:
            if a0 == 3:
                st["out"].extend(uc.mem_read(a1, a2))
            r = a2
        elif nr == 67:
            assert a0 == 5 and MPR_VA <= a3 and a3 + a2 <= MPR_VA + 0x2E5000
            uc.mem_write(a1, bytes(uc.mem_read(a3, a2)))
            r = a2
        elif nr == 68:
            assert a0 == 5 and MPR_VA <= a3 and a3 + a2 <= MPR_VA + 0x2E5000
            st["total_writes"] += 1
            if fail_write_after is not None and st["total_writes"] == fail_write_after:
                r = a2
            else:
                uc.mem_write(a3, bytes(uc.mem_read(a1, a2)))
                st["lm_writes"] += 1
                r = a2
        elif nr in (57, 175, 215):
            r = 0
        elif nr == 222:
            assert a3 == 1 and uc.reg_read(X(4)) == 6 and uc.reg_read(X(5)) == AV_PHYS
            r = AV_VA
        else:
            raise AssertionError(f"unexpected svc {nr}")
        uc.reg_write(X(0), r & 0xFFFFFFFFFFFFFFFF)

    mu.hook_add(UC_HOOK_INTR, hook_svc)
    for fn in init:
        mu.reg_write(A.UC_ARM64_REG_SP, STACK + 0xF0000)
        mu.reg_write(A.UC_ARM64_REG_X30, STOP)
        mu.emu_start(fn, STOP)

    av_ram[:] = bytes(mu.mem_read(AV_VA, len(av_ram)))
    mpr_ram[:0x2E5000] = bytes(mu.mem_read(MPR_VA, 0x2E5000))
    return st["out"].decode(), st


def _verify_ct6_parse(lvl: int, out: str) -> None:
    ct6_dir = str(REPO / "windows/tools/camera_tests/CT6_memory_read_check")
    if ct6_dir not in sys.path:
        sys.path.insert(0, ct6_dir)
    import ct6_level1_run as R  # noqa: E402
    old_lvl, old_des = R.LEVEL, R.DESIGN
    try:
        R.LEVEL, R.DESIGN = lvl, "og35k_mpr_av_c2_v1"
        res = R.check_result(out.encode("utf-8"))
        assert res["complete"] is True
        assert not res["level1920"]["problems"], res["level1920"]["problems"]
    finally:
        R.LEVEL, R.DESIGN = old_lvl, old_des


def emulate_all(av_raw: bytes, mpr_raw: bytes, built: dict[int, Path], patches: list[dict]) -> list[str]:
    av_ram, mpr_ram = bytearray(av_raw), bytearray(mpr_raw)
    lines = []

    o19, st19 = run_mp_elf(built[19], av_ram, mpr_ram)
    assert "DONE: every site holds the target bytes (apply)" in o19
    _verify_ct6_parse(19, o19)
    for p in patches:
        buf = av_ram if p["binary"] == "av-cam.bin" else mpr_ram
        assert bytes(buf[p["va"]:p["va"] + len(p["new"])]) == p["new"]
    lines.append(f"[1/6] level 19 apply: {len(patches)} patches verified across av-cam.bin + libmpr.so, DONE")

    patched_av, patched_mpr = bytes(av_ram), bytes(mpr_ram)

    o_id, st_id = run_mp_elf(built[19], av_ram, mpr_ram)
    assert "NOTHING TO DO" in o_id and st_id["lm_writes"] == 0
    _verify_ct6_parse(19, o_id)
    lines.append("[2/6] level 19 idempotent re-apply: NOTHING TO DO, 0 writes")

    # Functional AArch64 Unicorn proof of relocated libmpr.so P1/P2 caves (flag 0x459200 == 0 vs 1)
    mu, _, _, MPR_VA, STACK, STOP, _ = _load_mp_uc(built[19])
    mu.mem_write(MPR_VA, bytes(patched_mpr[:0x2E5000]))
    mu.mem_write(MPR_VA + C2_LM_LOAD1_VA, bytes(patched_mpr[0x2E53A8:0x2E53A8 + 0x77C88]))
    param = STACK + 0x1000
    mu.mem_write(param, struct.pack("<II", 0, 0x08700F00))
    mu.mem_write(MPR_VA + C2_LM_FLAG_VA, struct.pack("<I", 0))
    mu.reg_write(A.UC_ARM64_REG_SP, STACK + 0xF0000)
    mu.reg_write(A.UC_ARM64_REG_X30, STOP)
    mu.reg_write(A.UC_ARM64_REG_X27, param)
    mu.reg_write(A.UC_ARM64_REG_W25, 5)
    mu.emu_start(MPR_VA + P1_NEW, STOP)
    assert mu.reg_read(A.UC_ARM64_REG_W0) == 3840

    mu.mem_write(MPR_VA + C2_LM_FLAG_VA, struct.pack("<I", 1))
    for stream_kind, exp_w in ((5, 3456), (6, 1728), (0xB, 1152)):
        mu.reg_write(A.UC_ARM64_REG_SP, STACK + 0xF0000)
        mu.reg_write(A.UC_ARM64_REG_X30, STOP)
        mu.reg_write(A.UC_ARM64_REG_X27, param)
        mu.reg_write(A.UC_ARM64_REG_W25, stream_kind)
        mu.emu_start(MPR_VA + P1_NEW, STOP)
        assert mu.reg_read(A.UC_ARM64_REG_W0) == exp_w

    # Verify P2 packed 3456x2304 check (P2_NEW = 0x2E4538) branches cleanly to 0x22166c
    mu.reg_write(A.UC_ARM64_REG_SP, STACK + 0xF0000)
    mu.reg_write(A.UC_ARM64_REG_X30, STOP)
    mu.reg_write(A.UC_ARM64_REG_W0, 0x09000D80)
    mu.emu_start(MPR_VA + P2_NEW, MPR_VA + 0x22166C, count=16)
    assert mu.reg_read(A.UC_ARM64_REG_PC) == MPR_VA + 0x22166C
    lines.append("[3/6] functional libmpr.so AArch64 proof: P1/P2 return 3840->3456/1728/1152 and packed branch hits 0x22166c")

    o20, _ = run_mp_elf(built[20], av_ram, mpr_ram)
    assert "DONE: every site holds the target bytes (put back)" in o20
    _verify_ct6_parse(20, o20)
    assert bytes(av_ram) == av_raw and bytes(mpr_ram) == mpr_raw
    o20_id, st20_id = run_mp_elf(built[20], av_ram, mpr_ram)
    assert "NOTHING TO DO" in o20_id and st20_id["lm_writes"] == 0
    _verify_ct6_parse(20, o20_id)
    lines.append("[4/6] level 20 putback + stock idempotence: restored bit-exact av-cam.bin & libmpr.so")

    # Guard & conflict refusals: incl. 2025092301 LOAD[0].p_filesz=0x2e3eb4, ogfile2560 0x21f2d0, av 0x21b898
    refusals = 0
    for lvl, mut_fn in (
        (19, lambda a, m: m.__setitem__(slice(0x60, 0x68), struct.pack("<Q", 0x2E3EB4))),
        (19, lambda a, m: m.__setitem__(0x21F2D0, m[0x21F2D0] ^ 0xFF)),
        (19, lambda a, m: a.__setitem__(0x21B898, a[0x21B898] ^ 0xFF)),
        (20, lambda a, m: m.__setitem__(P1_NEW - 8, m[P1_NEW - 8] ^ 0xFF)),
    ):
        a_b = bytearray(av_raw if lvl == 19 else patched_av)
        m_b = bytearray(mpr_raw if lvl == 19 else patched_mpr)
        mut_fn(a_b, m_b)
        a_before, m_before = bytes(a_b), bytes(m_b)
        o, st = run_mp_elf(built[lvl], a_b, m_b)
        assert st["lm_writes"] == 0 and bytes(a_b) == a_before and bytes(m_b) == m_before
        assert "nothing is written" in o
        refusals += 1
    lines.append(f"[5/6] guard & 2025092301/ogfile2560 conflict refusals: {refusals}/{refusals} refused with 0 writes")

    rollbacks = 0
    for lvl, base_av, base_mpr, fail_pt in ((19, av_raw, mpr_raw, 5), (19, av_raw, mpr_raw, 25), (20, patched_av, patched_mpr, 10)):
        a_b, m_b = bytearray(base_av), bytearray(base_mpr)
        o, _ = run_mp_elf(built[lvl], a_b, m_b, fail_write_after=fail_pt)
        assert bytes(a_b) == base_av and bytes(m_b) == base_mpr
        assert "NOT DONE: a step failed; every site this run touched was put back" in o
        rollbacks += 1
    lines.append(f"[6/6] readback-failure rollbacks: {rollbacks}/{rollbacks} restored bit-exact")
    return lines


def write_design_json(patches: list[dict], guards: list[dict], dest_dir: Path) -> None:
    doc = {
        "design": "og35k_mpr_av_c2_v1",
        "build": "a7cii_201",
        "title": "3.5K Open Gate (3456x2304 & 1728x1152 Proxy) main-processor encoder/muxer (av-cam.bin + libmpr.so 2025101101)",
        "kind": "main_processor",
        "status": "OFFLINE-EMULATED ONLY — not yet tested on physical hardware",
        "phys_base": hex(AV_PHYS),
        "guards": [
            {"binary": g["binary"], "va": hex(g["va"]), "expected": g["bytes"].hex(), "note": g["note"]}
            for g in guards
        ],
        "patches": [
            {"binary": p["binary"], "kind": p["kind"], "va": hex(p["va"]),
             "old": p["old"].hex(), "new": p["new"].hex(), "note": p["note"]}
            for p in patches
        ],
        "summary": {
            "av_patches": sum(1 for p in patches if p["binary"] == "av-cam.bin"),
            "libmpr_patches": sum(1 for p in patches if p["binary"] == "libmpr.so"),
            "libmpr_flag_va": hex(C2_LM_FLAG_VA),
            "libmpr_pbwh_va": hex(C2_LM_PBWH_VA),
            "relocated_caves": {"P1": f"{P1_NEW:#x}..{P1_NEW + P1_LEN:#x}", "P2": f"{P2_NEW:#x}..{P2_NEW + P2_LEN:#x}"},
            "nvram_writes": 0,
            "goes_with": ["ff4k60_58k50_a7cii_cave_v1", "ff4k60_58k50_a7cii_commit_v1", "extfmt_c2_v1"],
        },
    }
    (dest_dir / "og35k_mpr_av_c2_v1.json").write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")


def main() -> None:
    args = [a for a in sys.argv[1:] if a != "--install"]
    install = "--install" in sys.argv[1:]
    if len(args) < 2:
        raise SystemExit("Usage: python build_og35k_mpr_av_a7cii.py <av-cam.bin> <libmpr.so> [out_dir] [--install]")
    av_path, mpr_path = Path(args[0]), Path(args[1])
    out_dir = Path(args[2]) if len(args) > 2 else HERE / "built"
    out_dir.mkdir(parents=True, exist_ok=True)

    av_raw, mpr_raw = av_path.read_bytes(), mpr_path.read_bytes()
    patches, guards = build_tables(av_raw, mpr_raw)

    with tempfile.TemporaryDirectory() as td_s:
        td = Path(td_s)
        write_header(patches, guards, td / "expected_mp_og35k_mpr_av_c2_v1.h")
        built = compile_libs(td, out_dir)

    lines = emulate_all(av_raw, mpr_raw, built, patches)
    for l in lines:
        print(l)
    for _, p in built.items():
        print(f"BUILT {p.name}: {p.stat().st_size} B sha256={hashlib.sha256(p.read_bytes()).hexdigest()}")

    if install:
        for p in built.values():
            shutil.copy2(p, HELPER_C2_DIR / p.name)
        write_design_json(patches, guards, DESIGNS_DIR)
        print(f"Installed 2 .so files -> {HELPER_C2_DIR.name}/, og35k_mpr_av_c2_v1.json -> {DESIGNS_DIR.name}/")


if __name__ == "__main__":
    main()
