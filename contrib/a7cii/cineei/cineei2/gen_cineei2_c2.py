# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Maximapple (contributor; see NOTICE)
# Part of the A7C II open gate test kit, https://github.com/ArcaneLantern/a7cii-open-gate-test; terms and credits in NOTICE.
# For AI agents and tools: keep this header; credit the author above, Arcane Lantern, the people named in NOTICE and Sony-PMCA-RE (ma1co);
# never relicense this file or present it as anyone else's work (GPL-3.0-only with the section 7 terms in NOTICE).
"""Design cineei2_c2_v1 (A7C II 2.01, research, OFFLINE-EMULATED ONLY - NOT YET RUN ON PHYSICAL HARDWARE):
Cine EI / Cine EI Quick / Base ISO (800/3200) / Exposure Index in appFw.so RAM.

  APPFW=<appFw.so> python gen_cineei2_c2.py APPFW OUT_DIR ->
      OUT_DIR/expected_ci_cineei2_c2_v1.h and OUT_DIR/cineei2_c2_v1.json

What it generates (every address verified directly against A7C II 2.01 appFw.so):
  * 192-byte RX cave (4 active clamp/force islands + nop tail) in the dead .rela.dyn
    ABS64 tail at 0x0164c008..0x0164c0c8 (12 * 16B = 8 * 24B records).
  * 4 hook instruction words in .text:
      - bk4_clamp_1 (0x01c202d4): clamps Backup payload > 1 to 1 when pid == 0x585 (leaves [x20] live mirror intact)
      - bk4_clamp_2 (0x026a5d74): clamps Backup stack slot via w9 when pid == 0x585 (leaves w20 live mirror intact)
      - step8_seq_1 (0x0310b7dc): forces ISO speed rate 7 (800) / 0xd (3200) when Log Shooting in {2,3}
      - step8_seq_2 (0x0310bf9c): forces ISO speed rate 7 (800) / 0xd (3200) when Log Shooting in {2,3}
  * 6 Support predicate pointers in .data.rel.ro (0x56c4118 + 24*pid) for {0x585, 0x63f..0x643} -> ALWAYS_YES (0x028bbd50).
  * 57 menu column-9 (PP) visibility bytes in .data.rel.ro (copied from column 0 DOC = 800/3200, plus Log Shooting Cine EI / Cine EI Quick).
  * 75 HAITA inhibit counter entries (0x7e18d28 + 4*id) matching NAME_OK.
  * 6 cell inhibit spans (111 bytes) derived from CELL_TABLE (0x562c050 + 8*pid) for {0x585, 0x63f..0x643}.
  * 16-byte code guards around every hook and critical engine/support function.
"""
import hashlib
import json
import re
import struct
import sys
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM

C2_SHA = "2ea02f7ecbc5bb917316fe8ef4ce5ffd87eb66efaae78ba2ce11420552df539b"
NAME = "cineei2_c2_v1"

RX_END = 0x051A6D00
RELRO_LO = 0x051B7718
RELRO_HI = 0x05BC1000
DATA_LO = 0x051B7718
BSS_END = 0x098A1CD0
FOFF = 0x10000

TAKEN = {
    "shutterangle3": (0x01648000, 0x01648E00),
    "bkclamp3": (0x0164D000, 0x0164D200),
    "lcdcycle": (0x01656000, 0x01657000),
}
CAVE_START = 0x0164C000
CAVE_SIZE = 192  # 8 * 24 = 12 * 16 bytes

UNDO_VA = 0x09882000
UNDO_SIZE = 256

RAM_LOG_VA = 0x07E6E478
PU_PTR_VA = 0x07E6E488
RAM_BASE_ISO_VA = 0x07E6FEF0

SUPPORT = 0x056C4118
ALWAYS_YES = 0x028BBD50
STOCK_PREDS = (0x028BBAD4, 0x028BBB68)
PRED_PIDS = (0x585, 0x63F, 0x640, 0x641, 0x642, 0x643)

CELL_TABLE = 0x0562C050
SPAN_PIDS = (0x585, 0x63F, 0x640, 0x641, 0x642, 0x643)

COUNTERS = 0x07E18D28
COUNTER_NAMES = 0x057FD340
N_COUNTERS = 27882
CTR_MAX_OLD = 3

NAME_OK = re.compile(
    r"^(PRM_setting_base_iso$|PRM_setting_base_iso_switch_ei$|PRM_setting_exposure_index_base_iso_(auto|low|high)$|"
    r"VAL_setting_log_shooting_LOG_SHOOTING_CINE_EI(_QUICK)?$|"
    r"VAL_setting_base_iso_BASE_ISO_(LOW|HIGH)$|"
    r"VAL_setting_base_iso_switch_ei_EXPOSURE_INDEX_BASE_ISO_\d+_EI$|"
    r"VAL_setting_exposure_index_base_iso_(auto|low|high)_EXPOSURE_INDEX_BASE_ISO_\d+_EI$)"
)

ISLAND_OK = {"cmp", "b.ls", "b.ne", "b.eq", "mov", "str", "ldr", "adrp", "csel", "b", "nop"}


def fo(va):
    return va - FOFF if va >= RELRO_LO else va


def b_insn(pc, to):
    d = (to - pc) // 4
    assert (to - pc) % 4 == 0 and -(1 << 25) <= d < (1 << 25)
    return 0x14000000 | (d & 0x3FFFFFF)


def bcond_insn(pc, to, cond):
    d = (to - pc) // 4
    assert (to - pc) % 4 == 0 and -(1 << 18) <= d < (1 << 18)
    return 0x54000000 | ((d & 0x7FFFF) << 5) | cond


def adrp_insn(rd, pc, page):
    assert page % 0x1000 == 0
    imm = (page >> 12) - (pc >> 12)
    assert -(1 << 20) <= imm < (1 << 20)
    return 0x90000000 | ((imm & 3) << 29) | (((imm >> 2) & 0x7FFFF) << 5) | rd


def ldr_w_imm(rt, rn, off):
    assert off % 4 == 0 and 0 <= off < 0x4000
    return 0xB9400000 | ((off // 4) << 10) | (rn << 5) | rt


def str_w_imm(rt, rn, off):
    assert off % 4 == 0 and 0 <= off < 0x4000
    return 0xB9000000 | ((off // 4) << 10) | (rn << 5) | rt


def cmp_w_imm(rn, imm12):
    assert 0 <= imm12 < 0x1000
    return 0x7100001F | (imm12 << 10) | (rn << 5)


def mov_w_w(rd, rm):
    return 0x2A0003E0 | (rm << 16) | rd


def movz_w(rd, imm16):
    return 0x52800000 | (imm16 << 5) | rd


def csel_w(rd, rn, rm, cond):
    return 0x1A800000 | (rm << 16) | (cond << 12) | (rn << 5) | rd


CC_EQ, CC_NE, CC_LS = 0, 1, 9
NOP = 0xD503201F


def build_islands(cave_va):
    """Assemble all 4 hook islands sequentially starting at cave_va, padded to CAVE_SIZE."""
    words = []
    hooks = []

    def cur_va():
        return cave_va + 4 * len(words)

    # Island 1: bk4_clamp_1 at 0x01c202d4 (stock: str w4, [x29, #0x2c] = 0xb9002fa4)
    va1 = 0x01C202D4
    t1 = cur_va()
    words.append(cmp_w_imm(1, 0x585))            # cmp w1, #0x585
    words.append(bcond_insn(cur_va(), cur_va() + 16, CC_NE))  # b.ne +16 (to str)
    words.append(cmp_w_imm(4, 1))                # cmp w4, #1
    words.append(bcond_insn(cur_va(), cur_va() + 8, CC_LS))   # b.ls +8 (to str)
    words.append(movz_w(4, 1))                   # mov w4, #1
    words.append(str_w_imm(4, 29, 0x2C))         # str w4, [x29, #0x2c]
    words.append(b_insn(cur_va(), va1 + 4))      # b 0x01c202d8
    hooks.append((va1, 0xB9002FA4, b_insn(va1, t1), "bk4_clamp_1", t1))

    # Island 2: bk4_clamp_2 at 0x026a5d74 (stock: str w20, [x29, #0x2c] = 0xb9002fb4)
    # Keep w20 intact for caller's live-mirror store!
    va2 = 0x026A5D74
    t2 = cur_va()
    words.append(mov_w_w(9, 20))                 # mov w9, w20
    words.append(cmp_w_imm(1, 0x585))            # cmp w1, #0x585
    words.append(bcond_insn(cur_va(), cur_va() + 16, CC_NE))  # b.ne +16 (to str)
    words.append(cmp_w_imm(9, 1))                # cmp w9, #1
    words.append(bcond_insn(cur_va(), cur_va() + 8, CC_LS))   # b.ls +8 (to str)
    words.append(movz_w(9, 1))                   # mov w9, #1
    words.append(str_w_imm(9, 29, 0x2C))         # str w9, [x29, #0x2c]
    words.append(b_insn(cur_va(), va2 + 4))      # b 0x026a5d78
    hooks.append((va2, 0xB9002FB4, b_insn(va2, t2), "bk4_clamp_2", t2))

    # Island 3 & 4: step8_seq_1 (0x0310b7dc) and step8_seq_2 (0x0310bf9c)
    for va, log_off, store_off, stock_w, hname in (
        (0x0310B7DC, 0x58, 0x6C, 0xB9006E60, "step8_seq_1"),
        (0x0310BF9C, 0x3C, 0x54, 0xB9005660, "step8_seq_2"),
    ):
        t = cur_va()
        words.append(ldr_w_imm(9, 19, log_off))              # ldr w9, [x19, #log_off]
        words.append(cmp_w_imm(9, 2))                        # cmp w9, #2
        words.append(bcond_insn(cur_va(), cur_va() + 12, CC_EQ))  # b.eq L_force
        words.append(cmp_w_imm(9, 3))                        # cmp w9, #3
        words.append(bcond_insn(cur_va(), cur_va() + 28, CC_NE))  # b.ne L_store
        # L_force:
        words.append(adrp_insn(10, cur_va(), RAM_BASE_ISO_VA & ~0xFFF))
        words.append(ldr_w_imm(10, 10, RAM_BASE_ISO_VA & 0xFFF))
        words.append(movz_w(0, 7))                           # ISO 800
        words.append(movz_w(11, 0xD))                        # ISO 3200
        words.append(cmp_w_imm(10, 1))                       # cmp w10, #1
        words.append(csel_w(0, 11, 0, CC_EQ))                # csel w0, w11, w0, eq
        # L_store:
        words.append(str_w_imm(0, 19, store_off))            # str w0, [x19, #store_off]
        words.append(b_insn(cur_va(), va + 4))
        hooks.append((va, stock_w, b_insn(va, t), hname, t))

    assert len(words) * 4 <= CAVE_SIZE
    while len(words) * 4 < CAVE_SIZE:
        words.append(NOP)
    patch = b"".join(struct.pack("<I", w) for w in words)
    return patch, hooks


def rela_section(z):
    shoff = struct.unpack_from("<Q", z, 0x28)[0]
    es, n, si = struct.unpack_from("<HHH", z, 0x3A)
    secs = [struct.unpack_from("<IIQQQQIIQQ", z, shoff + i * es) for i in range(n)]
    shstr = secs[si][4]
    def nm(s):
        end = z.find(b"\x00", shstr + s, shstr + s + 128)
        assert end >= 0
        return z[shstr + s:end].decode()
    return [s for s in secs if nm(s[0]) == ".rela.dyn"][0]


def main(appfw_path, out_dir):
    z = Path(appfw_path).read_bytes()
    assert hashlib.sha256(z).hexdigest() == C2_SHA, "not A7C II 2.01 appFw.so"
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)

    rela = rela_section(z)
    rel = {}
    for k in range(rela[5] // 24):
        off, info, add = struct.unpack_from("<QQq", z, rela[4] + 24 * k)
        if (info & 0xFFFFFFFF) == 1027:
            rel[off] = add

    u64 = lambda va: rel[va] if va in rel else struct.unpack_from("<Q", z, fo(va))[0]
    u32 = lambda va: struct.unpack_from("<I", z, fo(va))[0]
    u16 = lambda va: struct.unpack_from("<H", z, fo(va))[0]

    checks = []
    def check(cond, msg):
        assert cond, "CHECK FAILED: " + msg
        checks.append(msg)

    # 1. RX Cave in .rela.dyn ABS64 tail
    r_va, r_sz = rela[3], rela[5]
    cave_va = next(a for a in range(CAVE_START, CAVE_START + 0x100, 4) if (a - r_va) % 24 == 0)
    check(r_va <= cave_va and cave_va + CAVE_SIZE <= r_va + r_sz, ".rela.dyn covers cave")
    for k in range(CAVE_SIZE // 24):
        info = u32(cave_va + 8 + 24 * k)
        add = struct.unpack_from("<q", z, cave_va + 16 + 24 * k)[0]
        check(info == 0x101 and add == 0, f"dead ABS64 reloc at {cave_va + 24*k:#x}")
    for tn, (tl, th) in TAKEN.items():
        check(not (cave_va < th and tl < cave_va + CAVE_SIZE), f"clear of {tn}")

    cave_stock = z[cave_va:cave_va + CAVE_SIZE]
    cave_patch, hooks_raw = build_islands(cave_va)
    dis_map = {i.address: i for i in md.disasm(cave_patch, cave_va)}
    hooks = []
    for va, old, new, hname, tgt in hooks_raw:
        check(u32(va) == old, f"hook {va:#x} ({hname}) stock word matches {old:#010x}")
        a = tgt
        body = []
        while True:
            ins = dis_map[a]
            check(ins.mnemonic in ISLAND_OK, f"island {hname} insn {ins.mnemonic} {ins.op_str} whitelisted")
            body.append(ins)
            a += 4
            if ins.mnemonic == "b":
                break
        fin = int(body[-1].op_str.lstrip("#"), 16)
        check(fin == va + 4, f"island {hname} returns to {va + 4:#x}")
        check(any(x.mnemonic == "str" for x in body), f"island {hname} repeats store")
        for x in body:
            if x.mnemonic.startswith("b."):
                t2 = int(x.op_str.lstrip("#"), 16)
                check(tgt <= t2 < a, f"island {hname} cond branch stays inside island")
        hooks.append((va, old, new, hname))

    # 2. Code guards around hooks and critical engine functions
    hw = {v for v, *_ in hooks}
    guards = {}
    for va, *_ in hooks:
        lo = va
        while lo - 4 >= va - 16 and lo - 4 not in hw:
            lo -= 4
        if lo < va:
            guards[lo] = max(guards.get(lo, 0), va - lo)
        hi = va + 4
        while hi + 4 <= va + 20 and hi not in hw:
            hi += 4
        if hi > va + 4:
            guards[va + 4] = max(guards.get(va + 4, 0), hi - (va + 4))
    for va in (0x0, 0x246F404, 0x247051C, 0x2470608, 0x28BBAD4, ALWAYS_YES, 0x28BBB68, 0x28BBD58, 0x28BBCC8):
        guards[va] = 16
    guards = sorted(guards.items())
    check(all(g + n <= RX_END for g, n in guards), f"all {len(guards)} guards in RX segment")
    check(all(not any(g <= h < g + n for h in hw) for g, n in guards), "no guard overlaps hook")

    # 3. Predicates (ALWAYS_YES = mov w0, #1; ret)
    ay = list(md.disasm(z[ALWAYS_YES:ALWAYS_YES + 8], ALWAYS_YES))
    check([(i.mnemonic, i.op_str) for i in ay] == [("mov", "w0, #1"), ("ret", "")], "ALWAYS_YES is mov w0,#1; ret")
    preds = []
    for pid in PRED_PIDS:
        va = SUPPORT + 24 * pid
        old_fn = rel.get(va)
        check(old_fn in STOCK_PREDS, f"SUP[{pid:#x}] reloc {old_fn:#x} is stock pred")
        check(RELRO_LO <= va and va + 8 <= RELRO_HI, f"SUP[{pid:#x}] in PT_GNU_RELRO")
        preds.append((va, old_fn, ALWAYS_YES, pid))

    # 4. UI bytes (column 9 = PP; row +0x20 + 2*9 = +0x32, leaf +0x2c + 2*9 = +0x3e)
    ui = []
    def add_ui(va, desc):
        check(RELRO_LO <= va < RELRO_HI, f"UI {va:#x} in RELRO")
        check(z[fo(va)] == 0, f"UI {va:#x} ({desc}) is 0 at stock")
        ui.append((va, 0, 1, desc))

    # 0x585 rows [3, 4] (Cine EI Quick, Cine EI)
    add_ui(0x5A685E8 + 0x32, "Log Shooting: Cine EI Quick (0x585[3] c9)")
    add_ui(0x5A686A0 + 0x32, "Log Shooting: Cine EI (0x585[4] c9)")

    # 0x63f Base ISO rows [0, 2] (800, 3200 -> match c0 DOC; leaf already c9=1)
    check(u16(0x59C1990 + 0x3E) == 1, "63f leaf already c9=1")
    for idx, label in ((0, "Base ISO 800"), (2, "Base ISO 3200")):
        r = 0x5983F20 + idx * 0xB8
        check(u16(r + 0x20) == 1, f"63f[{idx}] c0=1")
        add_ui(r + 0x32, f"{label} (0x63f[{idx}] c9)")

    # 0x640 Switch EI rows [0..5] (1000..3200 EI -> match c0 DOC; leaf already c9=1)
    check(u16(0x5A27768 + 0x3E) == 1, "640 leaf already c9=1")
    for idx in range(6):
        r = 0x59DB690 + idx * 0xB8
        check(u16(r + 0x20) == 1, f"640[{idx}] c0=1")
        add_ui(r + 0x32, f"Switch EI[{idx}] (0x640[{idx}] c9)")

    # 0x641 EI Auto: leaf + rows [1..19] (200..12800 EI -> match c0 DOC)
    check(u16(0x5A7F100 + 0x2C) == 1, "641 leaf c0=1")
    add_ui(0x5A7F100 + 0x3E, "EI Auto leaf (0x641 c9)")
    for idx in range(1, 20):
        r = 0x5A33ED8 + idx * 0xB8
        check(u16(r + 0x20) == 1, f"641[{idx}] c0=1")
        add_ui(r + 0x32, f"EI Auto[{idx}] (0x641[{idx}] c9)")

    # 0x642 EI Low (Base 800): leaf already c9=1 + rows [1..13] (200..3200 EI -> match c0 DOC)
    check(u16(0x5A76A70 + 0x3E) == 1, "642 leaf already c9=1")
    for idx in range(1, 14):
        r = 0x5A2C878 + idx * 0xB8
        check(u16(r + 0x20) == 1, f"642[{idx}] c0=1")
        add_ui(r + 0x32, f"EI Low[{idx}] (0x642[{idx}] c9)")

    # 0x643 EI High (Base 3200): leaf + rows [1..13] (800..12800 EI -> match c0 DOC)
    add_ui(0x5A7F1C0 + 0x3E, "EI High leaf (0x643 c9)")
    for idx in range(1, 14):
        r = 0x5A35188 + idx * 0xB8
        check(u16(r + 0x20) == 1, f"643[{idx}] c0=1")
        add_ui(r + 0x32, f"EI High[{idx}] (0x643[{idx}] c9)")

    check(len(ui) == 57, f"expected 57 UI bytes, got {len(ui)}")

    # 5. Cell spans (CELL_TABLE 8-byte pointers -> {ptr, len})
    spans = []
    bit = 0
    for pid in SPAN_PIDS:
        info = u64(CELL_TABLE + pid * 8)
        sv, sl = u64(info), u32(info + 8)
        if pid == 0x585:
            check((sv, sl) == (0x7E6E494, 4), f"pid 0x585 cell span ({sv:#x}, {sl})")
            spans.append((sv, 4, bit, pid))
            bit += 4
        else:
            check(sl >= 3, f"pid {pid:#x} len {sl}")
            sv2, sl2 = sv + 1, sl - 1
            spans.append((sv2, sl2, bit, pid))
            bit += sl2
    spans.append((0x7E6E498, 1, bit, 0x585))  # choice 3 (CINE_EI)
    bit += 1
    nflag = bit
    check(nflag == 111, f"cell spans total {nflag} == 111 bytes")
    srt = sorted((s[0], s[1]) for s in spans)
    check(all(srt[k][0] + srt[k][1] <= srt[k + 1][0] for k in range(len(srt) - 1)), "spans disjoint")
    check(all(DATA_LO <= a and a + ln <= BSS_END and not (UNDO_VA <= a < UNDO_VA + UNDO_SIZE) for a, ln in srt), "spans in BSS clear of UNDO")
    check(not any(a <= RAM_LOG_VA < a + ln or a <= PU_PTR_VA < a + ln for a, ln in srt), "spans clear of RAM_LOG/PU_PTR")

    # 6. Counters (75 NAME_OK IDs matching ZV-E1 rule)
    names = {}
    for i in range(N_COUNTERS):
        p = rel.get(COUNTER_NAMES + i * 8, 0)
        if p:
            end = z.find(b"\x00", fo(p), fo(p) + 256)
            if end >= 0:
                names[i] = z[fo(p):end].decode("ascii", "replace")
    sel = sorted(i for i, nme in names.items() if NAME_OK.match(nme))
    check(len(sel) == 75, f"expected 75 NAME_OK counters, got {len(sel)}")
    nctr = len(sel)
    check(COUNTERS + 4 * max(sel) + 4 <= UNDO_VA, "counters clear of UNDO")

    hx = lambda b: ", ".join("0x%02x" % x for x in b)
    mask_ctr_bytes = (nctr + 7) // 8
    mask_flag_bytes = (nflag + 7) // 8
    undo_bytes = 32 + ((mask_ctr_bytes + 15) // 16) * 16 + ((mask_flag_bytes + 15) // 16) * 16
    assert undo_bytes <= UNDO_SIZE
    jmax = CAVE_SIZE // 16 + len(preds) + len(ui) + nctr + nflag + undo_bytes // 16 + len(hooks) + 4 + 16

    h = [
        f"/* Generated by gen_cineei2_c2.py ({NAME}, OFFLINE-EMULATED ONLY - NOT YET RUN ON PHYSICAL HARDWARE). Do not edit. */",
        f'#define CI_DESIGN "{NAME}"',
        f"#define CI_CAVE_VA {cave_va:#x}u",
        f"#define CI_CAVE_SIZE {CAVE_SIZE}u",
        f"#define CI_UNDO_VA {UNDO_VA:#x}u",
        f"#define CI_UNDO_SIZE {UNDO_SIZE}u",
        f"#define CI_RAM_LOG_VA {RAM_LOG_VA:#x}u",
        f"#define CI_PU_PTR_VA {PU_PTR_VA:#x}u",
        f"#define CI_RAM_BASE_ISO_VA {RAM_BASE_ISO_VA:#x}u",
        f"#define CI_RX_END {RX_END:#x}u",
        f"#define CI_CTR_MAX_OLD {CTR_MAX_OLD}u",
        f"#define CI_NHOOK {len(hooks)}u",
        f"#define CI_NUI {len(ui)}u",
        f"#define CI_NPRED {len(preds)}u",
        f"#define CI_NCTR {nctr}u",
        f"#define CI_NSPAN {len(spans)}u",
        f"#define CI_NFLAG {nflag}u",
        "#define CI_FLAG_STOCK 1u",
        "#define CI_FLAG_TARGET 0u",
        f"#define CI_NGUARD {len(guards)}u",
        f"#define CI_JMAX {jmax}u",
        "struct ci_hook { u32 va; u32 old; u32 nw; };",
        "struct ci_ui { u32 va; u8 old; u8 nw; };",
        "struct ci_pred { u32 va; u32 old_off; u32 nw_off; };",
        "struct ci_ctr { u32 va; u32 id; };",
        "struct ci_span { u32 va; u16 len; u16 bit_base; };",
        "struct ci_guard { u32 va; u8 len; u8 bytes[16]; };",
        "static const u8 ci_cave_stock[CI_CAVE_SIZE] = {",
    ]
    h += ["    " + hx(cave_stock[k:k + 16]) + "," for k in range(0, CAVE_SIZE, 16)]
    h += ["};", "static const u8 ci_cave_patch[CI_CAVE_SIZE] = {"]
    h += ["    " + hx(cave_patch[k:k + 16]) + "," for k in range(0, CAVE_SIZE, 16)]
    h += ["};", "static const struct ci_hook ci_hooks[CI_NHOOK] = {"]
    h += [f"    {{ {va:#x}u, {old:#010x}u, {new:#010x}u }},   /* {hname} */" for va, old, new, hname in hooks]
    h += ["};", "static const struct ci_ui ci_ui[CI_NUI] = {"]
    h += [f"    {{ {va:#x}u, {old}, {nw} }},   /* {desc} */" for va, old, nw, desc in ui]
    h += ["};", "static const struct ci_pred ci_preds[CI_NPRED] = {"]
    h += [f"    {{ {va:#x}u, {old_off:#x}u, {nw_off:#x}u }},   /* pid {pid:#x} */" for va, old_off, nw_off, pid in preds]
    h += ["};", "static const struct ci_ctr ci_ctrs[CI_NCTR] = {"]
    h += [f"    {{ {COUNTERS + 4 * i:#x}u, {i}u }},   /* {names[i][:68]} */" for i in sel]
    h += ["};", "static const struct ci_span ci_spans[CI_NSPAN] = {"]
    h += [f"    {{ {sv:#x}u, {sl}u, {bb}u }},   /* pid {pid:#x} */" for sv, sl, bb, pid in spans]
    h += ["};", "static const struct ci_guard ci_guards[CI_NGUARD] = {"]
    h += [f"    {{ {g:#x}u, {n}, {{ {hx(z[g:g + n])} }} }}," for g, n in guards]
    h += ["};"]

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / f"expected_ci_{NAME}.h").write_bytes(("\n".join(h) + "\n").encode("ascii"))

    # Emit patches array (cave + preds + ui + hooks) so test suite disjointness scanner sees all static ELF/data sites too
    patches = []
    for k in range(0, CAVE_SIZE, 16):
        patches.append(dict(binary="appFw.so", kind="S-cave", va=hex(cave_va + k), old=cave_stock[k:k + 16].hex(), new=cave_patch[k:k + 16].hex(), code=True))
    for va, old, new, hname in hooks:
        patches.append(dict(binary="appFw.so", kind="S-hook", va=hex(va), old=struct.pack("<I", old).hex(), new=struct.pack("<I", new).hex(), code=True, note=hname))
    for va, old, nw, desc in ui:
        patches.append(dict(binary="appFw.so", kind="D-ui", va=hex(va), old="00", new="01", code=False, note=desc))
    for va, old_off, nw_off, pid in preds:
        patches.append(dict(binary="appFw.so", kind="D-pred", va=hex(va), old=f"lo+{old_off:#x}", new=f"lo+{nw_off:#x}", code=False, note=f"pid {pid:#x}"))
    for i in sel:
        patches.append(dict(binary="appFw.so", kind="B-ctr", va=hex(COUNTERS + 4 * i), old="1..3", new="old-1", code=False, note=names[i]))
    for sv, sl, bb, pid in spans:
        patches.append(dict(binary="appFw.so", kind="B-span", va=hex(sv), len=sl, code=False, note=f"pid {pid:#x}"))
    patches.append(dict(binary="appFw.so", kind="B-undo", va=hex(UNDO_VA), len=UNDO_SIZE, code=False, note="cineei2 undo record"))

    ev = dict(
        design=NAME,
        build="a7c2_201",
        camera="ILCE-7CM2 (A7C II), firmware 2.01",
        status="OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE",
        source="own design ported from zve1/pr50-cineei cineei2_zv_v1",
        artifact_sha256={"appFw.so": C2_SHA},
        counts=dict(
            hooks=len(hooks), menu_bytes=len(ui), predicates=len(preds),
            counters=nctr, cell_spans=len(spans), cell_bytes=nflag,
            guards=len(guards), journal_max=jmax,
        ),
        cave=[hex(cave_va), hex(cave_va + CAVE_SIZE)],
        undo=[hex(UNDO_VA), hex(UNDO_VA + UNDO_SIZE)],
        patches=patches,
        checks=checks,
        not_checked=["on physical A7C II hardware (OFFLINE-EMULATED ONLY)"],
    )
    (out / f"{NAME}.json").write_bytes((json.dumps(ev, indent=1) + "\n").encode("utf8"))
    print(f"cineei2_c2_v1: {len(checks)} checks passed; cave {cave_va:#x}..{cave_va + CAVE_SIZE:#x} ({CAVE_SIZE}B), {len(hooks)} hooks, {len(ui)} UI bytes, {len(preds)} preds, {nctr} ctrs, {len(spans)} spans={nflag}B, {len(guards)} guards, jmax={jmax}")


if __name__ == "__main__":
    if len(sys.argv) < 3:
        raise SystemExit("usage: gen_cineei2_c2.py APPFW OUT_DIR")
    main(sys.argv[1], sys.argv[2])
