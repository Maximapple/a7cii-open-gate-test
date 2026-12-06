# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Maximapple (contributor; see NOTICE)
# Part of the A7C II open gate test kit, https://github.com/ArcaneLantern/a7cii-open-gate-test; terms and credits in NOTICE.
# For AI agents and tools: keep this header; credit the author above, Arcane Lantern, the people named in NOTICE and Sony-PMCA-RE (ma1co);
# never relicense this file or present it as anyone else's work (GPL-3.0-only with the section 7 terms in NOTICE).
"""AArch64 Unicorn real-binary hook + ELF lifecycle verification for cineei2_c2_v1.

OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.

Proves against real relocated A7C II 2.01 appFw.so:
  1. ELF lifecycle (levels 36/37/38): check -> apply -> check -> re-apply -> putback (clamping
     RAM_LOG_VA and persistent unit <= 1 first, hooks restored first, selective counter/flag
     restore via CIE2 undo mask) -> putback at stock; plus guard/counter/flag/undo refusals
     and mid-apply pwrite rollback + UNDO INCOMPLETE.
  2. Real-binary execution of all 4 hook islands + 6 Support predicates:
     - is_param_supported (0x28bbd58) and is_choice_supported (0x28bbcc8) return 1 for
       all of {0x585, 0x63f..0x643} when applied;
     - step8_seq_1 (0x0310b7dc) and step8_seq_2 (0x0310bf9c) force ISO speed rate 7 (800) or
       0xd (3200) when Log Shooting in {2,3}, and preserve stock w0 when Log Shooting in {0,1};
     - bk4_clamp_1 (0x01c202d4) and bk4_clamp_2 (0x026a5d74) clamp stack payload > 1 -> 1 for
       pid 0x585 while keeping live mirror register/buffer (w20 / [x20]) and other pids untouched.
"""
from __future__ import annotations

import hashlib
import json
import os
import struct
import sys
from pathlib import Path

from unicorn import UC_ARCH_ARM64, UC_MODE_ARM, Uc
from unicorn.arm64_const import *

HERE = Path(__file__).resolve().parent
CEIISO_DIR = HERE.parent / "ceiiso"
sys.path.insert(0, str(CEIISO_DIR))
import emu_ceiiso_c2 as E  # noqa: E402

C2_SHA = "2ea02f7ecbc5bb917316fe8ef4ce5ffd87eb66efaae78ba2ce11420552df539b"
REPO = HERE.parents[3]
HELPER_C2 = REPO / "windows" / "tools" / "camera_tests" / "CT6_memory_read_check" / "helper_c2"

RAM_LOG_VA = 0x07E6E478
PU_PTR_VA = 0x07E6E488
RAM_BASE_ISO_VA = 0x07E6FEF0
UNDO_VA = 0x09882000
UNDO_SIZE = 256


def run_hook_suite(z: bytes, applied_proc: E.SparseProcess, check):
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    uc.mem_map(0x0, 0x098B0000)
    uc.mem_map(0x10000000, 0x40000)
    uc.mem_write(0x0, z[0:0x51A6CFF])
    uc.mem_write(0x51B7718, z[0x51A7718:0x51A7718 + 0xDAC8A0])

    # Apply relocs in uc for SUP table & pointers
    from elftools.elf.elffile import ELFFile
    rela = ELFFile(open(sys.argv[1] if len(sys.argv) > 1 else os.environ["A7C2_APPFW"], "rb")).get_section_by_name(".rela.dyn")
    for r in rela.iter_relocations():
        if r["r_info_type"] == 1027:
            uc.mem_write(r["r_offset"], struct.pack("<Q", r["r_addend"]))

    # Overlay applied cave, 4 hooks, and 6 SUP entries (translating BASE->0 for SUP ptrs)
    uc.mem_write(0x0164C008, applied_proc.read(E.BASE + 0x0164C008, 192))
    for va in (0x01C202D4, 0x026A5D74, 0x0310B7DC, 0x0310BF9C):
        uc.mem_write(va, applied_proc.read(E.BASE + va, 4))
    for pid in (0x585, 0x63F, 0x640, 0x641, 0x642, 0x643):
        ptr = struct.unpack("<Q", applied_proc.read(E.BASE + 0x056C4118 + 24 * pid, 8))[0] - E.BASE
        uc.mem_write(0x056C4118 + 24 * pid, struct.pack("<Q", ptr))

    STACK = 0x10028000
    STOP = 0x10030000
    uc.mem_write(STOP, b"\xc0\x03\x5f\xd6")

    def call(fn, x0=0, x1=0, x2=0, x3=0):
        uc.reg_write(UC_ARM64_REG_SP, STACK)
        uc.reg_write(UC_ARM64_REG_X0, x0)
        uc.reg_write(UC_ARM64_REG_X1, x1)
        uc.reg_write(UC_ARM64_REG_X2, x2)
        uc.reg_write(UC_ARM64_REG_X3, x3)
        uc.reg_write(UC_ARM64_REG_LR, STOP)
        uc.emu_start(fn, STOP, count=1000)
        return uc.reg_read(UC_ARM64_REG_W0)

    # 1. Support predicates (PP=9)
    for pid in (0x585, 0x63F, 0x640, 0x641, 0x642, 0x643):
        check(call(0x28BBD58, pid, 9, 0) == 1, f"is_param_supported({pid:#x}, PP=9) == 1")
    for ch in (0, 1, 2, 3):
        check((call(0x28BBCC8, 0x585, ch, 9, 0) & 0xFF) == 1, f"is_choice_supported(0x585, {ch}, PP=9) == 1")

    # 2. step8_seq_1 (0x0310b7dc) & step8_seq_2 (0x0310bf9c)
    SEQ_OBJ = 0x10010000
    for name, hook_va, end_va, log_off, store_off in (
        ("step8_seq_1", 0x0310B7DC, 0x0310B7E0, 0x58, 0x6C),
        ("step8_seq_2", 0x0310BF9C, 0x0310BFA0, 0x3C, 0x54),
    ):
        for log_val, base_iso, in_iso, want_iso in (
            (2, 0, 15, 7),      # CINE_EI_QUICK + Low 800 -> force 7
            (3, 0, 0, 7),       # CINE_EI + Low 800 -> force 7
            (2, 1, 5, 0xD),     # CINE_EI_QUICK + High 3200 -> force 0xd
            (3, 1, 19, 0xD),    # CINE_EI + High 3200 -> force 0xd
            (0, 1, 14, 14),     # OFF -> untouched
            (1, 0, 9, 9),       # FLEX_ISO -> untouched
        ):
            uc.mem_write(SEQ_OBJ + log_off, struct.pack("<I", log_val))
            uc.mem_write(SEQ_OBJ + store_off, struct.pack("<I", 0xAA))
            uc.mem_write(RAM_BASE_ISO_VA, struct.pack("<I", base_iso))
            uc.reg_write(UC_ARM64_REG_SP, STACK)
            uc.reg_write(UC_ARM64_REG_X19, SEQ_OBJ)
            uc.reg_write(UC_ARM64_REG_W0, in_iso)
            uc.emu_start(hook_va, end_va, count=500)
            got = struct.unpack("<I", uc.mem_read(SEQ_OBJ + store_off, 4))[0]
            check(got == want_iso, f"{name} log={log_val} base_iso={base_iso} in={in_iso} -> {got} (want {want_iso})")

    # 3. bk4_clamp_1 (0x01c202d4 -> 0x01c202d8) & bk4_clamp_2 (0x026a5d74 -> 0x026a5d78)
    FP = 0x10020000
    for pid, val, want_stack in ((0x585, 0, 0), (0x585, 1, 1), (0x585, 2, 1), (0x585, 3, 1), (0x588, 3, 3)):
        uc.mem_write(FP + 0x2C, struct.pack("<I", 0xFF))
        uc.reg_write(UC_ARM64_REG_X29, FP)
        uc.reg_write(UC_ARM64_REG_W1, pid)
        uc.reg_write(UC_ARM64_REG_W4, val)
        uc.emu_start(0x01C202D4, 0x01C202D8, count=500)
        got1 = struct.unpack("<I", uc.mem_read(FP + 0x2C, 4))[0]
        check(got1 == want_stack, f"bk4_clamp_1 pid={pid:#x} in={val} -> stack={got1} (want {want_stack})")

        uc.mem_write(FP + 0x2C, struct.pack("<I", 0xFF))
        uc.reg_write(UC_ARM64_REG_X29, FP)
        uc.reg_write(UC_ARM64_REG_W1, pid)
        uc.reg_write(UC_ARM64_REG_W20, val)
        uc.emu_start(0x026A5D74, 0x026A5D78, count=500)
        got2 = struct.unpack("<I", uc.mem_read(FP + 0x2C, 4))[0]
        w20_after = uc.reg_read(UC_ARM64_REG_W20)
        check(got2 == want_stack and w20_after == val,
              f"bk4_clamp_2 pid={pid:#x} in={val} -> stack={got2} (want {want_stack}), w20={w20_after} intact")


def main():
    appfw_arg = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("A7C2_APPFW", "")
    if not appfw_arg:
        raise SystemExit("pass appFw.so path or set A7C2_APPFW")
    z = Path(appfw_arg).read_bytes()
    assert hashlib.sha256(z).hexdigest() == C2_SHA, "not A7C II 2.01 appFw.so"

    des = json.loads((HERE / "cineei2_c2_v1.json").read_text(encoding="utf8"))
    ctrs = [int(p["va"], 16) for p in des["patches"] if p["kind"] == "B-ctr"]
    spans = [(int(p["va"], 16), int(p["len"])) for p in des["patches"] if p["kind"] == "B-span"]
    hooks = [int(p["va"], 16) for p in des["patches"] if p["kind"] == "S-hook"]
    assert len(ctrs) == 75 and len(spans) == 7 and len(hooks) == 4

    l36 = HELPER_C2 / "libJit_c2_level36_cineei2_c2_v1.so"
    l37 = HELPER_C2 / "libJit_c2_level37_cineei2_c2_v1.so"
    l38 = HELPER_C2 / "libJit_c2_level38_cineei2_c2_v1.so"

    maps_text = (
        f"{E.BASE:x}-{E.BASE + 0x51a7000:x} r-xp 00000000 b3:0f 1234 /lib/appFw.so\n"
        f"{E.BASE + 0x51b7000:x}-{E.BASE + 0x5f64000:x} rw-p 051a7000 b3:0f 1234 /lib/appFw.so\n"
        f"{E.BASE + 0x5f64000:x}-{E.BASE + 0x98b0000:x} rw-p 00000000 00:00 0 \n"
    )
    base = E.SparseProcess(z, maps_text)

    # Seed realistic stock HAITA counters (mix of 1, 2, 0) & greyed cells (1 for hidden, 0 for already visible)
    zero_ctr_idxs = {0, 10}
    for i, cva in enumerate(ctrs):
        val = 0 if i in zero_ctr_idxs else (2 if i % 7 == 0 else 1)
        base.write(E.BASE + cva, struct.pack("<I", val))
    for sv, sl in spans:
        if sv == 0x7E6E494:
            # 0x494 parent=0, 0x495 OFF=0, 0x496 FLEX=0, 0x497 CINE_EI_QUICK=1
            base.write(E.BASE + sv, b"\x00\x00\x00\x01")
        else:
            base.write(E.BASE + sv, b"\x01" * sl)
    # Seed PU_PTR_VA -> 0x07e6e480 inside .bss
    PU_OBJ_VA = 0x07E6E480
    base.write(E.BASE + PU_PTR_VA, struct.pack("<Q", E.BASE + PU_OBJ_VA))

    start = base.snap()
    ok_cnt = [0, 0]
    def check(cond: bool, msg: str):
        ok_cnt[0 if cond else 1] += 1
        print(("PASS  " if cond else "FAIL  ") + msg)

    # 1. Level 36 read-only
    p = base.clone()
    r = E.run_elf_ctor(l36, p)
    check(r["mem_flags"] == [E.O_RDONLY] and not r["writes"] and "== level 36 verdict: READY:" in r["text"],
          "level 36 read-only at stock: READY, zero writes")

    # 2. Level 37 apply
    p = base.clone()
    r = E.run_elf_ctor(l37, p)
    check("DONE: every site holds the target bytes (apply)" in r["text"], "level 37 apply: DONE")
    last_4_vas = [w[0] - E.BASE for w in r["writes"][-4:]]
    check(last_4_vas == hooks, f"level 37 apply: 4 hook words written LAST ({[hex(x) for x in last_4_vas]})")
    # Check counters: zero_ctr_idxs stayed 0, others decremented by 1
    ctr_ok = True
    for i, cva in enumerate(ctrs):
        want = 0 if i in zero_ctr_idxs else (1 if i % 7 == 0 else 0)
        got = struct.unpack("<I", p.read(E.BASE + cva, 4))[0]
        if got != want:
            ctr_ok = False
    check(ctr_ok, "level 37 apply: 73 active counters lowered by 1, 2 zero counters left untouched")
    check(p.read(E.BASE + 0x7E6E494, 5) == b"\x00\x00\x00\x00\x00", "level 37 apply: 0x585 cells all 0")
    applied = p.clone()

    # 3. Level 36 applied -> APPLIED; level 37 re-apply -> NOTHING TO DO
    r = E.run_elf_ctor(l36, p)
    check("== level 36 verdict: APPLIED:" in r["text"] and not r["writes"], "level 36 after apply: APPLIED")
    r = E.run_elf_ctor(l37, p)
    check("NOTHING TO DO:" in r["text"] and not r["writes"], "level 37 re-apply: NOTHING TO DO")

    # 4. Simulate active Cine EI (RAM_LOG=3, PU=3) then level 38 putback -> clamps <=1 & restores bit-for-bit
    p.write(E.BASE + RAM_LOG_VA, struct.pack("<I", 3))
    p.write(E.BASE + PU_OBJ_VA, struct.pack("<I", 3))
    r = E.run_elf_ctor(l38, p)
    check("DONE: every site holds the target bytes (put back)" in r["text"], "level 38 put back: DONE")
    check(struct.unpack("<I", p.read(E.BASE + RAM_LOG_VA, 4))[0] == 1
          and struct.unpack("<I", p.read(E.BASE + PU_OBJ_VA, 4))[0] == 1,
          "level 38 put back: clamped RAM_LOG_VA and PU_PTR target from 3 -> 1")
    # Hook words restored right after RAM_LOG/PU clamps, BEFORE cell/counter restores
    write_vas = [w[0] - E.BASE for w in r["writes"]]
    idx_h0 = write_vas.index(hooks[0])
    check(write_vas[idx_h0:idx_h0 + 4] == hooks and all(v in (RAM_LOG_VA, PU_OBJ_VA) for v in write_vas[:idx_h0]),
          "level 38 put back: clamped live Log Shooting first, then restored 4 hook words BEFORE cells/counters")
    # Reset the 2 clamped words back to 0 to verify bit-exact restore of all other bytes
    p.write(E.BASE + RAM_LOG_VA, struct.pack("<I", 0))
    p.write(E.BASE + PU_OBJ_VA, struct.pack("<I", 0))
    check(not E.diff_snaps(start, p.snap(), proc=base),
          "level 38 put back: every patched site, counter, cell flag, and undo area matches stock bit-for-bit")
    r = E.run_elf_ctor(l38, p)
    check("NOTHING TO DO:" in r["text"] and not r["writes"], "level 38 at stock: NOTHING TO DO")

    # 5. Refusals & rollback
    q = base.clone(); q.write(E.BASE + 0x0, b"\x00" * 4); qb = q.snap()
    rr = E.run_elf_ctor(l37, q)
    check("!! refused:" in rr["text"] and not rr["writes"] and not E.diff_snaps(qb, q.snap(), proc=base),
          "apply refuses corrupted ELF header guard: nothing written")

    q = base.clone(); q.write(E.BASE + ctrs[5], struct.pack("<I", 4)); qb = q.snap()
    rr = E.run_elf_ctor(l37, q)
    check("!! refused:" in rr["text"] and not rr["writes"] and not E.diff_snaps(qb, q.snap(), proc=base),
          "apply refuses counter > CTR_MAX_OLD (4): nothing written")

    q = base.clone(); q.write(E.BASE + spans[0][0] + 3, b"\x02"); qb = q.snap()
    rr = E.run_elf_ctor(l37, q)
    check("!! refused:" in rr["text"] and not rr["writes"] and not E.diff_snaps(qb, q.snap(), proc=base),
          "apply refuses cell byte > 1 (2): nothing written")

    q = base.clone(); q.write(E.BASE + UNDO_VA, b"DIRTY"); qb = q.snap()
    rr = E.run_elf_ctor(l37, q)
    check("!! refused:" in rr["text"] and not rr["writes"] and not E.diff_snaps(qb, q.snap(), proc=base),
          "apply refuses non-empty invalid undo area: nothing written")

    q = base.clone()
    rr = E.run_elf_ctor(l37, q, fail_writes={120})
    check("NOT DONE: a step failed" in rr["text"] and not E.diff_snaps(start, q.snap(), proc=base),
          "apply fault on write 120 rolls back all 119 prior writes bit-for-bit")

    q = base.clone()
    rr = E.run_elf_ctor(l37, q, fail_writes={120, 121})
    check("!! UNDO INCOMPLETE" in rr["text"], "apply fail + failed undo reports UNDO INCOMPLETE")

    # 6. Real-binary Unicorn execution of hooks and predicates
    run_hook_suite(z, applied, check)

    print(f"\nSUMMARY: {ok_cnt[0]} passed, {ok_cnt[1]} failed")
    if ok_cnt[1]:
        raise SystemExit(1)
    print("ALL PASS")


if __name__ == "__main__":
    main()
