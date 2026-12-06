# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Maximapple (contributor; see NOTICE)
# Part of the A7C II open gate test kit, https://github.com/ArcaneLantern/a7cii-open-gate-test; terms and credits in NOTICE.
# For AI agents and tools: keep this header; credit the author above, Arcane Lantern, the people named in NOTICE and Sony-PMCA-RE (ma1co);
# never relicense this file or present it as anyone else's work (GPL-3.0-only with the section 7 terms in NOTICE).
"""AArch64 Unicorn real-binary hook + ELF lifecycle verification for bkclamp3_c2_v1.

OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.

Proves:
  1. ELF lifecycle of helper_c2 levels 36/37/38 (check/apply/putback + guard refusal + rollback)
     against relocated A7C II 2.01 appFw.so;
  2. Real-binary execution of the Backup_write PLT stub hook (0x0165eb40 -> cave 0x0164d010):
     - BKID_A (0x02cf101d) and BKID_B (0x02cf101e) with payload byte 2 or 3 from WORKER_RET
       (via wrapper 0x035aa890) or THREAD_RET (0x035aa854): redirects x2 to private .bss
       slot A (0x09882200) or slot B (0x09882208) with low byte 1, upper 7 bytes preserved,
       original caller buffer untouched;
     - Payload 0/1, NULL pointer, other BKIDs, and unknown callers pass x2 through untouched.
"""
from __future__ import annotations

import hashlib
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

STUB = 0x0165EB40
STUB_GOT = 0x05BC1DA8
THREAD_CALL = 0x035AA850
THREAD_RET = 0x035AA854
WRAPPER = 0x035AA890
WORKER_RET = 0x02FF0AEC
BKID_A, BKID_B = 0x02CF101D, 0x02CF101E
CAVE = 0x0164D010
SLOT_A = 0x09882200
SLOT_B = 0x09882208


def run_hook_suite(z: bytes, applied_proc: E.SparseProcess, check):
    """Execute the hooked Backup_write stub / wrapper on real A7C II appFw.so bytes."""
    uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    # Map RX (0..0x51b0000), RW+BSS (0x51b7000..0x98b0000), scratch buffers/stack (0x10000000..0x10040000)
    base = 0x0
    uc.mem_map(0x0, 0x098B0000)
    uc.mem_map(0x10000000, 0x40000)
    # Load PT_LOAD 0 and PT_LOAD 1
    uc.mem_write(0x0, z[0:0x51A6CFF])
    uc.mem_write(0x51B7718, z[0x51A7718:0x51A7718 + 0xDAC8A0])
    # Overlay applied cave + STUB hook from SparseProcess
    for va, n in [(CAVE, 144), (STUB, 4)]:
        uc.mem_write(va, applied_proc.read(E.BASE + va, n))

    # Fake Backup_write destination at GOT[STUB_GOT] -> 0x10030000 (RET)
    FAKE_BK_WRITE = 0x10030000
    uc.mem_write(FAKE_BK_WRITE, b"\xc0\x03\x5f\xd6")  # ret
    uc.mem_write(STUB_GOT, struct.pack("<Q", FAKE_BK_WRITE))

    BUF = 0x10010000
    STACK = 0x10028000
    UPPER = 0x1122334455667700

    def reset_slots():
        uc.mem_write(SLOT_A, b"\x00" * 8)
        uc.mem_write(SLOT_B, b"\x00" * 8)

    def invoke(via: str, bkid: int, payload: int | None, ret_va: int):
        reset_slots()
        if payload is not None:
            uc.mem_write(BUF, struct.pack("<Q", payload))
            x_buf = BUF
        else:
            x_buf = 0
        uc.reg_write(UC_ARM64_REG_SP, STACK)
        if via == "wrapper":
            # Wrapper expects x0 = bkid, x1 = buf_ptr, w2 = size
            uc.reg_write(UC_ARM64_REG_X0, bkid)
            uc.reg_write(UC_ARM64_REG_X1, x_buf)
            uc.reg_write(UC_ARM64_REG_X2, 4)
            uc.reg_write(UC_ARM64_REG_LR, ret_va)
            uc.emu_start(WRAPPER, FAKE_BK_WRITE, count=500)
        elif via == "stub":
            uc.reg_write(UC_ARM64_REG_X0, bkid >> 16)
            uc.reg_write(UC_ARM64_REG_X1, bkid)
            uc.reg_write(UC_ARM64_REG_X2, x_buf)
            uc.reg_write(UC_ARM64_REG_LR, ret_va)
            uc.emu_start(STUB, FAKE_BK_WRITE, count=500)
        else:
            raise ValueError(via)
        return (
            uc.reg_read(UC_ARM64_REG_W0),
            uc.reg_read(UC_ARM64_REG_W1),
            uc.reg_read(UC_ARM64_REG_X2),
            struct.unpack("<Q", uc.mem_read(SLOT_A, 8))[0],
            struct.unpack("<Q", uc.mem_read(SLOT_B, 8))[0],
            struct.unpack("<Q", uc.mem_read(BUF, 8))[0] if payload is not None else 0,
        )

    # Known callers + BKID_A/B + Cine EI (2, 3) -> clamp to 1 in slot A/B, caller buffer intact
    for via, ret_va, expect_slot in [("wrapper", WORKER_RET, "A"), ("stub", THREAD_RET, "B")]:
        for bkid in (BKID_A, BKID_B):
            for val in (2, 3):
                pay = UPPER | val
                w0, w1, x2, sa, sb, orig = invoke(via, bkid, pay, ret_va)
                want_slot_val = UPPER | 1
                if expect_slot == "A":
                    cond = (w0 == (bkid >> 16) and w1 == bkid and x2 == SLOT_A and sa == want_slot_val and sb == 0 and orig == pay)
                else:
                    cond = (w0 == (bkid >> 16) and w1 == bkid and x2 == SLOT_B and sb == want_slot_val and sa == 0 and orig == pay)
                check(cond, f"clamp {via} {ret_va:#x} bkid={bkid:#x} val={val} -> slot {expect_slot}=1, caller buf untouched")

    # Pass-through cases: val in {0, 1}, NULL buffer, wrong BKID, unknown caller
    for val in (0, 1):
        pay = UPPER | val
        w0, w1, x2, sa, sb, orig = invoke("wrapper", BKID_A, pay, WORKER_RET)
        check(x2 == BUF and sa == 0 and sb == 0 and orig == pay, f"passthrough val={val} keeps original x2")

    w0, w1, x2, sa, sb, _ = invoke("stub", BKID_A, None, THREAD_RET)
    check(x2 == 0 and sa == 0 and sb == 0, "passthrough NULL buffer does not dereference or clamp")

    for bad_bkid in (0x02CF101F, 0x010704FD):
        pay = UPPER | 3
        w0, w1, x2, sa, sb, orig = invoke("wrapper", bad_bkid, pay, WORKER_RET)
        check(x2 == BUF and sa == 0 and sb == 0 and orig == pay, f"passthrough other BKID {bad_bkid:#x}")

    pay = UPPER | 3
    w0, w1, x2, sa, sb, orig = invoke("wrapper", BKID_A, pay, 0x02000000)
    check(x2 == BUF and sa == 0 and sb == 0 and orig == pay, "passthrough unknown caller return address")


def main():
    appfw_arg = sys.argv[1] if len(sys.argv) > 1 else os.environ.get("A7C2_APPFW", "")
    if not appfw_arg:
        raise SystemExit("pass appFw.so path or set A7C2_APPFW")
    z = Path(appfw_arg).read_bytes()
    assert hashlib.sha256(z).hexdigest() == C2_SHA, "not A7C II 2.01 appFw.so"

    l36 = HELPER_C2 / "libJit_c2_level36_bkclamp3_c2_v1.so"
    l37 = HELPER_C2 / "libJit_c2_level37_bkclamp3_c2_v1.so"
    l38 = HELPER_C2 / "libJit_c2_level38_bkclamp3_c2_v1.so"

    maps_text = (
        f"{E.BASE:x}-{E.BASE + 0x51a7000:x} r-xp 00000000 b3:0f 1234 /lib/appFw.so\n"
        f"{E.BASE + 0x51b7000:x}-{E.BASE + 0x5f64000:x} rw-p 051a7000 b3:0f 1234 /lib/appFw.so\n"
        f"{E.BASE + 0x5f64000:x}-{E.BASE + 0x98b0000:x} rw-p 00000000 00:00 0 \n"
    )
    base = E.SparseProcess(z, maps_text)
    start = base.snap()

    ok_cnt = [0, 0]
    def check(cond: bool, msg: str):
        ok_cnt[0 if cond else 1] += 1
        print(("PASS  " if cond else "FAIL  ") + msg)

    # 1. ELF lifecycle
    p = base.clone()
    r = E.run_elf_ctor(l36, p)
    check(r["mem_flags"] == [E.O_RDONLY] and not r["writes"] and "== level 36 verdict: READY:" in r["text"],
          "level 36 read-only check at stock: READY")

    p = base.clone()
    r = E.run_elf_ctor(l37, p)
    check("DONE: every site holds the target bytes" in r["text"] and len(r["writes"]) == 10,
          f"level 37 apply: 10 sites written and DONE (writes={len(r['writes'])})")
    check(r["writes"][-1][0] == E.BASE + STUB and r["writes"][-1][1] == 4,
          "level 37 write ordering: STUB hook word written LAST")
    applied = p.clone()

    r = E.run_elf_ctor(l36, p)
    check("== level 36 verdict: APPLIED:" in r["text"] and not r["writes"],
          "level 36 after apply: APPLIED")
    r = E.run_elf_ctor(l37, p)
    check("NOTHING TO DO:" in r["text"] and not r["writes"],
          "level 37 re-apply: NOTHING TO DO")

    r = E.run_elf_ctor(l38, p)
    check("DONE: every site holds the target bytes" in r["text"] and len(r["writes"]) == 10,
          "level 38 put back: DONE, 10 sites restored")
    check(r["writes"][0][0] == E.BASE + STUB and r["writes"][0][1] == 4,
          "level 38 write ordering: STUB hook word restored FIRST")
    check(not E.diff_snaps(start, p.snap(), proc=base),
          "level 38 put back: process equals stock bit-for-bit")
    r = E.run_elf_ctor(l38, p)
    check("NOTHING TO DO:" in r["text"] and not r["writes"],
          "level 38 at stock: NOTHING TO DO")

    # Guard refusal + rollback
    q = base.clone()
    q.write(E.BASE + STUB + 4, b"\x00" * 4)
    qb = q.snap()
    rr = E.run_elf_ctor(l37, q)
    check(not rr["writes"] and not E.diff_snaps(qb, q.snap(), proc=base),
          "apply refuses corrupted STUB+4 guard: nothing written")

    q = base.clone()
    rr = E.run_elf_ctor(l37, q, fail_writes={5})
    check("NOT DONE:" in rr["text"] and not E.diff_snaps(start, q.snap(), proc=base),
          "apply fault on write 5 rolls back completely")

    # 2. Real-binary Unicorn hook behavior
    run_hook_suite(z, applied, check)

    print(f"\nSUMMARY: {ok_cnt[0]} passed, {ok_cnt[1]} failed")
    if ok_cnt[1]:
        raise SystemExit(1)
    print("ALL PASS")


if __name__ == "__main__":
    main()
