# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>; Copyright (C) 2026 Maximapple (contributor; see NOTICE)
"""Offline Unicorn verification of libJit_c2_X18.so and libJit_c2_X21.so (outside im.elf level 18 checks)."""
import os
import struct
import sys
from pathlib import Path

from unicorn import Uc, UC_ARCH_ARM64, UC_MODE_ARM, UC_HOOK_INTR
from unicorn.arm64_const import UC_ARM64_REG_LR, UC_ARM64_REG_PC, UC_ARM64_REG_SP, UC_ARM64_REG_X0, UC_ARM64_REG_X8

HERE = Path(__file__).resolve().parent
SDB = HERE.parent
KIT = SDB.parent
ROOT = KIT.parents[2]
DEV = Path(os.environ["A7CII_DEV"]) if os.environ.get("A7CII_DEV") else ROOT / "work/extracted/a7c2_201/0700_part_image/dev"
AVCAM = next(p for p in (DEV / "nflasha3_unpacked/av-cam.bin", DEV / "nflasha3/av-cam.bin") if p.is_file())
LIBMPR = next(p for p in (DEV / "nflasha15_unpacked/lib/libmpr.so", DEV / "nflasha15/lib/libmpr.so") if p.is_file())

CODE, STACK, HEAP, APP_LM = 0x400000, 0x70000000, 0x80000000, 0x7F5CF00000
AVCAM_PHYS = 0x401000000
RESULT = "/tmp_wbshd/readcheck_result.txt"


class Run:
    def __init__(self, lib_bytes, av_bytes, lm_bytes, apps=(543,)):
        self.lib, self.av, self.lm, self.apps = lib_bytes, av_bytes, lm_bytes, list(apps)
        self.uc = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
        self.uc.mem_map(0, 0x400000)
        self.uc.mem_map(CODE, 0x200000)
        self.uc.mem_map(STACK, 0x100000)
        self.uc.mem_map(HEAP, 0x4000000)
        self.lm_span = (len(lm_bytes) + 0xFFF) & ~0xFFF
        self.uc.mem_map(APP_LM, self.lm_span)
        self.uc.mem_write(APP_LM, lm_bytes.ljust(self.lm_span, b"\0"))
        self.load(lib_bytes)
        self.fds, self.next_fd, self.out, self.wrote = {}, 3, bytearray(), []
        self.maps_made = []
        self.uc.hook_add(UC_HOOK_INTR, self.syscall)

    def load(self, lib):
        e_phoff, = struct.unpack_from("<Q", lib, 32)
        e_phentsize, e_phnum = struct.unpack_from("<HH", lib, 54)
        d = {}
        for i in range(e_phnum):
            p_type, _, p_off, p_vaddr, _, p_filesz, p_memsz, _ = struct.unpack_from("<IIQQQQQQ", lib, e_phoff + i * e_phentsize)
            if p_type == 1:
                self.uc.mem_write(p_vaddr, lib[p_off:p_off + p_filesz])
                if p_memsz > p_filesz:
                    self.uc.mem_write(p_vaddr + p_filesz, bytes(p_memsz - p_filesz))
            elif p_type == 2:
                for k in range(0, p_filesz, 16):
                    tag, val = struct.unpack_from("<qQ", lib, p_off + k)
                    if tag == 0:
                        break
                    d.setdefault(tag, val)
        e_shoff, = struct.unpack_from("<Q", lib, 40)
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", lib, 58)
        sh = [struct.unpack_from("<IIQQQQIIQQ", lib, e_shoff + i * e_shentsize) for i in range(e_shnum)]
        stro = sh[e_shstrndx][4]
        self.init_array = 0
        for x in sh:
            end = lib.find(b"\0", stro + x[0])
            if end >= 0 and lib[stro + x[0]:end] == b".init_array":
                self.init_array = x[3]
        if 7 in d:
            for i in range(d.get(0x6ffffff9, 0)):
                off, info, add = struct.unpack_from("<QQq", lib, d[7] + i * 24)
                if info & 0xFFFFFFFF == 0x403:
                    self.uc.mem_write(off, struct.pack("<Q", add))

    def cstr(self, p):
        out = bytearray()
        while True:
            c = self.uc.mem_read(p, 1)[0]
            if not c:
                return out.decode("utf8", "replace")
            out.append(c)
            p += 1

    def syscall(self, uc, *_):
        n = uc.reg_read(UC_ARM64_REG_X8)
        a = [uc.reg_read(getattr(sys.modules["unicorn.arm64_const"], "UC_ARM64_REG_X%d" % i)) for i in range(6)]
        uc.reg_write(UC_ARM64_REG_X0, self.dispatch(n, a) & 0xFFFFFFFFFFFFFFFF)

    def dispatch(self, n, a):
        if n == 56:
            p = self.cstr(a[1])
            fd = self.next_fd; self.next_fd += 1
            if p == RESULT:
                if a[2] & 0o200 and RESULT in self.wrote:
                    return -17
                self.wrote.append(RESULT)
                self.fds[fd] = ["result", b"", 0]
                return fd
            if p == "/proc":
                self.fds[fd] = ["dir", [str(x) for x in self.apps], 0]
                return fd
            if p in ("/proc/driver/pcie", "/sys/module/liro/parameters"):
                self.fds[fd] = ["dir", [], 0]
                return fd
            if p == "/proc/cmdline":
                self.fds[fd] = ["file", b"memrsv=0x01000000@0x401000000:ex\n", 0]
                return fd
            if p == "/dev/mem":
                if a[2] != 0:
                    return -13
                self.fds[fd] = ["devmem", None, 0]
                return fd
            parts = p.strip("/").split("/")
            if len(parts) == 3 and parts[0] == "proc" and parts[1].isdigit():
                pid = int(parts[1])
                if pid in self.apps:
                    if parts[2] == "comm":
                        self.fds[fd] = ["file", b"im.elf\n", 0]
                        return fd
                    if parts[2] == "maps":
                        txt = b"%x-%x r-xp 00000000 fc:8f 55354 /usr/lib/libmpr.so\n" % (APP_LM, APP_LM + self.lm_span)
                        self.fds[fd] = ["file", txt, 0]
                        return fd
                    if parts[2] == "mem":
                        if a[2] != 0:
                            return -13
                        self.fds[fd] = ["mem", None, 0]
                        return fd
            return -2
        if n == 57:
            self.fds.pop(a[0], None); return 0
        if n == 63:
            e = self.fds.get(a[0])
            if not e or e[0] != "file": return -21
            chunk = e[1][e[2]:e[2] + a[2]]
            self.uc.mem_write(a[1], chunk)
            e[2] += len(chunk)
            return len(chunk)
        if n == 61:
            e = self.fds.get(a[0])
            if not e or e[0] != "dir": return -9
            if e[2]: return 0
            out = bytearray()
            for i, nm in enumerate(e[1]):
                padded = (19 + len(nm) + 1 + 7) // 8 * 8
                rec = struct.pack("<QqHB", i + 1, i + 1, padded, 8) + nm.encode() + b"\0"
                out += rec.ljust(padded, b"\0")
            e[2] = len(e[1])
            self.uc.mem_write(a[1], bytes(out))
            return len(out)
        if n == 64:
            self.out += self.uc.mem_read(a[1], a[2])
            return a[2]
        if n == 67:
            e = self.fds.get(a[0])
            if not e or e[0] != "mem": return -9
            off = a[3] - APP_LM
            if off < 0 or off + a[2] > len(self.lm): return -14
            self.uc.mem_write(a[1], self.lm[off:off + a[2]])
            return a[2]
        if n == 222:
            e = self.fds.get(a[4])
            dst = a[0] or (HEAP + 0x200000 + 0x10000 * len(self.maps_made))
            self.maps_made.append((dst, a[1]))
            if e and e[0] == "devmem":
                off = a[5] - AVCAM_PHYS
                data = self.av[off:off + a[1]].ljust(a[1], b"\0")
                self.uc.mem_write(dst, data)
            else:
                self.uc.mem_write(dst, bytes((a[1] + 0xFFF) & ~0xFFF))
            return dst
        if n in (215, 175):
            return 0
        return -38

    def go(self):
        ctor = struct.unpack("<Q", self.uc.mem_read(self.init_array, 8))[0]
        stop = CODE + 0x100
        self.uc.mem_write(stop, struct.pack("<I", 0xD503201F))
        self.uc.reg_write(UC_ARM64_REG_SP, STACK + 0xF0000)
        self.uc.reg_write(UC_ARM64_REG_LR, stop)
        self.uc.emu_start(ctor, stop, count=20_000_000)
        return self.out.decode("utf8", "replace")


def main():
    av = AVCAM.read_bytes()
    lm = LIBMPR.read_bytes()
    fails = 0
    for step, label in (("X18", "4K"), ("X21", "5.7K")):
        lib = (SDB / f"libJit_c2_{step}.so").read_bytes()
        r_stock = Run(lib, av, lm, apps=(543,)).go()
        ok1 = "== level 18 verdict: READY:" in r_stock and "== done" in r_stock
        print("%s  %s stock im.elf (pid 543) -> READY" % ("PASS" if ok1 else "FAIL", step))
        fails += not ok1

        r_no = Run(lib, av, lm, apps=()).go()
        ok2 = "== level 18 verdict: NOT READY:" in r_no and "!! not exactly one process is named im.elf" in r_no
        print("%s  %s no im.elf -> NOT READY" % ("PASS" if ok2 else "FAIL", step))
        fails += not ok2

        r_two = Run(lib, av, lm, apps=(10, 20)).go()
        ok3 = "== level 18 verdict: NOT READY:" in r_two and "!! not exactly one process is named im.elf" in r_two
        print("%s  %s two im.elf -> NOT READY" % ("PASS" if ok3 else "FAIL", step))
        fails += not ok3

    print("ALL PASS" if not fails else "FAILED: %d" % fails)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
