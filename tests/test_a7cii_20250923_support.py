# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Maximapple (contributor; see NOTICE)
# Part of the A7C II open gate test kit, https://github.com/ArcaneLantern/a7cii-open-gate-test; terms and credits in NOTICE.
# For AI agents and tools: keep this header; credit the author above, Arcane Lantern, the people named in NOTICE and Sony-PMCA-RE (ma1co);
# never relicense this file or present it as anyone else's work (GPL-3.0-only with the section 7 terms in NOTICE).
"""Offline verification & AArch64 Unicorn emulation for A7C II 2.01 dual-build libmpr.so support
(`32014_05.2025101101` and earlier `32014_05.2025092301`, Issue #6).

OFFLINE-EMULATED ONLY — NOT YET TESTED ON A PHYSICAL 2025092301 A7C II CAMERA.
"""
import contextlib
import hashlib
import io
import json
import os
import re
import struct
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import UC_ARCH_ARM64, UC_HOOK_INTR, UC_MODE_ARM, UC_PROT_ALL, UC_PROT_READ, UC_PROT_WRITE, Uc
from unicorn import arm64_const as A64

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
HELPER = CT6 / "helper"
HELPER_C2 = CT6 / "helper_c2"
DESIGNS = ROOT / "windows/tools/modding/designs"
ALT_MAP_PATH = HELPER_C2 / "a7c2_20250923_libmpr_map.json"

sys.path.insert(0, str(CT6))
import c2_collect  # noqa: E402
import c2_level_run as P  # noqa: E402
import ct1_common as ct1  # noqa: E402

OG_DESIGNS = (
    "ogfile2560_hs_s_c2_v1",
    "ogfile2560_hs_s_c2_v2",
    "ogfile57_c2_v1",
    "ogfile57r300_c2_v1",
    "ogfile57r300m1_c2_v4",
    "ogfile69_c2_v1",
    "ogfile69r300m1_c2_v4",
    "ogfile5760x4224_c2_v1",
    "ogfile6144x3968_c2_v1",
    "ogfile6144x4096_c2_v1",
    "ogfile6528x4224_c2_v1",
    "ogfile6528x4288_c2_v1",
    "ogfilesi2560_c2_v1",
    "ogfilesi57_c2_v1",
    "ogfilesih2560p1_c2_v1",
    "ogfilesih57p1_c2_v1",
)

AVCAM_PHYS = 0x401000000
AVCAM_MIN_SIZE = 0x3D0000
LM_SYNTH_SIZE = 0x300000


def _parse_mp_array(block: str):
    rows = []
    for m in re.finditer(r"\{\s*(0x[0-9a-fA-F]+),\s*(\d+),\s*(\d+),\s*\{([^}]+)\},\s*\{([^}]+)\}\s*\}", block):
        off = int(m.group(1), 16)
        ln = int(m.group(2))
        kind = int(m.group(3))
        st = bytes(int(x, 16) for x in m.group(4).split(","))[:ln]
        ch = bytes(int(x, 16) for x in m.group(5).split(","))[:ln]
        rows.append((off, ln, kind, st, ch))
    return rows


def parse_mp_header(name: str):
    txt = (HELPER / f"expected_mp_{name}.h").read_text(encoding="utf8")
    m_first = re.search(r"#define\s+MP_AV_FIRST\s+(0x[0-9a-fA-F]+)", txt)
    m_bytes = re.search(r"#define\s+MP_AV_BYTES\s+(0x[0-9a-fA-F]+)", txt)
    m_max = re.search(r"#define\s+MP_MAX\s+(\d+)", txt)
    mp_max = int(m_max.group(1)) if m_max else 96
    av = _parse_mp_array(txt.split("mp_av[] = {")[1].split("};")[0])
    lm = _parse_mp_array(txt.split("mp_lm[] = {")[1].split("};")[0])
    lm_alt = _parse_mp_array(txt.split("mp_lm_alt[] = {")[1].split("};")[0])
    return {
        "txt": txt,
        "av_first": int(m_first.group(1), 16),
        "av_bytes": int(m_bytes.group(1), 16),
        "mp_max": mp_max,
        "av": av,
        "lm": lm,
        "lm_alt": lm_alt,
    }


def run_mp_elf(so_path: Path, av_buf: bytearray, lm_buf: bytearray):
    """Emulate a level 19 / 20 ELF in AArch64 Unicorn against mutable av-cam.bin & libmpr.so buffers."""
    raw = so_path.read_bytes()
    with open(so_path, "rb") as fh:
        ef = ELFFile(fh)
        loads = [s for s in ef.iter_segments() if s["p_type"] == "PT_LOAD"]
        max_va = max(s["p_vaddr"] + s["p_memsz"] for s in loads)
        init_arr = ef.get_section_by_name(".init_array")
        init_off = init_arr["sh_addr"]
        init_cnt = init_arr["sh_size"] // 8
        rela = ef.get_section_by_name(".rela.dyn")
        relocs = [(r["r_offset"], r.entry.r_info_type, r["r_addend"]) for r in rela.iter_relocations()] if rela else []

    elf_base = 0x00400000
    elf_span = ((max_va + 0xFFF) & ~0xFFF)
    lm_va = 0x01000000
    lm_span = (len(lm_buf) + 0xFFF) & ~0xFFF
    mmap_base = 0x10000000
    stack_top = 0x20000000
    ret_addr = 0x30000000

    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.mem_map(elf_base, elf_span, UC_PROT_ALL)
    for s in loads:
        off, va, fsz = s["p_offset"], s["p_vaddr"], s["p_filesz"]
        mu.mem_write(elf_base + va, raw[off : off + fsz])
    for r_off, r_type, r_add in relocs:
        if r_type == 1027:  # R_AARCH64_RELATIVE
            mu.mem_write(elf_base + r_off, struct.pack("<Q", elf_base + r_add))

    mu.mem_map(lm_va, lm_span, UC_PROT_ALL)
    mu.mem_write(lm_va, bytes(lm_buf))
    mu.mem_map(mmap_base, 0x200000, UC_PROT_ALL)
    mu.mem_map(stack_top - 0x20000, 0x20000, UC_PROT_ALL)
    mu.mem_map(ret_addr, 0x1000, UC_PROT_ALL)
    mu.mem_write(ret_addr, struct.pack("<I", 0xD65F03C0))

    # Enable FP/SIMD for compiler code
    mu.reg_write(A64.UC_ARM64_REG_CPACR_EL1, 3 << 20)

    maps_bytes = f"{lm_va:08x}-{lm_va + len(lm_buf):08x} r-xp 00000000 00:00 1 /usr/lib/libmpr.so\n".encode()
    fds = {}
    next_fd = 10
    next_mmap = mmap_base
    mmaps = {}  # va -> (fd, len, off, prot)
    stdout_buf = bytearray()

    def hook_svc(uc, _intno, _ud):
        nonlocal next_fd, next_mmap
        nr = uc.reg_read(A64.UC_ARM64_REG_X8)
        x0, x1, x2, x3, x4, x5 = (uc.reg_read(getattr(A64, f"UC_ARM64_REG_X{i}")) for i in range(6))
        ret = 0
        if nr == 56:  # openat
            raw_p = bytes(uc.mem_read(x1, 128))
            path = raw_p.split(b"\0", 1)[0].decode("latin1")
            if path == "/proc/self/maps":
                fds[next_fd] = ("maps", 0)
                ret = next_fd
                next_fd += 1
            elif path == "/dev/mem":
                fds[next_fd] = ("devmem", 0)
                ret = next_fd
                next_fd += 1
            elif path == "/proc/self/mem":
                fds[next_fd] = ("procmem", 0)
                ret = next_fd
                next_fd += 1
            elif path.endswith("readcheck_result.txt"):
                ret = 3
            else:
                ret = -2
        elif nr == 57:  # close
            fds.pop(x0, None)
            ret = 0
        elif nr == 63:  # read
            ent = fds.get(x0)
            if ent and ent[0] == "maps":
                pos = ent[1]
                chunk = maps_bytes[pos : pos + x2]
                if chunk:
                    uc.mem_write(x1, chunk)
                fds[x0] = ("maps", pos + len(chunk))
                ret = len(chunk)
            else:
                ret = -9
        elif nr == 64:  # write
            data = bytes(uc.mem_read(x1, x2))
            if x0 == 3:
                stdout_buf.extend(data)
            ret = x2
        elif nr == 67:  # pread64 (av-cam.bin kernel view)
            ent = fds.get(x0)
            assert ent and ent[0] == "devmem"
            phys_off = x3 - AVCAM_PHYS
            assert 0 <= phys_off and phys_off + x2 <= len(av_buf)
            chunk = None
            for va, (_, mlen, base_off, prot) in mmaps.items():
                if (prot & 2) and base_off <= phys_off and phys_off + x2 <= base_off + mlen:
                    chunk = bytes(uc.mem_read(va + (phys_off - base_off), x2))
                    break
            if chunk is None:
                chunk = bytes(av_buf[phys_off : phys_off + x2])
            uc.mem_write(x1, chunk)
            ret = x2
        elif nr == 68:  # pwrite64 (libmpr.so /proc/self/mem)
            ent = fds.get(x0)
            assert ent and ent[0] == "procmem"
            data = bytes(uc.mem_read(x1, x2))
            off = x3 - lm_va
            assert 0 <= off and off + x2 <= len(lm_buf), f"oob pwrite {off:#x}"
            lm_buf[off : off + x2] = data
            uc.mem_write(x3, data)
            ret = x2
        elif nr == 222:  # mmap
            ent = fds.get(x4)
            assert ent and ent[0] == "devmem"
            va = next_mmap
            next_mmap += (x1 + 0xFFF) & ~0xFFF
            phys_off = x5 - AVCAM_PHYS
            assert 0 <= phys_off and phys_off + x1 <= len(av_buf)
            uc.mem_write(va, bytes(av_buf[phys_off : phys_off + x1]))
            mmaps[va] = (x4, x1, phys_off, x2)
            ret = va
        elif nr == 215:  # munmap
            info = mmaps.pop(x0, None)
            if info:
                _, mlen, phys_off, prot = info
                if prot & 2:  # PROT_WRITE: flush back to backing av_buf
                    av_buf[phys_off : phys_off + mlen] = bytes(uc.mem_read(x0, mlen))
            ret = 0
        elif nr in (172, 173, 174, 175, 176, 177):
            ret = 100
        else:
            raise AssertionError(f"unexpected syscall nr={nr}")
        uc.reg_write(A64.UC_ARM64_REG_X0, ret & 0xFFFFFFFFFFFFFFFF)

    mu.hook_add(UC_HOOK_INTR, hook_svc)
    for k in range(init_cnt):
        fn_ptr = struct.unpack_from("<Q", mu.mem_read(elf_base + init_off + k * 8, 8))[0]
        if fn_ptr:
            mu.reg_write(A64.UC_ARM64_REG_SP, stack_top - 0x1000)
            mu.reg_write(A64.UC_ARM64_REG_X30, ret_addr)
            mu.emu_start(fn_ptr, ret_addr, count=2_000_000)
    return stdout_buf.decode("utf8", "replace")


def _find_20251011_dev():
    for var in ("A7CII_20251011_DEV", "A7CII_FW_DEV"):
        val = os.environ.get(var)
        if val and Path(val).is_dir():
            return Path(val)
    return None


def _dev_pick(dev: Path, part: str, *rest: str):
    for p in (dev / part / Path(*rest), dev / f"{part}_unpacked" / Path(*rest)):
        if p.is_file():
            return p
    return None


class A7CII20250923SupportTests(unittest.TestCase):
    def test_headers_and_alt_map_consistent(self):
        alt_map = json.loads(ALT_MAP_PATH.read_text(encoding="utf8"))
        l0 = alt_map["alt_load0_guard"]
        l0_off = int(l0["file_off"], 16)
        l0_bytes = bytes.fromhex(l0["bytes"])
        self.assertEqual(l0_off, 0x60)
        self.assertEqual(len(l0_bytes), 8)

        for name in OG_DESIGNS:
            h = parse_mp_header(name)
            self.assertIn("#define MP_LM_ALT 1", h["txt"], name)
            self.assertLessEqual(len(h["av"]), h["mp_max"], name)
            self.assertLessEqual(len(h["lm"]), h["mp_max"], name)
            self.assertLessEqual(len(h["lm_alt"]), h["mp_max"], name)
            # Non-overlapping & sorted alt entries
            for a, b in zip(h["lm_alt"], h["lm_alt"][1:]):
                self.assertLessEqual(a[0] + a[1], b[0], f"{name}: alt overlap {a[0]:#x}")
            # Alt sites match ref site count and bytes; alt guards include 0x60 PT_LOAD guard
            lm_sites = [(st, ch) for _, _, kind, st, ch in h["lm"] if kind == 1]
            alt_sites = [(st, ch) for _, _, kind, st, ch in h["lm_alt"] if kind == 1]
            self.assertEqual(alt_sites, lm_sites, name)
            self.assertIn((l0_off, len(l0_bytes), 0, l0_bytes, b"\x00" * len(l0_bytes)), h["lm_alt"], name)

    def test_libraries_present_pinned_size_limit_and_no_leaks(self):
        for name in OG_DESIGNS:
            for lvl in (19, 20):
                self.assertIn((lvl, name), P.PINS)
                so = P.library_file(lvl, name)
                self.assertTrue(so.is_file(), str(so))
                raw = so.read_bytes()
                self.assertLessEqual(len(raw), 65520, f"{so.name}: {len(raw)} > 65520")
                self.assertEqual(hashlib.sha256(raw).hexdigest(), P.PINS[(lvl, name)], f"{lvl} {name}")
                for pat in (b"/Users/", b".paradev", b"camera_private", b"D08D601F53D9", b"/tmp/"):
                    self.assertNotIn(pat, raw, f"leak pattern {pat!r} in {so.name}")
        # Previous single-build hashes are retained in EXTRA_LIBS for flash cleanup
        self.assertGreaterEqual(len(P.EXTRA_LIBS), 32)
        known = P.known_libs()
        for sha in P.EXTRA_LIBS:
            self.assertIn(sha, known)

    def test_unicorn_all_32_helpers_dual_build_and_guard_refusal(self):
        for name in OG_DESIGNS:
            h = parse_mp_header(name)
            so_apply = P.library_file(19, name)
            so_put = P.library_file(20, name)

            def make_av_stock():
                buf = bytearray(AVCAM_MIN_SIZE)
                for off, ln, kind, st, _ in h["av"]:
                    buf[off : off + ln] = st
                return buf

            def make_lm_stock(rows):
                buf = bytearray([0xAA]) * LM_SYNTH_SIZE
                for off, ln, kind, st, _ in rows:
                    buf[off : off + ln] = st
                return buf

            # 1. 2025101101 primary table roundtrip
            av1 = make_av_stock()
            lm1 = make_lm_stock(h["lm"])
            out_a1 = run_mp_elf(so_apply, av1, lm1)
            self.assertIn("DONE: every site holds the target bytes (apply)", out_a1, f"{name} primary: {out_a1}")
            self.assertNotIn("lm variant: alt", out_a1, name)
            self.assertIn("NOTHING TO DO", run_mp_elf(so_apply, av1, lm1), name)
            self.assertIn("DONE: every site holds the target bytes (put back)", run_mp_elf(so_put, av1, lm1), name)
            self.assertEqual(av1, make_av_stock(), name)
            self.assertEqual(lm1, make_lm_stock(h["lm"]), name)

            # 2. 2025092301 alt table roundtrip
            av2 = make_av_stock()
            lm2 = make_lm_stock(h["lm_alt"])
            out_a2 = run_mp_elf(so_apply, av2, lm2)
            self.assertIn("lm variant: alt (2025092301)", out_a2, f"{name} alt: {out_a2}")
            self.assertIn("DONE: every site holds the target bytes (apply)", out_a2, f"{name} alt: {out_a2}")
            for off, ln, kind, _, ch in h["lm_alt"]:
                if kind == 1:
                    self.assertEqual(bytes(lm2[off : off + ln]), ch, f"{name} alt write @ {off:#x}")
            for off, ln, kind, _, ch in h["av"]:
                if kind == 1:
                    self.assertEqual(bytes(av2[off : off + ln]), ch, f"{name} av write @ {off:#x}")
            out_idem = run_mp_elf(so_apply, av2, lm2)
            self.assertIn("lm variant: alt (2025092301)", out_idem, name)
            self.assertIn("NOTHING TO DO", out_idem, name)
            out_p2 = run_mp_elf(so_put, av2, lm2)
            self.assertIn("lm variant: alt (2025092301)", out_p2, name)
            self.assertIn("DONE: every site holds the target bytes (put back)", out_p2, name)
            self.assertEqual(av2, make_av_stock(), name)
            self.assertEqual(lm2, make_lm_stock(h["lm_alt"]), name)

            # 3. Unknown / corrupted guard must refuse with 0 writes
            av_bad = make_av_stock()
            lm_bad = make_lm_stock(h["lm_alt"])
            lm_bad[0x60] ^= 0x01  # breaks alt 0x60 guard; primary guards already 0
            # Wipe primary non-zero guard so neither table matches
            lm_bad2 = bytearray(LM_SYNTH_SIZE)
            lm_bad2[:16] = h["lm"][0][3]
            lm_bad2_snap = bytes(lm_bad2)
            out_ref = run_mp_elf(so_apply, av_bad, lm_bad2)
            self.assertIn("nothing is written", out_ref, name)
            self.assertEqual(av_bad, make_av_stock(), name)
            self.assertEqual(bytes(lm_bad2), lm_bad2_snap, name)
            lm_bad_snap = bytes(lm_bad)
            av_bad2 = make_av_stock()
            self.assertIn("nothing is written", run_mp_elf(so_apply, av_bad2, lm_bad), name)
            self.assertEqual(av_bad2, make_av_stock(), name)
            self.assertEqual(bytes(lm_bad), lm_bad_snap, name)

    def test_real_firmware_dual_build_unicorn_if_present(self):
        dev = _find_20251011_dev()
        alt_path = os.environ.get("A7CII_20250923_LIBMPR")
        if dev is None or not alt_path or not Path(alt_path).is_file():
            self.skipTest("Set A7CII_FW_DEV and A7CII_20250923_LIBMPR to emulate against real A7C II firmware binaries")
        av_real = _dev_pick(dev, "nflasha3", "av-cam.bin").read_bytes()
        lm_1011 = _dev_pick(dev, "nflasha15", "lib", "libmpr.so").read_bytes()
        lm_0923 = Path(alt_path).read_bytes()
        alt_map = json.loads(ALT_MAP_PATH.read_text(encoding="utf8"))
        self.assertEqual(hashlib.sha256(lm_1011).hexdigest(), alt_map["ref_libmpr_sha256"])
        self.assertEqual(hashlib.sha256(lm_0923).hexdigest(), alt_map["alt_libmpr_sha256"])

        for name in OG_DESIGNS:
            # Real 2025101101 firmware roundtrip
            av = bytearray(av_real)
            lm = bytearray(lm_1011)
            out1 = run_mp_elf(P.library_file(19, name), av, lm)
            self.assertIn("DONE: every site holds the target bytes (apply)", out1, f"{name} 20251011: {out1}")
            self.assertNotIn("lm variant: alt", out1)
            self.assertIn("DONE: every site holds the target bytes (put back)", run_mp_elf(P.library_file(20, name), av, lm))
            self.assertEqual(bytes(av), av_real)
            self.assertEqual(bytes(lm), lm_1011)

            # Real 2025092301 libmpr.so + shared 2.01 av-cam.bin roundtrip
            av = bytearray(av_real)
            lm = bytearray(lm_0923)
            out2 = run_mp_elf(P.library_file(19, name), av, lm)
            self.assertIn("lm variant: alt (2025092301)", out2, f"{name} 20250923: {out2}")
            self.assertIn("DONE: every site holds the target bytes (apply)", out2, f"{name} 20250923: {out2}")
            self.assertIn("NOTHING TO DO", run_mp_elf(P.library_file(19, name), av, lm))
            out_p2 = run_mp_elf(P.library_file(20, name), av, lm)
            self.assertIn("lm variant: alt (2025092301)", out_p2)
            self.assertIn("DONE: every site holds the target bytes (put back)", out_p2)
            self.assertEqual(bytes(av), av_real)
            self.assertEqual(bytes(lm), lm_0923)

    def test_apply_selftests_with_new_pins(self):
        app = str(CT6 / "open_gate_apply_c2.py")
        for args in (
            ["--ntsc", "--selftest"],
            ["--pal", "--real57", "--selftest"],
            ["--ntsc", "--si", "--selftest"],
            ["--pal", "--size", "6528x4288", "--selftest"],
            ["--ntsc", "--size", "6912x2880", "--selftest"],
            ["--ntsc", "--putback", "--selftest"],
        ):
            r = subprocess.run([sys.executable, "-I", "-B", app] + args, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, f"{args}: {r.stdout}\n{r.stderr}")

    def test_c2_collect_preserves_device_info_when_version_differs(self):
        vt_bytes = b"32014_05.2025092301"
        self.assertEqual(len(vt_bytes), 19)
        ct1.use_pmca()
        sim = c2_collect.make_sim(differ=[("../../version.txt", vt_bytes)])
        with tempfile.TemporaryDirectory() as tmp:
            session = ct1.Session("test", write=True, root=tmp, test="CT6")
            with contextlib.redirect_stdout(io.StringIO()):
                c2_collect.service_session(
                    session, sim, lambda cam: c2_collect.collect(session, cam, small=True, keep_all=False)
                )
            rows = {r["camera"]: r for r in session.results["collect"]["files"]}
            di_row = rows["../../usr/share/pmbp/DeviceInfo.xml"]
            vt_row = rows["../../version.txt"]
            self.assertEqual(di_row["state"], "SAME as 2.01")
            self.assertNotIn("saved_as", di_row)
            self.assertFalse((session.dir / "file_usr_share_pmbp_DeviceInfo.xml").exists())
            self.assertEqual(vt_row["state"], "DIFFERS from 2.01")
            self.assertEqual(vt_row["size"], 19)
            self.assertEqual(vt_row["saved_as"], "file_version.txt")
            self.assertEqual((session.dir / "file_version.txt").read_bytes(), vt_bytes)

    def test_fail_closed_version_txt_preflight_gate(self):
        import ct6_level1_run as R
        import one_session as osn

        P.install()
        ct1.use_pmca()
        design = "ogfile57_c2_v1"
        R.LEVEL = 19
        R.DESIGN = design
        R.LIB = P.library_file(19, design)
        R.LIB_SHA256 = P.PINS[(19, design)]
        lib = R.LIB.read_bytes()
        leftover_lib = P.library_file(13, "dmmwb4688_c2_v1").read_bytes()
        lp = R.LIB_PATH.decode()

        ad = osn.DesignAdapter(R, ct1, name="preflight_test")
        plan = [
            (13, "dmmwb4688_c2_v1", P.PINS[(13, "dmmwb4688_c2_v1")], "level1314", "dmm"),
            (19, design, P.PINS[(19, design)], "level1920", "enc"),
        ]
        libs = osn.libraries(plan, ad)
        flow_judge = lambda _step, facts: (bool(facts.get("header_ok") and facts.get("complete")), "flow ok", False)

        # 1. Both supported ILCE-7CM2 2.01 builds pass preflight in body_run, body_remove_only, and one_session
        for vt in (b"32014_05.2025101101\n", b"32014_05.2025092301"):
            s, sim, stopped = R.simulate(lib, R.body_run, files={"../../version.txt": vt})
            self.assertIsNone(stopped, f"{vt!r}: {stopped}")
            self.assertEqual(R.sent(s).count("SET_FILE2"), 1)
            self.assertFalse(sim.unexpected)

            s_ro, _, stopped_ro = R.simulate(lib, R.body_remove_only, files={"../../version.txt": vt})
            self.assertIsNone(stopped_ro, f"{vt!r}: {stopped_ro}")
            self.assertEqual(R.sent(s_ro).count("SET_FILE2"), 0)
            self.assertEqual(R.sent(s_ro).count("FILE_DELETE2"), 0)

            s_os, sim_os, stopped_os = osn.simulate(plan, libs, ad, files={"../../version.txt": vt}, judge=flow_judge)
            self.assertIsNone(stopped_os, f"{vt!r}: {stopped_os}")
            self.assertEqual(R.sent(s_os).count("SET_FILE2"), 2)
            self.assertFalse(sim_os.unexpected)

        # 2. Wrong model (A7 IV 30181 with identical DeviceInfo.xml), unknown build, and missing version.txt
        # must stop BEFORE leftover deletion or any write (0 SET_FILE2, 0 FILE_DELETE2) in all 3 paths
        for label, vt_val in (
            ("wrong_model_a7iv", b"30181_18.2026041801\n"),
            ("unknown_build", b"32014_05.2026010101\n"),
            ("missing_version_txt", None),
        ):
            files = {"../../version.txt": vt_val, lp: leftover_lib}

            s, sim, stopped = R.simulate(lib, R.body_run, files=files)
            self.assertIsNotNone(stopped, label)
            self.assertEqual(R.sent(s).count("SET_FILE2"), 0, label)
            self.assertEqual(R.sent(s).count("FILE_DELETE2"), 0, label)
            self.assertEqual(sim.fs.get(lp), leftover_lib, label)

            s_ro, sim_ro, stopped_ro = R.simulate(lib, R.body_remove_only, files=files)
            self.assertIsNotNone(stopped_ro, label)
            self.assertEqual(R.sent(s_ro).count("SET_FILE2"), 0, label)
            self.assertEqual(R.sent(s_ro).count("FILE_DELETE2"), 0, label)
            self.assertEqual(sim_ro.fs.get(lp), leftover_lib, label)

            s_os, sim_os, stopped_os = osn.simulate(plan, libs, ad, files=files, judge=flow_judge)
            self.assertIsNotNone(stopped_os, label)
            self.assertEqual(R.sent(s_os).count("SET_FILE2"), 0, label)
            self.assertEqual(R.sent(s_os).count("FILE_DELETE2"), 0, label)
            self.assertEqual(sim_os.fs.get(lp), leftover_lib, label)

        # 3. Unreadable version.txt (camera returns error status 0x10000008 on GET_FILE2) must also fail closed
        orig_make_sim = R.make_sim
        try:
            def unreadable_sim(l_bytes, files=None, fault=None):
                sim = orig_make_sim(l_bytes, files={lp: leftover_lib}, fault=fault)
                orig_handle = sim._handle

                def bad_handle(pfunc, body):
                    if pfunc == ct1.PFUNC_ADJUST and len(body) >= 4:
                        _, code = struct.unpack_from("<HH", body, 0)
                        if code == R.GET_FILE2 and sim._path == "/version.txt":
                            sim._path = None
                            return 0, struct.pack("<I", 0x10000008)
                    return orig_handle(pfunc, body)

                sim._handle = bad_handle
                return sim

            R.make_sim = unreadable_sim
            for body_fn in (R.body_run, R.body_remove_only):
                s, sim, stopped = R.simulate(lib, body_fn)
                self.assertIsNotNone(stopped)
                self.assertEqual(R.sent(s).count("SET_FILE2"), 0)
                self.assertEqual(R.sent(s).count("FILE_DELETE2"), 0)
                self.assertEqual(sim.fs.get(lp), leftover_lib)

            s_os, sim_os, stopped_os = osn.simulate(plan, libs, ad, judge=flow_judge)
            self.assertIsNotNone(stopped_os)
            self.assertEqual(R.sent(s_os).count("SET_FILE2"), 0)
            self.assertEqual(R.sent(s_os).count("FILE_DELETE2"), 0)
            self.assertEqual(sim_os.fs.get(lp), leftover_lib)
        finally:
            R.make_sim = orig_make_sim

        # 4. Guard enforces read-only on ../../version.txt (never SET_FILE2 or FILE_DELETE2)
        R.LEVEL = 19
        R.DESIGN = design
        R.LIB = P.library_file(19, design)
        R.LIB_SHA256 = P.PINS[(19, design)]
        for cmd_code, payload in ((R.SET_FILE2, b"\x00\xff\x00" + lib), (R.FILE_DELETE2, b"\x00\xff")):
            s_g, _, stopped_g = R.simulate(
                lib,
                lambda _s, cam, _l: (R.select(cam, P.VERSION_PATH), R.command(cam, cmd_code, payload)),
            )
            self.assertIsNotNone(stopped_g)
            self.assertIn("path selected", stopped_g)
            self.assertEqual(R.sent(s_g).count("SET_FILE2"), 0)
            self.assertEqual(R.sent(s_g).count("FILE_DELETE2"), 0)


class _FakeUsbDev:
    def __init__(
        self,
        vid=0x054C,
        pid=0x0DA5,
        serial=None,
        bus=1,
        port_numbers=(2, 1),
        address=5,
        i_serial=0,
        serial_exc=None,
        product=None,
        i_product=0,
        product_exc=None,
    ):
        self.idVendor = vid
        self.idProduct = pid
        self._serial = serial
        self._serial_exc = serial_exc
        self._product = product
        self._product_exc = product_exc
        self.bus = bus
        self.port_numbers = port_numbers
        self.address = address
        self.iSerialNumber = i_serial
        self.iProduct = i_product
        self.backend = type("_FakeBackend", (), {})()

    @property
    def serial_number(self):
        if self._serial_exc is not None:
            raise self._serial_exc
        return self._serial

    @property
    def product(self):
        if self._product_exc is not None:
            raise self._product_exc
        return self._product


class _FakeHandle:
    def __init__(self, dev):
        self.handle = dev
        self.idVendor = dev.idVendor
        self.idProduct = dev.idProduct


class _FakeMscInfo:
    manufacturer = "Sony"
    model = "DSC"


class A7CIIUmsServiceSwitchSafeguardTests(unittest.TestCase):
    """Deterministic offline simulation tests for UMS -> service-mode identity binding (Safeguard 1)
    and post-rejection strictly read-only stock-state & helper-absent check (Safeguard 2).

    OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
    """

    def _install_usb_stub_if_missing(self):
        import types
        saved = {}
        try:
            import usb.core  # noqa: F401
            import usb.util  # noqa: F401
            return saved
        except ImportError:
            pass
        for name in ("usb", "usb.core", "usb.util"):
            saved[name] = sys.modules.get(name)
        usb_mod = types.ModuleType("usb")
        core_mod = types.ModuleType("usb.core")
        util_mod = types.ModuleType("usb.util")
        core_mod.USBError = type("USBError", (Exception,), {})
        core_mod.NoBackendError = type("NoBackendError", (Exception,), {})
        core_mod.find = lambda *a, **kw: []
        util_mod.get_string = lambda _d, _idx: None
        util_mod.dispose_resources = lambda _d: None
        util_mod.claim_interface = lambda _d, _i: None
        util_mod.release_interface = lambda _d, _i: None
        usb_mod.core = core_mod
        usb_mod.util = util_mod
        sys.modules["usb"] = usb_mod
        sys.modules["usb.core"] = core_mod
        sys.modules["usb.util"] = util_mod
        return saved

    def _restore_usb_stub(self, saved):
        for name, mod in saved.items():
            if mod is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = mod

    def _with_patched_usb(self, fn):
        saved_usb = self._install_usb_stub_if_missing()
        ct1.use_pmca()
        import ct1_stage2_service as service
        import ct6_level1_run as R
        from pmca.usb.driver.generic import libusb

        orig = {
            "libusb_devices": service.libusb_devices,
            "take_macos": service.take_over_from_macos,
            "take_linux": service.take_over_from_linux,
            "first_msc": service.first_msc_contact,
            "phase_a": service.phase_a,
            "wait_svc": service.wait_for_service_device,
            "print_pnp": ct1.print_pnp,
            "sleep": service.time.sleep,
            "msc_ctx": libusb.MscContext,
            "vs_ctx": libusb.VendorSpecificContext,
            "private_root": ct1.PRIVATE_ROOT,
            "expected_model": service.EXPECTED_MODEL,
        }
        try:
            service.take_over_from_macos = lambda session, inner: None
            service.take_over_from_linux = lambda session, inner: None
            service.first_msc_contact = lambda session, inner, msc_dev: _FakeMscInfo()
            service.phase_a = lambda session, inner: None
            ct1.print_pnp = lambda session, label: []
            service.time.sleep = lambda _s: None
            return fn(service, R, libusb)
        finally:
            service.libusb_devices = orig["libusb_devices"]
            service.take_over_from_macos = orig["take_macos"]
            service.take_over_from_linux = orig["take_linux"]
            service.first_msc_contact = orig["first_msc"]
            service.phase_a = orig["phase_a"]
            service.wait_for_service_device = orig["wait_svc"]
            ct1.print_pnp = orig["print_pnp"]
            service.time.sleep = orig["sleep"]
            libusb.MscContext = orig["msc_ctx"]
            libusb.VendorSpecificContext = orig["vs_ctx"]
            ct1.PRIVATE_ROOT = orig["private_root"]
            service.EXPECTED_MODEL = orig["expected_model"]
            self._restore_usb_stub(saved_usb)

    def _make_ro_sim(self, files=None, fault=None):
        P.install()
        ct1.use_pmca()
        import ct6_level1_run as R
        design = "ogfile57_c2_v1"
        R.LEVEL = 19
        R.DESIGN = design
        R.LIB = P.library_file(19, design)
        R.LIB_SHA256 = P.PINS[(19, design)]
        lib = R.LIB.read_bytes()
        return P.make_sim(lib, files=files, fault=fault), lib

    def test_read_usb_identity_redacts_serial_and_supports_get_string_fallback(self):
        saved_usb = self._install_usb_stub_if_missing()
        try:
            import usb.util
            import ct1_stage2_service as service

            raw_serial = "SYNTHSERIAL009988"
            expected_sha = hashlib.sha256(raw_serial.encode("utf-8")).hexdigest()
            dev = _FakeUsbDev(vid=0x054C, pid=0x0336, serial=raw_serial, bus=2, port_numbers=(4, 1), address=99, product="ILCE-7CM2")
            ident = service.read_usb_identity(_FakeHandle(dev))
            self.assertTrue(ident["readable"])
            self.assertEqual(ident["serial_sha256"], expected_sha)
            self.assertEqual(ident["body_label"], "body-" + expected_sha[:8])
            self.assertEqual(ident["serial_masked"], "***88")
            self.assertEqual(ident["bus"], 2)
            self.assertEqual(ident["port_numbers"], (4, 1))
            self.assertEqual(ident["product"], "ILCE-7CM2")
            self.assertTrue(ident["product_readable"])
            self.assertIsNone(ident["product_error"])
            self.assertNotIn("address", ident)
            self.assertNotIn(raw_serial, json.dumps(ident))

            orig_get_string = usb.util.get_string
            try:
                usb.util.get_string = lambda _d, idx: raw_serial if idx == 3 else "ILCE-7CM2"
                dev_fb = _FakeUsbDev(
                    vid=0x054C,
                    pid=0x0336,
                    serial=None,
                    serial_exc=ValueError("langid"),
                    i_serial=3,
                    product=None,
                    product_exc=ValueError("langid"),
                    i_product=2,
                )
                ident_fb = service.read_usb_identity(dev_fb)
                self.assertTrue(ident_fb["readable"])
                self.assertEqual(ident_fb["serial_sha256"], expected_sha)
                self.assertIsNone(ident_fb["error"])
                self.assertEqual(ident_fb["product"], "ILCE-7CM2")
                self.assertTrue(ident_fb["product_readable"])
                self.assertIsNone(ident_fb["product_error"])
                self.assertNotIn(raw_serial, json.dumps(ident_fb))

                dev_bad_prod = _FakeUsbDev(vid=0x054C, pid=0x0DA5, serial=raw_serial, product_exc=OSError("io error"))
                ident_bad_prod = service.read_usb_identity(dev_bad_prod)
                self.assertIsNone(ident_bad_prod["product"])
                self.assertFalse(ident_bad_prod["product_readable"])
                self.assertIn("OSError", ident_bad_prod["product_error"])
                self.assertNotIn(raw_serial, json.dumps(ident_bad_prod))
            finally:
                usb.util.get_string = orig_get_string
        finally:
            self._restore_usb_stub(saved_usb)

    def test_successful_pre_post_switch_match_anonymous_body_and_no_raw_serial_leaks(self):
        import one_session as osn

        raw_serial = "SYNTHALPHACAM7744"
        expected_sha = hashlib.sha256(raw_serial.encode("utf-8")).hexdigest()
        expected_body = "body-" + expected_sha[:8]

        def run(service, R, libusb):
            P.install()
            ct1.use_pmca()
            msc_h = _FakeHandle(_FakeUsbDev(vid=0x054C, pid=0x0DA5, serial=raw_serial, bus=1, port_numbers=(3, 2), address=11, product="ILCE-7CM2"))
            # USB address changes across USB reset (11 -> 27), physical (bus, port_numbers) stays (1, (3, 2))
            svc_h = _FakeHandle(_FakeUsbDev(vid=0x054C, pid=0x0336, serial=raw_serial, bus=1, port_numbers=(3, 2), address=27, product="ILCE-7CM2"))
            polls = [([msc_h], []), ([], [svc_h])]

            service.libusb_devices = lambda: polls.pop(0) if polls else ([], [svc_h])
            libusb.MscContext = lambda: type("_MC", (), {"openDevice": lambda _s, _h: object()})()
            sim, lib = self._make_ro_sim()
            orig_run_helper = R.run_helper
            done_body = (
                b"readcheck 1 level 19\neuid 0\n"
                b"== level 19: apply the main-processor sites of ogfile57_c2_v1\n"
                b"checks passed: every guard is as in the file, every site holds the stock bytes\n"
                b"DONE: every site holds the target bytes (apply)\n"
            )
            done_result = done_body + b"== done, bytes written before this line: %d\n" % (len(done_body) + 41)

            def open_live_sim(_s, _h):
                R.run_helper = lambda _data: (done_result, "emulated")
                return sim

            libusb.VendorSpecificContext = lambda: type("_VC", (), {"openDevice": open_live_sim})()

            ad = osn.DesignAdapter(R, ct1, name="match_test")
            plan = [(19, "ogfile57_c2_v1", P.PINS[(19, "ogfile57_c2_v1")], "level1920", "enc")]
            libs = osn.libraries(plan, ad)
            try:
                with tempfile.TemporaryDirectory() as tmp:
                    ct1.PRIVATE_ROOT = Path(tmp)
                    res = osn.run_live(plan, libs, ad, "2.01", pnp_sleep=0)
                    manifest = Path(res["folder"]) / "manifest.json"
                    transcript = Path(res["folder"]) / "transcript.jsonl"
                    raw_text = manifest.read_text(encoding="utf8") + transcript.read_text(encoding="utf8")
                    self.assertNotIn(raw_serial, raw_text)
            finally:
                R.run_helper = orig_run_helper

            sw = res["switch_identity"]
            self.assertTrue(sw["switched"])
            self.assertTrue(sw["matched"])
            self.assertEqual(sw["reason"], "matched")
            self.assertEqual(sw["pre"]["body_label"], expected_body)
            self.assertEqual(sw["post"]["body_label"], expected_body)
            self.assertEqual(sw["post"]["serial_masked"], "***44")
            self.assertEqual(res["one_session"]["done"], 1)
            self.assertIsNone(res.get("post_rejection_check"))
            self.assertEqual(sim.loads, 1)

        self._with_patched_usb(run)

    def _run_rejected_connect_case(self, polls, expect_reason):
        import one_session as osn

        def run(service, R, libusb):
            P.install()
            ct1.use_pmca()
            sim, _ = self._make_ro_sim(files={"/tmp/jiritsu/libJit.so": b"leftover"})
            open_calls = []
            service.libusb_devices = lambda: polls.pop(0) if len(polls) > 1 else polls[0]
            libusb.MscContext = lambda: type("_MC", (), {"openDevice": lambda _s, _h: object()})()
            libusb.VendorSpecificContext = lambda: type("_VC", (), {"openDevice": lambda _s, h: (open_calls.append(h), sim)[1]})()

            ad = osn.DesignAdapter(R, ct1, name="reject_test")
            plan = [(19, "ogfile57_c2_v1", P.PINS[(19, "ogfile57_c2_v1")], "level1920", "enc")]
            libs = osn.libraries(plan, ad)
            with tempfile.TemporaryDirectory() as tmp:
                ct1.PRIVATE_ROOT = Path(tmp)
                res = osn.run_live(plan, libs, ad, "2.01", post_rejection_check=lambda _s, _p: None, pnp_sleep=0)
                manifest = json.loads((Path(res["folder"]) / "manifest.json").read_text(encoding="utf8"))
                self.assertEqual(manifest["status"], "stopped")

            self.assertEqual(open_calls, [])
            self.assertEqual(sim.loads, 0)
            self.assertEqual(sim.service_writes, [])
            self.assertEqual(res["switch_identity_rejected"]["reason"], expect_reason)
            self.assertIn("before the first step", res["one_session_stop"])
            return res

        return self._with_patched_usb(run)

    def test_rejected_switch_mismatched_body_zero_writes_zero_deletes(self):
        s_a = "SYNTHSERIAL_BODY_A_111"
        s_b = "SYNTHSERIAL_BODY_B_222"
        msc_h = _FakeHandle(_FakeUsbDev(vid=0x054C, pid=0x0DA5, serial=s_a, bus=1, port_numbers=(2, 1), product="ILCE-7CM2"))
        svc_h = _FakeHandle(_FakeUsbDev(vid=0x054C, pid=0x0336, serial=s_b, bus=1, port_numbers=(2, 1)))
        res = self._run_rejected_connect_case([([msc_h], []), ([], [svc_h])], "serial_mismatch")
        raw_blob = json.dumps(res)
        self.assertNotIn(s_a, raw_blob)
        self.assertNotIn(s_b, raw_blob)

    def test_rejected_switch_unreadable_serial_pre_and_post(self):
        s_a = "SYNTHSERIAL_OK_333"
        msc_bad = _FakeHandle(_FakeUsbDev(vid=0x054C, pid=0x0DA5, serial=None, bus=1, port_numbers=(2, 1)))
        res_pre = self._run_rejected_connect_case([([msc_bad], [])], "unreadable_pre_switch")
        self.assertFalse(res_pre["switch_identity"]["pre"]["readable"])

        msc_ok = _FakeHandle(_FakeUsbDev(vid=0x054C, pid=0x0DA5, serial=s_a, bus=1, port_numbers=(2, 1), product="ILCE-7CM2"))
        svc_bad = _FakeHandle(_FakeUsbDev(vid=0x054C, pid=0x0336, serial="", serial_exc=RuntimeError("no string"), bus=1, port_numbers=(2, 1)))
        res_post = self._run_rejected_connect_case([([msc_ok], []), ([], [svc_bad])], "unreadable_post_switch")
        self.assertFalse(res_post["switch_identity"]["post"]["readable"])

    def test_rejected_switch_ambiguous_bus(self):
        s_a = "SYNTHSERIAL_AMB_A"
        s_b = "SYNTHSERIAL_AMB_B"
        msc_h = _FakeHandle(_FakeUsbDev(vid=0x054C, pid=0x0DA5, serial=s_a, bus=1, port_numbers=(2, 1), product="ILCE-7CM2"))
        svc_1 = _FakeHandle(_FakeUsbDev(vid=0x054C, pid=0x0336, serial=s_a, bus=1, port_numbers=(2, 1)))
        svc_2 = _FakeHandle(_FakeUsbDev(vid=0x054C, pid=0x0336, serial=s_b, bus=1, port_numbers=(2, 2)))
        res = self._run_rejected_connect_case([([msc_h], []), ([], [svc_1, svc_2])], "ambiguous")
        self.assertEqual(res["switch_identity"]["senser_count"], 2)

        # Also ambiguous when 1 MSC + 1 service coexist during wait_for_service_device
        res_mixed = self._run_rejected_connect_case([([msc_h], []), ([msc_h], [svc_1])], "ambiguous")
        self.assertEqual(res_mixed["switch_identity"]["msc_count"], 1)
        self.assertEqual(res_mixed["switch_identity"]["senser_count"], 1)

    def test_rejected_switch_topology_mismatch(self):
        s_a = "SYNTHSERIAL_TOPO_444"
        msc_h = _FakeHandle(_FakeUsbDev(vid=0x054C, pid=0x0DA5, serial=s_a, bus=1, port_numbers=(2, 1), product="ILCE-7CM2"))
        svc_h = _FakeHandle(_FakeUsbDev(vid=0x054C, pid=0x0336, serial=s_a, bus=1, port_numbers=(2, 3)))
        res = self._run_rejected_connect_case([([msc_h], []), ([], [svc_h])], "topology_mismatch")
        self.assertEqual(res["switch_identity"]["pre"]["port_numbers"], (2, 1))
        self.assertEqual(res["switch_identity"]["post"]["port_numbers"], (2, 3))

    def test_post_rejection_readonly_confirmed_stock_and_no_helper(self):
        import ct1_stage2_service as service
        import one_session as osn
        import open_gate_apply_c2 as app

        s_orig = "SYNTHSERIAL_ORIG_555"
        s_other = "SYNTHSERIAL_OTHER_666"
        orig_msc = _FakeHandle(_FakeUsbDev(vid=0x054C, pid=0x0DA5, serial=s_orig, bus=1, port_numbers=(1, 2), product="ILCE-7CM2"))
        other_svc = _FakeHandle(_FakeUsbDev(vid=0x054C, pid=0x0336, serial=s_other, bus=1, port_numbers=(1, 2)))
        orig_svc = _FakeHandle(_FakeUsbDev(vid=0x054C, pid=0x0336, serial=s_orig, bus=1, port_numbers=(1, 2)))
        pre_id = service.read_usb_identity(orig_msc)

        # 1. Direct verify_original_camera_stock_readonly with ServiceGuard READ_ONLY_RULES
        sim, _ = self._make_ro_sim()
        sim.usb_identity = pre_id
        session = ct1.Session("ro_confirm", write=False, test="CT6")
        res = P.verify_original_camera_stock_readonly(
            session,
            pre_id,
            service_driver=sim,
            stock_check=lambda _s, _cam, p_id, _ri: {"body_label": p_id["body_label"], "stock_confirmed": True, "writes_sent": 0, "deletes_sent": 0},
        )
        self.assertEqual(res["status"], "CONFIRMED_STOCK_NO_HELPER")
        self.assertTrue(res["blocked"])
        self.assertTrue(res["helper_absent"])
        self.assertTrue(res["stock_confirmed"])
        self.assertEqual(res["original_body"], pre_id["body_label"])
        self.assertEqual(res["writes_sent"], 0)
        self.assertEqual(res["deletes_sent"], 0)
        self.assertEqual(session.results["post_rejection_check"], res)
        self.assertFalse(sim.unexpected)
        out_names = [e["name"] for e in session.events if e["kind"] == "service_out"]
        self.assertNotIn("SET_FILE2", out_names)
        self.assertNotIn("FILE_DELETE2", out_names)

        # 2. End-to-end hook in one_session.run_live + open_gate_apply_c2.one_session_apply stays blocked (exit 1)
        def run_hook(svc, R, libusb):
            P.install()
            ct1.use_pmca()
            polls = [([orig_msc], []), ([], [other_svc])]
            svc.libusb_devices = lambda: polls.pop(0) if polls else ([], [orig_svc])
            libusb.MscContext = lambda: type("_MC", (), {"openDevice": lambda _s, _h: object()})()
            ro_sim, _ = self._make_ro_sim()
            libusb.VendorSpecificContext = lambda: type("_VC", (), {"openDevice": lambda _s, _h: ro_sim})()

            ad = osn.DesignAdapter(R, ct1, name="hook_test")
            plan = [(19, "ogfile57_c2_v1", P.PINS[(19, "ogfile57_c2_v1")], "level1920", "enc")]
            libs = osn.libraries(plan, ad)
            ro_hook = lambda s, p_id: P.verify_original_camera_stock_readonly(
                s,
                p_id,
                list_devices=lambda: ([], [orig_svc]),
                open_service=lambda _h: ro_sim,
                readonly_verdict={"body_label": pre_id["body_label"], "stock_confirmed": True, "writes_sent": 0, "deletes_sent": 0},
            )
            with tempfile.TemporaryDirectory() as tmp:
                ct1.PRIVATE_ROOT = Path(tmp)
                live_res = osn.run_live(plan, libs, ad, "2.01", post_rejection_check=ro_hook, pnp_sleep=0)
                self.assertEqual(live_res["switch_identity_rejected"]["reason"], "serial_mismatch")
                self.assertEqual(live_res["post_rejection_check"]["status"], "CONFIRMED_STOCK_NO_HELPER")
                self.assertTrue(live_res["post_rejection_check"]["blocked"])
                self.assertEqual(live_res["post_rejection_check"]["writes_sent"], 0)
                self.assertEqual(live_res["post_rejection_check"]["deletes_sent"], 0)

                # open_gate_apply_c2.one_session_apply must remain blocked (SystemExit(1))
                orig_wait = app.wait_for_drive
                orig_run_live = osn.run_live
                try:
                    app.wait_for_drive = lambda first=True: True
                    polls_app = [([orig_msc], []), ([], [other_svc])]
                    svc.libusb_devices = lambda: polls_app.pop(0) if polls_app else ([], [orig_svc])
                    osn.run_live = lambda p, l, a, fw, first_clear=None, connect=None, record=None: orig_run_live(
                        p, l, a, fw, first_clear=first_clear, connect=connect, record=record, post_rejection_check=ro_hook, pnp_sleep=0
                    )
                    with contextlib.redirect_stdout(io.StringIO()):
                        with self.assertRaises(SystemExit) as cm:
                            app.one_session_apply(plan, "2.01", "NTSC", None)
                    self.assertEqual(cm.exception.code, 1)
                finally:
                    app.wait_for_drive = orig_wait
                    osn.run_live = orig_run_live

        self._with_patched_usb(run_hook)

    def test_post_rejection_readonly_inconclusive_and_failed_cases(self):
        import ct1_stage2_service as service
        import ct6_level1_run as R

        s_orig = "SYNTHSERIAL_ORIG_777"
        s_wrong = "SYNTHSERIAL_WRONG_888"
        orig_dev = _FakeUsbDev(vid=0x054C, pid=0x0336, serial=s_orig, bus=1, port_numbers=(1, 2))
        wrong_dev = _FakeUsbDev(vid=0x054C, pid=0x0336, serial=s_wrong, bus=1, port_numbers=(1, 2))
        pre_id = service.read_usb_identity(orig_dev)
        good_verdict = {"body_label": pre_id["body_label"], "stock_confirmed": True, "writes_sent": 0, "deletes_sent": 0}

        # 1. Helper present on service partition -> HELPER_PRESENT, blocked=True
        sim_helper, _ = self._make_ro_sim(files={"/tmp/jiritsu/libJit.so": b"elf-bytes"})
        s1 = ct1.Session("ro_helper", write=False, test="CT6")
        r1 = P.verify_original_camera_stock_readonly(s1, pre_id, service_driver=sim_helper, readonly_verdict=good_verdict)
        self.assertEqual(r1["status"], "HELPER_PRESENT")
        self.assertFalse(r1["helper_absent"])
        self.assertFalse(r1["stock_confirmed"])
        self.assertTrue(r1["blocked"])
        self.assertEqual(r1["writes_sent"], 0)
        self.assertEqual(r1["deletes_sent"], 0)

        # 2. Unreadable helper probe -> UNCERTAIN, helper_absent=None, blocked=True
        sim_unreadable, _ = self._make_ro_sim()
        orig_handle = sim_unreadable._handle

        def bad_lib_handle(pfunc, body):
            if pfunc == ct1.PFUNC_ADJUST and len(body) >= 4:
                _, code = struct.unpack_from("<HH", body, 0)
                if code == R.GET_FILE2 and sim_unreadable._path == "/tmp/jiritsu/libJit.so":
                    sim_unreadable._path = None
                    return 0, struct.pack("<I", 0x10000008)
            return orig_handle(pfunc, body)

        sim_unreadable._handle = bad_lib_handle
        s2 = ct1.Session("ro_unreadable", write=False, test="CT6")
        r2 = P.verify_original_camera_stock_readonly(s2, pre_id, service_driver=sim_unreadable, readonly_verdict=good_verdict)
        self.assertEqual(r2["status"], "UNCERTAIN")
        self.assertIsNone(r2["helper_absent"])
        self.assertFalse(r2["stock_confirmed"])
        self.assertTrue(r2["blocked"])

        # 3. Missing/invalid explicit verdict -> UNCERTAIN, jbusy present -> UNCERTAIN, malformed result -> UNCERTAIN (all blocked=True)
        sim_clean, _ = self._make_ro_sim()
        s3 = ct1.Session("ro_missing_verdict", write=False, test="CT6")
        r3 = P.verify_original_camera_stock_readonly(s3, pre_id, service_driver=sim_clean, stock_check=lambda *_a: None)
        self.assertEqual(r3["status"], "UNCERTAIN")
        self.assertTrue(r3["helper_absent"])
        self.assertTrue(r3["busy_absent"])
        self.assertFalse(r3["stock_confirmed"])
        self.assertTrue(r3["blocked"])

        sim_empty_v, _ = self._make_ro_sim()
        s3b = ct1.Session("ro_empty_verdict", write=False, test="CT6")
        r3b = P.verify_original_camera_stock_readonly(s3b, pre_id, service_driver=sim_empty_v, readonly_verdict={})
        self.assertEqual(r3b["status"], "UNCERTAIN")
        self.assertFalse(r3b["stock_confirmed"])
        self.assertTrue(r3b["blocked"])

        sim_jbusy, _ = self._make_ro_sim(files={"/tmp/jbusy": b"busy"})
        s3c = ct1.Session("ro_jbusy", write=False, test="CT6")
        r3c = P.verify_original_camera_stock_readonly(s3c, pre_id, service_driver=sim_jbusy)
        self.assertEqual(r3c["status"], "UNCERTAIN")
        self.assertTrue(r3c["helper_absent"])
        self.assertFalse(r3c["busy_absent"])
        self.assertEqual(r3c["stock_evidence"], "jbusy_present")
        self.assertFalse(r3c["stock_confirmed"])
        self.assertTrue(r3c["blocked"])

        sim_bad_res, _ = self._make_ro_sim(files={"/tmp_wbshd/readcheck_result.txt": b"truncated"})
        s3d = ct1.Session("ro_bad_result_txt", write=False, test="CT6")
        r3d = P.verify_original_camera_stock_readonly(s3d, pre_id, service_driver=sim_bad_res)
        self.assertEqual(r3d["status"], "UNCERTAIN")
        self.assertTrue(r3d["helper_absent"])
        self.assertTrue(r3d["busy_absent"])
        self.assertEqual(r3d["stock_evidence"], "readcheck_result_uncertain")
        self.assertFalse(r3d["stock_confirmed"])
        self.assertTrue(r3d["blocked"])

        # 4. Non-stock verdict & non-stock readcheck_result.txt -> NON_STOCK, blocked=True
        sim_clean4, _ = self._make_ro_sim()
        s4 = ct1.Session("ro_nonstock_verdict", write=False, test="CT6")
        r4 = P.verify_original_camera_stock_readonly(
            s4,
            pre_id,
            service_driver=sim_clean4,
            readonly_verdict={"body_label": pre_id["body_label"], "status": "NON_STOCK", "stock_confirmed": False, "writes_sent": 0, "deletes_sent": 0},
        )
        self.assertEqual(r4["status"], "NON_STOCK")
        self.assertFalse(r4["stock_confirmed"])
        self.assertTrue(r4["blocked"])

        nonstock_txt = b"readcheck 1 level 18\neuid 0\n== level 18 verdict: APPLIED: all sites target\n"
        lead = b"== done, bytes written before this line: "
        nonstock_txt += lead + b"%d\n" % (len(nonstock_txt) + len(lead))
        sim_nonstock_file, _ = self._make_ro_sim(files={"/tmp_wbshd/readcheck_result.txt": nonstock_txt})
        s4b = ct1.Session("ro_nonstock_file", write=False, test="CT6")
        r4b = P.verify_original_camera_stock_readonly(s4b, pre_id, service_driver=sim_nonstock_file, readonly_verdict=good_verdict)
        self.assertEqual(r4b["status"], "NON_STOCK")
        self.assertFalse(r4b["stock_confirmed"])
        self.assertTrue(r4b["blocked"])

        # 5. Wrong camera attached during recovery check -> UNCERTAIN, blocked=True
        sim_clean5, _ = self._make_ro_sim()
        s5 = ct1.Session("ro_wrong_cam", write=False, test="CT6")
        r5 = P.verify_original_camera_stock_readonly(
            s5,
            pre_id,
            list_devices=lambda: ([], [_FakeHandle(wrong_dev)]),
            open_service=lambda _h: sim_clean5,
            readonly_verdict=good_verdict,
        )
        self.assertEqual(r5["status"], "UNCERTAIN")
        self.assertFalse(r5["stock_confirmed"])
        self.assertTrue(r5["blocked"])

        # 6. Zero-write ServiceGuard strictly refuses SET_FILE2 and FILE_DELETE2 inside stock_check
        sim_clean6, _ = self._make_ro_sim()
        s6 = ct1.Session("ro_guard_refuse", write=False, test="CT6")
        r6 = P.verify_original_camera_stock_readonly(
            s6,
            pre_id,
            service_driver=sim_clean6,
            stock_check=lambda _s, cam, _p, _ri: (R.select(cam, R.LIB_PATH), R.command(cam, R.SET_FILE2, b"\x00\xff\x00x")),
        )
        self.assertEqual(r6["status"], "UNCERTAIN")
        self.assertTrue(r6["blocked"])
        self.assertEqual(r6["writes_sent"], 0)
        self.assertEqual(r6["deletes_sent"], 0)

    def test_post_switch_known_answer_failure_triggers_readonly_check_and_stays_blocked(self):
        import ct1_stage2_service as service
        import one_session as osn

        raw_serial = "SYNTH_KA_FAIL_999"

        def run(svc, R, libusb):
            P.install()
            ct1.use_pmca()
            msc_h = _FakeHandle(_FakeUsbDev(vid=0x054C, pid=0x0DA5, serial=raw_serial, bus=1, port_numbers=(2, 1), product="ILCE-7CM2"))
            svc_h = _FakeHandle(_FakeUsbDev(vid=0x054C, pid=0x0336, serial=raw_serial, bus=1, port_numbers=(2, 1)))
            pre_id = service.read_usb_identity(msc_h)

            polls = [([msc_h], []), ([], [svc_h])]
            svc.libusb_devices = lambda: polls.pop(0) if polls else ([], [svc_h])
            libusb.MscContext = lambda: type("_MC", (), {"openDevice": lambda _s, _h: object()})()
            bad_sim, _ = self._make_ro_sim(files={"../../version.txt": b"30181_18.2026041801\n"})
            clean_sim, _ = self._make_ro_sim()
            libusb.VendorSpecificContext = lambda: type("_VC", (), {"openDevice": lambda _s, _h: bad_sim})()

            ad = osn.DesignAdapter(R, ct1, name="ka_fail_test")
            plan = [(19, "ogfile57_c2_v1", P.PINS[(19, "ogfile57_c2_v1")], "level1920", "enc")]
            libs = osn.libraries(plan, ad)
            ro_hook = lambda s, p_id: P.verify_original_camera_stock_readonly(
                s,
                p_id,
                list_devices=lambda: ([], [svc_h]),
                open_service=lambda _h: clean_sim,
                readonly_verdict={"body_label": pre_id["body_label"], "stock_confirmed": True, "writes_sent": 0, "deletes_sent": 0},
            )
            with tempfile.TemporaryDirectory() as tmp:
                ct1.PRIVATE_ROOT = Path(tmp)
                res = osn.run_live(plan, libs, ad, "2.01", post_rejection_check=ro_hook, pnp_sleep=0)
            self.assertIn("version.txt", res["one_session_stop"])
            self.assertEqual(res["post_rejection_check"]["status"], "CONFIRMED_STOCK_NO_HELPER")
            self.assertTrue(res["post_rejection_check"]["blocked"])
            self.assertEqual(res["post_rejection_check"]["writes_sent"], 0)
            self.assertEqual(res["post_rejection_check"]["deletes_sent"], 0)
            self.assertEqual(bad_sim.loads, 0)
            bad_codes = [struct.unpack_from("<HH", body, 0)[1] for _pf, body in bad_sim.service_packets]
            self.assertNotIn(R.SET_FILE2, bad_codes)
            self.assertNotIn(R.FILE_DELETE2, bad_codes)

        self._with_patched_usb(run)

    def test_normal_launcher_identity_rejection_keeps_stock_unverified(self):
        import one_session as osn
        import open_gate_apply_c2 as app

        s_orig = "SYNTH_ORIG_LAUNCHER_101"
        s_other = "SYNTH_OTHER_LAUNCHER_202"
        orig_msc = _FakeHandle(_FakeUsbDev(vid=0x054C, pid=0x0DA5, serial=s_orig, bus=1, port_numbers=(2, 1), product="ILCE-7CM2"))
        other_svc = _FakeHandle(_FakeUsbDev(vid=0x054C, pid=0x0336, serial=s_other, bus=1, port_numbers=(2, 1)))
        orig_svc = _FakeHandle(_FakeUsbDev(vid=0x054C, pid=0x0336, serial=s_orig, bus=1, port_numbers=(2, 1)))
        stock_ro_txt = b"readcheck 1 level 18\neuid 0\n== level 18 verdict: READY: all sites stock\n"
        lead = b"== done, bytes written before this line: "
        stock_ro_txt += lead + b"%d\n" % (len(stock_ro_txt) + len(lead))

        def run(svc, R, libusb):
            P.install()
            ct1.use_pmca()
            plan = [(19, "ogfile57_c2_v1", P.PINS[(19, "ogfile57_c2_v1")], "level1920", "enc")]
            orig_wait = app.wait_for_drive
            orig_osn_sleep = osn.time.sleep
            orig_app_sleep = app.time.sleep
            try:
                app.wait_for_drive = lambda first=True: True
                osn.time.sleep = lambda _s: None
                app.time.sleep = lambda _s: None
                libusb.MscContext = lambda: type("_MC", (), {"openDevice": lambda _s, _h: object()})()

                cases = [
                    ("no_saved_result", None, True, "service_fs_clean_no_result"),
                    ("saved_stock_result", {"/tmp_wbshd/readcheck_result.txt": stock_ro_txt}, True, "readcheck_result_stock_ro"),
                    ("jbusy_present", {"/tmp/jbusy": b"busy"}, False, "jbusy_present"),
                ]
                for label, extra_files, exp_busy_absent, exp_evidence in cases:
                    with self.subTest(case=label):
                        ro_sim, _ = self._make_ro_sim(files=extra_files)
                        polls = [([orig_msc], []), ([], [other_svc]), ([], [orig_svc])]
                        svc.libusb_devices = lambda: polls.pop(0) if polls else ([], [orig_svc])
                        libusb.VendorSpecificContext = lambda: type("_VC", (), {"openDevice": lambda _s, _h: ro_sim})()
                        with tempfile.TemporaryDirectory() as tmp:
                            ct1.PRIVATE_ROOT = Path(tmp)
                            buf = io.StringIO()
                            with contextlib.redirect_stdout(buf):
                                with self.assertRaises(SystemExit) as cm:
                                    app.one_session_apply(plan, "2.01", "NTSC", None)
                            self.assertEqual(cm.exception.code, 1)
                            manifests = sorted(Path(tmp).glob("CT6_*/manifest.json"))
                            self.assertEqual(len(manifests), 1)
                            man = json.loads(manifests[0].read_text(encoding="utf8"))
                            self.assertEqual(man["status"], "stopped")
                            pr = man["results"]["post_rejection_check"]
                            self.assertEqual(pr["status"], "UNCERTAIN")
                            self.assertTrue(pr["helper_absent"])
                            self.assertEqual(pr["busy_absent"], exp_busy_absent)
                            self.assertFalse(pr["stock_confirmed"])
                            self.assertEqual(pr["stock_evidence"], exp_evidence)
                            self.assertFalse(pr["live_ram_inspected"])
                            self.assertTrue(pr["blocked"])
                            self.assertEqual(pr["writes_sent"], 0)
                            self.assertEqual(pr["deletes_sent"], 0)
                            self.assertFalse(ro_sim.unexpected)
                            self.assertNotIn(s_orig, json.dumps(man))
                            self.assertNotIn(s_other, json.dumps(man))
            finally:
                app.wait_for_drive = orig_wait
                osn.time.sleep = orig_osn_sleep
                app.time.sleep = orig_app_sleep

        self._with_patched_usb(run)

    def test_service_usb_timeout_triggers_recovery_and_stays_blocked(self):
        import ct1_stage2_service as service
        import one_session as osn
        import open_gate_apply_c2 as app

        s_orig = "SYNTH_TIMEOUT_ORIG_303"

        def run(svc, R, libusb):
            P.install()
            ct1.use_pmca()
            msc_h = _FakeHandle(_FakeUsbDev(vid=0x054C, pid=0x0DA5, serial=s_orig, bus=1, port_numbers=(2, 1), product="ILCE-7CM2"))
            svc_h = _FakeHandle(_FakeUsbDev(vid=0x054C, pid=0x0336, serial=s_orig, bus=1, port_numbers=(2, 1)))
            pre_id = service.read_usb_identity(msc_h)
            ad = osn.DesignAdapter(R, ct1, name="timeout_test")
            plan = [(19, "ogfile57_c2_v1", P.PINS[(19, "ogfile57_c2_v1")], "level1920", "enc")]
            libs = osn.libraries(plan, ad)

            orig_wait = app.wait_for_drive
            orig_osn_sleep = osn.time.sleep
            orig_app_sleep = app.time.sleep
            try:
                app.wait_for_drive = lambda first=True: True
                osn.time.sleep = lambda _s: None
                app.time.sleep = lambda _s: None
                libusb.MscContext = lambda: type("_MC", (), {"openDevice": lambda _s, _h: object()})()

                # 1. wait_for_service_device timeout + original body absent on recovery -> UNCERTAIN, blocked=True
                def set_polls_absent():
                    polls = [([msc_h], [])]
                    svc.libusb_devices = lambda: polls.pop(0) if polls else ([], [])

                set_polls_absent()
                with tempfile.TemporaryDirectory() as tmp:
                    ct1.PRIVATE_ROOT = Path(tmp)
                    live1 = osn.run_live(plan, libs, ad, "2.01", pnp_sleep=0)
                self.assertEqual(live1["switch_identity_rejected"]["reason"], "service_timeout")
                self.assertEqual(live1["post_rejection_check"]["status"], "UNCERTAIN")
                self.assertFalse(live1["post_rejection_check"]["stock_confirmed"])
                self.assertTrue(live1["post_rejection_check"]["blocked"])
                self.assertEqual(live1["post_rejection_check"]["writes_sent"], 0)
                self.assertEqual(live1["post_rejection_check"]["deletes_sent"], 0)

                set_polls_absent()
                with tempfile.TemporaryDirectory() as tmp:
                    ct1.PRIVATE_ROOT = Path(tmp)
                    with contextlib.redirect_stdout(io.StringIO()):
                        with self.assertRaises(SystemExit) as cm1:
                            app.one_session_apply(plan, "2.01", "NTSC", None)
                    self.assertEqual(cm1.exception.code, 1)
                    man1 = json.loads(sorted(Path(tmp).glob("CT6_*/manifest.json"))[0].read_text(encoding="utf8"))
                    self.assertEqual(man1["results"]["switch_identity_rejected"]["reason"], "service_timeout")
                    self.assertEqual(man1["results"]["post_rejection_check"]["status"], "UNCERTAIN")
                    self.assertFalse(man1["results"]["post_rejection_check"]["stock_confirmed"])
                    self.assertTrue(man1["results"]["post_rejection_check"]["blocked"])

                # 2. The original body is reachable after timeout. Clean service files leave stock unverified.
                clean_sim, _ = self._make_ro_sim()
                libusb.VendorSpecificContext = lambda: type("_VC", (), {"openDevice": lambda _s, _h: clean_sim})()

                def set_polls_recover():
                    # Initial poll sees MSC; next 240 wait_for_service_device polls see nothing; recovery sees svc_h
                    state = {"n": 0}
                    def _poll():
                        state["n"] += 1
                        if state["n"] == 1:
                            return ([msc_h], [])
                        if state["n"] <= 241:
                            return ([], [])
                        return ([], [svc_h])
                    svc.libusb_devices = _poll

                set_polls_recover()
                with tempfile.TemporaryDirectory() as tmp:
                    ct1.PRIVATE_ROOT = Path(tmp)
                    live2 = osn.run_live(plan, libs, ad, "2.01", pnp_sleep=0)
                self.assertEqual(live2["switch_identity_rejected"]["reason"], "service_timeout")
                self.assertEqual(live2["post_rejection_check"]["status"], "UNCERTAIN")
                self.assertEqual(live2["post_rejection_check"]["original_body"], pre_id["body_label"])
                self.assertTrue(live2["post_rejection_check"]["helper_absent"])
                self.assertFalse(live2["post_rejection_check"]["stock_confirmed"])
                self.assertEqual(live2["post_rejection_check"]["stock_evidence"], "service_fs_clean_no_result")
                self.assertTrue(live2["post_rejection_check"]["blocked"])

                set_polls_recover()
                clean_sim2, _ = self._make_ro_sim()
                libusb.VendorSpecificContext = lambda: type("_VC", (), {"openDevice": lambda _s, _h: clean_sim2})()
                with tempfile.TemporaryDirectory() as tmp:
                    ct1.PRIVATE_ROOT = Path(tmp)
                    with contextlib.redirect_stdout(io.StringIO()):
                        with self.assertRaises(SystemExit) as cm2:
                            app.one_session_apply(plan, "2.01", "NTSC", None)
                    self.assertEqual(cm2.exception.code, 1)
                    man2 = json.loads(sorted(Path(tmp).glob("CT6_*/manifest.json"))[0].read_text(encoding="utf8"))
                    self.assertEqual(man2["results"]["post_rejection_check"]["status"], "UNCERTAIN")
                    self.assertFalse(man2["results"]["post_rejection_check"]["stock_confirmed"])
                    self.assertTrue(man2["results"]["post_rejection_check"]["blocked"])

                # 3. Service-session USB timeout (TimeoutError before any write) + recovery camera cannot verify stock state -> UNCERTAIN, blocked=True
                def make_timeout_sim():
                    tsim, _ = self._make_ro_sim()
                    orig_write = tsim.write
                    state = {"service_seen": 0}
                    def timeout_write(data, ep=0):
                        # Fail on first service-level adjust command (GET_FILE2), after auth succeeds
                        if len(data) >= 16 and data[4] == ct1.PFUNC_ADJUST:
                            state["service_seen"] += 1
                            raise TimeoutError("simulated service USB timeout")
                        return orig_write(data, ep)
                    tsim.write = timeout_write
                    return tsim

                def setup_session_timeout():
                    tsim_main = make_timeout_sim()
                    tsim_rec = make_timeout_sim()
                    sims = [tsim_main, tsim_rec]
                    polls = [([msc_h], []), ([], [svc_h]), ([], [svc_h])]
                    svc.libusb_devices = lambda: polls.pop(0) if polls else ([], [svc_h])
                    libusb.VendorSpecificContext = lambda: type("_VC", (), {"openDevice": lambda _s, _h: sims.pop(0)})()
                    return tsim_main

                tsim_live = setup_session_timeout()
                with tempfile.TemporaryDirectory() as tmp:
                    ct1.PRIVATE_ROOT = Path(tmp)
                    live3 = osn.run_live(plan, libs, ad, "2.01", pnp_sleep=0)
                self.assertEqual(live3["service_usb_timeout"]["stage"], "service_session")
                self.assertEqual(live3["post_rejection_check"]["status"], "UNCERTAIN")
                self.assertFalse(live3["post_rejection_check"]["stock_confirmed"])
                self.assertTrue(live3["post_rejection_check"]["blocked"])
                self.assertEqual(live3["post_rejection_check"]["writes_sent"], 0)
                self.assertEqual(live3["post_rejection_check"]["deletes_sent"], 0)
                self.assertEqual(tsim_live.loads, 0)

                setup_session_timeout()
                with tempfile.TemporaryDirectory() as tmp:
                    ct1.PRIVATE_ROOT = Path(tmp)
                    with contextlib.redirect_stdout(io.StringIO()):
                        with self.assertRaises(SystemExit) as cm3:
                            app.one_session_apply(plan, "2.01", "NTSC", None)
                    self.assertEqual(cm3.exception.code, 1)
                    man3 = json.loads(sorted(Path(tmp).glob("CT6_*/manifest.json"))[0].read_text(encoding="utf8"))
                    self.assertEqual(man3["status"], "stopped")
                    self.assertEqual(man3["results"]["service_usb_timeout"]["stage"], "service_session")
                    self.assertEqual(man3["results"]["post_rejection_check"]["status"], "UNCERTAIN")
                    self.assertFalse(man3["results"]["post_rejection_check"]["stock_confirmed"])
                    self.assertTrue(man3["results"]["post_rejection_check"]["blocked"])
                    self.assertEqual(man3["results"]["post_rejection_check"]["writes_sent"], 0)
                    self.assertEqual(man3["results"]["post_rejection_check"]["deletes_sent"], 0)
            finally:
                app.wait_for_drive = orig_wait
                osn.time.sleep = orig_osn_sleep
                app.time.sleep = orig_app_sleep

        self._with_patched_usb(run)

    def test_unresolved_recovery_blocks_restarts_until_cleared(self):
        import one_session as osn
        import open_gate_apply_c2 as app

        s_orig = "SYNTH_RESTART_ORIG_701"
        s_other = "SYNTH_RESTART_OTHER_702"
        orig_msc = _FakeHandle(_FakeUsbDev(vid=0x054C, pid=0x0DA5, serial=s_orig, bus=1, port_numbers=(2, 1), product="ILCE-7CM2"))
        other_svc = _FakeHandle(_FakeUsbDev(vid=0x054C, pid=0x0336, serial=s_other, bus=1, port_numbers=(2, 1)))
        orig_svc = _FakeHandle(_FakeUsbDev(vid=0x054C, pid=0x0336, serial=s_orig, bus=1, port_numbers=(2, 1)))

        def run(svc, R, libusb):
            P.install()
            ct1.use_pmca()
            plan = [(19, "ogfile57_c2_v1", P.PINS[(19, "ogfile57_c2_v1")], "level1920", "enc")]
            libs = {ad_k: P.library_file(19, "ogfile57_c2_v1").read_bytes() for ad_k in ("ogfile57_c2_v1",)}
            ad = osn.DesignAdapter(R, ct1, name="restart_guard_test")
            orig_wait = app.wait_for_drive
            orig_osn_sleep = osn.time.sleep
            orig_app_sleep = app.time.sleep
            try:
                ro_sim, _ = self._make_ro_sim()
                polls = [([orig_msc], []), ([], [other_svc]), ([], [orig_svc])]
                svc.libusb_devices = lambda: polls.pop(0) if polls else ([], [orig_svc])
                app.wait_for_drive = lambda first=True: True
                osn.time.sleep = lambda _s: None
                app.time.sleep = lambda _s: None
                libusb.MscContext = lambda: type("_MC", (), {"openDevice": lambda _s, _h: object()})()
                libusb.VendorSpecificContext = lambda: type("_VC", (), {"openDevice": lambda _s, _h: ro_sim})()

                with tempfile.TemporaryDirectory() as tmp:
                    ct1.PRIVATE_ROOT = Path(tmp)
                    with contextlib.redirect_stdout(io.StringIO()):
                        with self.assertRaises(SystemExit) as cm:
                            app.one_session_apply(plan, "2.01", "NTSC", None)
                    self.assertEqual(cm.exception.code, 1)
                    lock_path = P.recovery_lock_path()
                    self.assertTrue(lock_path.is_file(), "unresolved_recovery.json must be persisted")
                    lock_data = json.loads(lock_path.read_text(encoding="utf8"))
                    self.assertTrue(lock_data["blocked"])
                    self.assertEqual(lock_data["status"], "UNCERTAIN")
                    self.assertFalse(lock_data["stock_confirmed"])

                    # Restart launcher & run_live & run_step: MUST refuse with 0 USB calls
                    usb_calls = {"wait": 0, "connect": 0}
                    app.wait_for_drive = lambda first=True: (usb_calls.__setitem__("wait", usb_calls["wait"] + 1) or True)

                    with contextlib.redirect_stdout(io.StringIO()):
                        with self.assertRaises(SystemExit):
                            app.one_session_apply(plan, "2.01", "NTSC", None)
                        with self.assertRaises(SystemExit):
                            app.run_step(1, 1, 19, "ogfile57_c2_v1", P.PINS[(19, "ogfile57_c2_v1")], "level1920", "enc", "2.01", None)
                        res = osn.run_live(
                            plan,
                            libs,
                            osn.DesignAdapter(R, ct1, name="restart_guard_1"),
                            "2.01",
                            connect=lambda _s: usb_calls.__setitem__("connect", usb_calls["connect"] + 1),
                            pnp_sleep=0,
                        )
                    self.assertIn("unresolved recovery", res["one_session_stop"])
                    self.assertTrue(res["unresolved_recovery_blocked"]["blocked"])
                    self.assertEqual(usb_calls["wait"], 0)
                    self.assertEqual(usb_calls["connect"], 0)

                    # Corrupt or malformed lock file must fail closed before USB
                    for idx, bad_txt in enumerate(("{truncated", json.dumps({"blocked": False})), 2):
                        lock_path.write_text(bad_txt, encoding="utf8")
                        with contextlib.redirect_stdout(io.StringIO()):
                            with self.assertRaises(SystemExit):
                                app.one_session_apply(plan, "2.01", "NTSC", None)
                            res_bad = osn.run_live(
                                plan,
                                libs,
                                osn.DesignAdapter(R, ct1, name=f"restart_guard_{idx}"),
                                "2.01",
                                connect=lambda _s: usb_calls.__setitem__("connect", usb_calls["connect"] + 1),
                                pnp_sleep=0,
                            )
                        self.assertIn("unresolved recovery", res_bad["one_session_stop"])
                    self.assertEqual(usb_calls["wait"], 0)
                    self.assertEqual(usb_calls["connect"], 0)

                    # Corrupt lock must NOT be cleared by --ack-cold-boot-recovery alone
                    orig_argv = list(sys.argv)
                    try:
                        self.assertEqual(P.read_unresolved_recovery()["status"], "CORRUPT_RECOVERY_STATE")
                        sys.argv = ["open_gate_apply_c2.py", "--ack-cold-boot-recovery", "--putback"]
                        with contextlib.redirect_stdout(io.StringIO()):
                            with self.assertRaises(SystemExit) as cm_corrupt:
                                app.main()
                        self.assertEqual(cm_corrupt.exception.code, 1)
                        self.assertEqual(P.read_unresolved_recovery()["status"], "CORRUPT_RECOVERY_STATE")

                        # Restoring a valid UNCERTAIN lock: --ack-cold-boot-recovery clears it cleanly
                        lock_path.write_text(json.dumps(lock_data), encoding="utf8")
                        self.assertEqual(P.read_unresolved_recovery()["status"], "UNCERTAIN")
                        app.wait_for_drive = lambda first=True: False
                        import builtins
                        orig_bi_input = builtins.input
                        builtins.input = lambda _p="": "2.01"
                        try:
                            with contextlib.redirect_stdout(io.StringIO()):
                                with self.assertRaises(SystemExit):
                                    app.main()
                        finally:
                            builtins.input = orig_bi_input
                    finally:
                        sys.argv = orig_argv
                    self.assertIsNone(P.read_unresolved_recovery())
            finally:
                app.wait_for_drive = orig_wait
                osn.time.sleep = orig_osn_sleep
                app.time.sleep = orig_app_sleep

        self._with_patched_usb(run)

    def test_normal_path_model_and_firmware_gate_stops_before_writes_and_cleanups(self):
        import one_session as osn
        import open_gate_apply_c2 as app

        s_orig = "SYNTH_GATE_BODY_901"
        msc_h = _FakeHandle(_FakeUsbDev(vid=0x054C, pid=0x0DA5, serial=s_orig, bus=1, port_numbers=(2, 1), product="ILCE-7CM2"))
        svc_h = _FakeHandle(_FakeUsbDev(vid=0x054C, pid=0x0336, serial=s_orig, bus=1, port_numbers=(2, 1)))

        def run(svc, R, libusb):
            P.install()
            ct1.use_pmca()
            plan = [(19, "ogfile57_c2_v1", P.PINS[(19, "ogfile57_c2_v1")], "level1920", "enc")]
            lib_bytes = P.library_file(19, "ogfile57_c2_v1").read_bytes()
            libs = {"ogfile57_c2_v1": lib_bytes}
            ad = osn.DesignAdapter(R, ct1, name="gate_test")
            prior_res = b"readcheck 1 level 19\neuid 0\n== done\n"
            prior_sha = hashlib.sha256(prior_res).hexdigest()

            orig_wait = app.wait_for_drive
            orig_osn_sleep = osn.time.sleep
            orig_app_sleep = app.time.sleep
            try:
                app.wait_for_drive = lambda first=True: True
                osn.time.sleep = lambda _s: None
                app.time.sleep = lambda _s: None
                libusb.MscContext = lambda: type("_MC", (), {"openDevice": lambda _s, _h: object()})()

                bad_cases = [
                    ("wrong_version_build", {"/version.txt": b"30181_18.2026041801\n"}, "version.txt"),
                    ("missing_version_txt", {"/version.txt": None}, "version.txt"),
                    ("empty_version_txt", {"/version.txt": b"   \n"}, "version.txt"),
                    ("wrong_device_info", {"/usr/share/pmbp/DeviceInfo.xml": b"<DeviceInfo>WRONG</DeviceInfo>"}, None),
                    ("missing_device_info", {"/usr/share/pmbp/DeviceInfo.xml": None}, None),
                ]

                for label, overrides, expect_text in bad_cases:
                    with self.subTest(case=label):
                        base_files = {
                            "/tmp/jiritsu/libJit.so": lib_bytes,
                            "/tmp_wbshd/readcheck_result.txt": prior_res,
                        }
                        base_files.update(overrides)
                        sim, _ = self._make_ro_sim(files=base_files)
                        polls = [([msc_h], []), ([], [svc_h]), ([], [svc_h])]
                        svc.libusb_devices = lambda: polls.pop(0) if polls else ([], [svc_h])
                        libusb.VendorSpecificContext = lambda: type("_VC", (), {"openDevice": lambda _s, _h: sim})()

                        # 1) Direct one_session.run_live path
                        with tempfile.TemporaryDirectory() as tmp:
                            ct1.PRIVATE_ROOT = Path(tmp)
                            res = osn.run_live(plan, libs, ad, "2.01", first_clear=prior_sha, post_rejection_check=lambda _s, _p: None, pnp_sleep=0)
                            self.assertTrue(res.get("known_answer_failed"))
                            self.assertTrue(res.get("one_session_stop"))
                            if expect_text:
                                self.assertIn(expect_text, res["one_session_stop"])
                        codes = [struct.unpack_from("<HH", body, 0)[1] for _pf, body in sim.service_packets]
                        self.assertNotIn(R.SET_FILE2, codes, f"{label}: unexpected SET_FILE2")
                        self.assertNotIn(R.FILE_DELETE2, codes, f"{label}: unexpected FILE_DELETE2 cleanup before gate")
                        self.assertEqual(sim.loads, 0)
                        self.assertEqual(sim.fs.get("/tmp/jiritsu/libJit.so"), lib_bytes)
                        self.assertEqual(sim.fs.get("/tmp_wbshd/readcheck_result.txt"), prior_res)

                        # 2) Normal open_gate_apply_c2.one_session_apply launcher path
                        sim2, _ = self._make_ro_sim(files=base_files)
                        polls2 = [([msc_h], []), ([], [svc_h]), ([], [svc_h])]
                        svc.libusb_devices = lambda: polls2.pop(0) if polls2 else ([], [svc_h])
                        libusb.VendorSpecificContext = lambda: type("_VC", (), {"openDevice": lambda _s, _h: sim2})()
                        with tempfile.TemporaryDirectory() as tmp:
                            ct1.PRIVATE_ROOT = Path(tmp)
                            with contextlib.redirect_stdout(io.StringIO()):
                                with self.assertRaises(SystemExit) as cm:
                                    app.one_session_apply(plan, "2.01", "NTSC", prior_sha)
                            self.assertEqual(cm.exception.code, 1)
                        codes2 = [struct.unpack_from("<HH", body, 0)[1] for _pf, body in sim2.service_packets]
                        self.assertNotIn(R.SET_FILE2, codes2)
                        self.assertNotIn(R.FILE_DELETE2, codes2)
                        self.assertEqual(sim2.loads, 0)
                        self.assertEqual(sim2.fs.get("/tmp/jiritsu/libJit.so"), lib_bytes)
                        self.assertEqual(sim2.fs.get("/tmp_wbshd/readcheck_result.txt"), prior_res)
            finally:
                app.wait_for_drive = orig_wait
                osn.time.sleep = orig_osn_sleep
                app.time.sleep = orig_app_sleep

        self._with_patched_usb(run)

    def test_normal_launcher_exact_model_gate_and_same_body_handoff(self):
        import one_session as osn
        import open_gate_apply_c2 as app

        s_a = "SYNTH_MODEL_GATE_A_1001"
        s_b = "SYNTH_MODEL_GATE_B_2002"
        done_body = (
            b"readcheck 1 level 19\neuid 0\n"
            b"== level 19: apply the main-processor sites of ogfile57_c2_v1\n"
            b"checks passed: every guard is as in the file, every site holds the stock bytes\n"
            b"DONE: every site holds the target bytes (apply)\n"
        )
        done_result = done_body + b"== done, bytes written before this line: %d\n" % (len(done_body) + 41)

        def run(svc, R, libusb):
            P.install()
            ct1.use_pmca()
            plan = [(19, "ogfile57_c2_v1", P.PINS[(19, "ogfile57_c2_v1")], "level1920", "enc")]
            lib_bytes = P.library_file(19, "ogfile57_c2_v1").read_bytes()
            leftover_lib = P.library_file(13, "dmmwb4688_c2_v1").read_bytes()
            libs = {"ogfile57_c2_v1": lib_bytes}
            ad = osn.DesignAdapter(R, ct1, name="model_gate_test")
            prior_res = b"readcheck 1 level 19\neuid 0\n== done\n"
            prior_sha = hashlib.sha256(prior_res).hexdigest()

            orig_wait = app.wait_for_drive
            orig_osn_sleep = osn.time.sleep
            orig_app_sleep = app.time.sleep
            orig_run_helper = R.run_helper
            try:
                app.wait_for_drive = lambda first=True: True
                osn.time.sleep = lambda _s: None
                app.time.sleep = lambda _s: None

                def run_both(
                    label,
                    make_polls,
                    expect_ok,
                    expect_reason=None,
                    pre_switch=False,
                    expect_source=None,
                    expect_matched=None,
                    expect_bound=None,
                ):
                    for mode in ("run_live", "one_session_apply"):
                        with self.subTest(case=label, mode=mode):
                            sim, _ = self._make_ro_sim(files={
                                "/tmp/jiritsu/libJit.so": leftover_lib,
                                "/tmp_wbshd/readcheck_result.txt": prior_res,
                                "/version.txt": b"32014_05.2025101101\n",
                            })
                            counters = {"msc_open": 0, "vs_open": 0, "phase_a": 0}
                            polls = make_polls()
                            svc.libusb_devices = lambda: polls.pop(0) if polls else ([], [])
                            svc.phase_a = lambda _s, _i: counters.__setitem__("phase_a", counters["phase_a"] + 1)
                            libusb.MscContext = lambda: type(
                                "_MC",
                                (),
                                {"openDevice": lambda _s, _h: (counters.__setitem__("msc_open", counters["msc_open"] + 1), object())[1]},
                            )()

                            def open_vs(_s, _h):
                                counters["vs_open"] += 1
                                R.run_helper = lambda _data: (done_result, "emulated")
                                return sim

                            libusb.VendorSpecificContext = lambda: type("_VC", (), {"openDevice": open_vs})()
                            R.run_helper = lambda _data: (R.canned_result(), "canned")

                            with tempfile.TemporaryDirectory() as tmp:
                                ct1.PRIVATE_ROOT = Path(tmp)
                                if mode == "run_live":
                                    res = osn.run_live(plan, libs, ad, "2.01", first_clear=prior_sha, pnp_sleep=0)
                                    man_data = json.loads(sorted(Path(tmp).glob("CT6_*/manifest.json"))[0].read_text(encoding="utf8"))
                                else:
                                    buf = io.StringIO()
                                    if expect_ok:
                                        with contextlib.redirect_stdout(buf):
                                            app.one_session_apply(plan, "2.01", "NTSC", prior_sha)
                                    else:
                                        with contextlib.redirect_stdout(buf):
                                            with self.assertRaises(SystemExit) as cm:
                                                app.one_session_apply(plan, "2.01", "NTSC", prior_sha)
                                        self.assertEqual(cm.exception.code, 1)
                                    man_data = json.loads(sorted(Path(tmp).glob("CT6_*/manifest.json"))[0].read_text(encoding="utf8"))
                                    res = man_data["results"]

                                raw_man = json.dumps(man_data)
                                self.assertNotIn(s_a, raw_man)
                                self.assertNotIn(s_b, raw_man)
                                codes = [struct.unpack_from("<HH", body, 0)[1] for _pf, body in sim.service_packets]

                                if expect_ok:
                                    self.assertEqual(man_data["status"], "completed")
                                    self.assertEqual(res["one_session"]["done"], 1)
                                    self.assertEqual(res["model_verification"]["expected_model"], "ILCE-7CM2")
                                    self.assertEqual(
                                        res["model_verification"]["matched"],
                                        True if expect_matched is None else expect_matched,
                                    )
                                    if expect_bound is not None:
                                        self.assertEqual(res["model_verification"].get("service_body_bound"), expect_bound)
                                    self.assertEqual(res["model_verification"]["source"], expect_source or "usb_iproduct_msc")
                                    self.assertEqual(
                                        res["verified_service_model"],
                                        {"model": "ILCE-7CM2", "build": "32014_05.2025101101", "source": "version.txt"},
                                    )
                                    self.assertEqual(sim.loads, 1)
                                    self.assertEqual(codes.count(R.SET_FILE2), 1)
                                    self.assertFalse(P.recovery_lock_path().exists())
                                else:
                                    self.assertEqual(man_data["status"], "stopped")
                                    self.assertEqual(res["switch_identity_rejected"]["reason"], expect_reason)
                                    self.assertEqual(codes.count(R.SET_FILE2), 0)
                                    self.assertEqual(codes.count(R.FILE_DELETE2), 0)
                                    self.assertEqual(sim.loads, 0)
                                    self.assertEqual(sim.fs.get("/tmp/jiritsu/libJit.so"), leftover_lib)
                                    self.assertEqual(sim.fs.get("/tmp_wbshd/readcheck_result.txt"), prior_res)
                                    if pre_switch:
                                        self.assertEqual(counters["phase_a"], 0)
                                        self.assertEqual(counters["msc_open"], 0)
                                        self.assertEqual(counters["vs_open"], 0)
                                        self.assertFalse(res["switch_identity"]["switched"])
                                        self.assertIsNone(res.get("post_rejection_check"))
                                        self.assertFalse(P.recovery_lock_path().exists())

                # 1. Matching-model control (MSC -> service same body)
                msc_good = _FakeHandle(_FakeUsbDev(vid=0x054C, pid=0x0DA5, serial=s_a, bus=1, port_numbers=(2, 1), product="ILCE-7CM2"))
                svc_good = _FakeHandle(_FakeUsbDev(vid=0x054C, pid=0x0336, serial=s_a, bus=1, port_numbers=(2, 1), product="ILCE-7CM2"))
                run_both(
                    "matching_model_control",
                    lambda: [([msc_good], []), ([], [svc_good])],
                    expect_ok=True,
                    expect_source="usb_iproduct_msc",
                    expect_matched=True,
                    expect_bound=True,
                )

                # 2. Pre-switch model gate refusals (0 phase_a, 0 openDevice, 0 SET_FILE2, 0 FILE_DELETE2, 0 loads, no recovery lock)
                msc_other = _FakeHandle(_FakeUsbDev(vid=0x054C, pid=0x0DA5, serial=s_a, bus=1, port_numbers=(2, 1), product="ILCE-7M4"))
                run_both("different_model_a7iv", lambda: [([msc_other], [])], expect_ok=False, expect_reason="model_mismatch", pre_switch=True)

                for gen_name in ("DSC", "Sony DSC", "Camcorder"):
                    msc_gen = _FakeHandle(_FakeUsbDev(vid=0x054C, pid=0x0DA5, serial=s_a, bus=1, port_numbers=(2, 1), product=gen_name))
                    run_both(f"generic_model_{gen_name}", lambda h=msc_gen: [([h], [])], expect_ok=False, expect_reason="generic_model", pre_switch=True)

                for miss_val in ("", None):
                    msc_miss = _FakeHandle(_FakeUsbDev(vid=0x054C, pid=0x0DA5, serial=s_a, bus=1, port_numbers=(2, 1), product=miss_val))
                    run_both(f"missing_model_{miss_val!r}", lambda h=msc_miss: [([h], [])], expect_ok=False, expect_reason="missing_model", pre_switch=True)

                msc_unread = _FakeHandle(_FakeUsbDev(vid=0x054C, pid=0x0DA5, serial=s_a, bus=1, port_numbers=(2, 1), product_exc=OSError("usb string failed")))
                run_both("unreadable_model", lambda: [([msc_unread], [])], expect_ok=False, expect_reason="unreadable_model", pre_switch=True)

                # 3. Ambiguous & mismatched handoff cases
                msc_b = _FakeHandle(_FakeUsbDev(vid=0x054C, pid=0x0DA5, serial=s_b, bus=1, port_numbers=(2, 2), product="ILCE-7CM2"))
                run_both("ambiguous_two_msc_pre_switch", lambda: [([msc_good, msc_b], [])], expect_ok=False, expect_reason="ambiguous", pre_switch=True)

                svc_b = _FakeHandle(_FakeUsbDev(vid=0x054C, pid=0x0336, serial=s_b, bus=1, port_numbers=(2, 2), product="ILCE-7CM2"))
                run_both("ambiguous_two_service_post_switch", lambda: [([msc_good], []), ([], [svc_good, svc_b])], expect_ok=False, expect_reason="ambiguous", pre_switch=False)

                svc_diff_serial = _FakeHandle(_FakeUsbDev(vid=0x054C, pid=0x0336, serial=s_b, bus=1, port_numbers=(2, 1), product="ILCE-7CM2"))
                run_both("post_switch_serial_mismatch", lambda: [([msc_good], []), ([], [svc_diff_serial])], expect_ok=False, expect_reason="serial_mismatch", pre_switch=False)

                svc_diff_port = _FakeHandle(_FakeUsbDev(vid=0x054C, pid=0x0336, serial=s_a, bus=1, port_numbers=(2, 4), product="ILCE-7CM2"))
                run_both("post_switch_topology_mismatch", lambda: [([msc_good], []), ([], [svc_diff_port])], expect_ok=False, expect_reason="topology_mismatch", pre_switch=False)

                # 3b. Post-switch product descriptor consistency (contradictory refused; known generic "Sony USB Device" preserved)
                svc_contradict = _FakeHandle(_FakeUsbDev(vid=0x054C, pid=0x0336, serial=s_a, bus=1, port_numbers=(2, 1), product="ILCE-7M4"))
                run_both("post_switch_contradictory_model", lambda: [([msc_good], []), ([], [svc_contradict])], expect_ok=False, expect_reason="post_switch_model_mismatch", pre_switch=False)

                svc_sony_generic = _FakeHandle(_FakeUsbDev(vid=0x054C, pid=0x0336, serial=s_a, bus=1, port_numbers=(2, 1), product="Sony USB Device"))
                run_both(
                    "post_switch_generic_sony_usb_device",
                    lambda: [([msc_good], []), ([], [svc_sony_generic])],
                    expect_ok=True,
                    expect_source="usb_iproduct_msc",
                    expect_matched=True,
                    expect_bound=True,
                )

                # 4. Direct service attach: only exact ILCE-7CM2 is accepted; mismatch, generic, missing, or unreadable refused before opening session
                svc_other = _FakeHandle(_FakeUsbDev(vid=0x054C, pid=0x0336, serial=s_a, bus=1, port_numbers=(2, 1), product="ILCE-7M4"))
                run_both("direct_service_model_mismatch", lambda: [([], [svc_other])], expect_ok=False, expect_reason="model_mismatch", pre_switch=True)

                svc_gen = _FakeHandle(_FakeUsbDev(vid=0x054C, pid=0x0336, serial=s_a, bus=1, port_numbers=(2, 1), product="DSC"))
                run_both("direct_service_generic_dsc", lambda: [([], [svc_gen])], expect_ok=False, expect_reason="generic_model", pre_switch=True)

                run_both("direct_service_generic_sony_usb_device", lambda: [([], [svc_sony_generic])], expect_ok=False, expect_reason="model_mismatch", pre_switch=True)

                for miss_val in ("", None):
                    svc_miss = _FakeHandle(_FakeUsbDev(vid=0x054C, pid=0x0336, serial=s_a, bus=1, port_numbers=(2, 1), product=miss_val))
                    run_both(f"direct_service_missing_model_{miss_val!r}", lambda h=svc_miss: [([], [h])], expect_ok=False, expect_reason="missing_model", pre_switch=True)

                svc_unread = _FakeHandle(_FakeUsbDev(vid=0x054C, pid=0x0336, serial=s_a, bus=1, port_numbers=(2, 1), product_exc=OSError("usb string failed")))
                run_both("direct_service_unreadable_model", lambda: [([], [svc_unread])], expect_ok=False, expect_reason="unreadable_model", pre_switch=True)

                run_both(
                    "direct_service_matching_model",
                    lambda: [([], [svc_good])],
                    expect_ok=True,
                    expect_source="usb_iproduct_service",
                    expect_matched=True,
                )
            finally:
                app.wait_for_drive = orig_wait
                osn.time.sleep = orig_osn_sleep
                app.time.sleep = orig_app_sleep
                R.run_helper = orig_run_helper

        self._with_patched_usb(run)


if __name__ == "__main__":
    unittest.main()
