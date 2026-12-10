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


if __name__ == "__main__":
    unittest.main()
