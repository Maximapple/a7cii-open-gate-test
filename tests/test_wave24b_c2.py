import hashlib
import json
import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
sys.path.insert(0, str(CT6))
import c2_level_run as R
import open_gate_apply_c2 as A

LEAK_TOKS = (b"/Us" + b"ers/", b".par" + b"adev", b"D08D60" + b"1F53D9")


def _dt_needed(so_bytes: bytes) -> int:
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


class Wave24BC2Tests(unittest.TestCase):
    def test_libs_pinned_clean_and_wired(self):
        entries = [
            (16, "histlvl_c2_v1", "libJit_c2_level16_histlvl_c2_v1.so", "77f568622827924bf23656cdad03e38c822dd2b9d9558ab7606ddacf30881b95", 0),
            (17, "histlvl_c2_v1", "libJit_c2_level17_histlvl_c2_v1.so", "e62a7cbaf30799de02c216f6e8e7f0075b7e8ce4d0a074e594b9290ef17f640c", 0),
            (16, "lcddcal_c2_v1", "libJit_c2_level16_lcddcal_c2_v1.so", "1039dae03e73997b348ab6c51fd6f15a1a43f823ad2b22acfbc4c2f93653e8c6", 1),
            (17, "lcddcal_c2_v1", "libJit_c2_level17_lcddcal_c2_v1.so", "a4e6252e1fdbff60cdac7ca52c2b0a7161d39b40da395860bedef5dbe0c3ff04", 1),
            (16, "vertdisp_c2_v1", "libJit_c2_level16_vertdisp_c2_v1.so", "9c950ae2b06930ec836faf65c3d705211e2fb37a7cdcdb00ac7201e4895d166a", 0),
            (17, "vertdisp_c2_v1", "libJit_c2_level17_vertdisp_c2_v1.so", "85bd7a9f5d31114954f1635a9376fd479bf655e3758cdbc6a277461fc31a1295", 0),
            (16, "dsqprot_c2_v1", "libJit_c2_level16_dsqprot_c2_v1.so", "8a21c23ad34bf43774de59ee88c08ac4bc8d0adc186ae63a6d0784840721b60b", 1),
            (17, "dsqprot_c2_v1", "libJit_c2_level17_dsqprot_c2_v1.so", "f37d31fc3e719456e7202f22f8a7777ace550b9ad74b1fb440a224ba0ca63daa", 1),
            (16, "vnroff_c2_v1", "libJit_c2_level16_vnroff_c2_v1.so", "24381c635ff506d4e5c037dada63302ef43861bce69ec3777693e40eba2b153b", 1),
            (17, "vnroff_c2_v1", "libJit_c2_level17_vnroff_c2_v1.so", "320d4a6ec99bf277cea602960f73e3e707750d2a307b0cb303e702d015ff78dc", 1),
        ]
        for lvl, design, fn, want_sha, want_needed in entries:
            b = (CT6 / "helper_c2" / fn).read_bytes()
            self.assertLessEqual(len(b), 65520)
            self.assertEqual(hashlib.sha256(b).hexdigest(), want_sha)
            self.assertEqual(struct.unpack_from("<H", b, 18)[0], 183)
            self.assertEqual(_dt_needed(b), want_needed)
            for tok in LEAK_TOKS:
                self.assertNotIn(tok, b)
            self.assertEqual(R.PINS[(lvl, design)], want_sha)
            d = json.loads((ROOT / "windows/tools/modding/designs" / f"{design}.json").read_text())
            self.assertTrue(d["ram_only"])
            self.assertIn("OFFLINE-EMULATED ONLY", d["status"])

        for attr, design in (
            ("HISTLVL", "histlvl_c2_v1"),
            ("LCDDCAL", "lcddcal_c2_v1"),
            ("VERTDISP", "vertdisp_c2_v1"),
            ("DSQPROT", "dsqprot_c2_v1"),
            ("VNROFF", "vnroff_c2_v1"),
        ):
            self.assertEqual(getattr(A, attr)[1], design)


if __name__ == "__main__":
    unittest.main()
