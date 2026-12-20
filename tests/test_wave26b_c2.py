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


class Wave26BC2Tests(unittest.TestCase):
    def test_og_rt300_pinned_clean_and_wired(self):
        entries = [
            (16, "libJit_c2_level16_og_rt300_c2_v1.so", "9e53fdf5eafe017add48ec7d816c97c20798d816328e51ca9f6e44cd4bb254ee"),
            (17, "libJit_c2_level17_og_rt300_c2_v1.so", "c873418b026cd59ea345875422eb41c9b6313dde357077fefdc2a8be4f4100e8"),
        ]
        for lvl, fn, want_sha in entries:
            b = (CT6 / "helper_c2" / fn).read_bytes()
            self.assertLessEqual(len(b), 65520)
            self.assertEqual(hashlib.sha256(b).hexdigest(), want_sha)
            self.assertEqual(struct.unpack_from("<H", b, 18)[0], 183)
            self.assertEqual(_dt_needed(b), 0)
            for tok in LEAK_TOKS:
                self.assertNotIn(tok, b)
            self.assertEqual(R.PINS[(lvl, "og_rt300_c2_v1")], want_sha)
        self.assertEqual(A.OG_RT300[1], "og_rt300_c2_v1")
        d = json.loads((ROOT / "windows/tools/modding/designs/og_rt300_c2_v1.json").read_text())
        self.assertTrue(d["ram_only"])
        self.assertIn("OFFLINE-EMULATED ONLY", d["status"])
        self.assertEqual(d["never_pair_with"], ["--rate100"])


if __name__ == "__main__":
    unittest.main()
