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
    n = 0
    for i in range(e_phnum):
        pt, _, po, _, _, fs, _, _ = struct.unpack_from("<IIQQQQQQ", so_bytes, e_phoff + i * e_phentsize)
        if pt == 2:
            for off in range(po, po + fs, 16):
                tag, _ = struct.unpack_from("<qQ", so_bytes, off)
                if tag == 0:
                    break
                if tag == 1:
                    n += 1
    return n


class Wave28FC2Tests(unittest.TestCase):
    def test_hfr_fallback_pinned_clean_and_wired(self):
        entries = [
            (16, "hfr_cp_c2_v1", "libJit_c2_level16_hfr_cp_c2_v1.so", "24125aa9a84864e7546a94b4795b28625bc564330544d726f9af6d530754b27a", 1),
            (17, "hfr_cp_c2_v1", "libJit_c2_level17_hfr_cp_c2_v1.so", "0d1ddeb30b5dd8aa4d46f83d92d3d88571e48d7a7273908885c180d0c27b660f", 1),
            (16, "hfr_mpr_c2_v1", "libJit_c2_level16_hfr_mpr_c2_v1.so", "7db8b0af1e31a9ea04c6ea282f15bba2b1bd7703ea1f7cc8b20422db73c0d1b2", 0),
            (17, "hfr_mpr_c2_v1", "libJit_c2_level17_hfr_mpr_c2_v1.so", "bae706ad8ff83dd13cd7d1060ff63581b87aeab131fec0e71992716b10cf4e07", 0),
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
            self.assertEqual(d["sites"], d["writes"])
        self.assertEqual(A.HFR_CP[1], "hfr_cp_c2_v1")
        self.assertEqual(A.HFR_MPR[1], "hfr_mpr_c2_v1")
        pb = A.putback_steps([A.HFR_CP, A.HFR_MPR])
        self.assertEqual([(s[0], s[1]) for s in pb], [(17, "hfr_mpr_c2_v1"), (17, "hfr_cp_c2_v1")])


if __name__ == "__main__":
    unittest.main()
