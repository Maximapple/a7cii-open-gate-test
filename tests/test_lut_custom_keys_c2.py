import hashlib, json, struct, sys, unittest
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / 'windows/tools/camera_tests/CT6_memory_read_check'
sys.path.insert(0, str(CT6))
import c2_level_run as R
import open_gate_apply_c2 as A
class LutCustomKeysTests(unittest.TestCase):
    def test_libs_pinned_size_arch_dt_needed_and_clean(self):
        entries = [('libJit_c2_level16_lutck_c2_v1.so', 'f4c81f5e4b7fc0a53a0b074d560e79d4e97e09e3db9f0a0b917dfa523bd82c70', 'lutck_c2_v1'), ('libJit_c2_level17_lutck_c2_v1.so', '189f390726d46db3ccc62b53adbbe272a7c30c4af7144539804ad96d5ba8da6f', 'lutck_c2_v1')]
        for fn, want_sha, design in entries:
            p = CT6 / 'helper_c2' / fn
            self.assertTrue(p.is_file(), str(p))
            b = p.read_bytes()
            self.assertLessEqual(len(b), 65520)
            self.assertEqual(hashlib.sha256(b).hexdigest(), want_sha)
            self.assertEqual(struct.unpack_from('<H', b, 18)[0], 183)
            e_phoff = struct.unpack_from('<Q', b, 0x20)[0]
            e_phentsize, e_phnum = struct.unpack_from('<HH', b, 0x36)
            needed = 0
            for i in range(e_phnum):
                pt, _, po, _, _, fs, _, _ = struct.unpack_from('<IIQQQQQQ', b, e_phoff + i * e_phentsize)
                if pt == 2:
                    for off in range(po, po + fs, 16):
                        tag, _ = struct.unpack_from('<qQ', b, off)
                        if tag == 0: break
                        if tag == 1: needed += 1
            self.assertEqual(needed, 0)
            for tok in (b'/Users/', b'.paradev', b'D08D601F53D9'):
                self.assertNotIn(tok, b)
            d = json.loads((ROOT / 'windows/tools/modding/designs' / f'{design}.json').read_text())
            self.assertTrue(d['ram_only'])
            self.assertTrue(d['still_flags_zero'])
            self.assertIn('OFFLINE-EMULATED ONLY', d['status'])
    def test_pins_and_step(self):
        self.assertEqual(R.PINS[(16, 'lutck_c2_v1')], 'f4c81f5e4b7fc0a53a0b074d560e79d4e97e09e3db9f0a0b917dfa523bd82c70')
        self.assertEqual(R.PINS[(17, 'lutck_c2_v1')], '189f390726d46db3ccc62b53adbbe272a7c30c4af7144539804ad96d5ba8da6f')
        self.assertEqual(A.LUTCK[1], 'lutck_c2_v1')
if __name__ == '__main__': unittest.main()
