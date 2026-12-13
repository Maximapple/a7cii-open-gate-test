import io
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "windows/tools/camera_tests/CT6_memory_read_check"))
import open_gate_apply_c2  # noqa: E402


class A7ciiApplyFlagsTests(unittest.TestCase):
    def test_firmware_shown_variants(self):
        with mock.patch("builtins.input", side_effect=AssertionError("unexpected input")), redirect_stdout(io.StringIO()):
            self.assertEqual(open_gate_apply_c2.firmware_shown(["--firmware", open_gate_apply_c2.FIRMWARE]), open_gate_apply_c2.FIRMWARE)
            self.assertEqual(open_gate_apply_c2.firmware_shown([f"--firmware={open_gate_apply_c2.FIRMWARE}"]), open_gate_apply_c2.FIRMWARE)
            with self.assertRaises(SystemExit):
                open_gate_apply_c2.firmware_shown(["--firmware"])
            with self.assertRaises(SystemExit):
                open_gate_apply_c2.firmware_shown(["--firmware", "9.99"])

        with mock.patch("builtins.input", return_value=f" {open_gate_apply_c2.FIRMWARE} "):
            self.assertEqual(open_gate_apply_c2.firmware_shown([]), open_gate_apply_c2.FIRMWARE)

    def test_confirmed_variants(self):
        with mock.patch("builtins.input", side_effect=AssertionError("unexpected input")), redirect_stdout(io.StringIO()):
            self.assertTrue(open_gate_apply_c2.confirmed(["-y"]))
            self.assertTrue(open_gate_apply_c2.confirmed(["--yes"]))
        with mock.patch("builtins.input", return_value="YES"):
            self.assertTrue(open_gate_apply_c2.confirmed([]))
        with mock.patch("builtins.input", return_value="no"):
            self.assertFalse(open_gate_apply_c2.confirmed([]))

    def test_main_and_standalone_accept_flags(self):
        called = []
        argv = ["open_gate_apply_c2.py", "--ntsc", "--firmware", open_gate_apply_c2.FIRMWARE, "-y"]
        with mock.patch.object(sys, "argv", argv), \
                mock.patch("builtins.input", side_effect=AssertionError("unexpected input")), \
                mock.patch.object(open_gate_apply_c2, "one_session_apply", side_effect=lambda *a: called.append(a)), \
                redirect_stdout(io.StringIO()):
            open_gate_apply_c2.main()
        self.assertEqual(len(called), 1)

        called.clear()
        with mock.patch.object(sys, "argv", ["open_gate_apply_c2.py", "--big6-only", f"--firmware={open_gate_apply_c2.FIRMWARE}", "--yes"]), \
                mock.patch("builtins.input", side_effect=AssertionError("unexpected input")), \
                mock.patch.object(open_gate_apply_c2, "one_session_apply", side_effect=lambda *a: called.append(a)), \
                redirect_stdout(io.StringIO()):
            open_gate_apply_c2.big6_standalone(False, sys.argv[1:])
        self.assertEqual(len(called), 1)


if __name__ == "__main__":
    unittest.main()
