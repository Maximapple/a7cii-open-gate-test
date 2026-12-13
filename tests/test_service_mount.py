import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "windows/tools/camera_tests/CT6_memory_read_check"))
import open_gate_apply_c2  # noqa: E402

c, R, osn = open_gate_apply_c2.one_session_modules()


def _prepare_level13():
    step = open_gate_apply_c2.DMM
    ad = osn.DesignAdapter(R, c)
    return ad.prepare(step)


class ServiceMountTests(unittest.TestCase):
    def run_known_answer(self, fault=None, files=None):
        lib = _prepare_level13()

        def body(session, cam, _lib):
            R.known_answer(session, cam)

        return R.simulate(lib, body, files=files, fault=fault)

    def test_pre_mounted_camera_sends_zero_mount_packets(self):
        session, sim, stopped = self.run_known_answer()
        self.assertIsNone(stopped)
        self.assertEqual(R.sent(session), ["SET_FILE_PATH", "GET_FILE2"])
        self.assertEqual(sim.mount_log, [])

    def test_unmounted_camera_mounts_retries_and_unmounts_in_finally(self):
        session, sim, stopped = self.run_known_answer(fault="nomount")
        self.assertIsNone(stopped)
        self.assertEqual(
            R.sent(session),
            ["SET_FILE_PATH", "GET_FILE2", "JIRITSU_MOUNT", "SET_FILE_PATH", "GET_FILE2", "JIRITSU_MOUNT"],
        )
        self.assertEqual(sim.mount_log, ["0000", "0001"])
        self.assertFalse(sim.mounted)
        self.assertEqual(sim.unexpected, [])

    def test_unmounted_camera_full_body_run_mounts_once_and_unmounts_last(self):
        lib = _prepare_level13()
        session, sim, stopped = R.simulate(lib, R.body_run, fault="nomount")
        self.assertIsNone(stopped)
        names = R.sent(session)
        self.assertEqual(names.count("JIRITSU_MOUNT"), 2)
        self.assertLess(names.index("JIRITSU_MOUNT"), names.index("SET_FILE2"))
        self.assertEqual(names[-1], "JIRITSU_MOUNT")
        self.assertEqual(sim.mount_log, ["0000", "0001"])
        self.assertFalse(sim.mounted)
        self.assertNotIn("/tmp/jiritsu/libJit.so", sim.fs)
        self.assertEqual(sim.unexpected, [])

    def test_unmounted_camera_mid_session_failure_still_unmounts(self):
        lib = _prepare_level13()
        session, sim, stopped = R.simulate(lib, R.body_run, files={"/tmp/jbusy": b""}, fault="nomount")
        self.assertIsNotNone(stopped)
        self.assertEqual(R.sent(session).count("SET_FILE2"), 0)
        self.assertEqual(sim.mount_log, ["0000", "0001"])
        self.assertFalse(sim.mounted)

    def test_mount_failure_stops_cleanly_with_no_writes_and_no_unmount(self):
        session, sim, stopped = self.run_known_answer(fault="mountfail")
        self.assertIsNotNone(stopped)
        self.assertIn("JIRITSU_MOUNT", stopped)
        self.assertEqual(sim.mount_log, ["0000"])
        self.assertEqual(R.sent(session), ["SET_FILE_PATH", "GET_FILE2", "JIRITSU_MOUNT"])
        self.assertNotIn("SET_FILE2", R.sent(session))
        self.assertFalse(sim.mounted)

    def test_mount_transport_error_stops_cleanly_with_no_writes_and_no_unmount(self):
        lib = _prepare_level13()
        session, sim, stopped = R.simulate(lib, R.body_run, fault="mountdead")
        self.assertIsNotNone(stopped)
        self.assertIn("JIRITSU_MOUNT", stopped)
        self.assertEqual(sim.mount_log, ["0000"])
        self.assertNotIn("SET_FILE2", R.sent(session))
        self.assertFalse(sim.mounted)

    def test_one_session_unmounted_completes_all_steps_and_unmounts(self):
        steps = open_gate_apply_c2.for_family(open_gate_apply_c2.STATES["default"]["steps"], "NTSC")
        ad = osn.DesignAdapter(R, c)
        libs = osn.libraries(steps, ad)
        session, sim, stopped = osn.simulate(steps, libs, ad, fault="nomount", judge=lambda s, f: (True, "ok", False))
        self.assertIsNone(stopped)
        names = R.sent(session)
        self.assertEqual(names.count("JIRITSU_MOUNT"), 2)
        self.assertEqual(sim.mount_log, ["0000", "0001"])
        self.assertFalse(sim.mounted)
        self.assertEqual(names[-1], "JIRITSU_MOUNT")
        self.assertEqual(session.results["one_session"]["done"], len(steps))

    def test_guard_payload_rules_and_format_refusal(self):
        rules = R.rules(b"x")
        for form, allowed in (
            (b"\x00\x00", True),
            (b"\x00\x01", True),
            (b"\x01\x00", False),
            (b"\x00", False),
            (b"", False),
            (b"\x00\x00\x00", False),
            (b"\x01\x01", False),
        ):
            packet = b"\x01\x10\x02\x40" + form
            if allowed:
                self.assertEqual(c.classify_service_packet(c.PFUNC_ADJUST, packet, rules), "JIRITSU_MOUNT")
            else:
                with self.assertRaises(c.GuardRefusal):
                    c.classify_service_packet(c.PFUNC_ADJUST, packet, rules)
        with self.assertRaises(c.GuardRefusal):
            c.classify_service_packet(c.PFUNC_ADJUST, b"\x01\x10\x03\x40\x00", rules)

    def test_guard_stateful_second_mount_and_unrequested_unmount(self):
        rules = R.rules(b"x")
        g = R.Guard.__new__(R.Guard)
        g.mounted, g.rules = False, rules
        with self.assertRaises(c.GuardRefusal):
            R.Guard.send(g, c.PFUNC_ADJUST, b"\x01\x10\x02\x40\x00\x01")
        g.mounted = True
        with self.assertRaises(c.GuardRefusal):
            R.Guard.send(g, c.PFUNC_ADJUST, b"\x01\x10\x02\x40\x00\x00")

    def test_status_text_includes_mount_and_folder_codes(self):
        for code in (0x10000004, 0x10000005, 0x1000000D, 0x1000000E):
            self.assertIn(code, R.STATUS_TEXT)
            self.assertNotIn("not a status this script knows", R.text(code))


if __name__ == "__main__":
    unittest.main()
