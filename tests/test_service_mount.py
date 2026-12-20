import contextlib
import io
import struct
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
sys.path.insert(0, str(CT6.parent / "CT1_usb_first_contact"))
sys.path.insert(0, str(CT6))
import c2_level_run as P  # noqa: E402
import ct1_common as c  # noqa: E402
import ct6_level1_run as R  # noqa: E402
import one_session as osn  # noqa: E402

ORIGINAL_15_NAMES = {
    "the library with one bit changed",
    "any other file content",
    "a write with the code in its short form",
    "a write to the memory card",
    "a path off the list",
    "delete with another selector",
    "the older delete command",
    "format of the service partition",
    "the mode command",
    "the start command",
    "firmware through the service route",
    "backup write",
    "coprocessor flash write",
    "coprocessor debug write",
    "firmware update",
}


class ServiceMountTests(unittest.TestCase):
    def setUp(self):
        self._orig = (
            c.EXPECTED_FIRMWARE,
            dict(R.DESIGN_LIBS),
            R.run_helper,
            dict(R.KNOWN_LIBS),
            R.REMOVE_HINT,
            R.selftest,
            R.LEVEL,
            R.DESIGN,
            R.LIB,
            R.LIB_SHA256,
            R.known_answer,
            R.make_sim,
            R.check_result,
        )
        P.install()
        c.use_pmca()
        R.LEVEL = 19
        R.DESIGN = "ogfile2560_hs_s_c2_v2"
        R.LIB = P.library_file(19, R.DESIGN)
        R.LIB_SHA256 = P.PINS[(19, R.DESIGN)]
        self.lib = R.LIB.read_bytes()

    def tearDown(self):
        (
            c.EXPECTED_FIRMWARE,
            design_libs,
            R.run_helper,
            known_libs,
            R.REMOVE_HINT,
            R.selftest,
            R.LEVEL,
            R.DESIGN,
            R.LIB,
            R.LIB_SHA256,
            R.known_answer,
            R.make_sim,
            R.check_result,
        ) = self._orig
        R.DESIGN_LIBS = design_libs
        R.KNOWN_LIBS = known_libs

    def _run_known_answer(self, fault=None):
        def body(session, cam, _lib):
            R.known_answer(session, cam)

        return R.simulate(self.lib, body, fault=fault)

    def test_premounted_unit_sends_zero_mount_packets(self):
        session, sim, stopped = self._run_known_answer()
        self.assertIsNone(stopped)
        # a7cii-20250923-support adds the fail-closed read-only version.txt preflight read after DeviceInfo.xml.
        self.assertEqual(R.sent(session), ["SET_FILE_PATH", "GET_FILE2", "SET_FILE_PATH", "GET_FILE2"])
        self.assertEqual(sim.mount_log, [])
        self.assertNotIn("jiritsu_mount", session.results)

        session_full, sim_full, stopped_full = R.simulate(self.lib, R.body_run)
        self.assertIsNone(stopped_full)
        self.assertEqual(sim_full.mount_log, [])
        self.assertNotIn("JIRITSU_MOUNT", R.sent(session_full))

    def test_unmounted_unit_mounts_once_completes_and_unmounts_in_finally(self):
        session, sim, stopped = self._run_known_answer(fault="nomount")
        self.assertIsNone(stopped)
        # DeviceInfo.xml triggers JIRITSU_MOUNT + retry, then version.txt preflight read, then unmount in finally.
        self.assertEqual(
            R.sent(session),
            ["SET_FILE_PATH", "GET_FILE2", "JIRITSU_MOUNT", "SET_FILE_PATH", "GET_FILE2", "SET_FILE_PATH", "GET_FILE2", "JIRITSU_MOUNT"],
        )
        self.assertEqual(sim.mount_log, ["0000", "0001"])
        self.assertFalse(sim.mounted)
        self.assertEqual(sim.unexpected, [])
        self.assertEqual(session.results["jiritsu_mount"], {"status": R.ST_OK, "unmount_status": R.ST_OK})

    def test_unmounted_unit_full_check_and_one_session_plan(self):
        session, sim, stopped = R.simulate(self.lib, R.body_run, fault="nomount")
        names = R.sent(session)
        self.assertIsNone(stopped)
        self.assertEqual(sim.unexpected, [])
        self.assertEqual(sim.mount_log, ["0000", "0001"])
        self.assertFalse(sim.mounted)
        self.assertNotIn("/tmp/jiritsu/libJit.so", sim.fs)
        self.assertEqual(names.count("JIRITSU_MOUNT"), 2)
        self.assertLess(names.index("JIRITSU_MOUNT"), names.index("SET_FILE2"))
        self.assertEqual(names[-1], "JIRITSU_MOUNT")

        plan = [(19, R.DESIGN, R.LIB_SHA256, "level19", "simulated step")]
        ad = osn.DesignAdapter(R, c)
        libs = osn.libraries(plan, ad)
        s_multi, sim_multi, stop_multi = osn.simulate(
            plan, libs, ad, fault="nomount", judge=lambda step, facts: (True, "ok", False)
        )
        multi_names = R.sent(s_multi)
        self.assertIsNone(stop_multi)
        self.assertEqual(sim_multi.unexpected, [])
        self.assertEqual(s_multi.results["one_session"]["done"], len(plan))
        self.assertEqual(sim_multi.mount_log, ["0000", "0001"])
        self.assertEqual(multi_names.count("JIRITSU_MOUNT"), 2)
        self.assertEqual(multi_names[-1], "JIRITSU_MOUNT")
        self.assertFalse(sim_multi.mounted)

    def test_non_nomount_errors_stop_immediately_with_zero_writes_and_no_mount(self):
        for err_status in (0x10000006, 0x10000008, 0x10000009, 0x1000000B, 0x10000011, 0x10000201):
            orig_cmd = R.command

            def fake_cmd(camera, code, payload, _st=err_status, _orig=orig_cmd):
                if code == R.GET_FILE2:
                    return _st, b""
                return _orig(camera, code, payload)

            with mock.patch.object(R, "command", side_effect=fake_cmd):
                session, sim, stopped = R.simulate(self.lib, R.body_run)
            self.assertIsNotNone(stopped, hex(err_status))
            self.assertEqual(sim.mount_log, [], hex(err_status))
            self.assertNotIn("JIRITSU_MOUNT", R.sent(session), hex(err_status))
            self.assertNotIn("SET_FILE2", R.sent(session), hex(err_status))

    def test_mid_session_failure_still_unmounts_in_finally(self):
        def body(session, cam, _lib):
            R.known_answer(session, cam)
            raise c.StopTest("mid-session failure")

        session, sim, stopped = R.simulate(self.lib, body, fault="nomount")
        self.assertEqual(stopped, "mid-session failure")
        self.assertEqual(sim.mount_log, ["0000", "0001"])
        self.assertFalse(sim.mounted)
        self.assertEqual(R.sent(session)[-1], "JIRITSU_MOUNT")

        session_busy, sim_busy, stopped_busy = R.simulate(self.lib, R.body_run, files={"/tmp/jbusy": b""}, fault="nomount")
        self.assertIsNotNone(stopped_busy)
        self.assertEqual(R.sent(session_busy).count("SET_FILE2"), 0)
        self.assertEqual(sim_busy.mount_log, ["0000", "0001"])
        self.assertFalse(sim_busy.mounted)

    def test_failed_and_transport_error_mount_stop_cleanly_without_unmount(self):
        for fault in ("mountfail", "mountdead"):
            session, sim, stopped = R.simulate(self.lib, R.body_run, fault=fault)
            self.assertIsNotNone(stopped)
            self.assertIn("JIRITSU_MOUNT", stopped)
            self.assertEqual(sim.mount_log, ["0000"])
            self.assertEqual(R.sent(session), ["SET_FILE_PATH", "GET_FILE2", "JIRITSU_MOUNT"])
            self.assertNotIn("SET_FILE2", R.sent(session))
            self.assertFalse(sim.mounted)

    def test_guard_payload_rules_refusals_and_stateful_mount_guards(self):
        refused = R.refusals(self.lib)
        self.assertEqual(len(refused), 19)
        self.assertTrue(ORIGINAL_15_NAMES.issubset(set(refused)))

        rules = R.rules(self.lib)
        for form, allowed in (
            (b"\x00\x00", True),
            (b"\x00\x01", True),
            (b"\x01\x00", False),
            (b"\x01\x01", False),
            (b"\x00", False),
            (b"", False),
            (b"\x00\x00\x00", False),
        ):
            pkt = struct.pack("<HH", 0x1001, R.JIRITSU_MOUNT) + form
            if allowed:
                self.assertEqual(c.classify_service_packet(c.PFUNC_ADJUST, pkt, rules), "JIRITSU_MOUNT")
            else:
                with self.assertRaises(c.GuardRefusal):
                    c.classify_service_packet(c.PFUNC_ADJUST, pkt, rules)

        with self.assertRaises(c.GuardRefusal):
            c.classify_service_packet(c.PFUNC_ADJUST, b"\x01\x10\x03\x40\x00", rules)

        g = R.Guard.__new__(R.Guard)
        g.mounted, g.rules = False, rules
        with self.assertRaises(c.GuardRefusal):
            R.Guard.send(g, c.PFUNC_ADJUST, struct.pack("<HH", 0x1001, R.JIRITSU_MOUNT) + b"\x00\x01")
        g.mounted = True
        with self.assertRaises(c.GuardRefusal):
            R.Guard.send(g, c.PFUNC_ADJUST, struct.pack("<HH", 0x1001, R.JIRITSU_MOUNT) + b"\x00\x00")
        with mock.patch.object(c.ServiceGuard, "send", side_effect=RuntimeError("USB drop")):
            with self.assertRaises(RuntimeError):
                R.Guard.send(g, c.PFUNC_ADJUST, struct.pack("<HH", 0x1001, R.JIRITSU_MOUNT) + b"\x00\x01")
        self.assertFalse(g.mounted)

    def test_status_text_and_unmount_error_recording(self):
        for code in (0x10000004, 0x10000005, 0x1000000D, 0x1000000E):
            self.assertIn(code, R.STATUS_TEXT)
            self.assertNotIn("not a status this script knows", R.text(code))

        with contextlib.redirect_stdout(io.StringIO()):
            g = R.Guard.__new__(R.Guard)
            g.mounted = True

            class FailingCam:
                def _sendAdjustControlPacket(self, _cat, _code, _payload):
                    raise RuntimeError("USB disconnect")

            s_err = c.Session("sim", write=False, test="CT6")
            s_err.results["jiritsu_mount"] = {"status": R.ST_OK}
            R.release_service_partition(s_err, FailingCam(), g)
            self.assertIn("RuntimeError: USB disconnect", s_err.results["jiritsu_mount"]["unmount_error"])


if __name__ == "__main__":
    unittest.main()
