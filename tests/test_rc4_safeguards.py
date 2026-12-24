# SPDX-License-Identifier: GPL-3.0-only
"""Regression tests for A7C II RC4 safeguards:
- Diff 1: c2_level_run.known_answer() session latch and strict reply typing
- Diff 2: one_session.body() + open_gate_apply_c2.outcome() confirmed cleanup, last_result_sha() -> None
- Diff 3+4: ct6_level1_run.py fail-closed leftover/standalone cleanup and SystemExit(1)
- CYCLE completed-step gating on default --putback
- All 12 reproducibly rebuilt opt-in patchset helper pins and committed headers

STATUS: OFFLINE-EMULATED / UNIT-TESTED ONLY (no camera run).
"""
import hashlib
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows" / "tools" / "camera_tests" / "CT6_memory_read_check"
CT1 = ROOT / "windows" / "tools" / "camera_tests" / "CT1_usb_first_contact"
sys.path.insert(0, str(CT1))
sys.path.insert(0, str(CT6))

import ct1_common as c  # noqa: E402
import ct6_level1_run as R  # noqa: E402
import c2_level_run as P  # noqa: E402
import one_session as osn  # noqa: E402
import open_gate_apply_c2 as A  # noqa: E402

GOOD_RAW = b"32014_05.2025101101\n"
ALT_RAW = b"32014_05.2025092301\n"

REBUILT_12 = [
    (16, "histlvl_c2_v1", "509485f2a31325b58c5f4afc15fbd94c773a36195399478e74da1a6585a01613", 0, b"/appFw.so"),
    (17, "histlvl_c2_v1", "0bcf040563690574256df66fa43da46bebaac44997468e9f9035d414ff39cad2", 0, b"/appFw.so"),
    (16, "vertdisp_c2_v1", "d9fe9c0da9596d73d36214475677fad0f547ff9b571774846036c65aac90ad51", 0, b"/appFw.so"),
    (17, "vertdisp_c2_v1", "e5fa780dad887e6c3850cff31886f133f7150504d47fc9870b11a210207a7b44", 0, b"/appFw.so"),
    (16, "hfr_cp_c2_v1", "24125aa9a84864e7546a94b4795b28625bc564330544d726f9af6d530754b27a", 1, None),
    (17, "hfr_cp_c2_v1", "0d1ddeb30b5dd8aa4d46f83d92d3d88571e48d7a7273908885c180d0c27b660f", 1, None),
    (16, "hfr_mpr_c2_v1", "7db8b0af1e31a9ea04c6ea282f15bba2b1bd7703ea1f7cc8b20422db73c0d1b2", 0, b"/libmpr.so"),
    (17, "hfr_mpr_c2_v1", "bae706ad8ff83dd13cd7d1060ff63581b87aeab131fec0e71992716b10cf4e07", 0, b"/libmpr.so"),
    (16, "og_rt300_c2_v1", "dc1f65680781ab9791f8910c7bc847a6b7261e2d73185d30746250d7caa33e93", 0, b"/libmpr.so"),
    (17, "og_rt300_c2_v1", "91dbe9b943a6483edf93a7074d43dbedf9fa4dc28085cb2aa0c1ec3a22f2094e", 0, b"/libmpr.so"),
    (16, "lutck_c2_v1", "f4c81f5e4b7fc0a53a0b074d560e79d4e97e09e3db9f0a0b917dfa523bd82c70", 0, b"/appFw.so"),
    (17, "lutck_c2_v1", "189f390726d46db3ccc62b53adbbe272a7c30c4af7144539804ad96d5ba8da6f", 0, b"/appFw.so"),
]


class _FakeSession:
    def __init__(self, results=None):
        self.results = {} if results is None else results
        self.messages = []

    def say(self, text):
        self.messages.append(text)


class _DummyGuard:
    def __init__(self):
        self.rules = None
        self._big = 0
        self.writes = 0
        self.allow_result_delete = False


class _DummyAdapter:
    def __init__(self, require_confirmed_cleanup=True):
        self.R = R
        self.c = c
        self.soft = set()
        self.require_confirmed_cleanup = require_confirmed_cleanup

    def key(self, step):
        return step

    def what(self, step):
        return "test %s" % step

    def pin(self, step):
        return "a" * 64

    def prepare(self, step):
        return b"lib"

    def report(self, session, facts, step):
        pass

    def judge(self, step, facts):
        return True, "done", False


def _dt_needed(so_bytes):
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


class Diff1KnownAnswerTests(unittest.TestCase):
    def setUp(self):
        P.install()

    def test_accepts_all_four_exact_raw_stamps(self):
        for raw in P.EXPECTED_VERSION_RAW:
            sess = _FakeSession()
            with mock.patch.object(P, "_known_answer", return_value=None), \
                 mock.patch.object(R, "read", return_value=(True, raw)):
                P.known_answer(sess, object())
            self.assertFalse(sess.results["known_answer_failed"])
            self.assertEqual(sess.results["verified_service_version_raw_hex"], raw.hex())
            self.assertEqual(sess.results["verified_service_model"]["model"], P.MODEL)

    def test_rejects_malformed_replies_and_latches_failure(self):
        bad_replies = [
            [True, GOOD_RAW],
            (True, GOOD_RAW, None),
            (1, GOOD_RAW),
            (True, bytearray(GOOD_RAW)),
            (True, GOOD_RAW.rstrip(b"\n") + b"\r\n"),
            (False, GOOD_RAW),
            (True, b"unknown"),
            None,
        ]
        for reply in bad_replies:
            sess = _FakeSession({"verified_service_model": {"model": P.MODEL}})
            with mock.patch.object(P, "_known_answer", return_value=None), \
                 mock.patch.object(R, "read", return_value=reply):
                with self.assertRaises(c.StopTest):
                    P.known_answer(sess, object())
            self.assertTrue(sess.results["known_answer_failed"])
            self.assertNotIn("verified_service_model", sess.results)
            # Subsequent matching retry in the same session stays blocked.
            with mock.patch.object(P, "_known_answer", return_value=None), \
                 mock.patch.object(R, "read", return_value=(True, GOOD_RAW)):
                with self.assertRaisesRegex(c.StopTest, "prior identity check failed"):
                    P.known_answer(sess, object())

    def test_rejects_mid_session_stamp_change_and_non_str_prev(self):
        sess = _FakeSession()
        with mock.patch.object(P, "_known_answer", return_value=None), \
             mock.patch.object(R, "read", return_value=(True, GOOD_RAW)):
            P.known_answer(sess, object())
        with mock.patch.object(P, "_known_answer", return_value=None), \
             mock.patch.object(R, "read", return_value=(True, ALT_RAW)):
            with self.assertRaisesRegex(c.StopTest, "changed mid-session"):
                P.known_answer(sess, object())
        self.assertTrue(sess.results["known_answer_failed"])

        sess2 = _FakeSession({"verified_service_version_raw_hex": 12345})
        with mock.patch.object(P, "_known_answer", return_value=None), \
             mock.patch.object(R, "read", return_value=(True, GOOD_RAW)):
            with self.assertRaisesRegex(c.StopTest, "changed mid-session"):
                P.known_answer(sess2, object())


class Diff2CleanupTests(unittest.TestCase):
    def test_last_result_sha_always_returns_none(self):
        with tempfile.TemporaryDirectory() as td:
            priv = Path(td)
            f = priv / "CT6_20261224_000001"
            f.mkdir()
            (f / "manifest.json").write_text(json.dumps({
                "status": "completed",
                "results": {"ct6": {"result": {"sha256": "b" * 64}}},
            }), encoding="utf8")
            with mock.patch.object(A, "PRIVATE", priv):
                self.assertIsNone(A.last_result_sha())

    def test_outcome_requires_confirmed_cleanup(self):
        base_ct6 = {
            "library_on_camera_after": False,
            "result_found": True,
            "result": {"complete": True, "sha256": "c" * 64, "level1617": {"done": True}},
        }
        adverse = [
            dict(base_ct6, library_on_camera_after=True),
            dict(base_ct6, library_on_camera_after=None),
            {k: v for k, v in base_ct6.items() if k != "library_on_camera_after"},
            dict(base_ct6, remove_error="TimeoutError: timeout"),
            dict(base_ct6, confirm_error="OSError: read failed"),
        ]
        with tempfile.TemporaryDirectory() as td:
            folder = Path(td)
            for idx, ct6 in enumerate(adverse):
                (folder / "manifest.json").write_text(json.dumps({
                    "status": "completed",
                    "results": {"ct6": ct6},
                }), encoding="utf8")
                ok, text, sha = A.outcome(folder, "level1617")
                self.assertFalse(ok, "case %d should fail" % idx)
                self.assertEqual(text, "helper cleanup was not confirmed")
                self.assertIsNone(sha)

            (folder / "manifest.json").write_text(json.dumps({
                "status": "completed",
                "results": {"ct6": base_ct6},
            }), encoding="utf8")
            ok, text, sha = A.outcome(folder, "level1617")
            self.assertTrue(ok)
            self.assertEqual(text, "done")
            self.assertEqual(sha, "c" * 64)

    def test_one_session_body_blocks_unconfirmed_cleanup(self):
        adverse = [
            {"library_on_camera_after": True, "result": {"complete": True, "sha256": "1" * 64}},
            {"library_on_camera_after": None, "result": {"complete": True, "sha256": "1" * 64}},
            {"result": {"complete": True, "sha256": "1" * 64}},
            {"library_on_camera_after": False, "remove_error": "timeout", "result": {"complete": True, "sha256": "1" * 64}},
            {"library_on_camera_after": False, "confirm_error": "err", "result": {"complete": True, "sha256": "1" * 64}},
        ]
        for ct6 in adverse:
            called = []

            def fake_body_run(ss, cam, lib):
                called.append(ss.step)
                ss.results["ct6"] = dict(ct6)

            sess = _FakeSession()
            with mock.patch.object(R, "rules", return_value={}), \
                 mock.patch.object(R, "GUARDS", [_DummyGuard()]), \
                 mock.patch.object(R, "body_run", side_effect=fake_body_run):
                with self.assertRaisesRegex(c.StopTest, "helper cleanup was not confirmed"):
                    osn.body(sess, object(), ["s1", "s2"], {"s1": b"1", "s2": b"2"}, _DummyAdapter(True))
            self.assertEqual(called, ["s1"])
            self.assertNotIn("ct6", sess.results)
            self.assertEqual(sess.results["one_session"]["stopped_at"], 1)

        # Clean control proceeds through both steps
        def clean_body_run(ss, cam, lib):
            ss.results["ct6"] = {"library_on_camera_after": False, "result": {"complete": True, "sha256": "2" * 64}}

        sess_ok = _FakeSession()
        with mock.patch.object(R, "rules", return_value={}), \
             mock.patch.object(R, "GUARDS", [_DummyGuard()]), \
             mock.patch.object(R, "body_run", side_effect=clean_body_run):
            osn.body(sess_ok, object(), ["s1", "s2"], {"s1": b"1", "s2": b"2"}, _DummyAdapter(True))
        self.assertEqual(sess_ok.results["one_session"]["done"], 2)
        self.assertEqual(sess_ok.results["which"], "s2")

    def test_open_gate_apply_enables_require_confirmed_cleanup(self):
        src = (CT6 / "open_gate_apply_c2.py").read_text(encoding="utf8")
        self.assertEqual(src.count("ad.require_confirmed_cleanup = True"), 2)


class Diff3And4StandaloneCleanupTests(unittest.TestCase):
    def test_remove_leftover_fails_closed_for_both_callers(self):
        fake_data = b"known-helper-bytes"
        sha = c.sha256(fake_data)
        for remove_only in (True, False):
            for err_key in ("remove_error", "confirm_error"):
                def fake_remove(session, camera, rec, _k=err_key):
                    rec["library_on_camera_after"] = False
                    rec[_k] = "TimeoutError: simulated"

                out = {"remove_only": True} if remove_only else {}
                sess = _FakeSession()
                with mock.patch.dict(R.KNOWN_LIBS, {sha: "test helper"}, clear=False), \
                     mock.patch.object(R, "remove", side_effect=fake_remove):
                    with self.assertRaisesRegex(c.StopTest, "Leftover helper removal encountered an error"):
                        R.remove_leftover(sess, object(), out, fake_data)
                self.assertTrue(out.get("cleanup_unverified"))

    def test_body_clear_result_requires_literal_false(self):
        old_data = b"saved-result"
        sha = c.sha256(old_data)
        for after_val in (True, None):
            sess = _FakeSession()
            with mock.patch.object(R, "CLEAR_SHA", sha), \
                 mock.patch.object(R, "known_answer", return_value=None), \
                 mock.patch.object(R, "GUARDS", [_DummyGuard()]), \
                 mock.patch.object(R, "select", return_value=None), \
                 mock.patch.object(R, "command", return_value=(0, b"")), \
                 mock.patch.object(R, "read", side_effect=[(True, old_data), (after_val, b"")]):
                with self.assertRaisesRegex(c.StopTest, "Standalone result removal was not confirmed"):
                    R.body_clear_result(sess, object(), b"")

        sess_ok = _FakeSession()
        with mock.patch.object(R, "CLEAR_SHA", sha), \
             mock.patch.object(R, "known_answer", return_value=None), \
             mock.patch.object(R, "GUARDS", [_DummyGuard()]), \
             mock.patch.object(R, "select", return_value=None), \
             mock.patch.object(R, "command", return_value=(0, b"")), \
             mock.patch.object(R, "read", side_effect=[(True, old_data), (False, b"")]):
            R.body_clear_result(sess_ok, object(), b"")
        self.assertIs(sess_ok.results["ct6"]["result_on_camera_after"], False)

    def test_body_remove_only_requires_clean_absence(self):
        lib = b"direct-lib"
        sha = c.sha256(lib)
        cases = [
            {"library_on_camera_after": True},
            {"library_on_camera_after": None},
            {"library_on_camera_after": False, "remove_error": "timeout"},
            {"library_on_camera_after": False, "confirm_error": "err"},
        ]
        for rec in cases:
            def fake_remove(session, camera, out, _r=rec):
                out.update(_r)

            sess = _FakeSession()
            with mock.patch.object(R, "LIB_SHA256", sha), \
                 mock.patch.object(R, "KNOWN_LIBS", {}), \
                 mock.patch.object(R, "known_answer", return_value=None), \
                 mock.patch.object(R, "read", return_value=(True, lib)), \
                 mock.patch.object(R, "remove", side_effect=fake_remove):
                with self.assertRaisesRegex(c.StopTest, "Standalone helper removal was not confirmed"):
                    R.body_remove_only(sess, object(), lib)

    def test_main_exits_1_when_standalone_action_stops(self):
        class _SuppressingSession:
            def __init__(self, *args, **kwargs):
                self.results = {}
                self.dir = None

            def __enter__(self):
                return self

            def __exit__(self, exc_type, exc, tb):
                return exc_type is c.StopTest

        lib = b"dummy-lib"
        sha = c.sha256(lib)
        fake_service = SimpleNamespace(connect=lambda s: object(), SwitchIdentityRejected=c.StopTest)
        for extra_args in (["--remove-only"], ["--clear-only", "--clear-result", "a" * 64]):
            argv = [
                "ct6_level1_run.py", "--go", "--level", "16", "--design", "histlvl_c2_v1",
                "--firmware-shown", c.EXPECTED_FIRMWARE,
                "--library-sha256", sha,
            ] + extra_args
            with mock.patch.object(sys, "argv", argv), \
                 mock.patch.dict(sys.modules, {"ct1_stage2_service": fake_service}), \
                 mock.patch.dict(R.DESIGN_LIBS, {"histlvl_c2_v1": {16: ("dummy.so", sha)}}, clear=False), \
                 mock.patch.object(R, "library", return_value=lib), \
                 mock.patch.object(R, "refusals", return_value=None), \
                 mock.patch.object(R, "selftest", return_value=None), \
                 mock.patch.object(R, "service_session", side_effect=c.StopTest("failed")), \
                 mock.patch.object(c, "Session", _SuppressingSession), \
                 mock.patch.object(c, "print_pnp", return_value=None), \
                 mock.patch.object(R.time, "sleep", return_value=None):
                with self.assertRaises(SystemExit) as cm:
                    R.main()
            self.assertEqual(cm.exception.code, 1)


class CycleGatingTests(unittest.TestCase):
    def _write_manifest(self, root, name, obj):
        folder = root / name
        folder.mkdir()
        (folder / "manifest.json").write_text(json.dumps(obj), encoding="utf8")

    def _one_session_cycle_manifest(self, status="completed", model="ILCE-7CM2", fw="2.01",
                                    verb="apply", done=True, nothing_to_do=False,
                                    undo_incomplete=False, after=False, err_key=None):
        ct6 = {
            "library_on_camera_after": after,
            "result": {
                "complete": True,
                "level1920": {
                    "verb": verb,
                    "design": "lcdcycle_c2_v1",
                    "done": done,
                    "nothing_to_do": nothing_to_do,
                    "undo_incomplete": undo_incomplete,
                },
            },
        }
        if err_key:
            ct6[err_key] = "boom"
        return {
            "status": status,
            "results": {
                "model": model,
                "firmware_shown_on_camera": fw,
                "verified_service_model": {"model": model},
                "one_session": {
                    "steps": [{"step": "lcdcycle_c2_v1", "ok": True, "ct6": ct6}],
                },
            },
        }

    def test_has_completed_cycle_apply(self):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            self.assertFalse(A.has_completed_cycle_apply(base / "missing"))
            self.assertFalse(A.has_completed_cycle_apply(base))

            corrupt = base / "CT6_01_corrupt"
            corrupt.mkdir()
            (corrupt / "manifest.json").write_text("{not json", encoding="utf8")
            self.assertFalse(A.has_completed_cycle_apply(base))

            self._write_manifest(base, "CT6_02_stopped", self._one_session_cycle_manifest(status="stopped"))
            self._write_manifest(base, "CT6_03_wrong_model", self._one_session_cycle_manifest(model="ILCE-7M4"))
            self._write_manifest(base, "CT6_04_wrong_fw", self._one_session_cycle_manifest(fw="2.00"))
            self._write_manifest(base, "CT6_05_ntd", self._one_session_cycle_manifest(nothing_to_do=True))
            self._write_manifest(base, "CT6_06_putback", self._one_session_cycle_manifest(verb="put back"))
            self._write_manifest(base, "CT6_07_not_done", self._one_session_cycle_manifest(done=False))
            self._write_manifest(base, "CT6_08_undo_inc", self._one_session_cycle_manifest(undo_incomplete=True))
            self._write_manifest(base, "CT6_09_after_true", self._one_session_cycle_manifest(after=True))
            self._write_manifest(base, "CT6_10_rm_err", self._one_session_cycle_manifest(err_key="remove_error"))
            self.assertFalse(A.has_completed_cycle_apply(base))

            # Clean one_session apply passes
            self._write_manifest(base, "CT6_11_good", self._one_session_cycle_manifest())
            self.assertTrue(A.has_completed_cycle_apply(base))

        # Single-step (--replug) apply also passes
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            self._write_manifest(base, "CT6_20_single", {
                "status": "completed",
                "results": {
                    "level": 19,
                    "design": "lcdcycle_c2_v1",
                    "firmware_shown_on_camera": "2.01",
                    "verified_service_model": {"model": "ILCE-7CM2"},
                    "ct6": {
                        "library_on_camera_after": False,
                        "result": {
                            "complete": True,
                            "level1920": {
                                "verb": "apply",
                                "design": "lcdcycle_c2_v1",
                                "done": True,
                                "nothing_to_do": False,
                                "undo_incomplete": False,
                            },
                        },
                    },
                },
            })
            self.assertTrue(A.has_completed_cycle_apply(base))

    def test_putback_cli_gates_cycle_on_completed_apply(self):
        captured = []

        def fake_offline(mode, steps, one=True):
            captured.append([s[1] for s in steps])

        with mock.patch.object(A, "offline", side_effect=fake_offline):
            with mock.patch.object(A, "has_completed_cycle_apply", return_value=False), \
                 mock.patch.object(sys, "argv", ["open_gate_apply_c2.py", "--putback", "--ntsc", "--dry-run"]):
                A.main()
            with mock.patch.object(A, "has_completed_cycle_apply", return_value=True), \
                 mock.patch.object(sys, "argv", ["open_gate_apply_c2.py", "--putback", "--ntsc", "--dry-run"]):
                A.main()
            with mock.patch.object(A, "has_completed_cycle_apply", return_value=False), \
                 mock.patch.object(sys, "argv", ["open_gate_apply_c2.py", "--putback", "--cycle", "--ntsc", "--dry-run"]):
                A.main()
            with mock.patch.object(A, "has_completed_cycle_apply", return_value=True), \
                 mock.patch.object(sys, "argv", ["open_gate_apply_c2.py", "--putback", "--no-cycle", "--ntsc", "--dry-run"]):
                A.main()

        self.assertNotIn("lcdcycle_c2_v1", captured[0])
        self.assertIn("lcdcycle_c2_v1", captured[1])
        self.assertIn("lcdcycle_c2_v1", captured[2])
        self.assertNotIn("lcdcycle_c2_v1", captured[3])


class RebuiltHelpersTests(unittest.TestCase):
    def test_all_12_helpers_and_headers_committed_and_pinned(self):
        helper_dir = CT6 / "helper"
        self.assertTrue((helper_dir / "build_c2_patchset_helpers.py").is_file())
        for design in ("histlvl_c2_v1", "vertdisp_c2_v1", "hfr_cp_c2_v1", "hfr_mpr_c2_v1", "og_rt300_c2_v1", "lutck_c2_v1"):
            self.assertTrue((helper_dir / ("expected_patchset_%s.h" % design)).is_file())

        for level, design, want_sha, want_needed, want_target in REBUILT_12:
            path = CT6 / "helper_c2" / ("libJit_c2_level%d_%s.so" % (level, design))
            data = path.read_bytes()
            self.assertLessEqual(len(data), 65520)
            self.assertEqual(struct.unpack_from("<H", data, 18)[0], 183)
            self.assertEqual(_dt_needed(data), want_needed)
            self.assertEqual(hashlib.sha256(data).hexdigest(), want_sha)
            self.assertEqual(P.PINS[(level, design)], want_sha)
            if want_target is not None:
                self.assertIn(want_target, data)


if __name__ == "__main__":
    unittest.main()
