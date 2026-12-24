# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Maximapple (contributor; see NOTICE)
# Part of the A7C II open gate test kit, https://github.com/ArcaneLantern/a7cii-open-gate-test; terms and credits in NOTICE.
"""Offline tests for RC2 body-identity safeguards, opt-in BK4 validation, bounded/redacted reads,
strict recovery-lock schema, and zero-write --recheck-recovery.

OFFLINE-EMULATED ONLY — zero USB/camera access.
"""
import hashlib
import io
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CT1 = ROOT / "windows/tools/camera_tests/CT1_usb_first_contact"
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
sys.path.insert(0, str(CT1))
sys.path.insert(0, str(CT6))

import ct1_body_identity as bi  # noqa: E402
import ct1_common as ct1  # noqa: E402
import ct1_stage2_service as svc  # noqa: E402
import ct6_level1_run as R  # noqa: E402
import c2_level_run as P  # noqa: E402


def _make_synthetic_bk4_bank(serial_bytes, magic=0x11223344, cookie=0x55667788, write_comp=1):
    """Build a minimal valid BK4 bank containing property 0x00E70003."""
    ct1.use_pmca()
    from pmca.backup import BackupHeader, PropertyTableEntryV4, SubsystemTableEntry

    # Need subsystem indices 0..0xE7 (0xE8 subsystems), with only subsystem 0xE7 having 4 props (0..3).
    num_sub = 0xE8
    num_props = 4
    data_offset = BackupHeader.size + num_sub * SubsystemTableEntry.size + num_props * PropertyTableEntryV4.size
    prop_data = serial_bytes
    data_size = len(prop_data)
    total = data_offset + data_size
    buf = bytearray(total)
    header = BackupHeader.pack(
        magic=magic,
        cookie=cookie,
        writeComp=write_comp,
        revision=b"BK4\0",
        numSubsystems=num_sub,
        numProperties=num_props,
        dataOffset=data_offset,
        dataSize=data_size,
        checksum=0,
        id1=0,
        version=b"2.01".ljust(0x20, b"\0"),
        region=b"EU".ljust(0x20, b"\0"),
    )
    buf[:len(header)] = header
    sub_off = BackupHeader.size + 0xE7 * SubsystemTableEntry.size
    buf[sub_off:sub_off + SubsystemTableEntry.size] = SubsystemTableEntry.pack(numProperties=4, ptr=0)
    prop_base = BackupHeader.size + num_sub * SubsystemTableEntry.size
    for idx in range(4):
        p_off = prop_base + idx * PropertyTableEntryV4.size
        ptr = ((len(prop_data) << 24) | data_offset) if idx == 3 else 0xFFFFFFFF
        buf[p_off:p_off + PropertyTableEntryV4.size] = PropertyTableEntryV4.pack(attr=0, ptr=ptr)
    buf[data_offset:data_offset + data_size] = prop_data
    checksum = sum(buf[:0x20] + buf[0x24:])
    struct.pack_into("<I", buf, 0x20, checksum)
    return bytes(buf)


class _FakeClock:
    def __init__(self, start=100.0):
        self.t = start

    def __call__(self):
        return self.t


class _FakeMscDriver:
    def __init__(self, write_results, read_results, on_step=None):
        self.write_results = list(write_results)
        self.read_results = list(read_results)
        self.on_step = on_step
        self.writes = []
        self.reads = []

    def sendWriteCommand(self, command, data):
        self.writes.append((command, data))
        if self.on_step:
            self.on_step()
        return self.write_results.pop(0)

    def sendReadCommand(self, command, size):
        self.reads.append((command, size))
        if self.on_step:
            self.on_step()
        return self.read_results.pop(0)


class _FakeAnswerDriver:
    def __init__(self, chunks):
        self.chunks = list(chunks)

    def read(self, length, ep=0, timeout=None):
        return self.chunks.pop(0)

    def write(self, data, ep=0):
        pass


class _FakeLogSession:
    def __init__(self):
        self.events = []

    def log(self, kind, **kw):
        self.events.append((kind, kw))


class _DummyInner:
    def __init__(self, read_data=b"0123456789abcdef"):
        self.read_data = read_data

    def getId(self):
        return (0x054C, 0x0336)

    def reset(self):
        pass

    def read(self, length, ep=0, timeout=None):
        return self.read_data[:length]

    def write(self, data, ep=0):
        pass

    def vendorRequestOut(self, request, value, index, data=b""):
        pass


class RC2BodyIdentitySafeguardsTests(unittest.TestCase):
    def setUp(self):
        self._orig_req = bi.REQUIRE_INDEPENDENT_BK4_IDENTITY
        self._orig_headers = bi.APPROVED_BANK_HEADERS
        self._orig_expected_model = svc.EXPECTED_MODEL
        self._orig_private_root = ct1.PRIVATE_ROOT
        bi.REQUIRE_INDEPENDENT_BK4_IDENTITY = False
        bi.APPROVED_BANK_HEADERS = None
        svc.EXPECTED_MODEL = None

    def tearDown(self):
        bi.REQUIRE_INDEPENDENT_BK4_IDENTITY = self._orig_req
        bi.APPROVED_BANK_HEADERS = self._orig_headers
        svc.EXPECTED_MODEL = self._orig_expected_model
        ct1.PRIVATE_ROOT = self._orig_private_root

    def test_pmca_backup_pin_and_import(self):
        self.assertEqual(ct1.check_pmca(), ct1.PMCA_COMMIT)
        ct1.use_pmca()
        from pmca.backup import BackupFile, BackupHeader  # noqa: F401
        pin = json.loads((ct1.PMCA_ROOT / "PINNED.json").read_text(encoding="utf8"))
        self.assertEqual(
            pin["files"]["pmca/backup/__init__.py"],
            "ea09b9650ecd306e5dd4a6c7f1b57dd4b5763c0aa2e5d8509a364bdf7deeba61",
        )
        self.assertTrue((ct1.PMCA_ROOT / "LICENSE.txt").is_file())

    def test_oneshot_identity_driver_retries_only_literal_device_busy(self):
        cmd = b"\x7a" + b"\x01\x00\x00\x00" + b"\x00" * 7
        payload = b"\x00" * 0x2000
        ok = (0, 0, 0)
        busy = bi.OneShotIdentityDriver.BUSY

        # Single exchange succeeds
        d = bi.OneShotIdentityDriver(_FakeMscDriver([ok], [(ok, b"ok")]), clock=_FakeClock())
        self.assertEqual(d.sendWriteCommand(cmd, payload), ok)
        self.assertEqual(d.sendReadCommand(cmd, 0x2000), (ok, b"ok"))
        self.assertTrue(d.sent and d.received)

        # Two BUSY then OK succeeds in both directions (3 attempts each)
        d2 = bi.OneShotIdentityDriver(
            _FakeMscDriver([busy, busy, ok], [(busy, b""), (busy, b""), (ok, b"abc")]),
            clock=_FakeClock(),
        )
        self.assertEqual(d2.sendWriteCommand(cmd, payload), busy)
        self.assertEqual(d2.sendWriteCommand(cmd, payload), busy)
        self.assertEqual(d2.sendWriteCommand(cmd, payload), ok)
        self.assertEqual(d2.sendReadCommand(cmd, 0x2000), (busy, b""))
        self.assertEqual(d2.sendReadCommand(cmd, 0x2000), (busy, b""))
        self.assertEqual(d2.sendReadCommand(cmd, 0x2000), (ok, b"abc"))
        self.assertTrue(d2.sent and d2.received)

        # 4th write attempt refused after 3 BUSY
        d3 = bi.OneShotIdentityDriver(_FakeMscDriver([busy, busy, busy, ok], []), clock=_FakeClock())
        d3.sendWriteCommand(cmd, payload)
        d3.sendWriteCommand(cmd, payload)
        with self.assertRaises(bi.IdentityError):
            d3.sendWriteCommand(cmd, payload)

        # Deadline exceeded refused
        clk = _FakeClock(10.0)
        d4 = bi.OneShotIdentityDriver(
            _FakeMscDriver([busy, ok], [], on_step=lambda: setattr(clk, "t", clk.t + 2.5)),
            clock=clk,
        )
        with self.assertRaises(bi.IdentityError):
            d4.sendWriteCommand(cmd, payload)

        # Non-BUSY error refused
        d5 = bi.OneShotIdentityDriver(_FakeMscDriver([(2, 0x20, 0)], []), clock=_FakeClock())
        with self.assertRaises(bi.IdentityError):
            d5.sendWriteCommand(cmd, payload)

        # Changed payload on retry refused
        d6 = bi.OneShotIdentityDriver(_FakeMscDriver([busy, ok], []), clock=_FakeClock())
        d6.sendWriteCommand(cmd, payload)
        with self.assertRaises(bi.IdentityError):
            d6.sendWriteCommand(cmd, b"\x01" * 0x2000)

        # Wrong status type refused
        d7 = bi.OneShotIdentityDriver(_FakeMscDriver([[0, 0, 0]], []), clock=_FakeClock())
        with self.assertRaises(bi.IdentityError):
            d7.sendWriteCommand(cmd, payload)

        # Read before write completes refused
        d8 = bi.OneShotIdentityDriver(_FakeMscDriver([], []), clock=_FakeClock())
        with self.assertRaises(bi.IdentityError):
            d8.sendReadCommand(cmd, 0x2000)

    def test_backup_identity_fails_closed_by_default_and_validates_strictly(self):
        serial = bytes.fromhex("12345678")
        bank1 = _make_synthetic_bk4_bank(serial, 0x11223344, 0x55667788, 1)
        bank2 = _make_synthetic_bk4_bank(serial, 0x11223344, 0x55667788, 2)
        snap = bank1 + bank2

        # APPROVED_BANK_HEADERS = None fails closed
        with self.assertRaises(bi.IdentityError):
            bi.backup_identity(snap)

        # Inject synthetic approved headers
        bi.APPROVED_BANK_HEADERS = ((0x11223344, 0x55667788, 1), (0x11223344, 0x55667788, 2))
        digest = bi.backup_identity(snap)
        self.assertEqual(digest, hashlib.sha256(serial).digest())
        bi.require_service_identity(digest, snap)

        # Trailing bytes rejected
        with self.assertRaises(bi.IdentityError):
            bi.backup_identity(snap + b"\x00")

        # Wrong header field rejected
        bad_hdr = _make_synthetic_bk4_bank(serial, 0x99999999, 0x55667788, 1)
        with self.assertRaises(bi.IdentityError):
            bi.backup_identity(bad_hdr + bank2)

        # Bad checksum rejected
        corrupt = bytearray(snap)
        corrupt[-1] ^= 0x01
        with self.assertRaises(bi.IdentityError):
            bi.backup_identity(bytes(corrupt))

        # Mismatched serial across banks rejected
        bank2_other = _make_synthetic_bk4_bank(bytes.fromhex("87654321"), 0x11223344, 0x55667788, 2)
        with self.assertRaises(bi.IdentityError):
            bi.backup_identity(bank1 + bank2_other)

        # Mismatch vs normal identity rejected
        with self.assertRaises(bi.IdentityError):
            bi.require_service_identity(hashlib.sha256(bytes.fromhex("deadbeef")).digest(), snap)

        # All-zero / all-FF serial rejected
        for bad_ser in (bytes(4), b"\xff" * 4):
            b1 = _make_synthetic_bk4_bank(bad_ser, 0x11223344, 0x55667788, 1)
            b2 = _make_synthetic_bk4_bank(bad_ser, 0x11223344, 0x55667788, 2)
            with self.assertRaises(bi.IdentityError):
                bi.backup_identity(b1 + b2)

    def test_max_answer_bytes_size_change_and_redact_reads(self):
        # Exceeding max_bytes rejected immediately
        hdr_big = struct.pack(ct1.SENSER_HEADER, 2048, 0, 7, 0, 0, 0, 0)
        with self.assertRaises(ct1.StopTest):
            ct1.read_service_answer(_FakeAnswerDriver([hdr_big]), 7, max_bytes=1024)

        # Mid-read size change rejected when max_bytes is set
        part_size = ct1.SENSER_PART_MAX
        hdr1 = struct.pack(ct1.SENSER_HEADER, part_size + 512, 0, 3, 0, 0, 0, 0)
        hdr2 = struct.pack(ct1.SENSER_HEADER, part_size + 1024, 0, 3, 0, 0, 0, 0)
        chunks = [hdr1] + [b"A" * 0x8000] * (part_size // 0x8000) + [hdr2]
        with self.assertRaises(ct1.StopTest):
            ct1.read_service_answer(_FakeAnswerDriver(chunks), 3, max_bytes=part_size * 2)

        # GuardedDriver redacts head when redact_reads=True
        sess = _FakeLogSession()
        gd = ct1.GuardedDriver(_DummyInner(), sess, "senser")
        gd.read(8)
        self.assertIn("head", sess.events[-1][1])
        gd.redact_reads = True
        gd.read(8)
        self.assertNotIn("head", sess.events[-1][1])

    def test_opt_in_bk4_catches_explicit_expected_model_without_global(self):
        P.install()
        svc.EXPECTED_MODEL = None  # module global deliberately unset
        bi.REQUIRE_INDEPENDENT_BK4_IDENTITY = True
        bi.APPROVED_BANK_HEADERS = None
        lib = P.library_file(19, "ogfile57_c2_v1").read_bytes()
        R.LEVEL, R.DESIGN, R.LIB, R.LIB_SHA256 = 19, "ogfile57_c2_v1", P.library_file(19, "ogfile57_c2_v1"), P.PINS[(19, "ogfile57_c2_v1")]

        with tempfile.TemporaryDirectory() as tmp:
            ct1.PRIVATE_ROOT = Path(tmp)
            sim = R.make_sim(lib, files={"/version.txt": b"32014_05.2025101101\n"})
            session = ct1.Session("bk4_gap_test", write=False, test="CT6")
            session.results["model_verification"] = {
                "expected_model": "ILCE-7CM2",
                "matched": True,
                "normal_body_identity_verified": True,
            }
            session.results["switch_identity"] = {"switched": True, "matched": True, "pre": {"body_label": "Body A"}}
            session._normal_body_identity = hashlib.sha256(bytes.fromhex("12345678")).digest()

            with self.assertRaises(svc.SwitchIdentityRejected) as cm:
                R.service_session(session, sim, lambda cam: R.body_run(session, cam, lib), lib)
            self.assertEqual(cm.exception.reason, "independent_body_identity_unverified")
            self.assertEqual(sim.loads, 0)
            self.assertIsNone(session._normal_body_identity)
            lock = P.read_unresolved_recovery()
            self.assertEqual(lock["status"], "BODY_IDENTITY_UNVERIFIED")
            self.assertTrue(lock["pre_mutation"])
            self.assertEqual(lock["writes_sent"], 0)
            self.assertEqual(lock["deletes_sent"], 0)

    def test_recovery_lock_schema_no_downgrade_and_readonly_recheck(self):
        P.install()
        with tempfile.TemporaryDirectory() as tmp:
            ct1.PRIVATE_ROOT = Path(tmp)
            lock_path = P.recovery_lock_path()
            lock_path.parent.mkdir(parents=True, exist_ok=True)

            # Invalid schema -> CORRUPT_RECOVERY_STATE
            for bad_payload in (
                {"blocked": True, "status": "UNCERTAIN", "stock_confirmed": True},
                {"blocked": True, "status": "", "stock_confirmed": False},
                {"blocked": 1, "status": "UNCERTAIN", "stock_confirmed": False},
            ):
                lock_path.write_text(json.dumps(bad_payload), encoding="utf8")
                lock = P.read_unresolved_recovery()
                self.assertEqual(lock["status"], "CORRUPT_RECOVERY_STATE")

            # Cannot downgrade CORRUPT_RECOVERY_STATE
            P.record_unresolved_recovery({"blocked": True, "status": "UNCERTAIN", "stock_confirmed": False, "reason": "minor"})
            self.assertEqual(P.read_unresolved_recovery()["status"], "CORRUPT_RECOVERY_STATE")
            with self.assertRaises(ct1.StopTest):
                P.clear_unresolved_recovery()
            with self.assertRaises(ct1.StopTest):
                P.recheck_pre_mutation_recovery()

            # Reset to pre-mutation BODY_IDENTITY_UNVERIFIED lock
            lock_path.unlink()
            P.record_unresolved_recovery({
                "blocked": True,
                "status": "BODY_IDENTITY_UNVERIFIED",
                "stock_confirmed": False,
                "pre_mutation": True,
                "writes_sent": 0,
                "deletes_sent": 0,
                "reason": "test pre-mutation",
                "original_body": "Body A",
            })
            # Cannot downgrade to UNCERTAIN
            P.record_unresolved_recovery({"blocked": True, "status": "UNCERTAIN", "stock_confirmed": False, "reason": "downgrade"})
            self.assertEqual(P.read_unresolved_recovery()["status"], "BODY_IDENTITY_UNVERIFIED")
            # Cold-boot ack alone refused
            with self.assertRaises(ct1.StopTest):
                P.clear_unresolved_recovery()

            lib = P.library_file(19, "ogfile57_c2_v1").read_bytes()
            # Helper present -> recheck refuses and keeps lock
            sim_dirty = R.make_sim(lib, files={"/version.txt": b"32014_05.2025101101\n", "/tmp/jiritsu/libJit.so": b"abc"})
            with self.assertRaises(ct1.StopTest):
                P.recheck_pre_mutation_recovery(service_driver=sim_dirty)
            self.assertTrue(lock_path.exists())

            # Wrong version.txt -> recheck refuses and keeps lock
            sim_wrong_fw = R.make_sim(lib, files={"/version.txt": b"30181_18.2026041801\n"})
            with self.assertRaises(ct1.StopTest):
                P.recheck_pre_mutation_recovery(service_driver=sim_wrong_fw)
            self.assertTrue(lock_path.exists())

            # Clean diagnostic read-only inspection retains the lock (never clears without continuity proof)
            sim_clean = R.make_sim(lib, files={"/version.txt": b"32014_05.2025101101\n"})
            with self.assertRaises(ct1.StopTest) as cm_recheck:
                P.recheck_pre_mutation_recovery(service_driver=sim_clean)
            self.assertIn("Recovery lock retained", str(cm_recheck.exception))
            self.assertTrue(lock_path.exists())
            codes = [struct.unpack_from("<HH", body, 0)[1] for _pf, body in sim_clean.service_packets]
            self.assertEqual(codes.count(R.SET_FILE2), 0)
            self.assertEqual(codes.count(R.FILE_DELETE2), 0)

            # Non-integer zero counts (None, False, "0") are rejected before USB
            for bad_val in (None, False, "0"):
                lock_path.unlink()
                P.record_unresolved_recovery({
                    "blocked": True,
                    "status": "BODY_IDENTITY_UNVERIFIED",
                    "stock_confirmed": False,
                    "pre_mutation": True,
                    "writes_sent": bad_val,
                    "deletes_sent": 0,
                    "reason": "bad count",
                })
                with self.assertRaises(ct1.StopTest) as cm_cnt:
                    P.recheck_pre_mutation_recovery(service_driver=sim_clean)
                self.assertIn("explicit integer", str(cm_cnt.exception))
                self.assertTrue(lock_path.exists())

            # Non-pre-mutation BODY_IDENTITY_UNVERIFIED lock is refused by recheck
            lock_path.unlink()
            P.record_unresolved_recovery({
                "blocked": True,
                "status": "BODY_IDENTITY_UNVERIFIED",
                "stock_confirmed": False,
                "pre_mutation": False,
                "writes_sent": 1,
                "deletes_sent": 0,
                "reason": "post-mutation",
            })
            with self.assertRaises(ct1.StopTest):
                P.recheck_pre_mutation_recovery(service_driver=sim_clean)
            self.assertTrue(lock_path.exists())

    def test_known_answer_enforces_exact_untrimmed_fixed_version_stamp(self):
        P.install()
        lib = P.library_file(19, "ogfile57_c2_v1").read_bytes()
        for bad_raw in (b" 32014_05.2025101101\n", b"32014_05.2025101101\r\n", b"32014_05.2025101101 \n"):
            sess, _sim, stopped = R.simulate(lib, lambda s, cam, _lib: P.known_answer(s, cam), files={"/version.txt": bad_raw})
            self.assertIsNotNone(stopped, repr(bad_raw))
            self.assertIn("raw stamp", stopped)
            self.assertTrue(sess.results.get("known_answer_failed"))

        # Mid-session raw stamp change (different length or build) is refused and latches the session
        for changed in (b"32014_05.2025101101", b"32014_05.2025092301\n"):
            sess = ct1.Session("fixed_stamp", write=False, test="CT6")
            sim1 = R.make_sim(lib, files={"/version.txt": b"32014_05.2025101101\n"})
            R.service_session(sess, sim1, lambda cam: P.known_answer(sess, cam), lib, synthetic=True)
            self.assertEqual(sess.results["verified_service_version_raw_hex"], b"32014_05.2025101101\n".hex())
            sim2 = R.make_sim(lib, files={"/version.txt": changed})
            with self.assertRaises(ct1.StopTest) as cm_chg:
                R.service_session(sess, sim2, lambda cam: P.known_answer(sess, cam), lib, synthetic=True)
            self.assertIn("changed mid-session", str(cm_chg.exception))
            self.assertTrue(sess.results.get("known_answer_failed"))
            sim3 = R.make_sim(lib, files={"/version.txt": b"32014_05.2025101101\n"})
            with self.assertRaises(ct1.StopTest) as cm_latch:
                R.service_session(sess, sim3, lambda cam: P.known_answer(sess, cam), lib, synthetic=True)
            self.assertIn("prior identity check failed", str(cm_latch.exception))

    def test_opt_in_bk4_refuses_post_switch_missing_model(self):
        import types
        ct1.use_pmca()
        from pmca import usb as pmca_usb
        from pmca.usb import sony as pmca_sony
        from pmca.usb import driver as pmca_driver
        from pmca.usb.driver import generic as pmca_generic

        class _Dev:
            def __init__(self, pid, product):
                self.idVendor = 0x054C
                self.idProduct = pid
                self.serial_number = "SYNTH_BK4_MISS_01"
                self.product = product
                self.bus = 1
                self.port_numbers = (2, 1)
                self.backend = type("_B", (), {"__module__": "fake_backend"})()

        class _H:
            def __init__(self, pid, product):
                self.handle = _Dev(pid, product)
                self.idVendor = 0x054C
                self.idProduct = pid

        fake_libusb = types.ModuleType("pmca.usb.driver.generic.libusb")
        fake_libusb.MscContext = lambda: type("_MC", (), {"openDevice": lambda _s, _h: object()})()

        orig_list = svc.libusb_devices
        orig_phase_a = svc.phase_a
        orig_wait = svc.wait_for_service_device
        orig_pnp = ct1.print_pnp
        orig_first = svc.first_msc_contact
        orig_takeover = svc.take_over_from_macos
        orig_norm = bi.normal_identity
        orig_is_sony = pmca_sony.isSonyMscCamera
        orig_mod = sys.modules.get("pmca.usb.driver.generic.libusb")
        orig_attr = getattr(pmca_generic, "libusb", None)
        try:
            sys.modules["pmca.usb.driver.generic.libusb"] = fake_libusb
            pmca_generic.libusb = fake_libusb
            bi.REQUIRE_INDEPENDENT_BK4_IDENTITY = True
            bi.normal_identity = lambda _inner, _model: hashlib.sha256(bytes.fromhex("12345678")).digest()
            msc_h = _H(0x0DA5, "ILCE-7CM2")
            svc_h = _H(0x0336, "")
            svc.libusb_devices = lambda: ([msc_h], [])
            svc.phase_a = lambda _s, _i: None
            svc.wait_for_service_device = lambda _s, pre_identity=None: svc_h
            ct1.print_pnp = lambda _s, _l: []
            svc.first_msc_contact = lambda _s, _i, _m: types.SimpleNamespace(manufacturer="Sony", model="DSC")
            svc.take_over_from_macos = lambda _s, _i: None
            pmca_sony.isSonyMscCamera = lambda _info: True
            sess = ct1.Session("bk4_post_switch_missing", write=False, test="CT6")
            with self.assertRaises(svc.SwitchIdentityRejected) as cm:
                svc.connect(sess, expected_model="ILCE-7CM2")
            self.assertEqual(cm.exception.reason, "post_switch_model_mismatch")
            self.assertTrue(sess.results.get("independent_body_identity_failed"))
        finally:
            if orig_mod is None:
                sys.modules.pop("pmca.usb.driver.generic.libusb", None)
            else:
                sys.modules["pmca.usb.driver.generic.libusb"] = orig_mod
            if orig_attr is None:
                if hasattr(pmca_generic, "libusb"):
                    delattr(pmca_generic, "libusb")
            else:
                pmca_generic.libusb = orig_attr
            svc.libusb_devices = orig_list
            svc.phase_a = orig_phase_a
            svc.wait_for_service_device = orig_wait
            ct1.print_pnp = orig_pnp
            svc.first_msc_contact = orig_first
            svc.take_over_from_macos = orig_takeover
            bi.normal_identity = orig_norm
            pmca_sony.isSonyMscCamera = orig_is_sony
            _ = (pmca_usb, pmca_driver)


if __name__ == "__main__":
    unittest.main()
