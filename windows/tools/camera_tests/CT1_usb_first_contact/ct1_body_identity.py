# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>
# Copyright (C) 2026 Maximapple (contributor; see NOTICE)
# Safeguard design informed by offline review contributions from @nelgabpr (a7cii-open-gate-test#6)
# and QAQLeonard's published identity comparison pattern; uses ma1co's MIT-licensed Sony-PMCA-RE backup parser.
"""Optional additional ILCE-7CM2 identity binding using read-only observations.

NOTE: Both the normal-mode 0x7A getCameraInfo() probe and the service-mode BK4
two-bank header check remain unverified on physical ILCE-7CM2 2.01 hardware:
  - APPROVED_BANK_HEADERS is deliberately None so BK4 validation fails closed
    until actual ILCE-7CM2 2.01 bank headers and 0x00E70003 byte order are verified.
  - REQUIRE_INDEPENDENT_BK4_IDENTITY is False by default so normal A7C II 2.01
    launcher runs are not blocked by the unverified BK4 path; pass
    --require-bk4-identity to opt in explicitly.
"""

import hashlib
import hmac
import io
import re
import time


MODEL = "ILCE-7CM2"
MAX_BACKUP_BYTES = 32 * 1024 * 1024
SERIAL_PROPERTY = 0x00E70003

# Unverified physical header fields. Keep None until verified on ILCE-7CM2 2.01 hardware.
APPROVED_BANK_HEADERS = None

# Opt-in gate: False by default so unverified BK4 / 0x7A probing does not block real A7C II runs.
REQUIRE_INDEPENDENT_BK4_IDENTITY = False


class IdentityError(ValueError):
    """The two independent observations cannot establish one body."""


class OneShotIdentityDriver:
    """One identity exchange. Only a literal DeviceBusy allows an identical retry."""

    BUSY = (9, 129, 129)
    MAX_ATTEMPTS = 3

    def __init__(self, inner, clock=time.monotonic):
        self.inner = inner
        self.clock = clock
        self.deadline = clock() + 2.0
        self.sent = self.received = False
        self.request = None
        self.writes = self.reads = 0
        self.phase = "request"

    def _begin(self, phase, attempts):
        allowed = self.phase == phase
        self.phase = "closed"
        if not allowed or attempts >= self.MAX_ATTEMPTS or self.clock() >= self.deadline:
            raise IdentityError("normal identity retry refused")

    def _finish(self, status, phase, attempts):
        if (type(status) is not tuple or len(status) != 3
                or any(type(n) is not int for n in status) or self.clock() >= self.deadline):
            raise IdentityError("invalid or late normal identity status")
        if status == self.BUSY and attempts < self.MAX_ATTEMPTS:
            self.phase = phase
            return False
        if status != (0, 0, 0):
            raise IdentityError("normal identity request failed")
        return True

    def sendWriteCommand(self, command, data):
        self._begin("request", self.writes)
        if (type(command) is not bytes or len(command) != 12 or type(data) is not bytes
                or len(data) != 0x2000 or self.request not in (None, (command, data))):
            raise IdentityError("unexpected normal identity request")
        self.request = (command, data)
        self.writes += 1
        status = self.inner.sendWriteCommand(command, data)
        if self._finish(status, "request", self.writes):
            self.sent = True
            self.phase = "response"
        return status

    def sendReadCommand(self, command, size):
        self._begin("response", self.reads)
        if (type(command) is not bytes or self.request is None or command != self.request[0]
                or type(size) is not int or size != 0x2000):
            raise IdentityError("unexpected normal identity response")
        self.reads += 1
        status, data = self.inner.sendReadCommand(command, size)
        if type(data) is not bytes or len(data) > size:
            raise IdentityError("invalid normal identity answer")
        self.received = self._finish(status, "response", self.reads)
        return status, data


def identity_digest(serial):
    if type(serial) is not bytes or len(serial) != 4 or serial in (bytes(4), b"\xff" * 4):
        raise IdentityError("camera body identity is missing or invalid")
    return hashlib.sha256(serial).digest()


def normal_identity(inner, expected_model):
    from pmca.usb.sony import SonyExtCmdCamera, SonyMscExtCmdDevice

    driver = OneShotIdentityDriver(inner)
    info = SonyExtCmdCamera(SonyMscExtCmdDevice(driver)).getCameraInfo()
    if not (driver.sent and driver.received):
        raise IdentityError("normal camera information did not complete")
    if expected_model != MODEL or info.modelName != expected_model:
        raise IdentityError("normal camera information reports a different model")
    if not isinstance(info.serial, str) or re.fullmatch(r"[0-9a-fA-F]{8}", info.serial) is None:
        raise IdentityError("normal camera information has no valid body identity")
    return identity_digest(bytes.fromhex(info.serial))


def backup_identity(snapshot):
    """Require two contiguous checksum-verified BK4 banks agreeing on body identity."""
    from pmca.backup import BackupFile, BackupHeader

    if type(snapshot) is not bytes or not 0 < len(snapshot) <= MAX_BACKUP_BYTES:
        raise IdentityError("invalid settings backup size")
    if APPROVED_BANK_HEADERS is None:
        raise IdentityError("no verified settings backup header profile")
    digests = []
    cursor = 0
    for index in range(2):
        base = cursor
        if base + BackupHeader.size > len(snapshot):
            raise IdentityError("missing settings backup bank")
        header = BackupHeader.unpack(snapshot, base)
        if (header.magic, header.cookie, header.writeComp) != APPROVED_BANK_HEADERS[index]:
            raise IdentityError("unverified settings backup header")
        size = header.dataOffset + header.dataSize
        if (header.revision != b"BK4\0" or header.dataOffset < BackupHeader.size
                or header.dataSize < 4 or size > len(snapshot) - base):
            raise IdentityError("incomplete settings backup bank")
        try:
            bank = BackupFile(io.BytesIO(snapshot[base:base + size]))
            digest = identity_digest(bank.getProperty(SERIAL_PROPERTY).data)
        except Exception:
            raise IdentityError("settings backup identity could not be validated") from None
        digests.append(digest)
        cursor = base + size
    if cursor != len(snapshot) or not hmac.compare_digest(digests[0], digests[1]):
        raise IdentityError("settings backup banks do not establish one body identity")
    return digests[0]


def require_service_identity(expected, snapshot):
    if type(expected) is not bytes or len(expected) != hashlib.sha256().digest_size:
        raise IdentityError("normal-mode body identity is unavailable")
    if not hmac.compare_digest(expected, backup_identity(snapshot)):
        raise IdentityError("service backup identifies a different camera body")
