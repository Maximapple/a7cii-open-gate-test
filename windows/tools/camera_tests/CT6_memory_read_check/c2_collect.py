# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>
"""Sony A7C II (ILCE-7CM2): READ-ONLY collection of what the kit needs to know about this camera's software. (A7C II port, 2026-11-29)

  python -I -B c2_collect.py --go [--small] [--keep-all]
  python -I -B c2_collect.py --dry-run | --selftest

Why: a tester's camera says "Ver. 2.01", yet step 4 refused on it, because its libmpr.so is not the file in Sony's 2.01 update (its kernel
was built 2025-09-23, the update's 2025-10-11). This session reads, through the camera's own service file command, the build stamp
/version.txt and every file the kit patches or relies on, compares each with Sony's 2.01 by SHA-256 (helper_c2/c2_collect_reference.json),
and SAVES THE FILES THAT DIFFER so the kit can be built for that camera too. Files equal to 2.01 are only listed.

What it sends: the service switch and login every step of the kit uses, then for each file one "select path" and one "get file". NO library
is uploaded, nothing is written or deleted on the camera: the guard's packet list has no write or delete command at all, so the
script cannot send one. Nothing is changed in the camera's memory or settings.

  --small      leave out the three big files (av-cam.bin 14 MB, cpapp-b.bin 18 MB, appFw.so 100 MB): a quicker first look
  --keep-all   save every file read, also those equal to 2.01

The files are read smallest first, so a read that stalls loses nothing read before it. If the camera stops answering: unplug, power
it off and on; nothing was written, so nothing needs undoing.
"""
import argparse
import contextlib
import io
import json
import platform
import struct
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "CT1_usb_first_contact"))
sys.path.insert(0, str(HERE))
import ct1_common as c  # noqa: E402
import ct6_level1_run as R  # noqa: E402

REF = json.loads((HERE / "helper_c2" / "c2_collect_reference.json").read_text(encoding="utf8"))
FILES = [f["camera"].encode() for f in REF["files"]]
BIG = 10_000_000                                   # --small leaves out files above this size
KNOWN = b"../../usr/share/pmbp/DeviceInfo.xml"
NO_LIB = b""                                       # the runner's guard takes a library; this session has none


def rules():
    """Two commands only: select one of the listed paths, and get the selected file. No write, no delete."""
    return {(c.PFUNC_ADJUST, 0x1001, R.SET_FILE_PATH): ("SET_FILE_PATH", lambda p: p[:1] == b"\x00" and p[1:] in FILES),
            (c.PFUNC_ADJUST, 0x1001, R.GET_FILE2): ("GET_FILE2", lambda p: p == b"\x00\xff\x00")}


def service_session(session, inner, body):
    """CT1's service session with this read-only guard. The stop request is always sent."""
    from pmca.usb.sony import SonySenserAuthDevice, SonySenserCamera, SonySenserDevice
    driver = c.GuardedDriver(inner, session, "senser")
    session.results["service_usb_id"] = "%04x:%04x" % driver.getId()
    auth = SonySenserAuthDevice(driver)
    session.say("Authenticating")
    auth.start()
    try:
        auth.authenticate()
        device = SonySenserDevice(driver)
        c.ServiceGuard(device, session, rules())
        body(SonySenserCamera(device))
    finally:
        auth.stop()
        session.say("Stop request sent")


def wanted(small):
    return [f for f in REF["files"] if not (small and f["size"] > BIG)]


def collect(session, camera, small=False, keep_all=False):
    """Read the files; record what each is; save those that differ (or all with keep_all). Returns the report lines."""
    out = session.results.setdefault("collect", {"files": [], "reference": REF["build"], "reference_version_txt": REF["version_txt"]})
    there, known_data = R.read(camera, KNOWN)
    ref_known = next(f for f in REF["files"] if f["camera"] == KNOWN.decode())
    if not there or c.sha256(known_data) != ref_known["sha256"]:
        raise c.StopTest("DeviceInfo.xml is not the A7C II's (%s); nothing else is read" % ("no file" if not there else "SHA-256 %s" % c.sha256(known_data)[:16]))
    session.say("Known-answer read: DeviceInfo.xml is the A7C II's")
    for f in wanted(small):
        cam = f["camera"]
        row = {"camera": cam, "what": f["what"], "size_2_01": f["size"]}
        t0 = time.time()
        try:
            there, data = (True, known_data) if cam == KNOWN.decode() else R.read(camera, cam.encode())
        except c.StopTest as exc:                   # the camera answered with an error status for this file: note it and go on
            row.update(state="NOT READ", why=str(exc))
            out["files"].append(row)
            session.say("  %-40s NOT READ: %s" % (cam, exc))
            continue
        if not there:
            row.update(state="NO SUCH FILE")
        else:
            sha = c.sha256(data)
            same = sha == f["sha256"] and len(data) == f["size"]
            row.update(state="SAME as 2.01" if same else "DIFFERS from 2.01", size=len(data), sha256=sha, seconds=round(time.time() - t0, 1))
            if cam.endswith("version.txt"):
                row["text"] = data.decode("ascii", "replace").strip()
            if keep_all or not same:
                name = "file_" + cam.replace("../", "").replace("/", "_")
                session.save_bytes(name, data)
                row["saved_as"] = name
        out["files"].append(row)
        session.say("  %-40s %s%s" % (cam, row["state"], "" if "size" not in row else "  (%d bytes%s)" % (row["size"], ", saved" if row.get("saved_as") else "")))
    differ = [r for r in out["files"] if r["state"].startswith("DIFFERS")]
    vt = next((r.get("text") for r in out["files"] if r["camera"].endswith("version.txt")), None)
    out["version_txt"] = vt
    out["verdict"] = ("SAME AS 2.01: every file read equals Sony's 2.01 update" if not differ and all(r["state"].startswith("SAME") for r in out["files"])
                      else "DIFFERENT BUILD: %d file(s) differ from Sony's 2.01 update (%s)" % (len(differ), ", ".join(r["camera"].split("/")[-1] for r in differ))
                      if differ else "INCOMPLETE: some files could not be read")
    lines = ["A7C II camera software, read %s" % time.strftime("%Y-%m-%d %H:%M:%S"),
             "version.txt on the camera: %s   (Sony's 2.01 update: %s)" % (vt, REF["version_txt"]), out["verdict"]]
    for r in out["files"]:
        lines.append("  %-40s %-18s %s" % (r["camera"], r["state"], r.get("saved_as", "")))
    session.save_bytes("collect_report.txt", ("\n".join(lines) + "\n").encode())
    return lines


# ------------------------------------------------------------ the simulated camera

def make_sim(differ=()):
    """A camera with Sony's 2.01 version.txt and DeviceInfo.xml and small stand-ins for the other files (which therefore read as differing),
    with the files in `differ` changed. It checks the session's flow and the guard, not the comparison of the big files."""
    import posixpath
    import ct1_sim
    fs = {}
    for f in REF["files"]:
        p = posixpath.normpath("/tmp/jiritsu/" + f["camera"])
        if f["camera"].endswith("version.txt"):
            fs[p] = bytes.fromhex(REF["version_txt_hex"])              # the 2.01 stamp, byte for byte
        elif f["camera"] == KNOWN.decode():
            fs[p] = (c.EXTRACTED / R.KNOWN_FILE).read_bytes()           # the known-answer file, as every kit step's simulated camera has it
        else:
            fs[p] = b"stand-in " + f["camera"].encode()                # differs from 2.01 by its hash: the sim checks the flow, not the bytes
    for cam, data in differ:
        fs[posixpath.normpath("/tmp/jiritsu/" + cam)] = data

    class Sim(ct1_sim.SimDriver):
        def __init__(self):
            super().__init__("senser", rules=rules())
            self.fs = fs

        def _handle(self, pfunc, body):
            try:
                name = c.classify_service_packet(pfunc, body, self.rules)
            except c.GuardRefusal as exc:
                self.unexpected.append(("service packet", pfunc, body[:16].hex(), str(exc)))
                return 0xEE, b""
            st = lambda v: struct.pack("<I", v)
            if name == "SET_FILE_PATH":
                self._path = posixpath.normpath("/tmp/jiritsu/" + body[5:].decode())
                return 0, st(R.ST_OK)
            path, self._path = self._path, None
            if path is None:
                return 0, st(0x10000201)
            return (0, st(R.ST_OK) + self.fs[path]) if path in self.fs else (0, st(R.ST_NO_FILE))
    return Sim()


def simulate(small=False, differ=()):
    c.use_pmca()
    session = c.Session("simulated", write=False, test="CT6")
    sim = make_sim(differ)
    stopped, lines = None, []
    with contextlib.redirect_stdout(io.StringIO()):
        try:
            service_session(session, sim, lambda cam: lines.extend(collect(session, cam, small)))
        except c.StopTest as exc:
            stopped = str(exc)
    return session, sim, stopped, lines


def selftest():
    done = []

    def check(cond, what):
        if not cond:
            raise AssertionError("self-test failed: " + what)
        done.append(what)
    s, sim, stopped, lines = simulate()
    names = R.sent(s)
    check(not stopped and not sim.unexpected and set(names) == {"SET_FILE_PATH", "GET_FILE2"}, "a run sends only path selects and file reads")
    check(names.count("GET_FILE2") == len(REF["files"]), "every listed file is read once (%d)" % len(REF["files"]))
    rows = s.results["collect"]["files"]
    check(rows[0]["state"] == "SAME as 2.01" and rows[0]["text"] == REF["version_txt"], "version.txt is read and compared")
    s2, _, stopped2, _ = simulate(small=True)
    check(not stopped2 and len(s2.results["collect"]["files"]) == len([f for f in REF["files"] if f["size"] <= BIG]), "--small leaves out the big files")
    s3, _, _, _ = simulate(differ=[("../../version.txt", b"32014_05.2025092301\n")])
    r3 = s3.results["collect"]
    check(r3["files"][0]["state"].startswith("DIFFERS") and r3["version_txt"] == "32014_05.2025092301" and r3["verdict"].startswith("DIFFERENT BUILD"),
          "a camera with another build stamp is reported as a different build")
    s4, _, stopped4, _ = simulate(differ=[("../../usr/share/pmbp/DeviceInfo.xml", b"<other camera/>")])
    check(stopped4 and R.sent(s4).count("GET_FILE2") == 1, "another DeviceInfo.xml: stops after the first read")
    for name, payload in (("a library upload", (R.SET_FILE2, b"\x00\xff\x00" + b"x" * 64)), ("a delete", (R.FILE_DELETE2, b"\x00\xff")),
                          ("selecting the library path", (R.SET_FILE_PATH, b"\x00" + R.LIB_PATH)), ("selecting another file", (R.SET_FILE_PATH, b"\x00../../etc/passwd"))):
        code, body = payload
        try:
            c.classify_service_packet(c.PFUNC_ADJUST, struct.pack("<HH", 0x1001, code) + body, rules())
        except c.GuardRefusal:
            continue
        raise AssertionError("self-test failed: the guard lets through " + name)
    done.append("the guard refuses an upload, a delete, the library path and any unlisted file")
    return done


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--go", action="store_true")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--selftest", action="store_true")
    ap.add_argument("--small", action="store_true", help="leave out av-cam.bin, cpapp-b.bin and appFw.so")
    ap.add_argument("--keep-all", action="store_true", help="save every file read, also those equal to Sony's 2.01")
    a = ap.parse_args()
    if a.selftest:
        for line in selftest():
            print("PASS  " + line)
        print("all checks passed; nothing was sent to any device")
        return
    if a.dry_run:
        s, sim, stopped, lines = simulate(a.small)
        print("READ-ONLY. To the service device 054C:0336, after the switch and login every kit step uses:")
        for e in s.events:
            if e["kind"] == "service_out":
                data = bytes.fromhex(e["hex"])
                print("  %-13s %s" % (e["name"], data[5:].decode() if e["name"] == "SET_FILE_PATH" else data.hex(" ")))
        print("  STOP_SENSER")
        print("Nothing is uploaded, written or deleted. Dry run only: nothing was sent to any device.")
        return
    if not a.go:
        raise SystemExit("A live run needs --go (or --dry-run / --selftest). Nothing was sent.")
    selftest()
    import ct1_stage2_service as service
    print("READ-ONLY: this reads %d files from the camera and changes nothing on it.%s"
          % (len(wanted(a.small)), "" if a.small else " The last ones are big (about 130 MB): it can take a few minutes."))
    with c.Session("c2_collect", test="CT6") as session:
        session.results.update(model="ILCE-7CM2", what="c2_collect", small=a.small, pc={"platform": platform.platform(), "python": sys.version.split()[0]})
        inner = service.connect(session)
        lines = []
        try:
            service_session(session, inner, lambda cam: lines.extend(collect(session, cam, a.small, a.keep_all)))
        finally:
            time.sleep(3)
            c.print_pnp(session, "after the stop request")
        print()
        for ln in lines:
            print(ln)
        print()
        print("Nothing on the camera was changed. Send the newest folder in camera_private (it holds collect_report.txt and the files that differ).")


if __name__ == "__main__":
    main()
