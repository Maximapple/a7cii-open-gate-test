# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>; Copyright (C) 2026 Maximapple (contributor; see NOTICE)
"""Verify / print the LOADER_STEPS pins for c2_level_run.py from c2boot_pins.json."""
import hashlib
import json
import struct
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
pins = json.loads((HERE / "c2boot_pins.json").read_text(encoding="utf8"))
steps = {k: v for k, v in pins["steps"].items() if k.startswith("W")}


def step_to_design(code: str):
    return (100 + int(code[1:]), "c2boot_" + code.lower())


if "--check" in sys.argv:
    sys.path.insert(0, str(HERE.parents[1]))
    import c2_level_run  # noqa: E402

    bad = []
    for k, v in steps.items():
        lvl, des = step_to_design(k)
        got = c2_level_run.PINS.get((lvl, des))
        if got != v["sha256"]:
            bad.append("%s (%d, %s): c2_level_run.PINS mismatch" % (k, lvl, des))
        if hashlib.sha256((HERE / v["file"]).read_bytes()).hexdigest() != v["sha256"]:
            bad.append("%s: file hash mismatch vs c2boot_pins.json" % k)
    for n, v in pins["files"].items():
        if hashlib.sha256((HERE / n).read_bytes()).hexdigest() != v["sha256"]:
            bad.append("%s: payload hash mismatch vs c2boot_pins.json" % n)
    hook = (HERE / "c2boot_hook.so").read_bytes()
    for n, v in pins["files"].items():
        if n == "c2boot_hook.so":
            continue
        found = False
        for i in range(len(hook) - 76):
            if hook[i:i + 40].split(b"\0")[0] == n.encode() and struct.unpack_from("<I", hook, i + 40)[0] == v["size"] \
                    and hook[i + 44:i + 76].hex() == v["sha256"]:
                found = True
                break
        if not found:
            bad.append("c2boot_hook.so manifest missing %s (%d B)" % (n, v["size"]))
    self_rec = 'static const struct c2boot_file c2boot_hook = { "c2boot_hook.so", %d, { ' % len(hook)
    if self_rec not in (HERE / "c2boot_hookfile.h").read_text(encoding="utf8"):
        bad.append("c2boot_hookfile.h size mismatch")
    print("\n".join(bad) if bad else "c2_level_run.py holds %d loader steps of build %s, all SHA-256s verified" % (len(steps), pins["build"]))
    sys.exit(1 if bad else 0)

print("LOADER_PINS = {")
for k, v in steps.items():
    lvl, des = step_to_design(k)
    print('    (%d, "%s"): "%s",' % (lvl, des, v["sha256"]))
print("}")
