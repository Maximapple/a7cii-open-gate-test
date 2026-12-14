# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>; Copyright (C) 2026 Maximapple (contributor; see NOTICE)
"""Sync LOADER_PINS / LOADER_STEPS in c2_level_run.py from c2boot_pins.json."""
import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
KIT = HERE.parents[1]
pins = json.loads((HERE / "c2boot_pins.json").read_text(encoding="utf8"))
steps = {k: v for k, v in pins["steps"].items() if k.startswith("W")}

lines = [
    "# --- loader steps: begin (helper_c2/sdboot/update_runner.py writes this block)",
    "# A7C II 2.01 start-up loader (c2boot_v1, offline-emulated only; NEVER installed on hardware).",
    "LOADER_PINS = {",
]
for k, v in steps.items():
    lvl = 100 + int(k[1:])
    des = "c2boot_" + k.lower()
    lines.append('    (%d, "%s"): "%s",  # %s' % (lvl, des, v["sha256"], v["what"]))
lines.append("}")
lines.append("LOADER_STEPS = {")
for k, v in steps.items():
    lines.append('    "%s": ("sdboot/%s", "%s", %s),' % (k, v["file"], v["sha256"], json.dumps(v["what"])))
lines.append("}")
lines.append("LOADER_STAGE = (%s)" % ", ".join('"%s"' % s for s in pins["stage_order"]))
lines.append('LOADER_FLASH = ("W40", "W41", "W58", "W59")')
lines.append('LOADER_BUILD = "%s"' % pins["build"])
lines.append("PINS.update(LOADER_PINS)")
lines.append("# --- loader steps: end")
block = "\n".join(lines)

run_path = KIT / "c2_level_run.py"
txt = run_path.read_text(encoding="utf8")
b_tag = "# --- loader steps: begin"
e_tag = "# --- loader steps: end"
if b_tag in txt and e_tag in txt:
    s = txt.index(b_tag)
    e = txt.index(e_tag) + len(e_tag)
    txt = txt[:s] + block + txt[e:]
else:
    anchor = "C2 = HERE / \"helper_c2\""
    assert anchor in txt
    txt = txt.replace(anchor, block + "\n" + anchor, 1)
run_path.write_bytes(txt.encode("utf8"))
print("updated", run_path)
