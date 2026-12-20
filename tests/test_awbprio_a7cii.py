"""Offline tests for A7C II 2.01 FX2-style AWB priority & lens-compat bypass.

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
import hashlib, json, struct, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CT6 = ROOT / "windows/tools/camera_tests/CT6_memory_read_check"
HELPER = CT6 / "helper_c2"
DESIGNS = ROOT / "windows/tools/modding/designs"
sys.path.insert(0, str(CT6))
import c2_level_run as run_mod
import open_gate_apply_c2 as app_mod

EXPECTED = {(16, 'awbprio97_c2_v1'): ('libJit_c2_level16_awbprio97_c2_v1.so', 16576, '895aa48e362f5e55904d06d497c190454c31f91e18dca3b5e787dc03e73141f1'), (17, 'awbprio97_c2_v1'): ('libJit_c2_level17_awbprio97_c2_v1.so', 16576, '940611e6ac6f8d37e8a744af8f751fc55341af04d13c079b16810b4ea38689b4'), (16, 'awbprio88_c2_v1'): ('libJit_c2_level16_awbprio88_c2_v1.so', 16576, 'f7dc79e0423e7e8f8c23acccd255dd0d2f051a14883b903593a59761ba7aa787'), (17, 'awbprio88_c2_v1'): ('libJit_c2_level17_awbprio88_c2_v1.so', 16576, '89e8a64c374ebb43445a941398d63ff5c5d1264122601a8522f345fec7450ad3'), (16, 'lensaf_c2_v1'): ('libJit_c2_level16_lensaf_c2_v1.so', 16384, '018e68a5d39d02199392f551555aec53b85f35d357be1fa9e057a151254483ba'), (17, 'lensaf_c2_v1'): ('libJit_c2_level17_lensaf_c2_v1.so', 16400, '91b957bd8b30963e213b7d1b81d428073bddb1af93dc6b2ba0374039e8ff5855')}

def _dt_needed(raw: bytes) -> list:
    e_phoff = struct.unpack_from("<Q", raw, 0x20)[0]
    e_phentsize, e_phnum = struct.unpack_from("<HH", raw, 0x36)
    phs = [struct.unpack_from("<IIQQQQQQ", raw, e_phoff + k * e_phentsize) for k in range(e_phnum)]
    dyn = next(p for p in phs if p[0] == 2)
    tags, needed = {}, []
    for o in range(dyn[2], dyn[2] + dyn[5], 16):
        t, v = struct.unpack_from("<qQ", raw, o)
        if t == 0:
            break
        needed.append(v) if t == 1 else tags.__setitem__(t, v)
    va2off = lambda va: next(p[2] + va - p[3] for p in phs if p[0] == 1 and p[3] <= va < p[3] + p[5])
    strtab = va2off(tags[5])
    return [raw[strtab + n:raw.index(b"\0", strtab + n)].decode() for n in needed]


def test_pins_elf_and_designs():
    for (lv, design), (fname, sz, sha) in EXPECTED.items():
        assert run_mod.PINS[(lv, design)] == sha
        raw = (HELPER / fname).read_bytes()
        assert len(raw) == sz <= 65520
        assert hashlib.sha256(raw).hexdigest() == sha
        assert _dt_needed(raw) == ["libsencore.so"]
    for design in ("awbprio97_c2_v1", "awbprio88_c2_v1"):
        d = json.loads((DESIGNS / f"{design}.json").read_text(encoding="utf8"))
        assert d["volatile_ram_only"] is True and d["in_backup_block"] is False
        assert len(d["sites"]) == 3 and len(d["guards"]) >= 2
    assert app_mod.AWBPRIO97[2] == EXPECTED[(16, "awbprio97_c2_v1")][2]
    assert app_mod.AWBPRIO88[2] == EXPECTED[(16, "awbprio88_c2_v1")][2]
    assert app_mod.LENSCOMPAT[2] == EXPECTED[(16, "lensaf_c2_v1")][2]
