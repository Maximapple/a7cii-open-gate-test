#!/usr/bin/env python3
"""
Build and AArch64-Unicorn-emulate A7C II (ILCE-7CM2) 2.01 volatile RAM-only Extended Format menu:
  extfmt_c2_v1 (levels 36 check / 37 apply / 38 put back)

Zero collision with origin/main or any fork/* branch. Uses post-dlopen .rela.dyn
cave (0x1650000..0x1653000) + lazy 4 KB mmap via 8 B slot 0x98A1E00.

OFFLINE-EMULATED ONLY — not yet tested on physical hardware.
"""
from __future__ import annotations

import hashlib
import json
import shutil
import struct
import subprocess
import sys
import tempfile
from io import BytesIO
from pathlib import Path

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM64, UC_HOOK_CODE, UC_HOOK_INTR, UC_MODE_ARM
from unicorn import arm64_const as A

HERE = Path(__file__).resolve().parent
SRC_C = HERE / "src/ap_ext_menu_ram.c"
PB_C = HERE / "src/ff4k60_58k50_pb.c"
REPO = HERE.parents[2]
HELPER_C2_DIR = REPO / "windows/tools/camera_tests/CT6_memory_read_check/helper_c2"
DESIGNS_DIR = REPO / "windows/tools/modding/designs"

APPFW_SHA256 = "2ea02f7ecbc5bb917316fe8ef4ce5ffd87eb66efaae78ba2ce11420552df539b"
MAX_SO_BYTES = 65520
EXT_STATE_SLOT = 0x098A1E00  # 8 B in mapped PT_LOAD[1] slack (0x98A1CD0..0x98A2000)

# Post-dlopen .rela.dyn slack (well past camid 0x164E0C0, pre .rela.plt 0x1657DE0)
SLOTS = [
    ("c_rela", 0x01650000, 0x3000),  # 12 KB
]

APPFW_SYMS = dict(
    ext_state_slot=EXT_STATE_SLOT, ext_image_base=0,
    ext_page_template=0x5A86C10, ext_row_template=0x59D72E0,
    ext_pages=0x7602FA0, ext_items=0x7602EB0, ext_parents=0x7602F70,
    ext_raw_ui=0x7603120, ext_ui_raw=0x76030C0, ext_indices=0x76030F0,
    ext_inverse=0x7603060,
    ext_layout0=0x7CD8148, ext_layout1=0x7CDF8F0, ext_layout2=0x7CE6F58,
    ext_layout3=0x7CEE700, ext_layout4=0x7CF5D68, ext_layout5=0x7CFD510,
    ext_factory_display=0x1B6B6A8,
    ext_insert_page=0x1C224E4, ext_insert_item=0x1C22738,
    ext_insert_parent=0x1C23088, ext_insert_raw_ui=0x1C23C90,
    ext_insert_ui_raw=0x1C23E84, ext_insert_index=0x1C2414C,
    ext_insert_inverse=0x1C24340,
    ext_native_format=0x1B8AD34, ext_native_hs4k_rate=0x1B8AFB0,
    ext_stage_hs_rate=0x1C1F540, ext_stage_hd_rate=0x1C1F438,
    ext_hs_rate_value=0x7E6DDD0, ext_hd_rate_value=0x7E6DE20,
    ext_native_shd_rate=0x1B8B3D8,
    ext_native_sihd_rate=0x1B8B928, ext_stage_sihd_rate=0x1C1F330,
    ext_sihd_rate_value=0x7E6DE70,
    ext_request=0x266FE18, ext_request_rate=0x26BB374, ext_service=0x7E4EBD0,
    ext_enqueue_movie_format=0x248DD94, ext_enqueue_apsc=0x248F3EC,
    ext_current_menu_id_ptr=0x2863A94,
    ext_native_restriction_continue=0x1B63988,
    ext_native_page_restr=0x1BE0CE8, ext_native_item_restr=0x1BE0E70,
    ext_native_shd_item_restr=0x1BE0E00, ext_native_sihd_item_restr=0x1BE0D90,
    ext_native_list_items=0x2185B8C, ext_native_set_cursor=0x1A8A7D0,
    ext_native_main_val_continue=0x1B598B4,
    ext_native_set_text=0x165D010, ext_native_set_id=0x165EFC0,
    ext_native_set_movie_rec_param=0x16604C0,
    ext_native_mp_send=0x17955D8,
    ext_native_format_wrapper_continue=0x3545ABC,
    ext_native_format_wire_continue=0x3545FDC,
    ext_native_apsc_wire_continue=0x3524AF8,
    ext_native_frame_size_wire_continue=0x353DEE0,
    ext_native_vdt_proxy_store_h=0x34ECD80,
    ext_native_vdt_proxy_continue=0x34ECE64,
    ext_native_s35_value_continue=0x1BE2D14,
    ext_native_s35_restr_continue=0x1BE2C6C,
    ext_native_s35_set_continue=0x1BF38A0,
    ext_native_s35_action_continue=0x1C24470,
    ext_format_value=0x7E6CBD8, ext_exposure_mode=0x7E80BA0,
    ext_direct_rec=0x7E50658, ext_still_movie_switch=0x7ED79A8,
    ext_video_standard=0x7E81AF0, ext_lang_value=0x7E55570,
    ext_mpr_got_slot=0x5BC2A68, ext_dlsym=0x165E810,
)

ROOTS = [
    "ext_init", "ext_display", "ext_restriction", "ext_set_string",
    "ext_main_val_text", "ext_file_format_confirm", "ext_format_interlock",
    "ext_hud_text", "ext_list_populate", "ext_ctrl_select",
    "ext_format_input", "ext_format_wire", "ext_apsc_wire",
    "ext_frame_size_wire", "ext_s35_value", "ext_s35_restr",
    "ext_s35_set", "ext_s35_action", "ext_set_movie_rec_param",
    "ext_vdt_proxy_pin_fmt", "ext_af_window_send", "ext_dlg_menu_id_ptr",
]


def enc_b(src: int, dst: int, link: bool) -> bytes:
    off = (dst - src) >> 2
    assert -(1 << 25) <= off < (1 << 25), f"B/BL out of range: {src:#x} -> {dst:#x}"
    op = 0x94000000 if link else 0x14000000
    return struct.pack("<I", op | (off & 0x03FFFFFF))


def compile_payload(raw_ap: bytes, td: Path) -> tuple[dict, list[tuple[int, bytes, bytes, str]], list[tuple[int, bytes, str]]]:
    obj = td / "ap_ext.o"
    subprocess.run([
        sys.executable, "-m", "ziglang", "cc", "-target", "aarch64-linux-gnu",
        "-Oz", "-fomit-frame-pointer", "-fPIE", "-ffreestanding",
        "-fno-stack-protector", "-fno-asynchronous-unwind-tables",
        "-fno-unwind-tables", "-fno-jump-tables",
        "-ffunction-sections", "-fdata-sections",
        "-Wall", "-Wextra", "-Werror", "-c", str(SRC_C), "-o", str(obj),
    ], check=True)

    probe_ld = td / "probe.ld"
    probe_ld.write_text(
        "".join(f"{k} = {v:#x};\n" for k, v in APPFW_SYMS.items()) +
        "SECTIONS { . = 0x1650000; .text : { *(.text*) *(.rodata*) } /DISCARD/ : { *(.comment*) *(.note*) *(.eh_frame*) } }",
        encoding="ascii",
    )
    probe_elf = td / "probe.elf"
    probe_map = td / "probe.map"
    uflags = sum([["-u", s] for s in ROOTS], [])
    subprocess.run([
        sys.executable, "-m", "ziglang", "ld.lld", "-T", str(probe_ld), "--gc-sections",
        "-e", "0x1650000", f"-Map={probe_map}",
    ] + uflags + [str(obj), "-o", str(probe_elf)], check=True, capture_output=True)

    kept = []
    for line in probe_map.read_text().splitlines():
        parts = line.split()
        if len(parts) >= 5 and "ap_ext.o:(" in parts[4]:
            sz = int(parts[2], 16)
            al = max(4, int(parts[3]))
            snm = parts[4].split(":(", 1)[1].rstrip(")")
            if sz > 0 and snm.startswith((".text", ".rodata")):
                kept.append((sz, al, snm))

    kept.sort(key=lambda x: (-x[0], x[2]))
    bins = [{"name": n, "lo": va, "hi": va + sz, "cur": va, "items": []} for n, va, sz in SLOTS]
    rodata_bins = [b for b in bins if b["name"] == "c_rela"]
    for sz, al, snm in kept:
        if snm.startswith(".rodata"):
            continue
        placed = False
        for b in bins:
            start = (b["cur"] + al - 1) & ~(al - 1)
            limit = b["hi"] - (128 if b is rodata_bins[0] else 0)
            if start + sz <= limit:
                b["items"].append((snm, start, sz))
                b["cur"] = start + sz
                placed = True
                break
        if not placed:
            raise RuntimeError(f"Overflow packing {snm} ({sz} B)")

    used_bins = sorted([b for b in bins if b["items"] or b is rodata_bins[0]], key=lambda b: b["lo"])
    ld_lines = ["".join(f"{k} = {v:#x};\n" for k, v in APPFW_SYMS.items()),
                "SECTIONS {", "  /DISCARD/ : { *(.comment*) *(.note*) *(.eh_frame*) }"]
    for b in used_bins:
        ld_lines.append(f"  .slot_{b['name']} {b['lo']:#x} : {{")
        for snm, _, _ in b["items"]:
            ld_lines.append(f"    KEEP(*ap_ext.o({snm}))")
        if b is rodata_bins[0]:
            ld_lines.append("    . = ALIGN(16); *(.rodata*)")
        ld_lines.append("  }")
    ld_lines.append("}")
    final_ld = td / "final.ld"
    final_ld.write_text("\n".join(ld_lines) + "\n", encoding="ascii")

    final_elf = td / "ext.elf"
    subprocess.run([
        sys.executable, "-m", "ziglang", "ld.lld", "-T", str(final_ld), "--gc-sections",
        "-e", f"{used_bins[0]['lo']:#x}",
    ] + uflags + [str(obj), "-o", str(final_elf)], check=True)

    with final_elf.open("rb") as f:
        ef = ELFFile(f)
        syms_list = list(ef.get_section_by_name(".symtab").iter_symbols())
        undef = [s.name for s in syms_list if s.name and s["st_shndx"] == "SHN_UNDEF"]
        assert not undef, f"Undefined symbols: {undef}"
        assert not any(s.num_relocations() for s in ef.iter_sections() if s["sh_type"] in ("SHT_REL", "SHT_RELA"))
        bad_secs = [(s.name, hex(s["sh_addr"])) for s in ef.iter_sections()
                    if (s["sh_flags"] & 2) and s["sh_size"] > 0 and s["sh_addr"] == 0]
        assert not bad_secs, f"Orphan alloc sections at VA 0: {bad_secs}"
        syms = {s.name: s["st_value"] for s in syms_list if s.name.startswith("ext_")}
        cave_blobs = []
        for b in used_bins:
            sec = ef.get_section_by_name(f".slot_{b['name']}")
            assert sec["sh_addr"] == b["lo"] and len(sec.data()) <= b["hi"] - b["lo"]
            cave_blobs.append((b["name"], b["lo"], sec.data()))

    s0_sites: list[tuple[int, bytes, bytes, str]] = []
    guards: list[tuple[int, bytes, str]] = [
        (0x0000000, raw_ap[0:16], "appFw.so ELF64 header"),
        (0x164FFF0, raw_ap[0x164FFF0:0x1650000], "pre-c_rela 16B guard"),
        (0x1653000, raw_ap[0x1653000:0x1653010], "post-c_rela 16B guard"),
    ]

    for name, va, data in cave_blobs:
        for off in range(0, len(data), 16):
            chunk = data[off:off + 16]
            s_va = va + off
            s0_sites.append((s_va, raw_ap[s_va:s_va + len(chunk)], chunk, f"{name}+{off:#x}"))

    hooks = (
        (0x167DC50, struct.pack("<I", 0xD65F03C0),        "ext_init", False),
        (0x1B6C400, enc_b(0x1B6C400, 0x1B6B6A8, True),    "ext_display", True),
        (0x1B63984, struct.pack("<I", 0xA9BE7BFD),        "ext_restriction", False),
        (0x1828498, enc_b(0x1828498, 0x165EFC0, True),    "ext_set_string", True),
        (0x1B598B0, struct.pack("<I", 0xA9BC7BFD),        "ext_main_val_text", False),
        (0x1C24694, enc_b(0x1C24694, 0x266FE18, True),    "ext_file_format_confirm", True),
        (0x25E1CF4, struct.pack("<I", 0xB9000014),        "ext_format_interlock", True),
        (0x181768C, struct.pack("<I", 0xAA1503E3),        "ext_hud_text", True),
        (0x21860BC, enc_b(0x21860BC, 0x2185B8C, True),    "ext_list_populate", True),
        (0x2185510, enc_b(0x2185510, 0x1A8A81C, True),    "ext_ctrl_select", True),
        (0x3545AB8, struct.pack("<I", 0xA9B97BFD),        "ext_format_input", False),
        (0x3545FD8, struct.pack("<I", 0x7940B7A0),        "ext_format_wire", False),
        (0x3524AF4, struct.pack("<I", 0x7100043F),        "ext_apsc_wire", False),
        (0x353DEDC, struct.pack("<I", 0xB9400800),        "ext_frame_size_wire", False),
        (0x1BE2D10, struct.pack("<I", 0xA9BD7BFD),        "ext_s35_value", False),
        (0x1BE2C68, struct.pack("<I", 0xA9BD7BFD),        "ext_s35_restr", False),
        (0x1BF389C, struct.pack("<I", 0xA9B97BFD),        "ext_s35_set", False),
        (0x1C2446C, struct.pack("<I", 0xA9BD7BFD),        "ext_s35_action", False),
        (0x3575258, enc_b(0x3575258, 0x16604C0, True),    "ext_set_movie_rec_param", True),
        (0x35754D8, enc_b(0x35754D8, 0x16604C0, True),    "ext_set_movie_rec_param", True),
        (0x34ECE60, struct.pack("<I", 0xB9401260),        "ext_vdt_proxy_pin_fmt", False),
        (0x181AC44, enc_b(0x181AC44, 0x17955D8, True),    "ext_af_window_send", True),
        (0x1A8F4F4, enc_b(0x1A8F4F4, 0x2863A94, True),    "ext_dlg_menu_id_ptr", True),
        (0x1AAA134, enc_b(0x1AAA134, 0x2863A94, True),    "ext_dlg_menu_id_ptr", True),
    )
    for va, exp_old, name, link in hooks:
        assert raw_ap[va:va + 4] == exp_old, f"hook mismatch {name} at {va:#x}: got {raw_ap[va:va+4].hex()}"
        s0_sites.append((va, exp_old, enc_b(va, syms[name], link), f"hook {name}"))
        guards.append((va - 16, raw_ap[va - 16:va], f"16B guard before {name}"))

    assert len(s0_sites) + len(guards) < 768, f"too many pb_s0 entries: {len(s0_sites) + len(guards)}"
    return syms, s0_sites, guards


def write_pb_header(s0_sites: list, guards: list, hdr_path: Path) -> str:
    s0_lines = []
    for va, old, new, note in s0_sites:
        o_hex = ", ".join(f"0x{b:02x}" for b in old.ljust(16, b"\x00"))
        n_hex = ", ".join(f"0x{b:02x}" for b in new.ljust(16, b"\x00"))
        s0_lines.append(f"    {{ {va:#010x}u, {len(old)}u, 1u, {{ {o_hex} }}, {{ {n_hex} }} }}, /* {note} */")
    g_lines = []
    for va, gb, note in guards:
        g_hex = ", ".join(f"0x{b:02x}" for b in gb)
        g_lines.append(f"    {{ {va:#010x}u, {len(gb)}u, 0u, {{ {g_hex} }}, {{ 0 }} }}, /* {note} */")

    rows = s0_lines + g_lines
    body = "\n".join([
        "static const u8 pb_block[1] = { 0 };",
        "static const struct pb_site pb_s0[] = {",
        *rows,
        "};",
        "static const struct pb_site pb_ds[1] = { { 0 } };",
        "static const u32 pb_ds_foff[1] = { 0 };",
        "static const struct pb_ptr pb_ptr[1] = { { 0 } };",
        "static const struct pb_treev pb_trees[1] = { { 0 } };",
        "",
    ])
    build_id = hashlib.sha256(body.encode("ascii")).hexdigest()[:32]
    hdr_path.write_text("\n".join([
        '#define PB_DESIGN   "extfmt_c2_v1"',
        '#define PB_LIB      "appFw.so"',
        f'#define PB_BUILD_ID "{build_id}"',
        f"#define PB_N_S0     {len(rows)}ULL",
        "#define PB_N_DS     0ULL",
        "#define PB_N_PTR    0ULL",
        "#define PB_N_TREE   0ULL",
        "#define PB_BLOCK_BYTES 0ULL",
        body,
    ]), encoding="ascii")
    return build_id


def compile_libs(hdr_dir: Path, out_dir: Path) -> dict[int, Path]:
    flags = [
        sys.executable, "-m", "ziglang", "cc", "-target", "aarch64-linux-gnu",
        "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Wno-unused-const-variable",
        "-fPIC", "-shared", "-nostdlib", "-ffreestanding", "-fno-stack-protector",
        "-fno-builtin", "-fno-asynchronous-unwind-tables", "-DPB_MAX=768",
        "-Wl,-soname,libJit.so", "-Wl,--no-undefined", "-Wl,-z,now", "-g0", "-s",
        "-Wl,-z,max-page-size=4096",
    ]
    built = {}
    for lvl in (36, 37, 38):
        so = out_dir / f"libJit_c2_level{lvl}_extfmt_c2_v1.so"
        subprocess.run(
            flags + [f"-DLEVEL={lvl}", '-DPB_H="expected_pb_extfmt_c2_v1.h"',
                     "-I", str(hdr_dir), str(PB_C), "-o", str(so)],
            check=True, capture_output=True, text=True,
        )
        assert so.stat().st_size <= MAX_SO_BYTES, f"{so.name} ({so.stat().st_size}) > {MAX_SO_BYTES}"
        built[lvl] = so
    return built


def _load_elf(so_path: Path):
    elf = so_path.read_bytes()
    off, es, num = struct.unpack_from("<Q", elf, 0x20)[0], *struct.unpack_from("<HH", elf, 0x36)
    ph = [struct.unpack_from("<IIQQQQQQ", elf, off + k * es) for k in range(num)]
    SOB, AP_VA, STACK, STOP = 0x10000000, 0x7F00000000, 0x40000000, 0x50000000
    mu = Uc(UC_ARCH_ARM64, UC_MODE_ARM)
    mu.reg_write(A.UC_ARM64_REG_CPACR_EL1, mu.reg_read(A.UC_ARM64_REG_CPACR_EL1) | (3 << 20))
    for base, size in ((SOB, 0x100000), (AP_VA, 0xA000000), (STACK, 0x100000), (STOP, 0x1000)):
        mu.mem_map(base, size)
    for p in ph:
        if p[0] == 1:
            mu.mem_write(SOB + p[3], elf[p[2]:p[2] + p[5]])
    va2off = lambda va: next(p[2] + va - p[3] for p in ph if p[0] == 1 and p[3] <= va < p[3] + p[5])
    dyn = next(p for p in ph if p[0] == 2)
    tags, needed = {}, []
    for o in range(dyn[2], dyn[2] + dyn[5], 16):
        t, v = struct.unpack_from("<qQ", elf, o)
        if t == 0:
            break
        needed.append(v) if t == 1 else tags.__setitem__(t, v)
    assert not needed
    for t, s in ((7, 8), (23, 2)):
        for o in range(va2off(tags[t]), va2off(tags[t]) + tags[s], 24) if t in tags else ():
            where, info, add = struct.unpack_from("<QQq", elf, o)
            assert (info & 0xFFFFFFFF) == 1027
            mu.mem_write(SOB + where, struct.pack("<Q", SOB + add))
    init = [struct.unpack("<Q", mu.mem_read(SOB + tags[25] + o, 8))[0] for o in range(0, tags[27], 8)]
    return mu, SOB, AP_VA, STACK, STOP, init


def run_pb_elf(so_path: Path, seg0_ram: bytearray, fail_write_after: int | None = None):
    mu, SOB, AP_VA, STACK, STOP, init = _load_elf(so_path)
    mu.mem_write(AP_VA, bytes(seg0_ram))
    maps_bytes = (
        f"{AP_VA:x}-{AP_VA + 0x51a7000:x} r-xp 00000000 00:01 12 /usr/local/lib/appFw.so\n"
    ).encode()
    st = {"out": bytearray(), "fds": {}, "writes": 0}
    X = lambda n: getattr(A, "UC_ARM64_REG_X%d" % n)

    def hook_svc(uc, _i, _):
        nr, a0, a1, a2, a3 = (uc.reg_read(X(i)) for i in (8, 0, 1, 2, 3))
        if nr == 56:
            p = uc.mem_read(a1, 128).split(b"\x00", 1)[0].decode()
            if p.endswith("readcheck_result.txt"):
                r = 3
            elif p == "/proc/self/maps":
                st["fds"][4] = [maps_bytes, 0]
                r = 4
            elif p == "/proc/self/mem":
                r = 5
            else:
                r = -2
        elif nr == 63:
            if a0 in st["fds"]:
                b, pos = st["fds"][a0]
                chunk = b[pos:pos + a2]
                if chunk:
                    uc.mem_write(a1, chunk)
                st["fds"][a0][1] = pos + len(chunk)
                r = len(chunk)
            else:
                r = 0
        elif nr == 64:
            if a0 == 3:
                st["out"].extend(uc.mem_read(a1, a2))
            r = a2
        elif nr == 67:  # pread64
            assert a0 == 5 and AP_VA <= a3 and a3 + a2 <= AP_VA + len(seg0_ram)
            uc.mem_write(a1, bytes(uc.mem_read(a3, a2)))
            r = a2
        elif nr == 68:  # pwrite64
            assert a0 == 5 and AP_VA <= a3 and a3 + a2 <= AP_VA + len(seg0_ram)
            st["writes"] += 1
            if fail_write_after is not None and st["writes"] == fail_write_after:
                r = a2
            else:
                uc.mem_write(a3, bytes(uc.mem_read(a1, a2)))
                r = a2
        elif nr in (57, 175, 215):
            r = 0
        else:
            raise AssertionError(f"unexpected svc {nr}")
        uc.reg_write(X(0), r & 0xFFFFFFFFFFFFFFFF)

    mu.hook_add(UC_HOOK_INTR, hook_svc)
    for fn in init:
        mu.reg_write(A.UC_ARM64_REG_SP, STACK + 0xF0000)
        mu.reg_write(A.UC_ARM64_REG_X30, STOP)
        mu.emu_start(fn, STOP)

    seg0_ram[:] = bytes(mu.mem_read(AP_VA, len(seg0_ram)))
    return st["out"].decode(), st


def emulate_all(raw_ap: bytes, built: dict[int, Path], syms: dict, s0_sites: list) -> list[str]:
    ef = ELFFile(BytesIO(raw_ap))
    loads = [s for s in ef.iter_segments() if s["p_type"] == "PT_LOAD"]
    seg0_len = loads[0]["p_filesz"]
    stock_seg0 = raw_ap[:seg0_len]
    ram0 = bytearray(stock_seg0)
    lines = []

    # 1. Level 36 READY on stock
    o36, _ = run_pb_elf(built[36], ram0)
    assert "== level 36 verdict: READY:" in o36 and bytes(ram0) == stock_seg0
    lines.append(f"[1/6] level 36 check: verdict READY across {len(s0_sites)} seg0 sites, 0 writes")

    # 2. Level 37 apply + idempotence
    o37, _ = run_pb_elf(built[37], ram0)
    assert "DONE: every site holds the target bytes (apply)" in o37
    for va, _, new, _ in s0_sites:
        assert bytes(ram0[va:va + len(new)]) == new
    o37_id, st_id = run_pb_elf(built[37], ram0)
    assert "NOTHING TO DO" in o37_id and st_id["writes"] == 0
    o36_app, _ = run_pb_elf(built[36], ram0)
    assert "== level 36 verdict: APPLIED:" in o36_app
    patched_seg0 = bytes(ram0)
    lines.append(f"[2/6] level 37 apply + idempotence: {len(s0_sites)} seg0 sites applied, level 36 sees APPLIED")

    # 3. Functional AArch64 runtime proof of patched appFw.so hooks!
    mu, _, AP_VA, STACK, STOP, _ = _load_elf(built[37])
    MPR_VA = 0x8000000000
    MPR_OLD_VA = 0x8080000000
    ANON_VA = [0x8100000000]
    mu.mem_map(MPR_VA, 0x500000)
    mu.mem_map(MPR_OLD_VA, 0x500000)
    mu.mem_map(ANON_VA[0], 0x10000)
    mu.mem_write(AP_VA, patched_seg0)
    mu.mem_write(AP_VA + loads[1]["p_vaddr"], raw_ap[loads[1]["p_offset"]:loads[1]["p_offset"] + loads[1]["p_filesz"]])
    # Fake C2 2025101101 libmpr.so: 0xD2CBC -> bl 0x9CA28 (0x97FF275B), PH1 p_vaddr=0x2F53A8, p_memsz=0x163E18
    mu.mem_write(MPR_VA + 0x78, struct.pack("<II", 1, 6))
    mu.mem_write(MPR_VA + 0x88, struct.pack("<Q", 0x2F53A8))
    mu.mem_write(MPR_VA + 0xA0, struct.pack("<Q", 0x163E18))
    mu.mem_write(MPR_VA + 0xD2CBC, struct.pack("<I", 0x97FF275B))
    mu.mem_write(AP_VA + 0x5BC2A68, struct.pack("<Q", MPR_VA + 0xF2B24))

    X = lambda n: getattr(A, "UC_ARM64_REG_X%d" % n)
    inserts = []
    stub_state = {"fmt": 6, "hs_rate": 0, "hd_rate": 0, "sihd_rate": 0, "resync": []}
    for addr in (0x1B6B6A8, 0x1C224E4, 0x1C22738, 0x1C23088, 0x1C23C90, 0x1C23E84,
                 0x1C2414C, 0x1C24340, 0x1B8AD34, 0x1B8AFB0, 0x1B8B3D8, 0x1B8B928,
                 0x1BE0E70, 0x1BE0E00, 0x1BE0D90, 0x266FE18, 0x26BB374,
                 0x1C1F540, 0x1C1F438, 0x1C1F330, 0x248DD94, 0x248F3EC, 0x17955D8):
        mu.mem_write(AP_VA + addr, struct.pack("<I", 0xD65F03C0))

    def on_ap_code(uc, addr, _sz, _):
        off = addr - AP_VA
        if off in (0x1C224E4, 0x1C22738, 0x1C23088, 0x1C23C90, 0x1C23E84, 0x1C2414C, 0x1C24340):
            inserts.append(off)
        elif off == 0x1B8AD34:
            uc.reg_write(A.UC_ARM64_REG_W0, stub_state["fmt"])
        elif off == 0x1B8AFB0:
            uc.reg_write(A.UC_ARM64_REG_W0, stub_state["hs_rate"])
        elif off == 0x1B8B3D8:
            uc.reg_write(A.UC_ARM64_REG_W0, stub_state["hd_rate"])
        elif off == 0x1B8B928:
            uc.reg_write(A.UC_ARM64_REG_W0, stub_state["sihd_rate"])
        elif off in (0x1BE0E70, 0x1BE0E00, 0x1BE0D90):
            uc.reg_write(A.UC_ARM64_REG_W0, 0)
        elif off == 0x266FE18:
            stub_state["fmt"] = uc.reg_read(A.UC_ARM64_REG_W1)
            mu.mem_write(AP_VA + 0x7E6CBD8, struct.pack("<I", stub_state["fmt"]))
        elif off == 0x26BB374:
            r = uc.reg_read(A.UC_ARM64_REG_W1)
            stub_state["hs_rate"] = stub_state["hd_rate"] = stub_state["sihd_rate"] = r
            mu.mem_write(AP_VA + 0x7E6DDD0, struct.pack("<I", r))
            mu.mem_write(AP_VA + 0x7E6DE20, struct.pack("<I", r))
            mu.mem_write(AP_VA + 0x7E6DE70, struct.pack("<I", r))
        elif off == 0x248DD94:
            stub_state["resync"].append(struct.unpack("<I", uc.mem_read(uc.reg_read(X(0)), 4))[0])

    def on_ap_svc(uc, _i, _):
        nr = uc.reg_read(X(8))
        if nr == 222:
            p = ANON_VA[0]
            ANON_VA[0] += 0x1000
            uc.reg_write(X(0), p)
        elif nr == 215:
            uc.reg_write(X(0), 0)
        else:
            raise AssertionError(f"unexpected svc {nr}")

    mu.hook_add(UC_HOOK_CODE, on_ap_code, begin=AP_VA, end=AP_VA + 0x4000000)
    mu.hook_add(UC_HOOK_INTR, on_ap_svc)

    # Set Movie dial (still_movie_switch=1) + Direct Rec=1 + M mode (exp=5) + NTSC (std=0)
    mu.mem_write(AP_VA + 0x7ED79A8, struct.pack("<I", 1))
    mu.mem_write(AP_VA + 0x7E80BA0, struct.pack("<I", 5))
    mu.mem_write(AP_VA + 0x7E50658, struct.pack("<I", 1))
    mu.mem_write(AP_VA + 0x7E81AF0, struct.pack("<I", 0))
    mu.mem_write(AP_VA + 0x7E6CBD8, struct.pack("<I", 6))
    # Build minimal C2 layout0 buffer: group[3]=0, group[5]=1 item, group[6]=34, group[7]=1, d[7570]=2
    l0 = AP_VA + 0x7CD8148
    mu.mem_write(l0 + 4, struct.pack("<I", 1))          # 1 tab
    mu.mem_write(l0 + 8, struct.pack("<I", 1))          # 1 group
    mu.mem_write(l0 + 12 + 12, struct.pack("<III", 0, 0, 1)) # group[3]=0, group[4]=0, group[5]=1
    mu.mem_write(l0 + 12 + 24, struct.pack("<II", 34, 1))    # group[6]=34, group[7]=1
    mu.mem_write(l0 + 7570 * 4, struct.pack("<I", 2))   # movie tab

    def call_ap(off_or_va, args=(), end=None):
        for idx, val in enumerate(args):
            uc_r = getattr(A, f"UC_ARM64_REG_X{idx}")
            mu.reg_write(uc_r, val)
        mu.reg_write(A.UC_ARM64_REG_SP, STACK + 0xF0000)
        mu.reg_write(A.UC_ARM64_REG_X30, STOP)
        mu.emu_start(AP_VA + off_or_va, STOP if end is None else AP_VA + end)
        return mu.reg_read(X(0))

    # First test 2025092301 fail-closed guard (stock libmpr without hook / mismatched PH1)
    mu.mem_write(AP_VA + 0x5BC2A68, struct.pack("<Q", MPR_OLD_VA + 0xF2B24))
    assert call_ap(syms["ext_sync_libmpr_og"], [1]) == 0
    assert struct.unpack("<I", mu.mem_read(MPR_OLD_VA + 0x459200, 4))[0] == 0
    # Clear cached state & restore 2025101101 libmpr pointer
    mu.mem_write(AP_VA + EXT_STATE_SLOT, struct.pack("<Q", 0))
    mu.mem_write(AP_VA + 0x5BC2A68, struct.pack("<Q", MPR_VA + 0xF2B24))

    # Call hooked ext_display (0x1B6C400): lazily allocates State at 0x98A1E00, registers 7 maps, inserts MENU=1567!
    call_ap(0x1B6C400, [0, 0, l0], end=0x1B6C404)
    st_ptr = struct.unpack("<Q", mu.mem_read(AP_VA + EXT_STATE_SLOT, 8))[0]
    assert st_ptr != 0 and len(inserts) == 7
    assert struct.unpack("<I", mu.mem_read(l0 + 12 + 20, 4))[0] == 2
    assert struct.unpack("<I", mu.mem_read(l0 + 12 + 32, 4))[0] == 1567

    # Select 3.5K OG (ITEM_OG=5595) -> sets selected=2, flips libmpr+0x459200=1, produces 0xA7 wire!
    call_ap(syms["ext_confirm"], [5595])
    assert struct.unpack("<I", mu.mem_read(st_ptr + 8, 4))[0] == 2
    assert struct.unpack("<I", mu.mem_read(MPR_VA + 0x459200, 4))[0] == 1
    req_buf = STACK + 0x2000
    mu.mem_write(req_buf, bytes(64))
    call_ap(syms["ext_prepare_format_input"], [req_buf])
    assert struct.unpack("<I", mu.mem_read(req_buf + 24, 4))[0] == 0x4C4C4655
    # Verify ext_format_wire writes 0xA7 at [x29, 0x6b]
    fp_buf = STACK + 0x3000
    mu.mem_write(fp_buf, bytes(128))
    mu.mem_write(req_buf + 4, struct.pack("<I", 4))
    mu.reg_write(X(19), req_buf)
    mu.reg_write(A.UC_ARM64_REG_X29, fp_buf)
    mu.reg_write(A.UC_ARM64_REG_SP, STACK + 0xF0000)
    mu.reg_write(A.UC_ARM64_REG_X30, STOP)
    mu.emu_start(AP_VA + 0x3545FD8, AP_VA + 0x3545FDC)
    assert mu.mem_read(fp_buf + 0x6B, 1) == b"\xa7"

    # Verify ext_apsc_wire (sets w1=2), ext_vdt_proxy_pin_fmt (1728x1152 at x29+0x70/0x72), ext_af_window_send ([x2, 0x270]=1)
    mu.reg_write(A.UC_ARM64_REG_W1, 0)
    mu.reg_write(A.UC_ARM64_REG_SP, STACK + 0xF0000)
    mu.emu_start(AP_VA + 0x3524AF4, AP_VA + 0x3524AF8)
    assert mu.reg_read(A.UC_ARM64_REG_W1) == 2

    mu.mem_write(req_buf + 0x10, struct.pack("<I", 0))
    mu.reg_write(X(19), req_buf)
    mu.reg_write(A.UC_ARM64_REG_X29, fp_buf)
    mu.reg_write(A.UC_ARM64_REG_SP, STACK + 0xF0000)
    mu.emu_start(AP_VA + 0x34ECE60, AP_VA + 0x34ECD84)
    assert struct.unpack("<HH", mu.mem_read(fp_buf + 0x70, 4)) == (1728, 1152)

    af_buf = STACK + 0x4000
    mu.mem_write(af_buf, bytes(0x280))
    mu.reg_write(X(2), af_buf)
    mu.reg_write(A.UC_ARM64_REG_SP, STACK + 0xF0000)
    mu.reg_write(A.UC_ARM64_REG_X30, STOP)
    mu.emu_start(AP_VA + 0x181AC44, AP_VA + 0x181AC48)
    assert struct.unpack("<I", mu.mem_read(af_buf + 0x270, 4))[0] == 1

    # Verify ext_main_val_text (w1=34 -> 0x0200871F), ext_hud_text ("3.5K OG"), ext_restriction (459 blocked)
    assert call_ap(0x1B598B0, [0, 34, 0]) == 0x0200871F
    mu.reg_write(X(21), STACK + 0x5000)
    mu.reg_write(A.UC_ARM64_REG_SP, STACK + 0xF0000)
    mu.emu_start(AP_VA + 0x181768C, AP_VA + 0x1817690)
    assert mu.mem_read(mu.reg_read(X(3)), 8).split(b"\x00", 1)[0] == b"3.5K OG"
    assert call_ap(0x1B63984, [0, 459]) == 1

    # Switch to PAL (std=1) and select 5.8Kto4K (5597) & 5.8KtoHD (5598) -> 0xA9 / 0xAA, libmpr_flag==0!
    mu.mem_write(AP_VA + 0x7E81AF0, struct.pack("<I", 1))
    call_ap(syms["ext_confirm"], [5597])
    assert struct.unpack("<I", mu.mem_read(st_ptr + 8, 4))[0] == 4
    assert struct.unpack("<I", mu.mem_read(MPR_VA + 0x459200, 4))[0] == 0
    call_ap(syms["ext_confirm"], [5598])
    assert struct.unpack("<I", mu.mem_read(st_ptr + 8, 4))[0] == 5
    assert stub_state["fmt"] == 10

    # Stock File Format exit restores selected=0
    call_ap(0x1C24694, [AP_VA + 0x7E4EBD0, 6], end=0x1C24698)
    assert struct.unpack("<I", mu.mem_read(st_ptr + 8, 4))[0] == 0
    lines.append("[3/6] functional appFw.so runtime proof: lazy UI registration, 0xA6..0xAA confirms, wire 0xA7, libmpr+0x459200 sync, 2025092301 fail-closed, stock exit")

    # 4. Level 38 putback -> bit-exact restoration + stock idempotence
    o38, _ = run_pb_elf(built[38], ram0)
    assert "DONE: every site holds the target bytes (put back)" in o38
    assert bytes(ram0) == stock_seg0
    o38_id, st38_id = run_pb_elf(built[38], ram0)
    assert "NOTHING TO DO" in o38_id and st38_id["writes"] == 0
    lines.append("[4/6] level 38 putback + stock idempotence: restored bit-exact appFw.so")

    # 5. Guard refusals (both READY and APPLIED)
    refusals = 0
    for lvl, base_img, corrupt_va in ((37, stock_seg0, 0x164FFF0), (37, stock_seg0, 0x3545FD8), (38, patched_seg0, 0x1653000)):
        bad = bytearray(base_img)
        bad[corrupt_va] ^= 0xFF
        before = bytes(bad)
        o, st = run_pb_elf(built[lvl], bad)
        assert st["writes"] == 0 and bytes(bad) == before and "refused:" in o
        refusals += 1
    lines.append(f"[5/6] guard refusals: {refusals}/{refusals} refused with 0 writes")

    # 6. Write/readback failure rollbacks
    rollbacks = 0
    for lvl, base_img, fail_pt in ((37, stock_seg0, 10), (37, stock_seg0, 200), (38, patched_seg0, 10)):
        bad = bytearray(base_img)
        o, _ = run_pb_elf(built[lvl], bad, fail_write_after=fail_pt)
        assert bytes(bad) == base_img
        assert "NOT DONE: a step failed; every site this run touched was put back" in o
        rollbacks += 1
    lines.append(f"[6/6] readback-failure rollbacks: {rollbacks}/{rollbacks} restored bit-exact")
    return lines


def write_design_json(s0_sites: list, guards: list, build_id: str, dest_dir: Path) -> None:
    doc = {
        "design": "extfmt_c2_v1",
        "build": "a7cii_201",
        "build_id": build_id,
        "title": "Extended Format menu (1567 / page 1589, items 5593..5598) in appFw.so RAM (0xA6/A7/A8/A9/AA)",
        "kind": "pb_block",
        "status": "OFFLINE-EMULATED ONLY — not yet tested on physical hardware",
        "artifact": "appFw.so, RAM only",
        "appfw_sha256": APPFW_SHA256,
        "patches": [
            {"binary": "appFw.so", "kind": "cave" if "c_" in note else "hook",
             "va": hex(va), "old": old.hex(), "new": new.hex(), "note": note}
            for va, old, new, note in s0_sites
        ],
        "guards": [
            {"binary": "appFw.so", "va": hex(va), "expected": gb.hex(), "note": note}
            for va, gb, note in guards
        ],
        "pointers": [],
        "trees": [],
        "summary": {
            "sites": len(s0_sites),
            "guards": len(guards),
            "state_slot_va": hex(EXT_STATE_SLOT),
            "nvram_writes": 0,
            "goes_with": ["ff4k60_58k50_a7cii_cave_v1", "ff4k60_58k50_a7cii_commit_v1", "og35k_mpr_av_c2_v1"],
        },
    }
    (dest_dir / "extfmt_c2_v1.json").write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")


def main() -> None:
    args = [a for a in sys.argv[1:] if a != "--install"]
    install = "--install" in sys.argv[1:]
    if not args:
        raise SystemExit("Usage: python build_extfmt_a7cii.py <appFw.so> [out_dir] [--install]")
    ap_path = Path(args[0])
    out_dir = Path(args[1]) if len(args) > 1 else HERE / "built"
    out_dir.mkdir(parents=True, exist_ok=True)

    raw_ap = ap_path.read_bytes()
    assert hashlib.sha256(raw_ap).hexdigest() == APPFW_SHA256

    with tempfile.TemporaryDirectory() as td_s:
        td = Path(td_s)
        syms, s0_sites, guards = compile_payload(raw_ap, td)
        build_id = write_pb_header(s0_sites, guards, td / "expected_pb_extfmt_c2_v1.h")
        built = compile_libs(td, out_dir)

    lines = emulate_all(raw_ap, built, syms, s0_sites)
    for l in lines:
        print(l)
    for lvl, p in built.items():
        print(f"BUILT {p.name}: {p.stat().st_size} B sha256={hashlib.sha256(p.read_bytes()).hexdigest()}")
    print(f"BUILD_ID={build_id}")

    if install:
        for p in built.values():
            shutil.copy2(p, HELPER_C2_DIR / p.name)
        write_design_json(s0_sites, guards, build_id, DESIGNS_DIR)
        print(f"Installed 3 .so files -> {HELPER_C2_DIR.name}/, extfmt_c2_v1.json -> {DESIGNS_DIR.name}/")


if __name__ == "__main__":
    main()
