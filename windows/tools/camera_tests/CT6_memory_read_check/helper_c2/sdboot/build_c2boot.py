# SPDX-License-Identifier: GPL-3.0-only
# Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>; Copyright (C) 2026 Maximapple (contributor; see NOTICE)
"""Build the A7C II 2.01 start-up loader ("c2boot" / "sdboot", offline-emulated only).

  A7C2_DEV=/path/to/0700_part_image/dev python3 -B build_c2boot.py [--regen]
"""
import hashlib
import json
import os
import struct
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
KIT = HERE.parent                                  # helper_c2
HELPER = KIT.parent / "helper"
ROOT = KIT.parents[2]
BUILD = "c2boot_v1"
LIMIT = 65520
CHUNK = 56000


def _default_zig():
    if os.environ.get("ZIG_CC"):
        return os.environ["ZIG_CC"].split()
    try:
        import ziglang  # noqa: F401
        return [sys.executable, "-m", "ziglang", "cc"]
    except ImportError:
        return [str(ROOT / "work/venv_zig/Scripts/python.exe"), "-m", "ziglang", "cc"]


ZIG = _default_zig()
DEV = Path(os.environ["A7CII_DEV"]) if os.environ.get("A7CII_DEV") else ROOT / "work/extracted/a7c2_201/0700_part_image/dev"

FLAGS = [
    "-target", "aarch64-linux-gnu", "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror",
    "-fPIC", "-shared", "-nostdlib", "-ffreestanding", "-fno-stack-protector",
    "-fno-builtin", "-fno-asynchronous-unwind-tables", "-Wl,--no-undefined",
    "-Wl,-z,now", "-g0", "-s", "-Wl,-z,max-page-size=4096",
]
HELPER_FLAGS = [
    "-target", "aarch64-linux-gnu", "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror",
    "-nostdlib", "-ffreestanding", "-fno-stack-protector", "-fno-builtin",
    "-fno-asynchronous-unwind-tables", "-static", "-Wl,--build-id=none", "-g0", "-s",
]

MP_DESIGN_2560 = "expected_mp_ogfile2560_hs_s_c2_v2.h"
MP_DESIGN_57 = "expected_mp_ogfile57r300m1_c2_v4.h"
MP_DESIGN_69 = "expected_mp_ogfile69r300m1_c2_v4.h"

# Pinned kit coprocessor libraries (level, design) -> short code
KIT_STEPS = {
    "L13": (13, "dmmwb4688_c2_v1"),
    "H5":  (5, "ogsq_c2_v1"),
    "P5":  (5, "ogsq880_c2_v1"),
    "K5":  (5, "og57n_c2_v1"),
    "J5":  (5, "og57n880_c2_v1"),
    "M5":  (5, "ogan7008_c2_v1"),
    "N5":  (5, "ogan7008_880_c2_v1"),
    "L16": (16, "outsz2560_c2_v1"),
    "K16": (16, "og57cp_c2_v3"),
    "M16": (16, "ogan69cp_c2_v1"),
    "S16": (16, "lcdfill_c2_v2"),
    "D16": (16, "ddxbase_cave_c2_v1"),
    "C16": (16, "ddxbase_commit_c2_v1"),
    "I16": (16, "ibisroll_c2_v1"),
}

PLANS = {
    "check":             (("X18",), (), 1),
    "check57":           (("X21",), (), 1),
    "og2560":            (("L13", "H5", "L16", "X19", "S16"), ("X20",), 0),
    "og2560pal":         (("L13", "P5", "L16", "X19", "S16"), ("X20",), 0),
    "og2560ddx":         (("L13", "H5", "L16", "X19", "S16", "D16", "C16"), ("X20",), 0),
    "og2560palddx":      (("L13", "P5", "L16", "X19", "S16", "D16", "C16"), ("X20",), 0),
    "og2560ibis":        (("L13", "H5", "L16", "X19", "S16", "I16"), ("X20",), 0),
    "og2560palibis":     (("L13", "P5", "L16", "X19", "S16", "I16"), ("X20",), 0),
    "og2560ddxibis":     (("L13", "H5", "L16", "X19", "S16", "D16", "C16", "I16"), ("X20",), 0),
    "og2560palddxibis":  (("L13", "P5", "L16", "X19", "S16", "D16", "C16", "I16"), ("X20",), 0),
    "og57":              (("L13", "K5", "K16", "X22", "S16"), ("X23",), 0),
    "og57pal":           (("L13", "J5", "K16", "X22", "S16"), ("X23",), 0),
    "og57ddx":           (("L13", "K5", "K16", "X22", "S16", "D16", "C16"), ("X23",), 0),
    "og57palddx":        (("L13", "J5", "K16", "X22", "S16", "D16", "C16"), ("X23",), 0),
    "og57ibis":          (("L13", "K5", "K16", "X22", "S16", "I16"), ("X23",), 0),
    "og57palibis":       (("L13", "J5", "K16", "X22", "S16", "I16"), ("X23",), 0),
    "og57ddxibis":       (("L13", "K5", "K16", "X22", "S16", "D16", "C16", "I16"), ("X23",), 0),
    "og57palddxibis":    (("L13", "J5", "K16", "X22", "S16", "D16", "C16", "I16"), ("X23",), 0),
    "og69":              (("L13", "M5", "M16", "X24", "S16"), ("X25",), 0),
    "og69pal":           (("L13", "N5", "M16", "X24", "S16"), ("X25",), 0),
    "og69ddx":           (("L13", "M5", "M16", "X24", "S16", "D16", "C16"), ("X25",), 0),
    "og69palddx":        (("L13", "N5", "M16", "X24", "S16", "D16", "C16"), ("X25",), 0),
    "og69ibis":          (("L13", "M5", "M16", "X24", "S16", "I16"), ("X25",), 0),
    "og69palibis":       (("L13", "N5", "M16", "X24", "S16", "I16"), ("X25",), 0),
    "og69ddxibis":       (("L13", "M5", "M16", "X24", "S16", "D16", "C16", "I16"), ("X25",), 0),
    "og69palddxibis":    (("L13", "N5", "M16", "X24", "S16", "D16", "C16", "I16"), ("X25",), 0),
    "squeeze":           (("X20", "L13", "H5", "S16"), ("X20",), 0),
    "squeezepal":        (("X20", "L13", "P5", "S16"), ("X20",), 0),
}

PAYLOAD = (
    "c2boot_helper", "c2boot_cp.so", "c2boot_hook.so",
    "libJit_c2_X18.so", "libJit_c2_X19.so", "libJit_c2_X20.so",
    "libJit_c2_X21.so", "libJit_c2_X22.so", "libJit_c2_X23.so",
    "libJit_c2_X24.so", "libJit_c2_X25.so",
    "libJit_c2_L13.so", "libJit_c2_H5.so", "libJit_c2_P5.so",
    "libJit_c2_K5.so", "libJit_c2_J5.so", "libJit_c2_M5.so", "libJit_c2_N5.so",
    "libJit_c2_L16.so", "libJit_c2_K16.so", "libJit_c2_M16.so", "libJit_c2_S16.so",
    "libJit_c2_D16.so", "libJit_c2_C16.so", "libJit_c2_I16.so",
)

CTL = (
    ("W30", "MODE_RUN", None, "RAM only: start c2boot_helper once, now, from /tmp_wbshd/c2boot (no flash written)"),
    ("W40", "MODE_INSTALL", None, "FLASH: install start-up loader (/etc/c2boot and /etc/ld.so.preload)"),
    ("W41", "MODE_UNINSTALL", None, "FLASH: uninstall start-up loader (removes /etc/ld.so.preload first, then /etc/c2boot)"),
    ("W42", "MODE_STATUS", None, "read-only: status of start-up loader"),
    ("W50", "MODE_PLAN", "check", "RAM only: choose plan for W30: check (read-only 4K encoder check X18)"),
    ("W51", "MODE_PLAN", "og2560", "RAM only: choose plan for W30: og2560 (3840x2560 NTSC 24p)"),
    ("W52", "MODE_PLAN", "og2560pal", "RAM only: choose plan for W30: og2560pal (3840x2560 PAL 25p)"),
    ("W53", "MODE_PLAN", "og57", "RAM only: choose plan for W30: og57 (5760x3840 300 Mbps NTSC 24p)"),
    ("W54", "MODE_PLAN", "og57pal", "RAM only: choose plan for W30: og57pal (5760x3840 300 Mbps PAL 25p)"),
    ("W55", "MODE_PLAN", "og69", "RAM only: choose plan for W30: og69 (6912x2880 2.4:1 NTSC 24p)"),
    ("W56", "MODE_PLAN", "og69pal", "RAM only: choose plan for W30: og69pal (6912x2880 2.4:1 PAL 25p)"),
    ("W57", "MODE_PLAN", "squeeze", "RAM only: choose plan for W30: squeeze (full-sensor squeezed NTSC 24p)"),
    ("W58", "MODE_OFF", None, "FLASH (one empty file): switch start-up hook off (/etc/c2boot/off)"),
    ("W59", "MODE_ON", None, "FLASH: switch start-up hook on (removes /etc/c2boot/off)"),
    ("W60", "MODE_PLAN", "og57ddx", "RAM only: choose plan for W30: og57ddx (5.7K + DDX dead/hot-pixel fix)"),
    ("W61", "MODE_PLAN", "og2560ddx", "RAM only: choose plan for W30: og2560ddx (4K + DDX dead/hot-pixel fix)"),
)

APP_HELPERS = r'''/* ---- A7C II start-up loader, "outside" build: reaches im.elf's MP_LIB via /proc/<pid>/maps and /proc/<pid>/mem. */
#define APP_COMM "im.elf"
static char app_maps[48], app_mem[48];
static i64 app_pid;
static int app_pm = -1;

__attribute__((noinline)) static int app_get(u64 addr, u8 *out, u32 len)
{
    return app_pm >= 0 && sc(67, app_pm, (i64)out, (i64)len, (i64)addr, 0, 0) == (i64)len;
}

static void app_path(char *dst, const char *pid, const char *tail)
{
    static const char head[] = TEST_ROOT "/proc/";
    u64 k = 0;
    for (u64 i = 0; head[i]; i++) dst[k++] = head[i];
    for (u64 i = 0; pid[i] && i < 11; i++) dst[k++] = pid[i];
    for (u64 i = 0; tail[i]; i++) dst[k++] = tail[i];
    dst[k] = 0;
}

static int app_find(void)
{
    static u8 d[4096];
    static char one[16];
    static const char want[] = APP_COMM;
    char p[48], c[24];
    int count = 0;
    i64 fd = sys_open(TEST_ROOT "/proc", F_DIR, 0), n;
    if (fd < 0) return 0;
    while ((n = sc(NR_getdents64, fd, (i64)d, sizeof d, 0, 0, 0)) > 0)
        for (i64 q = 0; q < n; ) {
            const char *nm = (const char *)d + q + 19;
            u64 len = 0; int digits = 1;
            for (; nm[len]; len++) if (nm[len] < '0' || nm[len] > '9') digits = 0;
            if (digits && len > 0 && len < 12) {
                app_path(p, nm, "/comm");
                i64 cf = sys_open(p, F_RDONLY, 0);
                if (cf >= 0) {
                    i64 r = sys_read((int)cf, c, sizeof c - 1);
                    sys_close((int)cf);
                    if (r > 0 && c[r - 1] == '\n') r--;
                    int eq = r == (i64)(sizeof want - 1);
                    for (i64 k = 0; eq && k < r; k++) if (c[k] != want[k]) eq = 0;
                    if (eq) { if (!count) for (u64 k = 0; k <= len; k++) one[k] = nm[k]; count++; }
                }
            }
            q += *(const unsigned short *)(d + q + 16);
        }
    sys_close((int)fd);
    if (count != 1) return count > 1 ? -1 : 0;
    app_pid = 0;
    for (u64 k = 0; one[k]; k++) app_pid = app_pid * 10 + (one[k] - '0');
    app_path(app_maps, one, "/maps");
    app_path(app_mem, one, "/mem");
    return 1;
}

#if LEVEL == 18
static int app_lm_check(u64 lo, u64 hi, struct mp_tally *y)
{
    int all = 1;
    i64 pm = sys_open(app_mem, F_RDONLY, 0);
    if (pm < 0) { puts_("!! the camera application's memory file could not be opened "); putnum(pm); puts_("\n"); return 0; }
    app_pm = (int)pm;
    const struct mp_site *e = mp_lm;
    for (u64 i = 0; i < sizeof mp_lm / sizeof mp_lm[0]; i++, e++) {
        u8 got[16];
        if (e->len > 16 || e->off + e->len > hi - lo || !app_get(lo + e->off, got, e->len)) {
            puts_("  lm entry "); mp_putx(e->off); puts_(" !! could not be read from the camera application's memory\n"); y->other++; all = 0; continue;
        }
        mp_check("lm", e, 1, got, e->off, e->len, y);
    }
    sys_close((int)pm);
    app_pm = -1;
    return all;
}
#endif

'''

MP_LINE = '/* One line of /proc/self/maps: "start-end perms offset dev inode path". Taken when the path ends with /MP_LIB and the offset is 0. */'
LM_PASS1 = r'''__attribute__((noinline)) static int app_lm_pass1(u64 lo, u64 hi, u32 *n_todo)
{
    const struct mp_site *e = mp_lm;
    for (u64 i = 0; i < sizeof mp_lm / sizeof mp_lm[0]; i++, e++) {
        u8 got[16];
        mp_do_lm[i] = 0;
        if (e->len > 16 || e->off + e->len > hi - lo) return mp_refuse("lm", e, "lies outside the range that may be read");
        if (!app_get(lo + e->off, got, e->len)) return mp_refuse("lm", e, "cannot be read from the camera application's memory");
        if (!mp_pass1("lm", e, 1, &mp_do_lm[i], got, e->off, e->len, -1, n_todo)) return 0;
    }
    return 1;
}

'''
MP_RUN = "static void mp_run(volatile u8 *av, int fd, int pm, u64 lo, u64 hi)\n{"
MP_EDITS = (
    (MP_LINE, APP_HELPERS + MP_LINE, 1),
    ('static int mp_find_lib(u64 *lo, u64 *hi, char *perms)\n{\n    static u8 buf[4096];\n    static char line[512];\n'
     '    u64 n = 0; int found = 0, over = 0;\n    i64 fd = sys_open(TEST_ROOT "/proc/self/maps", F_RDONLY, 0);',
     'static int mp_find_lib(u64 *lo, u64 *hi, char *perms)\n{\n    static u8 buf[4096];\n    static char line[512];\n'
     '    u64 n = 0; int found = 0, over = 0;\n    i64 fd = sys_open(app_maps, F_RDONLY, 0);', 1),
    ('static int mp_lm_is(u64 lo, const struct mp_site *e, const u8 *bytes)\n{\n    const volatile u8 *mem = (const volatile u8 *)lo;\n'
     '    for (u32 k = 0; k < e->len; k++) if (mem[e->off + k] != bytes[k]) return 0;\n    return 1;\n}',
     'static int mp_lm_is(u64 lo, const struct mp_site *e, const u8 *bytes)\n{\n    u8 got[16];\n'
     '    if (e->len > 16 || !app_get(lo + e->off, got, e->len)) return 0;\n    return mp_eq(got, bytes, e->len);\n}', 1),
    (MP_RUN, LM_PASS1 + MP_RUN, 1),
    ('    if (!mp_pass1("lm", mp_lm, n_lm, mp_do_lm, (const volatile u8 *)lo, 0, hi - lo, -1, &n_todo)) return;',
     '    if (!app_lm_pass1(lo, hi, &n_todo)) return;', 1),
    ('    if (!mp_find_lib(&lo, &hi, perms)) puts_("!! " MP_LIB " is not in this process\'s list of mappings; nothing is written\\n");\n'
     '    else if (perms[0] != \'r\') puts_("!! the mapping of " MP_LIB " is not readable; nothing is written\\n");\n'
     '    else {\n'
     '        i64 pm = sys_open(TEST_ROOT "/proc/self/mem", F_RDWR, 0);\n'
     '        if (pm < 0) { puts_("!! /proc/self/mem open failed "); putnum(pm); puts_("; nothing is written\\n"); }\n'
     '        else {\n',
     '    if (app_find() != 1) { puts_("!! not exactly one process is named " APP_COMM " (see above); nothing is written\\n"); }\n'
     '    else if (!mp_find_lib(&lo, &hi, perms)) puts_("!! " MP_LIB " is not in the camera application\'s list of mappings; nothing is written\\n");\n'
     '    else if (perms[0] != \'r\') puts_("!! the mapping of " MP_LIB " is not readable; nothing is written\\n");\n'
     '    else {\n'
     '        i64 pm = sys_open(app_mem, F_RDWR, 0);\n'
     '        if (pm < 0) { puts_("!! the camera application\'s memory file could not be opened "); putnum(pm); puts_("; nothing is written\\n"); }\n'
     '        else {\n'
     '            app_pm = (int)pm;\n'
     '            puts_("outside build: im.elf is process "); putnum(app_pid); puts_("\\n");\n', 1),
    ('    if (!mp_find_lib(&lo, &hi, perms)) puts_("!! " MP_LIB " is not in this process\'s list of mappings\\n");\n'
     '    else {\n',
     '    if (app_find() != 1) { puts_("!! not exactly one process is named " APP_COMM " (see above)\\n"); }\n'
     '    else if (!mp_find_lib(&lo, &hi, perms)) puts_("!! " MP_LIB " is not in the camera application\'s list of mappings\\n");\n'
     '    else {\n'
     '        puts_("outside build: im.elf is process "); putnum(app_pid); puts_("\\n");\n', 1),
    ('        else { mp_check("lm", mp_lm, n_lm, (const u8 *)lo, 0, hi - lo, &lm); lm_read = 1; }     /* this process\'s own memory, inside that mapping only */',
     '        else lm_read = app_lm_check(lo, hi, &lm);', 1),
)


def sha(b):
    return hashlib.sha256(b).hexdigest()


def cc(args, out):
    r = subprocess.run(ZIG + args + ["-o", str(out)], capture_output=True, text=True, cwd=str(HERE))
    if r.returncode:
        raise SystemExit("STOP: compiler failed for %s:\n%s\n%s" % (out.name, r.stdout[-3000:], r.stderr[-6000:]))
    for stray in (out.with_suffix(".lib"), out.with_suffix(".pdb")):
        stray.unlink(missing_ok=True)
    return out.read_bytes()


def elf_dyn(b):
    e_phoff, = struct.unpack_from("<Q", b, 32)
    e_shoff, = struct.unpack_from("<Q", b, 40)
    e_phentsize, e_phnum, e_shentsize, e_shnum = struct.unpack_from("<HHHH", b, 54)
    phs = [struct.unpack_from("<IIQQQQQQ", b, e_phoff + i * e_phentsize) for i in range(e_phnum)]
    loads = [(p[3], p[2], p[5]) for p in phs if p[0] == 1]
    v2o = lambda va: next(va - v + o for v, o, n in loads if v <= va < v + n)
    dyn, needed = {}, []
    for p in phs:
        if p[0] == 2:
            for k in range(0, p[5], 16):
                tag, val = struct.unpack_from("<qQ", b, p[2] + k)
                if tag == 0:
                    break
                needed.append(val) if tag == 1 else dyn.setdefault(tag, val)
    st = v2o(dyn[5]) if 5 in dyn else None
    s = lambda o: b[st + o:b.index(b"\0", st + o)].decode()
    und, defd = [], []
    nsym = 0
    for i in range(e_shnum):
        sh = struct.unpack_from("<IIQQQQIIQQ", b, e_shoff + i * e_shentsize)
        if sh[1] == 11:
            nsym = sh[5] // 24
    if not nsym and 4 in dyn:
        nsym = struct.unpack_from("<I", b, v2o(dyn[4]) + 4)[0]
    if 6 in dyn:
        so = v2o(dyn[6])
        for i in range(1, nsym):
            name, info, other, shndx, value, size = struct.unpack_from("<IBBHQQ", b, so + i * 24)
            (und if shndx == 0 else defd).append(s(name))
    return {"needed": [s(o) for o in needed], "soname": s(dyn[14]) if 14 in dyn else None, "undefined": sorted(und), "defined": sorted(defd),
            "init_array": dyn.get(27, 0), "fini_array": dyn.get(28, 0), "pts": [p[0] for p in phs]}


def check_freestanding(name, b, soname, needs=None):
    d = elf_dyn(b)
    if needs:
        assert d["needed"] == [needs[0]] and d["undefined"] == sorted(needs[1]), "%s needs %s / %s" % (name, d["needed"], d["undefined"])
    else:
        assert not d["needed"] and not d["undefined"], "%s needs %s / %s" % (name, d["needed"], d["undefined"])
    assert d["soname"] == soname and d["init_array"] == 8 and not d["fini_array"], "%s: soname %s init %d" % (name, d["soname"], d["init_array"])
    assert len(b) <= LIMIT, "%s is %d bytes (> %d)" % (name, len(b), LIMIT)


def c_bytes(b):
    return ", ".join("0x%02x" % x for x in b)


def find_dev_lib(rel):
    for cand in (DEV / rel, DEV / rel.replace("nflasha15/", "nflasha15_unpacked/").replace("nflasha7/", "nflasha7_unpacked/")):
        if cand.is_file():
            return cand
    raise SystemExit("STOP: missing %s under %s" % (rel, DEV))


def write_plans_header():
    rows = []
    for pname, (steps, backs, is_read) in PLANS.items():
        b_list = ", ".join('"%s"' % x for x in backs) + (", 0" if backs else "0")
        s_list = ", ".join('"%s"' % x for x in steps) + ", 0"
        rows.append('    { "%s", { %s }, %d, { %s } },' % (pname, b_list, is_read, s_list))
    (HERE / "c2boot_plans.h").write_bytes((
        "/* GENERATED by build_c2boot.py. Compiled-in plan allowlist for c2boot_helper. Do not edit. */\n"
        + '#define C2BOOT_BUILD "%s"\n' % BUILD
        + "struct c2boot_plan { const char *name; const char *backs[4]; int is_read; const char *steps[12]; };\n"
        + "static const struct c2boot_plan c2boot_plans[] = {\n" + "\n".join(rows) + "\n};\n"
    ).encode("utf8"))


def main():
    regen = "--regen" in sys.argv
    sys.path.insert(0, str(KIT.parent))
    import c2_level_run

    gen = HERE / "c2boot_mp_gen.c"
    src = HELPER / "readcheck.c"
    if regen or not gen.is_file():
        text = src.read_bytes().decode("utf8").replace("\r\n", "\n")
        for old, new, count in MP_EDITS:
            if text.count(old) != count:
                raise SystemExit("STOP: readcheck.c holds %d (wanted %d):\n%s" % (text.count(old), count, old[:200]))
            text = text.replace(old, new)
        head = ("/* GENERATED by helper_c2/sdboot/build_c2boot.py from helper/readcheck.c (SHA-256 %s). Do not edit. */\n" % sha(src.read_bytes()))
        gen.write_bytes((head + text).encode("utf8"))

    pins = {}
    def pin(step, name, data, what):
        pins[step] = {"file": name, "sha256": sha(data), "size": len(data), "what": what}

    for step, hdr, lvl, desc in (
        ("X18", MP_DESIGN_2560, 18, "outside im.elf: read-only 4K encoder check (ogfile2560_hs_s_c2_v2)"),
        ("X19", MP_DESIGN_2560, 19, "outside im.elf: apply 4K encoder design (ogfile2560_hs_s_c2_v2)"),
        ("X20", MP_DESIGN_2560, 20, "outside im.elf: put back 4K encoder design (ogfile2560_hs_s_c2_v2)"),
        ("X21", MP_DESIGN_57,   18, "outside im.elf: read-only 5.7K encoder check (ogfile57r300m1_c2_v4)"),
        ("X22", MP_DESIGN_57,   19, "outside im.elf: apply 5.7K encoder design (ogfile57r300m1_c2_v4)"),
        ("X23", MP_DESIGN_57,   20, "outside im.elf: put back 5.7K encoder design (ogfile57r300m1_c2_v4)"),
        ("X24", MP_DESIGN_69,   19, "outside im.elf: apply 6.9K encoder design (ogfile69r300m1_c2_v4)"),
        ("X25", MP_DESIGN_69,   20, "outside im.elf: put back 6.9K encoder design (ogfile69r300m1_c2_v4)"),
    ):
        fl = FLAGS + ["-Wl,-soname,libJit.so", "-I", str(HELPER), '-DMP_H="%s"' % hdr, "-DAVCAM_PHYS=0x401000000UL", "-DLEVEL=%d" % lvl, gen.name]
        fn = "libJit_c2_%s.so" % step
        b = cc(fl, HERE / fn)
        check_freestanding(step, b, "libJit.so")
        pin(step, fn, b, desc)

    cp = cc(["-target", "aarch64-linux-gnu", "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror", "-fPIC", "-shared",
             "-nostdlib", "-ffreestanding", "-fno-stack-protector", "-fno-builtin", "-fno-asynchronous-unwind-tables",
             "-Wl,--no-undefined", "-Wl,-z,now", "-g0", "-s", "-Wl,-z,max-page-size=4096",
             "-Wl,-soname,libsencore.so", "c2boot_cp.c",
             str(find_dev_lib("nflasha15/lib/libosal_uipc.so")), str(find_dev_lib("nflasha7/lib/libc-2.25.so"))],
            HERE / "c2boot_cp.so")
    d = elf_dyn(cp)
    assert d["needed"] == ["libosal_uipc.so", "libc.so.6"] and d["soname"] == "libsencore.so", d
    assert set(d["defined"]) >= {"_Z9dmm_allocjPj", "_Z8dmm_freej", "sen_dma_transfer"} and not d["init_array"], d
    assert len(cp) <= LIMIT

    for short, (lvl, design) in KIT_STEPS.items():
        b = c2_level_run.library_file(lvl, design).read_bytes()
        assert sha(b) == c2_level_run.PINS[(lvl, design)], "%s mismatch" % short
        k = elf_dyn(b)
        assert k["needed"] in ([], ["libsencore.so"]) and set(k["undefined"]) <= set(d["defined"])
        (HERE / ("libJit_c2_%s.so" % short)).write_bytes(b)

    write_plans_header()
    hlp = cc(HELPER_FLAGS + ["c2boot_helper.c"], HERE / "c2boot_helper")
    hd = elf_dyn(hlp)
    assert 2 not in hd["pts"] and 3 not in hd["pts"], "c2boot_helper must be static"

    files = [n for n in PAYLOAD if n != "c2boot_hook.so"]
    rows = []
    for n in files:
        b = (HERE / n).read_bytes()
        assert len(n) < 40 and len(b) <= 256 * 1024
        rows.append('    { "%s", %d, { %s } },' % (n, len(b), c_bytes(hashlib.sha256(b).digest())))
    (HERE / "c2boot_manifest.h").write_bytes((
        "/* GENERATED by build_c2boot.py. Files of build %s verified by hook and ctl. Do not edit. */\n" % BUILD
        + '#define C2BOOT_BUILD "%s"\n' % BUILD
        + "struct c2boot_file { char name[40]; unsigned int size; unsigned char sha256[32]; };\n"
        + "static const struct c2boot_file c2boot_files[] = {\n" + "\n".join(rows) + "\n};\n"
        + "__attribute__((unused)) static const char c2boot_plans[][24] = { %s };\n" % ", ".join('"%s"' % p for p in PLANS)
    ).encode("utf8"))
    hook = cc(FLAGS + ["-Wl,-soname,c2boot_hook.so", "c2boot_hook.c"], HERE / "c2boot_hook.so")
    check_freestanding("c2boot_hook.so", hook, "c2boot_hook.so")
    (HERE / "c2boot_hookfile.h").write_bytes((
        "/* GENERATED by build_c2boot.py. Start-up hook of build %s. Do not edit. */\n" % BUILD
        + 'static const struct c2boot_file c2boot_hook = { "c2boot_hook.so", %d, { %s } };\n' % (len(hook), c_bytes(hashlib.sha256(hook).digest()))
    ).encode("utf8"))

    put_dir = HERE / "put"
    put_dir.mkdir(exist_ok=True)
    for old in list(put_dir.glob("*.h")) + [p for p in HERE.glob("libJit_c2_W*.so")]:
        old.unlink()
    step = 0
    order = []
    for n in PAYLOAD:
        b = (HERE / n).read_bytes()
        parts = [(o, b[o:o + CHUNK]) for o in range(0, len(b), CHUNK)]
        for k, (off, chunk) in enumerate(parts):
            step += 1
            wn = step if step < 30 else 80 + (step - 30)
            name = "W%d" % wn
            h = put_dir / ("put_%s.h" % name)
            h.write_bytes(("/* GENERATED by build_c2boot.py: %s bytes %d..%d of %d. */\n" % (n, off, off + len(chunk), len(b))
                         + '#define PUT_NAME "%s"\n#define PUT_TOTAL %dUL\n#define PUT_OFFSET %dUL\n' % (n, len(b), off)
                         + "static const u8 put_bytes[%d] = { %s };\n" % (len(chunk), c_bytes(chunk))).encode("utf8"))
            lib = cc(FLAGS + ["-Wl,-soname,libJit.so", "-DLEVEL=%d" % (100 + wn), '-DPUT_H="put/%s"' % h.name, "c2boot_put.c"],
                     HERE / ("libJit_c2_%s.so" % name))
            check_freestanding(name, lib, "libJit.so")
            piece = "" if len(parts) == 1 else ", piece %d of %d" % (k + 1, len(parts))
            pin(name, "libJit_c2_%s.so" % name, lib, "RAM only: bring %s (%d bytes%s) to /tmp_wbshd/c2boot" % (n, len(b), piece))
            order.append(name)
    assert step < 30, "unexpected >29 chunks: %d" % step

    for name, mode, plan, what in CTL:
        extra = ['-DPLAN_NAME="%s"' % plan] if plan else []
        lib = cc(FLAGS + ["-Wl,-soname,libJit.so", "-DLEVEL=%d" % (100 + int(name[1:])), "-DMODE=%s" % mode] + extra + ["c2boot_ctl.c"],
                 HERE / ("libJit_c2_%s.so" % name))
        check_freestanding(name, lib, "libJit.so")
        pin(name, "libJit_c2_%s.so" % name, lib, what)

    out = {
        "build": BUILD,
        "readcheck_c_sha256": gen.read_text(encoding="utf8").split("SHA-256 ")[1].split(")")[0],
        "stage_order": order,
        "plans": {k: {"steps": list(v[0]), "backs": list(v[1]), "is_read": bool(v[2])} for k, v in PLANS.items()},
        "files": {n: {"sha256": sha((HERE / n).read_bytes()), "size": (HERE / n).stat().st_size} for n in PAYLOAD},
        "steps": pins,
    }
    (HERE / "c2boot_pins.json").write_bytes((json.dumps(out, indent=1) + "\n").encode("utf8"))
    print("Built c2boot_v1: %d payload files, %d stage chunks, %d total steps" % (len(PAYLOAD), len(order), len(pins)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
