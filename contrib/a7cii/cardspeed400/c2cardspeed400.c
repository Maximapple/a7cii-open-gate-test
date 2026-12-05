/* SPDX-License-Identifier: GPL-3.0-only. Copyright (C) 2026 Arcane Lantern <https://github.com/ArcaneLantern>; Copyright (C) 2026 Maximapple (contributor; see NOTICE) */
/*
 * c2cardspeed400: tiered V30/V60 safe card-speed cap (<= 400 Mbps) for ILCE-7CM2 (A7C II) 2.01,
 * design cardspeed400_c2_v1. Disjoint from cardspeed_c2_v1.
 *
 * OFFLINE-EMULATED ONLY -- NOT YET RUN ON PHYSICAL A7C II 2.01 HARDWARE.
 *
 * Loaded via /tmp/jiritsu/libJit.so inside the camera's main application process (where libmpr.so is mapped).
 *   level 18  READ-ONLY. Checks libmpr.so's ELF header, 636-byte code guard, 2x120-byte table guards,
 *             2 code sites and 8 data sites. Verdict READY, APPLIED or NOT READY.
 *   level 19  Same checks, then applies code sites first and data sites second, each read back.
 *   level 20  Same checks, puts back in reverse order (data sites first, code sites second).
 * Every read/write outside this library's buffers goes through pread64/pwrite64 on /proc/self/mem.
 * On any failure everything this run wrote is put back. A cold boot (battery out for 10 seconds) also restores stock.
 *
 * Build: build.sh (AArch64, freestanding, no libc). -DLEVEL=18|19|20.
 */
typedef unsigned char u8;
typedef unsigned int u32;
typedef unsigned long u64;
typedef long i64;
#include "expected_cardspeed400_c2_v1.h"

#ifndef LEVEL
#define LEVEL 18
#endif
#if LEVEL != 18 && LEVEL != 19 && LEVEL != 20
#error "LEVEL must be 18, 19 or 20"
#endif
#define RESULT_PATH "/tmp_wbshd/readcheck_result.txt"
#define TOTAL_CAP (64 * 1024)
#define MAPS_CAP (384 * 1024)
#define N_CODE (sizeof cs_sites / sizeof cs_sites[0])
#define N_DATA (sizeof cs_dsites / sizeof cs_dsites[0])
#define N_DGUARD (sizeof cs_dguards / sizeof cs_dguards[0])
#define N_TOTAL (N_CODE + N_DATA)
#define STR_(x) #x
#define STR(x) STR_(x)

#define NR_openat 56
#define NR_close 57
#define NR_read 63
#define NR_write 64
#define NR_pread64 67
#define NR_pwrite64 68
#define NR_geteuid 175
static i64 sc(i64 n, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f)
{
    register i64 x8 __asm__("x8") = n;
    register i64 x0 __asm__("x0") = a;
    register i64 x1 __asm__("x1") = b;
    register i64 x2 __asm__("x2") = c;
    register i64 x3 __asm__("x3") = d;
    register i64 x4 __asm__("x4") = e;
    register i64 x5 __asm__("x5") = f;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory", "cc");
    return x0;
}
#define AT_FDCWD (-100)
#define F_RDONLY 0
#define F_RDWR 2
#define F_NEW (1 | 0x40 | 0x80)
static i64 sys_open(const char *p, int flags, int mode) { return sc(NR_openat, AT_FDCWD, (i64)p, flags, mode, 0, 0); }
static i64 sys_read(int fd, void *b, u64 n) { return sc(NR_read, fd, (i64)b, (i64)n, 0, 0, 0); }
static i64 sys_write(int fd, const void *b, u64 n) { return sc(NR_write, fd, (i64)b, (i64)n, 0, 0, 0); }
static i64 sys_close(int fd) { return sc(NR_close, fd, 0, 0, 0, 0, 0); }
static i64 sys_geteuid(void) { return sc(NR_geteuid, 0, 0, 0, 0, 0, 0); }

static int out_fd = -1;
static u64 out_total;
static u64 slen(const char *s) { u64 n = 0; while (s[n]) n++; return n; }
static void put(const void *b, u64 n)
{
    if (out_fd < 0 || out_total >= TOTAL_CAP) return;
    if (n > TOTAL_CAP - out_total) n = TOTAL_CAP - out_total;
    const u8 *p = b;
    while (n) {
        i64 w = sys_write(out_fd, p, n);
        if (w <= 0) { out_fd = -1; return; }
        p += w; n -= (u64)w; out_total += (u64)w;
    }
}
static void puts_(const char *s) { put(s, slen(s)); }
static void putnum(i64 v)
{
    char t[24]; int i = 23; int neg = v < 0; u64 u = neg ? (u64)(-v) : (u64)v;
    t[i] = 0;
    do { t[--i] = (char)('0' + u % 10); u /= 10; } while (u);
    if (neg) t[--i] = '-';
    puts_(t + i);
}
static void puthex(const u8 *b, u64 n)
{
    static const char d[] = "0123456789abcdef";
    char line[128]; u64 k = 0;
    for (u64 i = 0; i < n; i++) {
        line[k++] = d[b[i] >> 4]; line[k++] = d[b[i] & 15];
        if (k == sizeof line) { put(line, k); k = 0; }
    }
    if (k) put(line, k);
}
static void putaddr(u64 v)
{
    u8 a[8]; int k = 0;
    for (int i = 0; i < 8; i++) a[i] = (u8)(v >> (8 * (7 - i)));
    while (k < 7 && !a[k]) k++;
    puts_("0x"); puthex(a + k, (u64)(8 - k));
}
static int same(const u8 *a, const u8 *b, u64 n) { for (u64 i = 0; i < n; i++) if (a[i] != b[i]) return 0; return 1; }

static int pm = -1;
__attribute__((noinline)) static int mem_get(u64 addr, u8 *out, u64 n)
{
    return pm >= 0 && sc(NR_pread64, pm, (i64)out, (i64)n, (i64)addr, 0, 0) == (i64)n;
}
#if LEVEL != 18
__attribute__((noinline)) static int mem_put(u64 addr, const u8 *bytes, u64 n)
{
    return pm >= 0 && sc(NR_pwrite64, pm, (i64)bytes, (i64)n, (i64)addr, 0, 0) == (i64)n;
}
#endif

static char maps[MAPS_CAP];
static u64 maps_len;
static u64 mpr_lo, mpr_hi;
static u64 read_maps(void)
{
    i64 fd = sys_open("/proc/self/maps", F_RDONLY, 0);
    u64 got = 0;
    if (fd < 0) return 0;
    for (;;) {
        i64 r = sys_read((int)fd, maps + got, sizeof maps - 1 - got);
        if (r <= 0) break;
        got += (u64)r;
        if (got >= sizeof maps - 1) break;
    }
    sys_close((int)fd);
    maps[got] = 0;
    return got;
}
static u64 hexval(const char **p)
{
    u64 v = 0;
    for (;; (*p)++) {
        char c = **p; int d;
        if (c >= '0' && c <= '9') d = c - '0'; else if (c >= 'a' && c <= 'f') d = c - 'a' + 10; else break;
        v = v << 4 | (u64)d;
    }
    return v;
}
static int ends_with(const char *s, u64 n, const char *suffix)
{
    u64 m = slen(suffix);
    return n >= m && same((const u8 *)s + n - m, (const u8 *)suffix, m);
}
static u64 maps_scan(const char *name, int mode, u64 addr, u64 len, u64 foff)
{
    const char *p = maps, *end = maps + maps_len;
    while (p < end) {
        const char *line = p, *q = p;
        while (p < end && *p != '\n') p++;
        u64 n = (u64)(p - line);
        if (p < end) p++;
        if (!ends_with(line, n, name)) continue;
        u64 lo = hexval(&q); if (*q != '-') continue; q++;
        u64 hi = hexval(&q); if (*q != ' ' || hi <= lo) continue; q++;
        char r = q[0], x = q[2];
        q += 4; if (*q != ' ') continue; q++;
        u64 fo = hexval(&q);
        if (mode == 0) { if (fo == 0) { mpr_lo = lo; mpr_hi = hi; return lo; } continue; }
        if (r != 'r') continue;
        if (mode == 1 && x != 'x') continue;
        if (addr >= lo && addr < hi && len <= hi - addr && fo + (addr - lo) == foff) return 1;
    }
    return 0;
}

static u64 mpr_base;
static u8 guard_now[CS_GUARD_LEN];
static u8 dguard_now[N_DGUARD][128];
static int n_stock, n_target, n_other;

static int in_code_site(u64 va)
{
    for (u64 s = 0; s < N_CODE; s++) if (va >= cs_sites[s].va && va < cs_sites[s].va + 4) return 1;
    return 0;
}
static int in_data_site(u64 va)
{
    for (u64 s = 0; s < N_DATA; s++) if (va == cs_dsites[s].va) return 1;
    return 0;
}
static int guards_ok(void)
{
    u8 elf[64];
    if (!mpr_base) { puts_("!! libmpr.so is not mapped in this process\n"); return 0; }
    if (!maps_scan("/libmpr.so", 1, mpr_base + CS_GUARD_VA, CS_GUARD_LEN, CS_GUARD_VA)) {
        puts_("!! the check is not in an executable mapping of libmpr.so at its file offset\n"); return 0;
    }
    if (!mem_get(mpr_base, elf, 64) || !same(elf, cs_elf, 64)) { puts_("!! libmpr.so's ELF header is not the 2.01 file's\n"); return 0; }
    if (!mem_get(mpr_base + CS_GUARD_VA, guard_now, CS_GUARD_LEN)) { puts_("!! the check cannot be read\n"); return 0; }
    for (u32 k = 0; k < CS_GUARD_LEN; k++) {
        if (in_code_site(CS_GUARD_VA + k)) continue;
        if (guard_now[k] != cs_guard[k]) {
            puts_("!! libmpr.so differs from the 2.01 file at "); putaddr(CS_GUARD_VA + k);
            puts_(": the check is not stock/compatible\n");
            return 0;
        }
    }
    for (u64 g = 0; g < N_DGUARD; g++) {
        const struct cs_dguard *dg = &cs_dguards[g];
        if (dg->len > sizeof dguard_now[0]) { puts_("!! internal data guard size overflow\n"); return 0; }
        if (!maps_scan("/libmpr.so", 2, mpr_base + dg->va, dg->len, dg->foff)) {
            puts_("!! data table "); putaddr(dg->va); puts_(" is not in a readable mapping of libmpr.so at its file offset\n");
            return 0;
        }
        if (!mem_get(mpr_base + dg->va, dguard_now[g], dg->len)) {
            puts_("!! data table "); putaddr(dg->va); puts_(" cannot be read\n"); return 0;
        }
        for (u32 k = 0; k < dg->len; k++) {
            if (in_data_site(dg->va + k)) continue;
            if (dguard_now[g][k] != dg->stock[k]) {
                puts_("!! libmpr.so data table differs from 2.01 at "); putaddr(dg->va + k); puts_("\n");
                return 0;
            }
        }
    }
    return 1;
}

static int judge_code(u64 s)
{
    const u8 *got = guard_now + (cs_sites[s].va - CS_GUARD_VA);
    return same(got, cs_sites[s].stock, 4) ? 0 : same(got, cs_sites[s].changed, 4) ? 1 : 2;
}
static int judge_data(u64 s)
{
    u64 va = cs_dsites[s].va;
    for (u64 g = 0; g < N_DGUARD; g++) {
        const struct cs_dguard *dg = &cs_dguards[g];
        if (va >= dg->va && va < dg->va + dg->len) {
            u8 b = dguard_now[g][va - dg->va];
            return b == cs_dsites[s].stock ? 0 : b == cs_dsites[s].changed ? 1 : 2;
        }
    }
    return 2;
}
static void report_code(u64 s, int j)
{
    puts_("  lm "); putnum((i64)s); puts_(" site "); putaddr(cs_sites[s].va);
    puts_(j == 0 ? " 4 STOCK " : j == 1 ? " 4 TARGET " : " 4 OTHER ");
    puthex(guard_now + (cs_sites[s].va - CS_GUARD_VA), 4); puts_("\n");
    if (j == 0) n_stock++; else if (j == 1) n_target++; else n_other++;
}
static void report_data(u64 s, int j)
{
    u8 b = 0;
    u64 va = cs_dsites[s].va;
    for (u64 g = 0; g < N_DGUARD; g++) {
        const struct cs_dguard *dg = &cs_dguards[g];
        if (va >= dg->va && va < dg->va + dg->len) b = dguard_now[g][va - dg->va];
    }
    puts_("  lm "); putnum((i64)(N_CODE + s)); puts_(" site "); putaddr(va);
    puts_(j == 0 ? " 1 STOCK " : j == 1 ? " 1 TARGET " : " 1 OTHER ");
    puthex(&b, 1); puts_("\n");
    if (j == 0) n_stock++; else if (j == 1) n_target++; else n_other++;
}

#if LEVEL == 18
static void level18(void)
{
    puts_("== level 18: the encoder-side sites of " CS_DESIGN ", read-only\n");
    puts_("libmpr.so load base "); putaddr(mpr_base); puts_("\n");
    if (mpr_lo < mpr_hi) {
        puts_("libmpr.so mapped at "); putaddr(mpr_lo); puts_("-"); putaddr(mpr_hi); puts_(" r-xp, 2 entries\n");
    }
    int ok = guards_ok();
    if (ok) {
        puts_("libmpr.so: ELF header, code guard and data table guards match 2.01\n");
        for (u64 s = 0; s < N_CODE; s++) report_code(s, judge_code(s));
        for (u64 s = 0; s < N_DATA; s++) report_data(s, judge_data(s));
    }
    puts_("== summary\nsites stock "); putnum(n_stock); puts_(", target "); putnum(n_target); puts_(", other "); putnum(n_other); puts_("\n");
    if (ok && !n_other && !n_target) puts_("== level 18 verdict: READY: all guards match 2.01 and all sites hold stock bytes\n");
    else if (ok && !n_other && !n_stock) puts_("== level 18 verdict: APPLIED: all guards match 2.01 and all sites hold target bytes (<= 400M cap)\n");
    else puts_("== level 18 verdict: NOT READY: see the lines above\n");
}
#endif

#if LEVEL == 19 || LEVEL == 20
#define FROM (LEVEL == 19 ? 0 : 1)
#define TO (LEVEL == 19 ? 1 : 0)
#define VERB (LEVEL == 19 ? "apply" : "put back")
static u8 todo[N_TOTAL];

static int write_entry(u64 idx, int which)
{
    if (idx < N_CODE) {
        const u8 *w = which ? cs_sites[idx].changed : cs_sites[idx].stock;
        u8 got[4];
        u64 at = mpr_base + cs_sites[idx].va;
        return mem_put(at, w, 4) && mem_get(at, got, 4) && same(got, w, 4);
    } else {
        u64 d = idx - N_CODE;
        u8 w = which ? cs_dsites[d].changed : cs_dsites[d].stock;
        u8 got = 0;
        u64 at = mpr_base + cs_dsites[d].va;
        return mem_put(at, &w, 1) && mem_get(at, &got, 1) && got == w;
    }
}
static u64 entry_va(u64 idx)
{
    return idx < N_CODE ? cs_sites[idx].va : cs_dsites[idx - N_CODE].va;
}
static void level19(void)
{
    u32 n_todo = 0;
    int failed = 0, undo_bad = 0;
    puts_("== level " STR(LEVEL) ": "); puts_(VERB); puts_(" the main-processor sites of " CS_DESIGN "\n");
    puts_("libmpr.so load base "); putaddr(mpr_base); puts_("\n");
    if (mpr_lo < mpr_hi) {
        puts_("av-cam.bin at physical 0x0, 0 entries; libmpr.so mapped at "); putaddr(mpr_lo); puts_("-"); putaddr(mpr_hi); puts_(" r-xp, 2 entries\n");
    }
    if (!guards_ok()) { puts_("!! guard mismatch; nothing is written\n"); return; }
    for (u64 s = 0; s < N_CODE; s++) {
        int j = judge_code(s);
        todo[s] = 0;
        report_code(s, j);
        if (j == 2) { puts_("!! lm site "); putaddr(cs_sites[s].va); puts_(" holds neither instruction; nothing is written\n"); return; }
        if (j == FROM) { todo[s] = 1; n_todo++; puts_("lm site "); putaddr(cs_sites[s].va); puts_(": as expected\n"); }
        else { puts_("lm site "); putaddr(cs_sites[s].va); puts_(": already holds the target bytes\n"); }
    }
    for (u64 s = 0; s < N_DATA; s++) {
        u64 idx = N_CODE + s;
        int j = judge_data(s);
        todo[idx] = 0;
        report_data(s, j);
        if (j == 2) { puts_("!! lm site "); putaddr(cs_dsites[s].va); puts_(" holds neither byte; nothing is written\n"); return; }
        if (j == FROM) { todo[idx] = 1; n_todo++; puts_("lm site "); putaddr(cs_dsites[s].va); puts_(": as expected\n"); }
        else { puts_("lm site "); putaddr(cs_dsites[s].va); puts_(": already holds the target bytes\n"); }
    }
    puts_("checks passed: every guard is as in the file, and every site holds one of the two values\n");
    if (!n_todo) { puts_("NOTHING TO DO: every site already holds the target bytes ("); puts_(VERB); puts_(")\n"); return; }
    for (u64 k = 0; k < N_TOTAL && !failed; k++) {
        u64 idx = LEVEL == 19 ? k : N_TOTAL - 1 - k;
        if (todo[idx] != 1) continue;
        todo[idx] = 2;
        if (write_entry(idx, TO)) { puts_("lm site "); putaddr(entry_va(idx)); puts_(": written and read back\n"); }
        else { puts_("!! lm site "); putaddr(entry_va(idx)); puts_(": the write through /proc/self/mem failed or is not seen\n"); failed = 1; }
    }
    if (!failed) { puts_("DONE: every site holds the target bytes ("); puts_(VERB); puts_(")\n"); return; }
    for (u64 k = 0; k < N_TOTAL; k++) {
        u64 idx = LEVEL == 19 ? N_TOTAL - 1 - k : k;
        if (todo[idx] != 2) continue;
        if (write_entry(idx, FROM)) { puts_("undo lm site "); putaddr(entry_va(idx)); puts_(": put back\n"); }
        else { puts_("!! undo lm site "); putaddr(entry_va(idx)); puts_(": NOT put back\n"); undo_bad = 1; }
    }
    puts_(undo_bad ? "UNDO INCOMPLETE: the camera's memory may be partly changed; cold boot the camera before anything else\n"
                   : "NOT DONE: a step failed; every site this run touched was put back\n");
}
#endif

static void run(void)
{
    i64 fd = sys_open(RESULT_PATH, F_NEW, 0600);
    if (fd < 0) return;
    out_fd = (int)fd;
    puts_("readcheck 1 level "); putnum(LEVEL); puts_("\neuid "); putnum(sys_geteuid()); puts_("\n");
    puts_("c2cardspeed400 " CS_DESIGN " for A7C II 2.01, level " STR(LEVEL));
    puts_(LEVEL == 18 ? ": read-only check\n" : LEVEL == 19 ? ": apply\n" : ": put back\n");
    maps_len = read_maps();
    if (!maps_len) puts_("!! /proc/self/maps cannot be read\n");
    mpr_base = maps_scan("/libmpr.so", 0, 0, 0, 0);
    i64 m = sys_open("/proc/self/mem", LEVEL == 18 ? F_RDONLY : F_RDWR, 0);
    if (m < 0) { puts_("!! /proc/self/mem open failed "); putnum(m); puts_("; nothing is written\n"); }
    else {
        pm = (int)m;
#if LEVEL == 18
        level18();
#else
        level19();
#endif
        sys_close(pm);
        pm = -1;
    }
    puts_("== done, bytes written before this line: "); putnum((i64)out_total); puts_("\n");
    sys_close((int)fd);
    out_fd = -1;
}

__attribute__((constructor)) static void c2cardspeed400_ctor(void) { run(); }
