// SPDX-License-Identifier: GPL-3.0-only. Copyright (C) 2026 Maximapple (contributor; see NOTICE)
/*
 * A7C II 2.01 Cine EI / Cine EI Quick / Base ISO (800/3200) / Exposure Index, volatile RAM only.
 * OFFLINE-EMULATED ONLY — NOT YET RUN ON PHYSICAL HARDWARE.
 *
 *   LEVEL 36: check (read-only). Reads everything, writes nothing (/proc/self/mem opened O_RDONLY).
 *   LEVEL 37: apply. Order: code area (16 bytes/unit), predicate pointers, menu bytes, inhibit counters,
 *             cell bytes, undo record, then the 4 hook instruction words LAST.
 *   LEVEL 38: put back. Order: clamp Log Shooting & persistent unit <= 1, the 4 hook instruction words FIRST,
 *             cell bytes, counters, menu bytes, predicates, code area, undo record cleared LAST.
 *
 * Every write is journaled (address, previous bytes) BEFORE writing, read back after writing, and rolled back
 * backwards on any failure ("NOT DONE: ... put back" or "!! UNDO INCOMPLETE").
 * Writes once to /tmp_wbshd/readcheck_result.txt (O_CREAT | O_EXCL).
 */
typedef unsigned char u8;
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned long long u64;
typedef long long i64;

#include "expected_ci_cineei2_c2_v1.h"

#ifndef LEVEL
#define LEVEL 36
#endif
#ifndef TEST_ROOT
#define TEST_ROOT ""
#endif
#define RESULT_PATH TEST_ROOT "/tmp_wbshd/readcheck_result.txt"
#define MAPS_PATH TEST_ROOT "/proc/self/maps"
#define MEM_PATH TEST_ROOT "/proc/self/mem"

#define NR_openat 56
#define NR_close 57
#define NR_read 63
#define NR_write 64
#define NR_pread64 67
#define NR_pwrite64 68
#define NR_geteuid 175
#define AT_FDCWD (-100)
#define O_RDONLY_ 0
#define O_RDWR_ 2
#define O_NEW_ (1 | 0x40 | 0x80)

#if LEVEL == 36
#define VERB "check (read-only)"
#elif LEVEL == 37
#define VERB "apply"
#elif LEVEL == 38
#define VERB "put back"
#else
#error "LEVEL must be 36, 37, or 38"
#endif

#define UNDO_MAGIC 0x32454943u /* "CIE2" */
#define UNDO_VERSION 1u
#define MASK_CTR_BYTES ((CI_NCTR + 7u) / 8u)
#define MASK_FLAG_BYTES ((CI_NFLAG + 7u) / 8u)
#define UNDO_MASK_AT 32u
#define UNDO_FLAG_AT (UNDO_MASK_AT + ((MASK_CTR_BYTES + 15u) / 16u) * 16u)
#define UNDO_BYTES (UNDO_FLAG_AT + ((MASK_FLAG_BYTES + 15u) / 16u) * 16u)

_Static_assert(UNDO_BYTES <= CI_UNDO_SIZE, "undo record does not fit its area");
_Static_assert(CI_CAVE_SIZE % 16u == 0u, "code area is written in 16-byte units");
_Static_assert(CI_JMAX >= CI_CAVE_SIZE / 16u + CI_NPRED + CI_NUI + CI_NCTR + CI_NFLAG + UNDO_BYTES / 16u + CI_NHOOK + 2u, "journal too small");

__attribute__((noinline)) static i64 sc(i64 nr, i64 a0, i64 a1, i64 a2, i64 a3, i64 a4, i64 a5)
{
    register i64 x8 __asm__("x8") = nr;
    register i64 x0 __asm__("x0") = a0;
    register i64 x1 __asm__("x1") = a1;
    register i64 x2 __asm__("x2") = a2;
    register i64 x3 __asm__("x3") = a3;
    register i64 x4 __asm__("x4") = a4;
    register i64 x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0" : "+r"(x0) : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory", "cc");
    return x0;
}

static char ob[2048];
static u32 on;
static i64 ofd = -1;
static u64 out_total;
static u32 nproblems;

static void ofl(void)
{
    u32 d = 0;
    while (ofd >= 0 && d < on) {
        i64 w = sc(NR_write, ofd, (i64)(ob + d), (i64)(on - d), 0, 0, 0);
        if (w <= 0) break;
        d += (u32)w;
    }
    out_total += d;
    on = 0;
}
static void pc(char c)
{
    if (on >= sizeof ob) ofl();
    ob[on++] = c;
}
static void ps(const char *s)
{
    while (*s) pc(*s++);
}
static void pd(u64 v)
{
    char t[24];
    int n = 0;
    if (!v) { pc('0'); return; }
    while (v && n < 24) { t[n++] = (char)('0' + v % 10u); v /= 10u; }
    while (n) pc(t[--n]);
}
static void px(u64 v)
{
    static const char h[] = "0123456789abcdef";
    int s = 60, started = 0;
    ps("0x");
    for (; s >= 0; s -= 4) {
        u32 nib = (u32)((v >> s) & 15u);
        if (nib || started || s == 0) { pc(h[nib]); started = 1; }
    }
}
static void prob(const char *what, u64 shown, const char *why)
{
    ps("!! "); ps(what); px(shown); ps(": "); ps(why); pc('\n');
    nproblems++;
}

static i64 memfd = -1;
static u64 lo, hi;

static int rd(u64 at, void *dst, u32 n)
{
    u8 *p = (u8 *)dst;
    u32 d = 0;
    while (d < n) {
        i64 r = sc(NR_pread64, memfd, (i64)(p + d), (i64)(n - d), (i64)(at + d), 0, 0);
        if (r <= 0) return 0;
        d += (u32)r;
    }
    return 1;
}
#if LEVEL != 36
static int wr(u64 at, const void *src, u32 n)
{
    const u8 *p = (const u8 *)src;
    u32 d = 0;
    while (d < n) {
        i64 w = sc(NR_pwrite64, memfd, (i64)(p + d), (i64)(n - d), (i64)(at + d), 0, 0);
        if (w <= 0) return 0;
        d += (u32)w;
    }
    return 1;
}
#endif
static int eq(const u8 *a, const u8 *b, u32 n)
{
    for (u32 i = 0; i < n; i++)
        if (a[i] != b[i]) return 0;
    return 1;
}
static int is_zero(const u8 *a, u32 n)
{
    for (u32 i = 0; i < n; i++)
        if (a[i]) return 0;
    return 1;
}
__attribute__((unused)) static void cp(u8 *d, const u8 *s, u32 n)
{
    for (u32 i = 0; i < n; i++) d[i] = s[i];
}
static u32 ld32(const u8 *p) { return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24); }
__attribute__((unused)) static void st32(u8 *p, u32 v)
{
    p[0] = (u8)v; p[1] = (u8)(v >> 8); p[2] = (u8)(v >> 16); p[3] = (u8)(v >> 24);
}

#if LEVEL != 36
static void sync_code(u64 at, u32 n)
{
    u64 a = at & ~63ULL, e = at + n;
    for (u64 x = a; x < e; x += 64) __asm__ volatile("dc cvau, %0" ::"r"(x) : "memory");
    __asm__ volatile("dsb ish" ::: "memory");
    for (u64 x = a; x < e; x += 64) __asm__ volatile("ic ivau, %0" ::"r"(x) : "memory");
    __asm__ volatile("dsb ish\n\tisb" ::: "memory");
}

struct jent {
    u64 at;
    u8 n;
    u8 old[16];
};
static struct jent jr[CI_JMAX];
static u32 nj;

static int put(const char *what, u32 va, const void *bytes, u32 n)
{
    u8 old[16], back[16];
    u64 at = lo + va;
    if (n == 0 || n > 16u) { prob(what, va, "internal: bad length"); return 0; }
    if (!rd(at, old, n)) { prob(what, va, "cannot read the bytes that are there"); return 0; }
    if (eq(old, (const u8 *)bytes, n)) return 1;
    if (nj >= CI_JMAX) { prob(what, va, "internal: journal full"); return 0; }
    jr[nj].at = at;
    jr[nj].n = (u8)n;
    cp(jr[nj].old, old, n);
    nj++;
    if (!wr(at, bytes, n)) { prob(what, va, "the write through /proc/self/mem failed"); return 0; }
    if (va < CI_RX_END) sync_code(at, n);
    if (!rd(at, back, n) || !eq(back, (const u8 *)bytes, n)) { prob(what, va, "the write did not show in the read-back"); return 0; }
    ps(va < CI_RX_END ? "seg0 site " : "data site "); px(va); ps(": written and read back\n");
    return 1;
}

static int rollback(void)
{
    int bad = 0;
    u32 total = nj;
    while (nj > 0) {
        struct jent *e = &jr[--nj];
        u8 back[16];
        int ok = wr(e->at, e->old, e->n) && rd(e->at, back, e->n) && eq(back, e->old, e->n);
        if (e->at - lo < CI_RX_END) sync_code(e->at, e->n);
        if (ok) {
            ps("undo "); px(e->at - lo); ps(": put back\n");
        } else {
            ps("!! undo "); px(e->at - lo); ps(": NOT put back\n");
            bad++;
        }
    }
    ps("undo: "); pd(total); ps(" journaled writes played backwards, "); pd((u64)bad); ps(" not read back\n");
    return !bad;
}

static int step_counter(u32 va, u32 id, int dir, u32 *prev, int *did)
{
    u8 b[4];
    u32 cur;
    *did = 0;
    if (!rd(lo + va, b, 4)) { prob("counter ", id, "cannot read"); return 0; }
    cur = ld32(b);
    *prev = cur;
    if (dir < 0 && cur == 0) return 1;
    if (cur > CI_CTR_MAX_OLD) { prob("counter ", id, "outside 0..CI_CTR_MAX_OLD"); return 0; }
    cur = dir < 0 ? cur - 1u : cur + 1u;
    st32(b, cur);
    if (!put("counter ", va, b, 4)) return 0;
    *did = 1;
    return 1;
}

static int step_flag(u32 va, u8 to, u8 *prev, int *did)
{
    u8 cur;
    *did = 0;
    if (!rd(lo + va, &cur, 1)) { prob("cell byte ", va, "cannot read"); return 0; }
    *prev = cur;
    if (cur == to) return 1;
    if (cur != (u8)(1u - to)) { prob("cell byte ", va, "is neither 0 nor 1"); return 0; }
    if (!put("cell byte ", va, &to, 1)) return 0;
    *did = 1;
    return 1;
}
#endif

static int find_base(void)
{
    i64 fd = sc(NR_openat, AT_FDCWD, (i64)MAPS_PATH, O_RDONLY_, 0, 0, 0);
    char chunk[1024], line[320];
    u32 ll = 0, found = 0;
    i64 got;
    if (fd < 0) return 0;
    while ((got = sc(NR_read, fd, (i64)chunk, sizeof chunk, 0, 0, 0)) > 0) {
        for (i64 k = 0; k < got; k++) {
            char c = chunk[k];
            if (c != '\n') {
                if (ll < sizeof line - 1) line[ll++] = c;
                continue;
            }
            line[ll] = 0;
            if (ll > 9 && line[ll - 9] == '/' && line[ll - 8] == 'a' && line[ll - 7] == 'p' && line[ll - 6] == 'p' && line[ll - 5] == 'F' && line[ll - 4] == 'w' && line[ll - 3] == '.' && line[ll - 2] == 's' && line[ll - 1] == 'o') {
                u32 p = 0;
                u64 start = 0, end = 0;
                int ok = 1;
                while (p < ll && line[p] != '-') {
                    char h = line[p];
                    u32 v = (h >= '0' && h <= '9') ? (u32)(h - '0') : (h >= 'a' && h <= 'f') ? (u32)(h - 'a' + 10) : 99u;
                    if (v == 99u) { ok = 0; break; }
                    start = (start << 4) | v;
                    p++;
                }
                if (ok && p < ll && line[p] == '-') p++; else ok = 0;
                while (ok && p < ll && line[p] != ' ') {
                    char h = line[p];
                    u32 v = (h >= '0' && h <= '9') ? (u32)(h - '0') : (h >= 'a' && h <= 'f') ? (u32)(h - 'a' + 10) : 99u;
                    if (v == 99u) { ok = 0; break; }
                    end = (end << 4) | v;
                    p++;
                }
                while (ok && p < ll && line[p] != ' ') p++;
                if (ok && p + 5 < ll && line[p + 1] == 'r' && line[p + 2] == '-' && line[p + 3] == 'x' && line[p + 4] == 'p') {
                    u64 off = 0;
                    u32 q = p + 6;
                    while (q < ll && line[q] != ' ') {
                        char h = line[q];
                        u32 v = (h >= '0' && h <= '9') ? (u32)(h - '0') : (h >= 'a' && h <= 'f') ? (u32)(h - 'a' + 10) : 99u;
                        if (v == 99u) { off = 1; break; }
                        off = (off << 4) | v;
                        q++;
                    }
                    if (off == 0) { lo = start; hi = end; found++; }
                }
            }
            ll = 0;
        }
    }
    sc(NR_close, fd, 0, 0, 0, 0, 0);
    return found == 1;
}

enum { G_STOCK, G_TARGET, G_MIXED, G_OTHER };
static const char *const gname[] = { "STOCK", "TARGET", "MIXED", "OTHER" };

static int g_cave, g_hooks, g_ui, g_preds;
static u32 n_cave_t, n_hooks_t, n_ui_t, n_preds_t;
static u32 ctr_old[CI_NCTR];
static u8 ctr_kind[CI_NCTR];
static u8 flag_val[CI_NFLAG];
static u32 flags_other, ctr_other, guards_bad, ctr_lowerable, flag_zero;
static int undo_kind;
static u8 undo_buf[CI_UNDO_SIZE];
static u32 ram_log, ram_base_iso, pu_val;
static u64 pu_ptr;
static int pu_ok;

static int grp(u32 stock, u32 target, u32 other)
{
    if (other) return G_OTHER;
    if (stock && target) return G_MIXED;
    return target ? G_TARGET : G_STOCK;
}

static u32 undo_sum(const u8 *b)
{
    u32 s = 0x5A5AA5A5u;
    for (u32 i = 0; i < UNDO_BYTES; i++)
        if (i < 28u || i >= UNDO_MASK_AT) s = (s << 5 | s >> 27) ^ b[i] ^ (i * 2654435761u);
    return s;
}

static void survey(void)
{
    u8 b[16];
    u32 s, t, o;
    guards_bad = 0;
    for (u32 i = 0; i < CI_NGUARD; i++) {
        u8 g[16];
        if (!rd(lo + ci_guards[i].va, g, ci_guards[i].len) || !eq(g, ci_guards[i].bytes, ci_guards[i].len)) {
            prob("guard ", ci_guards[i].va, "differs from 2.01 file (or unreadable)");
            guards_bad++;
        }
    }
    s = t = o = 0;
    for (u32 u = 0; u < CI_CAVE_SIZE / 16u; u++) {
        if (!rd(lo + CI_CAVE_VA + 16u * u, b, 16)) { o++; continue; }
        if (eq(b, ci_cave_stock + 16u * u, 16)) s++;
        else if (eq(b, ci_cave_patch + 16u * u, 16)) t++;
        else o++;
    }
    n_cave_t = t;
    g_cave = grp(s, t, o);
    s = t = o = 0;
    for (u32 i = 0; i < CI_NHOOK; i++) {
        if (!rd(lo + ci_hooks[i].va, b, 4)) { o++; continue; }
        u32 w = ld32(b);
        if (w == ci_hooks[i].old) s++;
        else if (w == ci_hooks[i].nw) t++;
        else o++;
    }
    n_hooks_t = t;
    g_hooks = grp(s, t, o);
    s = t = o = 0;
    for (u32 i = 0; i < CI_NUI; i++) {
        if (!rd(lo + ci_ui[i].va, b, 1)) { o++; continue; }
        if (b[0] == ci_ui[i].old) s++;
        else if (b[0] == ci_ui[i].nw) t++;
        else o++;
    }
    n_ui_t = t;
    g_ui = grp(s, t, o);
    s = t = o = 0;
    for (u32 i = 0; i < CI_NPRED; i++) {
        u8 q[8];
        u64 v = 0;
        if (!rd(lo + ci_preds[i].va, q, 8)) { o++; continue; }
        v = (u64)ld32(q) | ((u64)ld32(q + 4) << 32);
        if (v == lo + ci_preds[i].old_off) s++;
        else if (v == lo + ci_preds[i].nw_off) t++;
        else o++;
    }
    n_preds_t = t;
    g_preds = grp(s, t, o);
    ctr_other = ctr_lowerable = 0;
    for (u32 i = 0; i < CI_NCTR; i++) {
        if (!rd(lo + ci_ctrs[i].va, b, 4)) { ctr_old[i] = 0xFFFFFFFFu; ctr_kind[i] = 2; ctr_other++; continue; }
        ctr_old[i] = ld32(b);
        ctr_kind[i] = ctr_old[i] == 0 ? 0 : (ctr_old[i] <= CI_CTR_MAX_OLD ? 1 : 2);
        if (ctr_kind[i] == 2) ctr_other++;
        if (ctr_kind[i] == 1) ctr_lowerable++;
    }
    flags_other = flag_zero = 0;
    for (u32 k = 0; k < CI_NSPAN; k++) {
        u8 sp[32];
        if (ci_spans[k].len > sizeof sp || !rd(lo + ci_spans[k].va, sp, ci_spans[k].len)) {
            for (u32 j = 0; j < ci_spans[k].len; j++) flag_val[ci_spans[k].bit_base + j] = 0xFF;
            flags_other += ci_spans[k].len;
            continue;
        }
        for (u32 j = 0; j < ci_spans[k].len; j++) {
            flag_val[ci_spans[k].bit_base + j] = sp[j];
            if (sp[j] > 1) flags_other++;
            if (sp[j] == CI_FLAG_STOCK) flag_zero++;
        }
    }
    if (!rd(lo + CI_UNDO_VA, undo_buf, CI_UNDO_SIZE)) undo_kind = 2;
    else if (is_zero(undo_buf, CI_UNDO_SIZE)) undo_kind = 0;
    else if (ld32(undo_buf) == UNDO_MAGIC && ld32(undo_buf + 4) == UNDO_VERSION && ld32(undo_buf + 8) == 1u &&
             ld32(undo_buf + 16) == CI_NCTR && ld32(undo_buf + 20) == CI_NFLAG &&
             ld32(undo_buf + 28) == undo_sum(undo_buf) && is_zero(undo_buf + UNDO_BYTES, CI_UNDO_SIZE - UNDO_BYTES))
        undo_kind = 1;
    else undo_kind = 2;
    ram_log = ram_base_iso = 0;
    rd(lo + CI_RAM_LOG_VA, b, 4); ram_log = ld32(b);
    rd(lo + CI_RAM_BASE_ISO_VA, b, 4); ram_base_iso = ld32(b);
    pu_ptr = 0; pu_val = 0; pu_ok = 0;
    {
        u8 q[8];
        if (rd(lo + CI_PU_PTR_VA, q, 8)) {
            pu_ptr = (u64)ld32(q) | ((u64)ld32(q + 4) << 32);
            if (pu_ptr && rd(pu_ptr, b, 4)) { pu_val = ld32(b); pu_ok = 1; }
        }
    }
}

static void report(void)
{
    ps("cave "); ps(gname[g_cave]); ps(" ("); pd(n_cave_t); ps("/"); pd(CI_CAVE_SIZE / 16u); ps(")\n");
    ps("hooks "); ps(gname[g_hooks]); ps(" ("); pd(n_hooks_t); ps("/"); pd(CI_NHOOK); ps(")\n");
    ps("menu bytes "); ps(gname[g_ui]); ps(" ("); pd(n_ui_t); ps("/"); pd(CI_NUI); ps(")\n");
    ps("predicates "); ps(gname[g_preds]); ps(" ("); pd(n_preds_t); ps("/"); pd(CI_NPRED); ps(")\n");
    ps("counters: "); pd(ctr_lowerable); ps(" lowerable (1.."); pd(CI_CTR_MAX_OLD); ps("), ");
    pd(CI_NCTR - ctr_lowerable - ctr_other); ps(" zero, "); pd(ctr_other); ps(" other\n");
    ps("cell bytes: "); pd(flag_zero); ps("/"); pd(CI_NFLAG); ps(" greyed (1), "); pd(flags_other); ps(" invalid\n");
    ps("undo area: "); ps(undo_kind == 0 ? "empty" : undo_kind == 1 ? "valid record" : "INVALID"); pc('\n');
    ps("guards: "); pd(guards_bad); ps("/"); pd(CI_NGUARD); ps(" differ\n");
    ps("live: Log Shooting "); pd(ram_log); ps(", Base ISO "); pd(ram_base_iso);
    ps(", pu "); if (pu_ok) pd(pu_val); else ps("unreadable"); pc('\n');
}

static int all_stock(void) { return g_cave == G_STOCK && g_hooks == G_STOCK && g_ui == G_STOCK && g_preds == G_STOCK; }
__attribute__((unused)) static int all_target(void) { return g_cave == G_TARGET && g_hooks == G_TARGET && g_ui == G_TARGET && g_preds == G_TARGET; }
static int any_other(void)
{
    return g_cave == G_OTHER || g_hooks == G_OTHER || g_ui == G_OTHER || g_preds == G_OTHER ||
           undo_kind == 2 || guards_bad || ctr_other || flags_other;
}

#if LEVEL != 36
static u32 ctr_prev[CI_NCTR];
static u8 flag_prev[CI_NFLAG];
static void remember(void)
{
    for (u32 i = 0; i < CI_NCTR; i++) ctr_prev[i] = ctr_old[i];
    for (u32 i = 0; i < CI_NFLAG; i++) flag_prev[i] = flag_val[i];
}
#endif

#if LEVEL == 37
static u8 ctr_mask[MASK_CTR_BYTES], flag_mask[MASK_FLAG_BYTES];

static void make_undo(u8 *rec)
{
    for (u32 i = 0; i < CI_UNDO_SIZE; i++) rec[i] = 0;
    st32(rec, UNDO_MAGIC);
    st32(rec + 4, UNDO_VERSION);
    st32(rec + 8, 1u);
    st32(rec + 12, ram_log);
    st32(rec + 16, CI_NCTR);
    st32(rec + 20, CI_NFLAG);
    for (u32 i = 0; i < MASK_CTR_BYTES; i++) rec[UNDO_MASK_AT + i] = ctr_mask[i];
    for (u32 i = 0; i < MASK_FLAG_BYTES; i++) rec[UNDO_FLAG_AT + i] = flag_mask[i];
    st32(rec + 28, undo_sum(rec));
}

static int write_undo(const u8 *rec)
{
    for (u32 u = 1; u < UNDO_BYTES / 16u; u++)
        if (!put("undo unit ", CI_UNDO_VA + 16u * u, rec + 16u * u, 16)) return 0;
    return put("undo unit ", CI_UNDO_VA, rec, 16);
}

static int apply_all(void)
{
    u8 rec[CI_UNDO_SIZE];
    for (u32 u = 0; u < CI_CAVE_SIZE / 16u; u++)
        if (!put("cave unit ", CI_CAVE_VA + 16u * u, ci_cave_patch + 16u * u, 16)) return 0;
    for (u32 i = 0; i < CI_NPRED; i++) {
        u8 q[8];
        u64 v = lo + ci_preds[i].nw_off;
        st32(q, (u32)v); st32(q + 4, (u32)(v >> 32));
        if (!put("predicate ", ci_preds[i].va, q, 8)) return 0;
    }
    for (u32 i = 0; i < CI_NUI; i++)
        if (!put("menu byte ", ci_ui[i].va, &ci_ui[i].nw, 1)) return 0;
    for (u32 i = 0; i < MASK_CTR_BYTES; i++) ctr_mask[i] = 0;
    for (u32 i = 0; i < MASK_FLAG_BYTES; i++) flag_mask[i] = 0;
    for (u32 i = 0; i < CI_NCTR; i++) {
        int did;
        if (ctr_kind[i] != 1) continue;
        if (!step_counter(ci_ctrs[i].va, ci_ctrs[i].id, -1, &ctr_prev[i], &did)) return 0;
        if (did) ctr_mask[i >> 3] = (u8)(ctr_mask[i >> 3] | (1u << (i & 7u)));
    }
    for (u32 k = 0; k < CI_NSPAN; k++)
        for (u32 j = 0; j < ci_spans[k].len; j++) {
            u32 bit = ci_spans[k].bit_base + j;
            int did;
            if (flag_val[bit] != CI_FLAG_STOCK) continue;
            if (!step_flag(ci_spans[k].va + j, CI_FLAG_TARGET, &flag_prev[bit], &did)) return 0;
            if (did) flag_mask[bit >> 3] = (u8)(flag_mask[bit >> 3] | (1u << (bit & 7u)));
        }
    make_undo(rec);
    if (!write_undo(rec)) return 0;
    for (u32 i = 0; i < CI_NHOOK; i++) {
        u8 q[4];
        st32(q, ci_hooks[i].nw);
        if (!put("hook ", ci_hooks[i].va, q, 4)) return 0;
    }
    survey();
    if (!all_target() || undo_kind != 1 || any_other()) { prob("final check ", 0, "a site does not hold target bytes"); return 0; }
    for (u32 i = 0; i < CI_NCTR; i++) {
        u32 want = ((ctr_mask[i >> 3] >> (i & 7u)) & 1u) ? ctr_prev[i] - 1u : ctr_prev[i];
        if (ctr_old[i] != want) { prob("final check counter ", ci_ctrs[i].id, "mismatch"); return 0; }
    }
    for (u32 b = 0; b < CI_NFLAG; b++) {
        u8 want = ((flag_mask[b >> 3] >> (b & 7u)) & 1u) ? CI_FLAG_TARGET : flag_prev[b];
        if (flag_val[b] != want) { prob("final check cell byte ", b, "mismatch"); return 0; }
    }
    return 1;
}
#endif

#if LEVEL == 38
static u8 undo_prev[CI_UNDO_SIZE];
static int putback_all(void)
{
    for (u32 i = 0; i < CI_UNDO_SIZE; i++) undo_prev[i] = undo_buf[i];
    u32 one = 1;
    u8 q4[4], zero[16];
    for (u32 i = 0; i < 16; i++) zero[i] = 0;
    st32(q4, one);
    if (ram_log > 1u && !put("Log Shooting word ", CI_RAM_LOG_VA, q4, 4)) return 0;
    if (pu_ok && pu_val >= 2u && pu_val <= 3u) {
        u64 at = pu_ptr;
        u8 old[4], back[4];
        if (!rd(at, old, 4) || nj >= CI_JMAX) { prob("persistent unit ", (u32)at, "cannot read, or journal full"); return 0; }
        jr[nj].at = at; jr[nj].n = 4; cp(jr[nj].old, old, 4); nj++;
        if (!wr(at, q4, 4) || !rd(at, back, 4) || !eq(back, q4, 4)) { prob("persistent unit ", (u32)at, "clamp failed"); return 0; }
    }
    for (u32 i = 0; i < CI_NHOOK; i++) {
        u8 q[4];
        st32(q, ci_hooks[i].old);
        if (!put("hook ", ci_hooks[i].va, q, 4)) return 0;
    }
    for (u32 k = 0; k < CI_NSPAN; k++)
        for (u32 j = 0; j < ci_spans[k].len; j++) {
            u32 bit = ci_spans[k].bit_base + j;
            int did;
            if (!((undo_buf[UNDO_FLAG_AT + (bit >> 3)] >> (bit & 7u)) & 1u)) continue;
            if (!step_flag(ci_spans[k].va + j, CI_FLAG_STOCK, &flag_prev[bit], &did)) return 0;
        }
    for (u32 i = 0; i < CI_NCTR; i++) {
        int did;
        if (!((undo_buf[UNDO_MASK_AT + (i >> 3)] >> (i & 7u)) & 1u)) continue;
        if (!step_counter(ci_ctrs[i].va, ci_ctrs[i].id, +1, &ctr_prev[i], &did)) return 0;
    }
    for (u32 i = 0; i < CI_NUI; i++)
        if (!put("menu byte ", ci_ui[i].va, &ci_ui[i].old, 1)) return 0;
    for (u32 i = 0; i < CI_NPRED; i++) {
        u8 q[8];
        u64 v = lo + ci_preds[i].old_off;
        st32(q, (u32)v); st32(q + 4, (u32)(v >> 32));
        if (!put("predicate ", ci_preds[i].va, q, 8)) return 0;
    }
    for (u32 u = 0; u < CI_CAVE_SIZE / 16u; u++)
        if (!put("cave unit ", CI_CAVE_VA + 16u * u, ci_cave_stock + 16u * u, 16)) return 0;
    for (u32 u = 0; u < CI_UNDO_SIZE / 16u; u++)
        if (!put("undo unit ", CI_UNDO_VA + 16u * u, zero, 16)) return 0;
    survey();
    if (!all_stock() || undo_kind != 0 || guards_bad) { prob("final check ", 0, "a site does not hold stock bytes"); return 0; }
    for (u32 i = 0; i < CI_NCTR; i++) {
        u32 want = ((undo_prev[UNDO_MASK_AT + (i >> 3)] >> (i & 7u)) & 1u) ? ctr_prev[i] + 1u : ctr_prev[i];
        if (ctr_old[i] != want) { prob("final check counter ", ci_ctrs[i].id, "mismatch"); return 0; }
    }
    for (u32 b = 0; b < CI_NFLAG; b++) {
        u8 want = ((undo_prev[UNDO_FLAG_AT + (b >> 3)] >> (b & 7u)) & 1u) ? CI_FLAG_STOCK : flag_prev[b];
        if (flag_val[b] != want) { prob("final check cell byte ", b, "mismatch"); return 0; }
    }
    return 1;
}
#endif

static void level(void)
{
#if LEVEL == 36
    survey();
    report();
    if (any_other() || g_cave == G_MIXED || g_hooks == G_MIXED || g_ui == G_MIXED || g_preds == G_MIXED) {
        ps("== level 36 verdict: NOT READY: see the lines above\n");
    } else if (all_stock() && undo_kind == 0) {
        ps("== level 36 verdict: READY: every guard is as in the file and every site holds the stock bytes\n");
    } else if (all_target() && undo_kind == 1) {
        ps("== level 36 verdict: APPLIED: every site holds the design's bytes\n");
    } else {
        ps("== level 36 verdict: PARTLY APPLIED: some sites hold stock bytes, some the design's\n");
    }
#else
    survey();
    report();
#if LEVEL == 37
    if (all_target() && undo_kind == 1 && !guards_bad && !ctr_other && !flags_other) {
        ps("NOTHING TO DO: every site already holds the target bytes (apply)\n");
        return;
    }
    if (!all_stock() || undo_kind != 0 || any_other()) {
        ps("!! refused: a guard, a site, a counter or the undo area is not as designed (see the lines above); nothing is written\n");
        return;
    }
    ps("checks passed: every guard is as in the file, and the sites hold the stock bytes\n");
    ofl();
    remember();
    if (apply_all()) { ps("DONE: every site holds the target bytes (apply)\n"); return; }
#else
    if (all_stock() && undo_kind == 0 && !guards_bad && !flags_other && !ctr_other) {
        ps("NOTHING TO DO: every site already holds the target bytes (put back)\n");
        return;
    }
    if (undo_kind != 1 || any_other() || g_cave == G_MIXED || g_hooks == G_MIXED || g_ui == G_MIXED || g_preds == G_MIXED) {
        ps("!! refused: the sites are not an applied state with a valid undo record (see the lines above); nothing is written\n");
        return;
    }
    ps("checks passed: every guard is as in the file, and the sites hold the target bytes\n");
    ofl();
    remember();
    if (putback_all()) { ps("DONE: every site holds the target bytes (put back)\n"); return; }
#endif
    ps(rollback() ? "NOT DONE: a step failed; every site this run touched was put back\n"
                  : "!! UNDO INCOMPLETE: main-processor memory may be partly changed; cold boot the camera (battery out) before anything else\n");
#endif
}

static void run(void)
{
    i64 fd = sc(NR_openat, AT_FDCWD, (i64)RESULT_PATH, O_NEW_, 0600, 0, 0);
    if (fd < 0) return;
    ofd = fd;
    ps("readcheck 1 level "); pd(LEVEL); ps("\neuid "); pd((u64)sc(NR_geteuid, 0, 0, 0, 0, 0, 0));
    ps("\n== level "); pd(LEVEL); ps(": "); ps(VERB); ps(" the sites of "); ps(CI_DESIGN); ps(" in appFw.so\n");
    if (!find_base()) {
        ps("!! refused: no single r-xp mapping of appFw.so at file offset 0 in /proc/self/maps; nothing is written\n");
    } else {
        ps("appFw.so mapped at "); px(lo); pc('-'); px(hi); ps(" r-xp\n");
        memfd = sc(NR_openat, AT_FDCWD, (i64)MEM_PATH, LEVEL == 36 ? O_RDONLY_ : O_RDWR_, 0, 0, 0);
        if (memfd < 0) ps("!! refused: /proc/self/mem cannot be opened; nothing is written\n");
        else {
            level();
            sc(NR_close, memfd, 0, 0, 0, 0, 0);
        }
    }
    ofl();
    ps("== done, bytes written before this line: "); pd(out_total); ps("\n");
    ofl();
    sc(NR_close, ofd, 0, 0, 0, 0, 0);
    ofd = -1;
}

__attribute__((constructor)) static void c2_cineei2_ctor(void) { run(); }
