/*
 * Opt-in freestanding AArch64 live USB loader/unloader for RAM-only Waveform V2
 * with `.text`-tail one-shot `mmu_map` trampoline (`waveform2_a7cii_tramp_v1`)
 * on Sony ILCE-7CM2 (A7C II, 2.01).
 *
 * Status: OFFLINE-EMULATED ONLY (opt-in) — not yet tested on physical hardware.
 *
 * Strictly 100% RAM-only:
 *   - ZERO flash writes, ZERO /setting, ZERO Backup.bin, ZERO UXC edits.
 *   - Only imports libsencore.so (cam_dmm_alloc, cam_dmm_free, sen_dma_transfer).
 *   - Logs ONLY to RAM-disk /tmp/jiritsu/result.txt.
 *   - Refuses cleanly (0 bytes written) on ANY old-value or zero-cave guard mismatch.
 *   - Compiles with ziglang cc -target aarch64-linux-gnu.2.17 -nostdlib -ffreestanding.
 *
 * How CP XN=1 -> XN=0 unlock works (opt-in):
 *   All 5 CP hooks branch ONLY into the already-RX (XN=0) .text zero tail
 *   (0x00C2FB00..0x00C2FF00), never directly into 0x00D02000. On the first
 *   task-context `notify` tick (0x001B8106), an atomic ldrex/strex claim (0->1)
 *   calls stock ARM mmu_map(0x01A93D44, 0x00D02000, 0x1000, 0x00D02000, 0x0F, 1, -1),
 *   invalidates I-cache/BTB (ICIALLU/BPIALL/DSB/ISB), and publishes flag=2
 *   (0x00118FF0). Failures publish flag=3 (fail-closed) and run stock behavior.
 *   Putback restores all 5 AP + 5 CP hooks FIRST, then zeroes AP relays,
 *   CP payload, CP trampoline, and CP RW state (never unmapping 0x00D02000).
 */
#include <stdint.h>
#include <stddef.h>
#include "wfm2_a7cii_tramp_payload.h"
#include "wfm2_ap_ram_env.h"

#ifndef WFM2_MODE_APPLY
#define WFM2_MODE_APPLY 1
#endif

_Static_assert(WFM2_CP_TRAMP_VA >= 0x00c2fb00u
               && WFM2_CP_TRAMP_VA + WFM2_CP_TRAMP_SIZE <= 0x00c2ff00u,
               "CP trampoline must stay inside .text RX zero tail [0x00c2fb00..0x00c2ff00)");
_Static_assert(WFM2_CP_UNLOCK_FLAG_VA >= WFM2_CP_RW_VA + 0x700u
               && WFM2_CP_UNLOCK_FLAG_VA + 4u <= WFM2_CP_RW_VA + 2048u,
               "Unlock flag must sit past wfm2_cp_state inside zeroed 2048 B RW span");

typedef int64_t i64;
typedef uint64_t u64;
typedef uint32_t u32;
typedef uint8_t u8;

/* The three camera-proven imports from libsencore.so */
extern u64 cam_dmm_alloc(u32 size, u32 *handle) __asm__("_Z9dmm_allocjPj");
extern u64 cam_dmm_free(u32 handle) __asm__("_Z8dmm_freej");
extern u32 sen_dma_transfer(u32 dir, u64 src, u64 dst, u32 size);

/* Raw Linux AArch64 syscall numbers */
#define NR_openat   56
#define NR_close    57
#define NR_read     63
#define NR_write    64
#define NR_pread64  67
#define NR_pwrite64 68
#define NR_munmap   215
#define NR_mmap     222
#define AT_FDCWD    (-100)
#define O_RDONLY    0
#define O_RDWR      2
#define O_WRONLY    1
#define O_CREAT     0100
#define O_TRUNC     01000
#define PROT_RWX    7
#define MAP_ANON_PV 0x22
#define CP_LINE     64u

static inline i64 sc6(i64 nr, i64 a0, i64 a1, i64 a2, i64 a3, i64 a4, i64 a5) {
    register i64 x8 __asm__("x8") = nr;
    register i64 x0 __asm__("x0") = a0;
    register i64 x1 __asm__("x1") = a1;
    register i64 x2 __asm__("x2") = a2;
    register i64 x3 __asm__("x3") = a3;
    register i64 x4 __asm__("x4") = a4;
    register i64 x5 __asm__("x5") = a5;
    __asm__ volatile("svc #0"
                     : "+r"(x0)
                     : "r"(x8), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5)
                     : "memory", "cc");
    return x0;
}

static i64 g_log_fd = -1;

static void log_str(const char *s) {
    if (g_log_fd < 0) return;
    u64 n = 0;
    while (s[n]) n++;
    (void)sc6(NR_write, g_log_fd, (i64)s, (i64)n, 0, 0, 0);
}

static int eq_n(const u8 *a, const u8 *b, u64 n) {
    for (u64 i = 0; i < n; i++) if (a[i] != b[i]) return 0;
    return 1;
}

#if WFM2_MODE_APPLY
static int all_zero(const u8 *p, u64 n) {
    for (u64 i = 0; i < n; i++) if (p[i] != 0) return 0;
    return 1;
}
#endif

static void zero_mem(u8 *p, u64 n) {
    for (u64 i = 0; i < n; i++) p[i] = 0;
}

static void copy_mem(u8 *d, const u8 *s, u64 n) {
    for (u64 i = 0; i < n; i++) d[i] = s[i];
}

static int parse_hex(const char **pp, u64 *out) {
    const char *p = *pp;
    u64 v = 0;
    int n = 0;
    for (;; p++, n++) {
        char c = *p;
        u32 d;
        if (c >= '0' && c <= '9') d = (u32)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (u32)(c - 'a' + 10);
        else break;
        v = (v << 4) | d;
    }
    *pp = p;
    *out = v;
    return n;
}

static u64 find_appfw_base(void) {
    static const char want[] = "/appFw.so";
    const u64 wl = sizeof(want) - 1;
    i64 fd = sc6(NR_openat, AT_FDCWD, (i64)"/proc/self/maps", O_RDONLY, 0, 0, 0);
    if (fd < 0) return 0;
    char buf[4096];
    char line[512];
    u64 li = 0;
    u64 base = 0;
    for (;;) {
        i64 nr = sc6(NR_read, fd, (i64)buf, (i64)sizeof(buf), 0, 0, 0);
        if (nr <= 0) break;
        for (i64 i = 0; i < nr; i++) {
            char c = buf[i];
            if (c == '\n') {
                if (li >= wl && eq_n((const u8 *)(line + li - wl), (const u8 *)want, wl)) {
                    const char *p = line;
                    u64 a = 0, b = 0, off = 0;
                    if (parse_hex(&p, &a) && *p++ == '-' && parse_hex(&p, &b) && *p++ == ' ') {
                        if (p[0] && p[1] && p[2] && p[3] && p[4] == ' ') {
                            p += 5;
                            if (parse_hex(&p, &off) && off == 0 && b > a) {
                                base = a;
                                break;
                            }
                        }
                    }
                }
                li = 0;
            } else if (li < sizeof(line) - 1) {
                line[li++] = c;
            }
        }
        if (base) break;
    }
    (void)sc6(NR_close, fd, 0, 0, 0, 0, 0);
    return base;
}

static int cp_read_range(u64 phys, u8 *buf, u32 va, u32 len) {
    u32 base = va & ~(CP_LINE - 1u);
    u32 end = (va + len + CP_LINE - 1u) & ~(CP_LINE - 1u);
    if (end - base > 4096u) return -1;
    for (u32 i = 0; i < end - base; i++) buf[i] = 0xee;
    return sen_dma_transfer(0, base, phys, end - base) ? -1 : 0;
}

static int cp_write_chunk(u64 phys, u8 *buf, u32 va, const u8 *src, u32 len) {
    u32 off = 0;
    while (off < len) {
        u32 cur = va + off;
        u32 base = cur & ~(CP_LINE - 1u);
        u32 in_line = cur - base;
        u32 take = CP_LINE - in_line;
        if (take > len - off) take = len - off;
        if (sen_dma_transfer(0, base, phys, CP_LINE)) return -1;
        copy_mem(buf + in_line, src + off, take);
        if (sen_dma_transfer(1, phys, base, CP_LINE)) return -1;
        off += take;
    }
    return 0;
}

#if WFM2_MODE_APPLY
static int cp_check_zero(u64 phys, u8 *buf, u32 va, u32 len) {
    u32 off = 0;
    while (off < len) {
        u32 take = len - off;
        if (take > 2048u) take = 2048u;
        if (cp_read_range(phys, buf, va + off, take) != 0) return -1;
        u32 in_buf = (va + off) - ((va + off) & ~(CP_LINE - 1u));
        if (!all_zero(buf + in_buf, take)) return -2;
        off += take;
    }
    return 0;
}
#endif

static void flush_icache_line(u64 va, u64 len) {
    u64 end = va + len;
    u64 p = va & ~63ULL;
    for (; p < end; p += 64ULL) {
        __asm__ volatile("dc cvau, %0" :: "r"(p) : "memory");
    }
    __asm__ volatile("dsb ish" ::: "memory");
    p = va & ~63ULL;
    for (; p < end; p += 64ULL) {
        __asm__ volatile("ic ivau, %0" :: "r"(p) : "memory");
    }
    __asm__ volatile("dsb ish\nisb" ::: "memory");
}

static int pm_rd(i64 pm, u64 va, void *out, u64 n) {
    return sc6(NR_pread64, pm, (i64)out, (i64)n, (i64)va, 0, 0) == (i64)n;
}

static int pm_wr(i64 pm, u64 va, const void *in, u64 n) {
    return sc6(NR_pwrite64, pm, (i64)in, (i64)n, (i64)va, 0, 0) == (i64)n;
}

static void run_wfm2_tramp(void) {
    g_log_fd = sc6(NR_openat, AT_FDCWD, (i64)"/tmp/jiritsu/result.txt",
                   O_WRONLY | O_CREAT | O_TRUNC, 0644, 0, 0);
    log_str(WFM2_MODE_APPLY
            ? "waveform2_a7cii_tramp_v1 apply (OPT-IN, OFFLINE-EMULATED ONLY)\n"
            : "waveform2_a7cii_tramp_v1 putback (OPT-IN, OFFLINE-EMULATED ONLY)\n");

    u64 ap_base = find_appfw_base();
    if (ap_base == 0) {
        log_str("REFUSED: appFw.so base not found\n");
        goto done;
    }

    i64 pm = sc6(NR_openat, AT_FDCWD, (i64)"/proc/self/mem", O_RDWR, 0, 0, 0);
    if (pm < 0) {
        log_str("REFUSED: /proc/self/mem open failed\n");
        goto done;
    }

#define O_RDWR_SYNC (O_RDWR | 0x101000)
#define RAM_LO      0x400000000ULL
#define RAM_HI      0x500000000ULL

    u32 dmm_h = 0;
    u64 phys = cam_dmm_alloc(4096u, &dmm_h);
    if (!phys || !dmm_h || (phys & 0x3fULL) || phys < RAM_LO || phys + 4096ULL > RAM_HI) {
        log_str("REFUSED: dmm_alloc invalid\n");
        if (dmm_h) (void)cam_dmm_free(dmm_h);
        (void)sc6(NR_close, pm, 0, 0, 0, 0, 0);
        goto done;
    }
    i64 dm_fd = sc6(NR_openat, AT_FDCWD, (i64)"/dev/mem", O_RDWR_SYNC, 0, 0, 0);
    if (dm_fd < 0) {
        log_str("REFUSED: /dev/mem open failed\n");
        (void)cam_dmm_free(dmm_h);
        (void)sc6(NR_close, pm, 0, 0, 0, 0, 0);
        goto done;
    }
    u64 map_off = phys & ~0xfffULL;
    u64 in_pg = phys - map_off;
    u64 map_sz = (in_pg + 4096ULL + 0xfffULL) & ~0xfffULL;
    i64 dm_map = sc6(NR_mmap, 0, (i64)map_sz, 3 /* PROT_READ|PROT_WRITE */, 1 /* MAP_SHARED */, dm_fd, (i64)map_off);
    if (dm_map < 0 && dm_map > -4096) {
        log_str("REFUSED: /dev/mem mmap failed\n");
        (void)sc6(NR_close, dm_fd, 0, 0, 0, 0, 0);
        (void)cam_dmm_free(dmm_h);
        (void)sc6(NR_close, pm, 0, 0, 0, 0, 0);
        goto done;
    }
    u8 *buf = (u8 *)(uintptr_t)((u64)dm_map + in_pg);

    /* Phase 1: READ-ONLY guard checks across ALL 5 CP hooks + ALL 5 AP hooks. */
    for (u32 i = 0; i < 5u; i++) {
        u8 cur[4];
        const struct wfm2_cp_hook_spec *h = &k_wfm2_cp_hooks[i];
        if (cp_read_range(phys, buf, h->va, 4u) != 0) {
            log_str("REFUSED: cp read failed\n");
            goto cleanup;
        }
        u32 off = h->va - (h->va & ~(CP_LINE - 1u));
        copy_mem(cur, buf + off, 4u);
        const u8 *want = WFM2_MODE_APPLY ? h->old_b : h->new_b;
        if (!eq_n(cur, want, 4u)) {
            log_str("REFUSED: cp hook guard mismatch\n");
            goto cleanup;
        }
    }
    for (u32 i = 0; i < 5u; i++) {
        u8 cur[4];
        const struct wfm2_ap_hook_spec *h = &k_wfm2_ap_hooks[i];
        if (!pm_rd(pm, ap_base + h->va, cur, 4u)) {
            log_str("REFUSED: ap read failed\n");
            goto cleanup;
        }
        const u8 *want = WFM2_MODE_APPLY ? h->old_b : h->new_b;
        if (!eq_n(cur, want, 4u)) {
            log_str("REFUSED: ap hook guard mismatch\n");
            goto cleanup;
        }
    }

#if WFM2_MODE_APPLY
    /* Verify zero caves on CP (0x00D02000 payload, 0x00C2FB00 RX tramp, RW state) and AP relays. */
    if (cp_check_zero(phys, buf, WFM2_CP_CAVE_VA, WFM2_CP_CAVE_SIZE) != 0
        || cp_check_zero(phys, buf, WFM2_CP_TRAMP_VA, WFM2_CP_TRAMP_SIZE) != 0
        || cp_check_zero(phys, buf, WFM2_CP_RW_VA, 2048u) != 0) {
        log_str("REFUSED: cp cave not pure zero\n");
        goto cleanup;
    }
    u8 relay_chk[80];
    if (!pm_rd(pm, ap_base + WFM2_AP_RELAY_VA, relay_chk, sizeof(relay_chk))
        || !all_zero(relay_chk, sizeof(relay_chk))) {
        log_str("REFUSED: ap relay cave not pure zero\n");
        goto cleanup;
    }

    /* Phase 2: Map RWX body for AP, copy image, fill ASLR-resolved wfm2_ap_env. */
    i64 body_map = sc6(NR_mmap, 0, WFM2_AP_BODY_MEMSZ, PROT_RWX, MAP_ANON_PV, -1, 0);
    if (body_map < 0 && body_map > -4096) {
        log_str("REFUSED: mmap RWX failed\n");
        goto cleanup;
    }
    u64 body = (u64)body_map;
    zero_mem((u8 *)(uintptr_t)body, WFM2_AP_BODY_MEMSZ);
    copy_mem((u8 *)(uintptr_t)body, k_wfm2_ap_bin, WFM2_AP_BODY_SIZE);

    struct wfm2_ap_env *env = (struct wfm2_ap_env *)(uintptr_t)(body + WFM2_AP_ENV_OFF);
    env->magic = WFM2_AP_ENV_MAGIC;
    env->version = WFM2_AP_ENV_VERSION;
    env->enable_waveform = 0u;
    env->enable_level_hist = 0u;
    env->direction_ptr = (const volatile uint32_t *)(uintptr_t)(ap_base + WFM2_OFF_DIR);
    env->mapping_ptr = (const volatile uint32_t *)(uintptr_t)(ap_base + WFM2_OFF_MAP);
    env->native_setup_cont = (void *)(uintptr_t)(ap_base + WFM2_OFF_SETUP_CONT);
    env->native_update_cont = (void *)(uintptr_t)(ap_base + WFM2_OFF_UPDATE_CONT);
    env->plt_memcpy = (void *(*)(void *, const void *, size_t))(uintptr_t)(ap_base + WFM2_OFF_MEMCPY);
    env->plt_init_sprite = (void (*)(void *, void *, uint16_t))(uintptr_t)(ap_base + WFM2_OFF_INIT_SPRITE);
    env->plt_vec2_init = (void (*)(struct ux_vec2 *, float, float))(uintptr_t)(ap_base + WFM2_OFF_VEC2_INIT);
    env->plt_set_rect_pos = (void (*)(void *, uint16_t, const struct ux_vec2 *))(uintptr_t)(ap_base + WFM2_OFF_RECT_POS);
    env->plt_set_rect_size = (void (*)(void *, uint16_t, float, float))(uintptr_t)(ap_base + WFM2_OFF_RECT_SIZE);
    env->plt_ccolor_init = (void (*)(struct stella_ccolor *, uint8_t, uint8_t, uint8_t, uint8_t))(uintptr_t)(ap_base + WFM2_OFF_CCOLOR_INIT);
    env->plt_set_rect_color = (void (*)(void *, uint16_t, const struct stella_ccolor *))(uintptr_t)(ap_base + WFM2_OFF_RECT_COLOR);
    env->plt_osal_alloc = (int (*)(uint32_t, void **, uint32_t, uint32_t))(uintptr_t)(ap_base + WFM2_OFF_OSAL_ALLOC);
    env->plt_osal_send = (int (*)(uint32_t, void *))(uintptr_t)(ap_base + WFM2_OFF_OSAL_SEND);
    env->plt_osal_free = (int (*)(uint32_t, void *))(uintptr_t)(ap_base + WFM2_OFF_OSAL_FREE);
    env->plt_osal_set_src = (void (*)(void *, uint32_t))(uintptr_t)(ap_base + WFM2_OFF_OSAL_SETSRC);
    env->lcd_epilogue = (void *)(uintptr_t)(ap_base + WFM2_OFF_LCD_EPILOGUE);
    env->evf_epilogue = (void *)(uintptr_t)(ap_base + WFM2_OFF_EVF_EPILOGUE);
    flush_icache_line(body, WFM2_AP_BODY_MEMSZ);

    /* Phase 3: Write CP payload (0x00D02000), CP RX trampoline+gates (0x00C2FB00), and AP relays. */
    int cp_pay_done = 0, cp_tramp_done = 0;
    u32 relays_done = 0, cp_hooks_done = 0, ap_hooks_done = 0;
    cp_pay_done = 1;
    if (cp_write_chunk(phys, buf, WFM2_CP_CAVE_VA, k_wfm2_cp_bin, WFM2_CP_CAVE_SIZE) != 0) {
        log_str("ERROR: cp payload write failed\n");
        goto apply_rollback;
    }
    cp_tramp_done = 1;
    if (cp_write_chunk(phys, buf, WFM2_CP_TRAMP_VA, k_wfm2_tramp_bin, WFM2_CP_TRAMP_SIZE) != 0) {
        log_str("ERROR: cp tramp write failed\n");
        goto apply_rollback;
    }
    for (u32 i = 0; i < 5u; i++) {
        const struct wfm2_ap_hook_spec *h = &k_wfm2_ap_hooks[i];
        u8 relay[16];
        u32 ldr_x16 = 0x58000050u;
        u32 br_x16 = 0xD61F0200u;
        u64 tgt = body + h->vec_off;
        copy_mem(relay + 0, (const u8 *)&ldr_x16, 4);
        copy_mem(relay + 4, (const u8 *)&br_x16, 4);
        copy_mem(relay + 8, (const u8 *)&tgt, 8);
        relays_done = i + 1u;
        if (!pm_wr(pm, ap_base + h->relay_va, relay, 16u)) {
            log_str("ERROR: ap relay write failed\n");
            goto apply_rollback;
        }
        flush_icache_line(ap_base + h->relay_va, 16u);
    }

    /* Phase 4: Install all 5 CP hooks (into RX trampoline/gates) and all 5 AP hooks. */
    for (u32 i = 0; i < 5u; i++) {
        const struct wfm2_cp_hook_spec *h = &k_wfm2_cp_hooks[i];
        cp_hooks_done = i + 1u;
        if (cp_write_chunk(phys, buf, h->va, h->new_b, 4u) != 0) {
            log_str("ERROR: cp hook write failed\n");
            goto apply_rollback;
        }
    }
    for (u32 i = 0; i < 5u; i++) {
        const struct wfm2_ap_hook_spec *h = &k_wfm2_ap_hooks[i];
        ap_hooks_done = i + 1u;
        if (!pm_wr(pm, ap_base + h->va, h->new_b, 4u)) {
            log_str("ERROR: ap hook write failed\n");
            goto apply_rollback;
        }
        flush_icache_line(ap_base + h->va, 4u);
    }
    log_str("OK: waveform2_a7cii_tramp_v1 applied in RAM (opt-in, 0 flash writes)\n");
    goto cleanup;

apply_rollback:
    {
        u8 zeros[128];
        _Static_assert(sizeof(zeros) >= 80u && sizeof(zeros) >= 64u, "zeros buffer too small");
        zero_mem(zeros, sizeof(zeros));
        while (ap_hooks_done > 0u) {
            ap_hooks_done--;
            const struct wfm2_ap_hook_spec *h = &k_wfm2_ap_hooks[ap_hooks_done];
            (void)pm_wr(pm, ap_base + h->va, h->old_b, 4u);
            flush_icache_line(ap_base + h->va, 4u);
        }
        while (cp_hooks_done > 0u) {
            cp_hooks_done--;
            const struct wfm2_cp_hook_spec *h = &k_wfm2_cp_hooks[cp_hooks_done];
            (void)cp_write_chunk(phys, buf, h->va, h->old_b, 4u);
        }
        while (relays_done > 0u) {
            relays_done--;
            const struct wfm2_ap_hook_spec *h = &k_wfm2_ap_hooks[relays_done];
            (void)pm_wr(pm, ap_base + h->relay_va, zeros, 16u);
            flush_icache_line(ap_base + h->relay_va, 16u);
        }
        if (cp_tramp_done) {
            u32 off = 0;
            while (off < WFM2_CP_TRAMP_SIZE) {
                u32 take = (WFM2_CP_TRAMP_SIZE - off > 64u) ? 64u : (WFM2_CP_TRAMP_SIZE - off);
                (void)cp_write_chunk(phys, buf, WFM2_CP_TRAMP_VA + off, zeros, take);
                off += take;
            }
        }
        if (cp_pay_done) {
            u32 off = 0;
            while (off < WFM2_CP_CAVE_SIZE) {
                u32 take = (WFM2_CP_CAVE_SIZE - off > 64u) ? 64u : (WFM2_CP_CAVE_SIZE - off);
                (void)cp_write_chunk(phys, buf, WFM2_CP_CAVE_VA + off, zeros, take);
                off += take;
            }
        }
        (void)sc6(NR_munmap, body_map, WFM2_AP_BODY_MEMSZ, 0, 0, 0, 0);
    }
#else
    /* Putback: restore all 5 AP hooks and all 5 CP hooks FIRST, then zero relays,
     * CP payload, CP RX trampoline, and CP RW state (never unmapping 0x00D02000). */
    u32 ap_restored = 0, cp_restored = 0;
    for (u32 i = 0; i < 5u; i++) {
        const struct wfm2_ap_hook_spec *h = &k_wfm2_ap_hooks[i];
        if (!pm_wr(pm, ap_base + h->va, h->old_b, 4u)) {
            log_str("ERROR: ap hook restore failed; rolling back\n");
            while (ap_restored > 0u) {
                ap_restored--;
                const struct wfm2_ap_hook_spec *rb = &k_wfm2_ap_hooks[ap_restored];
                (void)pm_wr(pm, ap_base + rb->va, rb->new_b, 4u);
                flush_icache_line(ap_base + rb->va, 4u);
            }
            goto cleanup;
        }
        flush_icache_line(ap_base + h->va, 4u);
        ap_restored = i + 1u;
    }
    for (u32 i = 0; i < 5u; i++) {
        const struct wfm2_cp_hook_spec *h = &k_wfm2_cp_hooks[i];
        if (cp_write_chunk(phys, buf, h->va, h->old_b, 4u) != 0) {
            log_str("ERROR: cp hook restore failed; rolling back\n");
            while (cp_restored > 0u) {
                cp_restored--;
                const struct wfm2_cp_hook_spec *rb = &k_wfm2_cp_hooks[cp_restored];
                (void)cp_write_chunk(phys, buf, rb->va, rb->new_b, 4u);
            }
            while (ap_restored > 0u) {
                ap_restored--;
                const struct wfm2_ap_hook_spec *rb = &k_wfm2_ap_hooks[ap_restored];
                (void)pm_wr(pm, ap_base + rb->va, rb->new_b, 4u);
                flush_icache_line(ap_base + rb->va, 4u);
            }
            goto cleanup;
        }
        cp_restored = i + 1u;
    }
    u8 zeros[128];
    _Static_assert(sizeof(zeros) >= 80u && sizeof(zeros) >= 64u, "zeros buffer too small");
    zero_mem(zeros, sizeof(zeros));
    int zero_ok = 1;
    if (!pm_wr(pm, ap_base + WFM2_AP_RELAY_VA, zeros, 80u)) zero_ok = 0;
    flush_icache_line(ap_base + WFM2_AP_RELAY_VA, 80u);
    u32 off = 0;
    while (off < WFM2_CP_CAVE_SIZE) {
        u32 take = (WFM2_CP_CAVE_SIZE - off > 64u) ? 64u : (WFM2_CP_CAVE_SIZE - off);
        if (cp_write_chunk(phys, buf, WFM2_CP_CAVE_VA + off, zeros, take) != 0) zero_ok = 0;
        off += take;
    }
    off = 0;
    while (off < WFM2_CP_TRAMP_SIZE) {
        u32 take = (WFM2_CP_TRAMP_SIZE - off > 64u) ? 64u : (WFM2_CP_TRAMP_SIZE - off);
        if (cp_write_chunk(phys, buf, WFM2_CP_TRAMP_VA + off, zeros, take) != 0) zero_ok = 0;
        off += take;
    }
    off = 0;
    while (off < 2048u) {
        u32 take = (2048u - off > 64u) ? 64u : (2048u - off);
        if (cp_write_chunk(phys, buf, WFM2_CP_RW_VA + off, zeros, take) != 0) zero_ok = 0;
        off += take;
    }
    if (!zero_ok) {
        log_str("ERROR: cave zeroing incomplete after hook restore\n");
        goto cleanup;
    }
    log_str("OK: waveform2_a7cii_tramp_v1 restored to stock bytes (0 flash writes)\n");
#endif

cleanup:
    (void)sc6(NR_munmap, dm_map, (i64)map_sz, 0, 0, 0, 0);
    (void)sc6(NR_close, dm_fd, 0, 0, 0, 0, 0);
    (void)cam_dmm_free(dmm_h);
    (void)sc6(NR_close, pm, 0, 0, 0, 0, 0);
done:
    if (g_log_fd >= 0) (void)sc6(NR_close, g_log_fd, 0, 0, 0, 0, 0);
}

__attribute__((constructor)) static void wfm2_tramp_ctor(void) {
    run_wfm2_tramp();
}
