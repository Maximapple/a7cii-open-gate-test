/*
 * CP OPD 1200+ zone metering waveform collector (V2) for Sony ILCE-7CM2 (A7C II, 2.01).
 * 100% RAM-only adaptation of Hearts-Ace/sony-a7r5-custom-firmware (waveform-display-v2):
 *   - Reads SyncOpdController::current_completed (ctrl + 0x1d0) on publish (0x0030398c),
 *     validates 64-bit SA -> 32-bit CP VA via stock 0x00cee7b0 layout, applies BK4 black
 *     floor (5) and readout-mode scale_b2c (0x0201befe, nominal 113) + C1 extended-highlight
 *     knee LUT (18% gray -> 41..42% IRE, diffuse white -> 83% IRE, clip -> 100% IRE).
 *   - Native aspect ratios (3:2, 4:3, 16:9, 1:1) driven by CP_GFW_ASPECT_VA (0x0165a800,
 *     [GFW + 0xe0]) and CP_GFW_EXEC_MODE_VA (0x0165b474, [GFW + 0xd54]: 1=StillEE, 2/3=Movie/S&Q).
 *   - Flash-only ASP2, DCAL, and LensWB (0xe7 LWBC) are intentionally omitted.
 *   - Packs 748 B "WFM3" Stars-and-Bars frame into LiveView histogram notify tail (+0x10a)
 *     at 0x001b8106, with seqlock + double buffer in pure-zero RW 0x00118800..0x001197ff.
 *   - Receives 12 B AP->CP orientation sync packet (tag 0xe8, "WFMO") at 0x004b3ac6.
 */
#include <stdint.h>
#include "wfm2_protocol.h"

#define OPD_RUN_STATE_VA            0x01a6aeb0u /* 2 == OPD active running state */
#define OPD_SCALE_B2C_VA            0x0201befeu /* uint16_t readout-mode scale_b2c (nominal 113) */
#define OPD_CTRL_CUR_COMPLETED_OFF  0x1d0u      /* SyncOpdController::current_completed on A7C II 2.01 */
#define OPD_SCALE_NOMINAL           113u
#define OPD_BLACK_FLOOR             5u          /* BK4 black floor */
#define OPD_CLIP_RAW                4090u       /* 12-bit hardware saturation threshold */
#define OPD_MAX_P                   460800u     /* +4.47 EV full-well ceiling (4x 115200) */

#define VFX_HIST_INTERLACE_VA       0x02269ce8u /* 0 == progressive LCD/EVF */
#define VFX_HIST_CONT_VA            0x02269cecu /* 1 == continuous LiveView histogram active */
#define VFX_HIST_DONE_CB_VA         0x01a7e778u /* non-zero when VFX histogram is armed */

#define CP_GFW_ASPECT_VA            0x0165a800u /* [0x0165a720 + 0xe0]: 0=16:9, 1=4:3, 2=3:2, 3=1:1 */
#define CP_GFW_EXEC_MODE_VA         0x0165b474u /* [0x0165a720 + 0xd54]: 1=Still EE, 2/3=Movie/S&Q EE/REC */
#define CP_EXEC_MODE_STILL_EE       1u
#define CP_EXEC_MODE_MOVIE_EE       2u
#define CP_EXEC_MODE_MOVIE_REC      3u

#define OSAL_GET_MSG_SIZE_VA        0x00bec28fu /* Thumb osal_get_msg_size on A7C II 2.01 */

#define WFM2_CP_STATE_VA            0x00118800u /* Pure-zero unref RW 0x00118800..0x00119800 (4 KB) */
#define WFM2_STALE_MAX              6u

struct wfm2_cp_state {
    uint32_t pub_seq;
    uint32_t active_idx;
    uint32_t slot_seq[2];
    uint32_t last_seen_seq;
    uint32_t stale_ticks;
    uint8_t  last_aspect;
    uint8_t  screen_orient;
    uint8_t  pad[2];
    struct wfm2_wire_frame slots[2] __attribute__((aligned(4)));
};

_Static_assert(sizeof(struct wfm2_cp_state) <= 0x1000u, "CP WFM2 state must fit 4 KB");
_Static_assert((sizeof(struct wfm2_wire_frame) & 1u) == 0u, "Wire frame size must be 2-byte multiple");

static inline struct wfm2_cp_state *wfm2_state(void) {
    return (struct wfm2_cp_state *)(uintptr_t)WFM2_CP_STATE_VA;
}

static const uint8_t k_smap_to_ire_lut[224] = {
      0,   0,   0,   0,   0,   0,   0,   0,   0,   1,   1,   1,   1,   1,   1,   1,
      1,   1,   1,   1,   1,   1,   1,   1,   1,   1,   1,   1,   1,   1,   1,   1,
      1,   1,   1,   2,   2,   2,   2,   2,   2,   2,   2,   2,   2,   2,   2,   3,
      3,   3,   3,   3,   3,   3,   4,   4,   4,   4,   4,   4,   5,   5,   5,   5,
      5,   5,   6,   6,   6,   6,   7,   7,   7,   7,   7,   8,   8,   8,   8,   8,
      8,   9,   9,   9,  10,  10,  10,  11,  11,  11,  11,  12,  12,  12,  12,  13,
     13,  13,  14,  14,  15,  15,  15,  16,  16,  17,  17,  17,  18,  18,  18,  19,
     19,  20,  20,  21,  21,  22,  22,  23,  23,  24,  24,  25,  25,  26,  26,  26,
     27,  28,  29,  29,  30,  31,  31,  32,  33,  33,  34,  35,  35,  36,  36,  37,
     38,  39,  40,  41,  42,  43,  44,  44,  45,  46,  47,  48,  49,  49,  50,  51,
     52,  53,  55,  56,  57,  59,  60,  61,  62,  63,  64,  66,  67,  68,  69,  70,
     71,  73,  74,  76,  77,  78,  79,  80,  81,  81,  82,  83,  83,  84,  84,  85,
     85,  86,  87,  88,  88,  89,  90,  90,  91,  91,  92,  92,  92,  93,  93,  94,
     94,  95,  95,  96,  97,  97,  98,  98,  99,  99,  99,  99,  99, 100, 100, 100,
};

/* Stock 0x00cee7b0 4-entry 64-bit SA -> 32-bit CP VA translation with range validation. */
static inline uintptr_t opd_sa_to_va(uint32_t sa_lo, uint32_t sa_hi, uint32_t byte_len) {
    uint32_t va = 0u;
    if (sa_hi == 5u) {
        if (sa_lo < 0x7e000000u && byte_len <= 0x7e000000u - sa_lo) {
            va = sa_lo + 0x80000000u;
        }
    } else if (sa_hi == 8u) {
        if (sa_lo != 0u && sa_lo < 0x80000000u && byte_len <= 0x80000000u - sa_lo) {
            va = sa_lo;
        }
    } else if (sa_hi == 0u) {
        if (sa_lo >= 0xfe000000u && sa_lo < 0xfe500000u && byte_len <= 0xfe500000u - sa_lo) {
            va = sa_lo;
        } else if (sa_lo >= 0xfe800000u && sa_lo < 0xfed00000u && byte_len <= 0xfed00000u - sa_lo) {
            va = sa_lo;
        }
    }
    if ((va & 1u) != 0u) {
        return 0u;
    }
    return (uintptr_t)va;
}

static inline uint32_t smap_to_ire(uint32_t raw, uint32_t scale) {
    if (raw <= OPD_BLACK_FLOOR) {
        return 0u;
    }
    if (raw >= OPD_CLIP_RAW) {
        return 100u;
    }
    uint32_t p = (raw - OPD_BLACK_FLOOR) * scale;
    if (p < 32u) {
        return 0u;
    }
    if (p >= OPD_MAX_P) {
        return 100u;
    }
    uint32_t msb = 31u - (uint32_t)__builtin_clz(p);
    uint32_t idx = ((msb - 5u) << 4) | ((p >> (msb - 4u)) & 0xfu);
    return k_smap_to_ire_lut[idx];
}

static inline uint32_t ire_to_bin89(uint32_t ire) {
    return ((ire * 88u + 50u) * 5243u) >> 19;
}

static inline uint32_t udiv_lt32_u64(uint64_t num, uint64_t den) {
    uint32_t q = 0u;
    uint64_t d = den << 4;
    for (uint32_t bit = 16u; bit != 0u; bit >>= 1) {
        if (num >= d) {
            num -= d;
            q |= bit;
        }
        d >>= 1;
    }
    return q;
}

static uint32_t crop_margin_ceil(uint32_t size, uint64_t big, uint64_t small) {
    uint64_t num = (uint64_t)size * (big - small);
    uint64_t den = big << 1;
    uint32_t margin = udiv_lt32_u64(num + den - 1ULL, den);
    if (2u * margin >= size) {
        margin = (size - 1u) >> 1;
    }
    return margin;
}

static void zero_u16(uint8_t *dst, uint32_t count_u16) {
    volatile uint16_t *p = (volatile uint16_t *)dst;
    for (uint32_t i = 0u; i < count_u16; ++i) {
        p[i] = 0u;
    }
}

static uint32_t wfm2_get32(const uint8_t *p) {
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

uint32_t wfm2_cp_on_orient_msg(const uint8_t *p, uint32_t source) {
    if (source != WFM2_IPC_AP_SRC || p == 0) {
        return 0u;
    }
    typedef uint32_t (*fn_msg_size_t)(const void *);
    uint32_t n = ((fn_msg_size_t)(uintptr_t)OSAL_GET_MSG_SIZE_VA)(p);
    if (n != WFM2_IPC_ORIENT_LEN || p[0] != WFM2_IPC_ORIENT_TAG) {
        return 0u;
    }
    uint32_t magic = wfm2_get32(p + 4u);
    if (magic != WFM2_IPC_ORIENT_MAGIC) {
        return 0u;
    }
    uint8_t ver = p[1];
    uint8_t orient = p[2];
    uint8_t chk = p[3];
    uint32_t token = wfm2_get32(p + 8u);
    if (ver == WFM2_IPC_ORIENT_VER && orient < WFM2_ORIENT_COUNT
        && chk == (uint8_t)(orient ^ WFM2_IPC_ORIENT_XOR)
        && token == (WFM2_IPC_ORIENT_MAGIC ^ (uint32_t)orient)) {
        __atomic_store_n(&wfm2_state()->screen_orient, orient, __ATOMIC_RELEASE);
    }
    return 1u;
}

void wfm2_cp_on_opd_publish(const uint8_t *ctrl) {
    if (*(const volatile uint32_t *)(uintptr_t)OPD_RUN_STATE_VA != 2u || ctrl == 0) {
        return;
    }
    struct wfm2_cp_state *s = wfm2_state();
    if (*(const volatile uint32_t *)(uintptr_t)VFX_HIST_CONT_VA == 0u
        && *(const volatile uint32_t *)(uintptr_t)VFX_HIST_DONE_CB_VA == 0u) {
        if (__atomic_load_n(&s->slot_seq[0], __ATOMIC_RELAXED) != 0u
            || __atomic_load_n(&s->slot_seq[1], __ATOMIC_RELAXED) != 0u) {
            __atomic_store_n(&s->slot_seq[0], 0u, __ATOMIC_RELEASE);
            __atomic_store_n(&s->slot_seq[1], 0u, __ATOMIC_RELEASE);
        }
        return;
    }
    const uint8_t *item = *(const uint8_t * const volatile *)(ctrl + OPD_CTRL_CUR_COMPLETED_OFF);
    if (item == 0) {
        return;
    }

    uint32_t sa_lo = *(const volatile uint32_t *)(item + 0x00u);
    uint32_t sa_hi = *(const volatile uint32_t *)(item + 0x04u);
    uint32_t x_size = *(const volatile uint16_t *)(item + 0x0cu);
    uint32_t y_size = *(const volatile uint16_t *)(item + 0x0eu);
    if (x_size < 40u || x_size > WFM2_COLS || y_size < 26u || y_size > WFM2_MAX_ROWS) {
        return;
    }

    uintptr_t smap_va = opd_sa_to_va(sa_lo, sa_hi, x_size * y_size * 2u);
    if (smap_va == 0u) {
        return;
    }
    const uint16_t *smap = (const uint16_t *)smap_va;

    uint32_t scale = *(const volatile uint16_t *)(uintptr_t)OPD_SCALE_B2C_VA;
    if (scale < 16u || scale > 1024u) {
        scale = OPD_SCALE_NOMINAL;
    }

    uint32_t x0 = 0u;
    uint32_t x1 = x_size;
    uint32_t y0 = 0u;
    uint32_t y1 = y_size;
    uint8_t flags = (uint8_t)WFM2_FLAG_VALID;

    uint64_t src_num, src_den;
    uint8_t src_aspect;
    if (x_size * 3u > y_size * 5u) {
        src_num = 16u;
        src_den = 9u;
        src_aspect = (uint8_t)WFM2_ASPECT_16_9;
    } else {
        uint32_t full_w = *(const volatile uint16_t *)(item + 0x10u);
        uint32_t full_h = *(const volatile uint16_t *)(item + 0x12u);
        uint32_t crop_w = *(const volatile uint16_t *)(item + 0x20u);
        uint32_t crop_h = *(const volatile uint16_t *)(item + 0x22u);
        if (full_w != 0u && full_h != 0u && crop_w != 0u && crop_h != 0u
            && crop_w <= full_w && crop_h <= full_h) {
            src_num = 3ULL * (uint64_t)crop_w * (uint64_t)full_h;
            src_den = 2ULL * (uint64_t)crop_h * (uint64_t)full_w;
        } else {
            src_num = 3u;
            src_den = 2u;
        }
        if (src_num * 3ULL > src_den * 5ULL) {
            src_aspect = (uint8_t)WFM2_ASPECT_16_9;
        } else if (src_num * 20ULL < src_den * 23ULL) {
            src_aspect = (uint8_t)WFM2_ASPECT_1_1;
        } else if (src_num * 10ULL < src_den * 14ULL) {
            src_aspect = (uint8_t)WFM2_ASPECT_4_3;
        } else {
            src_aspect = (uint8_t)WFM2_ASPECT_3_2;
        }
    }

    uint32_t exec_mode = *(const volatile uint32_t *)(uintptr_t)CP_GFW_EXEC_MODE_VA;
    uint8_t aspect_id = src_aspect;
    uint32_t do_crop = 0u;

    if (exec_mode == CP_EXEC_MODE_MOVIE_EE || exec_mode == CP_EXEC_MODE_MOVIE_REC) {
        s->last_aspect = 0u;
        aspect_id = (uint8_t)WFM2_ASPECT_16_9;
        do_crop = 1u;
    } else if (exec_mode == CP_EXEC_MODE_STILL_EE) {
        uint32_t gfw_aspect = *(const volatile uint32_t *)(uintptr_t)CP_GFW_ASPECT_VA;
        s->last_aspect = 0u;
        if (gfw_aspect == 0u) {
            aspect_id = (uint8_t)WFM2_ASPECT_16_9;
            do_crop = 1u;
        } else if (gfw_aspect == 1u) {
            aspect_id = (uint8_t)WFM2_ASPECT_4_3;
            do_crop = 1u;
        } else if (gfw_aspect == 2u) {
            aspect_id = (uint8_t)WFM2_ASPECT_3_2;
            do_crop = 1u;
        } else if (gfw_aspect == 3u) {
            aspect_id = (uint8_t)WFM2_ASPECT_1_1;
            do_crop = 1u;
        }
    } else {
        s->last_aspect = 0u;
        aspect_id = src_aspect;
    }

    if (do_crop != 0u) {
        static const uint16_t k_aspect_num[4] = { 3u, 4u, 16u, 1u };
        static const uint16_t k_aspect_den[4] = { 2u, 3u,  9u, 1u };
        if (aspect_id < 4u) {
            uint64_t lhs = (uint64_t)k_aspect_num[aspect_id] * src_den;
            uint64_t rhs = src_num * (uint64_t)k_aspect_den[aspect_id];
            if (lhs < rhs) {
                uint32_t margin = crop_margin_ceil(x_size, rhs, lhs);
                if (margin != 0u) {
                    x0 = margin;
                    x1 = x_size - margin;
                    flags |= (uint8_t)WFM2_FLAG_ASPECT_CROPPED;
                }
            } else if (lhs > rhs) {
                uint32_t margin = crop_margin_ceil(y_size, lhs, rhs);
                if (margin != 0u) {
                    y0 = margin;
                    y1 = y_size - margin;
                    flags |= (uint8_t)WFM2_FLAG_ASPECT_CROPPED;
                }
            }
        }
    }

    uint32_t next_idx = (s->active_idx ^ 1u) & 1u;
    uint32_t sseq = s->slot_seq[next_idx];
    __atomic_store_n(&s->slot_seq[next_idx], sseq + 1u, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_ACQ_REL);

    struct wfm2_wire_frame *wf = &s->slots[next_idx];
    uint32_t eff_w = x1 - x0;
    uint32_t eff_h = y1 - y0;
    uint32_t orient = __atomic_load_n(&s->screen_orient, __ATOMIC_ACQUIRE);
    if (orient >= WFM2_ORIENT_COUNT) {
        orient = WFM2_ORIENT_LANDSCAPE;
    }
    uint32_t is_portrait = (orient != WFM2_ORIENT_LANDSCAPE) ? 1u : 0u;
    uint32_t active_rows = is_portrait ? eff_w : eff_h;
    if (active_rows > WFM2_MAX_ROWS) {
        active_rows = WFM2_MAX_ROWS;
    }
    uint8_t peak_ire = 0u;
    uint8_t floor_ire = 100u;

    for (uint32_t i = 0u; i < WFM2_MASK_BYTES; ++i) {
        wf->clip_mask[i] = 0u;
        wf->crush_mask[i] = 0u;
    }

    for (uint32_t c = 0u; c < WFM2_COLS; ++c) {
        uint8_t cnt[WFM2_BINS];
        for (uint32_t b = 0u; b < WFM2_BINS; ++b) {
            cnt[b] = 0u;
        }
        uint32_t c_clip = 0u;
        uint32_t c_crush = 0u;

        if (is_portrait == 0u) {
            uint32_t pos_q5 = (eff_w > 1u)
                ? (uint32_t)(((uint64_t)(c * (eff_w - 1u) * 32u + 23u) * 0x0572620bu) >> 32)
                : 0u;
            uint32_t idx0 = pos_q5 >> 5;
            uint32_t w1 = pos_q5 & 31u;
            uint32_t w0 = 32u - w1;
            uint32_t sx_a = x0 + idx0;
            uint32_t sx_b = (w1 != 0u && idx0 + 1u < eff_w) ? (sx_a + 1u) : sx_a;
            const uint16_t *cell_a = smap + y0 * x_size + sx_a;
            const uint16_t *cell_b = smap + y0 * x_size + sx_b;
            for (uint32_t r = 0u; r < active_rows; ++r) {
                uint32_t ra = *cell_a;
                uint32_t rb = *cell_b;
                cell_a += x_size;
                cell_b += x_size;
                uint32_t raw = (w0 * ra + w1 * rb + 16u) >> 5;
                uint32_t raw_dom = (w0 >= w1) ? ra : rb;
                uint32_t ire = smap_to_ire(raw, scale);
                if (ire > peak_ire) peak_ire = (uint8_t)ire;
                if (ire < floor_ire) floor_ire = (uint8_t)ire;
                if (ire >= 100u || raw_dom >= OPD_CLIP_RAW) c_clip = 1u;
                if (ire <= 2u) c_crush = 1u;
                cnt[ire_to_bin89(ire)]++;
            }
        } else {
            uint32_t sc = (orient == WFM2_ORIENT_PORTRAIT_CW90) ? (WFM2_COLS - 1u - c) : c;
            uint32_t pos_q5 = (eff_h > 1u)
                ? (uint32_t)(((uint64_t)(sc * (eff_h - 1u) * 32u + 23u) * 0x0572620bu) >> 32)
                : 0u;
            uint32_t idx0 = pos_q5 >> 5;
            uint32_t w1 = pos_q5 & 31u;
            uint32_t w0 = 32u - w1;
            uint32_t sy_a = y0 + idx0;
            uint32_t sy_b = (w1 != 0u && idx0 + 1u < eff_h) ? (sy_a + 1u) : sy_a;
            const uint16_t *row_a = smap + sy_a * x_size + x0;
            const uint16_t *row_b = smap + sy_b * x_size + x0;
            for (uint32_t r = 0u; r < active_rows; ++r) {
                uint32_t rx = (eff_w <= WFM2_MAX_ROWS)
                    ? r
                    : (uint32_t)(((uint64_t)(r * (eff_w - 1u) + 14u) * 0x08d3dcb1u) >> 32);
                uint32_t ra = row_a[rx];
                uint32_t rb = row_b[rx];
                uint32_t raw = (w0 * ra + w1 * rb + 16u) >> 5;
                uint32_t raw_dom = (w0 >= w1) ? ra : rb;
                uint32_t ire = smap_to_ire(raw, scale);
                if (ire > peak_ire) peak_ire = (uint8_t)ire;
                if (ire < floor_ire) floor_ire = (uint8_t)ire;
                if (ire >= 100u || raw_dom >= OPD_CLIP_RAW) c_clip = 1u;
                if (ire <= 2u) c_crush = 1u;
                cnt[ire_to_bin89(ire)]++;
            }
        }

        if (c_clip != 0u) {
            wf->clip_mask[c >> 3u] |= (uint8_t)(1u << (c & 7u));
            flags |= (uint8_t)WFM2_FLAG_CLIP_HI;
        }
        if (c_crush != 0u) {
            wf->crush_mask[c >> 3u] |= (uint8_t)(1u << (c & 7u));
            flags |= (uint8_t)WFM2_FLAG_CRUSH_LO;
        }

        uint8_t *stream = wf->col_stream[c];
        for (uint32_t i = 0u; i < WFM2_COL_BYTES; ++i) {
            stream[i] = 0u;
        }
        uint32_t bit = 0u;
        for (uint32_t b = 0u; b < WFM2_BINS; ++b) {
            uint32_t n = cnt[b];
            while (n != 0u) {
                stream[bit >> 3u] |= (uint8_t)(1u << (bit & 7u));
                ++bit;
                --n;
            }
            ++bit;
        }
    }

    uint32_t next_pub = s->pub_seq + 1u;
    wf->magic = WFM2_MAGIC;
    wf->seq = (uint16_t)next_pub;
    wf->cols = (uint8_t)WFM2_COLS;
    wf->bins = (uint8_t)WFM2_BINS;
    wf->flags = flags;
    wf->active_rows = (uint8_t)active_rows;
    wf->col_start = 0u;
    wf->col_end = (uint8_t)WFM2_COLS;
    wf->peak_ire = peak_ire;
    wf->floor_ire = floor_ire;
    wf->aspect_id = aspect_id;
    wf->orient = (uint8_t)orient;

    __atomic_store_n(&s->slot_seq[next_idx], sseq + 2u, __ATOMIC_RELEASE);
    __atomic_store_n(&s->active_idx, next_idx, __ATOMIC_RELEASE);
    __atomic_store_n(&s->pub_seq, next_pub, __ATOMIC_RELEASE);
}

uint32_t wfm2_cp_override_vsync_arm(uint32_t native_arm) {
    if (native_arm != 0u) {
        return native_arm;
    }
    if (*(const volatile uint32_t *)(uintptr_t)VFX_HIST_CONT_VA == 1u
        && *(const volatile uint32_t *)(uintptr_t)VFX_HIST_INTERLACE_VA == 0u) {
        return 1u;
    }
    return 0u;
}

void wfm2_cp_pack_notify(const uint16_t *y_src, uint8_t *pkt_base) {
    volatile uint16_t *y_dst = (volatile uint16_t *)(pkt_base + 0x0au);
    for (uint32_t i = 0u; i < 128u; ++i) {
        y_dst[i] = y_src[i];
    }

    uint8_t *tail = pkt_base + 0x10au;
    struct wfm2_cp_state *s = wfm2_state();

    if (*(const volatile uint32_t *)(uintptr_t)OPD_RUN_STATE_VA != 2u) {
        s->stale_ticks = WFM2_STALE_MAX + 1u;
        zero_u16(tail, WFM2_NOTIFY_AUX_CAP / 2u);
        return;
    }

    uint32_t cur_pub = __atomic_load_n(&s->pub_seq, __ATOMIC_ACQUIRE);
    if (cur_pub == 0u) {
        zero_u16(tail, WFM2_NOTIFY_AUX_CAP / 2u);
        return;
    }

    if (cur_pub == s->last_seen_seq) {
        if (s->stale_ticks <= WFM2_STALE_MAX) {
            s->stale_ticks++;
        }
    } else {
        s->last_seen_seq = cur_pub;
        s->stale_ticks = 0u;
    }

    if (s->stale_ticks > WFM2_STALE_MAX) {
        zero_u16(tail, WFM2_NOTIFY_AUX_CAP / 2u);
        return;
    }

    uint32_t copied = 0u;
    for (uint32_t attempt = 0u; attempt < 3u; ++attempt) {
        uint32_t idx = __atomic_load_n(&s->active_idx, __ATOMIC_ACQUIRE) & 1u;
        uint32_t sq1 = __atomic_load_n(&s->slot_seq[idx], __ATOMIC_ACQUIRE);
        if ((sq1 & 1u) != 0u || sq1 == 0u) {
            continue;
        }
        const volatile uint16_t *src = (const volatile uint16_t *)(const void *)&s->slots[idx];
        volatile uint16_t *dst = (volatile uint16_t *)tail;
        for (uint32_t i = 0u; i < sizeof(struct wfm2_wire_frame) / 2u; ++i) {
            dst[i] = src[i];
        }
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        uint32_t sq2 = __atomic_load_n(&s->slot_seq[idx], __ATOMIC_ACQUIRE);
        if (sq1 == sq2) {
            copied = 1u;
            break;
        }
    }

    if (copied != 0u) {
        zero_u16(tail + sizeof(struct wfm2_wire_frame),
                 (WFM2_NOTIFY_AUX_CAP - sizeof(struct wfm2_wire_frame)) / 2u);
    } else {
        zero_u16(tail, WFM2_NOTIFY_AUX_CAP / 2u);
    }
}
