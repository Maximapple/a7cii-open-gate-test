/*
 * Runtime environment table for 100% RAM-only, ASLR-independent Waveform V2 AP module
 * on Sony ILCE-7CM2 (A7C II, 2.01). Zero hardcoded appFw.so bases, zero PH[28..29] flash
 * edits, zero UXC flash edits.
 *
 * Control is exposed via two volatile RAM words inside wfm2_ap_env:
 *   - enable_waveform:   0 = Waveform V2 ON (default when loaded), 1 = stock histogram
 *   - enable_level_hist: 0 = Level Overlay OFF (default), 1 = ON (LCD & EVF)
 */
#ifndef WFM2_AP_RAM_ENV_H
#define WFM2_AP_RAM_ENV_H

#include <stddef.h>
#include <stdint.h>

#define WFM2_AP_ENV_MAGIC   0x31454657u /* "WFE1" little-endian */
#define WFM2_AP_ENV_VERSION 1u

struct ux_vec2 {
    float x;
    float y;
};

struct stella_ccolor {
    uint64_t opaque;
};

struct wfm2_ap_env {
    uint32_t magic;                      /* 0x00: WFM2_AP_ENV_MAGIC */
    uint32_t version;                    /* 0x04: WFM2_AP_ENV_VERSION */
    volatile uint32_t enable_waveform;   /* 0x08: 0 = Waveform ON (default), 1 = stock histogram */
    volatile uint32_t enable_level_hist; /* 0x0C: 0 = Level OFF (default), 1 = Level ON */

    /* Resolved runtime pointers (filled with appFw_base + verified A7C II 2.01 offset) */
    const volatile uint32_t *direction_ptr; /* 0x10: appFw_base + 0x07F612C8 */
    const volatile uint32_t *mapping_ptr;   /* 0x18: appFw_base + 0x07E670D8 */
    void *native_setup_cont;                /* 0x20: appFw_base + 0x017E93F0 */
    void *native_update_cont;               /* 0x28: appFw_base + 0x017E94C8 */

    /* 11 resolved stock PLT function pointers */
    void *(*plt_memcpy)(void *dst, const void *src, size_t len);                      /* 0x30 */
    void (*plt_init_sprite)(void *widget, void *sprite, uint16_t rect_count);         /* 0x38 */
    void (*plt_vec2_init)(struct ux_vec2 *out, float x, float y);                     /* 0x40 */
    void (*plt_set_rect_pos)(void *sprite, uint16_t idx, const struct ux_vec2 *pos);  /* 0x48 */
    void (*plt_set_rect_size)(void *sprite, uint16_t idx, float w, float h);          /* 0x50 */
    void (*plt_ccolor_init)(struct stella_ccolor *out, uint8_t r, uint8_t g,
                            uint8_t b, uint8_t a);                                    /* 0x58 */
    void (*plt_set_rect_color)(void *sprite, uint16_t idx,
                               const struct stella_ccolor *color);                    /* 0x60 */
    int  (*plt_osal_alloc)(uint32_t qid, void **out, uint32_t size, uint32_t flags);  /* 0x68 */
    int  (*plt_osal_send)(uint32_t qid, void *msg);                                   /* 0x70 */
    int  (*plt_osal_free)(uint32_t qid, void *msg);                                   /* 0x78 */
    void (*plt_osal_set_src)(void *msg, uint32_t src);                                /* 0x80 */

    /* Epilogues required on A7C II 2.01 (restore callee-saved regs & pop frame) */
    void *lcd_epilogue;                                                               /* 0x88: appFw_base + 0x020E39B0 */
    void *evf_epilogue;                                                               /* 0x90: appFw_base + 0x020F45B0 */
};

_Static_assert(__builtin_offsetof(struct wfm2_ap_env, enable_waveform) == 0x08u, "enable_waveform offset");
_Static_assert(__builtin_offsetof(struct wfm2_ap_env, enable_level_hist) == 0x0cu, "enable_level_hist offset");
_Static_assert(__builtin_offsetof(struct wfm2_ap_env, native_setup_cont) == 0x20u, "native_setup_cont offset");
_Static_assert(__builtin_offsetof(struct wfm2_ap_env, native_update_cont) == 0x28u, "native_update_cont offset");
_Static_assert(__builtin_offsetof(struct wfm2_ap_env, lcd_epilogue) == 0x88u, "lcd_epilogue offset");
_Static_assert(__builtin_offsetof(struct wfm2_ap_env, evf_epilogue) == 0x90u, "evf_epilogue offset");
_Static_assert(sizeof(struct wfm2_ap_env) == 0x98u, "wfm2_ap_env size");

extern struct wfm2_ap_env g_wfm2_ap_env __attribute__((visibility("hidden")));

#endif
