/*
 * RAM-only, position-independent AArch64 hooks for Waveform V2 & Histogram Level Overlay
 * on Sony ILCE-7CM2 (A7C II, 2.01). Zero hardcoded ASLR bases, zero flash edits, zero LSE atomics.
 *
 * Hook sites on A7C II 2.01 appFw.so (reached via 5x16 B indirect relays in PH[0] tail
 * @ 0x051A6D80..0x051A6DD0, inside 769 B pure-zero mapped RX tail 0x051A6CFF..0x051A7000,
 * disjoint from cineei2 ending at 0x051A6D00):
 *   - 0x034F384C (BL -> br x16): wfm2_ap_on_notify       (preserves LR = 0x034F3850)
 *   - 0x017E93EC (B  -> br x16): wfm2_ap_setup_entry     (cont = env.native_setup_cont)
 *   - 0x017E94C4 (B  -> br x16): wfm2_ap_update_entry    (cont = env.native_update_cont)
 *   - 0x020E39D0 (B  -> br x16): wfm2_lcd_hist_disp_hook (5-col table, x19 - x0 == 30; jumps to env.lcd_epilogue)
 *   - 0x020F4604 (B  -> br x16): wfm2_evf_hist_disp_hook (8-col table, w1 == 5; jumps to env.evf_epilogue)
 */
.text

/* Fixed entry vector table at offset 0x00 of flat image for easy loader discovery. */
.section .text.wfm2_entry_vec, "ax", %progbits
.balign 8
.global wfm2_entry_vec
wfm2_entry_vec:
    b   wfm2_ap_on_notify         /* +0x00 */
    b   wfm2_ap_setup_entry       /* +0x04 */
    b   wfm2_ap_update_entry      /* +0x08 */
    b   wfm2_lcd_hist_disp_hook   /* +0x0C */
    b   wfm2_evf_hist_disp_hook   /* +0x10 */
    b   wfm2_ap_get_env           /* +0x14 */
.size wfm2_entry_vec, . - wfm2_entry_vec

.section .text.wfm2_ap_get_env, "ax", %progbits
.balign 4
.global wfm2_ap_get_env
.type wfm2_ap_get_env, %function
wfm2_ap_get_env:
    adrp    x0, g_wfm2_ap_env
    add     x0, x0, :lo12:g_wfm2_ap_env
    ret
.size wfm2_ap_get_env, . - wfm2_ap_get_env

/* LCD DISP Histogram visibility column on A7C II 2.01 @ 0x020E39D0 (5-col table, widget 6 -> x19 - x0 == 30).
 * Replaces `ldrb w0, [x19, #3]` (old 600e4039); MUST branch to epilogue 0x020E39B0 (env.lcd_epilogue)
 * which restores x19, x20, x21, x29, x30 and pops 0x30 from sp.
 */
.section .text.wfm2_lcd_hist_disp_hook, "ax", %progbits
.balign 4
.global wfm2_lcd_hist_disp_hook
.type wfm2_lcd_hist_disp_hook, %function
wfm2_lcd_hist_disp_hook:
    sub     x9, x19, x0
    cmp     x9, #30
    b.ne    .Lwfm2_lcd_hist_stock
    adrp    x9, g_wfm2_ap_env
    add     x9, x9, :lo12:g_wfm2_ap_env
    ldr     w10, [x9, #0x0c]     /* env.enable_level_hist */
    cmp     w10, #1
    b.ne    .Lwfm2_lcd_hist_stock
    mov     w0, #1
    ldr     x16, [x9, #0x88]     /* env.lcd_epilogue */
    br      x16
.Lwfm2_lcd_hist_stock:
    ldrb    w0, [x19, #3]
    adrp    x16, g_wfm2_ap_env
    add     x16, x16, :lo12:g_wfm2_ap_env
    ldr     x16, [x16, #0x88]    /* env.lcd_epilogue */
    br      x16
.size wfm2_lcd_hist_disp_hook, . - wfm2_lcd_hist_disp_hook

/* EVF DISP Histogram visibility column on A7C II 2.01 @ 0x020F4604 (8-col table, widget 5 -> w1 == 5).
 * Replaces `add x1, x0, x1, lsl #3` (old 010c018b); MUST branch to epilogue 0x020F45B0 (env.evf_epilogue)
 * which restores x19, x20, x29, x30 and pops 0x20 from sp.
 */
.section .text.wfm2_evf_hist_disp_hook, "ax", %progbits
.balign 4
.global wfm2_evf_hist_disp_hook
.type wfm2_evf_hist_disp_hook, %function
wfm2_evf_hist_disp_hook:
    cmp     w1, #5
    b.ne    .Lwfm2_evf_hist_stock
    adrp    x9, g_wfm2_ap_env
    add     x9, x9, :lo12:g_wfm2_ap_env
    ldr     w10, [x9, #0x0c]     /* env.enable_level_hist */
    cmp     w10, #1
    b.ne    .Lwfm2_evf_hist_stock
    mov     w0, #1
    ldr     x16, [x9, #0x90]     /* env.evf_epilogue */
    br      x16
.Lwfm2_evf_hist_stock:
    add     x1, x0, x1, lsl #3
    ldrb    w0, [x1, #3]
    adrp    x16, g_wfm2_ap_env
    add     x16, x16, :lo12:g_wfm2_ap_env
    ldr     x16, [x16, #0x90]    /* env.evf_epilogue */
    br      x16
.size wfm2_evf_hist_disp_hook, . - wfm2_evf_hist_disp_hook

/* view_histogram_data::setup(this) @ 0x017E93EC.
 * geom_idx [this_data - 0x468]: 0..4 LiveView -> V2; 5..8 Playback Y/R/G/B -> stock.
 */
.section .text.wfm2_ap_setup_entry, "ax", %progbits
.balign 4
.global wfm2_ap_setup_entry
.type wfm2_ap_setup_entry, %function
wfm2_ap_setup_entry:
    sub     x9, x0, #0x468
    ldr     w9, [x9]
    cmp     w9, #4
    b.ls    wfm2_ap_setup_dispatch
    adrp    x16, g_wfm2_ap_env
    add     x16, x16, :lo12:g_wfm2_ap_env
    ldr     x16, [x16, #0x20]    /* env.native_setup_cont */
    stp     x29, x30, [sp, #-0x50]!
    br      x16
.size wfm2_ap_setup_entry, . - wfm2_ap_setup_entry

.section .text.wfm2_native_setup_trampoline, "ax", %progbits
.balign 4
.global wfm2_native_setup_trampoline
.type wfm2_native_setup_trampoline, %function
wfm2_native_setup_trampoline:
    adrp    x16, g_wfm2_ap_env
    add     x16, x16, :lo12:g_wfm2_ap_env
    ldr     x16, [x16, #0x20]    /* env.native_setup_cont */
    stp     x29, x30, [sp, #-0x50]!
    br      x16
.size wfm2_native_setup_trampoline, . - wfm2_native_setup_trampoline

/* view_histogram_data::update(this) @ 0x017E94C4. */
.section .text.wfm2_ap_update_entry, "ax", %progbits
.balign 4
.global wfm2_ap_update_entry
.type wfm2_ap_update_entry, %function
wfm2_ap_update_entry:
    sub     x9, x0, #0x468
    ldr     w9, [x9]
    cmp     w9, #4
    b.ls    wfm2_ap_update_dispatch
    adrp    x16, g_wfm2_ap_env
    add     x16, x16, :lo12:g_wfm2_ap_env
    ldr     x16, [x16, #0x28]    /* env.native_update_cont */
    ldr     x1, [x0, #0x210]
    br      x16
.size wfm2_ap_update_entry, . - wfm2_ap_update_entry

.section .text.wfm2_native_update_trampoline, "ax", %progbits
.balign 4
.global wfm2_native_update_trampoline
.type wfm2_native_update_trampoline, %function
wfm2_native_update_trampoline:
    adrp    x16, g_wfm2_ap_env
    add     x16, x16, :lo12:g_wfm2_ap_env
    ldr     x16, [x16, #0x28]    /* env.native_update_cont */
    ldr     x1, [x0, #0x210]
    br      x16
.size wfm2_native_update_trampoline, . - wfm2_native_update_trampoline

.section .note.GNU-stack, "", %progbits
