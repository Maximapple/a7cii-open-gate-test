/*
 * RAM-only Waveform V2 CP hook trampolines for Sony ILCE-7CM2 (A7C II, 2.01).
 *
 * Linked directly into the unreferenced 4 KB pure-zero page 0x00D02000..0x00D03000
 * (0 nonzero bytes, 0 literal/movw/movt refs in stock cpapp-b.bin). All 5 hook sites sit
 * within +/-11.29 MB of 0x00D02000 (inside Thumb-2 B.W/BL +/-16 MB), requiring ZERO veneers:
 *
 *   1. 0x0030398C (BL,  old 85f8e847: strb.w r4, [r5, #0x7e8]) -> wfm2_cp_opd_publish_hook
 *   2. 0x00BC7544 (B.W, old 45ea0104: orr.w  r4, r5, r1)       -> wfm2_cp_vsync_arm_hook
 *   3. 0x006D242A (BL,  old 99f8cd01: ldrb.w r0, [sb, #0x1cd]) -> wfm2_cp_vdf_div_hook
 *   4. 0x001B8106 (B.W, old 0bf10a01: add.w  r1, fp, #0xa)     -> wfm2_cp_notify_hook
 *   5. 0x004B3AC6 (B.W, old 25f07040: bic    r0, r5, #0xf0000000) -> wfm2_cp_orient_rx_hook
 */
.syntax unified
.arch armv7-a
.thumb

/* 1. OPD frame publish hook at 0x0030398C (BL, replaces: strb.w r4, [r5, #0x7e8]) */
.section .text.wfm2_cp_opd_publish_hook,"ax",%progbits
.balign 4
.global wfm2_cp_opd_publish_hook
.type wfm2_cp_opd_publish_hook,%function
.thumb_func
wfm2_cp_opd_publish_hook:
    strb.w  r4, [r5, #0x7e8]
    push    {r0, r1, r2, r3, ip, lr}
    mov     r0, r5
    bl      wfm2_cp_on_opd_publish
    pop     {r0, r1, r2, r3, ip, pc}

/* 2. VFXMIX0 VSYNC progressive arm hook at 0x00BC7544 (B.W, replaces: orr.w r4, r5, r1) */
.section .text.wfm2_cp_vsync_arm_hook,"ax",%progbits
.balign 4
.global wfm2_cp_vsync_arm_hook
.type wfm2_cp_vsync_arm_hook,%function
.thumb_func
wfm2_cp_vsync_arm_hook:
    push    {r0, r1, r2, r3, ip, lr}
    orr.w   r0, r5, r1
    bl      wfm2_cp_override_vsync_arm
    mov     r4, r0
    pop     {r0, r1, r2, r3, ip, lr}
    ldr.w   pc, 1f
    .balign 4
1:  .word   0x00bc7549

/* 3. VDF histogram divider clamp hook at 0x006D242A (BL, replaces: ldrb.w r0, [sb, #0x1cd]) */
.section .text.wfm2_cp_vdf_div_hook,"ax",%progbits
.balign 4
.global wfm2_cp_vdf_div_hook
.type wfm2_cp_vdf_div_hook,%function
.thumb_func
wfm2_cp_vdf_div_hook:
    cmp     r5, #2
    it      hi
    movhi   r5, #2
    ldrb.w  r0, [sb, #0x1cd]
    bx      lr

/* 4. LiveView histogram notify pack hook at 0x001B8106 (B.W, replaces: add.w r1, fp, #0xa) */
.section .text.wfm2_cp_notify_hook,"ax",%progbits
.balign 4
.global wfm2_cp_notify_hook
.type wfm2_cp_notify_hook,%function
.thumb_func
wfm2_cp_notify_hook:
    mov     r1, fp
    bl      wfm2_cp_pack_notify
    ldr.w   pc, 1f
    .balign 4
1:  .word   0x001b811b

/* 5. CP queue 0x90030001 early AP->CP orientation (0xe8 "WFMO") intercept at 0x004B3AC6 */
.section .text.wfm2_cp_orient_rx_hook,"ax",%progbits
.balign 4
.global wfm2_cp_orient_rx_hook
.type wfm2_cp_orient_rx_hook,%function
.thumb_func
wfm2_cp_orient_rx_hook:
    ldrb    r0, [r6]
    cmp     r0, #0xe8
    bne     1f
    push    {r1, r2, r3, r4, ip, lr}
    mov     r0, r6
    mov     r1, r5
    bl      wfm2_cp_on_orient_msg
    cmp     r0, #0
    pop     {r1, r2, r3, r4, ip, lr}
    beq     1f
    ldr.w   pc, 2f
1:
    bic     r0, r5, #0xf0000000
    ldr.w   pc, 3f
    .balign 4
2:  .word   0x004b3b37          /* native free-msg + loop */
3:  .word   0x004b3acb          /* 0x004b3ac6 + 4 | 1 */

.section .note.GNU-stack,"",%progbits
