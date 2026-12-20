/*
 * Optional one-shot ARM-mode MMU unlock stub for RAM-only Waveform V2 on ILCE-7CM2 2.01.
 * Placed in pure-zero unreferenced tail @ 0x00C2FA00..0x00C2FA78 (120 B; 0 nonzero,
 * 0 literal/movw/movt refs; disjoint from hdmi32_pro 0x00C2F410..0x00C2F600,
 * desqueeze_af 0x00C2F620..0x00C2F920, and ddxbase 0x00C2FF40..0x00C30000).
 *
 * Calls stock SOLID mmu_map:
 *   mmu_map(ctx=0x01A93D44, va=0x00D02000, size=0x1000, pa=0x00D02000,
 *           attr=0x0F (RX, XN=0), tlbi=1, domain_or_ttb=-1)
 *
 * OFFLINE-EMULATED ONLY — not yet tested on physical Cortex-A9 MPCore hardware.
 */
.syntax unified
.arch armv7-a
.arm

.section .text.wfm2_cp_mmu_unlock_stub,"ax",%progbits
.balign 4
.global wfm2_cp_mmu_unlock_stub
.type wfm2_cp_mmu_unlock_stub,%function
wfm2_cp_mmu_unlock_stub:
    push    {r4, lr}
    sub     sp, sp, #16
    movw    r0, #0x000f         /* attr = 0x0F (RX, XN=0, cacheable) */
    movs    r1, #1              /* tlbi = 1 */
    mvn     r2, #0              /* ttb = -1 (update all 4 secondary TTBs) */
    str     r0, [sp, #0]
    str     r1, [sp, #4]
    str     r2, [sp, #8]
    movw    r0, #0x3d44
    movt    r0, #0x01a9         /* ctx = 0x01A93D44 */
    movw    r1, #0x2000
    movt    r1, #0x00d0         /* va = 0x00D02000 */
    mov     r2, #0x1000         /* size = 0x1000 */
    mov     r3, r1              /* pa = 0x00D02000 */
    ldr     r4, 1f
    blx     r4
    movs    r1, #0
    mcr     p15, 0, r1, c7, c5, 0   /* ICIALLU */
    mcr     p15, 0, r1, c7, c5, 6   /* BPIALL */
    dsb     sy
    isb     sy
    add     sp, sp, #16
    pop     {r4, pc}
    .balign 4
1:  .word   0x0061a81c          /* stock mmu_map (ARM) */

.section .note.GNU-stack,"",%progbits
