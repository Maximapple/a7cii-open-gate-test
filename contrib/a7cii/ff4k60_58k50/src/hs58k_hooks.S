.syntax unified
.arch armv7-a
.thumb
.section .text.k58_hooks,"ax",%progbits

/* Alias only descriptor-template lookup/default factors. The real request,
 * imager key, sensor history and generated inline configurations stay 0882. */
.global k58_main_descriptor_bridge
.type k58_main_descriptor_bridge,%function
.thumb_func
k58_main_descriptor_bridge:
    ldr r1,[r0]
    movw r2,#0x882
    cmp r1,r2
    it eq
    moveq.w r1,#0x880
    movw r2,#0x5020
    ldr pc,=0x2731ff
.size k58_main_descriptor_bridge,.-k58_main_descriptor_bridge

.global k58_defaults_bridge
.type k58_defaults_bridge,%function
.thumb_func
k58_defaults_bridge:
    movw r1,#0x882
    cmp r0,r1
    it eq
    moveq.w r0,#0x880
    movw r1,#0x5020
    ldr pc,=0x273a43
.size k58_defaults_bridge,.-k58_defaults_bridge

/* Original logging-only flags table has thirty entries. Map the appended
 * index to its 0880 parent before replaying the original pointer load. */
.global k58_log_index_bridge
.type k58_log_index_bridge,%function
.thumb_func
k58_log_index_bridge:
    cmp r0,#30
    it eq
    moveq r0,#9
    ldr r1,=0x12112c0
    ldr pc,=0x98d7e1
.size k58_log_index_bridge,.-k58_log_index_bridge

/* Serve the dynamically built 624-byte ZafSgcTable for 0x0882 (flip=[0,0])
 * at cp_LookupZafSgcTable (0x2736B8) so both CamCore and ZpdPre accept 0x0882. */
.global k58_zaf_table_bridge
.type k58_zaf_table_bridge,%function
.thumb_func
k58_zaf_table_bridge:
    ldr r1,[r0]
    movw r2,#0x882
    cmp r1,r2
    beq 1f
    movw r2,#0x501f
    ldr pc,=0x2736bf
1:  ldrb r2,[r0,#8]
    ldrb r3,[r0,#9]
    orrs r2,r2,r3
    beq 2f
    movs r0,#0
    bx lr
2:  b.w k58_zaf_sgc_table_ptr
.size k58_zaf_table_bridge,.-k58_zaf_table_bridge

/* 0882 has full-width 7008 readout with r01=03. Restore only the native
 * 0880 correlator profile; no geometry, AF threshold or OSD modification. */
.macro k58_e2_alias name,continuation
.global \name
.type \name,%function
.thumb_func
\name:
    movw r12,#0x882
    cmp r0,r12
    it eq
    moveq.w r0,#0x880
    push {r4-r7,lr}
    add r7,sp,#12
    ldr pc,=\continuation
.size \name,.-\name
.endm
k58_e2_alias k58_zpd_range_bridge,0xa3bc49

/* Only mode classification is aliased; the original encoded mode is not
 * stored by these native functions. Keep the caller's dimensions intact. */
.macro k58_e3_alias name,continuation
.global \name
.type \name,%function
.thumb_func
\name:
    movw r12,#0x882
    cmp r1,r12
    it eq
    moveq.w r1,#0x880
    push {r4-r7,lr}
    add r7,sp,#12
    ldr pc,=\continuation
.size \name,.-\name
.endm
k58_e3_alias k58_upm_mode_bridge,0x4e7859
k58_e3_alias k58_upm_check_bridge,0xb314b5
/* 0x0882 ARFOCUS Focus Map window: align to native 4K [3,2,74,41] inset and
 * spatially matched ZPD sub-grid (also fixes left=448 right-edge overflow).
 * Only touches ARFOCUS DSP descriptor; AF/D_AF/RT:ZPD/Z73 are untouched. */
.global k58_arfocus_window_bridge
.type k58_arfocus_window_bridge,%function
.thumb_func
k58_arfocus_window_bridge:
    b.w k58_arfocus_window_impl
.size k58_arfocus_window_bridge,.-k58_arfocus_window_bridge

.global k58_arfocus_orig_call
.type k58_arfocus_orig_call,%function
.thumb_func
k58_arfocus_orig_call:
    push {r4-r7,lr}
    add r7,sp,#12
    ldr pc,=0xa45235
.size k58_arfocus_orig_call,.-k58_arfocus_orig_call

/* 0x0882 SLVS-EC ESD safeguard at 0x3991B4: in active 0x0882 only, skip
 * synchronous backup stall (0x5F4144) and ESD null-deref crash (0x3991B8) so
 * cumulative H=420 RX0 (~0.06/chk) never trips reboot on long recordings (>75s)
 * when g_slvsec_esd_crash_en==1. All other modes run stock path untouched. */
.global k58_slvsec_policy_bridge
.type k58_slvsec_policy_bridge,%function
.thumb_func
k58_slvsec_policy_bridge:
    ldr r0,=0x0174012c
    ldr r0,[r0]
    movw r1,#0x882
    cmp r0,r1
    beq 1f
    ldr r0,=0x5f4144
    blx r0
    ldr pc,=0x3991b9
1:  ldr pc,=0x3991bd
.size k58_slvsec_policy_bridge,.-k58_slvsec_policy_bridge
.ltorg
