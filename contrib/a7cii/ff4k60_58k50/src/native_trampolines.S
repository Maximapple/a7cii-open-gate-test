/* Thumb -> ARM32 interworking trampolines for native CP heap allocator. */
.syntax unified
.arch armv7-a
.thumb
.section .text.native_trampolines,"ax",%progbits

.global k60_native_alloc
.type k60_native_alloc,%function
.thumb_func
k60_native_alloc:
    movw r12, #0x8aec
    movt r12, #0x0061
    bx r12
.size k60_native_alloc, .-k60_native_alloc

.global k60_native_free
.type k60_native_free,%function
.thumb_func
k60_native_free:
    movw r12, #0x8b8c
    movt r12, #0x0061
    bx r12
.size k60_native_free, .-k60_native_free
.section .note.GNU-stack,"",%progbits
