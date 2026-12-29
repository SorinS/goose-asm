// abs.s: a position-dependent program: an address built by movz and movk
// (MOVW_UABS_G0_NC to G3) and one read from a table of absolute addresses
// (ABS64). Link with -no-pie.
	.text
	.globl	main
	.type	main, %function
main:
	stp	x29, x30, [sp, #-16]!
	mov	x29, sp
	movz	x0, #:abs_g3:first
	movk	x0, #:abs_g2_nc:first
	movk	x0, #:abs_g1_nc:first
	movk	x0, #:abs_g0_nc:first
	bl	puts
	adrp	x0, ptrs
	ldr	x0, [x0, :lo12:ptrs]
	bl	puts
	mov	w0, #0
	ldp	x29, x30, [sp], #16
	ret
	.size	main, .-main

	.section .rodata
first:	.asciz	"abs: an address from movz and movk"
second:	.asciz	"abs: a 64-bit address"

	.data
	.p2align 3
ptrs:	.xword	second

	.section .note.GNU-stack,"",@progbits
