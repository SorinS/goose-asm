// hello.s: main calls the C library's puts (through the PLT: CALL26), with
// the string's address made by adrp and add (ADR_PREL_PG_HI21 and
// ADD_ABS_LO12_NC).
	.text
	.globl	main
	.type	main, %function
main:
	stp	x29, x30, [sp, #-16]!
	mov	x29, sp
	adrp	x0, msg
	add	x0, x0, :lo12:msg
	bl	puts
	mov	w0, #0
	ldp	x29, x30, [sp], #16
	ret
	.size	main, .-main

	.section .rodata
msg:	.asciz	"hello from goose-asm"

	.section .note.GNU-stack,"",@progbits
