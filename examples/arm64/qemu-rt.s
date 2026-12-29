// qemu-rt.s: a bare-metal runtime for QEMU's virt machine, so that the
// examples link and run where no AArch64 Linux is at hand (qemu.sh): _start
// (FP/SIMD on, a stack, main, exit), and puts, strcmp and exit, the first
// and last by Arm semihosting (hlt #0xf000).
	.text
	.globl	_start
_start:
	mov	x0, #(3 << 20)
	msr	s3_0_c1_c0_2, x0	// CPACR_EL1.FPEN: FP and SIMD at EL1
	isb
	adrp	x0, stack_top
	add	x0, x0, :lo12:stack_top
	mov	sp, x0
	bl	main
	b	exit

// void exit(int): SYS_EXIT with ADP_Stopped_ApplicationExit and the code
	.globl	exit
	.type	exit, %function
exit:
	adrp	x1, block
	add	x1, x1, :lo12:block
	mov	w2, w0
	str	x2, [x1, #8]
	mov	w0, #0x18
	hlt	#0xf000
1:	b	1b

// int puts(const char *): the string and a newline, by SYS_WRITE0
	.globl	puts
	.type	puts, %function
puts:
	mov	x1, x0
	mov	w0, #4
	hlt	#0xf000
	adrp	x1, nl
	add	x1, x1, :lo12:nl
	mov	w0, #4
	hlt	#0xf000
	mov	w0, #0
	ret

// int strcmp(const char *, const char *)
	.globl	strcmp
	.type	strcmp, %function
strcmp:
1:	ldrb	w2, [x0], #1
	ldrb	w3, [x1], #1
	cmp	w2, w3
	b.ne	2f
	cbnz	w2, 1b
2:	sub	w0, w2, w3
	ret

	.section .rodata
nl:	.asciz	"\n"

	.data
	.p2align 3
block:	.xword	0x20026, 0

	.bss
	.p2align 4
	.skip	65536
stack_top:
