// The function shapes of the AArch64 unwinding tests (run-macho.sh), with
// the .cfi_* directives that describe them; with the directives taken out
// they are the shapes --cfi follows, and --cfi gives these directives for
// all but gg_clang (which has clang's, for compact unwind information).
// Each calls cb with its first argument, which throws past 100, and changes
// the callee-saved registers it saved before it does. (No paciasp: a frame
// that signs its return address did not unwind on macOS for arm64, the
// walk stopping at it; the object cases hold that shape's bytes to GNU
// as's and llvm-mc's.)
	.text
	.globl	gg_framed
	.p2align	2
gg_framed:				// cb(a) + b, x19-x22 saved
	.cfi_startproc
	stp	x29, x30, [sp, #-48]!
	.cfi_def_cfa_offset 48
	.cfi_offset 29, -48
	.cfi_offset 30, -40
	mov	x29, sp
	.cfi_def_cfa 29, 48
	stp	x19, x20, [sp, #16]
	.cfi_offset 19, -32
	.cfi_offset 20, -24
	stp	x21, x22, [sp, #32]
	.cfi_offset 21, -16
	.cfi_offset 22, -8
	mov	x19, x1
	mov	x20, #0x2020
	mov	x21, #0x2121
	mov	x22, #0x2222
	bl	cb
	add	x0, x0, x19
	ldp	x21, x22, [sp, #32]
	.cfi_restore 21
	.cfi_restore 22
	ldp	x19, x20, [sp, #16]
	.cfi_restore 19
	.cfi_restore 20
	ldp	x29, x30, [sp], #48
	.cfi_def_cfa 31, 0
	.cfi_restore 29
	.cfi_restore 30
	ret
	.cfi_endproc

	.globl	gg_epi_mid
	.p2align	2
gg_epi_mid:				// a over 1000: a; else cb(a) + 1; an epilogue in the middle
	.cfi_startproc
	stp	x29, x30, [sp, #-32]!
	.cfi_def_cfa_offset 32
	.cfi_offset 29, -32
	.cfi_offset 30, -24
	mov	x29, sp
	.cfi_def_cfa 29, 32
	str	x19, [sp, #16]
	.cfi_offset 19, -16
	mov	x19, x0
	cmp	x0, #1000
	b.le	1f
	.cfi_remember_state
	ldr	x19, [sp, #16]
	.cfi_restore 19
	ldp	x29, x30, [sp], #32
	.cfi_def_cfa 31, 0
	.cfi_restore 29
	.cfi_restore 30
	ret
	.cfi_restore_state
1:	mov	x19, #0x1919
	bl	cb
	add	x0, x0, #1
	ldr	x19, [sp, #16]
	.cfi_restore 19
	ldp	x29, x30, [sp], #32
	.cfi_def_cfa 31, 0
	.cfi_restore 29
	.cfi_restore 30
	ret
	.cfi_endproc

	.globl	gg_fp_locals
	.p2align	2
gg_fp_locals:				// cb(a) + (long)d, d8 and d9 saved, locals below them
	.cfi_startproc
	stp	x29, x30, [sp, #-32]!
	.cfi_def_cfa_offset 32
	.cfi_offset 29, -32
	.cfi_offset 30, -24
	mov	x29, sp
	.cfi_def_cfa 29, 32
	stp	d8, d9, [sp, #16]
	.cfi_offset 72, -16
	.cfi_offset 73, -8
	sub	sp, sp, #16
	fmov	d8, d0
	fmov	d9, #3.0
	str	x0, [sp, #8]
	bl	cb
	fcvtzs	x1, d8
	add	x0, x0, x1
	add	sp, sp, #16
	ldp	d8, d9, [sp, #16]
	.cfi_restore 72
	.cfi_restore 73
	ldp	x29, x30, [sp], #32
	.cfi_def_cfa 31, 0
	.cfi_restore 29
	.cfi_restore 30
	ret
	.cfi_endproc

	.globl	gg_tail
	.p2align	2
gg_tail:				// cb2(cb(a)): a tail call after the epilogue
	.cfi_startproc
	stp	x29, x30, [sp, #-16]!
	.cfi_def_cfa_offset 16
	.cfi_offset 29, -16
	.cfi_offset 30, -8
	mov	x29, sp
	.cfi_def_cfa 29, 16
	bl	cb
	ldp	x29, x30, [sp], #16
	.cfi_def_cfa 31, 0
	.cfi_restore 29
	.cfi_restore 30
	b	cb2
	.cfi_endproc

	.globl	gg_nofp
	.p2align	2
gg_nofp:				// cb(a) + a, no frame pointer
	.cfi_startproc
	stp	x19, x30, [sp, #-16]!
	.cfi_def_cfa_offset 16
	.cfi_offset 19, -16
	.cfi_offset 30, -8
	mov	x19, x0
	bl	cb
	add	x0, x0, x19
	ldp	x19, x30, [sp], #16
	.cfi_def_cfa_offset 0
	.cfi_restore 19
	.cfi_restore 30
	ret
	.cfi_endproc

	.globl	gg_clang
	.p2align	2
gg_clang:				// cb(a) + 2, clang's frame and directives
	.cfi_startproc
	stp	x22, x21, [sp, #-48]!
	stp	x20, x19, [sp, #16]
	stp	x29, x30, [sp, #32]
	add	x29, sp, #32
	.cfi_def_cfa w29, 16
	.cfi_offset w30, -8
	.cfi_offset w29, -16
	.cfi_offset w19, -24
	.cfi_offset w20, -32
	.cfi_offset w21, -40
	.cfi_offset w22, -48
	mov	x19, #0x1919
	mov	x20, #0x2020
	mov	x21, #0x2121
	mov	x22, #0x2222
	bl	cb
	add	x0, x0, #2
	ldp	x29, x30, [sp, #32]
	ldp	x20, x19, [sp, #16]
	ldp	x22, x21, [sp], #48
	ret
	.cfi_endproc

	.globl	gg_sub_frame
	.p2align	2
gg_sub_frame:				// cb(a) + 3, the frame made by sub sp
	.cfi_startproc
	sub	sp, sp, #64
	.cfi_def_cfa_offset 64
	stp	x29, x30, [sp, #48]
	.cfi_offset 29, -16
	.cfi_offset 30, -8
	add	x29, sp, #48
	.cfi_def_cfa 29, 16
	str	x0, [sp, #8]
	bl	cb
	add	x0, x0, #3
	ldp	x29, x30, [sp, #48]
	.cfi_def_cfa 31, 64
	.cfi_restore 29
	.cfi_restore 30
	add	sp, sp, #64
	.cfi_def_cfa_offset 0
	ret
	.cfi_endproc
