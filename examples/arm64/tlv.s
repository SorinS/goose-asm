// tlv.s: a thread-local variable as clang writes one for Darwin: its
// initial value in __DATA,__thread_data, its descriptor in
// __DATA,__thread_vars (the thunk that gives the thread's copy, a key, the
// initial value); tlv_bump reads and writes it through
// ARM64_RELOC_TLVP_LOAD_PAGE21 and ARM64_RELOC_TLVP_LOAD_PAGEOFF12. In
// Apple's syntax, its names with their underscore (no --gprefix).
//
//     goose-asm-arm64 -f macho tlv.s && cc tlv.c tlv.o -o tlv && ./tlv
	.text

// int tlv_bump(void): this thread's tlv_counter + 1, kept in it
	.globl	_tlv_bump
	.p2align	2
_tlv_bump:
	stp	x29, x30, [sp, #-16]!
	mov	x29, sp
	adrp	x0, _tlv_counter@TLVPPAGE
	ldr	x0, [x0, _tlv_counter@TLVPPAGEOFF]
	ldr	x8, [x0]
	blr	x8
	ldr	w8, [x0]
	add	w8, w8, #1
	str	w8, [x0]
	mov	w0, w8
	ldp	x29, x30, [sp], #16
	ret

	.section	__DATA,__thread_data,thread_local_regular
	.p2align	2
_tlv_counter$tlv$init:
	.long	41

	.section	__DATA,__thread_vars,thread_local_variables
	.globl	_tlv_counter
_tlv_counter:
	.quad	__tlv_bootstrap
	.quad	0
	.quad	_tlv_counter$tlv$init

	.subsections_via_symbols
