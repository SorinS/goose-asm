// calls.s: functions calls.c calls, which call C back and use its data.
	.text

// long add3(long a, long b, long c)
	.globl	add3
	.type	add3, %function
add3:
	add	x0, x0, x1
	add	x0, x0, x2
	ret
	.size	add3, .-add3

// long sum_table(void): the longs of table, a loop with numeric labels
	.globl	sum_table
	.type	sum_table, %function
sum_table:
	adrp	x1, table
	add	x1, x1, :lo12:table
	mov	x2, #4
	mov	x0, #0
1:	ldr	x3, [x1], #8
	add	x0, x0, x3
	subs	x2, x2, #1
	b.ne	1b
	ret
	.size	sum_table, .-sum_table

// long bump(void): counter + 1, kept in counter
	.globl	bump
	.type	bump, %function
bump:
	adrp	x1, counter
	ldr	x0, [x1, :lo12:counter]
	add	x0, x0, #1
	str	x0, [x1, :lo12:counter]
	ret
	.size	bump, .-bump

// int call_back(int x): c_square(x) + c_value, C's function and C's data
// (through the GOT)
	.globl	call_back
	.type	call_back, %function
call_back:
	stp	x29, x30, [sp, #-32]!
	mov	x29, sp
	str	x19, [sp, #16]
	bl	c_square
	adrp	x19, :got:c_value
	ldr	x19, [x19, :got_lo12:c_value]
	ldr	w1, [x19]
	add	w0, w0, w1
	ldr	x19, [sp, #16]
	ldp	x29, x30, [sp], #32
	ret
	.size	call_back, .-call_back

// void fill_scratch(void): "goose" into scratch, a byte at a time
	.globl	fill_scratch
	.type	fill_scratch, %function
fill_scratch:
	adrp	x0, word
	add	x0, x0, :lo12:word
	adrp	x1, scratch
	add	x1, x1, :lo12:scratch
2:	ldrb	w2, [x0], #1
	strb	w2, [x1], #1
	cbnz	w2, 2b
	ret
	.size	fill_scratch, .-fill_scratch

// long pick(long i): calls the i'th function of funcs, a table of absolute
// addresses (ABS64)
	.globl	pick
	.type	pick, %function
pick:
	adrp	x1, funcs
	add	x1, x1, :lo12:funcs
	ldr	x2, [x1, x0, lsl #3]
	br	x2
	.size	pick, .-pick
seven:	mov	x0, #7
	ret
eleven:	mov	x0, #11
	ret

// int prel_ok(void): 1 when the PC-relative offset in rel (PREL32) leads to
// seven
	.globl	prel_ok
	.type	prel_ok, %function
prel_ok:
	adr	x1, rel
	ldrsw	x2, [x1]
	add	x2, x1, x2
	adr	x3, seven
	cmp	x2, x3
	cset	w0, eq
	ret
	.size	prel_ok, .-prel_ok
	.p2align 2
rel:	.word	seven - .

// double fma3(double a, double b, double c): a * b + c
	.globl	fma3
	.type	fma3, %function
fma3:
	fmadd	d0, d0, d1, d2
	ret
	.size	fma3, .-fma3

// void vadd4(int *dst, const int *a, const int *b): four lanes at once
	.globl	vadd4
	.type	vadd4, %function
vadd4:
	ld1	{v0.4s}, [x1]
	ld1	{v1.4s}, [x2]
	add	v0.4s, v0.4s, v1.4s
	st1	{v0.4s}, [x0]
	ret
	.size	vadd4, .-vadd4

// unsigned long bits(unsigned long x): the leading zeros, plus the low bit
// of the bit-reversed value shifted by a bitfield move
	.globl	bits
	.type	bits, %function
bits:
	clz	x1, x0
	rbit	x2, x0
	ubfx	x2, x2, #63, #1
	add	x0, x1, x2
	ret
	.size	bits, .-bits

	.section .rodata
	.p2align 3
table:	.xword	1, 2, 3, 4
word:	.asciz	"goose"

	.data
	.p2align 3
	.globl	counter
	.type	counter, %object
	.size	counter, 8
counter: .xword	41
funcs:	.xword	seven, eleven

	.bss
	.globl	scratch
	.type	scratch, %object
	.size	scratch, 64
scratch: .zero	64

	.section .note.GNU-stack,"",@progbits
