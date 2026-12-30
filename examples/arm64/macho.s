// macho.s: what a Mach-O object relocates that the other examples do not
// show: addends (ARM64_RELOC_ADDEND before the relocation), a temporary
// label first in its section (against the section's ltmp symbol), an
// address with an addend in data, an address less '.' to another
// section's symbol (a SUBTRACTOR and UNSIGNED pair), a weak reference
// nothing defines, a private external function (.hidden).
//
//     goose-asm-arm64 -f macho --gprefix _ macho.s && cc macho.c macho.o -Wl,-U,_maybe_there -o macho && ./macho
	.text

// long second(void): tab[1], through adrp and ldr with an addend
	.globl	second
second:
	adrp	x0, tab+8
	ldr	x0, [x0, :lo12:tab+8]
	ret

// const char *greeting(void): .LC0, the first thing in its section
	.globl	greeting
greeting:
	adrp	x0, .LC0
	add	x0, x0, :lo12:.LC0
	ret

// long c_second(void): c_arr[1], through an address with an addend in data
	.globl	c_second
c_second:
	adrp	x0, c_arr_plus
	ldr	x0, [x0, :lo12:c_arr_plus]
	ldr	x0, [x0]
	ret

// int rel_ok(void): 1 when rel, c_arr less rel's own address, leads to c_arr
	.globl	rel_ok
rel_ok:
	adrp	x1, rel
	add	x1, x1, :lo12:rel
	ldrsw	x2, [x1]
	add	x2, x1, x2
	adrp	x3, :got:c_arr
	ldr	x3, [x3, :got_lo12:c_arr]
	cmp	x2, x3
	cset	w0, eq
	ret

// int weak_missing(void): 1 when nothing defines maybe_there
	.globl	weak_missing
weak_missing:
	adrp	x0, :got:maybe_there
	ldr	x0, [x0, :got_lo12:maybe_there]
	cmp	x0, #0
	cset	w0, eq
	ret
	.weak	maybe_there

// long twice(long x): hidden_twice(x), a private external
	.globl	twice
twice:
	b	hidden_twice
	.globl	hidden_twice
	.hidden	hidden_twice
hidden_twice:
	add	x0, x0, x0
	ret

	.section .rodata
.LC0:	.asciz	"hello, Mach-O"

	.data
	.p2align 3
tab:	.quad	10, 20, 30
c_arr_plus:
	.quad	c_arr + 8
rel:	.word	c_arr - .
