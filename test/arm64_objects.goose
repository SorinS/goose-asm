// The AArch64 object cases: programs assembled to ELF64 objects (and
// examples/arm64's), which the difftest compares with GNU as's (byte for byte) and llvm-mc's (section by
// section), and the regression test holds to their recorded bytes. Between
// them: sections of every kind, symbols of every binding, visibility and
// type, constants, numeric local labels, data and alignment in code and in
// data (GNU as's mapping symbols), and every relocation the assembler
// writes.

namespace a64objects;

import std;

root struct Cases {
    names: u8[>..]  = [],
    nends: i64[>..] = [],
    text:  u8[>..]  = [],
    ends:  i64[>..] = [],
}

fn case_name(c: Cases&, i: i64) -> const u8[:] { c.names[(if i == 0 { 0 } else { c.nends[i - 1] })..c.nends[i]] }
fn case_text(c: Cases&, i: i64) -> const u8[:] { c.text[(if i == 0 { 0 } else { c.ends[i - 1] })..c.ends[i]] }

fn add(c: Cases&, name: const u8[:], src: const u8[:]) {
    c.names.append(name);
    c.nends.push(c.names.len);
    c.text.append(src);
    c.ends.push(c.text.len);
}

fn build(c: Cases&) {
    add(c, "hello", """
        	.text
        	.globl	main
        	.type	main, %function
        main:
        	stp	x29, x30, [sp, #-16]!
        	mov	x29, sp
        	adrp	x0, msg
        	add	x0, x0, :lo12:msg
        	bl	puts
        	bl	helper
        	adrp	x1, counter
        	ldr	w2, [x1, :lo12:counter]
        	b	1f
        1:	mov	w0, #0
        	ldp	x29, x30, [sp], #16
        	ret
        	.size	main, .-main
        helper:
        	ret
        	.section .rodata
        msg:	.asciz	"hello"
        	.data
        	.p2align 3
        counter: .word 7
        ptr:	.xword	msg
        rel:	.word	msg - .
        """);
    add(c, "byte-then-code", ".text\n.byte 1\nnop\nfoo: nop\nbar: .word 3\nnop\n");
    add(c, "data-word-zero", ".data\n.word 1\n.zero 4\nx: .byte 2\n.text\nnop\n");
    add(c, "trailing-align", ".text\nnop\n.word 1\n.p2align 3\n");
    add(c, "sections", ".section .foo,\"ax\"\n.word 1\nnop\n.section .bar,\"aw\",@nobits\n.zero 4\n.section .note.GNU-stack,\"\",@progbits\n");
    add(c, "constants-and-bindings", ".equ K, 5\n.set L, K+1\n.text\nmov x0, #K\n.globl g\ng: ret\n.weak w\nbl w\n.hidden g\n");
    add(c, "code-align-and-data-relocs", ".text\nnop\n.p2align 4\nnop\n.data\n.p2align 3\n.quad f\n.word f - .\n.text\nf: ret\n.section .rodata\n.asciz \"abc\"\n.balign 8\n.xword f+8\n");
    add(c, "suffix-names", ".text\n.globl abc\n.globl xabc\nabc: nop\nxabc: nop\n bc: ret\n");
    add(c, "got-and-movw", ".text\nadrp x0, :got:ext\nldr x0, [x0, :got_lo12:ext]\nadrp x1, loc\nldr x1, [x1, :got_lo12:loc]\nbl ext\nb ext2\nmovz x2, #:abs_g1:ext\nmovk x2, #:abs_g0_nc:ext\n.data\nloc: .word 0\n");
    add(c, "branches-to-another-section", ".text\ntbz x0, #1, far\ncbz x1, far\nb.eq far\nadr x2, far\nldr x3, far\n.section .text.other,\"ax\",@progbits\nfar: ret\n");
    add(c, "alignments", ".text\nret\n.data\n.byte 1\n.p2align 4\n.bss\n.p2align 4\n.skip 16\n.section .rodata\n.p2align 3\n.word 1\n");
    add(c, "calls-libc", """
        	.text
        	.globl	main
        	.type	main, %function
        main:
        	stp	x29, x30, [sp, #-16]!
        	mov	x29, sp
        	adrp	x0, .Lmsg
        	add	x0, x0, :lo12:.Lmsg
        	bl	puts
        	mov	w0, #0
        	ldp	x29, x30, [sp], #16
        	ret
        	.size	main, .-main
        	.section .rodata.str1.1,"a",@progbits
        .Lmsg:	.string	"hello"
        	.section .note.GNU-stack,"",@progbits
        """);
    add(c, "local-labels-and-halfwords", ".text\n1: nop\nb 1b\nb 1f\n1: ret\n.data\nv: .hword 1, 2\n.byte 3\n.word v\n");
    add(c, "loads-of-every-size", """
        	.text
        	.globl	get
        	.type	get, %function
        get:
        	adrp	x8, tab
        	ldrb	w0, [x8, :lo12:tab]
        	ldrh	w1, [x8, :lo12:tab+2]
        	ldr	w2, [x8, :lo12:tab+4]
        	ldr	x3, [x8, :lo12:tab+8]
        	ldr	q4, [x8, :lo12:tab+16]
        	ldr	s5, [x8, :lo12:tab+4]
        	ldr	d6, [x8, :lo12:tab+8]
        	ldrsw	x7, [x8, :lo12:tab+4]
        	str	x3, [x8, :lo12:tab+8]
        	ret
        	.size	get, .-get
        	.data
        	.p2align 4
        	.type	tab, %object
        	.size	tab, 32
        tab:	.byte 1, 2
        	.hword 3
        	.word 4
        	.quad 5
        	.quad 6, 7
        """);
    add(c, "called-from-c", """
        	.text
        	.globl	add3
        	.type	add3, %function
        add3:
        	add	w0, w0, w1
        	add	w0, w0, w2
        	ret
        	.size	add3, .-add3
        	.globl	sum
        	.type	sum, %function
        sum:
        	mov	x2, x0
        	mov	x0, #0
        	cbz	x1, 2f
        1:	ldr	x3, [x2], #8
        	add	x0, x0, x3
        	subs	x1, x1, #1
        	b.ne	1b
        2:	ret
        	.size	sum, .-sum
        	.globl	counter
        	.data
        	.p2align 2
        	.type	counter, %object
        	.size	counter, 4
        counter:
        	.word	42
        	.section .note.GNU-stack,"",@progbits
        """);
    add(c, "got-and-init-array", """
        	.text
        	.globl	get_errno_ptr
        	.type	get_errno_ptr, %function
        get_errno_ptr:
        	adrp	x0, :got:environ
        	ldr	x0, [x0, :got_lo12:environ]
        	ldr	x0, [x0]
        	ret
        	.size	get_errno_ptr, .-get_errno_ptr
        	.section .init_array,"aw"
        	.p2align 3
        	.xword	get_errno_ptr
        	.section .note.GNU-stack,"",@progbits
        """);
    add(c, "abs-and-prel-data", ".data\na: .word 1\n.hword b - .\n.xword b + 4\n.word b - a\n.quad ext\n.word ext - .\n.quad ext - . + 8\n.section .rodata\nb: .word 2\n");
    add(c, "push-pop-sections", ".text\nnop\n.pushsection .data\nd: .word 1\n.popsection\nret\n.section .rodata\nr: .byte 1\n.previous\nnop\n");
    add(c, "visibility", ".text\n.globl a, b, c\n.hidden a\n.protected b\n.internal c\na: nop\nb: nop\nc: nop\n.local d\nd: ret\n");
    add(c, "examples/arm64/hello.s", embed_file("../examples/arm64/hello.s"));
    add(c, "examples/arm64/calls.s", embed_file("../examples/arm64/calls.s"));
    add(c, "examples/arm64/abs.s", embed_file("../examples/arm64/abs.s"));
    add(c, "examples/arm64/qemu-rt.s", embed_file("../examples/arm64/qemu-rt.s"));
    add(c, "fill-and-strings", ".data\n.fill 3, 2, 0x4142\n.ascii \"ab\\n\\t\\\"\\101\\x42\"\n.string \"z\"\n.text\n.inst 0xd503201f, 0xd65f03c0\n");
}
