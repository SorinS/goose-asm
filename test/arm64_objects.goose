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

// The files the object cases' .include and .incbin read: GNU as and
// llvm-mc find them in the difftest's directory (with -I inc, as
// goose-asm-arm64 -I inc), goose-asm through read_case_file.
let INCLUDE_DIRS = "inc";

let FILE_NAMES: const u8[:][3] = ["inc/defs.s", "inc/more.s", "data.bin"];

let FILE_TEXTS: const u8[:][3] = [
    """
    // defs.s: found in inc, by -I inc
    	.equ	DEFINED_IN_DEFS, 42
    	.include	"more.s"
    	.macro	twice r
    	add	\r, \r, \r
    	.endm
    """,
    """
    	.equ	MORE, 1
    """,
    "ABCDEFGHIJ",
];

// read_case_file is the reader the object cases are assembled with: the
// file at path, of FILE_NAMES, appended to data.
fn read_case_file(path: const u8[:], data: u8[>..]&) -> u8[>..] {
    for n, k in FILE_NAMES {
        if n == path {
            data.append(FILE_TEXTS[k]);
            return "";
        }
    }
    return "no such file";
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
    add(c, "macros", """
        	.text
        	.macro	push2 a, b
        	stp	\a, \b, [sp, #-16]!
        	.endm
        	.macro	pop2 a, b
        	ldp	\a, \b, [sp], #16
        	.endm
        	.macro	load reg, val=7, extra:vararg
        	mov	\reg, #\val
        	.ifnb	\extra
        	add	\reg, \reg, \extra
        	.endif
        	.endm
        	.macro	loop_n n, lbl
        \lbl\()_\@:
        	subs	\n, \n, #1
        	b.ne	\lbl\()_\@
        	.endm
        	.macro	words n
        	.if	\n > 1
        	words	(\n - 1)
        	.endif
        	.word	\n
        	.endm
        	.macro	first a, b
        	.word	\a
        	.exitm
        	.word	\b
        	.endm
        	.macro	strs s1, s2="dflt"
        	.ascii	"\s1", "\s2"
        	.endm
        	.globl	f
        f:	push2	x29, x30
        	load	x0
        	load	x1, 3
        	load	val=9, reg=x3
        	load	x4, 1, #2
        	loop_n	x5, top
        	loop_n	x6, top
        	pop2	x29, x30
        	ret
        	words	3
        	first	1, 2
        	.macro	nop
        	.inst	0xd503201f
        	.endm
        	nop
        	.purgem	nop
        	nop
        	.data
        	strs	"a b", c
        	strs	x
        """);
    add(c, "repeats-and-conditionals", """
        	.text
        	.equ	K, 3
        	.rept	2
        	nop
        	.endr
        	.irp	r, x0, x1, x2
        	mov	\r, #K
        	.endr
        	.irpc	d, 345
        	mov	w\d, #\d
        	.endr
        	.if	K == 3
        	mov	x7, #1
        	.elseif	K == 4
        	mov	x7, #2
        	.else
        	mov	x7, #3
        	.endif
        	.ifdef	K
        	mov	x8, #1
        	.endif
        	.ifndef	nothere
        	mov	x8, #2
        	.endif
        	.ifc	a, a
        	mov	x9, #1
        	.endif
        	.ifnc	a, b
        	mov	x9, #2
        	.endif
        	.ifeqs	"x", "x"
        	mov	x9, #3
        	.endif
        	.ifne	K - 3
        	brk	#1
        	.endif
        	.ifge	K
        	mov	x10, #1
        	.endif
        	.iflt	K
        	brk	#2
        	.endif
        	.ifb
        	mov	x11, #1
        	.endif
        lab:	.ifdef	lab
        	mov	x12, #1
        	.endif
        	.data
        	.rept	2
        	.irp	q, 5, 6
        	.byte	\q
        	.endr
        	.endr
        	.if	0
        	.byte	1
        	.if	1
        	.byte	2
        	.endif
        	.else
        	.byte	3
        	.endif
        """);
    add(c, "include-and-incbin", """
        	.include	"defs.s"
        	.text
        	.globl	g
        g:	mov	x0, #DEFINED_IN_DEFS
        	twice	x1
        	mov	x2, #MORE
        	ret
        	.section	.rodata
        blob:	.incbin	"data.bin"
        	.incbin	"data.bin", 2
        	.incbin	"data.bin", 3, 4
        	.byte	0
        """);
    add(c, "incbin-in-code", ".text\nnop\n.incbin \"data.bin\", 0, 3\nnop\n");
    add(c, "macro-arguments-by-blanks", ".text\n.macro load reg, val=7\nmov \\reg, #\\val\n.endm\nload x2 5\nload x3,6\nload x4 , 7\n");
    add(c, "common-symbols", """
        	.text
        	adrp	x0, cbuf
        	add	x0, x0, :lo12:cbuf
        	adrp	x1, lbuf2
        	ldr	w1, [x1, :lo12:lbuf2]
        	ret
        	.comm	cbuf, 24, 8
        	.comm	cbuf2, 10
        	.comm	cbuf3, 3
        	.lcomm	lbuf, 12
        	.lcomm	lbuf2, 4
        	.bss
        	.skip	3
        	.lcomm	lbuf3, 1
        """);
    add(c, "file-and-ident", """
        	.file	"objects.c"
        	.text
        	.globl	main
        main:	mov	w0, #0
        	ret
        	.ident	"GCC: (GNU) 14.2.0"
        	.ident	"goose-asm"
        	.section	.note.GNU-stack,"",@progbits
        """);
    add(c, "leb128", """
        	.data
        	.uleb128	0, 1, 127, 128, 300, 0xffffffff, -1
        	.sleb128	0, 1, -1, 63, 64, -64, -65, 0x7fffffffffffffff, -0x8000000000000000
        .La:	.uleb128	.Lb - .La
        	.skip	125
        .Lb:	.uleb128	.Lc - .Lb
        	.skip	126
        .Lc:	.sleb128	.La - .Lc
        .Ld:	.uleb128	.Le - .Ld
        	.skip	200
        .Le:	.byte	1
        """);
    add(c, "floats", """
        	.data
        	.float	1.5, -2.0, 0.1, 1, 1e10, 3.4028235e38, 1e-45, 0.0, -0.0
        	.single	2.5
        	.double	1.5, 0.1, -1e300, 4.9e-324, 2.2250738585072014e-308, 1
        	.float	inf, -inf, nan, +1.0
        	.double	inf, -nan
        	.float	.5, 1., 1e+2
        """);
    add(c, "floats-gnu", """
        	.data
        	.float	0f3.25, 281e7, snan, qnan
        	.double	0d2.5, 29196083627946706
        	.float16	1.5, 65504, 0.1, nan, 3657, -inf
        """);
    add(c, "groups", """
        	.text
        	nop
        	.section	.text.foo,"axG",@progbits,foo,comdat
        	.globl	foo
        	.type	foo, %function
        foo:	adrp	x0, bar
        	bl	ext
        	ret
        	.section	.data.foo,"awG",@progbits,foo,comdat
        bar:	.xword	foo
        	.section	.rodata.grp,"aG",@progbits,grp2
        	.word	1
        	.section	.text.b,"ax?",@progbits
        	ret
        	.text
        	bl	foo
        	adrp	x1, bar
        	ret
        	.section	.text.c,"axG",@progbits,gc,comdat
        	b	loc3
        loc3:	ret
        """);
    add(c, "mergeable", """
        	.text
        	adrp	x0, .LC1
        	add	x0, x0, :lo12:.LC1
        	adrp	x1, .LC1+2
        	add	x1, x1, :lo12:.LC1+2
        	adrp	x2, s2
        	adrp	x3, s2+1
        	adrp	x4, k8
        	ret
        	.section	.rodata.str1.1,"aMS",@progbits,1
        .LC0:	.string	"hello"
        .LC1:	.string	"world"
        s2:	.string	"x"
        	.section	.rodata.cst8,"aM",@progbits,8
        	.p2align	3
        k8:	.xword	0x1122334455667788
        	.section	.rodata.str4,"aMS",@progbits,4
        	.p2align	2
        	.word	65, 0
        	.data
        	.xword	.LC0+1
        	.xword	k8
        	.xword	s2
        """);
    add(c, "tls-relocations", """
        	.text
        	.globl	tls_le
        tls_le:	mrs	x0, tpidr_el0
        	add	x0, x0, #:tprel_hi12:tv, lsl #12
        	add	x0, x0, #:tprel_lo12_nc:tv
        	ldr	w1, [x0, #:tprel_lo12_nc:tv]
        	ldr	x2, [x0, #:tprel_lo12:tv2]
        	ldrb	w2, [x0, #:tprel_lo12:tv2]
        	movk	x3, #:tprel_g0_nc:tv
        	movn	x4, #:tprel_g1:ext_tls
        	add	x5, x5, #:tprel_lo12_nc:.Ltv
        	add	x5, x5, #:tprel_lo12_nc:.Ltv+4
        	ret
        	.globl	tls_ie
        tls_ie:	adrp	x0, :gottprel:ext_tls
        	ldr	x0, [x0, #:gottprel_lo12:ext_tls]
        	mrs	x1, tpidr_el0
        	ldr	w0, [x1, x0]
        	ret
        	.globl	tls_desc
        tls_desc:
        	adrp	x0, :tlsdesc:ext_tls
        	ldr	x1, [x0, #:tlsdesc_lo12:ext_tls]
        	add	x0, x0, :tlsdesc_lo12:ext_tls
        	.tlsdesccall ext_tls
        	blr	x1
        	ret
        	.globl	tls_ld
        tls_ld:	add	x0, x0, #:dtprel_lo12_nc:tv
        	ldr	w1, [x0, #:dtprel_lo12:tv]
        	ldrh	w1, [x0, #:dtprel_lo12_nc:tv]
        	movn	x2, #:dtprel_g1:tv
        	movk	x2, #:dtprel_g0_nc:tv
        	ret
        	.section .tbss,"awT",@nobits
        	.p2align 2
        	.type	tv, %object
        tv:	.zero	4
        	.section .tdata,"awT",@progbits
        	.p2align 3
        tv2:	.xword	7
        .Ltv:	.word	1, 2
        """);
    add(c, "tls-relocations-gnu", """
        	.text
        	add	x0, x1, #:dtprel_hi12:tv
        	movz	x0, #:tprel_g1:tv
        	movz	x0, #:tprel_g2:tv
        	adr	x0, :tlsgd:tv
        	adr	x0, :tlsldm:tv
        	adr	x0, :tlsdesc:tv
        	ldr	x0, :tlsdesc:tv
        	ldr	x0, :gottprel:tv
        	movz	x0, #:gottprel_g1:tv
        	movk	x0, #:gottprel_g0_nc:tv
        	movz	x0, #:tlsgd_g1:tv
        	movk	x0, #:tlsgd_g0_nc:tv
        	movz	x0, #:tlsdesc_off_g1:tv
        	movk	x0, #:tlsdesc_off_g0_nc:tv
        	movz	x0, #:dtprel_g2:tv
        	movk	x0, #:dtprel_g1_nc:tv
        	movz	x0, #:gotoff_g1:ext
        	movk	x0, #:gotoff_g0_nc:ext
        	ldr	x0, [x1, #:gotoff_lo15:ext]
        	add	x0, x1, #:tprel:tv
        	adrp	x0, :tlsgd:ext_tls
        	add	x0, x0, :tlsgd_lo12:ext_tls
        	bl	__tls_get_addr
        	adrp	x0, :tlsldm:tv
        	add	x0, x0, :tlsldm_lo12_nc:tv
        	adrp	x7, :pg_hi21:ext2
        	ret
        	.section .tdata,"awT",@progbits
        tv:	.word	1
        """);
    add(c, "prel-and-signed-movw", """
        	.text
        	movz	x0, #:prel_g3:far
        	movk	x0, #:prel_g2_nc:far
        	movk	x0, #:prel_g1_nc:far
        	movk	x0, #:prel_g0_nc:far
        	movz	x1, #:prel_g1:here
        	movn	x2, #:prel_g0:ext
        here:	movz	x3, #:abs_g0_s:ext
        	movn	x4, #:abs_g1_s:ext
        	movz	x5, #:abs_g2_s:ext
        	movz	x6, #:abs_g0_s:-5
        	movz	x7, #:abs_g1_s:0x50000
        	movn	x8, #:abs_g0_s:5
        	movz	w9, #:abs_g1_s:-0x20000
        	ret
        	.data
        far:	.word	0
        """);
    add(c, "got-forms", """
        	.text
        	ldr	x0, :got:ext
        	ldr	w1, :got:ext
        	adrp	x2, :got:.Lloc
        	ldr	x2, [x2, :got_lo12:.Lloc]
        	ldr	x3, :got:.Lloc
        	ldr	x4, [x5, #:gotpage_lo15:ext]
        	ldr	d6, [x5, #:got_lo12:ext]
        	adrp	x6, :pg_hi21_nc:ext
        	ret
        	.data
        .Lloc:	.word	1
        """);
    add(c, "relocation-operators", """
        	.text
        	movz x0, #:abs_g0:sym
        	movz x0, #:abs_g0_nc:sym
        	movz x0, #:abs_g0_s:sym
        	movz x0, #:abs_g1:sym
        	movz x0, #:abs_g1_nc:sym
        	movz x0, #:abs_g1_s:sym
        	movz x0, #:abs_g2:sym
        	movz x0, #:abs_g2_nc:sym
        	movz x0, #:abs_g2_s:sym
        	movz x0, #:abs_g3:sym
        	movz x0, #:prel_g0:sym
        	movz x0, #:prel_g0_nc:sym
        	movz x0, #:prel_g1:sym
        	movz x0, #:prel_g1_nc:sym
        	movz x0, #:prel_g2:sym
        	movz x0, #:prel_g2_nc:sym
        	movz x0, #:prel_g3:sym
        	movz x0, #:gotoff_g0_nc:sym
        	movz x0, #:gotoff_g1:sym
        	movz x0, #:gottprel_g0_nc:sym
        	movz x0, #:gottprel_g1:sym
        	movz x0, #:tlsgd_g0_nc:sym
        	movz x0, #:tlsgd_g1:sym
        	movz x0, #:tlsdesc_off_g0_nc:sym
        	movz x0, #:tlsdesc_off_g1:sym
        	movz x0, #:dtprel_g0:sym
        	movz x0, #:dtprel_g0_nc:sym
        	movz x0, #:dtprel_g1:sym
        	movz x0, #:dtprel_g1_nc:sym
        	movz x0, #:dtprel_g2:sym
        	movz x0, #:tprel_g0:sym
        	movz x0, #:tprel_g0_nc:sym
        	movz x0, #:tprel_g1:sym
        	movz x0, #:tprel_g1_nc:sym
        	movz x0, #:tprel_g2:sym
        	add x0, x1, #:lo12:sym
        	add x0, x1, #:tprel:sym
        	add x0, x1, #:tprel_lo12:sym
        	add x0, x1, #:tprel_hi12:sym
        	add x0, x1, #:tprel_lo12_nc:sym
        	add x0, x1, #:dtprel_lo12:sym
        	add x0, x1, #:dtprel_lo12_nc:sym
        	add x0, x1, #:dtprel_hi12:sym
        	add x0, x1, #:tlsgd_lo12:sym
        	add x0, x1, #:tlsldm_lo12_nc:sym
        	add x0, x1, #:tlsdesc_lo12:sym
        	ldrb w0, [x1, #:lo12:sym]
        	ldrh w0, [x1, #:lo12:sym]
        	ldr w0, [x1, #:lo12:sym]
        	ldr x0, [x1, #:lo12:sym]
        	ldrb w0, [x1, #:tprel_lo12:sym]
        	ldrh w0, [x1, #:tprel_lo12:sym]
        	ldr w0, [x1, #:tprel_lo12:sym]
        	ldr x0, [x1, #:tprel_lo12:sym]
        	ldrb w0, [x1, #:tprel_lo12_nc:sym]
        	ldrh w0, [x1, #:tprel_lo12_nc:sym]
        	ldr w0, [x1, #:tprel_lo12_nc:sym]
        	ldr x0, [x1, #:tprel_lo12_nc:sym]
        	ldrb w0, [x1, #:dtprel_lo12:sym]
        	ldrh w0, [x1, #:dtprel_lo12:sym]
        	ldr w0, [x1, #:dtprel_lo12:sym]
        	ldr x0, [x1, #:dtprel_lo12:sym]
        	ldrb w0, [x1, #:dtprel_lo12_nc:sym]
        	ldrh w0, [x1, #:dtprel_lo12_nc:sym]
        	ldr w0, [x1, #:dtprel_lo12_nc:sym]
        	ldr x0, [x1, #:dtprel_lo12_nc:sym]
        	ldr q0, [x1, #:lo12:sym]
        	ldr x0, [x1, #:got_lo12:sym]
        	ldr x0, [x1, #:gotpage_lo15:sym]
        	ldr x0, [x1, #:gotoff_lo15:sym]
        	ldr x0, [x1, #:gottprel_lo12:sym]
        	ldr x0, [x1, #:tlsdesc_lo12:sym]
        	adrp x0, sym
        	adrp x0, :pg_hi21:sym
        	adrp x0, :pg_hi21_nc:sym
        	adrp x0, :got:sym
        	adrp x0, :tlsgd:sym
        	adrp x0, :tlsldm:sym
        	adrp x0, :tlsdesc:sym
        	adrp x0, :gottprel:sym
        	adr x0, sym
        	adr x0, :tlsgd:sym
        	adr x0, :tlsldm:sym
        	adr x0, :tlsdesc:sym
        	ldr x0, sym
        	ldr x0, :got:sym
        	ldr x0, :gottprel:sym
        	ldr x0, :tlsdesc:sym
        """);
}

// build_macho adds the cases for Mach-O objects alone (test/arm64.goose
// assembles every case as a Mach-O object too, test/arm64_macho.goose holds
// them to clang's): relocations with addends and against the symbol at or
// before a place (a section's ltmp among them), GOT loads, an address less
// '.' in another section, sections by Apple's names with types and
// attributes, weak and private external symbols, .build_version; what
// Mach-O cannot relocate; examples/arm64/macho.s; GNU's section names and
// .subsections_via_symbols.
fn build_macho(c: Cases&) {
    add(c, "macho-addends-and-atoms", """
        	.text
        	.globl	f
        f:	adrp	x0, ext+16
        	add	x0, x0, :lo12:ext+16
        	adrp	x1, tab+8
        	ldr	x1, [x1, :lo12:tab+8]
        	bl	ext
        	bl	ext+8
        	b	g
        	bl	f
        	adrp	x2, :got:c
        	ldr	x2, [x2, :got_lo12:c]
        	adrp	x3, .Lrd
        	add	x3, x3, :lo12:.Lrd
        	ldr	w4, [x3, :lo12:.Lrd+4]
        	ret
        	.globl g
        g:	ret
        	.data
        	.p2align 3
        tab:	.quad	ext
        	.quad	ext + 8
        	.quad	f
        	.quad	tab + 4
        	.quad	.Lrd
        	.word	ext - .
        	.word	0
        	.section .rodata
        	.p2align 3
        rd:	.quad 0
        .Lrd:	.quad 1
        """);
    add(c, "macho-sections-and-bindings", """
        	.build_version macos, 12, 0 sdk_version 13, 1
        	.section __TEXT,__cstring,cstring_literals
        str1:	.asciz	"hello"
        	.section __DATA,__mydata
        	.p2align 2
        dat1:	.word	3
        	.section __DATA,__bss2,zerofill
        	.p2align 4
        zer1:	.zero	16
        	.section __TEXT,__text2,regular,pure_instructions
        	.globl	h
        	.hidden	h
        h:	adrp	x0, str1
        	add	x0, x0, :lo12:str1
        	adrp	x1, dat1
        	ldr	w1, [x1, :lo12:dat1]
        	adrp	x2, zer1
        	add	x2, x2, :lo12:zer1
        	ret
        	.text
        	.globl	w
        	.weak	w
        w:	bl	wext
        	.weak	wext
        	bl	h
        	ret
        """);
    add(c, "macho-rodata-first-label", ".text\n.globl main\nmain: adrp x0, .LC0\nadd x0, x0, :lo12:.LC0\nb puts\n.section .rodata\n.LC0: .string \"hi\"\n.section __DATA,__const\n.quad .LC0\n");
    add(c, "macho-no-relocation", ".text\ncbz x0, far\n.data\nfar: .word 1\n");
    add(c, "macho-no-place", ".section .preinit_array,\"aw\"\n.quad 0\n");
    add(c, "macho-note-not-empty", ".section .note.GNU-stack,\"\",@progbits\n.word 1\n");
    add(c, "macho-got-addend", ".text\nadrp x0, :got:ext+8\nldr x0, [x0, :got_lo12:ext+8]\n");
    add(c, "examples/arm64/macho.s", embed_file("../examples/arm64/macho.s"));
    add(c, "macho-elf-sections", """
        	.text
        	.globl	main
        main:	adrp	x0, .LC0
        	add	x0, x0, :lo12:.LC0
        	adrp	x1, k8
        	ldr	d0, [x1, :lo12:k8]
        	adrp	x2, ptr
        	ldr	x2, [x2, :lo12:ptr]
        	ret
        	.section	.text.hot,"ax",@progbits
        	.globl	hot
        hot:	ret
        	.section	.rodata.str1.1,"aMS",@progbits,1
        .LC0:	.string	"hello"
        	.section	.rodata.cst8,"aM",@progbits,8
        	.p2align	3
        k8:	.double	2.5
        	.section	.rodata.tab,"a"
        tab:	.word	1
        	.section	.data.rel.ro,"aw"
        	.p2align	3
        ptr:	.xword	tab
        	.section	.init_array,"aw"
        	.p2align	3
        	.xword	hot
        	.section	.fini_array,"aw"
        	.p2align	3
        	.xword	main
        	.section	.data.counter,"aw"
        counter:	.word	7
        	.section	.tdata,"awT",@progbits
        	.p2align	2
        tvinit:	.word	5
        	.section	.tbss,"awT",@nobits
        	.p2align	2
        tzero:	.zero	4
        """);
    add(c, "macho-subsections", """
        	.text
        	.globl	f
        f:	bl	g
        	bl	f
        	b	.Ltmp
        	bl	local2
        .Ltmp:	ret
        	.globl	g
        g:	ret
        local2:	ret
        	.data
        	.p2align	3
        	.quad	g
        	.word	g - f
        	.subsections_via_symbols
        """);
}

// build_apple adds the Mach-O cases in Apple's syntax (C's names with their
// underscore, @PAGE and the other variants, L temporaries, Darwin's
// directives), which go to clang unchanged and are assembled without a
// prefix: relocations with addends, private and weak symbols, a
// thread-local variable, .subsections_via_symbols, .zerofill and Darwin's
// .comm and .lcomm, and examples/arm64/tlv.s.
fn build_apple(c: Cases&) {
    add(c, "apple-relocations", """
        // Apple's syntax: @PAGE, @PAGEOFF, @GOTPAGE, @GOTPAGEOFF with addends,
        // L temporaries, private and weak symbols
        	.text
        	.globl	_f
        _f:	adrp	x0, _ext@PAGE+8
        	add	x0, x0, _ext@PAGEOFF+8
        	adrp	x1, _ext@GOTPAGE
        	ldr	x1, [x1, _ext@GOTPAGEOFF]
        	adrp	x2, _tab@PAGE
        	ldr	x2, [x2, _tab@PAGEOFF]
        	adrp	x3, Lstr@PAGE
        	add	x3, x3, Lstr@PAGEOFF
        	adrp	x4, _wref@GOTPAGE
        	ldr	x4, [x4, _wref@GOTPAGEOFF]
        	b	_g
        	.private_extern	_g
        	.globl	_g
        _g:	ret
        	.globl	_wdef
        	.weak_definition	_wdef
        _wdef:	ret
        	.weak_reference	_wref
        	.data
        	.p2align	3
        _tab:	.quad	_ext
        	.quad	Lstr
        	.set	LK, 5
        	.long	LK
        	.section	__TEXT,__cstring,cstring_literals
        Lstr:	.asciz	"apple"
        """);
    add(c, "apple-tlv", """
        // A thread-local variable as clang writes one: its initial value in
        // __thread_data (a zero one by .tbss in __thread_bss), its descriptor in
        // __thread_vars, read through ARM64_RELOC_TLVP_LOAD_PAGE21 and PAGEOFF12
        	.text
        	.globl	_bump
        	.p2align	2
        _bump:	stp	x29, x30, [sp, #-16]!
        	mov	x29, sp
        	adrp	x0, _tlv_counter@TLVPPAGE
        	ldr	x0, [x0, _tlv_counter@TLVPPAGEOFF]
        	ldr	x8, [x0]
        	blr	x8
        	ldr	w8, [x0]
        	add	w8, w8, #1
        	str	w8, [x0]
        	adrp	x0, _tlv_zero@TLVPPAGE
        	ldr	x0, [x0, _tlv_zero@TLVPPAGEOFF]
        	ldr	x9, [x0]
        	blr	x9
        	mov	x0, x8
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
        	.tbss	_tlv_zero$tlv$init, 4, 2
        	.globl	_tlv_zero
        _tlv_zero:
        	.quad	__tlv_bootstrap
        	.quad	0
        	.quad	_tlv_zero$tlv$init
        """);
    add(c, "apple-subsections", """
        // .subsections_via_symbols: a branch to a symbol in another atom of its
        // section is relocated (MH_SUBSECTIONS_VIA_SYMBOLS), to its own atom or a
        // temporary resolved
        	.text
        	.globl	_f
        _f:	bl	_g
        	bl	_f
        	b	Ltmp
        	bl	local2
        Ltmp:	ret
        	.globl	_g
        _g:	ret
        local2:	ret
        	.data
        	.quad	_g
        	.long	_g - _f
        	.subsections_via_symbols
        """);
    add(c, "apple-zerofill", """
        // .zerofill, .comm and .lcomm as Darwin's assembler takes them, their
        // alignments powers of two
        	.text
        	.globl	_f
        _f:	adrp	x0, _zbuf@PAGE
        	add	x0, x0, _zbuf@PAGEOFF
        	adrp	x1, _cbuf@GOTPAGE
        	ldr	x1, [x1, _cbuf@GOTPAGEOFF]
        	adrp	x2, _lbuf@PAGE
        	add	x2, x2, _lbuf@PAGEOFF
        	ret
        	.zerofill	__DATA,__bss,_zbuf,64,4
        	.comm	_cbuf,24,3
        	.lcomm	_lbuf,12,2
        	.zerofill	__DATA,__common2
        """);
    add(c, "apple-examples/arm64/tlv.s", embed_file("../examples/arm64/tlv.s"));
}

// is_apple says whether a case is in Apple's syntax (build_apple's).
fn is_apple(name: const u8[:]) -> bool { starts_with(name, "apple-") }
