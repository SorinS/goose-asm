// The AArch64 debug and unwind cases: programs with .cfi_* directives,
// .file and .loc, and programs assembled with -g and with --cfi. The
// difftest compares the ELF objects with GNU as's byte for byte (for
// --cfi, GNU as given the directives --cfi made, in their places) and the
// Mach-O objects with llvm-mc's section by section; the regression test
// holds both to their recorded bytes. The compilation unit's name is
// "o.s", its directory DIR (the difftest's own, where it runs GNU as and
// llvm-mc).

namespace a64debug;

import std;
import asm from "..";
import asm.arm64;

let G = 1;       // -g
let CFI = 2;     // --cfi
let ELF = 4;     // an ELF case
let MACHO = 8;   // a Mach-O case

let NAME = "o.s";
let DIR = "/work";

root struct Cases {
    names: u8[>..]  = [],
    nends: i64[>..] = [],
    text:  u8[>..]  = [],
    ends:  i64[>..] = [],
    flags: i64[>..] = [],
}

fn case_name(c: Cases&, i: i64) -> const u8[:] { c.names[(if i == 0 { 0 } else { c.nends[i - 1] })..c.nends[i]] }
fn case_text(c: Cases&, i: i64) -> const u8[:] { c.text[(if i == 0 { 0 } else { c.ends[i - 1] })..c.ends[i]] }

fn add(c: Cases&, name: const u8[:], flags: i64, src: const u8[:]) {
    c.names.append(name);
    c.nends.push(c.names.len);
    c.text.append(src);
    c.ends.push(c.text.len);
    c.flags.push(flags);
}

// The file a case's .include reads: GNU as, llvm-mc and goose-asm find it
// beside the case.
let FILE_NAMES: const u8[:][1] = ["part.s"];

let FILE_TEXTS: const u8[:][1] = [
    """
    	nop
    	add	x0, x0, #1
    // (a line after the last instruction: llvm-mc numbers an included
    // file's last instruction wrongly when nothing follows it there)
    """,
];

fn read_case_file(path: const u8[:], data: u8[>..]&) -> u8[>..] {
    for n, k in FILE_NAMES {
        if n == path {
            data.append(FILE_TEXTS[k]);
            return "";
        }
    }
    return "no such file";
}

// The function shapes --cfi follows (test/cfi/arm64/d.s's, without the
// directives), and some it gives no unwind information.
let SHAPES = """
    	.text
    	.globl	framed
    framed:
    	stp	x29, x30, [sp, #-48]!
    	mov	x29, sp
    	stp	x19, x20, [sp, #16]
    	stp	x21, x22, [sp, #32]
    	mov	x19, x1
    	bl	cb
    	add	x0, x0, x19
    	ldp	x21, x22, [sp, #32]
    	ldp	x19, x20, [sp, #16]
    	ldp	x29, x30, [sp], #48
    	ret
    	.globl	epi_mid
    epi_mid:
    	stp	x29, x30, [sp, #-32]!
    	mov	x29, sp
    	str	x19, [sp, #16]
    	mov	x19, x0
    	cmp	x0, #1000
    	b.le	1f
    	ldr	x19, [sp, #16]
    	ldp	x29, x30, [sp], #32
    	ret
    1:
    	bl	cb
    	add	x0, x0, #1
    	ldr	x19, [sp, #16]
    	ldp	x29, x30, [sp], #32
    	ret
    	.globl	fp_locals
    fp_locals:
    	stp	x29, x30, [sp, #-32]!
    	mov	x29, sp
    	stp	d8, d9, [sp, #16]
    	sub	sp, sp, #16
    	fmov	d8, d0
    	str	x0, [sp, #8]
    	bl	cb
    	add	sp, sp, #16
    	ldp	d8, d9, [sp, #16]
    	ldp	x29, x30, [sp], #32
    	ret
    	.globl	pac
    pac:
    	paciasp
    	stp	x29, x30, [sp, #-16]!
    	mov	x29, sp
    	bl	cb
    	ldp	x29, x30, [sp], #16
    	autiasp
    	ret
    	.globl	pac_b
    pac_b:
    	pacibsp
    	stp	x29, x30, [sp, #-16]!
    	mov	x29, sp
    	bl	cb
    	ldp	x29, x30, [sp], #16
    	retab
    	.globl	tail
    tail:
    	bti	c
    	stp	x29, x30, [sp, #-16]!
    	mov	x29, sp
    	bl	cb
    	ldp	x29, x30, [sp], #16
    	b	cb2
    	.globl	nofp
    nofp:
    	stp	x19, x30, [sp, #-16]!
    	mov	x19, x0
    	bl	cb
    	ldp	x19, x30, [sp], #16
    	ret
    	.globl	clang_frame
    clang_frame:
    	stp	x22, x21, [sp, #-48]!
    	stp	x20, x19, [sp, #16]
    	stp	x29, x30, [sp, #32]
    	add	x29, sp, #32
    	bl	cb
    	ldp	x29, x30, [sp, #32]
    	ldp	x20, x19, [sp, #16]
    	ldp	x22, x21, [sp], #48
    	ret
    	.globl	sub_frame
    sub_frame:
    	sub	sp, sp, #64
    	stp	x29, x30, [sp, #48]
    	add	x29, sp, #48
    	bl	cb
    	ldp	x29, x30, [sp, #48]
    	add	sp, sp, #64
    	ret
    	.globl	mov_sp
    mov_sp:
    	stp	x29, x30, [sp, #-32]!
    	mov	x29, sp
    	str	x19, [sp, #16]
    	sub	sp, sp, #32
    	bl	cb
    	mov	sp, x29
    	ldr	x19, [sp, #16]
    	ldp	x29, x30, [sp], #32
    	ret
    	.globl	leaf
    leaf:
    	add	x0, x0, #1
    	ret
    	.globl	leaf_locals
    leaf_locals:
    	sub	sp, sp, #16
    	str	x0, [sp, #8]
    	ldr	x0, [sp, #8]
    	add	sp, sp, #16
    	ret
    	.globl	leaf_pac
    leaf_pac:
    	paciasp
    	add	x0, x0, #1
    	autiasp
    	ret
    """;

let REFUSED = """
    	.text
    	.globl	sp_in_body
    sp_in_body:
    	stp	x29, x30, [sp, #-16]!
    	mov	x29, sp
    	sub	sp, sp, #16
    	bl	cb
    	add	sp, sp, #32
    	ret
    	.globl	wrong_pop
    wrong_pop:
    	stp	x29, x30, [sp, #-16]!
    	bl	cb
    	ldp	x29, x30, [sp], #32
    	ret
    	.globl	no_epilogue
    no_epilogue:
    	stp	x29, x30, [sp, #-16]!
    	bl	cb
    	ret
    	.globl	with_data
    with_data:
    	ret
    	.word	7
    	.globl	ok_after
    ok_after:
    	ret
    """;

// with_directives is a --cfi case's source for GNU as and llvm-mc, its
// lines kept (for -g): each directive of the FDEs --cfi made (in .text, the
// cases' one section of code) on the line of the statement at its address,
// after the line's labels and before the statement, but .cfi_endproc after
// the statement that ends at its address (before the next function's
// label); sep separates statements on a line (";" for GNU as, "%%" for
// llvm-mc on Darwin).
fn with_directives(src: const u8[:], l: arm64::Listing&, sep: const u8[:]) -> u8[>..] {
    var dirs: u8[>..] = [];
    for fi in arm64::dbg_cfi.fdes.len { arm64::cfi_text(arm64::dbg_cfi, fi, dirs); }
    var lines: const u8[:][>..] = [];
    for ln in split(src, '\n') { lines.push(ln); }
    var texts: u8[>..] = [];    // the directives, each ended by a NUL
    var slot: i64[>..] = [];    // each one's place: 2 * line (before its statement) or 2 * line + 1 (after it)
    for d in split(dirs, '\n') {
        if d.len == 0 { continue; }
        let sp = position(d, ' ');
        let addr, ok = parse_int(d[..sp], 10);
        let text = d[sp + 1..];
        var at = -1;
        if text == ".cfi_endproc" {
            for s in l.spans { if s.addr < addr && s.addr + s.len == addr && 2 * s.line + 1 > at { at = 2 * s.line + 1; } }
        } else {
            for s in l.spans { if s.addr == addr && (at < 0 || 2 * s.line < at) { at = 2 * s.line; } }
        }
        if at < 0 { at = 2 * (lines.len - 1) + 1; }
        slot.push(at);
        texts.append(text);
        texts.push(0);
    }
    var out: u8[>..] = [];
    for li in lines.len {
        let line = lines[li];
        // the line's labels, then its statement
        var j = 0;
        loop {
            var e = j;
            while e < line.len && (line[e] == ' ' || line[e] == '\t') { e += 1; }
            var w = e;
            while w < line.len && line[w] != ' ' && line[w] != '\t' && line[w] != ':' { w += 1; }
            if w < line.len && line[w] == ':' && w > e { j = w + 1; continue; }
            break;
        }
        out.append(line[..j]);
        var k = 0;
        for piece in split(texts, 0) {
            if k < slot.len && slot[k] == 2 * li { format(out, "\t", piece, " ", sep); }
            k += 1;
        }
        out.append(line[j..]);
        k = 0;
        for piece in split(texts, 0) {
            if k < slot.len && slot[k] == 2 * li + 1 { format(out, " ", sep, " ", piece); }
            k += 1;
        }
        if li + 1 < lines.len { out.push('\n'); }
    }
    return out;
}

fn build(c: Cases&) {
    add(c, "cfi-frame", ELF | MACHO, """
        	.text
        	.globl	f
        	.type	f, %function
        f:
        	.cfi_startproc
        	stp	x29, x30, [sp, #-32]!
        	.cfi_def_cfa_offset 32
        	.cfi_offset w29, -32
        	.cfi_offset w30, -24
        	mov	x29, sp
        	.cfi_def_cfa w29, 32
        	str	x19, [sp, #16]
        	.cfi_offset w19, -16
        	bl	g
        	ldr	x19, [sp, #16]
        	ldp	x29, x30, [sp], #32
        	.cfi_def_cfa sp, 0
        	.cfi_restore w19
        	.cfi_restore w29
        	.cfi_restore w30
        	ret
        	.cfi_endproc
        	.size	f, .-f
        """);
    add(c, "cfi-cies", ELF | MACHO, """
        	.text
        f:	.cfi_startproc
        	.cfi_def_cfa_offset 16
        	.cfi_offset w30, -16
        	str	x30, [sp, #-16]!
        	ldr	x30, [sp], #16
        	ret
        	.cfi_endproc
        g:	.cfi_startproc
        	sub	sp, sp, #32
        	.cfi_def_cfa_offset 32
        	add	sp, sp, #32
        	.cfi_def_cfa_offset 0
        	ret
        	.cfi_endproc
        h:	.cfi_startproc
        	.cfi_def_cfa_offset 16
        	.cfi_offset w30, -16
        	nop
        	.cfi_remember_state
        	.cfi_restore w30
        	.cfi_def_cfa_offset 0
        	ret
        	.cfi_restore_state
        	nop
        	ret
        	.cfi_endproc
        """);
    add(c, "cfi-keys-personality", ELF, """
        	.text
        k:	.cfi_startproc
        	.cfi_b_key_frame
        	pacibsp
        	.cfi_negate_ra_state
        	stp	x29, x30, [sp, #-16]!
        	.cfi_def_cfa_offset 16
        	.cfi_offset w29, -16
        	.cfi_offset w30, -8
        	ldp	x29, x30, [sp], #16
        	autibsp
        	ret
        	.cfi_endproc
        m:	.cfi_startproc
        	.cfi_personality 0x9b, __gxx_personality_v0
        	.cfi_lsda 0x1b, .LLSDA0
        	nop
        	.cfi_def_cfa_offset 64
        	.cfi_offset d8, -8
        	.cfi_offset x19, -64
        	nop
        	.rept 20
        	nop
        	.endr
        	.cfi_offset x20, -56
        	ret
        	.cfi_endproc
        	.section .gcc_except_table,"a",%progbits
        .LLSDA0: .byte 0xff
        """);
    add(c, "cfi-directives", ELF, """
        	.text
        a:	.cfi_startproc simple
        	.cfi_def_cfa sp, 0
        	nop
        	.cfi_def_cfa_register x29
        	.cfi_adjust_cfa_offset 32
        	.cfi_rel_offset x19, 8
        	.cfi_val_offset x20, -16
        	nop
        	.cfi_undefined x21
        	.cfi_same_value x22
        	.cfi_restore x19, x20
        	.cfi_register x30, x9
        	.cfi_window_save
        	.cfi_escape 0x16, 0x1e, 0x02, 0x70, 0x00
        	ret
        	.cfi_endproc
        b:	.cfi_startproc
        	.cfi_signal_frame
        	.cfi_return_column x30
        	nop
        	.cfi_def_cfa_offset 2000
        	.cfi_offset d15, -1600
        	.cfi_restore d15
        	.rept 70
        	nop
        	.endr
        	.cfi_def_cfa x29, 16
        	ret
        	.cfi_endproc
        """);
    add(c, "cfi-debug-frame", ELF, """
        	.cfi_sections .debug_frame
        	.text
        	.globl	f
        f:	.cfi_startproc
        	nop
        	.cfi_def_cfa_offset 16
        	ret
        	.cfi_endproc
        g:	.cfi_startproc
        	ret
        	.cfi_endproc
        """);
    add(c, "cfi-both-frames", ELF, """
        	.cfi_sections .eh_frame, .debug_frame
        	.text
        	.globl	f
        f:	.cfi_startproc
        	nop
        	.cfi_def_cfa_offset 16
        	ret
        	.cfi_endproc
        """);
    add(c, "loc", ELF | MACHO, """
        	.file	1 "src/x.goose"
        	.text
        	.globl	f
        f:
        	.loc	1 3 0
        	nop
        	.loc	1 4 5
        	add	x0, x0, #1
        	.loc	1 10 0 prologue_end
        	ret
        	.loc	1 2 0 is_stmt 0
        	nop
        """);
    add(c, "loc-flags", ELF | MACHO, """
        	.file 1 "a.goose"
        	.file 2 "lib/b.goose"
        	.text
        f:
        	.loc 1 5
        	nop
        	nop
        	.loc 1 5
        	nop
        	.loc 1 7 2 basic_block
        	.loc 1 8 discriminator 3
        	ret
        	.loc 2 1000 epilogue_begin
        	nop
        	.loc 2 3 isa 1
        	nop
        	.loc 1 200
        	.rept 300
        	nop
        	.endr
        	.loc 1 1
        	.word 7
        	ret
        """);
    add(c, "g", G | ELF | MACHO, """
        	.text
        	.globl	f
        	.type	f, %function
        f:
        	stp	x29, x30, [sp, #-32]!
        	mov	x29, sp
        	str	x19, [sp, #16]
        	mov	x19, x0
        	bl	g
        	add	x0, x0, x19
        	ldr	x19, [sp, #16]
        	ldp	x29, x30, [sp], #32
        	ret
        	.size	f, .-f
        local:	nop
        	nop
        	ret
        """);
    add(c, "g-same-line", G | ELF, """
        	.text
        f:	nop; nop
        	ret; nop
        	nop
        """);
    add(c, "g-functions", G | ELF, """
        	.text
        	.globl	f
        	.type	f, %function
        f:	nop
        	ret
        	.type	g, %function
        g:	nop
        	ret
        	.size	g, .-g
        	.globl	h
        	.type	h, %function
        h:	ret
        	.size	h, .-h
        	.type	i, %object
        i:	nop
        	.size	i, .-i
        	.data
        d:	.word 1
        """);
    add(c, "g-sections-cfi", G | ELF, """
        	.text
        	.globl	f
        	.type	f, %function
        f:	.cfi_startproc
        	stp	x29, x30, [sp, #-16]!
        	.cfi_def_cfa_offset 16
        	mov	x29, sp
        	bl	g
        	ldp	x29, x30, [sp], #16
        	ret
        	.cfi_endproc
        	.size	f, .-f
        	.section .text.b,"ax",%progbits
        h:	nop
        	ret
        	.data
        d:	.word 1
        """);
    add(c, "g-loc", G | ELF | MACHO, """
        	.file 1 "q.goose"
        	.text
        	.type	f, %function
        f:
        	.loc 1 2
        	nop
        	ret
        	.size	f, .-f
        """);
    add(c, "g-macro-include", G | ELF | MACHO, """
        	.text
        	.macro two
        	nop
        	nop
        	.endm
        f:	nop
        	two
        	.include "part.s"
        	.rept 2
        	ret
        	.endr
        	nop
        """);
    add(c, "g-repeats", G | ELF | MACHO, """
        	.text
        f:	nop
        	.irp	r, x0, x1
        	add	\r, \r, #1
        	nop
        	.endr
        	.irpc	c, 012
        	add	x\c, x\c, #1
        	.endr
        	.rept	2
        	.irp	r, x5
        	nop
        	.endr
        	.endr
        	ret
        """);
    add(c, "cfi-shapes", CFI | ELF | MACHO, SHAPES);
    add(c, "cfi-shapes-g", G | CFI | ELF | MACHO, SHAPES);
    add(c, "cfi-refused", CFI | ELF | MACHO, REFUSED);
    add(c, "cfi-compact-offset", MACHO, """
        	.text
        	.globl	c
        c:	.cfi_startproc
        	stp	x29, x30, [sp, #-32]!
        	mov	x29, sp
        	.cfi_def_cfa w29, 32
        	.cfi_offset w30, -24
        	.cfi_offset w29, -32
        	ldp	x29, x30, [sp], #32
        	ret
        	.cfi_endproc
        """);
    add(c, "cfi-compact", MACHO, """
        	.text
        	.globl	a
        a:	.cfi_startproc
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
        	ret
        	.cfi_endproc
        	.globl	b
        b:	.cfi_startproc
        	stp	d9, d8, [sp, #-32]!
        	stp	x29, x30, [sp, #16]
        	add	x29, sp, #16
        	.cfi_def_cfa w29, 16
        	.cfi_offset w30, -8
        	.cfi_offset w29, -16
        	.cfi_offset b8, -24
        	.cfi_offset b9, -32
        	ret
        	.cfi_endproc
        	.globl	d
        d:	.cfi_startproc
        	ret
        	.cfi_endproc
        	.globl	e
        e:	.cfi_startproc
        	sub	sp, sp, #16
        	.cfi_def_cfa_offset 16
        	stp	x20, x19, [sp]
        	.cfi_offset w19, -8
        	.cfi_offset w20, -16
        	ret
        	.cfi_endproc
        	.globl	k
        k:	.cfi_startproc
        	stp	x29, x30, [sp, #-16]!
        	.cfi_def_cfa_offset 16
        	.cfi_offset w30, -8
        	.cfi_offset w29, -16
        	.cfi_remember_state
        	ldp	x29, x30, [sp], #16
        	.cfi_def_cfa_offset 0
        	ret
        	.cfi_restore_state
        	ret
        	.cfi_endproc
        """);
}
