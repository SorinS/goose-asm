// The AArch64 half's tests that need no other assembler: the entry points,
// the bitmask immediate both ways over every field, programs, listings,
// labels for a line, origins, errors; then the regression baseline
// (test/fixtures/arm64-expected.txt): every line of the coverage sweep, its
// bytes or error and its disassembly, and every object case, byte for
// byte, as recorded (the difftest checks them against llvm-mc and GNU as).
//
//     goose run test/arm64.goose [-- --update]
//
// --update rewrites the baseline from goose-asm's results: after a change
// that means to alter them, read the diff before committing it.

import std;
import os;
import asm from "..";
import asm.arm64;
import arm64_sweep;
import arm64_objects;
import arm64_debug;

var failed = 0;
var checks = 0;

fn check(ok: bool, what: const u8[:]) {
    checks += 1;
    if !ok { print("FAIL ", what); failed += 1; }
}

fn hexs(b: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    for c in b { format_int(out, c, 16, 2, '0'); }
    return out;
}

// The bitmask immediate: every field that decodes to a value encodes back to
// exactly those fields, for 32- and 64-bit registers, and the values that
// are no logical immediate are refused.
fn test_bitmask() {
    for size in [32, 64] {
        var seen = 0;
        for n: u32 in 0..2 {
            if n == 1 && size == 32 { continue; }
            for imms: u32 in 0..64 {
                let combined = (n << 6) | ((~imms) & 0x3F);
                if combined == 0 { continue; }
                let esize = 1 << (63 - clz(combined));
                for immr: u32 in 0..esize as u32 {
                    let v, ok = arm64::decode_bitmask(n, imms, immr, size);
                    if !ok { continue; }
                    let gn, gr, gs, ok2 = arm64::encode_bitmask(v, size);
                    check(ok2 && gn == n && gr == immr && gs == imms, str("bitmask ", size, " N=", n, " imms=", imms, " immr=", immr));
                    seen += 1;
                }
            }
        }
        check(seen > 1000, str("bitmask ", size, ": ", seen, " values"));
    }
    let bad: const u64[4] = [0, 0xFFFFFFFFFFFFFFFF, 0x0000000500000005, 0x0102010201020102];
    for v in bad {
        let n, r, s, ok = arm64::encode_bitmask(v, 64);
        check(!ok, str("bitmask refuses ", v));
    }
    let n, r, s, ok = arm64::encode_bitmask(0x100000001, 32);
    check(!ok, "bitmask refuses a 33-bit value for a 32-bit register");
}

// The entry points.
fn test_entry_points() {
    let b1, e1 = arm64::assemble("add x0, x1, x2, lsl #4");
    check(e1 == "" && hexs(b1) == "2010028b", str("assemble: ", hexs(b1), " ", e1));
    let b2, e2 = arm64::assemble("   // a comment");
    check(e2 == "" && b2.len == 0, "assemble of a comment gives no bytes");
    let b3, e3 = arm64::assemble("nop; ret");
    check(e3 == "" && hexs(b3) == "1f2003d5c0035fd6", str("assemble of two statements: ", hexs(b3), " ", e3));
    let b4, e4 = arm64::assemble("add x0, x1");
    check(e4 == "arm64 \"add x0, x1\": expected 3-4 operands", str("error: ", e4));
    let b5, e5 = arm64::assemble("frob x0");
    check(e5 == "arm64 \"frob x0\": unknown instruction \"frob\"", str("error: ", e5));
    let b6, e6 = arm64::assemble("b nowhere");
    check(e6 == "arm64 \"b nowhere\": undefined symbol \"nowhere\"", str("error: ", e6));
    let w, has, e7 = arm64::assemble_word("STP X29, X30, [SP, #-16]!");
    check(e7 == "" && has && w == 0xA9BF7BFD, "assemble_word, upper case");
    let t1, d1 = arm64::disassemble(0x8B021020);
    check(d1 == "" && t1 == "add x0, x1, x2, lsl #4", str("disassemble: ", t1));
    let t2, d2 = arm64::disassemble_bytes([0x1F, 0x20, 0x03, 0xD5]);
    check(d2 == "" && t2 == "nop", "disassemble_bytes");
    let t3, d3 = arm64::disassemble_bytes([0x1F, 0x20]);
    check(d3.len > 0 && t3.len == 0, "disassemble_bytes of 2 bytes is an error");
    let t4, d4 = arm64::disassemble(0x00010000);
    check(d4 == "arm64 disasm: unknown encoding 00010000", str("disassemble 0x00010000: ", d4));
    let t5, d5 = arm64::disassemble(0);
    check(d5 == "" && t5 == "udf #0", str("disassemble 0: ", t5, d5));
    let ms = arm64::mnemonics();
    var sorted = true;
    for i in 1..ms.len { if compare(ms[i - 1], ms[i]) >= 0 { sorted = false; } }
    check(sorted && ms.len > 200, str("mnemonics: ", ms.len, ", sorted and once each"));
    check(arm64::is_mnemonic("add") && arm64::is_mnemonic("b.eq") && arm64::is_mnemonic("zip1") && !arm64::is_mnemonic("frob"), "is_mnemonic");
    check(arm64::is_mnemonic("ldaddalb") && arm64::is_mnemonic("ld4r") && arm64::is_mnemonic("bfc") && arm64::is_mnemonic("paciasp") &&
          arm64::is_mnemonic("dc") && !arm64::is_mnemonic("ldaddla") && arm64::is_mnemonic("sqrdmlah") && arm64::is_mnemonic("umlal2") &&
          arm64::is_mnemonic("sqxtun2") && arm64::is_mnemonic("fcmla") && !arm64::is_mnemonic("sqadd2"), "is_mnemonic of the extensions");
}

// Programs: branches to labels forward and back (the bytes are GNU as's and
// llvm-mc's), a listing's spans, the labels of a buffer for one line.
fn test_programs() {
    let srcs: const u8[:][4] = [
        "start:\n  movz x0, #0\nloop:\n  add x0, x0, #1\n  subs x1, x1, #1\n  b.ne loop\n  ret\n",
        "  subs xzr, x0, x1\n  b.eq equal\n  movz x2, #1\nequal:\n  ret\n",
        "  bl func\n  b done\nfunc:\n  add x0, x0, #1\n  ret\ndone:\n  ret\n",
        "  cbz x0, skip\n  add x1, x1, #1\nskip:\n  cbnz x1, skip\n  ret\n",
    ];
    let want: const u8[:][4] = [
        "000080d200040091210400f1c1ffff54c0035fd6",
        "1f0001eb40000054220080d2c0035fd6",
        "020000940300001400040091c0035fd6c0035fd6",
        "400000b421040091010000b5c0035fd6",
    ];
    for s, k in srcs {
        let b, err = arm64::assemble_program(s);
        check(err == "" && hexs(b) == want[k], str("program ", k, ": ", hexs(b), " ", err));
    }
    // a ';' in a comment does not end it
    let bc, ec = arm64::assemble_program("nop // a ; add x0, x0, #1\n# x ; mov x0, #1\nret\n");
    check(ec == "" && hexs(bc) == "1f2003d5c0035fd6", str("a ';' in a comment: ", hexs(bc), " ", ec));
    var l = arm64::Listing { .. };
    let err = arm64::assemble_listing(l, srcs[0]);
    check(err == "" && l.spans.len == 5, str("listing: ", l.spans.len, " spans"));
    if l.spans.len == 5 {
        let lines: const i64[5] = [1, 3, 4, 5, 6];
        for s, k in l.spans {
            check(s.line == lines[k] && s.addr == k * 4 && s.len == 4, str("span ", k, ": ", s.line, " ", s.addr, " ", s.len));
        }
    }
    var labels = arm64::Labels { .. };
    arm64::collect_labels(labels, "start:\n  movz x0, #0\nloop:\n  b.ne loop\n");
    check(labels.addrs.len == 2 && arm64::label_name(labels, 0) == "start" && labels.addrs[0] == 0 &&
          arm64::label_name(labels, 1) == "loop" && labels.addrs[1] == 4, "collect_labels");
    let b1, e1 = arm64::assemble_line("b.ne loop", labels);
    check(e1 == "" && hexs(b1) == "21000054", str("assemble_line: ", hexs(b1), " ", e1));
    let b2, e2 = arm64::assemble_line("loop:", labels);
    check(e2 == "" && b2.len == 0, "assemble_line of a label alone gives no bytes");
}

// A flat image at a load address: the sections in order (.data right after
// .text, as it is not aligned), adrp's page and :lo12: from the addresses,
// .quad the absolute address.
fn test_origin() {
    var l = arm64::Listing { .. };
    let src = "start: nop\n.data\nv: .quad start, v\n.text\nadrp x0, v\nadd x0, x0, :lo12:v\nldr x1, [x0, :lo12:v]\nadr x2, start\nb start\n";
    let err = arm64::assemble_listing_at(l, src, 0x10000);
    check(err == "" && hexs(l.bytes) == "1f2003d50000009000600091010c40f982ffff10fbffff1700000100000000001800010000000000", str("origin: ", hexs(l.bytes), " ", err));
}

// Errors name the line: its text, and its number in the listing.
fn test_errors() {
    var l = arm64::Listing { .. };
    let err = arm64::assemble_listing(l, "nop\nnop\n  ldr x0, [xzr]\n");
    check(err == "arm64 \"ldr x0, [xzr]\": bad base register in \"[xzr]\"" && l.err_line == 2, str("error: ", err, " at ", l.err_line));
    let err2 = arm64::assemble_listing(l, "x:\nx:\n");
    check(err2 == "arm64 \"x\": symbol \"x\" is already defined" && l.err_line == 1, str("error: ", err2, " at ", l.err_line));
    let err3 = arm64::assemble_listing(l, ".frob 1\n");
    check(err3 == "arm64 \".frob 1\": unknown directive .frob", str("error: ", err3));
    let err4 = arm64::assemble_object(l, ".text\nbl puts\n");
    check(err4 == "" && l.bytes.len > 64 && l.bytes[0] == 0x7F && l.bytes[1] == 'E' && l.bytes[18] == 183, "assemble_object: an ELF64 object for AArch64");
    let err5 = arm64::assemble_macho(l, ".text\nbl puts\n", "_");
    check(err5 == "" && l.bytes.len > 32 && hexs(l.bytes[..8]) == "cffaedfe0c000001", str("assemble_macho: a Mach-O object for arm64 ", err5));
}

// The unpredictable forms the assembler refuses, as llvm-mc does (GNU as
// warns), and the architecture's optional #0 after an atomic's base, which
// GNU as takes and llvm-mc does not; and two lines one assembler takes
// otherwise: llvm-mc reads 33 fixed-point bits of a W register as 1, GNU as
// an fmov immediate written in hexadecimal as the value's bits.
fn test_unpredictable() {
    let bad: const u8[:][10] = ["stxr w0, x0, [x1]", "stxr w1, x0, [x1]", "stxr wzr, wzr, [x1]", "stlxp w1, x0, x1, [x2]",
                                "stxp w2, x0, x1, [x2]", "ldraa x0, [x0, #8]!", "prfm #24, [x0, x1]", "prfum ir, [x0]",
                                "scvtf s0, w1, #33", "fmov d0, #0x3ff0000000000000"];
    for t in bad {
        let b, err = arm64::assemble(t);
        check(err.len > 0, str("refuses ", t));
    }
    let good: const u8[:][6] = ["cas x0, x1, [x2, #0]", "casp x0, x1, x2, x3, [x4, #0]", "ldadd x0, x1, [x2, #0]",
                                "stadd x0, [x1, #0]", "swpal w0, w1, [sp, #0]", "stxr wzr, x1, [sp]"];
    let want: const u8[:][6] = ["417ca0c8", "827c2048", "410020f8", "3f0020f8", "e183e0b8", "e17f1fc8"];
    for t, k in good {
        let b, err = arm64::assemble(t);
        check(err == "" && hexs(b) == want[k], str(t, ": ", hexs(b), " ", err));
    }
}

// The reader: macros, repeats and conditionals in a flat image, the
// listing's lines of what they made, .include and .incbin through
// assemble_file's function value (with an include directory), and the
// errors, at the right line.
fn test_reader() {
    let b1, e1 = arm64::assemble_program(".macro two r\nadd \\r, \\r, \\r\n.endm\ntwo x1\n.rept 2\nnop\n.endr\n.if 1\nret\n.else\nbrk #0\n.endif\n");
    check(e1 == "" && hexs(b1) == "2100018b1f2003d51f2003d5c0035fd6", str("macros in a flat image: ", hexs(b1), " ", e1));
    var l = arm64::Listing { .. };
    let e2 = arm64::assemble_listing(l, "nop\n.macro m\nnop\nnop\n.endm\nm\n");
    check(e2 == "" && l.spans.len == 3 && l.spans[1].line == 5 && l.spans[2].line == 5, "a macro's statements are listed at its call");
    // .include and .incbin read through the function value: the name as
    // given, then each include directory
    fn files(path: const u8[:], data: u8[>..]&) -> u8[>..] {
        if path == "lib/defs.s" { data.append(".equ K, 3\n.macro inc r\nadd \\r, \\r, #K\n.endm\n"); return ""; }
        if path == "bad.s" { data.append("nop\nfrob x0\n"); return ""; }
        if path == "b.bin" { data.append("\x01\x02\x03\x04"); return ""; }
        return "no such file";
    }
    let opts = arm64::Options { include_dirs: "elsewhere\nlib" };
    let e3 = arm64::assemble_file(l, ".include \"defs.s\"\ninc x2\n.incbin \"b.bin\", 1, 2\n.align 2\n", opts, files);
    check(e3 == "" && hexs(l.bytes) == "420c009102030000", str(".include and .incbin: ", hexs(l.bytes), " ", e3));
    let e4 = arm64::assemble_file(l, "nop\n.include \"bad.s\"\n", opts, files);
    check(e4 == "bad.s:2: arm64 \"frob x0\": unknown instruction \"frob\"" && l.err_line == 1, str("an error in an included file: ", e4, " at ", l.err_line));
    let e5 = arm64::assemble_file(l, ".include \"none.s\"\n", opts, files);
    check(e5 == "arm64 \".include \\\"none.s\\\"\": can't open \"none.s\" for reading: no such file", str("a file not found: ", e5));
    let e6 = arm64::assemble_object(l, ".include \"defs.s\"\n");
    check(find(e6, "no files here") >= 0, str(".include without files: ", e6));
    // errors
    let bad: const u8[:][7] = [".macro m\nnop\n", ".endif\n", "nop\n.if 1\nnop\n", ".macro m a\n.endm\nm 1, 2\n", ".macro m a:req\n.endm\nm\n",
                               ".if x\n.endif\nx = 1\n", ".rept -1\n.endr\n"];
    let want: const u8[:][7] = ["unexpected end of file in macro \"m\" definition", ".endif without .if", "end of file inside a conditional",
                                "too many positional arguments", "missing value for required parameter \"a\" of macro \"m\"",
                                "non-constant expression in a conditional", ".rept with a negative count"];
    let lines: const i64[7] = [0, 0, 1, 2, 2, 0, 0];
    for src, k in bad {
        let e = arm64::assemble_listing(l, src);
        check(find(e, want[k]) >= 0 && l.err_line == lines[k], str("error ", k, ": ", e, " at ", l.err_line));
    }
    // a .uleb128 of a label after it: its size found by a second assembly
    let e7 = arm64::assemble_object(l, ".data\n.La: .uleb128 .Lb - .La\n.skip 200\n.Lb: .byte 1\n");
    let b8, e8 = arm64::assemble_program(".data\n.La: .uleb128 .Lb - .La\n.skip 200\n.Lb: .byte 1\n");
    check(e7 == "" && e8 == "" && b8.len == 203 && b8[0] == 0xCA && b8[1] == 0x01, str(".uleb128 forward: ", b8.len, " ", e8));
    // .float rounds a tie away from zero as GNU as does, to even in a
    // Mach-O object as llvm-mc does
    let b9, e9 = arm64::assemble_program(".data\n.float 281e7, nan, -inf\n.double 0.1\n.float16 3657\n");
    check(e9 == "" && hexs(b9) == "337d274fffffff7f000080ff9a9999999999b93f256b", str(".float: ", hexs(b9), " ", e9));
}

// The relocation operators: the PC-relative and signed MOVW groups
// resolved in a flat image (movz or movn by the sign), and what each
// instruction refuses.
fn test_relocations() {
    let b1, e1 = arm64::assemble_program("start: nop\nmovz x0, #:prel_g0:there\nmovz x1, #:prel_g1:start\nthere: movz x2, #:abs_g0_s:-5\nmovn x3, #:abs_g1_s:0x30000\n");
    check(e1 == "" && hexs(b1) == "1f2003d5000180d20100a092820080926300a0d2", str("PC-relative and signed MOVW in a flat image: ", hexs(b1), " ", e1));
    let bad: const u8[:][8] = ["movk x0, #:prel_g0:sym", "sub x0, x1, #:lo12:sym", "ldr w0, [x1, :got_lo12:sym]", "ldr q0, [x1, #:tprel_lo12:sym]",
                               "adr x0, :got:sym", "b :lo12:sym", "adrp x0, :got:sym", ".tlsdesccall sym"];
    let want: const u8[:][8] = ["is not allowed for movk", "a relocation operator is for add", ":got_lo12: is for a 64-bit load",
                                ":tprel_lo12: is not for a load or store of 16 bytes", "relocation operator :got: is not one adr takes",
                                "is not one a branch takes", ":got: needs an object (-f elf)", ".tlsdesccall needs an ELF object"];
    var l = arm64::Listing { .. };
    for src, k in bad {
        let e = if k < 6 { arm64::assemble_object(l, src) } else { arm64::assemble_listing(l, src) };
        check(find(e, want[k]) >= 0, str("refuses ", src, ": ", e));
    }
}

// Mach-O: Apple's relocation syntax there alone, .subsections_via_symbols'
// header flag, GNU's section names with no Mach-O place, groups.
fn test_macho() {
    var l = arm64::Listing { .. };
    let e1 = arm64::assemble_object(l, "adrp x0, sym@PAGE\n");
    check(find(e1, "Apple's relocation syntax (sym@PAGE) is for a Mach-O object") >= 0, str("@PAGE in an ELF object: ", e1));
    let e2 = arm64::assemble_macho(l, ".text\nret\n.subsections_via_symbols\n", "_");
    check(e2 == "" && l.bytes.len > 28 && l.bytes[25] == 0x20, str(".subsections_via_symbols: ", e2));
    let e3 = arm64::assemble_macho(l, ".section .preinit_array,\"aw\"\n.quad 0\n", "_");
    check(find(e3, "has no Mach-O name") >= 0, str(".preinit_array: ", e3));
    let e4 = arm64::assemble_macho(l, ".section .text.f,\"axG\",@progbits,f,comdat\nret\n", "_");
    check(find(e4, "a section group (G) has no place in a Mach-O object") >= 0, str("a group: ", e4));
    let e5 = arm64::assemble_macho(l, "adrp x0, _v@TLVPPAGE\nldr x0, [x0, _v@TLVPPAGEOFF+8]\n", "");
    check(find(e5, "cannot have an addend") >= 0, str("@TLVPPAGEOFF with an addend: ", e5));
    let e6 = arm64::assemble_object(l, ".tbss x, 4\n");
    check(find(e6, "unknown directive .tbss") >= 0, str(".tbss in an ELF object: ", e6));
}

// The regression baseline.
fn baseline(update: bool) {
    var sw = a64sweep::Sweep { .. };
    a64sweep::build(sw);
    var out: u8[>..] = [];
    out.append("# goose-asm's AArch64 results: each line of the coverage sweep (its bytes or error, and\n");
    out.append("# its disassembly) and each object case. test/arm64.goose -- --update rewrites it.\n");
    for k in sw.lines.len {
        let t = a64sweep::line_text(sw, k);
        let b, err = arm64::assemble(t);
        format(out, "line\t", t, "\t");
        if err.len > 0 { format(out, "error\t", err, "\n"); continue; }
        format(out, hexs(b));
        if b.len == 4 {
            let d, derr = arm64::disassemble_bytes(b);
            if derr.len > 0 { format(out, "\t", derr); } else { format(out, "\t", d); }
        }
        out.push('\n');
    }
    var cases = a64objects::Cases { .. };
    a64objects::build(cases);
    // (.include and .incbin read the cases' files)
    let eopts = arm64::Options { format: "elf", include_dirs: a64objects::INCLUDE_DIRS };
    let mopts = arm64::Options { format: "macho", prefix: "_", include_dirs: a64objects::INCLUDE_DIRS };
    for i in cases.ends.len {
        var l = arm64::Listing { .. };
        let err = arm64::assemble_file(l, a64objects::case_text(cases, i), eopts, a64objects::read_case_file);
        format(out, "object\t", a64objects::case_name(cases, i), "\t");
        if err.len > 0 { format(out, err, "\n"); } else { format(out, hexs(l.bytes), "\n"); }
    }
    // Every case as a Mach-O object (C's names with their underscore), and
    // the Mach-O cases.
    var mcases = a64objects::Cases { .. };
    a64objects::build(mcases);
    a64objects::build_macho(mcases);
    a64objects::build_apple(mcases);
    let aopts = arm64::Options { format: "macho", include_dirs: a64objects::INCLUDE_DIRS };
    for i in mcases.ends.len {
        var l = arm64::Listing { .. };
        let apple = a64objects::is_apple(a64objects::case_name(mcases, i));
        let err = arm64::assemble_file(l, a64objects::case_text(mcases, i), if apple { aopts } else { mopts }, a64objects::read_case_file);
        format(out, "macho\t", a64objects::case_name(mcases, i), "\t");
        if err.len > 0 { format(out, err, "\n"); } else { format(out, hexs(l.bytes), "\n"); }
    }
    // The debug and unwind cases, each as an ELF and a Mach-O object, and
    // what --cfi gave none
    var dcases = a64debug::Cases { .. };
    a64debug::build(dcases);
    for i in dcases.ends.len {
        let flags = dcases.flags[i];
        for macho in [false, true] {
            if (flags & (if macho { a64debug::MACHO } else { a64debug::ELF })) == 0 { continue; }
            let opts = arm64::Options { format: if macho { "macho" } else { "elf" }, prefix: if macho { "_" } else { "" },
                                        debug: (flags & a64debug::G) != 0, cfi: (flags & a64debug::CFI) != 0,
                                        name: a64debug::NAME, comp_dir: a64debug::DIR };
            var l = arm64::Listing { .. };
            let err = arm64::assemble_file(l, a64debug::case_text(dcases, i), opts, a64debug::read_case_file);
            format(out, if macho { "macho-debug\t" } else { "debug\t" }, a64debug::case_name(dcases, i), "\t");
            if err.len > 0 { format(out, err, "\n"); continue; }
            format(out, hexs(l.bytes), "\n");
            if l.cfi_why.len > 0 {
                for w in split(l.cfi_why, '\n') { if w.len > 0 { format(out, "cfi-none\t", w, "\n"); } }
            }
        }
    }
    let path = "test/fixtures/arm64-expected.txt";
    if update {
        if !write_file(path, out) { abort(str("cannot write ", path)); }
        print("rewrote ", path);
        return;
    }
    var want: u8[>..] = [];
    if !read_file(path, want) { check(false, str("cannot read ", path)); return; }
    if want == out {
        print("ok ", sw.lines.len, " sweep lines, ", cases.ends.len, " objects, ", mcases.ends.len, " Mach-O objects and ",
              dcases.ends.len, " debug and unwind cases as recorded");
        return;
    }
    let a = split(want, '\n');
    let b = split(out, '\n');
    var shown = 0;
    for i in max(a.len, b.len) {
        let x = if i < a.len { a[i] } else { "" };
        let y = if i < b.len { b[i] } else { "" };
        if x != y {
            if shown < 20 { print("  baseline: ", x); print("  now:      ", y); }
            shown += 1;
        }
    }
    check(false, str(shown, " lines of the baseline differ"));
}

fn main() {
    let update = args().len > 1 && args()[1] == "--update";
    test_bitmask();
    test_entry_points();
    test_programs();
    test_origin();
    test_errors();
    test_unpredictable();
    test_reader();
    test_relocations();
    test_macho();
    print("ok ", checks - failed, " of ", checks, " unit checks");
    baseline(update);
    if failed > 0 { print(failed, " failures"); exit(1); }
}
