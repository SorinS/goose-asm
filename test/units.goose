// Unit tests that need no nasm: detect_bits, 64-bit-only forms refused in
// 32-bit mode, single lines against a buffer's labels, text.goose's helpers
// (quoting, whitespace, number parsing), and the entry points agreeing with
// each other.
//
//     goose run test/units.goose

import std;
import os;
import asm from "..";

var failed = 0;

fn check(ok: bool, what: const u8[:]) {
    if ok { print("ok   ", what); } else { print("FAIL ", what); failed += 1; }
}

fn hexs(b: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    for c, i in b {
        if i > 0 { out.push(' '); }
        format_int(out, c, 16, 2, '0');
    }
    return out;
}

// detect_bits: the directive's spellings and the default.
fn test_detect_bits() {
    let srcs: const u8[:][7] = [
        "mov rax, rbx",              // no directive → default 64
        "BITS 64\n mov rax, rbx",    // explicit 64
        "BITS 32\n mov eax, ebx",    // explicit 32
        "  bits 32\n",               // case-insensitive, indented
        "[BITS 32]\n",               // bracketed form
        "; BITS 32 in a comment\n",  // comment, not a directive
        "BITS 16\n",                 // 16-bit code
    ];
    let want: const i64[7] = [64, 64, 32, 32, 32, 64, 16];
    for s, k in srcs {
        let got = asm::detect_bits(s);
        check(got == want[k], str("detect_bits(", asm::quoted(s), ") = ", got, ", want ", want[k]));
    }
}

// 64-bit-only constructs must not encode in 32-bit mode.
fn test_mode32_rejects_long() {
    let srcs: const u8[:][4] = [
        "mov rax, rbx",       // r64
        "mov r8d, eax",       // extended reg needs REX
        "add rax, 1",         // r64
        "mov rax, [rip + 8]",
    ];
    for s in srcs {
        let b, err = asm::assemble_mode(s, asm::BITS32);
        check(err.len > 0, str("assemble_mode(", asm::quoted(s), ", BITS32) is an error (", err, ")"));
    }
}

// The editor's per-line entry points: a single
// line that branches to a label assembles when the label is known, and
// reports an undefined target otherwise. (Regression: per-line diagnostics
// used to flag every label jump as "cannot parse operand".)
fn test_assemble_line_label_context() {
    let src = "start:\n  je done\n  jmp start\ndone:\n  ret\n";
    var syms = asm::Symbols { .. };
    asm::collect_labels(syms, src);
    check(syms.labels.contains("start"), "collect_labels found 'start'");
    check(syms.labels.contains("done"), "collect_labels found 'done'");
    let lines: const u8[:][3] = ["je done", "jmp start", "  loop: dec rcx"];
    for l in lines {
        let b, err = asm::assemble_line(l, syms.labels);
        check(err.len == 0, str("assemble_line(", asm::quoted(l), ") with labels: ", hexs(b), err));
    }
    let b1, err1 = asm::assemble_line("je nowhere", syms.labels);
    check(err1.len > 0, str("assemble_line(je nowhere) is an undefined-target error: ", err1));
    let b2, err2 = asm::assemble_line("done:", syms.labels);
    check(err2.len == 0 && b2.len == 0, "assemble_line(label-only) gives no bytes and no error");
}

// text.goose's helpers: quoting as error messages show strings, Unicode
// whitespace, and the number parsers' rules.
fn test_text() {
    let qs: const u8[:][10] = ["a\tb\"c\\", "\xff", "é", "\xc2\xa0", "\x7f", "\x00", "\x07\x08\x0c\x0b", "x\xe2\x80\x8by",
                               "\xf0\x9f\x98\x80", "\xe2\x82"];
    let qw: const u8[:][10] = ["\"a\\tb\\\"c\\\\\"", "\"\\xff\"", "\"é\"", "\"\\u00a0\"", "\"\\x7f\"", "\"\\x00\"",
                               "\"\\a\\b\\f\\v\"", "\"x\\u200by\"", "\"\xf0\x9f\x98\x80\"", "\"\\xe2\\x82\""];
    for s, k in qs {
        let q = asm::quoted(s);
        check(q == qw[k], str("quote: ", q, ", want ", qw[k]));
    }
    let bs: const u8[11] = ['<', 0xc3, 0xa0, '\'', '"', '\\', 0, 0x80, 0xad, 'A', '\n'];
    let bw: const u8[:][11] = ["'<'", "'Ã'", "'\\u00a0'", "'\\''", "'\"'", "'\\\\'", "'\\x00'", "'\\u0080'", "'\\u00ad'",
                               "'A'", "'\\n'"];
    for c, k in bs {
        let q = asm::quoted_byte(c);
        check(q == bw[k], str("quote_byte: ", q, ", want ", bw[k]));
    }

    // fields and trim_space with Unicode's spaces.
    let f1 = asm::fields("a\xc2\xa0b");
    check(f1.len == 2 && f1[0] == "a" && f1[1] == "b", "fields splits at U+00A0");
    check(asm::fields(" \t\n").len == 0, "fields of spaces is empty");
    check(asm::trim_space("\xe3\x80\x80x\xe2\x80\x80") == "x", "trim_space trims U+3000 and U+2000");
    check(asm::trim_space("a\xc2\xa0b") == "a\xc2\xa0b", "trim_space keeps an inner U+00A0");
    let f2 = asm::fields("a\xc2\x85b");
    check(f2.len == 2, "fields splits at U+0085");
    let f3 = asm::fields("a\xc2b");
    check(f3.len == 1 && f3[0] == "a\xc2b", "fields keeps a byte that is not UTF-8");
    check(asm::fields("x\xe2\x80\x8by").len == 1, "fields keeps U+200B, which is not a space");

    // strconv.ParseUint, ParseInt and Atoi.
    fn u(s: const u8[:], base: i64, bits: i64, want: u64, want_ok: bool) {
        let v, ok = asm::parse_uint(s, base, bits);
        check(ok == want_ok && (!ok || v == want), str("parse_uint(", asm::quoted(s), ", ", base, ", ", bits, ") = ", v, " ", ok));
    }
    u("ff", 16, 64, 255, true);
    u("", 16, 64, 0, false);
    u("1_0", 10, 64, 0, false);
    u("18446744073709551616", 10, 64, 0, false);
    u("18446744073709551615", 10, 64, 18446744073709551615, true);
    u("+1", 16, 64, 0, false);
    u("FF", 16, 8, 255, true);
    u("100", 16, 8, 0, false);
    fn i(s: const u8[:], base: i64, bits: i64, want: i64, want_ok: bool) {
        let v, ok = asm::parse_int(s, base, bits);
        check(ok == want_ok && (!ok || v == want), str("parse_int(", asm::quoted(s), ", ", base, ", ", bits, ") = ", v, " ", ok));
    }
    i("-9223372036854775808", 10, 64, -9223372036854775807 - 1, true);
    i("-9223372036854775809", 10, 64, 0, false);
    i("+1", 16, 32, 1, true);
    i("80000000", 16, 32, 0, false);
    i("-80000000", 16, 32, -2147483648, true);
    i("--1", 10, 64, 0, false);
    i("-", 10, 64, 0, false);
    fn a(s: const u8[:], want: i64, want_ok: bool) {
        let v, ok = asm::atoi(s);
        check(ok == want_ok && (!ok || v == want), str("atoi(", asm::quoted(s), ") = ", v, " ", ok));
    }
    a("+32", 32, true);
    a("-0", 0, true);
    a("32x", 0, false);
    a("", 0, false);
    a(" 32", 0, false);
    check(asm::hex2(5) == "05" && asm::hex2(0x107) == "107", "hex2 is %02x");
}

// The entry points agree: assemble_program is assemble_listing's bytes, and
// assemble is assemble_mode in 64-bit mode.
fn test_entry_points() {
    let src = "start:\n  mov ecx, 3\n  dec ecx\n  jnz start\n  ret\n";
    let b, err = asm::assemble_program(src);
    var l = asm::Listing { .. };
    let lerr = asm::assemble_listing(l, src);
    check(err.len == 0 && lerr.len == 0 && b == l.bytes, str("assemble_program == assemble_listing: ", hexs(b)));
    check(l.spans.len == 4 && l.spans[0].line == 1 && l.spans[3].addr == b.len - 1, "the listing's spans");
    let b1, e1 = asm::assemble("lock add qword [rax], 1");
    let b2, e2 = asm::assemble_mode("lock add qword [rax], 1", asm::BITS64);
    check(e1.len == 0 && e2.len == 0 && b1 == b2 && hexs(b1) == "f0 48 83 00 01", str("assemble == assemble_mode(BITS64): ", hexs(b1)));
    let pt, perr = asm::preprocess("%define N 2\nmov eax, N\n");
    check(perr.len == 0 && pt == "\nmov eax, 2", str("preprocess: ", asm::quoted(pt)));
}

// The vector, mask and tile registers, the decorations nasm writes after
// an operand, and VSIB memory operands.
fn test_vector_operands() {
    let r1, ok1 = asm::parse_operand("zmm25 {k3}{z}");
    check(ok1 && r1.kind == asm::OP_REG && r1.cls == asm::RC_ZMM && r1.reg == 25 && r1.mask == 3 && r1.zero,
          "zmm25 {k3}{z}: zmm 25, mask k3, zeroing");
    let r2, ok2 = asm::parse_operand("[rax+0x40]{1to16}");
    check(ok2 && r2.kind == asm::OP_MEM && r2.bcst == 16 && r2.mem_disp == 0x40, "[rax+0x40]{1to16}: a broadcast");
    let r3, ok3 = asm::parse_operand("[r9+ymm20*8+8]");
    check(ok3 && r3.mem_base == 9 && r3.mem_index == 20 && r3.index_cls == asm::RC_YMM && r3.mem_scale == 8,
          "[r9+ymm20*8+8]: VSIB, index ymm20");
    let r4, ok4 = asm::parse_operand("[xmm3+rbx]");
    check(ok4 && r4.mem_base == 3 && r4.mem_index == 3 && r4.index_cls == asm::RC_XMM && r4.mem_scale == 1,
          "[xmm3+rbx]: the vector register is the index");
    let r5, ok5 = asm::parse_operand("zmm4+3");
    check(ok5 && r5.cls == asm::RC_ZMM && r5.reg == 4 && r5.regset == 4, "zmm4+3: a set of four registers");
    let tests: const u8[:][6] = ["K7", "TMM5", "MM0", "xmm31", "Ymm0", "k0"];
    let cls: const i64[6] = [asm::RC_KREG, asm::RC_TMM, asm::RC_MMX, asm::RC_XMM, asm::RC_YMM, asm::RC_KREG];
    let num: const i64[6] = [7, 5, 0, 31, 0, 0];
    for t, i in tests {
        let r, ok = asm::parse_operand(t);
        check(ok && r.kind == asm::OP_REG && r.cls == cls[i] && r.reg == num[i], str(t, ": class ", cls[i], ", number ", num[i]));
    }
    // nasm refuses these: {k0} is no mask, a mask set twice, a rounding
    // decoration written onto an operand, and registers that do not exist.
    let bad: const u8[:][6] = ["xmm1{k0}", "xmm1{k1}{k2}", "zmm2{rn-sae}", "xmm32", "k8", "xmm01"];
    for b in bad {
        let r, ok = asm::parse_operand(b);
        check(!ok || r.kind != asm::OP_REG, str(asm::quoted(b), " is not a register operand"));
    }
    check(asm::rounding_decoration("{rz-sae}") == 4 && asm::rounding_decoration("{ SAE }") == asm::RC_SAE &&
          asm::rounding_decoration("{k1}") == 0, "rounding_decoration: {rz-sae}, { SAE }, not {k1}");
}

// A few SIMD encodings, as nasm 3.02 writes them, which need no nasm here:
// a mandatory prefix before REX, VEX's two- and three-byte prefixes, VSIB,
// {vex}, EVEX with masking, zeroing, rounding and disp8*N on both sides.
fn test_simd_encodings() {
    let srcs: const u8[:][10] = ["addpd xmm8, [r9]", "crc32 rax, rbx", "vaddps xmm0, xmm1, xmm2",
        "vmovaps xmm0, xmm8", "vgatherdps xmm0, [rax+xmm1*4], xmm2", "{vex} vpdpbusd xmm0, xmm1, xmm2",
        "vpdpbusd xmm0, xmm1, xmm2", "vaddps zmm0{k1}{z}, zmm1, [rax+0x40]", "vaddps zmm0, zmm1, zmm2, {rz-sae}",
        "vaddps zmm0, zmm1, [rax+0x41]"];
    let want: const u8[:][10] = ["66 45 0f 58 01", "f2 48 0f 38 f1 c3", "c5 f0 58 c2", "c4 c1 78 28 c0",
        "c4 e2 69 92 04 88", "c4 e2 71 50 c2", "62 f2 75 08 50 c2", "62 f1 74 c9 58 40 01", "62 f1 74 78 58 c2",
        "62 f1 74 48 58 80 41 00 00 00"];
    for src, i in srcs {
        let b, err = asm::assemble(src);
        check(err.len == 0 && hexs(b) == want[i], str(src, ": ", hexs(b), err, ", want ", want[i]));
    }
}

// The x87, segment, control, debug and test registers, and nasm's "to".
fn test_system_operands() {
    let names: const u8[:][9] = ["st7", "ST0", "cs", "GS", "segr6", "cr8", "dr7", "tr6", "cr15"];
    let cls: const i64[9] = [asm::RC_FPU, asm::RC_FPU, asm::RC_SREG, asm::RC_SREG, asm::RC_SREG, asm::RC_CREG,
                             asm::RC_DREG, asm::RC_TREG, asm::RC_CREG];
    let num: const i64[9] = [7, 0, 1, 5, 6, 8, 7, 6, 15];
    for t, i in names {
        let r, ok = asm::parse_operand(t);
        check(ok && r.kind == asm::OP_REG && r.cls == cls[i] && r.reg == num[i], str(t, ": class ", cls[i], ", number ", num[i]));
    }
    let t1, ok1 = asm::parse_operand("to st1");
    check(ok1 && t1.to && t1.cls == asm::RC_FPU && t1.reg == 1, "to st1: st1, with to");
    let t2, ok2 = asm::parse_operand("to eax");
    check(!ok2, "to eax: not an operand (to is for x87 registers)");
    let bad: const u8[:][4] = ["st8", "cr16", "segr8", "tr8"];
    for b in bad {
        let r, ok = asm::parse_operand(b);
        check(!ok || r.kind != asm::OP_REG, str(asm::quoted(b), " is not a register operand"));
    }
    // Encodings against nasm 3.02's, which need no nasm here.
    let srcs: const u8[:][6] = ["fadd to st1", "mov rax, cs", "mov fs, rax", "mov cr8, r9", "push gs", "fxch st4"];
    let want: const u8[:][6] = ["dc c1", "8c c8", "8e e0", "45 0f 22 c1", "0f a8", "d9 cc"];
    for src, i in srcs {
        let b, err = asm::assemble(src);
        check(err.len == 0 && hexs(b) == want[i], str(src, ": ", hexs(b), err, ", want ", want[i]));
    }
    let b32, e32 = asm::assemble_mode("mov eax, cr8", asm::BITS32);
    check(e32.len == 0 && hexs(b32) == "f0 0f 20 c0", str("mov eax, cr8 (32-bit): ", hexs(b32), e32, ", want f0 0f 20 c0"));
}

// A listing in nasm's format: nasm 3.02 writes this one for this program.
// test_elf_gotpcrel: wrt ..gotpcrel (the name nasm's macho64 has) is
// taken in an ELF64 object as nasm's ..got, a GOTPCREL relocation.
fn test_elf_gotpcrel() {
    fn no_files(name: const u8[:], text: u8[>..]&) -> u8[>..] { return "no files"; }
    var a = asm::Listing { .. };
    var b = asm::Listing { .. };
    let opts = asm::Options { file_name: "t.asm", format: "elf64" };
    let ea = asm::assemble_file(a, "extern e\nmov rax, [rel e wrt ..gotpcrel]\n", opts, no_files);
    let eb = asm::assemble_file(b, "extern e\nmov rax, [rel e wrt ..got]\n", opts, no_files);
    check(ea.len == 0 && eb.len == 0, str("elf gotpcrel: ", ea, eb));
    check(a.bytes.len > 64 && a.bytes[..4] == "\x7fELF", "elf gotpcrel: an ELF object");
    check(a.bytes == b.bytes, "elf gotpcrel: ..gotpcrel and ..got give the same object");
}

// test_preinclude: a file pre-included (-p) is assembled; nasm lists its
// bytes under a line 0 with no text.
fn test_preinclude() {
    fn files(name: const u8[:], text: u8[>..]&) -> u8[>..] {
        if name == "inc.asm" { text.append("db 1\n%define X 7\n"); return ""; }
        if name == "inc2.asm" { text.append("nop\n"); return ""; }
        return "no such file";
    }
    var l = asm::Listing { .. };
    let opts = asm::Options { predefs: "%include \"inc.asm\"\n%include \"inc2.asm\"\n", file_name: "x.asm", listing: true, .. };
    let err = asm::assemble_file(l, "db X\n", opts, files);
    check(err.len == 0 && l.bytes == "\x01\x90\x07", str("pre-include: assembled ", err));
    var got: u8[>..] = [];
    asm::listing_text(got, l);
    check(got == "     0 00000000 0190               \n     1 00000002 07                      db X\n", str("pre-include: listed as nasm's\n", got));
}

// test_before: a predefinition line that isn't a directive (the command's
// --before) is assembled as a pre-included file's is, in order with the
// -d and -u ones, and a section it opens is the source's first.
fn test_before() {
    fn no_files(name: const u8[:], text: u8[>..]&) -> u8[>..] { return "no files"; }
    var l = asm::Listing { .. };
    let opts = asm::Options { predefs: "%define X 1\nnop\n%undef X\n%define X 7\n", file_name: "x.asm", listing: true, .. };
    let err = asm::assemble_file(l, "db X\n", opts, no_files);
    check(err.len == 0 && l.bytes == "\x90\x07", str("before: assembled in order ", err));
    var got: u8[>..] = [];
    asm::listing_text(got, l);
    check(got == "     0 00000000 90                 \n     1 00000001 07                      db X\n", str("before: listed as nasm's\n", got));
    let note = "section .note.GNU-stack noalloc noexec nowrite progbits\n";
    let src = "section .text\nglobal f\nf: ret\n";
    var a = asm::Listing { .. };
    var b = asm::Listing { .. };
    let oa = asm::Options { predefs: note, file_name: "t.asm", format: "elf64", .. };
    let ob = asm::Options { file_name: "t.asm", format: "elf64", .. };
    let ea = asm::assemble_file(a, src, oa, no_files);
    let eb = asm::assemble_file(b, str(note, src), ob, no_files);
    check(ea.len == 0 && eb.len == 0 && a.bytes == b.bytes, str("before: a section line is the source's first ", ea, eb));
}

// test_places: warnings and errors where nasm puts them: %line's file and
// line (a step of 0 too), an include's, a macro's caller's with nasm's
// "... from macro" lines, a %rep's own line (nasm 3.02's output).
fn test_places() {
    fn files(name: const u8[:], text: u8[>..]&) -> u8[>..] {
        if name == "w1.inc" { text.append("    db 301\n%line 5+0 c.goose\n    db 302\n"); return ""; }
        return "no file";
    }
    let src = str("section .text\n%macro m 0\n    db 300\n%endmacro\n%line 10+0 a.goose\n    mov eax, 1\n    db 256\n    m\n",
                  "%line 20+1 b.goose\n    db 257\n    mov eax, ebx\n    m\n%include \"w1.inc\"\n    db 258\n%rep 2\n    db 400\n%endrep\n");
    var l = asm::Listing { .. };
    let opts = asm::Options { file_name: "w1.asm", format: "elf64", .. };
    let err = asm::assemble_file(l, src, opts, files);
    var got: u8[>..] = [];
    for &w in l.warns { asm::warning_text(got, l, w); }
    let o = " warning: byte exceeds bounds [-w+number-overflow]\n";
    let want = str("a.goose:10:", o, "a.goose:10:", o, "w1.asm:3: ... from macro `m' defined here\n", "b.goose:21:", o,
                   "b.goose:23:", o, "w1.asm:3: ... from macro `m' defined here\n", "w1.inc:1:", o, "c.goose:5:", o,
                   "b.goose:25:", o, "b.goose:27:", o, "b.goose:27:", o);
    check(err.len == 0 && got == want, str("places: warnings at nasm's places ", err, "\n", got));
    var e = asm::Listing { .. };
    let eerr = asm::assemble_file(e, "section .text\n%line 50+0 x.goose\n  mov eax, foo\n", opts, files);
    check(eerr.len > 0 && e.err_at == "x.goose:50", str("places: an error at nasm's place ", e.err_at));
}

// test_line_ends: lines end as nasm's line_from_file ends them, at a line
// feed, a carriage return (with a line feed after it), a NUL or a ^Z; a
// backslash just before a carriage return or a line feed joins the next
// line (nasm 3.02's bytes).
struct LineEnd { src: const u8[:], want: const u8[:] }

fn test_line_ends() {
    let cases: const LineEnd[13] = [
        LineEnd { "BITS 64\n; note\rmov eax, 1\nret\n", "\xb8\x01\x00\x00\x00\xc3" },
        LineEnd { "BITS 64\n; note\x00mov eax, 1\nret\n", "\xb8\x01\x00\x00\x00\xc3" },
        LineEnd { "BITS 64\n; note\x1amov eax, 1\nret\n", "\xb8\x01\x00\x00\x00\xc3" },
        LineEnd { "BITS 64\r\nnop\r\nret\r\n", "\x90\xc3" },
        LineEnd { "BITS 64\n\rnop\n\rret\n", "\x90\xc3" },
        LineEnd { "BITS 64\nmov eax, \\\r1\nret\n", "\xb8\x01\x00\x00\x00\xc3" },
        LineEnd { "BITS 64\nmov eax, \\\r\n1\nret\n", "\xb8\x01\x00\x00\x00\xc3" },
        LineEnd { "BITS 64\ndb 1 ; x\\\x00db 2\nret\n", "\x01\x02\xc3" },
        LineEnd { "BITS 64\ndb 1 ; x\\\x1adb 2\nret\n", "\x01\x02\xc3" },
        LineEnd { "BITS 64\nnop\x1a", "\x90" },
        LineEnd { "BITS 64\nnop\n\x1a\nnop\n", "\x90\x90" },
        LineEnd { "BITS 64\nnop\r", "\x90" },
        LineEnd { "BITS 64\ndb 1 ; x\\", "\x01" },
    ];
    var pass = 0;
    for &c in cases {
        let b, err = asm::assemble_program(c.src);
        if err.len == 0 && b == c.want { pass++; continue; }
        check(false, str("line ends: ", asm::quoted(c.src), " gives ", b.len, " bytes ", err));
    }
    check(pass == cases.len, str("line ends: ", pass, " of ", cases.len, " programs give nasm's bytes"));
}

// test_line_directive: %line's numbers (after "%line N+M" the next line is
// N+M, a joined line counts its lines, past 2^31 they wrap as nasm's ints),
// over lines that end at a carriage return, a NUL or a ^Z; and the forms
// nasm refuses, with its errors, which a skipped branch drops (nasm 3.02's
// places and messages).
struct LineCase { src: const u8[:], want: const u8[:] }

fn test_line_directive() {
    fn no_files(name: const u8[:], text: u8[>..]&) -> u8[>..] { return "no file"; }
    let opts = asm::Options { file_name: "t.asm", format: "elf64", .. };
    let o = " warning: byte exceeds bounds [-w+number-overflow]\n";
    let places: const LineCase[4] = [
        LineCase { "section .text\n%line 10+0 a.goose\rdb 300\x00db 300\x1adb 300\n", "a.goose:10:|a.goose:10:|a.goose:10:|" },
        LineCase { "section .text\n%line 20 b.goose\ndb 300, \\\r\n 1\ndb 300\n", "b.goose:21:|b.goose:23:|" },
        LineCase { "section .text\n%line 2147483648 n.goose\ndb 300\n", "n.goose:-2147483647:|" },
        LineCase { "section .text\n%line 7-2 c.goose\ndb 300\ndb 300\n", "c.goose:5:|c.goose:3:|" },
    ];
    for &c in places {
        var l = asm::Listing { .. };
        let err = asm::assemble_file(l, c.src, opts, no_files);
        var got: u8[>..] = [];
        for &w in l.warns { asm::warning_text(got, l, w); }
        var want: u8[>..] = [];
        for part in split(c.want, '|') { if part.len > 0 { format(want, part, o); } }
        check(err.len == 0 && got == want, str("%line: ", asm::quoted(c.src), " warns at\n", got, err));
    }
    let refused: const LineCase[7] = [
        LineCase { "%line abc\nnop\n", "`%line' expects a line number" },
        LineCase { "%line 5+ 1\nnop\n", "`%line' expects a line increment" },
        LineCase { "%line 5e3\nnop\n", "`%line' expects a line number" },
        LineCase { "#line 5\nnop\n", "`#' expects a line number" },
        LineCase { "# a comment\nnop\n", "`#' expects a line number (\"#\" starts a comment in GNU as/C, not in nasm — use ';')" },
        LineCase { "%line 5 `a\\nb`\nnop\n", "control character in string not allowed here" },
        LineCase { "%macro m 0\n%line 5+\n%endmacro\nnop\n", "`%line' expects a line increment" },
    ];
    for &c in refused {
        var l = asm::Listing { .. };
        let err = asm::assemble_file(l, c.src, opts, no_files);
        check(err.len > 0 && l.err_msg == c.want, str("%line: ", asm::quoted(c.src), " refused with ", asm::quoted(l.err_msg), " (", err, ")"));
    }
    // In a skipped branch, nothing; "%line5" and "%line.x" are no %line.
    for src in ["%if 0\n%line abc\n# x\n%endif\nnop\n", "%if 0\n%line 5+\n%endif\nnop\n"] {
        let b, err = asm::assemble_program(src);
        check(err.len == 0 && b == "\x90", str("%line: ", asm::quoted(src), " gives ", b.len, " bytes ", err));
    }
    for src in ["%line5\n", "%line.x 5\n"] {
        let b, err = asm::assemble_program(src);
        check(err.len > 0 && asm::str_contains(err, "instruction expected"), str("%line: ", asm::quoted(src), ": ", err));
    }
}

// elf_sec finds an ELF64 object's section by name: its offset, size and
// index (-1 for none).
fn elf_sec(img: const u8[:], name: const u8[:]) -> i64, i64, i64 {
    fn u(at: i64, n: i64) -> i64 {
        var v: i64 = 0;
        for k in n { v |= (img[at + k] as i64) << (8 * k); }
        return v;
    }
    let shoff = u(0x28, 8);
    let shnum = u(0x3C, 2);
    let strs = u(shoff + 64 * u(0x3E, 2) + 0x18, 8);
    for i in shnum {
        let h = shoff + 64 * i;
        var at = strs + u(h, 4);
        var j = 0;
        while j < name.len && img[at + j] == name[j] { j++; }
        if j == name.len && img[at + j] == 0 { return u(h + 0x18, 8), u(h + 0x20, 8), i; }
    }
    return 0, 0, -1;
}

fn hex_of(b: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    for c in b { format_int(out, c, 16, 2, '0'); }
    return out;
}

struct CfiRefused { src: const u8[:], why: const u8[:] }

// test_cfi: --cfi's unwind information. A goose-goose-shaped function (a
// frame, a call, an epilogue, a panic path after it) and a leaf give the
// .eh_frame clang -c gives for the same .cfi directives, and with -g the
// same .debug_frame (DWARF 3), relocated against the same sections; the
// shapes goose-asm cannot follow get none, and a line saying why; a program
// with none is the object without --cfi.
fn test_cfi() {
    fn no_files(name: const u8[:], text: u8[>..]&) -> u8[>..] { return "no file"; }
    let src = str("section .text\nglobal f\nglobal leaf\nextern g\nextern h\nf:\n\tpush\trbx\n\tpush\tr12\n\tsub\trsp, 8\n",
                  "\tmov\trbx, rdi\n\tcall\tg\n.Lret:\n\tadd\trsp, 8\n\tpop\tr12\n\tpop\trbx\n\tret\n.Lbounds:\n\tcall\th\n",
                  "leaf:\n\tlea\teax, [rdi+rsi]\n\tret\n");
    // clang --target=x86_64-linux-gnu -c (-gdwarf-3) of the same code with
    // .cfi directives.
    let want_eh = str("1400000000000000017a5200017810011b0c070890010000280000001c000000000000001c00000000410e108302420e",
                      "188c03440e20480a440e18420e10410e08410b001000000048000000000000000400000000000000");
    let want_df = str("14000000ffffffff03000178100c07089001000000000000340000000000000000000000000000001c00000000000000",
                      "410e108302420e188c03440e20480a440e18420e10410e08410b00000000000014000000000000000000000000000000",
                      "0400000000000000");
    var l = asm::Listing { .. };
    let oc = asm::Options { file_name: "c.asm", format: "elf64", cfi: true, .. };
    let err = asm::assemble_file(l, src, oc, no_files);
    let eo, en, ei = elf_sec(l.bytes, ".eh_frame");
    check(err.len == 0 && ei > 0 && hex_of(l.bytes[eo..eo + en]) == want_eh && l.cfi_why.len == 0,
          str("cfi: .eh_frame is clang's ", err, l.cfi_why));
    let ro, rn, ri = elf_sec(l.bytes, ".rela.eh_frame");
    // R_X86_64_PC32 at 0x20 and 0x4c, from .text+0 and .text+0x1c.
    let rel = hex_of(l.bytes[ro..ro + rn]);
    check(ri > 0 && rel == str("200000000000000002000000020000000000000000000000", "4c0000000000000002000000020000001c00000000000000"),
          str("cfi: .rela.eh_frame ", rel));
    var lg = asm::Listing { .. };
    let og = asm::Options { file_name: "c.asm", format: "elf64", cfi: true, debug: "dwarf", debug_dir: "/d/", .. };
    let gerr = asm::assemble_file(lg, src, og, no_files);
    let dfo, dfn, dfi = elf_sec(lg.bytes, ".debug_frame");
    let geo, gen, gei = elf_sec(lg.bytes, ".eh_frame");
    check(gerr.len == 0 && dfi > 0 && hex_of(lg.bytes[dfo..dfo + dfn]) == want_df && hex_of(lg.bytes[geo..geo + gen]) == want_eh,
          str("cfi: -g: .debug_frame is clang's ", gerr));
    // Shapes with none.
    let refused: const CfiRefused[5] = [
        CfiRefused { "global f\nf: push rbx\npush rax\npop rax\npop rbx\nret\n", "\"push rax\" changes rsp" },
        CfiRefused { "global f\nf: push rbx\nmov rbx, rdi\npop rbx\n.L: ret\n", "is cut short" },
        CfiRefused { "global f\nf: push rbx\ndb 0x90\npop rbx\nret\n", "data among its instructions" },
        CfiRefused { "global f\nf: push rbp\nmov rbp, rsp\nleave\nret\n", "\"leave\" changes rsp" },
        CfiRefused { "global f\nf: push rbx\nsub rsp, 8\nadd rsp, 16\npop rbx\nret\n", "does not undo the prologue" },
    ];
    for &c in refused {
        let text = str("section .text\n", c.src);
        var a = asm::Listing { .. };
        let oa = asm::Options { file_name: "r.asm", format: "elf64", cfi: true, .. };
    let aerr = asm::assemble_file(a, text, oa, no_files);
        var b = asm::Listing { .. };
        let ob = asm::Options { file_name: "r.asm", format: "elf64", .. };
    let berr = asm::assemble_file(b, text, ob, no_files);
        check(aerr.len == 0 && berr.len == 0 && asm::str_contains(a.cfi_why, c.why) && a.bytes == b.bytes,
              str("cfi: ", asm::quoted(c.src), " has none, the object without --cfi: ", a.cfi_why));
    }
    // Shapes it follows: two panic paths, a tail call (and one to itself),
    // an instruction inside an epilogue.
    let ok_src = str("section .text\nglobal t2\nglobal tc\nglobal self\nglobal mid\nextern p1\nextern p2\nextern x\n",
                     "t2: cmp rdi, rsi\nja .Ls\nje .Lb\nmov rax, rdi\nret\n.Lb: sub rsp, 8\ncall p1\n.Ls: sub rsp, 8\ncall p2\n",
                     "tc: sub rsp, 8\nand rdi, 63\nadd rsp, 8\njmp x\n.Lr: add rsp, 8\nret\n",
                     "self: sub rsp, 8\ndec rdi\njz .Lr\nadd rsp, 8\njmp self\n.Lr: add rsp, 8\nret\n",
                     "mid: push rbx\npush r12\ncall x\npop r12\nmov ecx, ecx\npop rbx\nret\n");
    var k = asm::Listing { .. };
    let ok = asm::Options { file_name: "k.asm", format: "elf64", cfi: true, .. };
    let kerr = asm::assemble_file(k, ok_src, ok, no_files);
    let ko, kn, ki = elf_sec(k.bytes, ".eh_frame");
    // The CIE and four FDEs.
    var fdes = 0;
    var at = ko;
    while ki > 0 && at < ko + kn {
        let len = (k.bytes[at] as i64) | ((k.bytes[at + 1] as i64) << 8);
        at += 4 + len;
        fdes++;
    }
    check(kerr.len == 0 && k.cfi_why.len == 0 && fdes == 5, str("cfi: panic paths, tail calls, an epilogue's move: ", fdes - 1, " FDEs ", kerr, k.cfi_why));
    var bin = asm::Listing { .. };
    let ox = asm::Options { file_name: "b.asm", format: "bin", cfi: true, .. };
    let berr = asm::assemble_file(bin, "nop\n", ox, no_files);
    check(asm::str_contains(berr, "--cfi"), str("cfi: refused for -f bin: ", berr));
}

// macho_sec finds a Mach-O object's section by its segment's and its own
// name: its offset in the file, its size and its number (0 for none).
fn macho_sec(img: const u8[:], seg: const u8[:], sect: const u8[:]) -> i64, i64, i64 {
    fn u(at: i64, n: i64) -> i64 {
        var v: i64 = 0;
        for k in n { v |= (img[at + k] as i64) << (8 * k); }
        return v;
    }
    fn name16(at: i64, want: const u8[:]) -> bool {
        for k in 16 {
            let c = img[at + k];
            if k < want.len { if c != want[k] { return false; } }
            else if c != 0 { return false; }
        }
        return true;
    }
    var at = 32;
    for c in u(16, 4) {
        if u(at, 4) == 0x19 {
            for i in u(at + 64, 4) {
                let h = at + 72 + 80 * i;
                if name16(h, sect) && name16(h + 16, seg) { return u(h + 48, 4), u(h + 40, 8), i + 1; }
            }
        }
        at += u(at + 4, 4);
    }
    return 0, 0, 0;
}

// test_macho_cfi: --cfi in a Mach-O object: __TEXT,__eh_frame with LLVM's
// CIE for Mach-O (pc-relative 8-byte addresses), an FDE for each piece of a
// function between the symbols in it (the linker gives each symbol its own
// unwind entry), each starting with the rules in force there, and no
// relocations; with no function it can follow, the object without --cfi.
fn test_macho_cfi() {
    fn no_files(name: const u8[:], text: u8[>..]&) -> u8[>..] { return "no file"; }
    let src = str("section .text\nglobal f\nglobal leaf\nextern g\nextern h\nf:\n\tpush\trbx\n\tpush\tr12\n\tsub\trsp, 8\n",
                  "\tmov\trbx, rdi\n\tcall\tg\n.Lret:\n\tadd\trsp, 8\n\tpop\tr12\n\tpop\trbx\n\tret\n.Lbounds:\n\tcall\th\n",
                  "leaf:\n\tlea\teax, [rdi+rsi]\n\tret\n");
    // The CIE; f from its start to .Lret, from .Lret to .Lbounds (the rules
    // at .Lret first), from .Lbounds (the body's rules); leaf.
    let want = str("1400000000000000017a520001781001100c070890010000",
                   "240000001c000000c0ffffffffffffff0f0000000000000000410e108302420e188c03440e200000",
                   "2400000044000000a7ffffffffffffff0800000000000000000e2083028c03440e18420e10410e08",
                   "1c0000006c00000087ffffffffffffff0500000000000000000e2083028c0300",
                   "1c0000008c0000006cffffffffffffff04000000000000000000000000000000");
    var l = asm::Listing { .. };
    let oc = asm::Options { file_name: "c.asm", format: "macho64", cfi: true, .. };
    let err = asm::assemble_file(l, src, oc, no_files);
    let eo, en, ei = macho_sec(l.bytes, "__TEXT", "__eh_frame");
    check(err.len == 0 && ei > 0 && hex_of(l.bytes[eo..eo + en]) == want && l.cfi_why.len == 0,
          str("macho cfi: __eh_frame ", err, l.cfi_why, " ", if ei > 0 { hex_of(l.bytes[eo..eo + en]) } else { str("none") }));
    var b = asm::Listing { .. };
    let ob = asm::Options { file_name: "r.asm", format: "macho64", .. };
    var a = asm::Listing { .. };
    let none = "section .text\nglobal f\nf: push rbx\npush rax\npop rax\npop rbx\nret\n";
    let aerr = asm::assemble_file(a, none, oc, no_files);
    let berr = asm::assemble_file(b, none, ob, no_files);
    check(aerr.len == 0 && berr.len == 0 && asm::str_contains(a.cfi_why, "changes rsp") && a.bytes == b.bytes,
          str("macho cfi: a function it cannot follow has none, the object without --cfi: ", a.cfi_why));
}

// test_macho: a Mach-O object through the library: the header, the load
// commands (LC_BUILD_VERSION when asked for, the segment, LC_SYMTAB), the
// default section there when unused, and nasm's refusals.
fn test_macho() {
    fn no_files(name: const u8[:], text: u8[>..]&) -> u8[>..] { return "no file"; }
    fn u(img: const u8[:], at: i64, n: i64) -> i64 {
        var v: i64 = 0;
        for k in n { v |= (img[at + k] as i64) << (8 * k); }
        return v;
    }
    var l = asm::Listing { .. };
    let o = asm::Options { file_name: "m.asm", format: "macho64", .. };
    let err = asm::assemble_file(l, "build_version macos, 11, 0\nsection .data\nx: dq x\n", o, no_files);
    // MH_MAGIC_64, x86-64, MH_OBJECT, three commands: the build version
    // (macOS 11.0), the segment with __text and __data, the symbol table.
    let ok = err.len == 0 && u(l.bytes, 0, 4) == 0xFEEDFACF && u(l.bytes, 4, 4) == 0x01000007 && u(l.bytes, 12, 4) == 1 &&
             u(l.bytes, 16, 4) == 3 && u(l.bytes, 32, 4) == 0x32 && u(l.bytes, 40, 4) == 1 && u(l.bytes, 44, 4) == 0xB0000 &&
             u(l.bytes, 56, 4) == 0x19 && u(l.bytes, 56 + 64, 4) == 2;
    let to, tn, ti = macho_sec(l.bytes, "__TEXT", "__text");
    let dq, dn, di = macho_sec(l.bytes, "__DATA", "__data");
    check(ok && ti == 1 && tn == 0 && di == 2 && dn == 8, str("macho: the header and load commands ", err));
    let refused: const u8[:][4] = ["section .data\ndd x\nx: db 1\n", "section .foo\nnop\n", "global f:function\nf: ret\n",
                                    "subsections_via_symbols\nnop\n"];
    for src in refused {
        var r = asm::Listing { .. };
        let rerr = asm::assemble_file(r, src, o, no_files);
        check(rerr.len > 0, str("macho: refused: ", asm::quoted(src)));
    }
    // The bracketless Mach-O directives are directives only in Mach-O: in
    // an ELF object build_version is a label, as nasm makes it.
    var e = asm::Listing { .. };
    let oe = asm::Options { file_name: "e.asm", format: "elf64", .. };
    let eerr = asm::assemble_file(e, "build_version\nnop\n", oe, no_files);
    check(eerr.len == 0, str("macho: build_version is a label in ELF: ", eerr));
}

// test_elf_mangle: Options.mangle (the command's --gprefix and the rest)
// comes before the source's directives, which cannot change it.
fn test_elf_mangle() {
    fn no_files(name: const u8[:], text: u8[>..]&) -> u8[>..] { return "no files"; }
    var a = asm::Listing { .. };
    var b = asm::Listing { .. };
    let oa = asm::Options { file_name: "t.asm", format: "elf64", mangle: ["L", "", "_", ""], .. };
    let ob = asm::Options { file_name: "t.asm", format: "elf64", .. };
    let ea = asm::assemble_file(a, "[gprefix X]\nglobal f\nf: ret\nl: ret\n", oa, no_files);
    let eb = asm::assemble_file(b, "[gprefix _]\n[lprefix L]\nglobal f\nf: ret\nl: ret\n", ob, no_files);
    check(ea.len == 0 && eb.len == 0 && a.bytes == b.bytes, str("elf mangle: the command's prefixes first ", ea, eb));
}

// test_coff_stamp: a COFF object carries Options.timestamp and the input's
// name in its .file record, and neither when it is reproducible.
fn test_coff_stamp() {
    fn no_files(name: const u8[:], text: u8[>..]&) -> u8[>..] { return "no files"; }
    var a = asm::Listing { .. };
    var b = asm::Listing { .. };
    let oa = asm::Options { file_name: "a.asm", format: "win64", timestamp: 0x12345678, .. };
    let ob = asm::Options { file_name: "a.asm", format: "win64", timestamp: 0x12345678, reproducible: true, .. };
    let ea = asm::assemble_file(a, "nop\n", oa, no_files);
    let eb = asm::assemble_file(b, "nop\n", ob, no_files);
    check(ea.len == 0 && eb.len == 0 && a.bytes.len > 40 && a.bytes[..2] == "\x64\x86", str("coff stamp: a win64 object ", ea, eb));
    check(a.bytes[4..8] == "\x78\x56\x34\x12" && b.bytes[4..8] == "\x00\x00\x00\x00", "coff stamp: the time stamp, or none");
    let lo: i64 = a.bytes[8];
    let sympos = lo | ((a.bytes[9] as i64) << 8);
    check(a.bytes[sympos + 18..sympos + 23] == "a.asm" && b.bytes[sympos + 18] == 0, "coff stamp: the input's name, or none");
}

fn test_listing() {
    let src = "BITS 64\n%macro m 1\n  mov eax, %1\n  nop\n%endmacro\nstart:\n  m 5\n%rep 2\n  db 1\n%endrep\n  dd start\n  times 3 db 0\n  db \"a very long string of bytes here\"\n  align 16\n  alignb 32\n  jmp start\nlast: dq last\n";
    var want: u8[>..] = [];
    let lines: const u8[:][24] = [
        "     1                                  BITS 64\n",
        "     2                                  %macro m 1\n",
        "     3                                    mov eax, %1\n",
        "     4                                    nop\n",
        "     5                                  %endmacro\n",
        "     6                                  start:\n",
        "     7                                    m 5\n",
        "     3 00000000 B805000000          <1>  mov eax, %1\n",
        "     4 00000005 90                  <1>  nop\n",
        "     8                                  %rep 2\n",
        "     9                                    db 1\n",
        "    10                                  %endrep\n",
        "     9 00000006 01                  <1>  db 1\n",
        "     9 00000007 01                  <1>  db 1\n",
        "    11 00000008 [00000000]                dd start\n",
        "    12 0000000C 00<rep 3h>                times 3 db 0\n",
        "    13 0000000F 612076657279206C6F-       db \"a very long string of bytes here\"\n",
        "    13 00000018 6E6720737472696E67-\n",
        "    13 00000021 206F66206279746573-\n",
        "    13 0000002A 2068657265         \n",
        "    14 0000002F 90                        align 16\n",
        "    15 00000030 <res 10h>                 alignb 32\n",
        "    16 00000040 EBBE                      jmp start\n",
        "    17 00000042 [4200000000000000]      last: dq last\n"
    ];
    for l in lines { want.append(l); }
    fn no_files(name: const u8[:], text: u8[>..]&) -> u8[>..] { return "no files"; }
    var l = asm::Listing { .. };
    let opts = asm::Options { listing: true, .. };
    let err = asm::assemble_file(l, src, opts, no_files);
    var got: u8[>..] = [];
    asm::listing_text(got, l);
    if err.len == 0 && got == want { check(true, "listing_text is nasm's listing"); }
    else { check(false, str("listing_text is nasm's listing: ", err, "\n", got)); }
}

fn main() {
    test_places();
    test_line_ends();
    test_line_directive();
    test_cfi();
    test_macho_cfi();
    test_macho();
    test_vector_operands();
    test_system_operands();
    test_simd_encodings();
    test_detect_bits();
    test_mode32_rejects_long();
    test_assemble_line_label_context();
    test_text();
    test_entry_points();
    test_listing();
    test_preinclude();
    test_before();
    test_elf_gotpcrel();
    test_elf_mangle();
    test_coff_stamp();
    if failed > 0 {
        print(failed, " FAILED");
        exit(1);
    }
    print("units: all passed");
}
