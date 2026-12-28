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
        "BITS 16\n",                 // unsupported value → default 64
    ];
    let want: const i64[7] = [64, 64, 32, 32, 32, 64, 64];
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
    check(perr.len == 0 && pt == "\nmov eax, 2\n", str("preprocess: ", asm::quoted(pt)));
}

fn main() {
    test_detect_bits();
    test_mode32_rejects_long();
    test_assemble_line_label_context();
    test_text();
    test_entry_points();
    if failed > 0 {
        print(failed, " FAILED");
        exit(1);
    }
    print("units: all passed");
}
