// The single-line calls' fast path against the pipeline it stands in for.
// fast_line assembles a line that is one instruction without the pipeline
// (parse_stmt, a pass, build_image), and leaves every other line to it;
// whatever it takes must be what the pipeline gives. Every single line of
// the regression baseline (test/fixtures/expected.txt: the coverage
// sweep's lines, the hand-written ones, the lines of its programs and of
// its per-line cases), in 16-, 32- and 64-bit mode, and variants of each
// (a constant, a label, $ or $$ in place of its first number; a label, a
// comment, a prefix or TIMES around it), go through fast_line,
// assemble_mode, assemble_line_mode and assemble_line_with, and each
// result is compared with the pipeline's (assemble_mode_pipeline;
// line_against_pipeline with every name defined, as the line calls did
// before), bytes and error alike.
//
//     goose run test/fastpath.goose [-- --all]
//
// Every line goes through assemble_mode in the three modes and the line
// calls in 64-bit mode, and every 64th line's variants through all of
// them; with --all, every line and every variant through all of them in
// the three modes (some 900,000 checks, a minute and more at -O0).

import std;
import os;
import asm from "..";

// unesc undoes the baseline's escapes: \\, \n, \t, \r and \xNN.
fn unesc(s: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    var i = 0;
    while i < s.len {
        let c = s[i];
        if c != '\\' || i + 1 >= s.len {
            out.push(c);
            i++;
            continue;
        }
        let d = s[i + 1];
        if d == 'n' { out.push('\n'); i += 2; }
        else if d == 't' { out.push('\t'); i += 2; }
        else if d == 'r' { out.push('\r'); i += 2; }
        else if d == '\\' { out.push('\\'); i += 2; }
        else if d == 'x' && i + 3 < s.len {
            out.push((ascii::hex_value(s[i + 2]) * 16 + ascii::hex_value(s[i + 3])) as u8);
            i += 4;
        } else {
            out.push(c);
            i++;
        }
    }
    return out;
}

fn hexs(b: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    for c in b { format_int(out, c, 16, 2, '0'); }
    return out;
}

// The tally: lines checked, the ones fast_line took (on its own, and with
// the names), and the failures.
var checked = 0;
var taken = 0;
var taken_names = 0;
var failed = 0;

fn fail_case(what: const u8[:], src: const u8[:], mode: i64, gb: const u8[:], ge: const u8[:], wb: const u8[:],
             we: const u8[:]) {
    failed++;
    if failed > 20 { return; }
    print("FAIL ", what, " (", mode, "-bit) ", asm::quoted(src), "\n     got  ", hexs(gb), " ", asm::quoted(ge),
          "\n     want ", hexs(wb), " ", asm::quoted(we));
}

// check compares every call on one line in one mode with the pipeline.
fn check(src: const u8[:], mode: i64, syms: asm::Symbols&, none: asm::SymMap&) {
    check_mode(src, mode);
    check_lines(src, mode, syms, none);
}

// check_mode compares fast_line and assemble_mode on a line with the
// pipeline: a program of the line, in a first pass.
fn check_mode(src: const u8[:], mode: i64) {
    checked++;
    let wb, we = asm::assemble_mode_pipeline(src, mode);
    var fo: u8[>..] = [];
    if asm::fast_line(fo, src, mode, false, 1, null, null) {
        taken++;
        if fo != wb || we.len > 0 { fail_case("fast_line", src, mode, fo, "", wb, we); }
    }
    let gb, ge = asm::assemble_mode(src, mode);
    if gb != wb || ge != we { fail_case("assemble_mode", src, mode, gb, ge, wb, we); }
}

// check_lines compares fast_line, assemble_line_with and
// assemble_line_mode on a line with the pipeline: the line against labels
// and constants (or labels alone), in a critical pass.
fn check_lines(src: const u8[:], mode: i64, syms: asm::Symbols&, none: asm::SymMap&) {
    checked++;
    let lb, le = asm::line_against_pipeline(src, syms.labels, syms.constants, mode, true);
    var lo: u8[>..] = [];
    if asm::fast_line(lo, src, mode, true, 2, syms.labels, syms.constants) {
        taken_names++;
        if lo != lb || le.len > 0 { fail_case("fast_line with names", src, mode, lo, "", lb, le); }
    }
    let gb2, ge2 = asm::assemble_line_with(src, syms, mode);
    if gb2 != lb || ge2 != le { fail_case("assemble_line_with", src, mode, gb2, ge2, lb, le); }
    // assemble_line_mode: against labels alone.
    let mb, me = asm::line_against_pipeline(src, syms.labels, none, mode, true);
    let gb3, ge3 = asm::assemble_line_mode(src, syms.labels, mode);
    if gb3 != mb || ge3 != me { fail_case("assemble_line_mode", src, mode, gb3, ge3, mb, me); }
}

// The names the variants use, in place of a number.
let NAMES: const u8[:][12] = ["K8", "KD", "KNEG", "KQ", "both", "lbl1", "lbl3", ".loop", "lbl1+K8", "$", "$$", "nosuch"];

// The variants around a line.
let AROUND: const u8[:][10] = ["lbl9: ", "lbl9 ", "rep ", "lock ", "o16 ", "a32 ", "times 2 ", "{vex} ", "es ", "strict "];

// check_all checks a line in the three modes (the line calls too with
// all), and (in 64-bit mode) its variants when variants is set.
fn check_all(src: const u8[:], syms: asm::Symbols&, none: asm::SymMap&, all: bool, variants: bool) {
    check(src, 64, syms, none);
    if all {
        check(src, 32, syms, none);
        check(src, 16, syms, none);
    } else {
        check_mode(src, 32);
        check_mode(src, 16);
    }
    if !variants { return; }
    // The first number, as a name, $ or $$ (not a count: a name's value
    // can make a TIMES, a reservation or a DUP of hundreds of megabytes).
    let low = asm::str_lower(src);
    if asm::str_contains(low, "times") || asm::str_contains(low, "res") || asm::str_contains(low, "dup") ||
       asm::str_contains(low, "align") {
        check_around(src, syms, none);
        return;
    }
    var sc = asm::scanner(src);
    while sc.tok.kind != asm::TK_EOS && sc.tok.kind != asm::TK_NUM { asm::scan(sc); }
    if sc.tok.kind == asm::TK_NUM {
        let a = sc.tok.at;
        let b = sc.pos;
        for n in NAMES {
            var v: u8[>..] = [];
            v.append(src[..a]);
            v.append(n);
            v.append(src[b..]);
            check(v, 64, syms, none);
        }
    }
    check_around(src, syms, none);
}

// check_around checks a line's variants with words around it.
fn check_around(src: const u8[:], syms: asm::Symbols&, none: asm::SymMap&) {
    for w in AROUND {
        var v: u8[>..] = [];
        v.append(w);
        v.append(src);
        check(v, 64, syms, none);
    }
    var c: u8[>..] = [];
    c.append(src);
    c.append(" ; a comment, 'quoted'");
    check(c, 64, syms, none);
}

struct Span { a: i64, b: i64 }

fn main() {
    var data: u8[>..] = [];
    if !read_file("test/fixtures/expected.txt", data) {
        print("cannot read test/fixtures/expected.txt (run from the repository's top)");
        exit(2);
    }
    // Labels at offsets near and far, constants of every size, a name that
    // is both (the constant wins), a local label's name.
    var syms = asm::Symbols { .. };
    syms.labels.insert("lbl0", 0);
    syms.labels.insert("lbl1", 0x40);
    syms.labels.insert("lbl2", 0x1234);
    syms.labels.insert("lbl3", 0x12345678);
    syms.labels.insert("lbl9", 0x80);
    syms.labels.insert(".loop", 0x20);
    syms.labels.insert("both", 0x50);
    syms.constants.insert("K8", 8);
    syms.constants.insert("KD", 0x12345678);
    syms.constants.insert("KNEG", -1);
    syms.constants.insert("KQ", 0x123456789);
    syms.constants.insert("both", 7);
    var none = asm::SymMap {};

    // Every single line: the baseline's lines, and each line of its
    // programs and per-line cases (each line once: sorted, then the
    // repeats skipped).
    var store: u8[>..]   = [];
    var spans: Span[>..] = [];
    fn add(text: const u8[:]) {
        for l in split(text, '\n') {
            let t = asm::trim_space(l);
            if t.len == 0 { continue; }
            let at = store.len;
            store.append(t);
            spans.push(Span { a: at, b: store.len });
        }
    }
    let recs = split(data, '\n');
    var i = 0;
    while i < recs.len {
        let head = recs[i];
        i++;
        if head.len == 0 || head[0] == '#' { continue; }
        while i < recs.len && recs[i] != "." { i++; }
        i++;
        let sp = asm::index_byte(head, ' ');
        if sp < 0 { continue; }
        let kind = head[..sp];
        let rest = head[sp + 1..];
        if kind == "L64" || kind == "L32" || kind == "S" || kind == "SP" {
            add(unesc(rest));
        } else if kind == "P" || kind == "I" || kind == "O" || kind == "LST" {
            let osp = asm::index_byte(rest, ' ');
            add(unesc(rest[osp + 1..]));
        } else if kind == "Y" || kind == "Z" {
            let msp = asm::index_byte(rest, ' ');
            add(unesc(rest[msp + 1..]));
        }
    }
    // Lines the baseline does not have: blank, a comment, two lines, a
    // directive, data, odd prefixes and characters.
    let extra: const u8[:][24] = [
        "", "   ", "; just a comment", "nop\nnop", "nop\r", "\tmov eax, 1\t", "section .data", "[bits 32]",
        "bits 16", "align 16", "db 1, 2, 3", "dq 1.5", "resb 4", "incbin \"x\"", "x equ 5", "mov eax, 1.5",
        "rep", "lock lock add [rax], 1", "es es mov al, [bx]", "{evex} {vex} vaddps xmm0, xmm1, xmm2",
        "nop:", "mov: ret", "jmp $", "call $+5",
    ];
    var all = false;
    for a in 1..arg_count() {
        var w: u8[>..] = [];
        arg(a, w);
        if w == "--all" { all = true; }
    }
    for e in extra {
        check_all(e, syms, none, all, true);
    }
    sort(spans) { x, y => compare(store[x.a..x.b], store[y.a..y.b]) < 0 };
    var n = 0;
    for sp, k in spans {
        let t = store[sp.a..sp.b];
        if k > 0 && t == store[spans[k - 1].a..spans[k - 1].b] { continue; }
        check_all(t, syms, none, all, all || n % 64 == 0);
        n++;
    }
    if failed > 0 {
        print("fastpath: ", failed, " of ", checked, " checks differ from the pipeline");
        exit(1);
    }
    print("fastpath: ", n, " lines, ", checked, " checks in all (modes, variants", if all { ", all" } else { "" },
          "): the pipeline's results; fast_line took ", taken, " alone and ", taken_names, " with names");
}
