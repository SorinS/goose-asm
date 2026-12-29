// The disassembler against nasm's ndisasm. Every line of the coverage sweep
// (in 64-bit mode, and in 32-bit mode where it assembles there) and of the
// 16-bit sweep is assembled and put at a 32-byte slot of its own in a file,
// nops after it, where ndisasm finds its way back when it decodes the
// bytes otherwise; ndisasm and goose-asm disassemble the file, and the two
// texts of each slot's instruction are compared. A difference is put in a
// class by what assembling the texts gives (goose-asm's assembles to the
// bytes, test/disasm.goose holds it to that): ndisasm decodes nothing there,
// or another length; ndisasm's text assembles to the same bytes (another
// spelling: an alias, a size keyword); or it assembles to other bytes, or
// not at all (ndisasm is wrong there). Each class is counted, with
// examples, in the report.
//
//     goose run test/ndisasm.goose [-- [--ndisasm PATH] [--report FILE]]
//
// ndisasm is --ndisasm, else $NDISASM, else ndisasm on the PATH.

import std;
import os;
import dictionary;
import asm from "..";
import sys from "SorinS/goose-sys@v1.0.0";
import sys.process;
import sweep;

var ndisasm: u8[>..];
var tmp: u8[>..];
var report: u8[>..];

let SLOT = 32;

// A Line is an instruction to compare: its mode, its source line, and its
// bytes (in bytes, from at, n of them).
struct Line { mode: i64, src_at: i64, src_end: i64, at: i64, n: i64 }

var srcs: u8[>..];
var bytes: u8[>..];
var lines: Line[>..];

fn add_line(mode: i64, src: const u8[:], b: const u8[:]) {
    if b.len == 0 || b.len > SLOT - 16 { return; }
    let s0 = srcs.len;
    srcs.append(src);
    let b0 = bytes.len;
    bytes.append(b);
    lines.push(Line { mode: mode, src_at: s0, src_end: srcs.len, at: b0, n: b.len });
}

// The classes of difference: a name, a count, up to three examples (in
// examples, each line its class's name, a tab, the example).
struct Class { name: u8[..240] = "", count: i64 = 0, shown: i64 = 0 }
var class_list: Class[>..];
var examples: u8[>..];

fn note(class: const u8[:], example: const u8[:]) {
    var k = -1;
    for &c, i in class_list { if c.name == class { k = i; break; } }
    if k < 0 {
        k = class_list.len;
        var c = Class { .. };
        c.name.append(class[..if class.len > 240 { 240 } else { class.len }]);
        class_list.push(c);
    }
    class_list[k].count++;
    if class_list[k].shown < 3 || asm::has_prefix(class, "FAIL") {
        class_list[k].shown++;
        format(examples, class_list[k].name, "\t", example, "\n");
    }
}

fn hexs(b: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    for c in b { format_int(out, c, 16, 2, '0'); }
    return out;
}

// run_ndisasm disassembles a file in a mode: ndisasm's output.
fn run_ndisasm(path: const u8[:], mode: i64) -> u8[>..] {
    var out: u8[>..] = [];
    var c = process::Cmd { .. };
    c.path.append(ndisasm);
    process::args(c, ["ndisasm", "-b", str(mode), path]);
    var e: i64 = 0;
    process::output(c, out, e);
    if e != 0 { abort(str("cannot run ", ndisasm, ": ", sys::error_text(e))); }
    return out;
}

// assembled_at assembles a line of text in a mode at an address: the bytes
// and an error.
fn assembled_at(text: const u8[:], mode: i64, addr: i64) -> u8[>..], u8[>..] {
    var l = asm::Listing { .. };
    let err = asm::assemble_listing_at(l, str("bits ", mode, "\n", text, "\n"), addr);
    return copy(l.bytes), copy(err);
}

// first_word is a text's mnemonic (after its prefixes nasm writes before
// it).
fn first_word(t: const u8[:]) -> const u8[:] {
    var i = 0;
    loop {
        var j = i;
        while j < t.len && t[j] != ' ' { j++; }
        let w = t[i..j];
        let pfx = w == "lock" || w == "rep" || w == "repe" || w == "repne" || w == "o16" || w == "o32" || w == "o64" || w == "a16" ||
                  w == "a32" || w == "bnd" || w == "xacquire" || w == "xrelease" || w == "wait" || w == "cs" || w == "ds" ||
                  w == "es" || w == "ss" || w == "fs" || w == "gs" || (w.len > 2 && w[0] == '{');
        if !pfx || j >= t.len { return w; }
        i = j + 1;
    }
}

fn compare(mode: i64) {
    var file: u8[>..] = [];
    var idx: i64[>..] = [];
    for &l, k in lines {
        if l.mode != mode { continue; }
        idx.push(k);
        file.append(bytes[l.at..l.at + l.n]);
        file.push_n(0x90, SLOT - l.n);
    }
    if idx.len == 0 { return; }
    let path = str(tmp, "/slots", mode, ".bin");
    if !write_file(path, file) { abort(str("cannot write ", path)); }
    let out = run_ndisasm(path, mode);
    // ndisasm's line at each slot's start: its text and length.
    var nbuf: u8[>..] = [];
    var nat: i64[>..] = [];
    var nend: i64[>..] = [];
    var nlen: i64[>..] = [];
    for i in idx.len { nat.push(0); nend.push(0); nlen.push(-1); }
    var prev_slot = -1;
    var prev_addr: i64 = 0;
    for ln in split(out, '\n') {
        if ln.len < 28 || ln[0] == ' ' { continue; }
        let a, ok = asm::parse_int(ln[..8], 16, 64);
        if !ok { continue; }
        if prev_slot >= 0 && nlen[prev_slot] < 0 { nlen[prev_slot] = a - prev_addr; }
        prev_slot = -1;
        if a % SLOT != 0 { continue; }
        let slot = a / SLOT;
        if slot >= idx.len { continue; }
        nat[slot] = nbuf.len;
        nbuf.append(asm::trim_space(ln[28..]));
        nend[slot] = nbuf.len;
        prev_slot = slot;
        prev_addr = a;
    }
    var same = 0;
    var diff = 0;
    for slot, i in idx {
        let l = lines[slot];
        let b = bytes[l.at..l.at + l.n];
        let addr = i * SLOT;
        // (The slot's bytes, nops after the line's, as ndisasm sees them.)
        let sb = file[i * SLOT..(i + 1) * SLOT];
        let d = asm::disassemble(sb, mode, addr);
        var mine: u8[>..] = [];
        mine.append(d.text);
        let theirs = nbuf[nat[i]..nend[i]];
        let src = srcs[l.src_at..l.src_end];
        if mine == theirs && nlen[i] == d.len { same++; continue; }
        diff++;
        let ex = str("bits ", mode, " ", asm::quoted(src), " ", hexs(b), ": goose-asm ", asm::quoted(mine), ", ndisasm ",
                     asm::quoted(theirs));
        // goose-asm's text for a program assembles to the bytes
        // (test/disasm.goose); one here that does not is a failure.
        let ds = asm::disassemble_source(sb, mode, addr, []);
        var msrc: u8[>..] = [];
        msrc.append(ds.text);
        let mb, merr = assembled_at(msrc, mode, addr);
        if merr.len > 0 || mb != sb[..ds.len] {
            let why = nasm_other(src, b);
            if why.len > 0 { note(str("nasm's bytes are another instruction's (", why, ")"), ex); continue; }
            note("FAIL goose-asm's text is not the bytes", str(ex, " (", merr, hexs(mb), ")"));
            continue;
        }
        if asm::has_prefix(theirs, "db ") || nlen[i] == 1 && l.n > 1 && first_word(theirs) != first_word(mine) {
            let evex_b = b.len > 4 && b[0] == 0x62 && (b[3] & 0x10) != 0;
            let cls: u8[>..] = if evex_b { "ndisasm decodes nothing: EVEX.b set (a broadcast, rounding or SAE)" }
                               else { str("ndisasm decodes nothing: ", first_word(mine)) };
            note(cls, ex);
            continue;
        }
        if nlen[i] != d.len {
            note(str("ndisasm decodes another length: ", first_word(mine)), ex);
            continue;
        }
        let tb, terr = assembled_at(theirs, mode, addr);
        let b = sb[..d.len];
        let wm = first_word(mine);
        let wt = first_word(theirs);
        if terr.len == 0 && tb == b {
            let cls: u8[>..] = if wm != wt { str("another spelling (both assemble to the bytes): ", wt, " for ", wm) }
                               else { "another spelling (both assemble to the bytes): operands" };
            note(cls, ex);
        } else if terr.len > 0 {
            var e = terr[..];
            let colon = find(e, "\": ");
            if colon >= 0 { e = e[colon + 3..]; }
            note(str("ndisasm's text does not assemble: ", e), ex);
        } else if no_disp(mine) == no_disp(theirs) {
            note("ndisasm's text assembles to other bytes: an EVEX compressed displacement (disp8*N) scaled otherwise", ex);
        } else if asm::str_contains(theirs, "{pn}") || asm::str_contains(theirs, "{pt}") {
            note("ndisasm's text assembles to other bytes: {pn} and {pt}, which goose-asm does not take (goose-asm writes cs or ds)", ex);
        } else if wm != wt {
            note(str("ndisasm's text assembles to other bytes: ", wt, " for ", wm), ex);
        } else {
            note(str("ndisasm's text assembles to other bytes: ", wm), ex);
        }
    }
    print("ok   ndisasm: ", mode, "-bit mode: ", idx.len, " instructions: ", same, " the same text, ", diff, " different");
    format(report, mode, "-bit mode: ", idx.len, " instructions, ", same, " the same text, ", diff, " different\n");
}

// no_disp is a text with the hexadecimal numbers in its brackets taken
// out.
fn no_disp(t: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    var depth = 0;
    var i = 0;
    while i < t.len {
        let c = t[i];
        if c == '[' { depth++; }
        if c == ']' { depth--; }
        if depth > 0 && c == '0' && i + 1 < t.len && t[i + 1] == 'x' {
            i += 2;
            while i < t.len && ((t[i] >= '0' && t[i] <= '9') || (t[i] >= 'a' && t[i] <= 'f')) { i++; }
            continue;
        }
        out.push(c);
        i++;
    }
    return out;
}

fn sample16(o: const u8[:]) -> const u8[:], bool {
    if o == "reg8" || o == "rm8" { return "bl", true; }
    if o == "reg16" || o == "rm16" { return "cx", true; }
    if o == "reg32" || o == "rm32" { return "ecx", true; }
    if o == "mem" { return "[bx+si]", true; }
    if o == "mem8" { return "byte [bx+si+4]", true; }
    if o == "mem16" { return "word [bp+di]", true; }
    if o == "mem32" { return "dword [bx]", true; }
    if o == "imm" || o == "imm8" || o == "sbyteword16" || o == "sbytedword32" { return "7", true; }
    if o == "imm16" { return "0x100", true; }
    if o == "imm32" { return "0x12345", true; }
    if o == "unity" { return "1", true; }
    if o == "reg_al" { return "al", true; }
    if o == "reg_ax" { return "ax", true; }
    if o == "reg_eax" { return "eax", true; }
    if o == "reg_cl" { return "cl", true; }
    if o == "reg_cx" { return "cx", true; }
    if o == "reg_ecx" { return "ecx", true; }
    if o == "reg_dx" { return "dx", true; }
    return "", false;
}

fn main() {
    var report_path: u8[>..] = [];
    var k = 1;
    while k < arg_count() {
        var a: u8[>..] = [];
        arg(k, a);
        if a == "--ndisasm" && k + 1 < arg_count() { k++; arg(k, ndisasm); }
        else if a == "--report" && k + 1 < arg_count() { k++; arg(k, report_path); }
        else { print("usage: ndisasm [--ndisasm PATH] [--report FILE]"); exit(2); }
        k++;
    }
    if ndisasm.len == 0 { env("NDISASM", ndisasm); }
    if ndisasm.len == 0 {
        var e: i64 = 0;
        ndisasm.append(process::look_path("ndisasm", e));
        if e != 0 || ndisasm.len == 0 {
            print("SKIP ndisasm: ndisasm not found (--ndisasm PATH, or NDISASM)");
            exit(0);
        }
    }
    var ver: u8[>..] = [];
    {
        var c = process::Cmd { .. };
        c.path.append(ndisasm);
        process::args(c, ["ndisasm", "-v"]);
        c.stderr = process::STDOUT;
        var e: i64 = 0;
        process::output(c, ver, e);
    }
    print("ndisasm: ", ndisasm, ": ", asm::trim_space(ver));
    format(report, "# goose-asm's disassembler against ", asm::trim_space(ver), " (test/ndisasm.goose)\n");
    var base: u8[>..] = [];
    if !env("TMPDIR", base) { base.append("/tmp"); }
    while base.len > 1 && base[base.len - 1] == '/' { base.pop(); }
    format(tmp, base, "/goose-asm-ndisasm-", random_seed() % 1000000000);
    if !make_dir(tmp) { abort(str("cannot make ", tmp)); }

    // The lines: the sweep's in 64- and 32-bit mode, the 16-bit sweep's.
    var sw = Sweep { .. };
    build_sweep(sw);
    for mode in [64, 32] {
        for &e in sw.entries {
            let text = sweep_text(sw, e);
            if e.prog {
                if mode != 64 { continue; }
                let b, err = asm::assemble_program(text);
                if err.len == 0 { add_line(mode, text, b); }
            } else {
                let b, err = asm::assemble_mode(text, mode);
                if err.len == 0 { add_line(mode, text, b); }
            }
        }
    }
    var seen = dictionary<const u8[:], bool> {};
    var l16: u8[][>..] = [];
    for &f in asm::table() {
        if f.operands.len > 3 || asm::flags_have(f.flags, "PSEUDO") { continue; }
        var line: u8[>..] = [];
        line.append(f.mnemonic);
        var ok = true;
        for o0, i in f.operands {
            let s, good = sample16(asm::strip_mods(o0));
            if !good { ok = false; break; }
            line.append(if i == 0 { " " } else { ", " });
            line.append(s);
        }
        if ok { l16.push(copy(line)); }
    }
    for line in l16 {
        if seen.get(line) { continue; }
        seen.insert(line, true);
        let b, err = asm::assemble_mode(line, 16);
        if err.len == 0 { add_line(16, line, b); }
    }

    // The RIP-relative programs give their bytes for an address: those
    // compared at a slot are the ones that do not name it (all of the
    // sweep's: rip_l is the instruction itself, at any address).
    for mode in [64, 32, 16] { compare(mode); }

    sort(class_list) { a, b => a.count > b.count };
    var fails = 0;
    print("     differences by class:");
    format(report, "\nThe differences, by class (examples below):\n");
    for &c in class_list {
        print("       ", c.count, "\t", c.name);
        format(report, c.count, "\t", c.name, "\n");
        if asm::has_prefix(c.name, "FAIL") { fails += c.count; }
    }
    format(report, "\nExamples (up to three of each class):\n", examples);
    if report_path.len > 0 {
        if !write_file(report_path, report) { abort(str("cannot write ", report_path)); }
        print("report: ", report_path);
    }
    if fails > 0 {
        print("ndisasm: ", fails, " FAILED (goose-asm's text is not the bytes)");
        exit(1);
    }
    print("ndisasm: every difference classed");
}
