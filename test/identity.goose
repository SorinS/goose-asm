// The disassembler's instructions against llvm-mc's and GNU objdump's: a
// sample of the coverage sweep's lines (every 25th in 64-bit mode, every
// 8th in 32-bit mode, every 4th of the 16-bit sweep) assembled, and
// disassembled by goose-asm and by the other tool; the mnemonics compared,
// after the names that tool and nasm give the same instruction are made
// one (jz and je, cmpltps and cmpps, retq and ret, …), and each difference
// counted by its pair of names in the report.
//
//     goose run test/identity.goose -- [--llvm-mc PATH] [--objdump PATH] [--report FILE]
//
// llvm-mc disassembles one instruction a run; objdump (GNU's, -b binary)
// a file of them, one at each 32-byte slot.

import std;
import os;
import dictionary;
import asm from "..";
import sys from "SorinS/goose-sys@v1.0.0";
import sys.process;
import sweep;

var tmp: u8[>..];
var report: u8[>..];

struct Sample { mode: i64, at: i64, n: i64, src_at: i64, src_end: i64 }
var samples: Sample[>..];
var bytes: u8[>..];
var srcs: u8[>..];

fn add(mode: i64, src: const u8[:], b: const u8[:]) {
    if b.len == 0 || b.len > 15 { return; }
    let s0 = srcs.len;
    srcs.append(src);
    let b0 = bytes.len;
    bytes.append(b);
    samples.push(Sample { mode: mode, at: b0, n: b.len, src_at: s0, src_end: srcs.len });
}

// The pairs of names that differ, counted.
struct Pair { name: u8[..120] = "", count: i64 = 0, example: u8[..200] = "" }
var pairs: Pair[>..];

fn note(tool: const u8[:], ours: const u8[:], theirs: const u8[:], ex: const u8[:]) {
    var key: u8[>..] = [];
    format(key, tool, ": ", theirs, " for ", ours);
    for &p in pairs {
        if p.name == key[..if key.len > 120 { 120 } else { key.len }] { p.count++; return; }
    }
    var p = Pair { .. };
    p.name.append(key[..if key.len > 120 { 120 } else { key.len }]);
    p.count = 1;
    p.example.append(ex[..if ex.len > 200 { 200 } else { ex.len }]);
    pairs.push(p);
}

// norm is a mnemonic as the tools' names are compared: nasm's and llvm's
// names of a condition taken to one, the comparison predicates and the
// operand-size suffixes of a few taken off.
fn norm(m0: const u8[:]) -> u8[>..] {
    var m: u8[>..] = [];
    for c in m0 { m.push(asm::lower_byte(c)); }
    let ccs: const u8[:][30] = ["o", "no", "b", "c", "nae", "ae", "nb", "nc", "e", "z", "ne", "nz", "be", "na", "a", "nbe", "s", "ns",
                                "p", "pe", "np", "po", "l", "nge", "ge", "nl", "le", "ng", "g", "nle"];
    let canon: const u8[:][30] = ["o", "no", "b", "b", "b", "ae", "ae", "ae", "e", "e", "ne", "ne", "be", "be", "a", "a", "s", "ns",
                                  "p", "p", "np", "np", "l", "l", "ge", "ge", "le", "le", "g", "g"];
    for pfx in ["j", "set", "cmov"] {
        if !asm::has_prefix(m, pfx) || m == "jmp" || m == "jecxz" || m == "jrcxz" || m == "jcxz" { continue; }
        let rest = m[pfx.len..];
        for c, i in ccs {
            if rest == c { var out: u8[>..] = []; format(out, pfx, canon[i]); return out; }
        }
    }
    if m == "retq" || m == "retn" || m == "retw" || m == "retd" { return "ret"; }
    if m == "retfq" || m == "retfw" || m == "retfd" || m == "lret" { return "retf"; }
    if m == "int1" || m == "icebp" { return "int1"; }
    if m == "xlatb" { return "xlat"; }
    if m == "sal" { return "shl"; }
    // cmp<pred>ps and the rest: cmpps.
    for base in ["cmp", "vcmp"] {
        if !asm::has_prefix(m, base) { continue; }
        for tail in ["ps", "pd", "ss", "sd", "ph", "sh"] {
            if m.len > base.len + 2 && m[m.len - 2..] == tail && !asm::str_contains(m, "xchg") && !asm::str_contains(m, "xadd") {
                var out: u8[>..] = [];
                format(out, base, tail);
                return out;
            }
        }
    }
    return m;
}

// first_word is a text's mnemonic, after prefixes and {..} encodings.
fn first_word(t: const u8[:]) -> const u8[:] {
    var i = 0;
    loop {
        while i < t.len && (t[i] == ' ' || t[i] == '\t') { i++; }
        var j = i;
        while j < t.len && t[j] != ' ' && t[j] != '\t' { j++; }
        let w = t[i..j];
        let pfx = w == "lock" || w == "rep" || w == "repe" || w == "repne" || w == "repz" || w == "repnz" || w == "o16" || w == "o32" ||
                  w == "o64" || w == "a16" || w == "a32" || w == "bnd" || w == "xacquire" || w == "xrelease" || w == "wait" || w == "cs" ||
                  w == "ds" || w == "es" || w == "ss" || w == "fs" || w == "gs" || w == "data16" || w == "data32" || w == "addr32" ||
                  w == "notrack" || (w.len > 2 && w[0] == '{');
        if !pfx || j >= t.len { return w; }
        i = j;
    }
}

fn hexs(b: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    for c in b { format_int(out, c, 16, 2, '0'); }
    return out;
}

// llvm_mc decodes an instruction with llvm-mc: its text, "" where it does
// not.
fn llvm_mc(tool: const u8[:], b: const u8[:], mode: i64) -> u8[>..] {
    var hex: u8[>..] = [];
    for c in b { format(hex, "0x"); format_int(hex, c, 16, 2, '0'); hex.push(' '); }
    hex.push('\n');
    let path = str(tmp, "/in.txt");
    write_file(path, hex);
    var c = process::Cmd { .. };
    c.path.append(tool);
    let triple: const u8[:] = if mode == 64 { "-triple=x86_64" } else if mode == 32 { "-triple=i386" } else { "-triple=i386-unknown-code16" };
    process::args(c, ["llvm-mc", "--disassemble", triple, "-output-asm-variant=1", path]);
    c.stderr = process::NULL;
    var out: u8[>..] = [];
    var e: i64 = 0;
    process::output(c, out, e);
    for ln in split(out, '\n') {
        let t = asm::trim_space(ln);
        if t.len == 0 || t[0] == '.' { continue; }
        return str(t);
    }
    return "";
}

fn main() {
    var mc: u8[>..] = [];
    var od: u8[>..] = [];
    var report_path: u8[>..] = [];
    var k = 1;
    while k < arg_count() {
        var a: u8[>..] = [];
        arg(k, a);
        if a == "--llvm-mc" && k + 1 < arg_count() { k++; arg(k, mc); }
        else if a == "--objdump" && k + 1 < arg_count() { k++; arg(k, od); }
        else if a == "--report" && k + 1 < arg_count() { k++; arg(k, report_path); }
        else { print("usage: identity [--llvm-mc PATH] [--objdump PATH] [--report FILE]"); exit(2); }
        k++;
    }
    var base: u8[>..] = [];
    if !env("TMPDIR", base) { base.append("/tmp"); }
    while base.len > 1 && base[base.len - 1] == '/' { base.pop(); }
    format(tmp, base, "/goose-asm-identity-", random_seed() % 1000000000);
    if !make_dir(tmp) { abort(str("cannot make ", tmp)); }

    var sw = Sweep { .. };
    build_sweep(sw);
    for mode in [64, 32] {
        var i = 0;
        for &e in sw.entries {
            if e.prog { continue; }
            i++;
            if i % (if mode == 64 { 25 } else { 8 }) != 0 { continue; }
            let text = sweep_text(sw, e);
            let b, err = asm::assemble_mode(text, mode);
            if err.len == 0 && nasm_other(text, b).len == 0 { add(mode, text, b); }
        }
    }
    {
        var i = 0;
        for &f in asm::table() {
            let src, ok = sample_source(f);
            if !ok { continue; }
            i++;
            if i % 4 != 0 { continue; }
            let b, err = asm::assemble_mode(src, 16);
            if err.len == 0 && nasm_other(src, b).len == 0 { add(16, src, b); }
        }
    }
    format(report, "# goose-asm's disassembler against llvm-mc and objdump (test/identity.goose): ", samples.len, " instructions\n");
    var same_mc = 0;
    var none_mc = 0;
    var diff_mc = 0;
    if mc.len > 0 {
        for &s in samples {
            let b = bytes[s.at..s.at + s.n];
            let d = asm::disassemble(b, s.mode, 0);
            var ours: u8[>..] = [];
            ours.append(d.text);
            let theirs = llvm_mc(mc, b, s.mode);
            if theirs.len == 0 { none_mc++; note("llvm-mc decodes nothing", norm(first_word(ours)), "", hexs(b)); continue; }
            let a = norm(first_word(ours));
            let t = norm(first_word(theirs));
            if a == t { same_mc++; continue; }
            diff_mc++;
            note("llvm-mc", a, t, str("bits ", s.mode, " ", hexs(b), ": goose-asm ", asm::quoted(ours), ", llvm-mc ", asm::quoted(theirs)));
        }
        print("ok   identity: llvm-mc: ", samples.len, " instructions: ", same_mc, " the same mnemonic, ", diff_mc, " another, ", none_mc,
              " llvm-mc does not decode");
        format(report, "llvm-mc: ", same_mc, " the same mnemonic, ", diff_mc, " another, ", none_mc, " llvm-mc does not decode\n");
    }
    if od.len > 0 {
        var same = 0;
        var diff = 0;
        for mode in [64, 32, 16] {
            var file: u8[>..] = [];
            var idx: i64[>..] = [];
            for &s, i in samples {
                if s.mode != mode { continue; }
                idx.push(i);
                file.append(bytes[s.at..s.at + s.n]);
                file.push_n(0x90, 32 - s.n);
            }
            let path = str(tmp, "/slots.bin");
            write_file(path, file);
            var c = process::Cmd { .. };
            c.path.append(od);
            let m: const u8[:] = if mode == 64 { "i386:x86-64" } else if mode == 32 { "i386" } else { "i8086" };
            process::args(c, ["objdump", "-D", "-b", "binary", "-m", m, "-M", "intel", path]);
            c.stderr = process::NULL;
            var out: u8[>..] = [];
            var e: i64 = 0;
            process::output(c, out, e);
            for ln in split(out, '\n') {
                // "   20:	48 89 d8             	mov    rax,rbx"
                let colon = find(ln, ":\t");
                if colon < 0 { continue; }
                let a, ok = asm::parse_int(asm::trim_space(ln[..colon]), 16, 64);
                if !ok || a % 32 != 0 { continue; }
                let slot = a / 32;
                if slot >= idx.len { continue; }
                let tab = find(ln[colon + 2..], "\t");
                if tab < 0 { continue; }
                let theirs = asm::trim_space(ln[colon + 2 + tab + 1..]);
                let s = samples[idx[slot]];
                let b = bytes[s.at..s.at + s.n];
                let d = asm::disassemble(file[slot * 32..(slot + 1) * 32], mode, a);
                var ours: u8[>..] = [];
                ours.append(d.text);
                let x = norm(first_word(ours));
                let y = norm(first_word(theirs));
                if x == y { same++; continue; }
                diff++;
                note("objdump", x, y, str("bits ", mode, " ", hexs(b), ": goose-asm ", asm::quoted(ours), ", objdump ", asm::quoted(theirs)));
            }
        }
        print("ok   identity: objdump: ", same, " the same mnemonic, ", diff, " another");
        format(report, "objdump: ", same, " the same mnemonic, ", diff, " another\n");
    }
    sort(pairs) { a, b => a.count > b.count };
    format(report, "\nThe differences, by pair of names (count, an example):\n");
    for &p in pairs { format(report, p.count, "\t", p.name, "\t", p.example, "\n"); }
    if report_path.len > 0 { write_file(report_path, report); print("report: ", report_path); }
    else { print(report); }
}
