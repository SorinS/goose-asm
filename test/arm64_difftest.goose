// The AArch64 differential tests: goose-asm's arm64 half against llvm-mc,
// GNU as and GNU objdump.
//
// - The coverage sweep (arm64_sweep.goose): every line assembled by
//   goose-asm, by llvm-mc (one run, a label before each line) and by GNU as
//   (one run, its listing), and compared; a form is identical when every
//   line of it a reference takes is the same word, and reported per class.
// - The disassembler: the text of every word goose-asm wrote, against GNU
//   objdump -M no-aliases (and objdump's names where that writes a hint's
//   number, a sys or dsb #0 and #4), numbers, register lists and branch
//   targets normalized; and against llvm-objdump's, which differs in three
//   known ways (aliases its -M no-aliases still writes, hs and lo for cs
//   and cc, ir for prefetch operation 24 where GNU's tools write #24).
// - The round trips: assemble(disassemble(w)) is w for every word, and
//   disassemble(assemble(t)) is t for every canonical line.
// - Words near the sweep's (operand fields changed at random): where
//   goose-asm decodes one, its text against objdump's, and assembling it.
// - The Advanced SIMD combinations (arm64_combos.goose): every SIMD
//   mnemonic over arrangements, sizes and elements, valid and not; every
//   line both llvm-mc and GNU as take goose-asm must take with their word
//   and read back, and it must take none that both refuse.
// - Objects: the object cases against GNU as, byte for byte, and against
//   llvm-mc, section by section (contents, relocations, symbols).
//
//     goose run test/arm64_difftest.goose [-- [--llvm-mc PATH] [--gas PATH]
//         [--objdump PATH] [--report FILE] [--seed N]]
//
// GNU as runs with -march=armv9.4-a+fp16+memtag+crypto+sha3+sm4, or
// $GAS_MARCH.
//
// llvm-mc is --llvm-mc, else $LLVM_MC, else Homebrew's, else llvm-mc on
// the PATH; GNU as is --gas, else $GAS, else as on an AArch64 Linux, else
// aarch64-linux-gnu-as or aarch64-elf-as on the PATH; objdump the same
// prefix's. Running them needs goose-sys's processes.

import std;
import os;
import asm from "..";
import asm.arm64;
import sys from "SorinS/goose-sys@v1.0.0";
import sys.process;
import arm64_sweep;
import arm64_objects;
import arm64_debug;
import arm64_combos;

var llvm_mc: u8[>..];
var gas:     u8[>..];
var objdump: u8[>..];
var tmp:     u8[>..];
var report:  u8[>..];
var failed = 0;

// The GNU as architecture: everything the sweep's forms need (GAS_MARCH
// in the environment to change it).
var gas_march: u8[>..];

fn fail(what: const u8[:]) {
    print("FAIL ", what);
    failed += 1;
}

fn hex8(w: u32) -> u8[>..] {
    var out: u8[>..] = [];
    format_uint(out, w, 16, 8, '0');
    return out;
}

fn word_of(b: const u8[:]) -> u32 { b[0] | (b[1] as u32) << 8 | (b[2] as u32) << 16 | (b[3] as u32) << 24 }

// run runs a program with its arguments in tmp: its exit code, its
// standard output (and with errors_too, its standard error).
fn run(prog: const u8[:], argv: const u8[:][:], out: u8[>..]&, errors_too: bool = false) -> i64 {
    var c = process::Cmd { .. };
    c.dir.append(tmp);
    process::arg(c, prog);
    process::args(c, argv);
    c.stderr = if errors_too { process::STDOUT } else { process::NULL };
    var e: i64 = 0;
    let code = process::output(c, out, e);
    if e != 0 { abort(str("cannot run ", prog, ": ", sys::error_text(e))); }
    return code;
}

fn exists_program(p: const u8[:]) -> bool {
    var e: i64 = 0;
    let full = process::look_path(p, e);
    return e == 0 && full.len > 0;
}

// hexval reads a hexadecimal number (no 0x).
fn hexval(s: const u8[:]) -> u64, bool { return parse_uint(s, 16); }

// The references' words per sweep line: the word, and whether it took it.
root struct Ref {
    words: u32[>..]  = [],
    took:  bool[>..] = [],
}

// sweep_text is the sweep's lines, one a line.
fn sweep_text(sw: a64sweep::Sweep&) -> u8[>..] {
    var t: u8[>..] = [];
    for i in sw.lines.len { format(t, a64sweep::line_text(sw, i), "\n"); }
    return t;
}

// run_llvm assembles n lines (text, one a line) with llvm-mc, a label
// before each, and reads the encodings it shows.
fn run_llvm(text: const u8[:], n: i64, r: Ref&) {
    var src: u8[>..] = [];
    src.append(".text\n");
    var k = 0;
    for l in split(text, '\n') {
        if k == n { break; }
        format(src, "L", k, ":\n", l, "\n");
        k += 1;
    }
    if !write_file(str(tmp, "/mc.s"), src) { abort("cannot write mc.s"); }
    var out: u8[>..] = [];
    run(llvm_mc, ["-triple=aarch64", "-mattr=+all", "-show-encoding", "mc.s"], out);
    for i in n { r.words.push(0); r.took.push(false); }
    var cur = -1;
    for line in split(out, '\n') {
        let t = trim(line);
        if t.len > 1 && t[0] == 'L' && t[t.len - 1] == ':' {
            let n, ok = parse_int(t[1..t.len - 1], 10);
            if ok { cur = n; }
            continue;
        }
        let at = find(t, "encoding: [");
        if at < 0 || cur < 0 || r.took[cur] { continue; }
        let body = t[at + 11..];
        let end = position(body, ']');
        if end < 0 { continue; }
        var w: u32 = 0;
        var k = 0;
        var concrete = true;
        for tok in split(body[..end], ',') {
            let x = trim(tok);
            if x.len != 4 || x[0] != '0' || x[1] != 'x' { concrete = false; break; }
            let v, ok = hexval(x[2..]);
            if !ok || k >= 4 { concrete = false; break; }
            w = w | ((v as u32) << (8 * k));
            k += 1;
        }
        if concrete && k == 4 {
            r.words[cur] = w;
            r.took[cur] = true;
        }
    }
}

// run_gas assembles n lines with GNU as and reads its listing.
fn run_gas(text: const u8[:], n: i64, r: Ref&) {
    if !write_file(str(tmp, "/gas.s"), text) { abort("cannot write gas.s"); }
    var out: u8[>..] = [];
    delete_file(str(tmp, "/gas.lst"));
    run(gas, ["-al=gas.lst", gas_march, "-o", "gas.o", "gas.s"], out, true);
    var lst: u8[>..] = [];
    for i in n { r.words.push(0); r.took.push(false); }
    if !read_file(str(tmp, "/gas.lst"), lst) { abort("GNU as wrote no listing"); }
    for line in split(lst, '\n') {
        let f = words(line);
        if f.len < 3 { continue; }
        let ln, ok = parse_int(f[0], 10);
        if !ok || ln < 1 || ln > n || f[1].len != 4 || f[2].len != 8 { continue; }
        let v, ok2 = hexval(f[2]);
        if !ok2 { continue; }
        // the listing shows the bytes in memory order
        let b = v as u32;
        let w = (b >> 24) | ((b >> 8) & 0xFF00) | ((b << 8) & 0xFF0000) | (b << 24);
        r.words[ln - 1] = w;
        r.took[ln - 1] = true;
    }
    // a line GNU as refused is listed with placeholder bytes: its errors,
    // gas.s:LINE: Error: ..., say which
    for line in split(out, '\n') {
        if !starts_with(line, "gas.s:") || find(line, ": Error:") < 0 { continue; }
        let rest = line[6..];
        let colon = position(rest, ':');
        if colon < 1 { continue; }
        let ln, ok = parse_int(rest[..colon], 10);
        if ok && ln >= 1 && ln <= n { r.took[ln - 1] = false; }
    }
}

// The per-class tally of forms.
struct Tally {
    forms:     i64 = 0,
    identical: i64 = 0,
    differ:    i64 = 0,
    ours_only: i64 = 0, // goose-asm takes lines the reference refuses
    missing:   i64 = 0, // goose-asm refuses lines the reference takes
    refused:   i64 = 0, // the reference takes no line of the form
}

fn tally_line(t: Tally) -> u8[>..] {
    return str(t.forms, " forms: ", t.identical, " identical, ", t.differ, " differ, ", t.missing,
               " not assembled, ", t.refused, " the reference refuses", if t.ours_only > 0 { str(", ", t.ours_only, " goose-asm takes and it refuses") } else { str("") });
}

// ---------------------------------------------------------------------------
// Normalized text: GNU objdump's and goose-asm's, made comparable.

fn is_target_mnemonic(m: const u8[:]) -> bool {
    return m == "b" || m == "bl" || (m.len > 2 && m[0] == 'b' && m[1] == '.') || m == "cbz" || m == "cbnz" ||
           m == "tbz" || m == "tbnz" || m == "adr" || m == "adrp" || m == "ldr" || m == "ldrsw" || m == "prfm";
}

// norm normalizes an instruction's text at address addr: lower case, one
// space after the mnemonic and each comma, the comment gone, numbers in
// decimal, register ranges as lists, an absolute target (objdump's) as the
// offset from addr.
fn norm(text: const u8[:], addr: i64, objdump_side: bool) -> u8[>..] {
    var t: u8[>..] = [];
    var cut = find(text, "//");
    let body = trim(if cut >= 0 { text[..cut] } else { text });
    var prev_space = false;
    for c in body {
        if c == '\t' || c == ' ' {
            if !prev_space && t.len > 0 { t.push(' '); }
            prev_space = true;
            continue;
        }
        prev_space = false;
        if c == ',' && t.len > 0 && t[t.len - 1] == ' ' { t.pop(); }
        t.push(if c >= 'A' && c <= 'Z' { c + 32 } else { c });
        if c == ',' { t.push(' '); prev_space = true; }
    }
    // register ranges {vA.T-vB.T}
    var r: u8[>..] = [];
    var i = 0;
    while i < t.len {
        if t[i] == '{' {
            let close = position(t[i..], '}');
            if close > 0 {
                let inner = trim(t[i + 1..i + close]);
                let dash = position(inner, '-');
                if dash > 0 && inner[0] == 'v' {
                    let a = trim(inner[..dash]);
                    let b = trim(inner[dash + 1..]);
                    let da = position(a, '.');
                    let db = position(b, '.');
                    let na, oka = parse_int(a[1..da], 10);
                    let nb, okb = parse_int(b[1..db], 10);
                    if da > 0 && db > 0 && oka && okb {
                        r.push('{');
                        let n = (nb - na + 32) % 32 + 1;
                        for k in n {
                            if k > 0 { r.append(", "); }
                            format(r, "v", (na + k) % 32, a[da..]);
                        }
                        r.push('}');
                        i += close + 1;
                        continue;
                    }
                }
                r.push('{');
                r.append(inner);
                r.push('}');
                i += close + 1;
                continue;
            }
        }
        r.push(t[i]);
        i += 1;
    }
    // numbers: #0x.. and #-0x.. in decimal
    var n: u8[>..] = [];
    i = 0;
    while i < r.len {
        if r[i] == '#' && i + 2 < r.len {
            var j = i + 1;
            var neg = false;
            if r[j] == '-' { neg = true; j += 1; }
            if j + 1 < r.len && r[j] == '0' && r[j + 1] == 'x' {
                var k = j + 2;
                while k < r.len && ascii::hex_value(r[k]) >= 0 { k += 1; }
                let v, ok = hexval(r[j + 2..k]);
                if ok {
                    n.push('#');
                    if neg { n.push('-'); }
                    format_uint(n, v);
                    i = k;
                    continue;
                }
            }
        }
        n.push(r[i]);
        i += 1;
    }
    // floating-point immediates (#1.0, objdump's #1.000000000000000000e+00)
    // as one decimal of their value
    var f: u8[>..] = [];
    i = 0;
    while i < n.len {
        if n[i] == '#' {
            var j = i + 1;
            var dotted = false;
            while j < n.len && ((n[j] >= '0' && n[j] <= '9') || n[j] == '.' || n[j] == 'e' || n[j] == 'E' ||
                                ((n[j] == '-' || n[j] == '+') && (j == i + 1 || n[j - 1] == 'e' || n[j - 1] == 'E'))) {
                if n[j] == '.' || n[j] == 'e' || n[j] == 'E' { dotted = true; }
                j += 1;
            }
            if dotted {
                let v, ok = parse_flt(n[i + 1..j]);
                if ok {
                    var d: u8[>..] = [];
                    format_flt(d, v, 10);
                    while d.len > 2 && d[d.len - 1] == '0' && d[d.len - 2] != '.' { d.pop(); }
                    f.push('#');
                    f.append(d);
                    i = j;
                    continue;
                }
            }
        }
        f.push(n[i]);
        i += 1;
    }
    n.clear();
    n.append(f);
    // the mnemonic, its operands
    let sp = position(n, ' ');
    let m = if sp < 0 { n[..] } else { n[..sp] };
    if objdump_side && is_target_mnemonic(m) && sp > 0 {
        // the last operand, an absolute address (objdump), is the offset
        let comma = rfind(n, ", ");
        let at = if comma < 0 { sp + 1 } else { comma + 2 };
        var last = n[at..];
        let lt = position(last, ' ');
        if lt > 0 { last = last[..lt]; }
        if last.len > 0 && last[0] != '[' && last[0] != '#' && last[0] != 'x' && last[0] != 'w' {
            let hexed = last.len > 2 && last[0] == '0' && last[1] == 'x';
            let v, ok = hexval(if hexed { last[2..] } else { last });
            if ok {
                let base = if m == "adrp" { addr & ~0xFFF } else { addr };
                var o: u8[>..] = [];
                o.append(n[..at]);
                format(o, "#", (v as! i64) - base);
                return o;
            }
        }
    }
    return n;
}

// is_generic_sysreg says whether s is a system register written
// s<op0>_<op1>_c<n>_c<m>_<op2>.
fn is_generic_sysreg(s: const u8[:]) -> bool {
    let parts = split(s, '_');
    return s.len > 1 && s[0] == 's' && parts.len == 5 && parts[2].len > 1 && parts[2][0] == 'c' && parts[3].len > 1 && parts[3][0] == 'c';
}

// names_sysreg says whether two normalized texts differ only where
// goose-asm writes a system register by its encoding and objdump by a name
// goose-asm does not have.
fn names_sysreg(a: const u8[:], b: const u8[:]) -> bool {
    if !(starts_with(a, "mrs ") || starts_with(a, "msr ")) || a[..4] != b[..4] { return false; }
    let pa = split(a[4..], ',');
    let pb = split(b[4..], ',');
    if pa.len != pb.len { return false; }
    var named = false;
    for x, k in pa {
        let ta = trim(x);
        let tb = trim(pb[k]);
        if ta == tb { continue; }
        if is_generic_sysreg(ta) && !is_generic_sysreg(tb) { named = true; continue; }
        return false;
    }
    return named;
}

// llvm_objdump_words disassembles words with llvm-objdump, through an
// object of .inst lines that llvm-mc makes: its text per word.
fn llvm_objdump_words(lod: const u8[:], ws: const u32[:], texts: u8[..96][>..]&, no_aliases: bool) {
    var src: u8[>..] = [];
    src.append(".text\n");
    for w in ws { format(src, ".inst 0x", hex8(w), "\n"); }
    if !write_file(str(tmp, "/w.s"), src) { abort("cannot write w.s"); }
    var out: u8[>..] = [];
    run(llvm_mc, ["-triple=aarch64", "-mattr=+all", "-filetype=obj", "-o", "w.o", "w.s"], out);
    out.clear();
    if no_aliases { run(lod, ["-d", "--mattr=+all", "-M", "no-aliases", "w.o"], out); }
    else { run(lod, ["-d", "--mattr=+all", "w.o"], out); }
    texts.clear();
    for w in ws { texts.push(""); }
    for line in split(out, '\n') {
        let colon = position(line, ':');
        if colon < 1 { continue; }
        let a, ok = hexval(trim(line[..colon]));
        if !ok { continue; }
        let rest = trim(line[colon + 1..]);
        if rest.len < 9 { continue; }
        let k = (a / 4) as i64;
        if k < 0 || k >= ws.len { continue; }
        var tx: u8[..96] = [];
        for c in trim(rest[8..]) {
            if tx.len == 95 { break; }
            tx.push(c);
        }
        texts[k] = tx;
    }
}

// lnorm is llvm-objdump's text as GNU objdump's: no spaces inside a
// register list's braces, no symbol after a target, no #0 offset.
fn lnorm(t: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    var i = 0;
    while i < t.len {
        let c = t[i];
        if c == '<' {
            while i < t.len && t[i] != '>' { i += 1; }
            i += 1;
            continue;
        }
        if c == '{' && i + 1 < t.len && t[i + 1] == ' ' { out.push('{'); i += 2; continue; }
        if c == ' ' && i + 1 < t.len && t[i + 1] == '}' { i += 1; continue; }
        out.push(c);
        i += 1;
    }
    // a zero 64-bit movi, #0000000000000000
    let zz = find(out, "#0000000000000000");
    if zz >= 0 {
        var o2: u8[>..] = [];
        o2.append(out[..zz]);
        o2.append("#0x0");
        o2.append(out[zz + 17..]);
        out.clear();
        out.append(o2);
    }
    let z = find(out, ", #0x0]");
    if z >= 0 {
        var o2: u8[>..] = [];
        o2.append(out[..z]);
        o2.append(out[z + 6..]);
        return o2;
    }
    return out;
}

// hs_lo is a text with its cs and cc conditions written hs and lo.
fn hs_lo(t: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    out.append(t);
    if ends_with(t, ", cs") || ends_with(t, ", cc") {
        out.pop();
        out.pop();
        out.append(if t[t.len - 1] == 's' { "hs" } else { "lo" });
    }
    if starts_with(t, "b.cs") || starts_with(t, "b.cc") {
        out[2] = if t[3] == 's' { 'h' } else { 'l' };
        out[3] = if t[3] == 's' { 's' } else { 'o' };
    }
    return out;
}

// objdump_words disassembles words with GNU objdump: its text per word,
// -M no-aliases, but where that writes a hint by its number, a sys or dsb
// #0 or #4, the text without it (paciasp, dc zva, tlbi vae1, ssbb), as
// goose-asm names them.
fn objdump_words(ws: const u32[:], texts: u8[..96][>..]&) {
    var plain: u8[..96][>..] = [];
    objdump_texts(ws, texts, true);
    objdump_texts(ws, plain, false);
    for k in ws.len {
        let t = norm(texts[k], 0, false);
        if starts_with(t, "hint ") || starts_with(t, "sys ") || t == "dsb #0" || t == "dsb #4" { texts[k] = plain[k]; }
    }
}

fn objdump_texts(ws: const u32[:], texts: u8[..96][>..]&, no_aliases: bool) {
    var bin: u8[>..] = [];
    for w in ws { for k in 4 { bin.push(((w >> (8 * k)) & 0xFF) as u8); } }
    if !write_file(str(tmp, "/d.bin"), bin) { abort("cannot write d.bin"); }
    var out: u8[>..] = [];
    if no_aliases { run(objdump, ["-D", "-b", "binary", "-m", "aarch64", "-M", "no-aliases", "d.bin"], out); }
    else { run(objdump, ["-D", "-b", "binary", "-m", "aarch64", "d.bin"], out); }
    texts.clear();
    for w in ws { texts.push(""); }
    for line in split(out, '\n') {
        let colon = position(line, ':');
        if colon < 1 { continue; }
        let a, ok = hexval(trim(line[..colon]));
        if !ok { continue; }
        let rest = trim(line[colon + 1..]);
        if rest.len < 9 { continue; }
        let k = (a / 4) as i64;
        if k < 0 || k >= ws.len { continue; }
        var tx: u8[..96] = [];
        for c in trim(rest[8..]) {
            if tx.len == 95 { break; }
            tx.push(c);
        }
        texts[k] = tx;
    }
}

// ---------------------------------------------------------------------------
// ELF objects, read back for the comparison with llvm-mc's.

struct ESec {
    name_at:  i64 = 0,
    name_len: i64 = 0,
    typ:      u32 = 0,
    flags:    u64 = 0,
    off:      i64 = 0,
    size:     i64 = 0,
    link:     u32 = 0,
    info:     u32 = 0,
    align:    i64 = 0,
}

root struct EObj {
    data: u8[>..]   = [],
    secs: ESec[>..] = [],
    text: u8[>..]   = [], // names: "sec", "sym", "reloc" lines, sorted for comparison
}

fn rd(d: const u8[:], at: i64, n: i64) -> u64 {
    var v: u64 = 0;
    for k in n { v = v | ((d[at + k] as u64) << (8 * k)); }
    return v;
}

fn cstr(d: const u8[:], at: i64) -> const u8[:] {
    var e = at;
    while e < d.len && d[e] != 0 { e += 1; }
    return d[at..e];
}

// elf_summary reads an object into lines, sorted: each non-empty section
// (name, type, flags, contents), each relocation (section, offset, type,
// target name, addend), each named symbol but the mapping symbols (name,
// binding, type, section, value, size).
fn elf_summary(d: const u8[:], out: u8[>..]&) -> bool {
    out.clear();
    if d.len < 64 || d[0] != 0x7F || d[1] != 'E' { return false; }
    let shoff = rd(d, 0x28, 8) as i64;
    let shnum = rd(d, 0x3C, 2) as i64;
    let shstr = rd(d, 0x3E, 2) as i64;
    var secs: ESec[>..] = [];
    for i in shnum {
        let h = shoff + i * 64;
        secs.push(ESec { name_at: rd(d, h, 4) as i64, typ: rd(d, h + 4, 4) as u32, flags: rd(d, h + 8, 8), off: rd(d, h + 24, 8) as i64,
                         size: rd(d, h + 32, 8) as i64, link: rd(d, h + 40, 4) as u32, info: rd(d, h + 44, 4) as u32, align: rd(d, h + 48, 8) as i64 });
    }
    let shstr_off = secs[shstr].off;
    var lines: u8[..256][>..] = [];
    var symtab = -1;
    for s, i in secs { if s.typ == 2 { symtab = i; } }
    // section and symbol names
    for s, i in secs {
        if i == 0 || s.typ == 2 || s.typ == 3 || s.typ == 4 { continue; }
        if s.size == 0 { continue; }
        var l: u8[..256] = [];
        format(l, "sec ", cstr(d, shstr_off + s.name_at), " type ", s.typ, " flags ", s.flags, " ");
        if s.typ != 8 {
            for k in s.size {
                if l.len > 180 { l.append("..."); break; }
                format_uint(l, d[s.off + k], 16, 2, '0');
            }
            var sum: u64 = 0;
            for k in s.size { sum = sum * 31 + d[s.off + k]; }
            format(l, " sum ", sum);
        } else {
            format(l, "size ", s.size);
        }
        lines.push(l);
    }
    if symtab >= 0 {
        let st = secs[symtab];
        let strs = secs[st.link as i64].off;
        let nsym = st.size / 24;
        for k in nsym {
            let e = st.off + k * 24;
            let name = cstr(d, strs + rd(d, e, 4) as i64);
            let info = d[e + 4];
            let shndx = rd(d, e + 6, 2) as i64;
            if name.len == 0 || name[0] == '$' || (info & 15) == 3 { continue; }
            var l: u8[..256] = [];
            format(l, "sym ", name, " bind ", info >> 4, " type ", info & 15, " vis ", d[e + 5], " in ");
            if shndx == 0 { l.append("UND"); }
            else if shndx == 0xFFF1 { l.append("ABS"); }
            else if shndx < secs.len { l.append(cstr(d, shstr_off + secs[shndx].name_at)); }
            format(l, " value ", rd(d, e + 8, 8), " size ", rd(d, e + 16, 8));
            lines.push(l);
        }
        for s in secs {
            if s.typ != 4 { continue; }
            let target = cstr(d, shstr_off + secs[s.info as i64].name_at);
            for k in s.size / 24 {
                let e = s.off + k * 24;
                let info = rd(d, e + 8, 8);
                let si = (info >> 32) as i64;
                let se = st.off + si * 24;
                var nm = cstr(d, strs + rd(d, se, 4) as i64);
                if (d[se + 4] & 15) == 3 { nm = cstr(d, shstr_off + secs[rd(d, se + 6, 2) as i64].name_at); }
                var l: u8[..256] = [];
                format(l, "reloc ", target, " +", rd(d, e, 8), " type ", info & 0xFFFFFFFF, " ", nm, " ", rd(d, e + 16, 8) as! i64);
                lines.push(l);
            }
        }
    }
    sort(lines) { a, b => compare(a, b) < 0 };
    for l in lines { format(out, l, "\n"); }
    return true;
}

fn main() {
    let a = args();
    var seed:        u64     = 1;
    var report_path: u8[>..] = [];
    var i = 1;
    while i < a.len {
        let s = a[i];
        if i + 1 < a.len {
            if s == "--llvm-mc" { llvm_mc.clear(); llvm_mc.append(a[i + 1]); i += 2; continue; }
            if s == "--gas" { gas.clear(); gas.append(a[i + 1]); i += 2; continue; }
            if s == "--objdump" { objdump.clear(); objdump.append(a[i + 1]); i += 2; continue; }
            if s == "--report" { report_path.clear(); report_path.append(a[i + 1]); i += 2; continue; }
            if s == "--seed" { let v, ok = parse_uint(a[i + 1], 10); seed = v; i += 2; continue; }
        }
        abort(str("unknown argument ", s));
    }
    if llvm_mc.len == 0 { env("LLVM_MC", llvm_mc); }
    if llvm_mc.len == 0 {
        if exists_program("/opt/homebrew/opt/llvm/bin/llvm-mc") { llvm_mc.append("/opt/homebrew/opt/llvm/bin/llvm-mc"); }
        else { llvm_mc.append("llvm-mc"); }
    }
    var prefix: u8[>..] = [];
    if gas.len == 0 { env("GAS", gas); }
    if gas.len == 0 {
        var un: u8[>..] = [];
        var c = process::Cmd { .. };
        process::args(c, ["uname", "-sm"]);
        var e: i64 = 0;
        process::output(c, un, e);
        if trim(un) == "Linux aarch64" { gas.append("as"); }
        else if exists_program("aarch64-linux-gnu-as") { gas.append("aarch64-linux-gnu-as"); prefix.append("aarch64-linux-gnu-"); }
        else { gas.append("aarch64-elf-as"); prefix.append("aarch64-elf-"); }
    }
    env("GAS_MARCH", gas_march);
    if gas_march.len == 0 { gas_march.append("-march=armv9.4-a+fp16+memtag+crypto+sha3+sm4"); }
    if objdump.len == 0 { env("OBJDUMP", objdump); }
    if objdump.len == 0 { format(objdump, prefix, "objdump"); }
    var t: u8[>..] = [];
    env("TMPDIR", t);
    if t.len == 0 { t.append("/tmp"); }
    format(tmp, trim_end(t), "/goose-asm-arm64-difftest-", sys::getpid());
    make_dir(tmp);
    var vers: u8[>..] = [];
    run(llvm_mc, ["--version"], vers);
    var gver: u8[>..] = [];
    run(gas, ["--version"], gver);
    let vline = split(trim(vers), '\n');
    print("llvm-mc: ", llvm_mc, " (", if vline.len > 0 { trim(vline[0]) } else { "" }, if vline.len > 1 { str(", ", trim(vline[1])) } else { str("") }, ")");
    print("GNU as:  ", gas, " (", trim(split(gver, '\n')[0]), ")");
    print("objdump: ", objdump);

    var sw = a64sweep::Sweep { .. };
    a64sweep::build(sw);
    // goose-asm's words
    var ours:    u32[>..]  = [];
    var ok_ours: bool[>..] = [];
    for k in sw.lines.len {
        let b, err = arm64::assemble(a64sweep::line_text(sw, k));
        ok_ours.push(err.len == 0 && b.len == 4);
        ours.push(if err.len == 0 && b.len == 4 { word_of(b) } else { 0 });
    }
    let swt = sweep_text(sw);
    var llvm = Ref { .. };
    run_llvm(swt, sw.lines.len, llvm);
    var gnu = Ref { .. };
    run_gas(swt, sw.lines.len, gnu);

    // per form and class, against each reference
    for ri in 2 {
        let rname = if ri == 0 { "llvm-mc" } else { "GNU as" };
        var tallies: Tally[7] = default<Tally[7]>();
        var lines_same = 0;
        var lines_taken = 0;
        for f, fi in sw.forms {
            let tl .= tallies[f.class];
            tl.forms += 1;
            var any_taken = false;
            var differ = false;
            var missing = false;
            var ours_only = false;
            for k in f.first..f.first + f.n {
                let took = if ri == 0 { llvm.took[k] } else { gnu.took[k] };
                let w = if ri == 0 { llvm.words[k] } else { gnu.words[k] };
                if took {
                    any_taken = true;
                    lines_taken += 1;
                    if !ok_ours[k] {
                        missing = true;
                        if f.want { format(report, rname, " takes, goose-asm refuses: ", a64sweep::line_text(sw, k), " (", hex8(w), ")\n"); }
                    } else if ours[k] != w {
                        differ = true;
                        format(report, rname, " differs: ", a64sweep::line_text(sw, k), ": goose-asm ", hex8(ours[k]), ", ", rname, " ", hex8(w), "\n");
                    } else {
                        lines_same += 1;
                    }
                } else if ok_ours[k] {
                    ours_only = true;
                    format(report, "goose-asm takes, ", rname, " refuses: ", a64sweep::line_text(sw, k), " (", hex8(ours[k]), ")\n");
                }
            }
            if !any_taken { tl.refused += 1; }
            else if differ { tl.differ += 1; }
            else if missing { tl.missing += 1; }
            else { tl.identical += 1; }
            if ours_only { tl.ours_only += 1; }
            if f.class == a64sweep::C_BAD && ours_only { fail(str("goose-asm takes an invalid line: ", a64sweep::form_name(sw, fi))); }
            if f.want && f.class != a64sweep::C_BAD && differ { fail(str(rname, " differs: ", a64sweep::form_name(sw, fi))); }
            if f.want && f.class != a64sweep::C_BAD && missing { fail(str(rname, " takes a line of a form goose-asm implements: ", a64sweep::form_name(sw, fi))); }
            if !f.want && !missing && any_taken { fail(str("a form listed as missing assembles: ", a64sweep::form_name(sw, fi))); }
        }
        print("against ", rname, ": ", lines_same, " of ", lines_taken, " lines it takes identical");
        for c in 7 {
            print("  ", a64sweep::CLASS_NAMES[c], ": ", tally_line(tallies[c]));
        }
    }

    // the disassembler against objdump, and the round trips
    var words_ours: u32[>..] = [];
    var lines_ours: i64[>..] = [];
    for k in sw.lines.len {
        if ok_ours[k] && sw.forms[sw.lines[k].form].class != a64sweep::C_BAD {
            words_ours.push(ours[k]);
            lines_ours.push(k);
        }
    }
    var od: u8[..96][>..] = [];
    objdump_words(words_ours, od);
    var dis_same = 0;
    var rt_words = 0;
    var rt_text = 0;
    var canon_lines = 0;
    for w, j in words_ours {
        let k = lines_ours[j];
        let text, err = arm64::disassemble(w);
        if err.len > 0 { fail(str("no disassembly of ", hex8(w), " (", a64sweep::line_text(sw, k), "): ", err)); continue; }
        let a1 = norm(text, j * 4, false);
        let b1 = norm(od[j], j * 4, true);
        if a1 == b1 { dis_same += 1; }
        else { format(report, "disassembly differs: ", hex8(w), ": goose-asm ", arm64::quoted(text), " objdump ", arm64::quoted(od[j]), "\n"); }
        let b2, err2 = arm64::assemble(text);
        if err2.len == 0 && b2.len == 4 && word_of(b2) == w { rt_words += 1; }
        else { fail(str("assemble(disassemble(", hex8(w), ")) is not the word: ", arm64::quoted(text), " ", err2)); }
        if sw.lines[k].canon {
            canon_lines += 1;
            if norm(text, 0, false) == norm(a64sweep::line_text(sw, k), 0, false) { rt_text += 1; }
            else { fail(str("disassemble(assemble(", arm64::quoted(a64sweep::line_text(sw, k)), ")) is ", arm64::quoted(text))); }
        }
    }
    print("disassembly: ", dis_same, " of ", words_ours.len, " words read as objdump -M no-aliases reads them (as objdump names them",
          " where that writes a hint's number, a sys or dsb #0 and #4)");

    // llvm-objdump's text too, where goose-asm writes what it writes: its
    // -M no-aliases still writes some aliases (ubfx, mov, lsl and kin), and
    // it writes hs and lo where GNU's objdump and goose-asm write cs and cc
    var lod: u8[>..] = [];
    if ends_with(llvm_mc, "llvm-mc") { format(lod, llvm_mc[..llvm_mc.len - 7], "llvm-objdump"); }
    if lod.len > 0 && exists_program(lod) {
        var lna: u8[..96][>..] = [];
        var lal: u8[..96][>..] = [];
        llvm_objdump_words(lod, words_ours, lna, true);
        llvm_objdump_words(lod, words_ours, lal, false);
        var l_same = 0;
        var l_alias = 0;
        var l_cond = 0;
        var l_ir = 0;
        for w, j in words_ours {
            let text, err = arm64::disassemble(w);
            let a1 = norm(text, j * 4, false);
            let b1 = norm(lnorm(lna[j]), j * 4, true);
            let c1 = norm(lnorm(lal[j]), j * 4, true);
            if a1 == b1 || a1 == c1 { l_same += 1; continue; }
            let lm = if position(b1, ' ') > 0 { b1[..position(b1, ' ')] } else { b1[..] };
            if lm == "ubfx" || lm == "sbfx" || lm == "bfxil" || lm == "bfi" || lm == "ubfiz" || lm == "sbfiz" || lm == "mov" || lm == "lsl" ||
               lm == "lsr" || lm == "asr" || lm == "ror" || starts_with(lm, "sxt") || starts_with(lm, "uxt") {
                l_alias += 1;
                continue;
            }
            if hs_lo(a1) == b1 { l_cond += 1; continue; }
            // prefetch operation 24 is ir in prfm's unsigned offset alone for
            // GNU as and objdump, everywhere for llvm-mc
            if (lm == "prfm" || lm == "prfum") && find(b1, " ir,") > 0 && find(a1, " #24,") > 0 { l_ir += 1; continue; }
            fail(str("llvm-objdump reads ", hex8(w), " otherwise: goose-asm ", arm64::quoted(text), ", llvm-objdump ", arm64::quoted(lna[j])));
        }
        print("llvm-objdump: ", l_same, " of ", words_ours.len, " words read as it reads them; ", l_alias, " where its -M no-aliases writes an alias, ",
              l_cond, " where it writes hs or lo for cs or cc, ", l_ir, " where it writes ir for prefetch operation 24 outside prfm's unsigned offset");
    }
    print("round trips: assemble(disassemble(w)) is w for ", rt_words, " of ", words_ours.len, " words; disassemble(assemble(t)) is t for ", rt_text, " of ", canon_lines, " canonical lines");
    if dis_same != words_ours.len { fail(str(words_ours.len - dis_same, " disassemblies differ from objdump's")); }

    // words near the sweep's: operand fields at random
    var near: u32[>..] = [];
    var x:    u64      = seed * 0x9E3779B97F4A7C15 + 1;
    for w in words_ours {
        for r in 8 {
            x = x ^ (x << 13);
            x = x ^ (x >> 7);
            x = x ^ (x << 17);
            // keep the top byte (the class) and change the operand bits
            near.push((w & 0xFF000000) | ((x as u32) & 0x00FFFFFF));
        }
    }
    var odn: u8[..96][>..] = [];
    objdump_words(near, odn);
    var decoded = 0;
    var agree = 0;
    var named = 0;
    var reenc = 0;
    var noncanon = 0;
    for w, j in near {
        let text, err = arm64::disassemble(w);
        if err.len > 0 { continue; }
        decoded += 1;
        let na = norm(text, j * 4, false);
        let nb = norm(odn[j], j * 4, true);
        if na == nb { agree += 1; }
        else if names_sysreg(na, nb) { named += 1; }
        else { format(report, "near word disassembly differs: ", hex8(w), ": goose-asm ", arm64::quoted(text), " objdump ", arm64::quoted(odn[j]), "\n"); }
        let b2, err2 = arm64::assemble(text);
        if err2.len == 0 && b2.len == 4 && word_of(b2) == w { reenc += 1; }
        else if err2.len == 0 && b2.len == 4 {
            noncanon += 1;
            format(report, "near word assembles to another word: ", hex8(w), " ", arm64::quoted(text), " is ", hex8(word_of(b2)), "\n");
        }
        else { fail(str("near word ", hex8(w), " decodes to ", arm64::quoted(text), ", which does not assemble: ", err2)); }
    }
    print("near words: ", near.len, " made, ", decoded, " decoded; ", agree, " read as objdump reads them, ", named,
          " more where objdump names a system register goose-asm writes by its encoding; ",
          reenc, " assemble back to the word, ", noncanon, " to another (a field the hardware ignores set)");
    if agree + named != decoded { fail(str(decoded - agree - named, " near-word disassemblies differ from objdump's")); }

    // the Advanced SIMD combinations: every line both assemblers take
    // goose-asm takes with their word, and it takes none neither takes
    var combos = a64combos::Combos { .. };
    a64combos::build(combos);
    let nc = combos.ends.len;
    var ctext: u8[>..] = [];
    for ci in nc { format(ctext, a64combos::line(combos, ci), "\n"); }
    var cl = Ref { .. };
    run_llvm(ctext, nc, cl);
    var cg = Ref { .. };
    run_gas(ctext, nc, cg);
    var c_taken = 0;
    var c_one = 0;
    for ci in nc {
        let t = a64combos::line(combos, ci);
        let b, err = arm64::assemble(t);
        let lt = cl.took[ci];
        let gt = cg.took[ci];
        if err.len == 0 && b.len == 4 {
            let w = word_of(b);
            c_taken += 1;
            if !lt && !gt { fail(str("combination: goose-asm takes ", arm64::quoted(t), ", which llvm-mc and GNU as refuse")); }
            if (lt && cl.words[ci] != w) || (gt && cg.words[ci] != w) { fail(str("combination ", arm64::quoted(t), ": goose-asm ", hex8(w), ", llvm-mc ", hex8(cl.words[ci]), ", GNU as ", hex8(cg.words[ci]))); }
            let d, derr = arm64::disassemble(w);
            let b2, e2 = arm64::assemble(d);
            if derr.len > 0 || e2.len > 0 || b2.len != 4 || word_of(b2) != w { fail(str("combination ", arm64::quoted(t), ": ", hex8(w), " reads as ", arm64::quoted(d), derr)); }
        } else if lt && gt {
            fail(str("combination: llvm-mc and GNU as take ", arm64::quoted(t), ", goose-asm refuses: ", err));
        } else if lt || gt {
            c_one += 1;
            format(report, "combination ", if lt { "llvm-mc" } else { "GNU as" }, " alone takes: ", t, " (", hex8(if lt { cl.words[ci] } else { cg.words[ci] }), ")\n");
        }
    }
    print("SIMD combinations: ", nc, " lines; goose-asm takes ", c_taken, ", each as llvm-mc and GNU as write it, and reads each back; ",
          c_one, " lines one of them takes and goose-asm does not (in the report)");

    // objects, the files their .include and .incbin read beside them
    var cases = a64objects::Cases { .. };
    a64objects::build(cases);
    make_dir(str(tmp, "/", a64objects::INCLUDE_DIRS));
    for fname, k in a64objects::FILE_NAMES {
        if !write_file(str(tmp, "/", fname), a64objects::FILE_TEXTS[k]) { abort(str("cannot write ", fname)); }
    }
    let eopts = arm64::Options { format: "elf", include_dirs: a64objects::INCLUDE_DIRS };
    var gnu_same = 0;
    var llvm_same = 0;
    for ci in cases.ends.len {
        let src = a64objects::case_text(cases, ci);
        let name = a64objects::case_name(cases, ci);
        var l = arm64::Listing { .. };
        let err = arm64::assemble_file(l, src, eopts, a64objects::read_case_file);
        if err.len > 0 { fail(str("object ", name, ": ", err)); continue; }
        if !write_file(str(tmp, "/o.s"), src) { abort("cannot write o.s"); }
        var out: u8[>..] = [];
        delete_file(str(tmp, "/g.o"));
        run(gas, ["-o", "g.o", gas_march, "-I", a64objects::INCLUDE_DIRS, "o.s"], out);
        var g: u8[>..] = [];
        if !read_file(str(tmp, "/g.o"), g) { fail(str("object ", name, ": GNU as refuses it")); continue; }
        if g == l.bytes { gnu_same += 1; }
        else { fail(str("object ", name, " differs from GNU as's")); format(report, "object ", name, " differs from GNU as's\n"); }
        delete_file(str(tmp, "/l.o"));
        run(llvm_mc, ["-triple=aarch64", "-mattr=+all", "-filetype=obj", "-I", a64objects::INCLUDE_DIRS, "-o", "l.o", "o.s"], out);
        var lo: u8[>..] = [];
        if !read_file(str(tmp, "/l.o"), lo) { format(report, "object ", name, ": llvm-mc refuses it\n"); continue; }
        var s1: u8[>..] = [];
        var s2: u8[>..] = [];
        elf_summary(l.bytes, s1);
        elf_summary(lo, s2);
        if s1 == s2 { llvm_same += 1; }
        else { format(report, "object ", name, " differs from llvm-mc's:\n--- goose-asm\n", s1, "--- llvm-mc\n", s2); }
    }
    print("objects: ", cases.ends.len, " cases; identical to GNU as's: ", gnu_same, "; the same sections, relocations and symbols as llvm-mc's: ", llvm_same);
    debug_cases();

    if report_path.len > 0 {
        if !write_file(report_path, report) { abort(str("cannot write ", report_path)); }
        print("report: ", report_path);
    }
    var rm: u8[>..] = [];
    run("rm", ["-rf", tmp], rm);
    if failed > 0 { print(failed, " failures"); exit(1); }
    print("all pass");
}

// debug_cases assembles the debug and unwind cases (test/arm64_debug.goose)
// as ELF objects, each against GNU as's byte for byte; for --cfi, GNU as is
// given the directives --cfi made, in their places. The compilation unit
// is o.s, in this test's directory.
fn debug_cases() {
    var dc = a64debug::Cases { .. };
    a64debug::build(dc);
    for fname, k in a64debug::FILE_NAMES {
        if !write_file(str(tmp, "/", fname), a64debug::FILE_TEXTS[k]) { abort(str("cannot write ", fname)); }
    }
    let dir = sys::realpath(tmp);
    var n = 0;
    var same = 0;
    var fdes = 0;
    var none = 0;
    for ci in dc.ends.len {
        let flags = dc.flags[ci];
        if (flags & a64debug::ELF) == 0 { continue; }
        n += 1;
        let src = a64debug::case_text(dc, ci);
        let name = a64debug::case_name(dc, ci);
        let g_on = (flags & a64debug::G) != 0;
        let cfi_on = (flags & a64debug::CFI) != 0;
        let opts = arm64::Options { format: "elf", debug: g_on, cfi: cfi_on, name: a64debug::NAME, comp_dir: dir };
        var l = arm64::Listing { .. };
        let err = arm64::assemble_file(l, src, opts, a64debug::read_case_file);
        if err.len > 0 { fail(str("debug case ", name, ": ", err)); continue; }
        if cfi_on {
            fdes += arm64::dbg_cfi.fdes.len;
            for w in split(l.cfi_why, '\n') { if w.len > 0 { none += 1; } }
        }
        let gsrc = if cfi_on { a64debug::with_directives(src, l, ";") } else { str(src) };
        if !write_file(str(tmp, "/", a64debug::NAME), gsrc) { abort("cannot write o.s"); }
        var out: u8[>..] = [];
        var argv: const u8[:][>..] = [];
        argv.push("-o");
        argv.push("g.o");
        if gas_march.len > 0 { argv.push(gas_march); }
        if g_on { argv.push("-g"); }
        argv.push(a64debug::NAME);
        if run(gas, argv, out, true) != 0 { fail(str("debug case ", name, ": GNU as: ", out)); continue; }
        var g: u8[>..] = [];
        if !read_file(str(tmp, "/g.o"), g) { abort("cannot read g.o"); }
        if g == l.bytes { same += 1; } else { fail(str("debug case ", name, ": not GNU as's bytes")); }
    }
    print("debug and unwind: ", n, " ELF cases; identical to GNU as's: ", same, "; --cfi made ", fdes, " FDEs and refused ", none,
          " functions (each with its reason)");
    format(report, "debug and unwind: ", n, " ELF cases; identical to GNU as's: ", same, "\n");
}
