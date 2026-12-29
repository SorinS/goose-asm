// The regression baseline: every case of test/fixtures/expected.txt is run
// and its result compared with the recorded one, byte for byte and error for
// error: single lines in both modes, the coverage sweep's lines,
// pseudo-random lines, whole programs and their listings, %include, the
// preprocessor, detect_bits and the editor's per-line entry points.
//
//     goose run test/regression.goose [-- [--update] [FILE]]
//
// --update writes FILE (default test/fixtures/expected.txt) afresh from
// goose-asm's own results: the cases of test/fixtures/cases.txt, the coverage
// sweep's lines (sweep.goose) and the lines of test/fixtures/random.txt, in
// that order. It is for a change that means to alter results; read the diff.
//
// The file holds a record per case: a line of input, lines of results, and
// a line ".". Inputs and texts escape \\, \n, \t, \r and other control bytes.
//
//     L64 src, L32 src          a line, assemble_mode in that mode
//     S src                     a coverage-sweep line (as L64)
//     SP src                    a coverage-sweep program (assemble_program)
//     P origin src              a program, assemble_listing_at
//     I origin src              a program, assemble_listing_for with the F files
//     O format src              a program as an object file (assemble_file, input t.asm;
//                               format+dwarf: with DWARF, the input in /goose-asm/)
//     L format src              its listing in nasm's format (listing_text)
//     F name text               a file for %include (no results)
//     R src, R0 src             preprocess_with with the F files, preprocess
//     D src                     detect_bits
//     Y mode buffer\0line       collect_symbols(buffer), then assemble_line_with
//     Z mode buffer\0line       collect_labels(buffer), then assemble_line_mode
//
//     = hex                     the bytes
//     h len fnv                 more than 1 KiB of them: the count and FNV-1a 64
//     E message                 the error
//     s line addr len           a listing's spans, in order
//     n entry symbol            its entry point
//     x name addr               its externs, by name
//     t text                    preprocessed text
//     o file line included_at   one per line of it
//     b bits                    detect_bits

import std;
import os;
import asm from "..";
import sweep;

// unesc undoes esc: \\, \n, \t, \r and \xNN.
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

// esc writes s on one line: \\, \n, \t, \r and the other bytes below 0x20
// or at 0x7f escaped, the rest as it is.
fn esc(out: u8[>..]&, s: const u8[:]) {
    for c in s {
        if c == '\\' { out.append("\\\\"); }
        else if c == '\n' { out.append("\\n"); }
        else if c == '\t' { out.append("\\t"); }
        else if c == '\r' { out.append("\\r"); }
        else if c < 0x20 || c == 0x7f { out.append("\\x"); format_int(out, c, 16, 2, '0'); }
        else { out.push(c); }
    }
}

fn escaped(s: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    esc(out, s);
    return out;
}

// write_bytes writes bytes in hex, or past 1 KiB their count and FNV-1a 64,
// which keeps the 1 MiB reservation's case to one short line.
fn write_bytes(out: u8[>..]&, b: const u8[:]) {
    if b.len <= 1024 {
        out.append("= ");
        for c in b { format_int(out, c, 16, 2, '0'); }
        out.push('\n');
        return;
    }
    var h: u64 = 14695981039346656037;
    for c in b { h = (h ^ c) * 1099511628211; }
    format(out, "h ", b.len, " ");
    format_uint(out, h, 16, 16, '0');
    out.push('\n');
}

fn write_error(out: u8[>..]&, err: const u8[:]) {
    out.append("E ");
    esc(out, err);
    out.push('\n');
}

fn write_result(out: u8[>..]&, b: const u8[:], err: const u8[:]) {
    if err.len > 0 { write_error(out, err); return; }
    write_bytes(out, b);
}

fn write_listing(out: u8[>..]&, l: const asm::Listing&, err: const u8[:]) {
    if err.len > 0 { write_error(out, err); return; }
    write_bytes(out, l.bytes);
    for s in l.spans { format(out, "s ", s.line, " ", s.addr, " ", s.len, "\n"); }
    format(out, "n ", l.entry, " ");
    esc(out, l.entry_symbol);
    out.push('\n');
    var names: const u8[:][>..] = [];
    l.externs.each() { n, a => names.push(n); };
    sort(names) { a, b => compare(a, b) < 0 };
    for n in names {
        out.append("x ");
        esc(out, n);
        let a = l.externs.get(n);
        if a { format(out, " ", a, "\n"); }
    }
}

fn write_preprocessed(out: u8[>..]&, r: const asm::PreprocessResult&, err: const u8[:]) {
    if err.len > 0 { write_error(out, err); return; }
    out.append("t ");
    esc(out, r.text);
    out.push('\n');
    for o in r.lines {
        out.append("o ");
        esc(out, asm::source_file(r, o.file));
        format(out, " ", o.line, " ", o.included_at, "\n");
    }
}

// read_number reads a decimal number or a 0x-prefixed hexadecimal one.
fn read_number(s: const u8[:]) -> i64, bool {
    if asm::has_prefix(s, "0x") {
        let v, ok = asm::parse_uint(s[2..], 16, 64);
        return v as! i64, ok;
    }
    return parse_int(s);
}

fn main() {
    var update = false;
    var path: u8[>..] = [];
    for k in 1..arg_count() {
        var a: u8[>..] = [];
        arg(k, a);
        if a == "--update" {
            update = true;
        } else {
            path.clear();
            path.append(a);
        }
    }
    if path.len == 0 { path.append("test/fixtures/expected.txt"); }

    // The F files, for the resolver: names and texts back to back.
    var ftext: u8[>..]  = [];
    var fidx:  i64[>..] = []; // per file: name start, name end, text end

    fn add_file(name: const u8[:], text: const u8[:]) {
        fidx.push(ftext.len);
        ftext.append(name);
        fidx.push(ftext.len);
        ftext.append(text);
        fidx.push(ftext.len);
    }

    fn resolve(name: const u8[:], text: u8[>..]&) -> u8[>..] {
        var k = 0;
        while k < fidx.len {
            if ftext[fidx[k]..fidx[k + 1]] == name {
                text.append(ftext[fidx[k + 1]..fidx[k + 2]]);
                return "";
            }
            k += 3;
        }
        return "no such file";
    }

    // run writes the results of the case kind + rest (rest as written in the
    // file) to got.
    fn run(kind: const u8[:], rest: const u8[:], got: u8[>..]&) {
        if kind == "L64" || kind == "L32" || kind == "S" {
            let src = unesc(rest);
            let mode = if kind == "L32" { asm::BITS32 } else { asm::BITS64 };
            let b, err = asm::assemble_mode(src, mode);
            write_result(got, b, err);
        } else if kind == "SP" {
            let b, err = asm::assemble_program(unesc(rest));
            write_result(got, b, err);
        } else if kind == "O" || kind == "LST" {
            let fsp = find(rest, " ");
            // FORMAT+dwarf: with DWARF (-g -F dwarf), the input in /goose-asm/.
            let plus = find(rest[..fsp], "+");
            let fmt = if plus >= 0 { rest[..plus] } else { rest[..fsp] };
            let dbg: const u8[:] = if plus >= 0 { rest[plus + 1..fsp] } else { "" };
            let src = unesc(rest[fsp + 1..]);
            var l = asm::Listing { .. };
            let opts = asm::Options { file_name: "t.asm", format: fmt, listing: true, reproducible: true, debug: dbg,
                                      debug_dir: "/goose-asm/", .. };
            let err = asm::assemble_file(l, src, opts, resolve);
            if kind == "O" {
                write_result(got, l.bytes, err);
            } else if err.len > 0 {
                write_error(got, err);
            } else {
                var text: u8[>..] = [];
                asm::listing_text(text, l);
                got.append("t ");
                esc(got, text);
                got.push('\n');
            }
        } else if kind == "P" || kind == "I" {
            let osp = find(rest, " ");
            let origin, ok = parse_int(rest[..osp]);
            assert(ok);
            let src = unesc(rest[osp + 1..]);
            var l = asm::Listing { .. };
            var err: u8[>..] = [];
            if kind == "P" {
                err.append(asm::assemble_listing_at(l, src, origin));
            } else {
                err.append(asm::assemble_listing_for(l, src, origin, resolve));
            }
            write_listing(got, l, err);
        } else if kind == "R" || kind == "R0" {
            let src = unesc(rest);
            var r = asm::PreprocessResult { .. };
            if kind == "R" {
                let err = asm::preprocess_with(r, src, resolve);
                write_preprocessed(got, r, err);
            } else {
                let text, err = asm::preprocess(src);
                if err.len > 0 {
                    write_error(got, err);
                } else {
                    got.append("t ");
                    esc(got, text);
                    got.push('\n');
                }
            }
        } else if kind == "D" {
            format(got, "b ", asm::detect_bits(unesc(rest)), "\n");
        } else if kind == "Y" || kind == "Z" {
            let msp = find(rest, " ");
            let mode, ok = parse_int(rest[..msp]);
            assert(ok);
            let both = unesc(rest[msp + 1..]);
            let nul = find(both, [0 as u8]);
            let buf = both[..nul];
            let ln = both[nul + 1..];
            var syms = asm::Symbols { .. };
            if kind == "Y" {
                asm::collect_symbols(syms, buf);
                let b, err = asm::assemble_line_with(ln, syms, mode);
                write_result(got, b, err);
            } else {
                asm::collect_labels(syms, buf);
                let b, err = asm::assemble_line_mode(ln, syms.labels, mode);
                write_result(got, b, err);
            }
        } else {
            print("unknown record ", kind);
            exit(2);
        }
    }

    if update {
        var out: u8[>..] = [];
        out.append("# goose-asm's regression baseline: the results of test/fixtures/cases.txt, the\n");
        out.append("# coverage sweep's lines and test/fixtures/random.txt (test/regression.goose).\n");
        out.append("# Written by make baseline; do not edit by hand.\n");
        fn record(kind: const u8[:], rest: const u8[:]) {
            format(out, kind, " ", rest, "\n");
            run(kind, rest, out);
            out.append(".\n");
        }
        // The hand-written cases.
        var cases: u8[>..] = [];
        if !read_file("test/fixtures/cases.txt", cases) {
            print("cannot read test/fixtures/cases.txt (run from the repository's top)");
            exit(2);
        }
        let lines = split(cases, '\n');
        var i = 0;
        // read_block appends the lines up to "@end" (joined by newlines) to b.
        fn read_block(b: u8[>..]&) {
            var first = true;
            while i < lines.len {
                let bl = lines[i];
                i++;
                if asm::trim_right_set(bl, "\r") == "@end" { return; }
                if !first { b.push('\n'); }
                b.append(bl);
                first = false;
            }
            print("cases.txt: a block has no @end");
            exit(2);
        }
        while i < lines.len {
            let l = asm::trim_right_set(lines[i], "\r");
            i++;
            if l.len == 0 || l[0] == '#' { continue; }
            if l[0] != '@' {
                print("cases.txt line ", i, ": a case starts with @: ", l);
                exit(2);
            }
            let sp = find(l, " ");
            let kw = if sp < 0 { l[1..] } else { l[1..sp] };
            let arg = if sp < 0 { l[l.len..] } else { l[sp + 1..] };
            var b: u8[>..] = [];
            if kw == "l64" {
                record("L64", escaped(arg));
                record("P", str("0 ", escaped(arg)));
            } else if kw == "l32" {
                record("L32", escaped(arg));
                record("P", str("0 ", escaped(str("BITS 32\n", arg))));
            } else if kw == "obj" {
                // @obj FORMAT: the block as an object file, and its listing.
                read_block(b);
                record("O", str(arg, " ", escaped(b)));
                record("LST", str(arg, " ", escaped(b)));
            } else if kw == "prog" || kw == "inc" {
                let origin, ok = read_number(arg);
                if !ok { print("cases.txt line ", i, ": not an origin: ", arg); exit(2); }
                read_block(b);
                record(if kw == "prog" { "P" } else { "I" }, str(origin, " ", escaped(b)));
            } else if kw == "file" {
                read_block(b);
                format(out, "F ", escaped(arg), " ", escaped(b), "\n.\n");
                add_file(arg, b);
            } else if kw == "pre" || kw == "pre0" {
                read_block(b);
                record(if kw == "pre" { "R" } else { "R0" }, escaped(b));
            } else if kw == "detect" {
                read_block(b);
                record("D", escaped(b));
            } else if kw == "syms" || kw == "labels" {
                let msp = find(arg, " ");
                let ms = if msp < 0 { arg } else { arg[..msp] };
                let ln = if msp < 0 { arg[arg.len..] } else { arg[msp + 1..] };
                let mode = if ms == "32" { 32 } else { 64 };
                read_block(b);
                b.push(0);
                b.append(ln);
                record(if kw == "syms" { "Y" } else { "Z" }, str(mode, " ", escaped(b)));
            } else {
                print("cases.txt line ", i, ": unknown case @", kw);
                exit(2);
            }
        }
        // The coverage sweep's lines, and its programs (RIP-relative lines).
        for src in split(sweep_sources(), '\n') {
            if src.len == 0 { continue; }
            if asm::has_prefix(src, "P ") { record("SP", escaped(src[2..])); } else { record("S", escaped(src)); }
        }
        // The pseudo-random lines, each alone and as a program.
        var rnd: u8[>..] = [];
        if !read_file("test/fixtures/random.txt", rnd) {
            print("cannot read test/fixtures/random.txt");
            exit(2);
        }
        for rl in split(rnd, '\n') {
            if rl.len < 3 || rl[0] == '#' { continue; }
            let text = rl[3..];
            if rl[..3] == "32 " {
                record("L32", text);
                record("P", str("0 ", escaped(str("BITS 32\n", unesc(text)))));
            } else {
                record("L64", text);
                record("P", str("0 ", text));
            }
        }
        if !write_file(path, out) {
            print("cannot write ", path);
            exit(1);
        }
        print("regression: wrote ", path);
        return;
    }

    var data: u8[>..] = [];
    if !read_file(path, data) {
        print("cannot read ", path, " (run from the repository's top, or pass the path)");
        exit(2);
    }
    var lines = split(data, '\n');
    var total = 0;
    var failed = 0;
    var shown = 0;
    var sweep_list: u8[>..] = []; // the S records' lines
    var i = 0;
    while i < lines.len {
        let head = lines[i];
        i++;
        if head.len == 0 || head[0] == '#' { continue; }
        // The recorded results: the lines up to ".".
        var want: u8[>..] = [];
        while i < lines.len && lines[i] != "." {
            want.append(lines[i]);
            want.push('\n');
            i++;
        }
        i++; // the "."
        let sp = find(head, " ");
        let kind = if sp < 0 { head } else { head[..sp] };
        let rest = if sp < 0 { head[head.len..] } else { head[sp + 1..] };
        if kind == "F" {
            let nsp = find(rest, " ");
            add_file(unesc(rest[..nsp]), unesc(rest[nsp + 1..]));
            continue;
        }
        if kind == "S" || kind == "SP" {
            if kind == "SP" { sweep_list.append("P "); }
            sweep_list.append(unesc(rest));
            sweep_list.push('\n');
        }
        total++;
        var got: u8[>..] = [];
        run(kind, rest, got);
        if got != want {
            failed++;
            if shown < 25 {
                shown++;
                print("FAIL ", head);
                print("  recorded: ", trim_end(want));
                print("  now:      ", trim_end(got));
            }
        }
    }
    print("regression: ", total - failed, " of ", total, " cases give the recorded results");
    // The sweep's lines made from this table are the recorded ones.
    let mine = sweep_sources();
    if mine == sweep_list {
        print("regression: the coverage sweep's ", split(mine, '\n').len - 1, " lines are the recorded ones");
    } else {
        print("FAIL the coverage sweep's lines differ from the recorded ones");
        failed++;
    }
    if failed > 0 { exit(1); }
}
