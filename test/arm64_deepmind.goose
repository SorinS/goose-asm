// The AArch64 check against DeepMind's trusted decoder, the model Graken's
// proofs run on: every word goose-asm writes for the coverage sweep is
// decoded by the model (Arm64.decode, through tools/arm64-decode), and the
// instruction the model reads must be the one goose-asm's text says. The
// model has no aliases, as goose-asm's canonical text has none, so the two
// are compared as text (numbers in decimal, a system register by its
// encoding). Reported per form and class: the forms the model reads as
// goose-asm does, those it refuses (does not decode), and those it reads
// otherwise.
//
//     tools/arm64-decode/build.sh GRAKEN build/arm64_decode
//     goose run test/arm64_deepmind.goose -- --decoder build/arm64_decode [--report FILE]

import std;
import os;
import asm from "..";
import asm.arm64;
import sys from "SorinS/goose-sys@v1.0.0";
import sys.process;
import arm64_sweep;

var failed = 0;

fn hex8(w: u32) -> u8[>..] {
    var out: u8[>..] = [];
    format_uint(out, w, 16, 8, '0');
    return out;
}

// norm makes a text comparable: lower case, single spaces, numbers in
// decimal, a system register named by goose-asm by its encoding.
fn norm(text: const u8[:]) -> u8[>..] {
    var t: u8[>..] = [];
    for c in trim(text) {
        if (c == ' ' || c == '\t') && t.len > 0 && t[t.len - 1] == ' ' { continue; }
        t.push(if c >= 'A' && c <= 'Z' { c + 32 } else { c });
    }
    var n: u8[>..] = [];
    var i = 0;
    while i < t.len {
        if t[i] == '#' && i + 2 < t.len {
            var j = i + 1;
            var neg = false;
            if t[j] == '-' { neg = true; j += 1; }
            if j + 1 < t.len && t[j] == '0' && t[j + 1] == 'x' {
                var k = j + 2;
                while k < t.len && ascii::hex_value(t[k]) >= 0 { k += 1; }
                let v, ok = parse_uint(t[j + 2..k], 16);
                if ok {
                    n.push('#');
                    if neg { n.push('-'); }
                    format_uint(n, v);
                    i = k;
                    continue;
                }
            }
        }
        n.push(t[i]);
        i += 1;
    }
    if starts_with(n, "mrs ") || starts_with(n, "msr ") {
        // the system register by its encoding
        let parts = split(n[4..], ',');
        if parts.len == 2 {
            let k = if starts_with(n, "mrs ") { 1 } else { 0 };
            let name = trim(parts[k]);
            let bits, ok = arm64::parse_sysreg(name);
            if ok && !(name.len > 1 && name[0] == 's' && name[1] >= '0' && name[1] <= '3') {
                var g: u8[>..] = [];
                format(g, "s", ((bits >> 19) & 1) + 2, "_", (bits >> 16) & 7, "_c", (bits >> 12) & 15, "_c", (bits >> 8) & 15, "_", (bits >> 5) & 7);
                var o: u8[>..] = [];
                if k == 1 { format(o, "mrs ", trim(parts[0]), ", ", g); }
                else { format(o, "msr ", g, ", ", trim(parts[1])); }
                return o;
            }
        }
    }
    return n;
}

fn main() {
    let a = args();
    var decoder:     u8[>..] = [];
    var report_path: u8[>..] = [];
    var i = 1;
    while i + 1 < a.len {
        if a[i] == "--decoder" { decoder.append(a[i + 1]); i += 2; continue; }
        if a[i] == "--report" { report_path.append(a[i + 1]); i += 2; continue; }
        abort(str("unknown argument ", a[i]));
    }
    if decoder.len == 0 { env("ARM64_DECODE", decoder); }
    if decoder.len == 0 { abort("needs --decoder (tools/arm64-decode/build.sh builds it)"); }
    var tmp: u8[>..] = [];
    var t:   u8[>..] = [];
    env("TMPDIR", t);
    if t.len == 0 { t.append("/tmp"); }
    format(tmp, trim_end(t), "/goose-asm-arm64-deepmind-", sys::getpid());
    make_dir(tmp);

    var sw = a64sweep::Sweep { .. };
    a64sweep::build(sw);
    var words: u32[>..]      = [];
    var texts: u8[..96][>..] = [];
    var lines: i64[>..]      = [];
    var list:  u8[>..]       = [];
    for k in sw.lines.len {
        if sw.forms[sw.lines[k].form].class == a64sweep::C_BAD { continue; }
        let b, err = arm64::assemble(a64sweep::line_text(sw, k));
        if err.len > 0 || b.len != 4 { continue; }
        let w: u32 = b[0] | (b[1] as u32) << 8 | (b[2] as u32) << 16 | (b[3] as u32) << 24;
        let d, derr = arm64::disassemble(w);
        var tx: u8[..96] = [];
        tx.append(d);
        words.push(w);
        texts.push(tx);
        lines.push(k);
        format(list, hex8(w), "\n");
    }
    let path = str(tmp, "/words.txt");
    if !write_file(path, list) { abort("cannot write the words"); }
    var c = process::Cmd { .. };
    process::arg(c, decoder);
    process::arg(c, path);
    var out: u8[>..] = [];
    var e:   i64     = 0;
    let code = process::output(c, out, e);
    if e != 0 || code != 0 { abort(str("cannot run ", decoder)); }
    let model = split(out, '\n');

    // per form: the words the model reads as goose-asm does, refuses, reads otherwise
    var f_agree:   i64[>..] = [];
    var f_refused: i64[>..] = [];
    var f_differ:  i64[>..] = [];
    for f in sw.forms.len { f_agree.push(0); f_refused.push(0); f_differ.push(0); }
    var report: u8[>..] = [];
    var agree = 0;
    for w, j in words {
        let f = sw.lines[lines[j]].form;
        let m = if j < model.len { model[j] } else { "" };
        let tab = position(m, '\t');
        let mt = if tab >= 0 { m[tab + 1..] } else { "" };
        if mt == "none" {
            f_refused[f] += 1;
            format(report, "the model refuses ", hex8(w), " (", a64sweep::line_text(sw, lines[j]), ": ", texts[j], ")\n");
        } else if norm(mt) == norm(texts[j]) {
            f_agree[f] += 1;
            agree += 1;
        } else {
            f_differ[f] += 1;
            format(report, "the model reads ", hex8(w), " as ", arm64::quoted(mt), ", goose-asm as ", arm64::quoted(texts[j]), "\n");
        }
    }
    print("DeepMind's decoder: ", agree, " of ", words.len, " words read as goose-asm's text says");
    for cl in 6 {
        var forms = 0;
        var ok = 0;
        var refused = 0;
        var differ = 0;
        var refused_names: u8[>..] = [];
        var differ_names:  u8[>..] = [];
        for f, fi in sw.forms {
            if f.class != cl || !f.want { continue; }
            if f_agree[fi] + f_refused[fi] + f_differ[fi] == 0 { continue; }
            forms += 1;
            if f_differ[fi] > 0 {
                differ += 1;
                format(differ_names, if differ_names.len > 0 { "; " } else { "" }, a64sweep::form_name(sw, fi));
            } else if f_refused[fi] > 0 {
                refused += 1;
                format(refused_names, if refused_names.len > 0 { "; " } else { "" }, a64sweep::form_name(sw, fi),
                       if f_agree[fi] > 0 { str(" (", f_refused[fi], " of ", f_agree[fi] + f_refused[fi], " lines)") } else { str("") });
            } else {
                ok += 1;
            }
        }
        print("  ", a64sweep::CLASS_NAMES[cl], ": ", forms, " forms, ", ok, " read alike, ", refused, " the model refuses, ", differ, " it reads otherwise");
        if refused_names.len > 0 { print("    refused: ", refused_names); }
        if differ_names.len > 0 { print("    read otherwise: ", differ_names); failed += 1; }
    }
    if report_path.len > 0 {
        if !write_file(report_path, report) { abort(str("cannot write ", report_path)); }
        print("report: ", report_path);
    }
    var rm = process::Cmd { .. };
    process::args(rm, ["rm", "-rf", tmp]);
    var e2: i64 = 0;
    process::run(rm, e2);
    if failed > 0 { print("the model reads some words otherwise"); exit(1); }
}
