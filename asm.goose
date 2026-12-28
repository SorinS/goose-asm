// Package asm is a NASM/Intel-syntax x86/x86-64 assembler.
//
// The instruction set is data-driven: every encoding form is read from
// NASM's canonical instruction table (insns.dat, vendored here under
// BSD-2-Clause — see insns.dat's SPDX header). The table is complete, so
// coverage grows by implementing the finite set of encoding code-string
// tokens, not by hand-adding instructions.
//
// Assembly is a hand-rolled encoder that interprets the table's
// code-strings, validated for byte-exactness against nasm (see the
// differential tests, make difftest).
//
// Errors are text: a function that can fail returns its error message
// last, empty for none.

namespace asm;

// The package's version.
let VERSION = "0.1.0";

import std;
import text;
import macros;
import generators;
import operands;
import encode;
import expr;
import preproc;
import program;

// insns_dat is the vendored insns.dat, whole, embedded when the program is
// compiled.
let insns_dat: const u8[:] = embed_file("insns.dat");

// build_table parses insns.dat, dispatching the generator macros ($arith,
// $shift) and size-expanding the rest. Generator/modifier macros not yet
// reimplemented ($br jumps, $eshift/$xshift APX, $k mask, $hint) are skipped
// here rather than mis-expanded — tracked by skipped_macros for visibility.
var skipped_macros: const u8[:][>..];

// table is the complete, macro-expanded instruction table, parsed once.
let table: Form[>..] = build_table(insns_dat);

fn build_table(data: const u8[:]) -> Form[>..] {
    var forms: Form[>..] = [];
    for raw in split(data, '\n') {
        let line = trim_right_set(raw, " \t\r");
        if line.len == 0 || line[0] == ';' { continue; }
        if has_prefix(line, "$arith") {
            gen_eightfold(forms, arith_members, arith_templates);
        } else if has_prefix(line, "$shift") {
            gen_eightfold(forms, shift_members, shift_templates);
        } else if has_prefix(line, "$eshift") || has_prefix(line, "$xshift") ||
                  has_prefix(line, "$br") || has_prefix(line, "$k ") ||
                  has_prefix(line, "$hint") {
            skipped_macros.push(line);
        } else {
            let f, ok = parse_line(line);
            if ok {
                var sized: Form[>..] = [];
                if f.macro.len == 0 { sized.push(f); } else { expand_form(sized, f); }
                for &g in sized {
                    // A cc template expands into one form per condition;
                    // anything else is kept as parsed.
                    if !expand_cc(forms, g) { forms.push(g); }
                }
            }
        }
    }
    // The relative-branch forms ($br: JMP/Jcc/CALL) are generated here rather
    // than from the skipped $br template lines.
    gen_br(forms);
    return forms;
}

// table returns the complete set of x86/x86-64 encoding forms from NASM's
// instruction table, with all size-macro families expanded. The slice is
// shared; callers must not mutate it.
fn table() -> const Form[:] { return table; }

// A Form is one encoding form from the instruction table: a mnemonic, its
// operand-type signature, the operand-encoding order, the byte-code string,
// and the instruction flags. Size-macro template lines (e.g. "$bwdq MOV …")
// are kept verbatim with macro set; expand_macros turns each into the
// concrete per-size forms.
//
// The fields are inline strings so that the table is an array that can be
// indexed. insns.dat's longest are a mnemonic of 17, 4 operands of 16, an
// encoding order of 4, a code string of 39, 9 flags of 19 and a macro name
// of 7 (test/table.goose checks them); a field that outgrew its capacity
// would abort the table's construction rather than be cut short.
struct Form {
    mnemonic:  u8[..20]       = "",    // e.g. "MOV"
    operands:  u8[..20][..5]  = [],    // operand-type tokens, e.g. ["reg64", "rm64"]; empty = void
    enc_order: u8[..6]        = "",    // operand-encoding order ("mr", "rm", "mi", …); "" if none
    code:      u8[..48]       = "",    // space-normalized byte-code tokens, e.g. "o64 89 /r"
    flags:     u8[..20][..10] = [],    // e.g. ["X64", "SM"]
    macro:     u8[..10]       = "",    // size-macro prefix if a template line (e.g. "$bwdq"); else ""
}

// parse_table parses NASM insns.dat text into raw forms. Size-macro template
// lines are returned unexpanded (macro != ""); call expand_macros to flatten.
fn parse_table(data: const u8[:]) -> Form[>..] {
    var forms: Form[>..] = [];
    for raw in split(data, '\n') {
        let line = trim_right_set(raw, " \t\r");
        if line.len == 0 || line[0] == ';' { continue; }
        let f, ok = parse_line(line);
        if ok { forms.push(f); }
    }
    return forms;
}

// parse_line parses a single functional line. The four fields are mnemonic,
// operands, code-string, and flags; the code-string is bracket-delimited and
// may contain spaces, so we split around the brackets rather than on
// whitespace. A leading "$macro" token marks a size-macro template.
fn parse_line(line: const u8[:]) -> Form, bool {
    var f = Form { .. };

    var hf: const u8[:][>..] = [];
    var code = line[0..0];
    var tail = line[0..0];
    let open = index_byte(line, '[');
    if open >= 0 {
        let rel = index_byte(line[open..], ']');
        if rel < 0 { return f, false; }
        let close_idx = open + rel;
        hf.append(fields(line[..open]));
        code = line[open + 1..close_idx];
        tail = line[close_idx + 1..];
    } else {
        // No code-string: pseudo-ops ("DB … ignore …"). Treat the field
        // after the mnemonic as operands; the rest is flags.
        let fs = fields(line);
        if fs.len < 2 { return f, false; }
        hf.push(fs[0]);
        hf.push(fs[1]);
        if fs.len >= 4 { tail = fs[fs.len - 1]; }
        code = line[0..0]; // pseudo / "ignore"
    }

    var idx = 0;
    if hf.len > 0 && has_prefix(hf[0], "$") {
        f.macro.append(hf[0]);
        idx = 1;
    }
    if hf.len <= idx { return f, false; }
    f.mnemonic.append(hf[idx]);
    if hf.len > idx + 1 && hf[idx + 1] != "void" {
        for p in split_list(hf[idx + 1], ',') { f.operands.push(p); }
    }

    // The code-string may carry an "enc:" prefix (mr/rm/mi/…) giving the
    // operand-encoding order; the remainder is the byte-code token stream.
    code = trim_space(code);
    let c = index_byte(code, ':');
    if c >= 0 {
        f.enc_order.append(trim_space(code[..c]));
        code = code[c + 1..];
    }
    for t, i in fields(code) {
        if i > 0 { f.code.push(' '); }
        f.code.append(t);
    }
    for p in split_list(trim_space(tail), ',') { f.flags.push(p); }

    return f, true;
}

// split_list splits s on sep, trimming whitespace and dropping empties.
fn split_list(s: const u8[:], sep: u8) -> const u8[:][>..] {
    var out: const u8[:][>..] = [];
    if s.len == 0 { return out; }
    for p in split(s, sep) {
        let t = trim_space(p);
        if t.len > 0 { out.push(t); }
    }
    return out;
}
