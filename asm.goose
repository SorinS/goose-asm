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
import vector;
import expr;
import preproc;
import program;

// insns_dat is the vendored insns.dat, whole, embedded when the program is
// compiled.
let insns_dat: const u8[:] = embed_file("insns.dat");

// build_table parses insns.dat, dispatching the generator macros ($arith,
// $shift, $xshift, $k) and size-expanding the rest. Generator macros not
// reimplemented ($br jumps, $eshift and $xshift evex=1 for APX, $hint) are
// skipped here rather than mis-expanded, tracked by skipped_macros for
// visibility.
var skipped_macros: const u8[:][>..];

// table is the complete, macro-expanded instruction table, parsed once.
let table: Form[>..] = build_table(insns_dat);

// table_links indexes the table by mnemonic. Its first HEAD_SLOTS entries
// are an open-addressed hash of the mnemonics, each slot the table index of
// a mnemonic's first form (or -1); entry HEAD_SLOTS + k is the next form
// after form k with its mnemonic (or -1). first_form and next_form walk a
// mnemonic's forms in table order. It is built by the first lookup, so a
// program that assembles nothing does not build it.
let HEAD_SLOTS = 8192;
var table_links: i64[>..];

// form_bits caches what matching asks of each form, filled in when its
// mnemonic is first looked up: FB_KNOWN once filled, then whether it is a
// SIMD form, an NF! form (never taken), 32-bit only (NOLONG) or 64-bit only
// (LONG), and VEX/XOP or EVEX encoded.
var form_bits: u8[>..];
let FB_KNOWN = 1;
let FB_SIMD = 2;
let FB_NF = 4;
let FB_NOLONG = 8;
let FB_LONG = 16;
let FB_VEX = 32;
let FB_EVEX = 64;

fn build_table(data: const u8[:]) -> Form[>..] {
    var forms: Form[>..] = [];
    var pos = 0;
    while pos < data.len {
        let nl = index_byte(data[pos..], '\n');
        let end = if nl < 0 { data.len } else { pos + nl };
        let raw = data[pos..end];
        pos = end + 1;
        let line = trim_right_set(raw, " \t\r");
        if line.len == 0 || line[0] == ';' { continue; }
        if has_prefix(line, "$arith") {
            gen_eightfold(forms, arith_members, arith_templates);
        } else if has_prefix(line, "$shift") {
            gen_eightfold(forms, shift_members, shift_templates);
        } else if has_prefix(line, "$xshift") && str_contains(line, "evex=0") {
            gen_xshift(forms);
        } else if has_prefix(line, "$k ") {
            gen_k(forms, trim_space(line[3..]));
        } else if has_prefix(line, "$eshift") || has_prefix(line, "$xshift") ||
                  has_prefix(line, "$br") || has_prefix(line, "$hint") {
            skipped_macros.push(line);
        } else {
            add_line(forms, line);
        }
    }
    // The relative-branch forms ($br: JMP/Jcc/CALL) are generated here rather
    // than from the skipped $br template lines.
    gen_br(forms);
    return forms;
}

// add_line parses one table line and appends its forms: one per size of a
// size macro, the relaxed forms of a VEX, EVEX or XOP form (relax_form), and
// one per condition of a cc template.
fn add_line(forms: Form[>..]&, line: const u8[:]) {
    // Most lines are one form, as parsed: parsed into its place.
    forms.push(Form { .. });
    let last = forms.len - 1;
    if !parse_line_into(forms[last], line) {
        forms.pop();
        return;
    }
    let pf = &forms[last];
    if pf.macro.len == 0 && !str_contains(pf.mnemonic, "cc") {
        // A VEX, EVEX or XOP form's relaxed forms follow it in the table.
        if is_vex_code(pf.code) { relax_last(forms); }
        return;
    }
    let f = forms.pop();
    var sized: Form[>..] = [];
    if f.macro.len == 0 { sized.push(f); } else { expand_form(sized, f); }
    for &g in sized {
        var relaxed: Form[>..] = [];
        relax_form(relaxed, g);
        for &h in relaxed {
            // A cc template expands into one form per condition;
            // anything else is kept as parsed.
            if !expand_cc(forms, h) { forms.push(h); }
        }
    }
}

// mnem_hash is a mnemonic's slot to start probing at.
fn mnem_hash(m: const u8[:]) -> i64 {
    var h: u64 = 14695981039346656037;
    for c in m { h = (h ^ c) * 1099511628211; }
    return ((h >> 20) as! i64) & (HEAD_SLOTS - 1);
}

// build_links builds table_links: the hash of each mnemonic's first form,
// then the links from each form to the next with its mnemonic.
fn build_links(forms: const Form[:]) -> i64[>..] {
    var links: i64[>..] = [];
    var last: i64[>..] = [];
    links.push_n(-1, HEAD_SLOTS + forms.len);
    last.push_n(-1, HEAD_SLOTS);
    var s = 0;
    for &f, k in forms {
        // A mnemonic's forms mostly follow each other: the slot of the form
        // before serves again without a hash.
        if k == 0 || forms[k - 1].mnemonic != f.mnemonic {
            s = mnem_hash(f.mnemonic);
            while links[s] >= 0 && forms[links[s]].mnemonic != f.mnemonic { s = (s + 1) & (HEAD_SLOTS - 1); }
        }
        if links[s] < 0 { links[s] = k; } else { links[HEAD_SLOTS + last[s]] = k; }
        last[s] = k;
    }
    return links;
}

// first_form is the table index of mnem's first form, or -1; next_form
// gives the rest in turn.
fn first_form(mnem: const u8[:]) -> i64 {
    if table_links.len == 0 {
        table_links.append(build_links(table));
        form_bits.push_n(0, table.len);
    }
    var s = mnem_hash(mnem);
    while table_links[s] >= 0 {
        let k = table_links[s];
        if table[k].mnemonic == mnem {
            if form_bits[k] == 0 { fill_form_bits(k); }
            return k;
        }
        s = (s + 1) & (HEAD_SLOTS - 1);
    }
    return -1;
}

// fill_form_bits fills form_bits for form k and the rest of its mnemonic.
fn fill_form_bits(k0: i64) {
    var k = k0;
    while k >= 0 {
        let f = &table[k];
        var b = FB_KNOWN;
        if is_simd_form(f) { b |= FB_SIMD; }
        if has_flag(f, "NF!") { b |= FB_NF; }
        if has_flag(f, "NOLONG") { b |= FB_NOLONG; }
        if has_flag(f, "LONG") { b |= FB_LONG; }
        if is_vex_code(f.code) { b |= if is_evex_form(f) { FB_EVEX } else { FB_VEX }; }
        form_bits[k] = b as! u8;
        k = next_form(k);
    }
}

// next_form is the table index of the next form after form k with its
// mnemonic, or -1.
fn next_form(k: i64) -> i64 { table_links[HEAD_SLOTS + k] }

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
// indexed. test/table.goose checks that insns.dat's longest fields fit with
// room to spare; a field that outgrew its capacity would abort the table's
// construction rather than be cut short.
struct Form {
    mnemonic:  u8[..20]       = "",    // e.g. "MOV"
    operands:  u8[..20][..5]  = [],    // operand-type tokens, e.g. ["reg64", "rm64"]; empty = void
    enc_order: u8[..8]        = "",    // operand-encoding order ("mr", "rm", "mi", "r+vm", …); "" if none
    tuple:     u8[..6]        = "",    // EVEX tuple type for disp8*N ("fv", "t1s", …); "" if none
    code:      u8[..48]       = "",    // space-normalized, lower-case byte-code tokens, e.g. "o64 89 /r"
    flags:     u8[..64]       = "",    // comma-separated, e.g. "X86_64,SM"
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
    let ok = parse_line_into(f, line);
    return f, ok;
}

// parse_line_into is parse_line into a fresh form (in place, which spares
// the table's construction a copy of each form).
fn parse_line_into(f: Form&, line: const u8[:]) -> bool {
    var head = line;
    var code = line[0..0];
    var tail = line[0..0];
    let open = index_byte(line, '[');
    if open >= 0 {
        let rel = index_byte(line[open..], ']');
        if rel < 0 { return false; }
        let close_idx = open + rel;
        head = line[..open];
        code = line[open + 1..close_idx];
        tail = line[close_idx + 1..];
    } else {
        // No code-string: pseudo-ops ("DB … ignore …"). Treat the field
        // after the mnemonic as operands; the rest is flags.
        let fs = fields(line);
        if fs.len < 2 { return false; }
        if has_prefix(fs[0], "$") {
            // A generator line read as a template ("$xshift evex=0").
            f.macro.append(fs[0]);
            f.mnemonic.append(fs[1]);
        } else {
            f.mnemonic.append(fs[0]);
            if fs[1] != "void" { push_list(f.operands, fs[1]); }
        }
        if fs.len >= 4 { set_flags(f.flags, fs[fs.len - 1]); }
        return true;
    }

    // The fields before the code-string: a size macro ("$bwdq") or not,
    // the mnemonic, and the operands (one field, comma-separated).
    var a, b = next_field(head, 0);
    if b == a { return false; }
    if head[a] == '$' {
        f.macro.append(head[a..b]);
        a, b = next_field(head, b);
        if b == a { return false; }
    }
    f.mnemonic.append(head[a..b]);
    let oa, ob = next_field(head, b);
    if ob > oa && head[oa..ob] != "void" { push_list(f.operands, head[oa..ob]); }

    // The code-string may carry an "enc:" prefix (mr/rm/mi/…) giving the
    // operand-encoding order, and an EVEX form a tuple type after it
    // ("rvm:fv:"); the remainder is the byte-code token stream, which nasm
    // reads in lower case.
    code = trim_space(code);
    let c = index_byte(code, ':');
    if c >= 0 {
        f.enc_order.append(trim_space(code[..c]));
        code = code[c + 1..];
        let c2 = index_byte(code, ':');
        if c2 > 0 && index_any(code[..c2], " \t") < 0 {
            for ch in code[..c2] { f.tuple.push(lower_byte(ch)); }
            code = code[c2 + 1..];
        }
    }
    var ta, tb = next_field(code, 0);
    while tb > ta {
        if f.code.len > 0 { f.code.push(' '); }
        var upper = false;
        for ch in code[ta..tb] { if ch >= 'A' && ch <= 'Z' { upper = true; } }
        if upper { for ch in code[ta..tb] { f.code.push(lower_byte(ch)); } } else { f.code.append(code[ta..tb]); }
        ta, tb = next_field(code, tb);
    }
    set_flags(f.flags, trim_space(tail));

    return true;
}

// next_field finds the next field of s separated by spaces or tabs, at or
// after i: its start and end, equal when there is none.
fn next_field(s: const u8[:], i: i64) -> i64, i64 {
    var a = i;
    while a < s.len && (s[a] == ' ' || s[a] == '\t') { a++; }
    var b = a;
    while b < s.len && s[b] != ' ' && s[b] != '\t' { b++; }
    return a, b;
}

// set_flags appends the comma-separated items of s to a form's flags,
// trimmed, empty ones dropped.
fn set_flags(out: u8[..64]&, s: const u8[:]) {
    var start = 0;
    for j in s.len + 1 {
        if j < s.len && s[j] != ',' { continue; }
        let t = trim_space(s[start..j]);
        if t.len > 0 { add_flag(out, t); }
        start = j + 1;
    }
}

// add_flag appends a flag to a form's flags.
fn add_flag(out: u8[..64]&, name: const u8[:]) {
    if out.len > 0 { out.push(','); }
    out.append(name);
}

// flags_have reports whether a form's flags include name.
fn flags_have(flags: const u8[:], name: const u8[:]) -> bool {
    var start = 0;
    for j in flags.len + 1 {
        if j < flags.len && flags[j] != ',' { continue; }
        if j - start == name.len && flags[start..j] == name { return true; }
        start = j + 1;
    }
    return false;
}

// push_list pushes the comma-separated items of s, trimmed, empty ones
// dropped.
fn push_list<L>(out: L&, s: const u8[:]) {
    var start = 0;
    for j in s.len + 1 {
        if j < s.len && s[j] != ',' { continue; }
        let t = trim_space(s[start..j]);
        if t.len > 0 { out.push(t); }
        start = j + 1;
    }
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
