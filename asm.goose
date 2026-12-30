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
let VERSION = "1.0.0";

import std;
import text;
import macros;
import generators;
import operands;
import matching;
import encode;
import vector;
import eval;
import float;
import preproc;
import program;
import listing;
import sections;
import elf;
import dwarf;
import cfi;
import disasm;
import coff;
import macho;

// insns_dat is the vendored insns.dat, whole, embedded when the program is
// compiled.
let insns_dat: const u8[:] = embed_file("insns.dat");

// build_table parses insns.dat: a plain line is a form (or several, see
// add_line), and a macro line ("$bwdq ...", "$arith ...") the lines nasm's
// preinsns.pl makes of it (macros.goose). A macro line no rule expands is
// kept in skipped_macros, for the table's test to see.
var skipped_macros: const u8[:][>..];

// insns_exp is the table build_table makes of insns.dat, written out
// (insns.exp: one form per line, tab-separated: mnemonic, operands, encoding
// order, tuple type, code, flags). test/table.goose writes it and holds it
// to build_table's table. The assembler reads a mnemonic's forms from it
// when it first meets the mnemonic, so it starts without expanding or
// parsing the whole table.
let insns_exp: const u8[:] = embed_file("insns.exp");

// table holds the forms read so far, a mnemonic's forms together and in
// insns.exp's order; form_next links a form to the next of its mnemonic
// (-1 after the last).
var table: Form[>..];
var form_next: i64[>..];

// The index of insns.exp, built by the first lookup: per line, where it
// starts and the next line of its mnemonic (-1 after the last); per
// mnemonic (numbered in order of appearance), its first and last line and
// its first form in table (-1 until read); and mn_slot, an open-addressed
// hash of HEAD_SLOTS slots from a mnemonic to its number (or -1).
let HEAD_SLOTS = 8192;
var exp_start: i64[>..];
var exp_next: i64[>..];
var mn_first: i64[>..];
var mn_last: i64[>..];
var mn_form: i64[>..];
var mn_slot: i64[>..];

// form_bits caches what matching asks of each form, filled in when its
// mnemonic is first looked up: FB_KNOWN once filled, then whether it is a
// SIMD form, an NF! form (never taken), 32-bit only (NOLONG) or 64-bit only
// (LONG), and VEX/XOP or EVEX encoded.
var form_bits: u8[>..];

// A FormMore is what the matcher and the encoder read of form k besides
// form_bits (form_more[k]): whether it is APX's (is_apx_form, filled with
// form_bits), its code's tokens (the runs fields() gives, a start and an
// end byte of the code each, read the first time encode_form encodes it:
// form_tokens), and where its SimdInfo is in simd_infos (-1 until
// match_simd first asks: simd_info). One array, as each global array is a
// region of the runtime's, which the program sets up as it starts.
struct FormMore {
    apx:     bool     = false,
    tokened: bool     = false,
    toks:    u8[..48] = [],
    simd_at: i64      = -1,
}

var form_more: FormMore[>..];
let FB_KNOWN = 1;
let FB_SIMD = 2;
let FB_NF = 4;
let FB_NOLONG = 8;
let FB_LONG = 16;
let FB_VEX = 32;
let FB_EVEX = 64;
let FB_OBSOLETE = 128; // OBSOLETE or NEVER (which implies it): nasm warns

fn build_table(data: const u8[:]) -> Form[>..] {
    var forms: Form[>..] = [];
    var pos = 0;
    while pos < data.len {
        let nl = index_byte(data[pos..], '\n');
        let end = if nl < 0 { data.len } else { pos + nl };
        let raw = data[pos..end];
        pos = end + 1;
        let line = trim_right_set(raw, " \t\r");
        let lt = trim_left_set(line, " \t");
        if lt.len == 0 || lt[0] == ';' { continue; }
        if line[0] == '$' {
            add_macro(forms, line);
        } else {
            add_line(forms, line, false);
        }
    }
    return forms;
}

// add_macro appends the forms a macro line stands for. Its lines may be
// macros in turn, two deep at most (a $br line's are size macros, whose
// lines are forms).
fn add_macro(forms: Form[>..]&, line: const u8[:]) {
    var a = LineBuf { .. };
    if !expand_macro(a, macro_text(line)) {
        skipped_macros.push(line);
        return;
    }
    for i in a.ends.len {
        let la = line_at(a, i);
        let ta = macro_text(la);
        if ta.len == 0 { add_line(forms, la, true); continue; }
        var b = LineBuf { .. };
        if !expand_macro(b, ta) { continue; }
        for j in b.ends.len {
            let lb = line_at(b, j);
            let tb = macro_text(lb);
            if tb.len == 0 { add_line(forms, lb, true); continue; }
            var c = LineBuf { .. };
            if !expand_macro(c, tb) { continue; }
            for k in c.ends.len { add_line(forms, line_at(c, k), true); }
        }
    }
}

// add_line parses one table line and appends its forms: the form, or one
// per condition of a cc template, and the relaxed forms of a VEX, EVEX or
// XOP form (relax_form). A line a macro made (generated) is first adjusted
// as preinsns.pl adjusts it (adjust_long), which may drop it; insns.dat's
// own lines need no adjustment.
fn add_line(forms: Form[>..]&, line: const u8[:], generated: bool) {
    // Most lines are one form, as parsed: parsed into its place.
    forms.push(Form { .. });
    let last = forms.len - 1;
    if !parse_line_into(forms[last], line) || (generated && !adjust_long(forms[last])) {
        forms.pop();
        return;
    }
    let pf = &forms[last];
    if !str_contains(pf.mnemonic, "cc") {
        // A form's relaxed forms follow it in the table.
        relax_last(forms);
        return;
    }
    let f = forms.pop();
    var relaxed: Form[>..] = [];
    relax_form(relaxed, f);
    for &h in relaxed {
        // A cc template expands into one form per condition; anything
        // else is kept as parsed.
        if !expand_cc(forms, h) { forms.push(h); }
    }
}

// mnem_hash is a mnemonic's slot to start probing at.
fn mnem_hash(m: const u8[:]) -> i64 {
    var h: u64 = 14695981039346656037;
    for c in m { h = (h ^ c) * 1099511628211; }
    return ((h >> 20) as! i64) & (HEAD_SLOTS - 1);
}

// exp_line is line i of insns.exp, and exp_name its mnemonic.
fn exp_line(i: i64) -> const u8[:] {
    let st = exp_start[i];
    let nl = index_byte(insns_exp[st..], '\n');
    return if nl < 0 { insns_exp[st..] } else { insns_exp[st..st + nl] };
}

fn exp_name(i: i64) -> const u8[:] {
    let st = exp_start[i];
    let tab = index_byte(insns_exp[st..], '\t');
    return insns_exp[st..st + tab];
}

// build_exp_index indexes insns.exp by mnemonic.
fn build_exp_index() {
    mn_slot.push_n(-1, HEAD_SLOTS);
    let d = insns_exp;
    var pos = 0;
    var last_m = -1;
    var last_name = d[0..0];
    while pos < d.len {
        let nl = index_byte(d[pos..], '\n');
        let end = if nl < 0 { d.len } else { pos + nl };
        if end > pos && d[pos] != '#' {
            let tab = index_byte(d[pos..end], '\t');
            let name = d[pos..pos + tab];
            let i = exp_start.len;
            exp_start.push(pos);
            exp_next.push(-1);
            // A mnemonic's lines mostly follow each other: the number of the
            // line before serves again without a hash.
            var m = -1;
            if last_m >= 0 && name == last_name {
                m = last_m;
            } else {
                var s = mnem_hash(name);
                while mn_slot[s] >= 0 && exp_name(mn_first[mn_slot[s]]) != name { s = (s + 1) & (HEAD_SLOTS - 1); }
                m = mn_slot[s];
                if m < 0 {
                    m = mn_first.len;
                    mn_slot[s] = m;
                    mn_first.push(i);
                    mn_last.push(-1);
                    mn_form.push(-1);
                }
            }
            if mn_last[m] >= 0 { exp_next[mn_last[m]] = i; }
            mn_last[m] = i;
            last_m = m;
            last_name = name;
        }
        pos = end + 1;
    }
}

// first_form is the table index of mnem's first form, or -1; next_form
// gives the rest in turn. A mnemonic's forms are read from insns.exp the
// first time it is looked up.
fn first_form(mnem: const u8[:]) -> i64 {
    if mn_slot.len == 0 { build_exp_index(); }
    var s = mnem_hash(mnem);
    while mn_slot[s] >= 0 {
        let m = mn_slot[s];
        if exp_name(mn_first[m]) == mnem {
            if mn_form[m] < 0 { mn_form[m] = read_forms(m); }
            return mn_form[m];
        }
        s = (s + 1) & (HEAD_SLOTS - 1);
    }
    return -1;
}

// read_forms reads mnemonic m's forms into table: the index of the first.
fn read_forms(m: i64) -> i64 {
    var first = -1;
    var prev = -1;
    var i = mn_first[m];
    while i >= 0 {
        let k = table.len;
        table.push(Form { .. });
        form_next.push(-1);
        form_bits.push(0);
        form_more.push(FormMore { .. });
        form_info_at.push(-1);
        parse_exp_line(table[k], exp_line(i));
        if prev >= 0 { form_next[prev] = k; } else { first = k; }
        prev = k;
        i = exp_next[i];
    }
    fill_form_bits(first);
    return first;
}

// parse_exp_line reads a line of insns.exp into a form (empty).
fn parse_exp_line(f: Form&, line: const u8[:]) {
    var field = 0;
    var start = 0;
    for j in line.len + 1 {
        if j < line.len && line[j] != '\t' { continue; }
        let t = line[start..j];
        if field == 0 { f.mnemonic.append(t); }
        else if field == 1 { push_list(f.operands, t); }
        else if field == 2 { f.enc_order.append(t); }
        else if field == 3 { f.tuple.append(t); }
        else if field == 4 { f.code.append(t); }
        else if field == 5 { f.flags.append(t); }
        field++;
        start = j + 1;
    }
}

// exp_text writes a form as a line of insns.exp.
fn exp_text(out: u8[>..]&, f: const Form&) {
    out.append(f.mnemonic);
    out.push('\t');
    for o, i in f.operands {
        if i > 0 { out.push(','); }
        out.append(o);
    }
    format(out, "\t", f.enc_order, "\t", f.tuple, "\t", f.code, "\t", f.flags, "\n");
}

// form_tokens reads form k's code tokens into form_more[k], once.
fn form_tokens(k: i64) {
    let m .= form_more[k];
    if m.tokened { return; }
    field_spans(m.toks, table[k].code);
    m.tokened = true;
}

// fill_form_bits fills form_bits for form k and the rest of its mnemonic.
fn fill_form_bits(k0: i64) {
    var k = k0;
    while k >= 0 {
        let f = &table[k];
        var b = FB_KNOWN;
        let apx = is_apx_form(f);
        form_more[k].apx = apx;
        if !apx && simd_shaped(f) { b |= FB_SIMD; }
        if has_flag(f, "NF!") { b |= FB_NF; }
        if has_flag(f, "NOLONG") { b |= FB_NOLONG; }
        if has_flag(f, "LONG") { b |= FB_LONG; }
        if is_vex_code(f.code) { b |= if is_evex_form(f) { FB_EVEX } else { FB_VEX }; }
        if has_flag(f, "OBSOLETE") || has_flag(f, "NEVER") { b |= FB_OBSOLETE; }
        form_bits[k] = b as! u8;
        if b & FB_SIMD == 0 { fill_form_info(k); }
        k = next_form(k);
    }
}

// next_form is the table index of the next form after form k with its
// mnemonic, or -1.
fn next_form(k: i64) -> i64 { form_next[k] }

// full_table is every form of insns.exp, in order, read by the first call
// of table().
var full_table: Form[>..];

// table returns the complete set of x86/x86-64 encoding forms from NASM's
// instruction table, with every macro expanded, in nasm's order. The slice
// is shared; callers must not mutate it.
fn table() -> const Form[:] {
    if full_table.len == 0 {
        let d = insns_exp;
        var pos = 0;
        while pos < d.len {
            let nl = index_byte(d[pos..], '\n');
            let end = if nl < 0 { d.len } else { pos + nl };
            if end > pos && d[pos] != '#' {
                full_table.push(Form { .. });
                parse_exp_line(full_table[full_table.len - 1], d[pos..end]);
            }
            pos = end + 1;
        }
    }
    return full_table;
}

// A Form is one encoding form from the instruction table: a mnemonic, its
// operand-type signature, the operand-encoding order, the byte-code string,
// and the instruction flags. parse_table keeps a macro line ("$bwdq MOV …")
// as it is, with macro set; the table has the lines it expands to.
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

// parse_table parses NASM insns.dat text into raw forms. Macro lines are
// returned unexpanded (macro != "").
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
