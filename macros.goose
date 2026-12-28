// asm.macros: size-macro expansion.
//
// NASM's insns.dat encodes families like "$bwdq MOV rm#,reg# [mr: o# 88#
// /r]" as a single template that expands into one concrete form per operand
// size. The size letters of the macro name index size_name; for each, the
// '#' placeholders in the mnemonic, operands, code, and flags are rewritten
// per the rules in nasm's x86/preinsns.pl (func_multisize). This is a
// faithful reimplementation of those rules — nasm's perl is the spec, not a
// dependency.
//
// Tokens are matched by small functions, one per anchored pattern, each
// given in its comment as a regular expression.

namespace asm;

import std;

// size_name[i]: 0=z (default/null-prefixed), 1=b(8), 2=w(16), 3=d(32), 4=q(64).
let size_name: const u8[:][5] = ["z", "b", "w", "d", "q"];

// size_bits returns the operand size in bits for size index i (0 for 'z').
fn size_bits(i: i64) -> i64 {
    if i == 0 { return 0; }
    return 4 << i; // 8, 16, 32, 64
}

// expand_macros flattens size-macro template forms (macro != "") into their
// concrete per-size forms, leaving plain forms untouched.
fn expand_macros(forms: const Form[:]) -> Form[>..] {
    var out: Form[>..] = [];
    for &f in forms {
        if f.macro.len == 0 {
            out.push(f);
            continue;
        }
        expand_form(out, f);
    }
    return out;
}

// macro_sizes returns the size indices a macro name expands over, e.g.
// "$bwdq" -> [1,2,3,4], "$wdq" -> [2,3,4], "$zwd" -> [0,2,3].
fn macro_sizes(name: const u8[:]) -> i64[>..] {
    let letters = trim_prefix(name, "$");
    var idxs: i64[>..] = [];
    for ch in letters {
        for sn, i in size_name {
            if sn.len == 1 && sn[0] == ch { idxs.push(i); }
        }
    }
    return idxs;
}

// expand_form appends f's concrete per-size forms to out.
fn expand_form(out: Form[>..]&, f: const Form&) {
    for i in macro_sizes(f.macro) {
        let s = size_bits(i);
        var nf = Form { .. };
        var m: u8[>..] = [];
        subst_word(m, f.mnemonic, i, s);
        nf.mnemonic.append(m);
        nf.enc_order.append(f.enc_order);
        nf.tuple.append(f.tuple);
        nf.flags.append(f.flags);
        for op in f.operands {
            var w: u8[>..] = [];
            subst_word(w, resolve_conds(op, i), i, s);
            nf.operands.push(w);
        }
        var code: u8[>..] = [];
        subst_code(code, resolve_conds(f.code, i), i, s);
        // A token may expand to none (optd# for no size) or two ("optd o32").
        for t, j in fields(code) {
            if j > 0 { nf.code.push(' '); }
            nf.code.append(t);
        }
        // 32/64-bit forms of 8086/186/286 base instructions imply 386.
        if s >= 32 && !flags_have(nf.flags, "386") &&
           (flags_have(nf.flags, "8086") || flags_have(nf.flags, "186") || flags_have(nf.flags, "286")) {
            add_flag(nf.flags, "386");
        }
        out.push(nf);
    }
}

// resolve_conds handles inclusion patterns "(b:foo/w:bar/baz)": pick the
// first alternative whose size-letter set contains the current size, else
// the colon-less "else" alternative. A pattern is \(([^)]*)\): the first
// '(' that some ')' follows, up to that ')'.
fn resolve_conds(s0: const u8[:], i: i64) -> u8[>..] {
    let sn = size_name[i];
    var s: u8[>..] = [];
    s.append(s0);
    loop {
        let p = index_byte(s, '(');
        if p < 0 { return s; }
        let rel = index_byte(s[p + 1..], ')');
        if rel < 0 { return s; }
        let q = p + 1 + rel;
        var next: u8[>..] = [];
        next.append(s[..p]);
        for alt in split(s[p + 1..q], '/') {
            let c = index_byte(alt, ':');
            if c >= 0 {
                if str_contains(alt[..c], sn) {
                    next.append(alt[c + 1..]);
                    break;
                }
            } else {
                next.append(alt); // unconditional else
                break;
            }
        }
        next.append(s[q + 1..]);
        s.clear();
        s.append(next);
    }
}

// subst_code applies '#' substitution token-by-token over a code-string,
// appending the result to out.
fn subst_code(out: u8[>..]&, code: const u8[:], i: i64, s: i64) {
    for t, j in fields(code) {
        if j > 0 { out.push(' '); }
        subst_word(out, t, i, s);
    }
}

fn is_hex_lower(c: u8) -> bool { (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') }

// match_opcode is ^([0-9a-f]{2})(\+r)?(#)?#$ (XX#, XX##, XX+r#): whether t
// matches, whether it has "+r", whether it has the double '#'.
fn match_opcode(t: const u8[:]) -> bool, bool, bool {
    if t.len < 3 || !is_hex_lower(t[0]) || !is_hex_lower(t[1]) { return false, false, false; }
    var rest = t[2..];
    var plus_r = false;
    if has_prefix(rest, "+r") { plus_r = true; rest = rest[2..]; }
    if rest == "#" { return true, plus_r, false; }
    if rest == "##" { return true, plus_r, true; }
    return false, false, false;
}

// match_os is ^([oa])(d?)#$ (o#, a#, od#, ad#): whether t matches, and
// whether it has the 'd'.
fn match_os(t: const u8[:]) -> bool, bool {
    if t.len < 2 || (t[0] != 'o' && t[0] != 'a') { return false, false; }
    if t.len == 2 && t[1] == '#' { return true, false; }
    if t.len == 3 && t[1] == 'd' && t[2] == '#' { return true, true; }
    return false, false;
}

// match_gpr is ^(k?(?:reg|rm))(##?)$ (reg#, rm##, kreg#, …): the length of
// the name part, or -1 when t does not match.
fn match_gpr(t: const u8[:]) -> i64 {
    var n = 0;
    if has_prefix(t, "k") { n = 1; }
    if has_prefix(t[n..], "reg") { n += 3; } else if has_prefix(t[n..], "rm") { n += 2; } else { return -1; }
    let h = t[n..];
    if h == "#" || h == "##" { return n; }
    return -1;
}

// match_acc is ^(reg_)?([abcd])x#$ (ax#, reg_cx#, …): the register letter,
// or 0 when t does not match.
fn match_acc(t: const u8[:]) -> u8 {
    let r = trim_prefix(t, "reg_");
    if r.len == 3 && r[0] >= 'a' && r[0] <= 'd' && r[1] == 'x' && r[2] == '#' { return r[0]; }
    return 0;
}

// subst_word appends the token t with its '#'/'%' placeholders rewritten for
// size index i (size s bits). Tokens with no placeholder pass through
// unchanged.
fn subst_word(out: u8[>..]&, t: const u8[:], i: i64, s: i64) {
    if !contains_any(t, "#%") {
        out.append(t);
        return;
    }
    // '%' / '%%' size-suffix substitution, in place within the token
    // (e.g. RET% -> RETW, ICEBP%% -> …). '%' -> upper size letter (empty for
    // z); '%%' -> the two-letter pair. Done first so the remaining '#'
    // handling sees a clean token.
    if str_contains(t, "%") {
        var two: u8[>..] = [];
        if i >= 2 {
            two.append(str_upper(size_name[i - 1]));
            two.append(str_upper(size_name[i]));
        }
        var one: u8[>..] = [];
        if i != 0 { one.append(str_upper(size_name[i])); }
        let t2 = replace_all(replace_all(t, "%%", two), "%", one);
        if !str_contains(t2, "#") {
            out.append(t2);
            return;
        }
        subst_hash(out, t2, i, s);
        return;
    }
    subst_hash(out, t, i, s);
}

// subst_hash is the rest of subst_word, for a token with no '%' left: it
// recurses on the parts of a token, so it keeps nothing growable of its own.
recursive fn subst_hash(out: u8[>..]&, t: const u8[:], i: i64, s: i64) {
    if !contains_any(t, "#%") {
        out.append(t);
        return;
    }
    // Colon-grouped operands (far pointers: imm16:imm32) — substitute each side.
    if str_contains(t, ":") {
        var start = 0;
        for j in t.len + 1 {
            if j < t.len && t[j] != ':' { continue; }
            if start > 0 { out.push(':'); }
            subst_hash(out, t[start..j], i, s);
            start = j + 1;
        }
        return;
    }
    // Operand-type modifier suffixes: '?' (optional operand), '*' (relaxed
    // match), or '|flag' (near/far/abs/…). Peel them off, substitute the
    // core, reattach.
    if has_suffix(t, "?") || has_suffix(t, "*") {
        subst_hash(out, t[..t.len - 1], i, s);
        out.push(t[t.len - 1]);
        return;
    }
    let bar = index_byte(t, '|');
    if bar >= 0 {
        subst_hash(out, t[..bar], i, s);
        out.append(t[bar..]);
        return;
    }
    // A VEX, EVEX or XOP field list ("vex.nds.lz.0f38.w#"): nasm's
    // substitution works on words, and a '.' ends one, so each field is
    // substituted on its own.
    if str_contains(t, ".") {
        var start = 0;
        for j in t.len + 1 {
            if j < t.len && t[j] != '.' { continue; }
            if start > 0 { out.push('.'); }
            subst_hash(out, t[start..j], i, s);
            start = j + 1;
        }
        return;
    }
    // w#: VEX/EVEX.W, or REX.W in a legacy form, set for 64-bit operands
    // (w0, w1; ww for no size, W then follows the operand size); w##: set
    // for the w and q sizes (KSHIFTLW, KSHIFTLQ).
    if t == "w#" {
        if i == 0 { out.append("ww"); } else if s >= 64 { out.append("w1"); } else { out.append("w0"); }
        return;
    }
    if t == "w##" {
        out.append(if (i - 1) & 1 != 0 { "w1" } else { "w0" });
        return;
    }
    // sel#: a segment selector, memory for z ("mem16"), a register of the
    // size otherwise.
    if t == "sel#" {
        if i == 0 { out.append("mem16"); } else { format(out, "reg", s); }
        return;
    }
    // opt#, optw#, optd#: the size's o# token, after optw or optd where the
    // operation is the same at more than one size (nasm leaves the prefix
    // out then): optd is not written for 16 bits, nor optq at all.
    if t == "opt#" || t == "optw#" || t == "optd#" {
        if i >= 2 {
            var opt: u8[>..] = [];
            if t == "optw#" { opt.append("optw"); } else if t == "optd#" { opt.append("optd"); } else { format(opt, "opt", size_name[i]); }
            if !(opt == "optd" && s == 16) && opt != "optq" {
                out.append(opt);
                if s > 0 { out.push(' '); }
            }
        }
        if s > 0 { format(out, "o", s); }
        return;
    }
    let is_op, plus_r, double = match_opcode(t);
    let is_os, d = match_os(t);
    let acc = match_acc(t);
    let gpr = match_gpr(t);
    if is_op {
        let base, _ = parse_int(t[..2], 16, 32);
        var n = 0;
        if double { // double '#': bit set for size > 16
            if s > 16 { n = 1; }
        } else if s > 8 { // single '#': bit set for size > 8
            n = 1;
        }
        if plus_r { n <<= 3; } // +r: the size bit moves to bit 3
        out.append(hex2(base | n));
        if plus_r { out.append("+r"); }
    } else if is_os {
        out.push(t[0]);
        if s > 0 { format(out, s); } else if d { out.append("df"); } else { out.append("sm"); }
    } else if t == "i#" {
        if i == 0 { out.append("iwd"); }
        else if s >= 64 { out.append("id,s"); }
        else { out.push('i'); out.append(size_name[i]); }
    } else if t == "i##" {
        if i == 0 { out.append("iwdq"); } else { out.push('i'); out.append(size_name[i]); }
    } else if t == "imm#" {
        if s >= 64 { out.append("sdword64"); } else { format(out, "imm", s); }
    } else if t == "imm##" {
        format(out, "imm", s);
    } else if t == "sbyte#" {
        let sb: const u8[:][5] = ["imm8", "imm8", "sbyteword16", "sbytedword32", "sbytedword64"];
        out.append(sb[i]);
    } else if acc != 0 {
        if i == 1 { format(out, "reg_", [acc], "l"); }
        else if i == 2 { format(out, "reg_", [acc], "x"); }
        else if i == 3 { format(out, "reg_e", [acc], "x"); }
        else if i == 4 { format(out, "reg_r", [acc], "x"); }
        else { out.append(t); } // no size: the token stays as it is
    } else if gpr >= 0 {
        var n = s;
        if t.len - gpr == 2 { n = s >> 1; }
        out.append(t[..gpr]);
        format(out, n);
    } else if has_suffix(t, "#") && !has_suffix(t, "##") {
        // Bare '#': append the size in bits (mem#, imm# variants handled above).
        out.append(t[..t.len - 1]);
        format(out, s);
    } else {
        out.append(t); // unhandled placeholder — left visible so tests can flag it
    }
}
