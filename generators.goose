// asm.generators: what nasm's insns.pl does to the lines preinsns.pl
// (macros.goose) makes: the condition-code templates (Jcc, SETcc, CMOVcc,
// ...) made one form per condition, and a VEX, EVEX or XOP form's relaxed
// forms, whose operands marked '*' may be left out.

namespace asm;

import std;

// A CondCode is an x86 condition mnemonic (with aliases) and its 4-bit code
// — Jcc opcode is 70+cc (rel8) / 0F 80+cc (rel32).
struct CondCode { name: const u8[:], cc: i64 }

let cond_codes: const CondCode[30] = [
    CondCode { "O", 0 }, CondCode { "NO", 1 }, CondCode { "B", 2 }, CondCode { "C", 2 }, CondCode { "NAE", 2 },
    CondCode { "AE", 3 }, CondCode { "NB", 3 }, CondCode { "NC", 3 },
    CondCode { "E", 4 }, CondCode { "Z", 4 }, CondCode { "NE", 5 }, CondCode { "NZ", 5 }, CondCode { "BE", 6 },
    CondCode { "NA", 6 }, CondCode { "A", 7 }, CondCode { "NBE", 7 },
    CondCode { "S", 8 }, CondCode { "NS", 9 }, CondCode { "P", 10 }, CondCode { "PE", 10 }, CondCode { "NP", 11 },
    CondCode { "PO", 11 },
    CondCode { "L", 12 }, CondCode { "NGE", 12 }, CondCode { "GE", 13 }, CondCode { "NL", 13 }, CondCode { "LE", 14 },
    CondCode { "NG", 14 }, CondCode { "G", 15 }, CondCode { "NLE", 15 },
];

// expand_cc turns nasm's condition-code templates (SETcc, CMOVcc) into one
// concrete form per condition, resolving the "90+c" opcode token to its
// actual byte. nasm's insns.pl performs this expansion; insns.dat ships the
// templates unexpanded, so without this SETZ and CMOVZ simply do not exist.
//
// The APX cc families (CCMPscc, CTESTscc, CFCMOVcc, SETccZU, the EVEX
// CMPccXADD) are left as templates because APX is not encoded; expanding
// them would fill the table with forms that can only fail to match. The VEX
// CMPccXADD is expanded.
//
// It appends the forms to out and returns true, or appends nothing and
// returns false when f is not an expandable template, meaning "keep as is".
fn expand_cc(out: Form[>..]&, f: const Form&) -> bool {
    if !str_contains(f.mnemonic, "cc") { return false; }
    if str_contains(f.code, "evex") || str_contains(f.code, "xop") { return false; }
    let base, ok = cc_opcode_base(f.code);
    if !ok { return false; }
    for c in cond_codes {
        var g = f;
        g.mnemonic.clear();
        g.mnemonic.append(replace_n(f.mnemonic, "cc", c.name, 1));
        g.code.clear();
        g.code.append(replace_n(f.code, str(hex2(base), "+c"), hex2(base + c.cc), 1));
        out.push(g);
    }
    return true;
}

// cc_opcode_base finds the "NN+c" token in a code string and returns NN.
fn cc_opcode_base(code: const u8[:]) -> i64, bool {
    for tok in fields(code) {
        let hex_part, is_cc = cut_suffix(tok, "+c");
        if !is_cc || hex_part.len != 2 { continue; }
        let v, ok = parse_int(hex_part, 16, 32);
        if !ok { continue; }
        return v, true;
    }
    return 0, false;
}

// is_vex_code reports whether a code string is VEX, EVEX or XOP encoded:
// whether a token starts with "vex", "evex" or "xop".
fn is_vex_code(code: const u8[:]) -> bool {
    var i = 0;
    while i + 3 <= code.len {
        if i == 0 || code[i - 1] == ' ' {
            if code[i] == 'e' { i++; }
            if i + 3 <= code.len && ((code[i] == 'v' && code[i + 1] == 'e' && code[i + 2] == 'x') ||
                                     (code[i] == 'x' && code[i + 1] == 'o' && code[i + 2] == 'p')) {
                return true;
            }
        }
        i++;
    }
    return false;
}

// relax_form appends f's forms as nasm's insns.pl makes them
// (relaxed_forms): an operand marked '*' may be left out, and the operand
// before it is then encoded in its place too ("vaddps xmm0, xmm1" is
// "vaddps xmm0, xmm0, xmm1", encoding order "r+vm"; "imul eax, 10" is
// "imul eax, eax, 10"), and "vex+" (VEX, or EVEX for APX's registers) is
// the VEX form. The APX forms with an optional destination ('?') are
// appended as they are.
fn relax_form(out: Form[>..]&, f: const Form&) {
    var g = f;
    if str_contains(f.code, "vex+") {
        g.code.clear();
        g.code.append(replace_all(f.code, "vex+", "vex"));
    }
    var opmask = 0;
    for o, i in g.operands {
        if has_suffix(o, "?") { out.push(g); return; }
        if i > 0 && has_suffix(o, "*") { opmask |= 1 << i; }
    }
    if opmask == 0 {
        out.push(g);
        return;
    }
    let n = g.operands.len;
    for oi in 0..(1 << n) {
        if oi & ~opmask != 0 { continue; }
        var h = g;
        h.operands.clear();
        h.enc_order.clear();
        for o, j in g.operands {
            if oi & (1 << j) != 0 {
                h.enc_order.push('+');
            } else {
                h.operands.push(trim_suffix(o, "*"));
            }
            if j < g.enc_order.len { h.enc_order.push(g.enc_order[j]); }
        }
        if oi != 0 {
            h.flags.clear();
            relax_flags(h.flags, g.flags, oi);
            if !flags_have(h.flags, "ND") { add_flag(h.flags, "ND"); }
        }
        out.push(h);
    }
}

// relax_last is relax_form for the table's last form, in place: that form
// becomes the full form, and its relaxed forms follow it.
fn relax_last(forms: Form[>..]&) {
    let last = forms.len - 1;
    let lf = &forms[last];
    if !str_contains(lf.code, "vex+") && !str_contains_byte_in_operands(lf, '*') { return; }
    let f = forms.pop();
    relax_form(forms, f);
}

// str_contains_byte_in_operands reports whether an operand of f has c.
fn str_contains_byte_in_operands(f: const Form&, c: u8) -> bool {
    for o in f.operands {
        if index_byte(o, c) >= 0 { return true; }
    }
    return false;
}

// relax_flags copies flags, renumbering the per-operand ARn and SMn flags
// for the operands that dropped leaves out (insns.pl's relaxed_forms).
fn relax_flags(out: u8[..64]&, flags: const u8[:], dropped: i64) {
    let ar = operand_flags(flags, "AR");
    let sm = operand_flags(flags, "SM");
    for fl in split(flags, ',') {
        if fl.len == 0 || is_operand_flag(fl, "AR") || is_operand_flag(fl, "SM") { continue; }
        add_flag(out, fl);
    }
    fn renumber(mask: i64, name: const u8[:]) {
        var nd = 0;
        for i in 5 {
            if dropped & (1 << i) != 0 { nd++; continue; }
            if mask & (1 << i) != 0 { add_flag(out, str(name, i - nd)); }
        }
    }
    renumber(ar, "AR");
    renumber(sm, "SM");
}

// is_operand_flag reports whether fl is a numbered per-operand flag of the
// family name ("SM0", "SM0-1", "AR2"), not the unnumbered "SM".
fn is_operand_flag(fl: const u8[:], name: const u8[:]) -> bool {
    return fl.len > name.len && has_prefix(fl, name) && fl[name.len] >= '0' && fl[name.len] <= '9';
}

// operand_flags is the set of operands that numbered flags of the family
// name cover, as bits: "SM0-1" is 3, "AR2" is 4. nasm's split_flags reads
// "a-b" as a range and "a+b" as a list.
fn operand_flags(flags: const u8[:], name: const u8[:]) -> i64 {
    var mask = 0;
    for fl in split(flags, ',') {
        if !is_operand_flag(fl, name) { continue; }
        var i = name.len;
        var prev = -1;
        var range = false;
        while i < fl.len {
            var v = 0;
            while i < fl.len && fl[i] >= '0' && fl[i] <= '9' {
                v = v * 10 + (fl[i] as i64 - '0');
                i++;
            }
            if range && prev >= 0 {
                var k = prev;
                while k <= v { mask |= 1 << k; k++; }
            } else {
                mask |= 1 << v;
            }
            prev = v;
            range = i < fl.len && fl[i] == '-';
            i++;
        }
    }
    return mask;
}
