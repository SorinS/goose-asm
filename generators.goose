// asm.generators: the generator macros.
//
// Beyond the size macros, NASM's insns.dat uses "def_eightfold" generator
// macros that emit a whole instruction family from one line: $arith -> ADD/
// OR/ADC/SBB/AND/SUB/XOR/CMP, $shift -> ROL/ROR/RCL/RCR/SHL/SAL/SHR/SAR. The
// base opcode of family member n is n<<3 and its ModRM /digit is n. These
// mirror nasm's x86/preinsns.pl arith/shift macros; the per-member templates
// are reproduced here and run back through parse_line + the size expander.

namespace asm;

import std;

// An EightfoldMember is one family member: a mnemonic and its index (0..7).
struct EightfoldMember { name: const u8[:], n: i64 }

// arith_members mirrors the $arith trigger line in insns.dat.
let arith_members: const EightfoldMember[8] = [
    EightfoldMember { "ADD", 0 }, EightfoldMember { "OR", 1 }, EightfoldMember { "ADC", 2 }, EightfoldMember { "SBB", 3 },
    EightfoldMember { "AND", 4 }, EightfoldMember { "SUB", 5 }, EightfoldMember { "XOR", 6 }, EightfoldMember { "CMP", 7 },
];

// shift_members mirrors the $shift trigger line (SHL and SAL share /4).
let shift_members: const EightfoldMember[8] = [
    EightfoldMember { "ROL", 0 }, EightfoldMember { "ROR", 1 }, EightfoldMember { "RCL", 2 }, EightfoldMember { "RCR", 3 },
    EightfoldMember { "SHL", 4 }, EightfoldMember { "SAL", 4 }, EightfoldMember { "SHR", 5 }, EightfoldMember { "SAR", 7 },
];

// arith_templates are the per-member encoding forms (non-APX). Placeholders:
// $op = mnemonic, $n = digit, $00/$02/$04/$05 = base opcode + offset.
let arith_templates: const u8[:][13] = [
    "$bwdq $op rm#,reg#\t[mr: o# $00# /r]\t8086",
    "$bwdq $op reg#,rm#\t[rm: o# $02# /r]\t8086",
    "$op reg_al,imm8\t[-i: o8 $04 ib]\t8086",
    "$op rm8,imm8\t[mi: 80 /$n ib]\t8086",
    "$op rm16,sbyteword16\t[mi: o16 83 /$n ib,s]\t8086",
    "$op reg_ax,imm16\t[-i: o16 $05 iw]\t8086",
    "$op rm16,imm16\t[mi: o16 81 /$n iw]\t8086",
    "$op rm32,sbytedword32\t[mi: o32 83 /$n ib,s]\t386",
    "$op reg_eax,imm32\t[-i: o32 $05 id]\t386",
    "$op rm32,imm32\t[mi: o32 81 /$n id]\t386",
    "$op rm64,sbytedword64\t[mi: o64 83 /$n ib,s]\tX86_64",
    "$op reg_rax,sdword64\t[-i: o64 $05 id,s]\tX86_64",
    "$op rm64,sdword64\t[mi: o64 81 /$n id,s]\tX86_64",
];

// shift_templates are the per-member shift/rotate forms. d0/d2/c0 are the
// base opcodes (shift-by-1 / by-CL / by-imm8); the '#' picks the byte vs
// word+ form.
let shift_templates: const u8[:][3] = [
    "$bwdq $op rm#,unity\t[m-: o# d0# /$n]\t8086",
    "$bwdq $op rm#,reg_cl\t[m-: o# d2# /$n]\t8086",
    "$bwdq $op rm#,imm8\t[mi: o# c0# /$n ib,u]\t186",
];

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

// gen_br appends the relative-branch forms NASM emits from the $br macro:
// JMP (short EB / near E9), CALL (near E8), and Jcc over all condition codes
// (short 70+cc / near 0F 80+cc). Operand type "short" = rel8, "near" = rel32.
fn gen_br(out: Form[>..]&) {
    fn add(line: const u8[:]) {
        let f, ok = parse_line(line);
        if ok { out.push(f); }
    }
    add("JMP short\t[i: os eb rel8]\t8086");
    add("JMP near\t[i: os e9 rel]\t8086");
    add("CALL near\t[i: os e8 rel]\t8086");
    for c in cond_codes {
        add(str("J", c.name, " short\t[i: os ", hex2(0x70 + c.cc), " rel8]\t8086"));
        add(str("J", c.name, " near\t[i: os 0f ", hex2(0x80 + c.cc), " rel]\t386"));
    }
    // LOOP and its aliases decrement (R|E)CX and branch. Unlike Jcc there is no
    // near form — the encoding is rel8 only — so a target out of range is an
    // error rather than being silently widened.
    let loops:    const u8[:][5] = ["LOOP", "LOOPE", "LOOPZ", "LOOPNE", "LOOPNZ"];
    let loop_ops: const u8[:][5] = ["e2", "e1", "e1", "e0", "e0"];
    for name, i in loops {
        add(str(name, " short\t[i: os ", loop_ops[i], " rel8]\t8086"));
    }
}

// expand_cc turns nasm's condition-code templates (SETcc, CMOVcc) into one
// concrete form per condition, resolving the "90+c" opcode token to its
// actual byte. nasm's insns.pl performs this expansion; insns.dat ships the
// templates unexpanded, so without this SETZ and CMOVZ simply do not exist.
//
// Two families are deliberately left as templates. Jcc is excluded because
// gen_br already emits the concrete branch forms — expanding it here would
// place an APX/EVEX variant ahead of the working ones. The APX cc families
// (CCMPscc, CTESTscc, CFCMOVcc, SETccZU, the EVEX CMPccXADD) are excluded
// because APX is not encoded; expanding them would fill the table with
// forms that can only fail to match. The VEX CMPccXADD is expanded.
//
// It appends the forms to out and returns true, or appends nothing and
// returns false when f is not an expandable template, meaning "keep as is".
fn expand_cc(out: Form[>..]&, f: const Form&) -> bool {
    if !str_contains(f.mnemonic, "cc") || f.mnemonic == "Jcc" { return false; }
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

// gen_eightfold instantiates a set of templates for each family member and
// runs them through parse_line + the size expander, appending to out.
fn gen_eightfold(out: Form[>..]&, members: const EightfoldMember[:], templates: const u8[:][:]) {
    for m in members {
        let base = m.n << 3;
        // At each position the first of the placeholders, in this order,
        // that starts there; none is a prefix of another.
        let olds: const u8[:][6] = ["$op", "$00", "$02", "$04", "$05", "$n"];
        let h00 = hex2(base);
        let h02 = hex2(base + 2);
        let h04 = hex2(base + 4);
        let h05 = hex2(base + 5);
        let hn = str(m.n);
        for tmpl in templates {
            var line: u8[>..] = [];
            var i = 0;
            while i < tmpl.len {
                var k = -1;
                for o, j in olds {
                    if has_prefix(tmpl[i..], o) { k = j; break; }
                }
                if k < 0 { line.push(tmpl[i]); i++; continue; }
                if k == 0 { line.append(m.name); }
                else if k == 1 { line.append(h00); }
                else if k == 2 { line.append(h02); }
                else if k == 3 { line.append(h04); }
                else if k == 4 { line.append(h05); }
                else { line.append(hn); }
                i += olds[k].len;
            }
            let f, ok = parse_line(line);
            if !ok { continue; }
            if f.macro.len > 0 { expand_form(out, f); } else { out.push(f); }
        }
    }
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

// relax_form appends f's forms as nasm's insns.pl makes them from a VEX,
// EVEX or XOP form (relaxed_forms, apx_evex_forms): an operand marked '*'
// may be left out, and the operand before it is then encoded in its place
// too ("vaddps xmm0, xmm1" is "vaddps xmm0, xmm0, xmm1", encoding order
// "r+vm"); "vex+" (VEX, or EVEX for APX's registers) is the VEX form. Other
// forms, and the APX forms with an optional destination ('?'), are appended
// as they are.
fn relax_form(out: Form[>..]&, f: const Form&) {
    if !is_vex_code(f.code) {
        out.push(f);
        return;
    }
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

// gen_xshift appends the forms of "$xshift evex=0", as nasm's preinsns.pl
// writes them: RORX, ROLX (RORX with the count reflected), SHLX, SALX, SARX
// and SHRX, the shift count in a register of any size, and the same
// without the X, which nasm takes only with {nf} (NF!). The evex=1 forms
// are APX's, and skipped.
fn gen_xshift(out: Form[>..]&) {
    for x in 2 {
        let sfx = if x == 0 { "X" } else { "" };
        let fl = if x == 0 { "" } else { ",ND,NF!,OPT" };
        for os in [32, 64] {
            let w = if os == 32 { "w0" } else { "w1" };
            let ixor = hex2(os - 1);
            add_line(out, str("ROR", sfx, " reg", os, ",rm", os, ",imm8 [rmi: vex.lz.f2.0f3a.", w, " f0 /r ib] BMI2,SM0-1", fl));
            add_line(out, str("ROL", sfx, " reg", os, ",rm", os, ",imm_known8 [rmi: vex.lz.f2.0f3a.", w,
                              " f0 /r ib^", ixor, "] BMI2,SM0-1", fl));
            for ss in [8, 16, 32, 64] {
                let ops: const u8[:][4] = ["SHL", "SAL", "SAR", "SHR"];
                let pps: const u8[:][4] = ["66", "66", "f3", "f2"];
                for op, k in ops {
                    let nd = if ss == os && op != "SAL" { "" } else { ",ND" };
                    add_line(out, str(op, sfx, " reg", os, ",rm", os, "*,reg", ss, " [rmv: vex.lz.", pps[k], ".0f38.", w,
                                      " f7 /r] BMI2,SM0-1", fl, nd));
                }
            }
        }
    }
}

// gen_k appends the forms of a "$k" line (the AVX-512 mask instructions), as
// nasm's preinsns.pl makes them: the line as written but for its SM flags,
// the line without its size suffix ("KMOV kreg8,krm8"), and when it has two
// ("KUNPCK%%") without both; each of those also without the leading K
// ("ANDB k1, k2, k3" is KANDB), and KSHIFT also as KSH. All but the first
// are marked ND, and every one ZU. The lines are size macros themselves.
fn gen_k(out: Form[>..]&, args: const u8[:]) {
    let ins = str(args, ",ZU");
    var lines: u8[..256][>..] = [];
    lines.push(remove_first_sm(ins));
    let x1 = replace_n(ins, "%", "", 1);
    lines.push(x1);
    if str_contains(x1, "%") { lines.push(replace_n(x1, "%", "", 1)); }
    let nk = lines.len;
    for i in nk { lines.push(remove_first_k(lines[i])); }
    if str_contains(ins, "SHIFT") {
        let ns = lines.len;
        for i in ns { lines.push(replace_n(lines[i], "SHIFT", "SH", 1)); }
    }
    for l, i in lines {
        if i == 0 { add_line(out, l); } else { add_line(out, str(l, ",ND")); }
    }
}

// remove_first_sm removes the first SM flag, with the comma after it
// (preinsns.pl: s/\bSM[0-9-]*,?//).
fn remove_first_sm(s: const u8[:]) -> u8[>..] {
    var i = 0;
    while i + 1 < s.len {
        if s[i] == 'S' && s[i + 1] == 'M' && (i == 0 || !is_word_byte(s[i - 1])) {
            var j = i + 2;
            while j < s.len && ((s[j] >= '0' && s[j] <= '9') || s[j] == '-') { j++; }
            if j < s.len && s[j] == ',' { j++; }
            return str(s[..i], s[j..]);
        }
        i++;
    }
    return str(s);
}

// remove_first_k removes the first K that starts a word (s/\bK//).
fn remove_first_k(s: const u8[:]) -> u8[>..] {
    for c, i in s {
        if c == 'K' && (i == 0 || !is_word_byte(s[i - 1])) { return str(s[..i], s[i + 1..]); }
    }
    return str(s);
}

fn is_word_byte(c: u8) -> bool { (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' }
