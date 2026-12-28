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
// (CCMPscc, CTESTscc, CFCMOVcc, SETccZU, CMPccXADD) are excluded because
// their prefix tokens are not encodable yet; expanding them would fill the
// table with forms that can only fail to match.
//
// It appends the forms to out and returns true, or appends nothing and
// returns false when f is not an expandable template, meaning "keep as is".
fn expand_cc(out: Form[>..]&, f: const Form&) -> bool {
    if !str_contains(f.mnemonic, "cc") || f.mnemonic == "Jcc" { return false; }
    let pfxs: const u8[:][3] = ["evex", "vex", "xop"];
    for pfx in pfxs {
        if str_contains(f.code, pfx) { return false; }
    }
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
