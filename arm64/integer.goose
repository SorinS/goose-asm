// arm64.integer: the integer instructions of the architecture's
// extensions, and their decoding: CRC32 (crc32b to crc32cx); the common
// short sequences (abs, cnt, ctz, and smax, smin, umax, umin of a register
// or an immediate); pointer authentication (pacia to autdzb, xpaci, xpacd,
// pacga, and the authenticating branches braa to eretab); memory tagging's
// tag arithmetic (irg, gmi, subp, subps, addg, subg); and the flag
// manipulation (cfinv, xaflag, axflag, rmif, setf8, setf16).

namespace arm64;

import std;

// crc32: the 2-source group's opcode 010 C sz, sf set for the doubleword
// (crc32x, crc32cx, whose Rm is an X register).
fn encode_crc32(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..] {
    let names: const u8[:][8] = ["crc32b", "crc32h", "crc32w", "crc32x", "crc32cb", "crc32ch", "crc32cw", "crc32cx"];
    var k = -1;
    for n, i in names { if m == n { k = i; } }
    if k < 0 { return 0, str("unknown instruction ", quoted(m)); }
    if ops.len != 3 { return 0, str(m, " expects 3 operands"); }
    let rd, rn, rm, ok = regs3(ops);
    if !ok || rd.sp || rn.sp || rm.sp || rd.is64 || rn.is64 { return fail("bad register operand"); }
    let sz = (k % 4) as u32;
    if rm.is64 != (sz == 3) { return fail("bad register operand"); }
    let sfb: u32 = if sz == 3 { 1 << 31 } else { 0 };
    return sfb | 0x1AC04000 | rm.num << 16 | ((k / 4) as u32) << 12 | sz << 10 | rn.num << 5 | rd.num, err_text("");
}

// The common short sequences: abs, cnt, ctz (the 1-source group's opcodes
// 8, 7, 6), and smax, umax, smin, umin (the 2-source group's 0x18-0x1b, or
// an 8-bit immediate, signed for smax and smin).
fn cssc_minmax(m: const u8[:]) -> u32, bool {
    if m == "smax" { return 0, true; }
    if m == "umax" { return 1, true; }
    if m == "smin" { return 2, true; }
    if m == "umin" { return 3, true; }
    return 0, false;
}

fn encode_cssc(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..] {
    let mm, is_mm = cssc_minmax(m);
    if is_mm {
        if ops.len != 3 { return 0, str(m, " expects 3 operands"); }
        let rd, ok1 = gpr_nosp(ops[0]);
        let rn, ok2 = gpr_nosp(ops[1]);
        if !ok1 || !ok2 || rd.is64 != rn.is64 { return fail("bad register operand"); }
        if is_imm_operand(ops[2]) {
            let v, ok = parse_imm(ops[2]);
            let signed = (mm & 1) == 0;
            if !ok || (signed && (v < -128 || v > 127)) || (!signed && (v < 0 || v > 255)) {
                return 0, str(m, " immediate must be ", if signed { "-128..127" } else { "0..255" });
            }
            return sf(rd) | 0x11C00000 | mm << 18 | ((v & 0xFF) as u32) << 10 | rn.num << 5 | rd.num, err_text("");
        }
        let rm, ok3 = gpr_nosp(ops[2]);
        if !ok3 || rm.is64 != rd.is64 { return fail("bad register operand"); }
        return sf(rd) | 0x1AC06000 | rm.num << 16 | mm << 10 | rn.num << 5 | rd.num, err_text("");
    }
    var opc: u32 = 0;
    if m == "abs" { opc = 8; } else if m == "cnt" { opc = 7; } else if m == "ctz" { opc = 6; }
    else { return 0, str("unknown instruction ", quoted(m)); }
    if ops.len != 2 { return 0, str(m, " expects 2 operands"); }
    let rd, ok1 = gpr_nosp(ops[0]);
    let rn, ok2 = gpr_nosp(ops[1]);
    if !ok1 || !ok2 || rd.is64 != rn.is64 { return fail("bad register operand"); }
    return sf(rd) | 0x5AC00000 | opc << 10 | rn.num << 5 | rd.num, err_text("");
}

// dis_cssc_imm decodes smax, umax, smin and umin of an immediate.
fn dis_cssc_imm(out: u8[>..]&, w: u32) -> u8[>..] {
    let opc = bits(w, 18, 4);
    if bits(w, 29, 2) != 0 || opc > 3 { return unknown_word(w); }
    let names: const u8[:][4] = ["smax", "umax", "smin", "umin"];
    let is64 = bits(w, 31, 1) == 1;
    format(out, names[opc as i64], " ");
    put_reg(out, bits(w, 0, 5), is64, false);
    out.append(", ");
    put_reg(out, bits(w, 5, 5), is64, false);
    let imm = bits(w, 10, 8);
    if (opc & 1) == 0 { format(out, ", #", sext(imm, 8)); } else { format(out, ", #", imm); }
    return ok();
}

// Pointer authentication of data: the 1-source group with bits 20-16
// 00001, sf set. Opcodes 0-7 take Xd, Xn|SP (pacia, pacib, pacda, pacdb,
// autia, autib, autda, autdb); 8-15 their zero-modifier forms, Xd alone
// (Rn all ones); 16 and 17 xpaci and xpacd.
let PAC_NAMES:  const u8[:][8] = ["pacia", "pacib", "pacda", "pacdb", "autia", "autib", "autda", "autdb"];
let PACZ_NAMES: const u8[:][8] = ["paciza", "pacizb", "pacdza", "pacdzb", "autiza", "autizb", "autdza", "autdzb"];

fn encode_pac(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..] {
    if m == "pacga" {
        // pacga Xd, Xn, Xm|SP: the 2-source group's opcode 0xc
        if ops.len != 3 { return fail("pacga expects Xd, Xn, Xm|SP"); }
        let rd, ok1 = gpr_nosp(ops[0]);
        let rn, ok2 = gpr_nosp(ops[1]);
        let rm, ok3 = parse_reg(ops[2]);
        if !ok1 || !ok2 || !ok3 || !rd.is64 || !rn.is64 || !rm.is64 || (rm.num == 31 && !rm.sp) { return fail("bad register operand"); }
        return 0x9AC03000 | rm.num << 16 | rn.num << 5 | rd.num, err_text("");
    }
    var opc: i64 = -1;
    for n, i in PAC_NAMES { if m == n { opc = i; } }
    for n, i in PACZ_NAMES { if m == n { opc = 8 + i; } }
    if m == "xpaci" { opc = 16; } else if m == "xpacd" { opc = 17; }
    if opc < 0 { return 0, str("unknown instruction ", quoted(m)); }
    let two = opc < 8;
    if ops.len != (if two { 2 } else { 1 }) { return 0, str(m, " expects ", if two { "Xd, Xn|SP" } else { "Xd" }); }
    let rd, ok1 = gpr_nosp(ops[0]);
    if !ok1 || !rd.is64 { return fail("bad register operand"); }
    var rn: u32 = 31;
    if two {
        let r, ok2 = parse_reg(ops[1]);
        if !ok2 || !r.is64 || (r.num == 31 && !r.sp) { return fail("bad register operand"); }
        rn = r.num;
    }
    return 0xDAC10000 | (opc as u32) << 10 | rn << 5 | rd.num, err_text("");
}

// dis_pac decodes the data pointer authentication (the 1-source group with
// bits 20-16 00001).
fn dis_pac(out: u8[>..]&, w: u32) -> u8[>..] {
    let opc = bits(w, 10, 6);
    let rn = bits(w, 5, 5);
    let rd = bits(w, 0, 5);
    if bits(w, 31, 1) != 1 || bits(w, 29, 1) != 0 { return unknown_word(w); }
    if opc < 8 {
        format(out, PAC_NAMES[opc as i64], " ");
        put_reg(out, rd, true, false);
        out.append(", ");
        put_reg(out, rn, true, true);
        return ok();
    }
    if rn != 31 { return unknown_word(w); }
    if opc < 16 { format(out, PACZ_NAMES[(opc - 8) as i64], " "); }
    else if opc == 16 { out.append("xpaci "); }
    else if opc == 17 { out.append("xpacd "); }
    else { return unknown_word(w); }
    put_reg(out, rd, true, false);
    return ok();
}

// The authenticating branches: braa, brab, blraa, blrab (Xn, Xm|SP), their
// zero-modifier forms braaz to blrabz (Xn), retaa, retab, eretaa, eretab.
fn encode_pac_branch(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..] {
    var base: u32 = 0;
    var kind = 0; // 0: Xn, Xm|SP; 1: Xn; 2: none
    if m == "braa" { base = 0xD71F0800; }
    else if m == "brab" { base = 0xD71F0C00; }
    else if m == "blraa" { base = 0xD73F0800; }
    else if m == "blrab" { base = 0xD73F0C00; }
    else if m == "braaz" { base = 0xD61F081F; kind = 1; }
    else if m == "brabz" { base = 0xD61F0C1F; kind = 1; }
    else if m == "blraaz" { base = 0xD63F081F; kind = 1; }
    else if m == "blrabz" { base = 0xD63F0C1F; kind = 1; }
    else if m == "retaa" { base = 0xD65F0BFF; kind = 2; }
    else if m == "retab" { base = 0xD65F0FFF; kind = 2; }
    else if m == "eretaa" { base = 0xD69F0BFF; kind = 2; }
    else if m == "eretab" { base = 0xD69F0FFF; kind = 2; }
    else { return 0, str("unknown instruction ", quoted(m)); }
    if ops.len != 2 - kind { return 0, str(m, " expects ", 2 - kind, " operands"); }
    if kind == 2 { return base, err_text(""); }
    let rn, ok = gpr_nosp(ops[0]);
    if !ok || !rn.is64 { return fail("bad register operand"); }
    if kind == 1 { return base | rn.num << 5, err_text(""); }
    let rm, ok2 = parse_reg(ops[1]);
    if !ok2 || !rm.is64 || (rm.num == 31 && !rm.sp) { return fail("bad register operand"); }
    return base | rn.num << 5 | rm.num, err_text("");
}

// dis_pac_branch decodes the authenticating branches: the branch-register
// group (1101011 opc op2 op3 Rn op4) with op3 00001M, A set: opc 1000 braa
// and brab, 1001 blraa and blrab, 0000 and 0001 their zero-modifier forms
// (op4 all ones), 0010 retaa and retab, 0100 eretaa and eretab (Rn and op4
// all ones).
fn dis_pac_branch(out: u8[>..]&, w: u32) -> u8[>..] {
    let opc = bits(w, 21, 4);
    let mb = bits(w, 10, 1);
    let rn = bits(w, 5, 5);
    let rm = bits(w, 0, 5);
    if bits(w, 16, 5) != 31 || bits(w, 11, 5) != 1 { return unknown_word(w); }
    let ab = if mb == 1 { "b" } else { "a" };
    if opc == 2 || opc == 4 {
        if rn != 31 || rm != 31 { return unknown_word(w); }
        format(out, if opc == 2 { "reta" } else { "ereta" }, ab);
        return ok();
    }
    if opc == 0 || opc == 1 {
        if rm != 31 { return unknown_word(w); }
        format(out, if opc == 0 { "bra" } else { "blra" }, ab, "z ");
        put_reg(out, rn, true, false);
        return ok();
    }
    if opc == 8 || opc == 9 {
        format(out, if opc == 8 { "bra" } else { "blra" }, ab, " ");
        put_reg(out, rn, true, false);
        out.append(", ");
        put_reg(out, rm, true, true);
        return ok();
    }
    return unknown_word(w);
}

// Memory tagging's tag arithmetic: irg Xd|SP, Xn|SP{, Xm} (2-source opcode
// 4), gmi Xd, Xn|SP, Xm (5), subp and subps Xd, Xn|SP, Xm|SP (0, S for
// subps); addg and subg Xd|SP, Xn|SP, #uimm6*16, #uimm4.
fn sp_or_reg(s: const u8[:]) -> Reg, bool {
    let r, ok = parse_reg(s);
    if !ok || !r.is64 || (r.num == 31 && !r.sp) { return Reg {}, false; }
    return r, true;
}

fn encode_mte_dp(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..] {
    if m == "addg" || m == "subg" {
        if ops.len != 4 { return 0, str(m, " expects Xd|SP, Xn|SP, #imm, #tag"); }
        let rd, ok1 = sp_or_reg(ops[0]);
        let rn, ok2 = sp_or_reg(ops[1]);
        if !ok1 || !ok2 { return fail("bad register operand"); }
        let off, ok3 = parse_imm(ops[2]);
        let tag, ok4 = parse_imm(ops[3]);
        if !ok3 || off < 0 || off > 1008 || off % 16 != 0 { return fail("offset must be a multiple of 16 in 0..1008"); }
        if !ok4 || tag < 0 || tag > 15 { return fail("tag offset must be 0..15"); }
        let op: u32 = if m == "subg" { 1 } else { 0 };
        return 0x91800000 | op << 30 | ((off / 16) as u32) << 16 | (tag as u32) << 10 | rn.num << 5 | rd.num, err_text("");
    }
    if m == "irg" {
        if ops.len < 2 || ops.len > 3 { return fail("irg expects Xd|SP, Xn|SP{, Xm}"); }
        let rd, ok1 = sp_or_reg(ops[0]);
        let rn, ok2 = sp_or_reg(ops[1]);
        if !ok1 || !ok2 { return fail("bad register operand"); }
        var rm: u32 = 31;
        if ops.len == 3 {
            let r, ok3 = gpr_nosp(ops[2]);
            if !ok3 || !r.is64 { return fail("bad register operand"); }
            rm = r.num;
        }
        return 0x9AC01000 | rm << 16 | rn.num << 5 | rd.num, err_text("");
    }
    if m == "gmi" {
        if ops.len != 3 { return fail("gmi expects Xd, Xn|SP, Xm"); }
        let rd, ok1 = gpr_nosp(ops[0]);
        let rn, ok2 = sp_or_reg(ops[1]);
        let rm, ok3 = gpr_nosp(ops[2]);
        if !ok1 || !ok2 || !ok3 || !rd.is64 || !rm.is64 { return fail("bad register operand"); }
        return 0x9AC01400 | rm.num << 16 | rn.num << 5 | rd.num, err_text("");
    }
    if m == "subp" || m == "subps" {
        if ops.len != 3 { return 0, str(m, " expects Xd, Xn|SP, Xm|SP"); }
        let rd, ok1 = gpr_nosp(ops[0]);
        let rn, ok2 = sp_or_reg(ops[1]);
        let rm, ok3 = sp_or_reg(ops[2]);
        if !ok1 || !ok2 || !ok3 || !rd.is64 { return fail("bad register operand"); }
        let s: u32 = if m == "subps" { 1 } else { 0 };
        return 0x9AC00000 | s << 29 | rm.num << 16 | rn.num << 5 | rd.num, err_text("");
    }
    return 0, str("unknown instruction ", quoted(m));
}

// dis_addg decodes addg and subg (sf 1, S 0, op3 00 in the add/sub
// immediate-with-tags group).
fn dis_addg(out: u8[>..]&, w: u32) -> u8[>..] {
    if bits(w, 31, 1) != 1 || bits(w, 29, 1) != 0 || bits(w, 14, 2) != 0 { return unknown_word(w); }
    format(out, if bits(w, 30, 1) == 1 { "subg " } else { "addg " });
    put_reg(out, bits(w, 0, 5), true, true);
    out.append(", ");
    put_reg(out, bits(w, 5, 5), true, true);
    format(out, ", #", bits(w, 16, 6) * 16, ", #", bits(w, 10, 4));
    return ok();
}

// The flag manipulation: cfinv, xaflag, axflag (msr of PSTATE with op1 0,
// CRm 0, op2 0-2), rmif Xn, #shift, #mask, setf8 and setf16 Wn.
fn encode_flagm(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..] {
    if m == "cfinv" || m == "xaflag" || m == "axflag" {
        if ops.len != 0 { return 0, str(m, " takes no operands"); }
        let op2: u32 = if m == "cfinv" { 0 } else if m == "xaflag" { 1 } else { 2 };
        return 0xD500401F | op2 << 5, err_text("");
    }
    if m == "rmif" {
        if ops.len != 3 { return fail("rmif expects Xn, #shift, #mask"); }
        let rn, ok1 = gpr_nosp(ops[0]);
        let sh, ok2 = parse_imm(ops[1]);
        let mask, ok3 = parse_imm(ops[2]);
        if !ok1 || !rn.is64 { return fail("bad register operand"); }
        if !ok2 || sh < 0 || sh > 63 { return fail("rmif shift must be 0..63"); }
        if !ok3 || mask < 0 || mask > 15 { return fail("rmif mask must be 0..15"); }
        return 0xBA000400 | (sh as u32) << 15 | rn.num << 5 | (mask as u32), err_text("");
    }
    if m == "setf8" || m == "setf16" {
        if ops.len != 1 { return 0, str(m, " expects Wn"); }
        let rn, ok = gpr_nosp(ops[0]);
        if !ok || rn.is64 { return fail("bad register operand"); }
        let sz: u32 = if m == "setf16" { 1 } else { 0 };
        return 0x3A00080D | sz << 14 | rn.num << 5, err_text("");
    }
    return 0, str("unknown instruction ", quoted(m));
}

// dis_flagm decodes rmif, setf8 and setf16 (the carry group's word with
// bits 15-10 not 0).
fn dis_flagm(out: u8[>..]&, w: u32) -> u8[>..] {
    if (w & 0xFFE07C10) == 0xBA000400 {
        out.append("rmif ");
        put_reg(out, bits(w, 5, 5), true, false);
        format(out, ", #", bits(w, 15, 6), ", #", bits(w, 0, 4));
        return ok();
    }
    if (w & 0xFFFFBC1F) == 0x3A00080D {
        format(out, if bits(w, 14, 1) == 1 { "setf16 " } else { "setf8 " });
        put_reg(out, bits(w, 5, 5), false, false);
        return ok();
    }
    return unknown_word(w);
}
