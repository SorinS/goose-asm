// arm64.dataproc: the integer data-processing instructions besides add,
// sub and the logical ones: multiply (3 sources), divide and variable
// shifts (2 sources), the 1-source ones, bitfield moves and extract,
// conditional select, PC-relative addresses, add and subtract with carry,
// conditional compare.

namespace arm64;

import std;

// A multiply's fields: op31 (bits 23-21), o0 (bit 15); widen for the long
// forms (Xd and Xa 64-bit, Wn and Wm 32-bit), high for smulh and umulh (no
// Ra: it is the zero register).
struct MulForm {
    op31:  u32  = 0,
    o0:    u32  = 0,
    widen: bool = false,
    high:  bool = false,
}

fn mul_form(m: const u8[:]) -> MulForm, bool {
    if m == "madd" { return MulForm { op31: 0, o0: 0 }, true; }
    if m == "msub" { return MulForm { op31: 0, o0: 1 }, true; }
    if m == "smaddl" { return MulForm { op31: 1, o0: 0, widen: true }, true; }
    if m == "smsubl" { return MulForm { op31: 1, o0: 1, widen: true }, true; }
    if m == "umaddl" { return MulForm { op31: 5, o0: 0, widen: true }, true; }
    if m == "umsubl" { return MulForm { op31: 5, o0: 1, widen: true }, true; }
    if m == "smulh" { return MulForm { op31: 2, o0: 0, high: true }, true; }
    if m == "umulh" { return MulForm { op31: 6, o0: 0, high: true }, true; }
    return MulForm { .. }, false;
}

fn encode_mul(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..] {
    let f, ok = mul_form(m);
    if !ok { return fail("unknown multiply"); }
    let want = if f.high { 3 } else { 4 };
    if ops.len != want {
        return 0, str(m, " expects ", want, " operands");
    }
    let rd, rn, rm, ok3 = regs3(ops);
    if !ok3 { return fail("bad register operand"); }
    var ra = Reg { num: 31, is64: true };
    if !f.high {
        let r, ok4 = parse_reg(ops[3]);
        if !ok4 { return fail("bad accumulator register"); }
        ra = r;
    }
    if rd.sp || rn.sp || rm.sp || ra.sp { return fail("bad register operand"); }
    // The long and high forms are 64-bit (sf 1); madd and msub take their
    // width from Rd.
    if f.widen {
        if !rd.is64 || rn.is64 || rm.is64 || !ra.is64 { return fail("mismatched register widths"); }
    } else if f.high {
        if !rd.is64 || !rn.is64 || !rm.is64 { return fail("mismatched register widths"); }
    } else if rd.is64 != rn.is64 || rd.is64 != rm.is64 || rd.is64 != ra.is64 {
        return fail("mismatched register widths");
    }
    let sfb: u32 = if f.widen || f.high { 1 << 31 } else { sf(rd) };
    return sfb | 0x1B000000 | f.op31 << 21 | rm.num << 16 | f.o0 << 15 | ra.num << 10 | rn.num << 5 | rd.num, err_text("");
}

// The 2-source instructions' opcode (bits 15-10).
fn dp2_opcode(m: const u8[:]) -> u32, bool {
    if m == "udiv" { return 0x02, true; }
    if m == "sdiv" { return 0x03, true; }
    if m == "lslv" { return 0x08, true; }
    if m == "lsrv" { return 0x09, true; }
    if m == "asrv" { return 0x0A, true; }
    if m == "rorv" { return 0x0B, true; }
    return 0, false;
}

fn encode_dp2(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..] {
    let opcode, ok = dp2_opcode(m);
    if !ok { return fail("unknown 2-source op"); }
    if ops.len != 3 {
        return 0, str(m, " expects 3 operands");
    }
    let rd, rn, rm, ok3 = regs3(ops);
    if !ok3 || rd.sp || rn.sp || rm.sp { return fail("bad register operand"); }
    if rd.is64 != rn.is64 || rd.is64 != rm.is64 { return fail("mismatched register widths"); }
    return sf(rd) | 0x1AC00000 | rm.num << 16 | opcode << 10 | rn.num << 5 | rd.num, err_text("");
}

fn encode_dp1(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len != 2 {
        return 0, str(m, " expects 2 operands");
    }
    let rd, ok1 = parse_reg(ops[0]);
    let rn, ok2 = parse_reg(ops[1]);
    if !ok1 || !ok2 || rd.sp || rn.sp { return fail("bad register operand"); }
    if rd.is64 != rn.is64 { return fail("mismatched register widths"); }
    var opcode: u32 = 0;
    if m == "rbit" { opcode = 0x00; }
    else if m == "rev16" { opcode = 0x01; }
    else if m == "rev32" {
        if !rd.is64 { return fail("rev32 is 64-bit only"); }
        opcode = 0x02;
    }
    // rev's opcode holds the width: 0b10 for 32 bits, 0b11 for 64
    else if m == "rev" { opcode = if rd.is64 { 0x03 } else { 0x02 }; }
    else if m == "clz" { opcode = 0x04; }
    else if m == "cls" { opcode = 0x05; }
    else { return fail("unknown 1-source op"); }
    return sf(rd) | 0x5AC00000 | opcode << 10 | rn.num << 5 | rd.num, err_text("");
}

// sbfm, bfm, ubfm: Rd, Rn, #immr, #imms; N is the register's width.
fn encode_bitfield(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len != 4 {
        return 0, str(m, " expects 4 operands");
    }
    let rd, ok1 = parse_reg(ops[0]);
    let rn, ok2 = parse_reg(ops[1]);
    if !ok1 || !ok2 || rd.sp || rn.sp { return fail("bad register operand"); }
    if rd.is64 != rn.is64 { return fail("mismatched register widths"); }
    let immr, ok3 = parse_imm(ops[2]);
    let imms, ok4 = parse_imm(ops[3]);
    if !ok3 || !ok4 { return fail("bad immediate"); }
    let hi = if rd.is64 { 63 } else { 31 };
    if immr < 0 || immr > hi || imms < 0 || imms > hi { return fail("bitfield immediate out of range"); }
    var opc: u32 = 0;
    if m == "sbfm" { opc = 0; } else if m == "bfm" { opc = 1; } else if m == "ubfm" { opc = 2; } else { return fail("unknown bitfield"); }
    let n: u32 = if rd.is64 { 1 } else { 0 };
    return sf(rd) | opc << 29 | 0x13000000 | n << 22 | (immr as u32) << 16 | (imms as u32) << 10 | rn.num << 5 | rd.num, err_text("");
}

// extr: Rd, Rn, Rm, #lsb.
fn encode_extr(ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len != 4 { return fail("extr expects 4 operands"); }
    let rd, rn, rm, ok3 = regs3(ops);
    if !ok3 || rd.sp || rn.sp || rm.sp { return fail("bad register operand"); }
    if rd.is64 != rn.is64 || rd.is64 != rm.is64 { return fail("mismatched register widths"); }
    let lsb, ok4 = parse_imm(ops[3]);
    let hi = if rd.is64 { 63 } else { 31 };
    if !ok4 || lsb < 0 || lsb > hi { return fail("bad extract lsb"); }
    let n: u32 = if rd.is64 { 1 } else { 0 };
    return sf(rd) | 0x13800000 | n << 22 | rm.num << 16 | (lsb as u32) << 10 | rn.num << 5 | rd.num, err_text("");
}

// csel, csinc, csinv, csneg: op (bit 30) and op2 (bits 11-10).
fn encode_cond_sel(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..] {
    var op:  u32 = 0;
    var op2: u32 = 0;
    if m == "csel" { op = 0; op2 = 0; }
    else if m == "csinc" { op = 0; op2 = 1; }
    else if m == "csinv" { op = 1; op2 = 0; }
    else if m == "csneg" { op = 1; op2 = 1; }
    else { return fail("unknown conditional select"); }
    if ops.len != 4 {
        return 0, str(m, " expects Rd, Rn, Rm, cond");
    }
    let rd, rn, rm, ok3 = regs3(ops);
    if !ok3 || rd.sp || rn.sp || rm.sp { return fail("bad register operand"); }
    if rd.is64 != rn.is64 || rd.is64 != rm.is64 { return fail("mismatched register widths"); }
    let cond, ok = cond_code(ops[3]);
    if !ok {
        return 0, str("unknown condition ", quoted(ops[3]));
    }
    return sf(rd) | op << 30 | 0x1A800000 | rm.num << 16 | cond << 12 | op2 << 10 | rn.num << 5 | rd.num, err_text("");
}

// adr and adrp: Xd and a target. adr's is a byte offset of 21 bits; adrp's
// the distance between 4 KB pages, 21 bits of pages.
fn encode_adr(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len != 2 {
        return 0, str(m, " expects Rd, offset");
    }
    let rd, ok = parse_reg(ops[0]);
    if !ok || !rd.is64 || rd.sp { return fail("adr/adrp destination must be a 64-bit register"); }
    var imm: i64 = 0;
    var op:  u32 = 0;
    if m == "adrp" {
        let v, err = page_offset(ops[1]);
        if err.len > 0 { return 0, err; }
        imm = v;
        op = 1;
    } else {
        let v, err = target_offset(ops[1], R_AARCH64_ADR_PREL_LO21);
        if err.len > 0 { return 0, err; }
        imm = v;
    }
    if imm < -(1 << 20) || imm > (1 << 20) - 1 {
        return 0, str(m, " offset out of range");
    }
    let immlo = ((imm & 3) as u32) << 29;
    let immhi = (((imm >> 2) & 0x7FFFF) as u32) << 5;
    return op << 31 | 0x10000000 | immlo | immhi | rd.num, err_text("");
}

// adc, adcs, sbc, sbcs: three registers.
fn encode_carry(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..] {
    var base: u32 = 0;
    if m == "adc" { base = 0x1A000000; }
    else if m == "adcs" { base = 0x3A000000; }
    else if m == "sbc" { base = 0x5A000000; }
    else if m == "sbcs" { base = 0x7A000000; }
    else { return fail("unknown add/sub-carry"); }
    if ops.len != 3 {
        return 0, str(m, " expects 3 registers");
    }
    let rd, rn, rm, ok3 = regs3(ops);
    if !ok3 || rd.sp || rn.sp || rm.sp { return fail("bad register operand"); }
    if rd.is64 != rn.is64 || rd.is64 != rm.is64 { return fail("mismatched register widths"); }
    return sf(rd) | base | rm.num << 16 | rn.num << 5 | rd.num, err_text("");
}

// ccmp and ccmn: Rn, Rm or #imm5, #nzcv, cond.
fn encode_cond_cmp(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..] {
    var base: u32 = 0;
    if m == "ccmn" { base = 0x3A400000; } else if m == "ccmp" { base = 0x7A400000; } else { return fail("unknown conditional compare"); }
    if ops.len != 4 {
        return 0, str(m, " expects Rn, Rm/#imm, #nzcv, cond");
    }
    let rn, ok = parse_reg(ops[0]);
    if !ok || rn.sp { return fail("bad register operand"); }
    let nzcv, ok2 = parse_imm(ops[2]);
    if !ok2 || nzcv < 0 || nzcv > 15 { return fail("nzcv must be 0..15"); }
    let cond, ok3 = cond_code(ops[3]);
    if !ok3 {
        return 0, str("unknown condition ", quoted(ops[3]));
    }
    let word = sf(rn) | base | cond << 12 | rn.num << 5 | (nzcv as u32);
    if is_imm_operand(ops[1]) {
        let imm, ok4 = parse_imm(ops[1]);
        if !ok4 || imm < 0 || imm > 31 { return fail("ccmp immediate must be 0..31"); }
        return word | 1 << 11 | (imm as u32) << 16, err_text("");
    }
    let rm, ok4 = parse_reg(ops[1]);
    if !ok4 || rm.sp { return fail("bad comparand register"); }
    if rm.is64 != rn.is64 { return fail("mismatched register widths"); }
    return word | rm.num << 16, err_text("");
}
