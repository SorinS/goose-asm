// arm64.fp: scalar floating point over the SIMD&FP registers (the B, H, S,
// D and Q views of v0-v31): arithmetic with 1, 2 and 3 sources, moves,
// conversions, compares, conditional compare and select. Half precision
// (H registers) needs the FP16 extension, which the sweep turns on.

namespace arm64;

import std;

// An FpReg is a scalar SIMD&FP register: its number and width in bits (8 b,
// 16 h, 32 s, 64 d, 128 q).
struct FpReg {
    num:  u32 = 0,
    bits: i64 = 0,
}

fn parse_fp_reg(s: const u8[:]) -> FpReg, bool {
    let l = low(s);
    if l.len < 2 { return FpReg {}, false; }
    var bits = 0;
    let c = l[0];
    if c == 'b' { bits = 8; }
    else if c == 'h' { bits = 16; }
    else if c == 's' { bits = 32; }
    else if c == 'd' { bits = 64; }
    else if c == 'q' { bits = 128; }
    else { return FpReg {}, false; }
    let n, ok = dec_num(l[1..]);
    if !ok || n > 31 { return FpReg {}, false; }
    return FpReg { num: n as u32, bits: bits }, true;
}

// fp_type is the 2-bit ftype of a width: S 00, D 01, H 11.
fn fp_type(bits: i64) -> u32, bool {
    if bits == 32 { return 0, true; }
    if bits == 64 { return 1, true; }
    if bits == 16 { return 3, true; }
    return 0, false;
}

// The 2-source opcodes (bits 15-12) and the 1-source ones (bits 20-15).
fn fp_arith2(m: const u8[:]) -> u32, bool {
    let names: const u8[:][9] = ["fmul", "fdiv", "fadd", "fsub", "fmax", "fmin", "fmaxnm", "fminnm", "fnmul"];
    for n, i in names { if m == n { return i as u32, true; } }
    return 0, false;
}

let FP_ARITH1_NAMES: const u8[:][16] = ["fmov", "fabs", "fneg", "fsqrt", "", "", "", "",
                                        "frintn", "frintp", "frintm", "frintz", "frinta", "", "frintx", "frinti"];

fn fp_arith1(m: const u8[:]) -> u32, bool {
    for n, i in FP_ARITH1_NAMES { if n.len > 0 && m == n { return i as u32, true; } }
    return 0, false;
}

fn encode_fp(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..] {
    let op2, is2 = fp_arith2(m);
    if is2 { return encode_fp_arith2(op2, ops); }
    if m == "fmov" { return encode_fmov(ops); }
    let op1, is1 = fp_arith1(m);
    if is1 { return encode_fp_arith1(op1, ops); }
    if m == "fcvt" { return encode_fcvt(ops); }
    if m == "scvtf" || m == "ucvtf" || m == "fcvtzs" || m == "fcvtzu" { return encode_fcvt_int(m, ops); }
    if m == "fcmp" || m == "fcmpe" { return encode_fcmp(m, ops); }
    if m == "fccmp" || m == "fccmpe" { return encode_fccmp(m, ops); }
    if m == "fcsel" { return encode_fcsel(ops); }
    if m == "fmadd" || m == "fmsub" || m == "fnmadd" || m == "fnmsub" { return encode_fp_arith3(m, ops); }
    return 0, str("unsupported scalar-FP op ", quoted(m));
}

// fp_regs reads n FP registers of one width (H, S or D): the registers,
// the ftype, and whether they read.
fn fp_regs(ops: const u8[:][:], n: i64, regs: FpReg[..4]&) -> u32, bool {
    regs.clear();
    for i in n {
        let r, ok = parse_fp_reg(ops[i]);
        if !ok { return 0, false; }
        if i > 0 && r.bits != regs[0].bits { return 0, false; }
        regs.push(r);
    }
    let t, ok = fp_type(regs[0].bits);
    return t, ok;
}

fn encode_fp_arith2(opcode: u32, ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len != 3 { return fail("expected Rd, Rn, Rm"); }
    var r: FpReg[..4] = [];
    let ftype, ok = fp_regs(ops, 3, r);
    if !ok { return fail("bad FP register or size mismatch"); }
    return 0x1E200800 | ftype << 22 | r[2].num << 16 | opcode << 12 | r[1].num << 5 | r[0].num, err_text("");
}

fn encode_fp_arith1(opcode: u32, ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len != 2 { return fail("expected Rd, Rn"); }
    var r: FpReg[..4] = [];
    let ftype, ok = fp_regs(ops, 2, r);
    if !ok { return fail("bad FP register or size mismatch"); }
    return 0x1E204000 | ftype << 22 | opcode << 15 | r[1].num << 5 | r[0].num, err_text("");
}

// fmadd, fmsub, fnmadd, fnmsub: Rd, Rn, Rm, Ra; o1 (bit 21) and o0 (bit
// 15) name the negations.
fn encode_fp_arith3(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len != 4 { return fail("expected Rd, Rn, Rm, Ra"); }
    var r: FpReg[..4] = [];
    let ftype, ok = fp_regs(ops, 4, r);
    if !ok { return fail("bad FP register or size mismatch"); }
    let o1: u32 = if m == "fnmadd" || m == "fnmsub" { 1 } else { 0 };
    let o0: u32 = if m == "fmsub" || m == "fnmsub" { 1 } else { 0 };
    return 0x1F000000 | ftype << 22 | o1 << 21 | r[2].num << 16 | o0 << 15 | r[3].num << 10 | r[1].num << 5 | r[0].num, err_text("");
}

// fcvt converts between precisions: the opcode holds the destination's
// type, ftype the source's.
fn encode_fcvt(ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len != 2 { return fail("fcvt expects Rd, Rn"); }
    let rd, ok1 = parse_fp_reg(ops[0]);
    let rn, ok2 = parse_fp_reg(ops[1]);
    if !ok1 || !ok2 || rd.bits == rn.bits { return fail("bad fcvt operands"); }
    let src, ok3 = fp_type(rn.bits);
    if !ok3 { return fail("bad fcvt source size"); }
    let dst, ok4 = fp_type(rd.bits);
    if !ok4 { return fail("bad fcvt dest size"); }
    let opcode: u32 = 4 | dst;
    return 0x1E204000 | src << 22 | opcode << 15 | rn.num << 5 | rd.num, err_text("");
}

// scvtf, ucvtf (an FP register from a general one) and fcvtzs, fcvtzu (the
// other way, rounding toward zero).
fn encode_fcvt_int(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len != 2 {
        return 0, str(m, " expects two operands");
    }
    var opcode: u32 = 0;
    var rmode:  u32 = 0;
    if m == "scvtf" { opcode = 2; rmode = 0; }
    else if m == "ucvtf" { opcode = 3; rmode = 0; }
    else if m == "fcvtzs" { opcode = 0; rmode = 3; }
    else { opcode = 1; rmode = 3; }
    let to_fp = m == "scvtf" || m == "ucvtf";
    let fp, okf = parse_fp_reg(ops[if to_fp { 0 } else { 1 }]);
    let g, okg = parse_reg(ops[if to_fp { 1 } else { 0 }]);
    if !okf || !okg || g.sp {
        return 0, str("bad ", m, " operands");
    }
    let ftype, ok = fp_type(fp.bits);
    if !ok {
        return 0, str("bad FP size for ", m);
    }
    let sfb: u32 = if g.is64 { 1 } else { 0 };
    let rn = if to_fp { g.num } else { fp.num };
    let rd = if to_fp { fp.num } else { g.num };
    return sfb << 31 | 0x1E200000 | ftype << 22 | rmode << 19 | opcode << 16 | rn << 5 | rd, err_text("");
}

// is_fp_zero says whether an operand is the literal #0.0 (or #0) fcmp takes.
fn is_fp_zero(s: const u8[:]) -> bool {
    var t = trim(s);
    if t.len > 0 && t[0] == '#' { t = trim(t[1..]); }
    return t == "0.0" || t == "0" || t == "0.0e0" || t == "0e0";
}

// fcmp and fcmpe: two registers, or one and #0.0.
fn encode_fcmp(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len != 2 {
        return 0, str(m, " expects two operands");
    }
    let rn, ok = parse_fp_reg(ops[0]);
    if !ok { return fail("bad FP register"); }
    let ftype, ok2 = fp_type(rn.bits);
    if !ok2 { return fail("bad FP size"); }
    // opcode2: cmp 00000, cmp #0.0 01000, cmpe 10000, cmpe #0.0 11000
    var opcode2: u32 = if m == "fcmpe" { 16 } else { 0 };
    var rm:      u32 = 0;
    if is_fp_zero(ops[1]) {
        opcode2 |= 8;
    } else {
        let r, ok3 = parse_fp_reg(ops[1]);
        if !ok3 || r.bits != rn.bits { return fail("bad fcmp comparand"); }
        rm = r.num;
    }
    return 0x1E202000 | ftype << 22 | rm << 16 | rn.num << 5 | opcode2, err_text("");
}

// fccmp and fccmpe: Rn, Rm, #nzcv, cond.
fn encode_fccmp(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len != 4 {
        return 0, str(m, " expects Rn, Rm, #nzcv, cond");
    }
    var r: FpReg[..4] = [];
    let ftype, ok = fp_regs(ops, 2, r);
    if !ok { return fail("bad FP register or size mismatch"); }
    let nzcv, ok2 = parse_imm(ops[2]);
    if !ok2 || nzcv < 0 || nzcv > 15 { return fail("nzcv must be 0..15"); }
    let cond, ok3 = cond_code(ops[3]);
    if !ok3 {
        return 0, str("unknown condition ", quoted(ops[3]));
    }
    let op: u32 = if m == "fccmpe" { 1 } else { 0 };
    return 0x1E200400 | ftype << 22 | r[1].num << 16 | cond << 12 | r[0].num << 5 | op << 4 | (nzcv as u32), err_text("");
}

fn encode_fcsel(ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len != 4 { return fail("fcsel expects Rd, Rn, Rm, cond"); }
    var r: FpReg[..4] = [];
    let ftype, ok = fp_regs(ops, 3, r);
    let cond, ok2 = cond_code(ops[3]);
    if !ok || !ok2 { return fail("bad fcsel operands"); }
    return 0x1E200C00 | ftype << 22 | r[2].num << 16 | cond << 12 | r[1].num << 5 | r[0].num, err_text("");
}

// fmov: register to register (1-source opcode 0), and between an FP
// register and a general one (S and W, D and X, H and either).
fn encode_fmov(ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len != 2 { return fail("fmov expects two operands"); }
    let rd, rd_fp = parse_fp_reg(ops[0]);
    let rn, rn_fp = parse_fp_reg(ops[1]);
    if rd_fp && rn_fp {
        let ftype, ok = fp_type(rd.bits);
        if !ok || rd.bits != rn.bits { return fail("fmov reg size mismatch"); }
        return 0x1E204000 | ftype << 22 | rn.num << 5 | rd.num, err_text("");
    }
    if rd_fp {
        // a general register to an FP one: opcode 111
        let g, ok = parse_reg(ops[1]);
        if !ok || g.sp { return fail("bad GPR operand"); }
        let ftype, sfb, ok2 = fp_mov_gpr(rd.bits, g.is64);
        if !ok2 { return fail("fmov GPR/FP width mismatch"); }
        return sfb << 31 | 0x1E000000 | ftype << 22 | 1 << 21 | 7 << 16 | g.num << 5 | rd.num, err_text("");
    }
    if rn_fp {
        // an FP register to a general one: opcode 110
        let g, ok = parse_reg(ops[0]);
        if !ok || g.sp { return fail("bad GPR operand"); }
        let ftype, sfb, ok2 = fp_mov_gpr(rn.bits, g.is64);
        if !ok2 { return fail("fmov GPR/FP width mismatch"); }
        return sfb << 31 | 0x1E000000 | ftype << 22 | 1 << 21 | 6 << 16 | rn.num << 5 | g.num, err_text("");
    }
    return fail("fmov immediate not yet supported");
}

// fp_mov_gpr is the ftype and sf of an fmov between a general register and
// an FP one: S and W, D and X, H and W or X.
fn fp_mov_gpr(bits: i64, gpr64: bool) -> u32, u32, bool {
    if bits == 32 && !gpr64 { return 0, 0, true; }
    if bits == 64 && gpr64 { return 1, 1, true; }
    if bits == 16 { return 3, if gpr64 { 1 } else { 0 }, true; }
    return 0, 0, false;
}
