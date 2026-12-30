// arm64.fp: scalar floating point over the SIMD&FP registers (the B, H, S,
// D and Q views of v0-v31): arithmetic with 1, 2 and 3 sources, moves and
// immediates, conversions (between precisions, to and from integers and
// fixed point, with each rounding, fjcvtzs, bfcvt), the frint roundings,
// compares, conditional compare and select. Half precision (H registers)
// needs the FP16 extension, which the sweep turns on.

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

// The 1-source opcodes by number: 4-7 are fcvt (and 6 bfcvt), 16-19 the
// frint32 and frint64 roundings, which take S and D registers alone.
let FP_ARITH1_NAMES: const u8[:][20] = ["fmov", "fabs", "fneg", "fsqrt", "", "", "", "",
                                        "frintn", "frintp", "frintm", "frintz", "frinta", "", "frintx", "frinti",
                                        "frint32z", "frint32x", "frint64z", "frint64x"];

fn fp_arith1(m: const u8[:]) -> u32, bool {
    for n, i in FP_ARITH1_NAMES { if n.len > 0 && m == n { return i as u32, true; } }
    return 0, false;
}

// The conversions between floating point and integer registers: rmode
// (bits 20-19) and opcode (bits 18-16) by mnemonic. scvtf and ucvtf go
// to floating point; the others to an integer register, rounding to
// nearest (n, ties to even), up (p), down (m), toward zero (z) or to
// nearest with ties away (a), signed (s) or not (u).
fn fcvt_int_op(m: const u8[:]) -> u32, u32, bool {
    if m == "scvtf" { return 0, 2, true; }
    if m == "ucvtf" { return 0, 3, true; }
    if m == "fcvtns" { return 0, 0, true; }
    if m == "fcvtnu" { return 0, 1, true; }
    if m == "fcvtas" { return 0, 4, true; }
    if m == "fcvtau" { return 0, 5, true; }
    if m == "fcvtps" { return 1, 0, true; }
    if m == "fcvtpu" { return 1, 1, true; }
    if m == "fcvtms" { return 2, 0, true; }
    if m == "fcvtmu" { return 2, 1, true; }
    if m == "fcvtzs" { return 3, 0, true; }
    if m == "fcvtzu" { return 3, 1, true; }
    return 0, 0, false;
}

fn fcvt_int_name(rmode: u32, opcode: u32) -> const u8[:] {
    let names: const u8[:][12] = ["scvtf", "ucvtf", "fcvtns", "fcvtnu", "fcvtas", "fcvtau", "fcvtps", "fcvtpu",
                                  "fcvtms", "fcvtmu", "fcvtzs", "fcvtzu"];
    for n in names {
        let r, o, ok = fcvt_int_op(n);
        if r == rmode && o == opcode { return n; }
    }
    return "";
}

// The floating-point immediates of fmov: imm8 abcdefgh is
// (-1)^a * 2^e * (16 + efgh) / 16, e = cd + 1 when b is 0 and cd - 3 when it
// is 1, so -3 to 4: 0.125 to 31 in magnitude, the same 256 values in H, S
// and D. fp_imm_value is the value times 128, an integer, and its sign.
fn fp_imm_value(imm8: u32) -> i64, bool {
    let b = (imm8 >> 6) & 1;
    let cd = ((imm8 >> 4) & 3) as i64;
    let e = if b == 0 { cd + 1 } else { cd - 3 };
    let frac = (16 + (imm8 & 15)) as i64;
    // value * 128 = (16 + efgh) * 2^(e + 3)
    return frac << (e + 3), (imm8 & 0x80) != 0;
}

// encode_fp_imm reads an fmov immediate, a decimal number (correctly
// rounded to a double, which every encodable value is exactly): its imm8.
fn encode_fp_imm(s: const u8[:]) -> u32, bool {
    var t = trim(s);
    if t.len > 0 && t[0] == '#' { t = trim(t[1..]); }
    if t.len == 0 { return 0, false; }
    // a number written in hexadecimal would be its bits for GNU as and an
    // error for llvm-mc: refused
    if t.len > 2 && t[0] == '0' && (t[1] == 'x' || t[1] == 'X') { return 0, false; }
    if t.len > 3 && t[0] == '-' && t[1] == '0' && (t[2] == 'x' || t[2] == 'X') { return 0, false; }
    let v, ok = parse_flt(t);
    if !ok { return 0, false; }
    for k in 256 {
        let n, neg = fp_imm_value(k as u32);
        let x = (n as f64) / 128.0;
        if (if neg { 0.0 - x } else { x }) == v { return k as u32, true; }
    }
    return 0, false;
}

// put_fp_imm writes an fmov immediate exactly, as a decimal with at least
// one digit after the point: #1.0, #-0.1328125.
fn put_fp_imm(out: u8[>..]&, imm8: u32) {
    let n, neg = fp_imm_value(imm8);
    out.push('#');
    if neg { out.push('-'); }
    format(out, n / 128);
    out.push('.');
    var r = n % 128;
    if r == 0 { out.push('0'); return; }
    while r != 0 {
        r = r * 10;
        out.push(('0' + r / 128) as u8);
        r = r % 128;
    }
}

fn encode_fp(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..] {
    let op2, is2 = fp_arith2(m);
    if is2 { return encode_fp_arith2(op2, ops); }
    if m == "fmov" { return encode_fmov(ops); }
    let op1, is1 = fp_arith1(m);
    if is1 { return encode_fp_arith1(op1, ops); }
    if m == "fcvt" { return encode_fcvt(ops); }
    if m == "bfcvt" { return encode_bfcvt(ops); }
    if m == "fjcvtzs" { return encode_fjcvtzs(ops); }
    let cr, co, is_cvt = fcvt_int_op(m);
    if is_cvt { return encode_fcvt_int(m, ops); }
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
    // frint32 and frint64 take S and D alone
    if opcode >= 16 && ftype == 3 { return fail("frint32 and frint64 take S or D registers"); }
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

// scvtf, ucvtf (an FP register from a general one) and the fcvt*s and
// fcvt*u roundings (the other way); scvtf, ucvtf, fcvtzs and fcvtzu also
// to and from fixed point, #fbits the bits after the point (1-32 for a W
// register, 1-64 for an X), whose scale field is 64 - fbits.
fn encode_fcvt_int(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len != 2 && ops.len != 3 {
        return 0, str(m, " expects two operands, or three with #fbits");
    }
    let rmode, opcode, okc = fcvt_int_op(m);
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
    if ops.len == 3 {
        if !(to_fp || rmode == 3) { return 0, str(m, " has no fixed-point form"); }
        let fbits, ok3 = parse_imm(ops[2]);
        let max: i64 = if g.is64 { 64 } else { 32 };
        if !ok3 || fbits < 1 || fbits > max { return 0, str("fixed-point bits must be 1..", max); }
        return sfb << 31 | 0x1E000000 | ftype << 22 | rmode << 19 | opcode << 16 | ((64 - fbits) as u32) << 10 | rn << 5 | rd, err_text("");
    }
    return sfb << 31 | 0x1E200000 | ftype << 22 | rmode << 19 | opcode << 16 | rn << 5 | rd, err_text("");
}

// fjcvtzs Wd, Dn: the JavaScript conversion, a double to a W register.
fn encode_fjcvtzs(ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len != 2 { return fail("fjcvtzs expects Wd, Dn"); }
    let rd, ok1 = parse_reg(ops[0]);
    let rn, ok2 = parse_fp_reg(ops[1]);
    if !ok1 || rd.sp || rd.is64 || !ok2 || rn.bits != 64 { return fail("bad fjcvtzs operands"); }
    return 0x1E7E0000 | rn.num << 5 | rd.num, err_text("");
}

// bfcvt Hd, Sn: a single to a bfloat16 (the 1-source opcode 6 with
// ftype 01).
fn encode_bfcvt(ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len != 2 { return fail("bfcvt expects Hd, Sn"); }
    let rd, ok1 = parse_fp_reg(ops[0]);
    let rn, ok2 = parse_fp_reg(ops[1]);
    if !ok1 || !ok2 || rd.bits != 16 || rn.bits != 32 { return fail("bad bfcvt operands"); }
    return 0x1E634000 | rn.num << 5 | rd.num, err_text("");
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

// fmov: register to register (1-source opcode 0), between an FP register
// and a general one (S and W, D and X, H and either), between an X
// register and the top half of a vector (V.D[1]), and an FP register
// from an immediate (#0.0 is the zero register's, as llvm-mc takes it).
fn encode_fmov(ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len != 2 { return fail("fmov expects two operands"); }
    let de, d_el = parse_vec_elem(ops[0]);
    let se, s_el = parse_vec_elem(ops[1]);
    if d_el || s_el {
        // fmov Vd.D[1], Xn (opcode 111) and fmov Xd, Vn.D[1] (110): sf 1,
        // ftype 10, rmode 01
        let e = if d_el { de } else { se };
        if e.sz_log != 3 || e.index != 1 { return fail("fmov of a vector element is of V.D[1]"); }
        let g, okg = parse_reg(ops[if d_el { 1 } else { 0 }]);
        if !okg || g.sp || !g.is64 || (d_el && s_el) { return fail("bad fmov operands"); }
        let op: u32 = if d_el { 7 } else { 6 };
        return 0x9EA80000 | op << 16 | (if d_el { g.num } else { e.num }) << 5 | (if d_el { e.num } else { g.num }), err_text("");
    }
    let rd, rd_fp = parse_fp_reg(ops[0]);
    let rn, rn_fp = parse_fp_reg(ops[1]);
    if rd_fp && !rn_fp && is_imm_operand(ops[1]) {
        let ftype, okt = fp_type(rd.bits);
        if !okt { return fail("bad FP register"); }
        if is_fp_zero(ops[1]) {
            // fmov Rd, #0.0 is fmov Rd, wzr or xzr
            let sfb: u32 = if rd.bits == 64 { 1 } else { 0 };
            return sfb << 31 | 0x1E000000 | ftype << 22 | 1 << 21 | 7 << 16 | 31 << 5 | rd.num, err_text("");
        }
        let imm8, ok = encode_fp_imm(ops[1]);
        if !ok { return 0, str(trim(ops[1]), " is not a floating-point value fmov can encode"); }
        return 0x1E201000 | ftype << 22 | imm8 << 13 | rd.num, err_text("");
    }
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
    return fail("bad fmov operands");
}

// fp_mov_gpr is the ftype and sf of an fmov between a general register and
// an FP one: S and W, D and X, H and W or X.
fn fp_mov_gpr(bits: i64, gpr64: bool) -> u32, u32, bool {
    if bits == 32 && !gpr64 { return 0, 0, true; }
    if bits == 64 && gpr64 { return 1, 1, true; }
    if bits == 16 { return 3, if gpr64 { 1 } else { 0 }, true; }
    return 0, 0, false;
}
