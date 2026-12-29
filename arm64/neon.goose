// arm64.neon: Advanced SIMD (NEON) over arrangements (v0.8b ... v0.2d):
// three registers of one arrangement (integer and floating point), by
// element, shifts by an immediate, across-lanes reductions, two-register
// miscellaneous ones and conversions, permutes, ext, movi and mvni, dup,
// umov, smov, ins and their mov aliases, and ld1/st1 of 1 to 4 registers.

namespace arm64;

import std;

// A VecReg is vN.<arrangement>: its number, Q (the full 128 bits, 1, or
// the low 64, 0) and the element size (0 b, 1 h, 2 s, 3 d).
struct VecReg {
    num:  u32 = 0,
    q:    u32 = 0,
    size: u32 = 0,
}

// arrangement reads an arrangement suffix: Q, size.
fn arrangement(a: const u8[:]) -> u32, u32, bool {
    if a == "8b" { return 0, 0, true; }
    if a == "16b" { return 1, 0, true; }
    if a == "4h" { return 0, 1, true; }
    if a == "8h" { return 1, 1, true; }
    if a == "2s" { return 0, 2, true; }
    if a == "4s" { return 1, 2, true; }
    if a == "1d" { return 0, 3, true; }
    if a == "2d" { return 1, 3, true; }
    return 0, 0, false;
}

fn parse_vec_reg(s: const u8[:]) -> VecReg, bool {
    let l = low(s);
    let dot = position(l[..], '.');
    if dot < 2 || l[0] != 'v' { return VecReg {}, false; }
    let n, ok = dec_num(l[1..dot]);
    if !ok || n > 31 { return VecReg {}, false; }
    let q, size, ok2 = arrangement(l[dot + 1..]);
    if !ok2 { return VecReg {}, false; }
    return VecReg { num: n as u32, q: q, size: size }, true;
}

// A VecElem is an indexed lane, vN.<t>[index]: its register, the element
// size's log2 (0 b, 1 h, 2 s, 3 d) and the index.
struct VecElem {
    num:    u32 = 0,
    sz_log: u32 = 0,
    index:  u32 = 0,
}

fn parse_vec_elem(s: const u8[:]) -> VecElem, bool {
    let l = low(s);
    let dot = position(l[..], '.');
    let lb = position(l[..], '[');
    if dot < 2 || lb < dot || l[0] != 'v' || l[l.len - 1] != ']' { return VecElem {}, false; }
    let n, ok = dec_num(l[1..dot]);
    if !ok || n > 31 { return VecElem {}, false; }
    let t = l[dot + 1..lb];
    var sz: u32 = 0;
    if t == "b" { sz = 0; } else if t == "h" { sz = 1; } else if t == "s" { sz = 2; } else if t == "d" { sz = 3; } else { return VecElem {}, false; }
    let idx, ok2 = dec_num(trim(l[lb + 1..l.len - 1]));
    if !ok2 || idx >= (16 >> sz) { return VecElem {}, false; }
    return VecElem { num: n as u32, sz_log: sz, index: idx as u32 }, true;
}

fn is_vec_operand(s: const u8[:]) -> bool {
    let v, ok = parse_vec_reg(s);
    if ok { return true; }
    let e, ok2 = parse_vec_elem(s);
    return ok2;
}

// The vector instructions whose first operand may be a general register
// (umov, smov) or a register list (ld1, st1), so they go to the SIMD
// encoder by name.
fn is_simd_only(m: const u8[:]) -> bool {
    return m == "dup" || m == "umov" || m == "smov" || m == "ins" || m == "ld1" || m == "st1" ||
           m == "addv" || m == "smaxv" || m == "umaxv" || m == "sminv" || m == "uminv";
}

fn is_simd_line(m: const u8[:], ops: const u8[:][:]) -> bool {
    if is_simd_only(m) { return true; }
    if ops.len > 0 && is_vec_operand(ops[0]) { return true; }
    // mov Wd, Vn.S[i] and mov Xd, Vn.D[i] are umov
    return m == "mov" && ops.len == 2 && is_vec_operand(ops[1]);
}

// elem_imm5 is the imm5 of an element size and index: the lowest set bit
// marks the size (b ...1, h ..10, s .100, d 1000), the index is above it.
fn elem_imm5(sz_log: u32, index: u32) -> u32 { (index << (sz_log + 1)) | (1 << sz_log) }

// A three-same integer instruction: U, opcode (bits 15-11), a fixed size
// field (-1 for the arrangement's; the logical ones use it as part of the
// opcode and take .8b and .16b only) and the largest element size.
struct Simd3 {
    u:      u32 = 0,
    opcode: u32 = 0,
    fixed:  i64 = -1,
    max:    u32 = 3,
}

fn simd3_op(m: const u8[:]) -> Simd3, bool {
    if m == "add" { return Simd3 { u: 0, opcode: 0x10 }, true; }
    if m == "sub" { return Simd3 { u: 1, opcode: 0x10 }, true; }
    if m == "mul" { return Simd3 { u: 0, opcode: 0x13, max: 2 }, true; }
    if m == "cmgt" { return Simd3 { u: 0, opcode: 0x06 }, true; }
    if m == "cmge" { return Simd3 { u: 0, opcode: 0x07 }, true; }
    if m == "cmhi" { return Simd3 { u: 1, opcode: 0x06 }, true; }
    if m == "cmhs" { return Simd3 { u: 1, opcode: 0x07 }, true; }
    if m == "cmeq" { return Simd3 { u: 1, opcode: 0x11 }, true; }
    if m == "cmtst" { return Simd3 { u: 0, opcode: 0x11 }, true; }
    if m == "addp" { return Simd3 { u: 0, opcode: 0x17 }, true; }
    if m == "smax" { return Simd3 { u: 0, opcode: 0x0C, max: 2 }, true; }
    if m == "umax" { return Simd3 { u: 1, opcode: 0x0C, max: 2 }, true; }
    if m == "smin" { return Simd3 { u: 0, opcode: 0x0D, max: 2 }, true; }
    if m == "umin" { return Simd3 { u: 1, opcode: 0x0D, max: 2 }, true; }
    if m == "smaxp" { return Simd3 { u: 0, opcode: 0x14, max: 2 }, true; }
    if m == "umaxp" { return Simd3 { u: 1, opcode: 0x14, max: 2 }, true; }
    if m == "sminp" { return Simd3 { u: 0, opcode: 0x15, max: 2 }, true; }
    if m == "uminp" { return Simd3 { u: 1, opcode: 0x15, max: 2 }, true; }
    if m == "and" { return Simd3 { u: 0, opcode: 0x03, fixed: 0, max: 0 }, true; }
    if m == "bic" { return Simd3 { u: 0, opcode: 0x03, fixed: 1, max: 0 }, true; }
    if m == "orr" { return Simd3 { u: 0, opcode: 0x03, fixed: 2, max: 0 }, true; }
    if m == "orn" { return Simd3 { u: 0, opcode: 0x03, fixed: 3, max: 0 }, true; }
    if m == "eor" { return Simd3 { u: 1, opcode: 0x03, fixed: 0, max: 0 }, true; }
    return Simd3 { .. }, false;
}

// A three-same floating-point instruction: U, a (bit 23, part of the
// operation) and opcode (bits 15-11); bit 22 is the element size (0
// single, 1 double).
struct Simd3F {
    u:      u32 = 0,
    a:      u32 = 0,
    opcode: u32 = 0,
}

fn simd3f_op(m: const u8[:]) -> Simd3F, bool {
    if m == "fadd" { return Simd3F { u: 0, a: 0, opcode: 0x1A }, true; }
    if m == "fsub" { return Simd3F { u: 0, a: 1, opcode: 0x1A }, true; }
    if m == "fmul" { return Simd3F { u: 1, a: 0, opcode: 0x1B }, true; }
    if m == "fdiv" { return Simd3F { u: 1, a: 0, opcode: 0x1F }, true; }
    if m == "fmax" { return Simd3F { u: 0, a: 0, opcode: 0x1E }, true; }
    if m == "fmin" { return Simd3F { u: 0, a: 1, opcode: 0x1E }, true; }
    if m == "fmaxnm" { return Simd3F { u: 0, a: 0, opcode: 0x18 }, true; }
    if m == "fminnm" { return Simd3F { u: 0, a: 1, opcode: 0x18 }, true; }
    if m == "fcmeq" { return Simd3F { u: 0, a: 0, opcode: 0x1C }, true; }
    if m == "fcmge" { return Simd3F { u: 1, a: 0, opcode: 0x1C }, true; }
    if m == "fcmgt" { return Simd3F { u: 1, a: 1, opcode: 0x1C }, true; }
    if m == "faddp" { return Simd3F { u: 1, a: 0, opcode: 0x1A }, true; }
    if m == "fmaxp" { return Simd3F { u: 1, a: 0, opcode: 0x1E }, true; }
    if m == "fminp" { return Simd3F { u: 1, a: 1, opcode: 0x1E }, true; }
    return Simd3F { .. }, false;
}

// A by-element instruction: U, opcode (bits 15-12), floating point or not.
struct ByElem {
    u:      u32  = 0,
    opcode: u32  = 0,
    fp:     bool = false,
}

fn by_elem_op(m: const u8[:]) -> ByElem, bool {
    if m == "mul" { return ByElem { u: 0, opcode: 0x8 }, true; }
    if m == "mla" { return ByElem { u: 1, opcode: 0x0 }, true; }
    if m == "mls" { return ByElem { u: 1, opcode: 0x4 }, true; }
    if m == "fmul" { return ByElem { u: 0, opcode: 0x9, fp: true }, true; }
    if m == "fmla" { return ByElem { u: 0, opcode: 0x1, fp: true }, true; }
    if m == "fmls" { return ByElem { u: 0, opcode: 0x5, fp: true }, true; }
    return ByElem { .. }, false;
}

// A shift by an immediate: U, opcode (bits 15-11), left or right (whose
// immh:immb are esize + shift and 2*esize - shift).
struct ShiftImm {
    u:      u32  = 0,
    opcode: u32  = 0,
    left:   bool = false,
}

fn shift_imm_op(m: const u8[:]) -> ShiftImm, bool {
    if m == "shl" { return ShiftImm { u: 0, opcode: 0x0A, left: true }, true; }
    if m == "sshr" { return ShiftImm { u: 0, opcode: 0x00 }, true; }
    if m == "ushr" { return ShiftImm { u: 1, opcode: 0x00 }, true; }
    if m == "ssra" { return ShiftImm { u: 0, opcode: 0x02 }, true; }
    if m == "usra" { return ShiftImm { u: 1, opcode: 0x02 }, true; }
    return ShiftImm { .. }, false;
}

// An across-lanes reduction, a two-register miscellaneous instruction and
// a conversion: U and opcode (bits 16-12); byte_only for not and cnt, and
// bit 23 of a conversion.
fn across_op(m: const u8[:]) -> u32, u32, bool {
    if m == "addv" { return 0, 0x1B, true; }
    if m == "smaxv" { return 0, 0x0A, true; }
    if m == "umaxv" { return 1, 0x0A, true; }
    if m == "sminv" { return 0, 0x1A, true; }
    if m == "uminv" { return 1, 0x1A, true; }
    return 0, 0, false;
}

fn misc_op(m: const u8[:]) -> u32, u32, bool, bool {
    if m == "abs" { return 0, 0x0B, false, true; }
    if m == "neg" { return 1, 0x0B, false, true; }
    if m == "cnt" { return 0, 0x05, true, true; }
    if m == "not" { return 1, 0x05, true, true; }
    return 0, 0, false, false;
}

fn cvt_op(m: const u8[:]) -> u32, u32, u32, bool {
    if m == "scvtf" { return 0, 0x1D, 0, true; }
    if m == "ucvtf" { return 1, 0x1D, 0, true; }
    if m == "fcvtzs" { return 0, 0x1B, 1, true; }
    if m == "fcvtzu" { return 1, 0x1B, 1, true; }
    return 0, 0, 0, false;
}

fn permute_op(m: const u8[:]) -> u32, bool {
    if m == "uzp1" { return 1, true; }
    if m == "trn1" { return 2, true; }
    if m == "zip1" { return 3, true; }
    if m == "uzp2" { return 5, true; }
    if m == "trn2" { return 6, true; }
    if m == "zip2" { return 7, true; }
    return 0, false;
}

// encode_simd encodes a vector instruction.
fn encode_simd(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..] {
    // The by-element forms share mnemonics with the three-same ones; an
    // indexed third operand picks them.
    let be, is_be = by_elem_op(m);
    if is_be && ops.len == 3 {
        let e, is_elem = parse_vec_elem(ops[2]);
        if is_elem { return encode_simd_by_elem(be, ops); }
    }
    let s3, is_s3 = simd3_op(m);
    if is_s3 { return encode_simd3(s3, ops); }
    let s3f, is_s3f = simd3f_op(m);
    if is_s3f { return encode_simd3f(s3f, ops); }
    let si, is_si = shift_imm_op(m);
    if is_si { return encode_simd_shift_imm(si, ops); }
    let au, aop, is_a = across_op(m);
    if is_a { return encode_simd_across(au, aop, ops); }
    let mu, mop, byte_only, is_m = misc_op(m);
    if is_m { return encode_simd_misc(mu, mop, byte_only, ops); }
    let cu, cop, c23, is_c = cvt_op(m);
    if is_c { return encode_simd_cvt(cu, cop, c23, ops); }
    let pop, is_p = permute_op(m);
    if is_p { return encode_simd_permute(pop, ops); }
    if m == "ext" { return encode_ext(ops); }
    if m == "movi" || m == "mvni" { return encode_movi(m, ops); }
    if m == "dup" { return encode_dup(ops); }
    if m == "umov" || m == "smov" { return encode_mov_to_gpr(m, ops); }
    if m == "ins" { return encode_ins(ops); }
    if m == "mov" { return encode_simd_mov(ops); }
    if m == "ld1" || m == "st1" { return encode_ld_st1(m, ops); }
    return 0, str("unsupported SIMD op ", quoted(m));
}

// vregs3 reads three vector registers of one arrangement.
fn vregs3(ops: const u8[:][:]) -> VecReg, VecReg, VecReg, u8[>..] {
    if ops.len != 3 { return VecReg {}, VecReg {}, VecReg {}, err_text("expected Vd, Vn, Vm"); }
    let rd, ok1 = parse_vec_reg(ops[0]);
    let rn, ok2 = parse_vec_reg(ops[1]);
    let rm, ok3 = parse_vec_reg(ops[2]);
    if !ok1 || !ok2 || !ok3 { return rd, rn, rm, err_text("bad SIMD register"); }
    if rd.q != rn.q || rd.q != rm.q || rd.size != rn.size || rd.size != rm.size {
        return rd, rn, rm, err_text("SIMD arrangement mismatch");
    }
    return rd, rn, rm, err_text("");
}

fn encode_simd3(op: Simd3, ops: const u8[:][:]) -> u32, u8[>..] {
    let rd, rn, rm, err = vregs3(ops);
    if err.len > 0 { return 0, err; }
    if rd.size > op.max { return fail("element size not allowed for this op"); }
    // 64-bit elements only as the whole vector, .2d; .1d is no arrangement here
    if op.fixed < 0 && rd.size == 3 && rd.q == 0 { return fail("invalid .1d arrangement"); }
    let size: u32 = if op.fixed >= 0 { op.fixed as u32 } else { rd.size };
    return rd.q << 30 | op.u << 29 | 0x0E000000 | size << 22 | 1 << 21 | rm.num << 16 | op.opcode << 11 | 1 << 10 | rn.num << 5 | rd.num, err_text("");
}

fn encode_simd3f(op: Simd3F, ops: const u8[:][:]) -> u32, u8[>..] {
    let rd, rn, rm, err = vregs3(ops);
    if err.len > 0 { return 0, err; }
    // .2s, .4s or .2d
    if rd.size < 2 || (rd.size == 3 && rd.q == 0) { return fail("invalid FP vector arrangement"); }
    let sz = rd.size & 1;
    return rd.q << 30 | op.u << 29 | 0x0E000000 | op.a << 23 | sz << 22 | 1 << 21 | rm.num << 16 | op.opcode << 11 | 1 << 10 | rn.num << 5 | rd.num, err_text("");
}

// encode_simd_by_elem encodes Vd.T, Vn.T, Vm.Ts[index]: the index goes into
// H:L:M and Rm by the element size (h: a 3-bit index and Rm 0-15; s: H:L
// and the 5-bit M:Rm; d: H).
fn encode_simd_by_elem(op: ByElem, ops: const u8[:][:]) -> u32, u8[>..] {
    let rd, ok1 = parse_vec_reg(ops[0]);
    let rn, ok2 = parse_vec_reg(ops[1]);
    let el, ok3 = parse_vec_elem(ops[2]);
    if !ok1 || !ok2 || !ok3 { return fail("bad by-element operands"); }
    if rd.q != rn.q || rd.size != rn.size || rd.size != el.sz_log { return fail("by-element arrangement mismatch"); }
    if op.fp {
        if rd.size != 2 && rd.size != 3 { return fail("FP by-element needs .2s/.4s/.2d"); }
        if rd.size == 3 && rd.q == 0 { return fail("invalid .1d arrangement"); }
    } else if rd.size != 1 && rd.size != 2 {
        return fail("integer by-element needs .4h/.8h/.2s/.4s");
    }
    var l:  u32 = 0;
    var mb: u32 = 0;
    var h:  u32 = 0;
    var rm: u32 = 0;
    if rd.size == 1 {
        if el.num > 15 { return fail("by-element H index register must be v0..v15"); }
        h = (el.index >> 2) & 1;
        l = (el.index >> 1) & 1;
        mb = el.index & 1;
        rm = el.num;
    } else if rd.size == 2 {
        h = (el.index >> 1) & 1;
        l = el.index & 1;
        mb = (el.num >> 4) & 1;
        rm = el.num & 0xF;
    } else {
        h = el.index & 1;
        mb = (el.num >> 4) & 1;
        rm = el.num & 0xF;
    }
    // the floating-point forms keep only bit 22 of the size (0 single, 1 double)
    let size_bits: u32 = if op.fp { 2 | (rd.size & 1) } else { rd.size };
    return rd.q << 30 | op.u << 29 | 0x0F000000 | size_bits << 22 | l << 21 | mb << 20 | rm << 16 | op.opcode << 12 | h << 11 | rn.num << 5 | rd.num, err_text("");
}

fn encode_simd_shift_imm(op: ShiftImm, ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len != 3 { return fail("expected Vd, Vn, #shift"); }
    let rd, ok1 = parse_vec_reg(ops[0]);
    let rn, ok2 = parse_vec_reg(ops[1]);
    let shift, ok3 = parse_imm(ops[2]);
    if !ok1 || !ok2 || !ok3 { return fail("bad shift operands"); }
    if rd.q != rn.q || rd.size != rn.size { return fail("shift arrangement mismatch"); }
    if rd.size == 3 && rd.q == 0 { return fail("invalid .1d arrangement"); }
    let esize: i64 = 8 << rd.size;
    var immhb: i64 = 0;
    if op.left {
        if shift < 0 || shift >= esize {
            return 0, str("left shift ", shift, " out of range [0,", esize, ")");
        }
        immhb = esize + shift;
    } else {
        if shift < 1 || shift > esize {
            return 0, str("right shift ", shift, " out of range [1,", esize, "]");
        }
        immhb = 2 * esize - shift;
    }
    return rd.q << 30 | op.u << 29 | 0x0F000000 | (immhb as u32) << 16 | op.opcode << 11 | 1 << 10 | rn.num << 5 | rd.num, err_text("");
}

// encode_simd_across encodes a reduction, addv Bd, Vn.T: the scalar's width
// is the element's; .8b .16b .4h .8h .4s (not .2s, .2d).
fn encode_simd_across(u: u32, opcode: u32, ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len != 2 { return fail("expected Vd, Vn.T"); }
    let dst, ok1 = parse_fp_reg(ops[0]);
    let src, ok2 = parse_vec_reg(ops[1]);
    if !ok1 || !ok2 { return fail("bad reduction operands"); }
    if src.size == 3 || (src.size == 2 && src.q == 0) { return fail("invalid arrangement for reduction"); }
    if dst.bits != (8 << src.size) { return fail("reduction destination width must match the element size"); }
    return src.q << 30 | u << 29 | 0x0E300000 | src.size << 22 | opcode << 12 | 2 << 10 | src.num << 5 | dst.num, err_text("");
}

fn encode_simd_misc(u: u32, opcode: u32, byte_only: bool, ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len != 2 { return fail("expected Vd.T, Vn.T"); }
    let rd, ok1 = parse_vec_reg(ops[0]);
    let rn, ok2 = parse_vec_reg(ops[1]);
    if !ok1 || !ok2 { return fail("bad SIMD register"); }
    if rd.q != rn.q || rd.size != rn.size { return fail("arrangement mismatch"); }
    if byte_only && rd.size != 0 {
        return 0, str(ops[0], " takes only .8b/.16b");
    }
    if rd.size == 3 && rd.q == 0 { return fail("invalid .1d arrangement"); }
    return rd.q << 30 | u << 29 | 0x0E200000 | rd.size << 22 | opcode << 12 | 2 << 10 | rn.num << 5 | rd.num, err_text("");
}

// encode_simd_cvt encodes scvtf, ucvtf, fcvtzs, fcvtzu over .2s .4s .2d.
fn encode_simd_cvt(u: u32, opcode: u32, b23: u32, ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len != 2 { return fail("expected Vd.T, Vn.T"); }
    let rd, ok1 = parse_vec_reg(ops[0]);
    let rn, ok2 = parse_vec_reg(ops[1]);
    if !ok1 || !ok2 { return fail("bad SIMD register"); }
    if rd.q != rn.q || rd.size != rn.size { return fail("arrangement mismatch"); }
    if rd.size != 2 && rd.size != 3 { return fail("conversion needs .2s/.4s/.2d"); }
    if rd.size == 3 && rd.q == 0 { return fail("invalid .1d arrangement"); }
    let sz = rd.size & 1;
    return rd.q << 30 | u << 29 | 0x0E200000 | b23 << 23 | sz << 22 | opcode << 12 | 2 << 10 | rn.num << 5 | rd.num, err_text("");
}

fn encode_simd_permute(opcode: u32, ops: const u8[:][:]) -> u32, u8[>..] {
    let rd, rn, rm, err = vregs3(ops);
    if err.len > 0 { return 0, err; }
    if rd.size == 3 && rd.q == 0 { return fail("invalid .1d arrangement"); }
    return rd.q << 30 | 0x0E000000 | rd.size << 22 | rm.num << 16 | opcode << 12 | 2 << 10 | rn.num << 5 | rd.num, err_text("");
}

// ext Vd.T, Vn.T, Vm.T, #index: .8b (index 0-7) or .16b (0-15).
fn encode_ext(ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len != 4 { return fail("ext expects Vd, Vn, Vm, #index"); }
    let rd, rn, rm, err = vregs3(ops[..3]);
    if err.len > 0 { return 0, err; }
    let idx, ok = parse_imm(ops[3]);
    if !ok { return fail("bad ext operands"); }
    if rd.size != 0 { return fail("ext requires a common .8b/.16b arrangement"); }
    let width: i64 = 8 << rd.q;
    if idx < 0 || idx >= width {
        return 0, str("ext index ", idx, " out of range [0,", width, ")");
    }
    return rd.q << 30 | 1 << 29 | 0x0E000000 | rm.num << 16 | (idx as u32) << 11 | rn.num << 5 | rd.num, err_text("");
}

// encode_2d_imm packs movi's 64-bit .2d immediate into 8 bits: each byte
// all zeros or all ones, bit i set for byte i 0xff.
fn encode_2d_imm(v: u64) -> u32, bool {
    var imm8: u32 = 0;
    for i in 8 {
        let b = (v >> (8 * i)) & 0xFF;
        if b == 0xFF { imm8 |= 1 << i; }
        else if b != 0 { return 0, false; }
    }
    return imm8, true;
}

// movi and mvni, the modified-immediate forms: bytes (.8b, .16b, movi
// only), halfwords (.4h, .8h, lsl #0 or #8), words (.2s, .4s, lsl #0 to
// #24) and movi's 64-bit .2d. msl and fmov's immediate are not here.
fn encode_movi(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len < 2 || ops.len > 3 {
        return 0, str(m, " expects Vd.T, #imm{, lsl #s}");
    }
    let rd, ok = parse_vec_reg(ops[0]);
    if !ok {
        return 0, str("bad ", m, " destination");
    }
    let imm, ok2 = parse_imm(ops[1]);
    if !ok2 {
        return 0, str("bad ", m, " immediate");
    }
    var shift: i64 = 0;
    if ops.len == 3 {
        let kw, rest = first_word(ops[2]);
        let s, ok3 = parse_imm(rest);
        if low(kw) != "lsl" || !ok3 {
            return 0, str("bad ", m, " shift");
        }
        shift = s;
    }
    let mvni = m == "mvni";
    var op:    u32 = 0;
    var cmode: u32 = 0;
    var imm8:  u32 = 0;
    if rd.size == 0 {
        if mvni || shift != 0 || imm < 0 || imm > 0xFF { return fail("invalid byte immediate"); }
        op = 0;
        cmode = 0xE;
        imm8 = imm as u32;
    } else if rd.size == 1 {
        if (shift != 0 && shift != 8) || imm < 0 || imm > 0xFF { return fail("invalid halfword immediate"); }
        cmode = 0x8 | ((shift / 8) as u32) << 1;
        imm8 = imm as u32;
        op = if mvni { 1 } else { 0 };
    } else if rd.size == 2 {
        if shift % 8 != 0 || shift < 0 || shift > 24 || imm < 0 || imm > 0xFF { return fail("invalid word immediate"); }
        cmode = ((shift / 8) as u32) << 1;
        imm8 = imm as u32;
        op = if mvni { 1 } else { 0 };
    } else {
        if mvni || rd.q == 0 || shift != 0 { return fail("invalid .2d immediate form"); }
        let v, ok4 = encode_2d_imm(imm as! u64);
        if !ok4 {
            var e: u8[>..] = [];
            e.append("movi .2d immediate ");
            hex_u64(e, imm as! u64);
            e.append(": each byte must be 0x00 or 0xff");
            return 0, e;
        }
        imm8 = v;
        op = 1;
        cmode = 0xE;
    }
    let abc = imm8 >> 5;
    let defgh = imm8 & 0x1F;
    return rd.q << 30 | op << 29 | 0x0F000000 | abc << 16 | cmode << 12 | 1 << 10 | defgh << 5 | rd.num, err_text("");
}

// dup Vd.T, Rn (general) and dup Vd.T, Vn.Ts[index] (element).
fn encode_dup(ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len != 2 { return fail("dup expects two operands"); }
    let rd, ok = parse_vec_reg(ops[0]);
    if !ok { return fail("dup needs a vector destination"); }
    if rd.size == 3 && rd.q == 0 { return fail("invalid .1d arrangement"); }
    let el, is_elem = parse_vec_elem(ops[1]);
    if is_elem {
        if rd.size != el.sz_log { return fail("dup element size mismatch"); }
        return rd.q << 30 | 0x0E000400 | elem_imm5(el.sz_log, el.index) << 16 | el.num << 5 | rd.num, err_text("");
    }
    let g, ok2 = parse_reg(ops[1]);
    if !ok2 || g.sp { return fail("bad dup source"); }
    // a W register for b, h and s elements, an X for d
    if g.is64 != (rd.size == 3) { return fail("dup source width mismatch"); }
    return rd.q << 30 | 0x0E000C00 | elem_imm5(rd.size, 0) << 16 | g.num << 5 | rd.num, err_text("");
}

// umov (zero-extending) and smov (sign-extending) of a lane to a general
// register: umov a b, h or s lane to Wd or a d lane to Xd; smov a b or h
// lane to Wd, or b, h or s to Xd.
fn encode_mov_to_gpr(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len != 2 {
        return 0, str(m, " expects two operands");
    }
    let g, ok1 = parse_reg(ops[0]);
    let el, ok2 = parse_vec_elem(ops[1]);
    if !ok1 || !ok2 || g.sp {
        return 0, str("bad ", m, " operands");
    }
    let q: u32 = if g.is64 { 1 } else { 0 };
    var imm4: u32 = 0;
    if m == "umov" {
        imm4 = 7;
        if !((!g.is64 && el.sz_log <= 2) || (g.is64 && el.sz_log == 3)) { return fail("invalid umov width"); }
    } else {
        imm4 = 5;
        let max_sz: u32 = if g.is64 { 2 } else { 1 };
        if el.sz_log > max_sz { return fail("invalid smov width"); }
    }
    return q << 30 | 0x0E000000 | elem_imm5(el.sz_log, el.index) << 16 | imm4 << 11 | 1 << 10 | el.num << 5 | g.num, err_text("");
}

// ins Vd.Ts[index], Rn (general) and ins Vd.Ts[i1], Vn.Ts[i2] (element).
fn encode_ins(ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len != 2 { return fail("ins expects two operands"); }
    let dst, ok = parse_vec_elem(ops[0]);
    if !ok { return fail("ins needs Vd.Ts[index]"); }
    let imm5 = elem_imm5(dst.sz_log, dst.index);
    let src, is_elem = parse_vec_elem(ops[1]);
    if is_elem {
        if src.sz_log != dst.sz_log { return fail("ins element size mismatch"); }
        let imm4 = src.index << dst.sz_log;
        return 1 << 30 | 1 << 29 | 0x0E000000 | imm5 << 16 | imm4 << 11 | 1 << 10 | src.num << 5 | dst.num, err_text("");
    }
    let g, ok2 = parse_reg(ops[1]);
    if !ok2 || g.sp { return fail("bad ins source"); }
    if g.is64 != (dst.sz_log == 3) { return fail("ins source width mismatch"); }
    return 1 << 30 | 0x0E000000 | imm5 << 16 | 3 << 11 | 1 << 10 | g.num << 5 | dst.num, err_text("");
}

// The vector mov aliases: mov Vd.T, Vn.T is orr Vd.T, Vn.T, Vn.T (.8b,
// .16b); mov Vd.Ts[i], Rn and Vd.Ts[i], Vn.Ts[j] are ins; mov Wd, Vn.S[i]
// and Xd, Vn.D[i] are umov.
fn encode_simd_mov(ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len != 2 { return fail("mov expects two operands"); }
    let d_el, d_is_el = parse_vec_elem(ops[0]);
    if d_is_el { return encode_ins(ops); }
    let rd, d_is_reg = parse_vec_reg(ops[0]);
    if d_is_reg {
        let rn, ok = parse_vec_reg(ops[1]);
        if !ok || rn.q != rd.q || rn.size != rd.size || rd.size != 0 { return fail("bad mov operands"); }
        return rd.q << 30 | 0x0E000000 | 2 << 22 | 1 << 21 | rn.num << 16 | 3 << 11 | 1 << 10 | rn.num << 5 | rd.num, err_text("");
    }
    let el, ok = parse_vec_elem(ops[1]);
    if !ok || el.sz_log < 2 { return fail("bad mov operands"); }
    return encode_mov_to_gpr("umov", ops);
}

// parse_reg_list reads a register list, {v0.16b, v1.16b, ...} or
// {v0.16b-v3.16b}: 1 to 4 registers of one arrangement, consecutive
// (modulo 32).
fn parse_reg_list(s: const u8[:], regs: VecReg[..4]&) -> bool {
    regs.clear();
    let t = trim(s);
    if t.len < 2 || t[0] != '{' || t[t.len - 1] != '}' { return false; }
    let body = trim(t[1..t.len - 1]);
    let dash = position(body, '-');
    if dash >= 0 {
        let a, ok1 = parse_vec_reg(body[..dash]);
        let b, ok2 = parse_vec_reg(body[dash + 1..]);
        if !ok1 || !ok2 || a.q != b.q || a.size != b.size { return false; }
        let n = ((b.num + 32 - a.num) % 32) as i64 + 1;
        if n > 4 { return false; }
        for i in n { regs.push(VecReg { num: (a.num + i as u32) % 32, q: a.q, size: a.size }); }
        return true;
    }
    for part in split(body, ',') {
        let r, ok = parse_vec_reg(part);
        if !ok || regs.len == 4 { return false; }
        regs.push(r);
    }
    if regs.len < 1 { return false; }
    for i in 1..regs.len {
        if regs[i].q != regs[0].q || regs[i].size != regs[0].size { return false; }
        if regs[i].num != (regs[0].num + i as u32) % 32 { return false; }
    }
    return true;
}

// ld1 and st1 of 1 to 4 consecutive registers (multiple structures): no
// offset, or post-index by the transfer size or by a register.
fn encode_ld_st1(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len < 2 || ops.len > 3 {
        return 0, str(m, " expects {list}, [Xn]{, #imm|Xm}");
    }
    var regs: VecReg[..4] = [];
    if !parse_reg_list(ops[0], regs) {
        return 0, str("bad register list ", quoted(ops[0]));
    }
    let opcode: u32 = if regs.len == 1 { 7 } else if regs.len == 2 { 10 } else if regs.len == 3 { 6 } else { 2 };
    let first = regs[0];
    let inner, okb = bracketed(ops[1]);
    let base, okr = is_base(inner);
    if !okb || !okr {
        return 0, str(m, " needs a [Xn] base, got ", quoted(ops[1]));
    }
    let l: u32 = if m == "ld1" { 1 } else { 0 };
    let w = first.q << 30 | 0x0C000000 | l << 22 | opcode << 12 | first.size << 10 | base.num << 5 | first.num;
    if ops.len == 2 { return w, err_text(""); }
    // post-index: bit 23, and Rm 31 for the immediate (the transfer size)
    let total: i64 = (8 << first.q) * regs.len;
    if is_imm_operand(ops[2]) {
        let imm, ok = parse_imm(ops[2]);
        if !ok || imm != total {
            return 0, str(m, " post-index immediate must be ", total);
        }
        return w | 1 << 23 | 0x1F << 16, err_text("");
    }
    let rm, ok = parse_reg(ops[2]);
    if !ok || !rm.is64 || rm.num == 31 {
        return 0, str("bad ", m, " post-index operand ", quoted(ops[2]));
    }
    return w | 1 << 23 | rm.num << 16, err_text("");
}
