// arm64.advsimd2: the Advanced SIMD groups of two registers and those with an
// immediate, each a table that drives the encoder and the decoder: two
// registers miscellaneous (with the compares against zero, the narrowing
// and lengthening ones, the floating-point roundings, conversions and
// estimates, in single, double and half precision), across lanes, the
// scalar pairwise ones, the shifts by an immediate (and the fixed-point
// conversions), the modified immediates (movi, mvni, orr, bic, fmov), tbl
// and tbx, and dup of an element to a scalar.

namespace arm64;

import std;

// A Misc2 is a mnemonic of the two-register miscellaneous group (0 Q U
// 01110 size 10000 opcode 10 Rn Rd; scalar 01 U 11110; half precision
// with bits 22-17 111100): U, opcode, kind, the vector and scalar masks,
// a (bit 23 of a floating-point one), and whether it has half-precision
// forms.
let M2_SAME = 0;     // Vd.T, Vn.T
let M2_FIXED = 1;    // .8b, .16b, the size a fixed part of the operation (not, rbit)
let M2_PWL = 2;      // pairwise long: Vd.4h from .8b ... .2d from .4s
let M2_NARROW = 3;   // Vd narrow (its upper half for "2") from Vn wide; scalar Bd from Hn ...
let M2_SHLL = 4;     // shll: Vd wide from Vn narrow, #the element's bits
let M2_ZERO = 5;     // Vd.T, Vn.T, #0
let M2_FP = 6;       // Vd, Vn of .2s, .4s, .2d (.4h, .8h); scalar S, D (H)
let M2_FPZERO = 7;   // the same, #0.0
let M2_FCVTN = 8;    // fcvtn: .4h from .4s, .2s from .2d (and "2")
let M2_FCVTL = 9;    // fcvtl: .4s from .4h, .2d from .2s (and "2")
let M2_FCVTXN = 10;  // fcvtxn: .2s from .2d; scalar Sd from Dn
let M2_BFCVTN = 11;  // bfcvtn: .4h from .4s (and "2")
let M2_URECPE = 12;  // urecpe, ursqrte: .2s, .4s
let M2_FRINTTS = 13; // frint32x and kin: .2s, .4s, .2d

struct Misc2 {
    name: u8[..10] = "",
    u:    u32      = 0,
    op:   u32      = 0,
    kind: i64      = 0,
    vm:   u32      = 0,
    sm:   u32      = 0,
    a:    u32      = 0,
    f16:  bool     = false,
}

fn m2(name: const u8[:], u: u32, op: u32, kind: i64, vm: u32, sm: u32) -> Misc2 { Misc2 { name: name, u: u, op: op, kind: kind, vm: vm, sm: sm } }
fn m2f(name: const u8[:], u: u32, op: u32, kind: i64, a: u32, scalar: bool, f16: bool) -> Misc2 {
    Misc2 { name: name, u: u, op: op, kind: kind, vm: 0xB0, sm: if scalar { S_S | S_D } else { 0 }, a: a, f16: f16 }
}

var misc2: Misc2[>..];

fn misc2_table() -> Misc2[>..]& {
    if misc2.len > 0 { return misc2; }
    let t .= misc2;
    t.push(m2("rev64", 0, 0x00, M2_SAME, M_BHS, 0));
    t.push(m2("rev16", 0, 0x01, M2_SAME, M_B, 0));
    t.push(m2("saddlp", 0, 0x02, M2_PWL, M_BHS, 0));
    t.push(m2("suqadd", 0, 0x03, M2_SAME, M_ALL, S_ALL));
    t.push(m2("cls", 0, 0x04, M2_SAME, M_BHS, 0));
    t.push(m2("cnt", 0, 0x05, M2_SAME, M_B, 0));
    t.push(m2("sadalp", 0, 0x06, M2_PWL, M_BHS, 0));
    t.push(m2("sqabs", 0, 0x07, M2_SAME, M_ALL, S_ALL));
    t.push(m2("cmgt", 0, 0x08, M2_ZERO, M_ALL, S_D));
    t.push(m2("cmeq", 0, 0x09, M2_ZERO, M_ALL, S_D));
    t.push(m2("cmlt", 0, 0x0A, M2_ZERO, M_ALL, S_D));
    t.push(m2("abs", 0, 0x0B, M2_SAME, M_ALL, S_D));
    t.push(m2("xtn", 0, 0x12, M2_NARROW, M_BHS, 0));
    t.push(m2("sqxtn", 0, 0x14, M2_NARROW, M_BHS, S_B | S_H | S_S));
    t.push(m2("fcvtn", 0, 0x16, M2_FCVTN, 0, 0));
    t.push(m2("fcvtl", 0, 0x17, M2_FCVTL, 0, 0));
    t.push(Misc2 { name: "bfcvtn", u: 0, op: 0x16, kind: M2_BFCVTN, a: 1 });
    t.push(m2f("frintn", 0, 0x18, M2_FP, 0, false, true));
    t.push(m2f("frintm", 0, 0x19, M2_FP, 0, false, true));
    t.push(m2f("fcvtns", 0, 0x1A, M2_FP, 0, true, true));
    t.push(m2f("fcvtms", 0, 0x1B, M2_FP, 0, true, true));
    t.push(m2f("fcvtas", 0, 0x1C, M2_FP, 0, true, true));
    t.push(m2f("scvtf", 0, 0x1D, M2_FP, 0, true, true));
    t.push(m2f("frint32z", 0, 0x1E, M2_FRINTTS, 0, false, false));
    t.push(m2f("frint64z", 0, 0x1F, M2_FRINTTS, 0, false, false));
    t.push(m2f("fcmgt", 0, 0x0C, M2_FPZERO, 1, true, true));
    t.push(m2f("fcmeq", 0, 0x0D, M2_FPZERO, 1, true, true));
    t.push(m2f("fcmlt", 0, 0x0E, M2_FPZERO, 1, true, true));
    t.push(m2f("fabs", 0, 0x0F, M2_FP, 1, false, true));
    t.push(m2f("frintp", 0, 0x18, M2_FP, 1, false, true));
    t.push(m2f("frintz", 0, 0x19, M2_FP, 1, false, true));
    t.push(m2f("fcvtps", 0, 0x1A, M2_FP, 1, true, true));
    t.push(m2f("fcvtzs", 0, 0x1B, M2_FP, 1, true, true));
    t.push(Misc2 { name: "urecpe", u: 0, op: 0x1C, kind: M2_URECPE, vm: M_S, a: 1 });
    t.push(m2f("frecpe", 0, 0x1D, M2_FP, 1, true, true));
    t.push(Misc2 { name: "frecpx", u: 0, op: 0x1F, kind: M2_FP, vm: 0, sm: S_S | S_D, a: 1, f16: true });
    t.push(m2("rev32", 1, 0x00, M2_SAME, M_BH, 0));
    t.push(m2("uaddlp", 1, 0x02, M2_PWL, M_BHS, 0));
    t.push(m2("usqadd", 1, 0x03, M2_SAME, M_ALL, S_ALL));
    t.push(m2("clz", 1, 0x04, M2_SAME, M_BHS, 0));
    t.push(Misc2 { name: "not", u: 1, op: 0x05, kind: M2_FIXED, vm: M_B, a: 0 });
    t.push(Misc2 { name: "rbit", u: 1, op: 0x05, kind: M2_FIXED, vm: M_B, a: 1 });
    t.push(m2("uadalp", 1, 0x06, M2_PWL, M_BHS, 0));
    t.push(m2("sqneg", 1, 0x07, M2_SAME, M_ALL, S_ALL));
    t.push(m2("cmge", 1, 0x08, M2_ZERO, M_ALL, S_D));
    t.push(m2("cmle", 1, 0x09, M2_ZERO, M_ALL, S_D));
    t.push(m2("neg", 1, 0x0B, M2_SAME, M_ALL, S_D));
    t.push(m2("sqxtun", 1, 0x12, M2_NARROW, M_BHS, S_B | S_H | S_S));
    t.push(m2("shll", 1, 0x13, M2_SHLL, M_BHS, 0));
    t.push(m2("uqxtn", 1, 0x14, M2_NARROW, M_BHS, S_B | S_H | S_S));
    t.push(Misc2 { name: "fcvtxn", u: 1, op: 0x16, kind: M2_FCVTXN, sm: S_S });
    t.push(m2f("frinta", 1, 0x18, M2_FP, 0, false, true));
    t.push(m2f("frintx", 1, 0x19, M2_FP, 0, false, true));
    t.push(m2f("fcvtnu", 1, 0x1A, M2_FP, 0, true, true));
    t.push(m2f("fcvtmu", 1, 0x1B, M2_FP, 0, true, true));
    t.push(m2f("fcvtau", 1, 0x1C, M2_FP, 0, true, true));
    t.push(m2f("ucvtf", 1, 0x1D, M2_FP, 0, true, true));
    t.push(m2f("frint32x", 1, 0x1E, M2_FRINTTS, 0, false, false));
    t.push(m2f("frint64x", 1, 0x1F, M2_FRINTTS, 0, false, false));
    t.push(m2f("fcmge", 1, 0x0C, M2_FPZERO, 1, true, true));
    t.push(m2f("fcmle", 1, 0x0D, M2_FPZERO, 1, true, true));
    t.push(m2f("fneg", 1, 0x0F, M2_FP, 1, false, true));
    t.push(m2f("frinti", 1, 0x19, M2_FP, 1, false, true));
    t.push(m2f("fcvtpu", 1, 0x1A, M2_FP, 1, true, true));
    t.push(m2f("fcvtzu", 1, 0x1B, M2_FP, 1, true, true));
    t.push(Misc2 { name: "ursqrte", u: 1, op: 0x1C, kind: M2_URECPE, vm: M_S, a: 1 });
    t.push(m2f("frsqrte", 1, 0x1D, M2_FP, 1, true, true));
    t.push(m2f("fsqrt", 1, 0x1F, M2_FP, 1, false, true));
    return misc2;
}

// find_misc2 reads a mnemonic of the group, its "2" for the narrowing and
// lengthening ones.
fn find_misc2(m: const u8[:]) -> i64, bool {
    for e, i in misc2_table() {
        if e.name == m { return i, false; }
    }
    if m.len > 1 && m[m.len - 1] == '2' {
        let base = m[..m.len - 1];
        for e, i in misc2_table() {
            if e.name == base && (e.kind == M2_NARROW || e.kind == M2_SHLL || e.kind == M2_FCVTN || e.kind == M2_FCVTL ||
                                  e.kind == M2_FCVTXN || e.kind == M2_BFCVTN) {
                return i, true;
            }
        }
    }
    return -1, false;
}

// is_zero_imm says whether an operand is #0 (with fp, #0.0 as well).
fn is_zero_imm(s: const u8[:], fp: bool) -> bool {
    if fp { return is_fp_zero(s); }
    let v, ok = parse_imm(s);
    return ok && v == 0 && is_imm_operand(s);
}

fn encode_misc2(e: Misc2, two: bool, ops: const u8[:][:]) -> u32, u8[>..], bool {
    let zero = e.kind == M2_ZERO || e.kind == M2_FPZERO;
    let want = if zero || e.kind == M2_SHLL { 3 } else { 2 };
    if ops.len != want { return 0, err_text(""), false; }
    if zero && !is_zero_imm(ops[2], e.kind == M2_FPZERO) { return 0, err_text(""), false; }
    let d, dsz, d_sc = fp_scalar(ops[0]);
    if d_sc {
        let n, nsz, ok2 = fp_scalar(ops[1]);
        if !ok2 || e.sm == 0 || two { return 0, err_text(""), false; }
        if e.kind == M2_NARROW || e.kind == M2_FCVTXN {
            if nsz != dsz + 1 || (e.sm & (1 << dsz)) == 0 { return 0, err_text("scalar sizes: Bd from Hn, Hd from Sn, Sd from Dn"), true; }
            let size: u32 = if e.kind == M2_FCVTXN { 1 } else { dsz };
            return 0x5E200800 | e.u << 29 | size << 22 | e.op << 12 | n << 5 | d, err_text(""), true;
        }
        if nsz != dsz { return 0, err_text("mismatched scalar sizes"), true; }
        if e.kind == M2_FP || e.kind == M2_FPZERO {
            if dsz == 1 && e.f16 { return 0x5E780800 | e.u << 29 | e.a << 23 | e.op << 12 | n << 5 | d, err_text(""), true; }
            if dsz < 2 || dsz > 3 { return 0, err_text("a scalar size this instruction does not take"), true; }
            return 0x5E200800 | e.u << 29 | e.a << 23 | (dsz & 1) << 22 | e.op << 12 | n << 5 | d, err_text(""), true;
        }
        if (e.sm & (1 << dsz)) == 0 { return 0, err_text("a scalar size this instruction does not take"), true; }
        return 0x5E200800 | e.u << 29 | dsz << 22 | e.op << 12 | n << 5 | d, err_text(""), true;
    }
    let q2: u32 = if two { 1 } else { 0 };
    if e.kind == M2_NARROW || e.kind == M2_FCVTN || e.kind == M2_FCVTXN || e.kind == M2_BFCVTN {
        let rd, ok1 = parse_vec_reg(ops[0]);
        let n, wn, ok2 = wide_arr(ops[1]);
        if !ok1 || !ok2 { return 0, err_text(""), false; }
        if rd.q != q2 || wn != rd.size + 1 { return 0, err_text("arrangements: Vd narrow (its upper half for the \"2\" form), Vn wide"), true; }
        var size: u32 = rd.size;
        if e.kind == M2_NARROW {
            if rd.size > 2 { return 0, err_text("invalid arrangement"), true; }
        } else if e.kind == M2_FCVTN {
            if rd.size != 1 && rd.size != 2 { return 0, err_text("fcvtn: .4h from .4s or .2s from .2d"), true; }
            size = rd.size - 1;
        } else if e.kind == M2_FCVTXN {
            if rd.size != 2 { return 0, err_text("fcvtxn: .2s from .2d"), true; }
            size = 1;
        } else {
            if rd.size != 1 { return 0, err_text("bfcvtn: .4h from .4s"), true; }
            size = 2;
        }
        return q2 << 30 | e.u << 29 | 0x0E200800 | size << 22 | e.op << 12 | n << 5 | rd.num, err_text(""), true;
    }
    if e.kind == M2_FCVTL || e.kind == M2_SHLL {
        let d2, wd, ok1 = wide_arr(ops[0]);
        let rn, ok2 = parse_vec_reg(ops[1]);
        if !ok1 || !ok2 { return 0, err_text(""), false; }
        if rn.q != q2 || wd != rn.size + 1 || wd > 3 { return 0, err_text("arrangements: Vd wide, Vn narrow (its upper half for the \"2\" form)"), true; }
        var size: u32 = rn.size;
        if e.kind == M2_FCVTL {
            if rn.size != 1 && rn.size != 2 { return 0, err_text("fcvtl: .4s from .4h or .2d from .2s"), true; }
            size = rn.size - 1;
        } else {
            let sh, oks = parse_imm(ops[2]);
            if !oks || sh != (8 << rn.size) { return 0, str("shll's shift must be #", 8 << rn.size), true; }
        }
        return q2 << 30 | e.u << 29 | 0x0E200800 | size << 22 | e.op << 12 | rn.num << 5 | d2, err_text(""), true;
    }
    if two { return 0, err_text(""), false; }
    if e.kind == M2_PWL {
        let rd, ok1 = parse_vec_reg(ops[0]);
        let rn, ok2 = parse_vec_reg(ops[1]);
        if !ok1 || !ok2 { return 0, err_text(""), false; }
        if rd.q != rn.q || rd.size != rn.size + 1 || rn.size > 2 { return 0, err_text("arrangements: Vd of half as many elements twice the size: .4h from .8b ... .2d from .4s"), true; }
        return rn.q << 30 | e.u << 29 | 0x0E200800 | rn.size << 22 | e.op << 12 | rn.num << 5 | rd.num, err_text(""), true;
    }
    let rd, ok1 = parse_vec_reg(ops[0]);
    let rn, ok2 = parse_vec_reg(ops[1]);
    if !ok1 || !ok2 { return 0, err_text(""), false; }
    if rd.q != rn.q || rd.size != rn.size { return 0, err_text("SIMD arrangement mismatch"), true; }
    if e.kind == M2_FP || e.kind == M2_FPZERO || e.kind == M2_FRINTTS || e.kind == M2_URECPE {
        if rd.size == 1 && e.f16 && e.vm != 0 {
            return rd.q << 30 | e.u << 29 | 0x0E780800 | e.a << 23 | e.op << 12 | rn.num << 5 | rd.num, err_text(""), true;
        }
        if (e.vm & ar_bit(rd)) == 0 { return 0, err_text("invalid arrangement for this instruction"), true; }
        return rd.q << 30 | e.u << 29 | 0x0E200800 | e.a << 23 | (rd.size & 1) << 22 | e.op << 12 | rn.num << 5 | rd.num, err_text(""), true;
    }
    if (e.vm & ar_bit(rd)) == 0 { return 0, err_text("invalid arrangement for this instruction"), true; }
    let size: u32 = if e.kind == M2_FIXED { e.a } else { rd.size };
    return rd.q << 30 | e.u << 29 | 0x0E200800 | size << 22 | e.op << 12 | rn.num << 5 | rd.num, err_text(""), true;
}

// dis_misc2 decodes the two-register miscellaneous group (scalar when sc,
// half precision when fp16).
fn dis_misc2(out: u8[>..]&, w: u32, sc: bool, fp16: bool) -> u8[>..] {
    let q = bits(w, 30, 1);
    let u = bits(w, 29, 1);
    let size = bits(w, 22, 2);
    let op = bits(w, 12, 5);
    let rn = bits(w, 5, 5);
    let rd = bits(w, 0, 5);
    let a = bits(w, 23, 1);
    for e in misc2_table() {
        if e.u != u || e.op != op { continue; }
        let fp = e.kind == M2_FP || e.kind == M2_FPZERO || e.kind == M2_FRINTTS || e.kind == M2_URECPE;
        if fp16 && (!fp || !e.f16) { continue; }
        if fp && e.a != a { continue; }
        if e.kind == M2_FIXED && e.a != size { continue; }
        if e.kind == M2_BFCVTN && size != 2 { continue; }
        if (e.kind == M2_FCVTN || e.kind == M2_FCVTL) && size > 1 { continue; }
        if sc {
            if e.sm == 0 || (fp && fp16 && false) { return unknown_word(w); }
            var dsz: u32 = 0;
            var nsz: u32 = 0;
            if e.kind == M2_NARROW {
                if size > 2 || (e.sm & (1 << size)) == 0 { return unknown_word(w); }
                dsz = size;
                nsz = size + 1;
            } else if e.kind == M2_FCVTXN {
                if size != 1 { return unknown_word(w); }
                dsz = 2;
                nsz = 3;
            } else if fp {
                dsz = if fp16 { 1 } else { 2 | (size & 1) };
                nsz = dsz;
            } else {
                if (e.sm & (1 << size)) == 0 { return unknown_word(w); }
                dsz = size;
                nsz = size;
            }
            format(out, e.name, " ");
            put_scalar(out, rd, dsz);
            out.append(", ");
            put_scalar(out, rn, nsz);
            if e.kind == M2_ZERO { out.append(", #0"); }
            if e.kind == M2_FPZERO { out.append(", #0.0"); }
            return ok();
        }
        if e.kind == M2_NARROW || e.kind == M2_FCVTN || e.kind == M2_FCVTXN || e.kind == M2_BFCVTN {
            var dsize: u32 = size;
            if e.kind == M2_FCVTN { dsize = size + 1; }
            else if e.kind == M2_FCVTXN { if size != 1 { return unknown_word(w); } dsize = 2; }
            else if e.kind == M2_BFCVTN { dsize = 1; }
            else if size > 2 { return unknown_word(w); }
            format(out, e.name, if q == 1 { "2 " } else { " " });
            put_vec(out, rd, q, dsize);
            out.append(", ");
            put_wide(out, rn, dsize);
            return ok();
        }
        if e.kind == M2_FCVTL || e.kind == M2_SHLL {
            var nsize: u32 = size;
            if e.kind == M2_FCVTL { nsize = size + 1; }
            else if size > 2 { return unknown_word(w); }
            format(out, e.name, if q == 1 { "2 " } else { " " });
            put_wide(out, rd, nsize);
            out.append(", ");
            put_vec(out, rn, q, nsize);
            if e.kind == M2_SHLL { format(out, ", #", 8 << nsize); }
            return ok();
        }
        if e.kind == M2_PWL {
            if size > 2 { return unknown_word(w); }
            format(out, e.name, " ");
            put_vec(out, rd, q, size + 1);
            out.append(", ");
            put_vec(out, rn, q, size);
            return ok();
        }
        var asize: u32 = size;
        if fp { asize = if fp16 { 1 } else { 2 | (size & 1) }; }
        else if e.kind == M2_FIXED { asize = 0; }
        if fp16 && e.vm == 0 { return unknown_word(w); }
        if !fp16 && (e.vm & ar_bit(VecReg { q: q, size: asize })) == 0 { return unknown_word(w); }
        format(out, e.name, " ");
        put_vec(out, rd, q, asize);
        out.append(", ");
        put_vec(out, rn, q, asize);
        if e.kind == M2_ZERO { out.append(", #0"); }
        if e.kind == M2_FPZERO { out.append(", #0.0"); }
        return ok();
    }
    return unknown_word(w);
}

// The across-lanes group (0 Q U 01110 size 11000 opcode 10 Rn Rd): a
// scalar of the elements' size (twice it for saddlv, uaddlv) from .8b,
// .16b, .4h, .8h or .4s; the floating-point ones single precision from
// .4s (U 1) or half from .4h, .8h (U 0).
struct Across {
    name: u8[..8] = "",
    u:    u32     = 0,
    op:   u32     = 0,
    long: bool    = false,
    fp:   bool    = false,
    a:    u32     = 0,
}

let ACROSS: const Across[11] = [
    Across { name: "saddlv", u: 0, op: 0x03, long: true }, Across { name: "uaddlv", u: 1, op: 0x03, long: true },
    Across { name: "smaxv", u: 0, op: 0x0A }, Across { name: "umaxv", u: 1, op: 0x0A },
    Across { name: "sminv", u: 0, op: 0x1A }, Across { name: "uminv", u: 1, op: 0x1A },
    Across { name: "addv", u: 0, op: 0x1B },
    Across { name: "fmaxnmv", op: 0x0C, fp: true, a: 0 }, Across { name: "fminnmv", op: 0x0C, fp: true, a: 1 },
    Across { name: "fmaxv", op: 0x0F, fp: true, a: 0 }, Across { name: "fminv", op: 0x0F, fp: true, a: 1 },
];

fn find_across(m: const u8[:]) -> i64 {
    for e, i in ACROSS {
        if e.name == m { return i; }
    }
    return -1;
}

fn encode_across(e: Across, ops: const u8[:][:]) -> u32, u8[>..], bool {
    if ops.len != 2 { return 0, err_text(""), false; }
    let d, dsz, ok1 = fp_scalar(ops[0]);
    let src, ok2 = parse_vec_reg(ops[1]);
    if !ok1 || !ok2 { return 0, err_text(""), false; }
    if e.fp {
        if src.size == 1 && dsz == 1 { return src.q << 30 | 0x0E300800 | e.a << 23 | e.op << 12 | src.num << 5 | d, err_text(""), true; }
        if src.size != 2 || src.q != 1 || dsz != 2 { return 0, err_text("Sd from .4s, or Hd from .4h or .8h"), true; }
        return 0x6E300800 | e.a << 23 | e.op << 12 | src.num << 5 | d, err_text(""), true;
    }
    if src.size == 3 || (src.size == 2 && src.q == 0) { return 0, err_text("invalid arrangement for a reduction"), true; }
    let want: u32 = if e.long { src.size + 1 } else { src.size };
    if dsz != want { return 0, err_text("the destination's size must be the elements' (twice it for a long one)"), true; }
    return src.q << 30 | e.u << 29 | 0x0E300800 | src.size << 22 | e.op << 12 | src.num << 5 | d, err_text(""), true;
}

fn dis_across(out: u8[>..]&, w: u32) -> u8[>..] {
    let q = bits(w, 30, 1);
    let u = bits(w, 29, 1);
    let size = bits(w, 22, 2);
    let op = bits(w, 12, 5);
    for e in ACROSS {
        if e.op != op { continue; }
        if e.fp {
            if e.a != bits(w, 23, 1) || bits(w, 22, 1) != 0 { continue; }
            if u == 1 && q == 0 { return unknown_word(w); }
            format(out, e.name, " ");
            put_scalar(out, bits(w, 0, 5), if u == 1 { 2 } else { 1 });
            out.append(", ");
            put_vec(out, bits(w, 5, 5), q, if u == 1 { 2 } else { 1 });
            return ok();
        }
        if e.u != u { continue; }
        if size == 3 || (size == 2 && q == 0) { return unknown_word(w); }
        format(out, e.name, " ");
        put_scalar(out, bits(w, 0, 5), if e.long { size + 1 } else { size });
        out.append(", ");
        put_vec(out, bits(w, 5, 5), q, size);
        return ok();
    }
    return unknown_word(w);
}

// The scalar pairwise group (01 U 11110 size 11000 opcode 10 Rn Rd): addp
// Dd, Vn.2d; the floating-point ones Sd from .2s, Dd from .2d (U 1) or Hd
// from .2h (U 0).
struct Pairwise {
    name: u8[..8] = "",
    op:   u32     = 0,
    a:    u32     = 0,
}

let PAIRWISE: const Pairwise[5] = [
    Pairwise { name: "fmaxnmp", op: 0x0C, a: 0 }, Pairwise { name: "fminnmp", op: 0x0C, a: 1 },
    Pairwise { name: "faddp", op: 0x0D, a: 0 }, Pairwise { name: "fmaxp", op: 0x0F, a: 0 }, Pairwise { name: "fminp", op: 0x0F, a: 1 },
];

fn encode_pairwise(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..], bool {
    if ops.len != 2 { return 0, err_text(""), false; }
    let d, dsz, ok1 = fp_scalar(ops[0]);
    if !ok1 { return 0, err_text(""), false; }
    if m == "addp" {
        let src, ok2 = parse_vec_reg(ops[1]);
        if !ok2 { return 0, err_text(""), false; }
        if dsz != 3 || src.size != 3 || src.q != 1 { return 0, err_text("addp of a scalar: Dd, Vn.2d"), true; }
        return 0x5EF1B800 | src.num << 5 | d, err_text(""), true;
    }
    for e in PAIRWISE {
        if e.name != m { continue; }
        if dsz == 1 {
            let n, qn, ok2 = half_arr(ops[1], true);
            if !ok2 || qn != 0 { return 0, err_text("Hd from Vn.2h"), true; }
            return 0x5E300800 | e.a << 23 | e.op << 12 | n << 5 | d, err_text(""), true;
        }
        let src, ok2 = parse_vec_reg(ops[1]);
        if !ok2 { return 0, err_text(""), false; }
        if !((dsz == 2 && src.size == 2 && src.q == 0) || (dsz == 3 && src.size == 3 && src.q == 1)) {
            return 0, err_text("Sd from Vn.2s, or Dd from Vn.2d"), true;
        }
        return 0x7E300800 | e.a << 23 | (dsz & 1) << 22 | e.op << 12 | src.num << 5 | d, err_text(""), true;
    }
    return 0, err_text(""), false;
}

fn dis_pairwise(out: u8[>..]&, w: u32) -> u8[>..] {
    let u = bits(w, 29, 1);
    let size = bits(w, 22, 2);
    let op = bits(w, 12, 5);
    if u == 0 && size == 3 && op == 0x1B {
        out.append("addp ");
        put_scalar(out, bits(w, 0, 5), 3);
        format(out, ", v", bits(w, 5, 5), ".2d");
        return ok();
    }
    for e in PAIRWISE {
        if e.op != op || e.a != bits(w, 23, 1) { continue; }
        format(out, e.name, " ");
        if u == 0 {
            if bits(w, 22, 1) != 0 { return unknown_word(w); }
            put_scalar(out, bits(w, 0, 5), 1);
            format(out, ", v", bits(w, 5, 5), ".2h");
            return ok();
        }
        let sz = bits(w, 22, 1);
        put_scalar(out, bits(w, 0, 5), 2 | sz);
        format(out, ", v", bits(w, 5, 5), if sz == 1 { ".2d" } else { ".2s" });
        return ok();
    }
    return unknown_word(w);
}

// A Shift is a mnemonic of the shift-by-immediate group (0 Q U 011110 immh
// immb opcode 1 Rn Rd; scalar 01 U 111110): U, opcode, kind, and the
// scalar sizes it takes. immh:immb holds the element size (its highest set
// bit) and the shift: esize + shift for a left shift, 2 * esize - shift
// for a right one; the narrowing ones by the destination's size, the
// lengthening ones by the source's.
let SH_RIGHT = 0;
let SH_LEFT = 1;
let SH_NARROW = 2;
let SH_LONG = 3;
let SH_FIXED = 4;

struct Shift {
    name: u8[..10] = "",
    u:    u32      = 0,
    op:   u32      = 0,
    kind: i64      = 0,
    sm:   u32      = 0,
}

let SHIFTS: const Shift[28] = [
    Shift { name: "sshr", u: 0, op: 0x00, sm: S_D }, Shift { name: "ssra", u: 0, op: 0x02, sm: S_D },
    Shift { name: "srshr", u: 0, op: 0x04, sm: S_D }, Shift { name: "srsra", u: 0, op: 0x06, sm: S_D },
    Shift { name: "shl", u: 0, op: 0x0A, kind: SH_LEFT, sm: S_D }, Shift { name: "sqshl", u: 0, op: 0x0E, kind: SH_LEFT, sm: S_ALL },
    Shift { name: "shrn", u: 0, op: 0x10, kind: SH_NARROW }, Shift { name: "rshrn", u: 0, op: 0x11, kind: SH_NARROW },
    Shift { name: "sqshrn", u: 0, op: 0x12, kind: SH_NARROW, sm: 7 }, Shift { name: "sqrshrn", u: 0, op: 0x13, kind: SH_NARROW, sm: 7 },
    Shift { name: "sshll", u: 0, op: 0x14, kind: SH_LONG },
    Shift { name: "scvtf", u: 0, op: 0x1C, kind: SH_FIXED, sm: 14 }, Shift { name: "fcvtzs", u: 0, op: 0x1F, kind: SH_FIXED, sm: 14 },
    Shift { name: "ushr", u: 1, op: 0x00, sm: S_D }, Shift { name: "usra", u: 1, op: 0x02, sm: S_D },
    Shift { name: "urshr", u: 1, op: 0x04, sm: S_D }, Shift { name: "ursra", u: 1, op: 0x06, sm: S_D },
    Shift { name: "sri", u: 1, op: 0x08, sm: S_D }, Shift { name: "sli", u: 1, op: 0x0A, kind: SH_LEFT, sm: S_D },
    Shift { name: "sqshlu", u: 1, op: 0x0C, kind: SH_LEFT, sm: S_ALL }, Shift { name: "uqshl", u: 1, op: 0x0E, kind: SH_LEFT, sm: S_ALL },
    Shift { name: "sqshrun", u: 1, op: 0x10, kind: SH_NARROW, sm: 7 }, Shift { name: "sqrshrun", u: 1, op: 0x11, kind: SH_NARROW, sm: 7 },
    Shift { name: "uqshrn", u: 1, op: 0x12, kind: SH_NARROW, sm: 7 }, Shift { name: "uqrshrn", u: 1, op: 0x13, kind: SH_NARROW, sm: 7 },
    Shift { name: "ushll", u: 1, op: 0x14, kind: SH_LONG },
    Shift { name: "ucvtf", u: 1, op: 0x1C, kind: SH_FIXED, sm: 14 }, Shift { name: "fcvtzu", u: 1, op: 0x1F, kind: SH_FIXED, sm: 14 },
];

fn find_shift(m: const u8[:]) -> i64, bool {
    for e, i in SHIFTS {
        if e.name == m { return i, false; }
    }
    if m.len > 1 && m[m.len - 1] == '2' {
        let base = m[..m.len - 1];
        for e, i in SHIFTS {
            if e.name == base && (e.kind == SH_NARROW || e.kind == SH_LONG) { return i, true; }
        }
    }
    return -1, false;
}

// shift_field is immh:immb for an element of sz (0-3) and a shift of the
// kind, and whether the shift is in range.
fn shift_field(kind: i64, sz: u32, shift: i64) -> u32, bool {
    let esize: i64 = 8 << sz;
    if kind == SH_LEFT || kind == SH_LONG {
        if shift < 0 || shift >= esize { return 0, false; }
        return (esize + shift) as u32, true;
    }
    if shift < 1 || shift > esize { return 0, false; }
    return (2 * esize - shift) as u32, true;
}

fn encode_shift(e: Shift, two: bool, ops: const u8[:][:]) -> u32, u8[>..], bool {
    if ops.len != 3 || !is_imm_operand(ops[2]) { return 0, err_text(""), false; }
    let shift, oks = parse_imm(ops[2]);
    if !oks { return 0, err_text("bad shift"), true; }
    let d, dsz, d_sc = fp_scalar(ops[0]);
    if d_sc {
        let n, nsz, ok2 = fp_scalar(ops[1]);
        if !ok2 || e.sm == 0 || two { return 0, err_text(""), false; }
        var sz: u32 = dsz;
        if e.kind == SH_NARROW {
            if nsz != dsz + 1 || (e.sm & (1 << dsz)) == 0 { return 0, err_text("scalar sizes: Bd from Hn, Hd from Sn, Sd from Dn"), true; }
        } else {
            if nsz != dsz || (e.sm & (1 << dsz)) == 0 { return 0, err_text("a scalar size this instruction does not take"), true; }
        }
        let f, okf = shift_field(e.kind, sz, shift);
        if !okf { return 0, err_text("shift out of range"), true; }
        return 0x5F000400 | e.u << 29 | f << 16 | e.op << 11 | n << 5 | d, err_text(""), true;
    }
    let q2: u32 = if two { 1 } else { 0 };
    var q:  u32 = 0;
    var sz: u32 = 0;
    var nd: u32 = 0;
    var nn: u32 = 0;
    if e.kind == SH_NARROW {
        let rd, ok1 = parse_vec_reg(ops[0]);
        let n, wn, ok2 = wide_arr(ops[1]);
        if !ok1 || !ok2 { return 0, err_text(""), false; }
        if rd.q != q2 || wn != rd.size + 1 || rd.size > 2 { return 0, err_text("arrangements: Vd narrow (its upper half for the \"2\" form), Vn wide"), true; }
        q = q2;
        sz = rd.size;
        nd = rd.num;
        nn = n;
    } else if e.kind == SH_LONG {
        let d2, wd, ok1 = wide_arr(ops[0]);
        let rn, ok2 = parse_vec_reg(ops[1]);
        if !ok1 || !ok2 { return 0, err_text(""), false; }
        if rn.q != q2 || wd != rn.size + 1 || rn.size > 2 { return 0, err_text("arrangements: Vd wide, Vn narrow (its upper half for the \"2\" form)"), true; }
        q = q2;
        sz = rn.size;
        nd = d2;
        nn = rn.num;
    } else {
        if two { return 0, err_text(""), false; }
        let rd, ok1 = parse_vec_reg(ops[0]);
        let rn, ok2 = parse_vec_reg(ops[1]);
        if !ok1 || !ok2 { return 0, err_text(""), false; }
        if rd.q != rn.q || rd.size != rn.size { return 0, err_text("SIMD arrangement mismatch"), true; }
        if rd.size == 3 && rd.q == 0 { return 0, err_text("invalid .1d arrangement"), true; }
        if e.kind == SH_FIXED && rd.size == 0 { return 0, err_text("fixed point of .4h, .8h, .2s, .4s or .2d"), true; }
        q = rd.q;
        sz = rd.size;
        nd = rd.num;
        nn = rn.num;
    }
    let f, okf = shift_field(e.kind, sz, shift);
    if !okf { return 0, err_text("shift out of range"), true; }
    return q << 30 | e.u << 29 | 0x0F000400 | f << 16 | e.op << 11 | nn << 5 | nd, err_text(""), true;
}

// dis_shift decodes the shift-by-immediate group (scalar when sc).
fn dis_shift(out: u8[>..]&, w: u32, sc: bool) -> u8[>..] {
    let q = bits(w, 30, 1);
    let u = bits(w, 29, 1);
    let immh = bits(w, 19, 4);
    let immhb = bits(w, 16, 7) as i64;
    let op = bits(w, 11, 5);
    let rn = bits(w, 5, 5);
    let rd = bits(w, 0, 5);
    var sz: u32 = 0;
    var b = immh;
    while b > 1 { sz += 1; b = b >> 1; }
    let esize: i64 = 8 << sz;
    for e in SHIFTS {
        if e.u != u || e.op != op { continue; }
        let shift = if e.kind == SH_LEFT || e.kind == SH_LONG { immhb - esize } else { 2 * esize - immhb };
        if sc {
            if e.kind == SH_NARROW {
                if sz > 2 || (e.sm & (1 << sz)) == 0 { return unknown_word(w); }
            } else if (e.sm & (1 << sz)) == 0 {
                return unknown_word(w);
            }
            format(out, e.name, " ");
            put_scalar(out, rd, sz);
            out.append(", ");
            put_scalar(out, rn, if e.kind == SH_NARROW { sz + 1 } else { sz });
            format(out, ", #", shift);
            return ok();
        }
        if e.kind == SH_NARROW || e.kind == SH_LONG {
            if sz > 2 { return unknown_word(w); }
            format(out, e.name, if q == 1 { "2 " } else { " " });
            if e.kind == SH_NARROW {
                put_vec(out, rd, q, sz);
                out.append(", ");
                put_wide(out, rn, sz);
            } else {
                put_wide(out, rd, sz);
                out.append(", ");
                put_vec(out, rn, q, sz);
            }
            format(out, ", #", shift);
            return ok();
        }
        if (sz == 3 && q == 0) || (e.kind == SH_FIXED && sz == 0) { return unknown_word(w); }
        format(out, e.name, " ");
        put_vec(out, rd, q, sz);
        out.append(", ");
        put_vec(out, rn, q, sz);
        format(out, ", #", shift);
        return ok();
    }
    return unknown_word(w);
}

// The modified immediates (0 Q op 0111100000 abc cmode o2 1 defgh Rd), by
// cmode and op: movi and mvni of bytes shifted left (lsl) or with ones
// shifted in (msl), orr and bic of them, movi of a 64-bit value whose
// bytes are 0x00 or 0xff (Dd, or .2d), fmov of a floating-point immediate.

// imm_2d packs a 64-bit value of bytes 0x00 and 0xff into 8 bits.
fn imm_2d(v: u64) -> u32, bool {
    var imm8: u32 = 0;
    for i in 8 {
        let b = (v >> (8 * i)) & 0xFF;
        if b == 0xFF { imm8 |= 1 << i; }
        else if b != 0 { return 0, false; }
    }
    return imm8, true;
}

fn modimm_word(q: u32, op: u32, cmode: u32, o2: u32, imm8: u32, rd: u32) -> u32 {
    return q << 30 | op << 29 | 0x0F000400 | (imm8 >> 5) << 16 | cmode << 12 | o2 << 11 | (imm8 & 0x1F) << 5 | rd;
}

// encode_modimm encodes movi, mvni, orr, bic and fmov of an immediate.
fn encode_modimm(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..], bool {
    if ops.len < 2 || ops.len > 3 || !is_imm_operand(ops[1]) { return 0, err_text(""), false; }
    if m == "fmov" {
        if ops.len != 2 { return 0, err_text(""), false; }
        let rd, ok = parse_vec_reg(ops[0]);
        if !ok { return 0, err_text(""), false; }
        let imm8, oki = encode_fp_imm(ops[1]);
        if !oki { return 0, str(trim(ops[1]), " is not a floating-point value fmov can encode"), true; }
        if rd.size == 1 { return modimm_word(rd.q, 0, 15, 1, imm8, rd.num), err_text(""), true; }
        if rd.size == 2 { return modimm_word(rd.q, 0, 15, 0, imm8, rd.num), err_text(""), true; }
        if rd.size == 3 && rd.q == 1 { return modimm_word(1, 1, 15, 0, imm8, rd.num), err_text(""), true; }
        return 0, err_text("fmov of a vector immediate: .4h, .8h, .2s, .4s or .2d"), true;
    }
    let d, dsz, d_sc = fp_scalar(ops[0]);
    if d_sc {
        // movi Dd, #imm64
        if m != "movi" || dsz != 3 || ops.len != 2 { return 0, err_text("movi of a scalar: Dd, #imm64"), true; }
        let v, okv = parse_imm(ops[1]);
        let imm8, ok8 = imm_2d(v as! u64);
        if !okv || !ok8 { return 0, err_text("movi's 64-bit immediate: each byte 0x00 or 0xff"), true; }
        return modimm_word(0, 1, 14, 0, imm8, d), err_text(""), true;
    }
    let rd, ok = parse_vec_reg(ops[0]);
    if !ok { return 0, err_text(""), false; }
    let imm, oki = parse_imm(ops[1]);
    if !oki { return 0, str("bad ", m, " immediate"), true; }
    var shift: i64 = 0;
    var msl = false;
    if ops.len == 3 {
        let kw, rest = first_word(ops[2]);
        let s, ok3 = parse_imm(rest);
        let k = low(kw);
        if !ok3 || (k != "lsl" && k != "msl") { return 0, str("bad ", m, " shift"), true; }
        shift = s;
        msl = k == "msl";
    }
    let inv: u32 = if m == "mvni" || m == "bic" { 1 } else { 0 };
    let logical = m == "orr" || m == "bic";
    if rd.size == 3 {
        if m != "movi" || rd.q == 0 || ops.len != 2 { return 0, err_text("a .2d immediate is movi's alone"), true; }
        let imm8, ok8 = imm_2d(imm as! u64);
        if !ok8 { return 0, err_text("movi's 64-bit immediate: each byte 0x00 or 0xff"), true; }
        return modimm_word(1, 1, 14, 0, imm8, rd.num), err_text(""), true;
    }
    if imm < 0 || imm > 0xFF { return 0, err_text("the immediate must be 0..255, shifted"), true; }
    let imm8 = imm as u32;
    if rd.size == 0 {
        if m != "movi" || shift != 0 || msl { return 0, err_text("a byte immediate is movi's, unshifted"), true; }
        return modimm_word(rd.q, 0, 14, 0, imm8, rd.num), err_text(""), true;
    }
    if msl {
        if rd.size != 2 || logical || (shift != 8 && shift != 16) { return 0, err_text("msl is movi's and mvni's, of .2s or .4s, #8 or #16"), true; }
        return modimm_word(rd.q, inv, if shift == 8 { 12 } else { 13 }, 0, imm8, rd.num), err_text(""), true;
    }
    let lo: u32 = if logical { 1 } else { 0 };
    if rd.size == 1 {
        if shift != 0 && shift != 8 { return 0, err_text("a halfword immediate is shifted by lsl #0 or #8"), true; }
        return modimm_word(rd.q, inv, 8 | ((shift / 8) as u32) << 1 | lo, 0, imm8, rd.num), err_text(""), true;
    }
    if shift % 8 != 0 || shift < 0 || shift > 24 { return 0, err_text("a word immediate is shifted by lsl #0, #8, #16 or #24"), true; }
    return modimm_word(rd.q, inv, ((shift / 8) as u32) << 1 | lo, 0, imm8, rd.num), err_text(""), true;
}

fn dis_modimm(out: u8[>..]&, w: u32) -> u8[>..] {
    let q = bits(w, 30, 1);
    let op = bits(w, 29, 1);
    let cmode = bits(w, 12, 4);
    let o2 = bits(w, 11, 1);
    let imm8 = bits(w, 16, 3) << 5 | bits(w, 5, 5);
    let rd = bits(w, 0, 5);
    if cmode == 15 {
        if op == 1 && (q == 0 || o2 == 1) { return unknown_word(w); }
        out.append("fmov ");
        put_vec(out, rd, q, if op == 1 { 3 } else if o2 == 1 { 1 } else { 2 });
        out.append(", ");
        put_fp_imm(out, imm8);
        return ok();
    }
    if o2 != 0 { return unknown_word(w); }
    if cmode == 14 {
        if op == 1 {
            var v: u64 = 0;
            for i in 8 {
                if (imm8 & (1 << i)) != 0 { v = v | ((0xFF as u64) << (8 * i)); }
            }
            out.append("movi ");
            if q == 0 { put_scalar(out, rd, 3); } else { put_vec(out, rd, 1, 3); }
            out.append(", #");
            put_hex(out, v);
            return ok();
        }
        out.append("movi ");
        put_vec(out, rd, q, 0);
        out.append(", #");
        put_hex(out, imm8);
        return ok();
    }
    var size:  u32 = 0;
    var shift: u32 = 0;
    var msl = false;
    var logical = false;
    if (cmode & 0xC) == 0xC { size = 2; msl = true; shift = if (cmode & 1) == 1 { 16 } else { 8 }; }
    else if (cmode & 0xC) == 0x8 { size = 1; shift = ((cmode >> 1) & 1) * 8; logical = (cmode & 1) == 1; }
    else { size = 2; shift = ((cmode >> 1) & 3) * 8; logical = (cmode & 1) == 1; }
    let name = if logical { if op == 1 { "bic " } else { "orr " } } else { if op == 1 { "mvni " } else { "movi " } };
    out.append(name);
    put_vec(out, rd, q, size);
    out.append(", #");
    put_hex(out, imm8);
    if msl { format(out, ", msl #", shift); }
    else if shift != 0 { format(out, ", lsl #", shift); }
    return ok();
}

// tbl and tbx: Vd.8b or .16b, a list of 1 to 4 .16b registers, Vm of Vd's
// arrangement (0 Q 001110 000 Rm 0 len op 00 Rn Rd).
fn encode_tbl(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..], bool {
    if ops.len != 3 { return 0, err_text(""), false; }
    let rd, ok1 = parse_vec_reg(ops[0]);
    let rm, ok3 = parse_vec_reg(ops[2]);
    var regs: VecReg[..4] = [];
    if !ok1 || !ok3 || !parse_reg_list(ops[1], regs) { return 0, err_text(""), false; }
    if rd.size != 0 || rm.size != 0 || rd.q != rm.q || regs[0].size != 0 || regs[0].q != 1 {
        return 0, err_text("tbl and tbx: Vd.8b or .16b, a list of .16b registers, Vm like Vd"), true;
    }
    let op: u32 = if m == "tbx" { 1 } else { 0 };
    return rd.q << 30 | 0x0E000000 | rm.num << 16 | ((regs.len - 1) as u32) << 13 | op << 12 | regs[0].num << 5 | rd.num, err_text(""), true;
}

fn dis_tbl(out: u8[>..]&, w: u32) -> u8[>..] {
    let q = bits(w, 30, 1);
    let n = bits(w, 13, 2) + 1;
    let rn = bits(w, 5, 5);
    format(out, if bits(w, 12, 1) == 1 { "tbx " } else { "tbl " });
    put_vec(out, bits(w, 0, 5), q, 0);
    out.append(", {");
    for i in n {
        if i > 0 { out.append(", "); }
        put_vec(out, (rn + i) % 32, 1, 0);
    }
    out.append("}, ");
    put_vec(out, bits(w, 16, 5), q, 0);
    return ok();
}

// dup of an element to a scalar of its size (01 0 11110000 imm5 0 0000 1
// Rn Rd), which mov also writes.
fn encode_dup_scalar(ops: const u8[:][:]) -> u32, u8[>..], bool {
    if ops.len != 2 { return 0, err_text(""), false; }
    let d, dsz, ok1 = fp_scalar(ops[0]);
    let el, ok2 = parse_vec_elem(ops[1]);
    if !ok1 || !ok2 { return 0, err_text(""), false; }
    if dsz != el.sz_log { return 0, err_text("the scalar's size must be the element's"), true; }
    return 0x5E000400 | elem_imm5(el.sz_log, el.index) << 16 | el.num << 5 | d, err_text(""), true;
}

fn dis_dup_scalar(out: u8[>..]&, w: u32) -> u8[>..] {
    let imm5 = bits(w, 16, 5);
    var sz: u32 = 0;
    while sz < 4 && (imm5 & (1 << sz)) == 0 { sz += 1; }
    if sz > 3 || bits(w, 29, 1) != 0 || bits(w, 11, 4) != 0 { return unknown_word(w); }
    out.append("dup ");
    put_scalar(out, bits(w, 0, 5), sz);
    out.append(", ");
    put_elem(out, bits(w, 5, 5), sz, imm5 >> (sz + 1));
    return ok();
}
