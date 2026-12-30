// arm64.advsimd: Advanced SIMD by encoding group, each a table that drives
// both the encoder and the decoder, so that every word the assembler
// writes reads back as its text: three registers of one arrangement
// (three same, with its floating-point and half-precision forms, and the
// extra group of the dot products, sqrdmlah and the complex numbers),
// three of two arrangements (three different: the long, wide and narrow
// forms, pmull), and by element. advsimd2.goose has the two-register groups,
// the shifts by an immediate, the modified immediates and tbl.
//
// An arrangement is numbered size*2 + Q: 0 8b, 1 16b, 2 4h, 3 8h, 4 2s,
// 5 4s, 6 1d, 7 2d; a mask has a bit per arrangement a form takes. A
// scalar form's mask has a bit per size: 1 b, 2 h, 4 s, 8 d.

namespace arm64;

import std;

let M_BHS = 0x3F;   // 8b to 4s
let M_ALL = 0xBF;   // and 2d (1d is no arrangement of these)
let M_HS = 0x3C;    // 4h to 4s
let M_B = 0x03;     // 8b, 16b
let M_BH = 0x0F;    // 8b to 8h
let M_S = 0x30;     // 2s, 4s
let S_B = 1;
let S_H = 2;
let S_S = 4;
let S_D = 8;
let S_ALL = 15;
let S_HS = 6;

fn ar_of(v: VecReg) -> i64 { v.size * 2 + v.q }
fn ar_bit(v: VecReg) -> u32 { 1 << ar_of(v) }

// sz_of_bits is a scalar register's size, 0 b to 3 d (4 for q).
fn sz_of_bits(bits: i64) -> u32 { if bits == 8 { 0 } else if bits == 16 { 1 } else if bits == 32 { 2 } else if bits == 64 { 3 } else { 4 } }

// fp_scalar reads Bn, Hn, Sn, Dn or Qn: its number and size 0-4.
fn fp_scalar(s: const u8[:]) -> u32, u32, bool {
    let r, ok = parse_fp_reg(s);
    if !ok { return 0, 0, false; }
    return r.num, sz_of_bits(r.bits), true;
}

fn is_fp_scalar(s: const u8[:]) -> bool {
    let n, sz, ok = fp_scalar(s);
    return ok;
}

let SCALAR_LETTERS: const u8[:][5] = ["b", "h", "s", "d", "q"];

fn put_scalar(out: u8[>..]&, n: u32, sz: u32) { format(out, SCALAR_LETTERS[sz as i64], n); }

// A Same3 is a mnemonic of the three-same group (0 Q U 01110 size 1 Rm
// opcode 1 Rn Rd, and its scalar 01 U 11110): U, opcode, the vector and
// scalar masks, and its kind: K3_INT (size from the arrangement), K3_LOGIC
// (size a fixed part of the operation, a; .8b and .16b), K3_FP (a in bit
// 23, the precision in bit 22: .2s, .4s, .2d, and S and D when sm is set;
// with f16 also .4h, .8h and H in the half-precision group, 0 Q U 01110 a
// 10 Rm 00 opcode<2:0> 1), K3_FHM (fmlal and kin: bits 23-22 a:0, Vd.2s or
// .4s from .2h or .4h).
let K3_INT = 0;
let K3_LOGIC = 1;
let K3_FP = 2;
let K3_FHM = 3;

struct Same3 {
    name: u8[..10] = "",
    u:    u32      = 0,
    op:   u32      = 0,
    vm:   u32      = 0,
    sm:   u32      = 0,
    kind: i64      = 0,
    a:    u32      = 0,
    f16:  bool     = false,
}

fn s3(name: const u8[:], u: u32, op: u32, vm: u32, sm: u32) -> Same3 { Same3 { name: name, u: u, op: op, vm: vm, sm: sm } }
fn s3l(name: const u8[:], u: u32, a: u32) -> Same3 { Same3 { name: name, u: u, op: 3, vm: M_B, kind: K3_LOGIC, a: a } }
fn s3f(name: const u8[:], u: u32, a: u32, op: u32, scalar: bool, f16: bool) -> Same3 {
    Same3 { name: name, u: u, op: op, vm: 0xB0, sm: if scalar { S_S | S_D } else { 0 }, kind: K3_FP, a: a, f16: f16 }
}

var same3: Same3[>..];

fn same3_table() -> Same3[>..]& {
    if same3.len > 0 { return same3; }
    let t .= same3;
    t.push(s3("shadd", 0, 0x00, M_BHS, 0));
    t.push(s3("sqadd", 0, 0x01, M_ALL, S_ALL));
    t.push(s3("srhadd", 0, 0x02, M_BHS, 0));
    t.push(s3("shsub", 0, 0x04, M_BHS, 0));
    t.push(s3("sqsub", 0, 0x05, M_ALL, S_ALL));
    t.push(s3("cmgt", 0, 0x06, M_ALL, S_D));
    t.push(s3("cmge", 0, 0x07, M_ALL, S_D));
    t.push(s3("sshl", 0, 0x08, M_ALL, S_D));
    t.push(s3("sqshl", 0, 0x09, M_ALL, S_ALL));
    t.push(s3("srshl", 0, 0x0A, M_ALL, S_D));
    t.push(s3("sqrshl", 0, 0x0B, M_ALL, S_ALL));
    t.push(s3("smax", 0, 0x0C, M_BHS, 0));
    t.push(s3("smin", 0, 0x0D, M_BHS, 0));
    t.push(s3("sabd", 0, 0x0E, M_BHS, 0));
    t.push(s3("saba", 0, 0x0F, M_BHS, 0));
    t.push(s3("add", 0, 0x10, M_ALL, S_D));
    t.push(s3("cmtst", 0, 0x11, M_ALL, S_D));
    t.push(s3("mla", 0, 0x12, M_BHS, 0));
    t.push(s3("mul", 0, 0x13, M_BHS, 0));
    t.push(s3("smaxp", 0, 0x14, M_BHS, 0));
    t.push(s3("sminp", 0, 0x15, M_BHS, 0));
    t.push(s3("sqdmulh", 0, 0x16, M_HS, S_HS));
    t.push(s3("addp", 0, 0x17, M_ALL, 0));
    t.push(s3("uhadd", 1, 0x00, M_BHS, 0));
    t.push(s3("uqadd", 1, 0x01, M_ALL, S_ALL));
    t.push(s3("urhadd", 1, 0x02, M_BHS, 0));
    t.push(s3("uhsub", 1, 0x04, M_BHS, 0));
    t.push(s3("uqsub", 1, 0x05, M_ALL, S_ALL));
    t.push(s3("cmhi", 1, 0x06, M_ALL, S_D));
    t.push(s3("cmhs", 1, 0x07, M_ALL, S_D));
    t.push(s3("ushl", 1, 0x08, M_ALL, S_D));
    t.push(s3("uqshl", 1, 0x09, M_ALL, S_ALL));
    t.push(s3("urshl", 1, 0x0A, M_ALL, S_D));
    t.push(s3("uqrshl", 1, 0x0B, M_ALL, S_ALL));
    t.push(s3("umax", 1, 0x0C, M_BHS, 0));
    t.push(s3("umin", 1, 0x0D, M_BHS, 0));
    t.push(s3("uabd", 1, 0x0E, M_BHS, 0));
    t.push(s3("uaba", 1, 0x0F, M_BHS, 0));
    t.push(s3("sub", 1, 0x10, M_ALL, S_D));
    t.push(s3("cmeq", 1, 0x11, M_ALL, S_D));
    t.push(s3("mls", 1, 0x12, M_BHS, 0));
    t.push(s3("pmul", 1, 0x13, M_B, 0));
    t.push(s3("umaxp", 1, 0x14, M_BHS, 0));
    t.push(s3("uminp", 1, 0x15, M_BHS, 0));
    t.push(s3("sqrdmulh", 1, 0x16, M_HS, S_HS));
    t.push(s3l("and", 0, 0));
    t.push(s3l("bic", 0, 1));
    t.push(s3l("orr", 0, 2));
    t.push(s3l("orn", 0, 3));
    t.push(s3l("eor", 1, 0));
    t.push(s3l("bsl", 1, 1));
    t.push(s3l("bit", 1, 2));
    t.push(s3l("bif", 1, 3));
    t.push(s3f("fmaxnm", 0, 0, 0x18, false, true));
    t.push(s3f("fmla", 0, 0, 0x19, false, true));
    t.push(s3f("fadd", 0, 0, 0x1A, false, true));
    t.push(s3f("fmulx", 0, 0, 0x1B, true, true));
    t.push(s3f("fcmeq", 0, 0, 0x1C, true, true));
    t.push(s3f("fmax", 0, 0, 0x1E, false, true));
    t.push(s3f("frecps", 0, 0, 0x1F, true, true));
    t.push(s3f("fminnm", 0, 1, 0x18, false, true));
    t.push(s3f("fmls", 0, 1, 0x19, false, true));
    t.push(s3f("fsub", 0, 1, 0x1A, false, true));
    t.push(s3f("fmin", 0, 1, 0x1E, false, true));
    t.push(s3f("frsqrts", 0, 1, 0x1F, true, true));
    t.push(s3f("fmaxnmp", 1, 0, 0x18, false, true));
    t.push(s3f("faddp", 1, 0, 0x1A, false, true));
    t.push(s3f("fmul", 1, 0, 0x1B, false, true));
    t.push(s3f("fcmge", 1, 0, 0x1C, true, true));
    t.push(s3f("facge", 1, 0, 0x1D, true, true));
    t.push(s3f("fmaxp", 1, 0, 0x1E, false, true));
    t.push(s3f("fdiv", 1, 0, 0x1F, false, true));
    t.push(s3f("fminnmp", 1, 1, 0x18, false, true));
    t.push(s3f("fabd", 1, 1, 0x1A, true, true));
    t.push(s3f("fcmgt", 1, 1, 0x1C, true, true));
    t.push(s3f("facgt", 1, 1, 0x1D, true, true));
    t.push(s3f("fminp", 1, 1, 0x1E, false, true));
    t.push(Same3 { name: "fmlal", u: 0, op: 0x1D, kind: K3_FHM, a: 0 });
    t.push(Same3 { name: "fmlsl", u: 0, op: 0x1D, kind: K3_FHM, a: 1 });
    t.push(Same3 { name: "fmlal2", u: 1, op: 0x19, kind: K3_FHM, a: 0 });
    t.push(Same3 { name: "fmlsl2", u: 1, op: 0x19, kind: K3_FHM, a: 1 });
    return same3;
}

fn find_same3(m: const u8[:]) -> i64 {
    for e, i in same3_table() {
        if e.name == m { return i; }
    }
    return -1;
}

// half_arr reads vN.2h or vN.4h (fmlal's sources, a half-precision pair's
// faddp): the register and Q.
fn half_arr(s: const u8[:], allow2h: bool) -> u32, u32, bool {
    let l = low(s);
    let dot = position(l[..], '.');
    if dot < 2 || l[0] != 'v' { return 0, 0, false; }
    let n, ok = dec_num(l[1..dot]);
    if !ok || n > 31 { return 0, 0, false; }
    let t = l[dot + 1..];
    if t == "2h" && allow2h { return n as u32, 0, true; }
    if t == "4h" { return n as u32, 1, true; }
    return 0, 0, false;
}

// encode_same3 encodes a three-same instruction: vectors of one
// arrangement, or scalars of one size. matched says the operands have
// this group's shape (when not, another group may take them).
fn encode_same3(e: Same3, ops: const u8[:][:]) -> u32, u8[>..], bool {
    if ops.len != 3 { return 0, err_text(""), false; }
    if e.kind == K3_FHM {
        let rd, ok1 = parse_vec_reg(ops[0]);
        let rn, qn, ok2 = half_arr(ops[1], true);
        let rm, qm, ok3 = half_arr(ops[2], true);
        if !ok1 || !ok2 || !ok3 { return 0, err_text(""), false; }
        if rd.size != 2 || rd.q != qn || qn != qm { return 0, err_text("fmlal and kin: Vd.2s, Vn.2h, Vm.2h or Vd.4s, Vn.4h, Vm.4h"), true; }
        return rd.q << 30 | e.u << 29 | 0x0E200400 | e.a << 23 | rm << 16 | e.op << 11 | rn << 5 | rd.num, err_text(""), true;
    }
    let d, dsz, d_sc = fp_scalar(ops[0]);
    if d_sc {
        let n, nsz, ok2 = fp_scalar(ops[1]);
        let mm, msz, ok3 = fp_scalar(ops[2]);
        if !ok2 || !ok3 || e.sm == 0 { return 0, err_text(""), false; }
        if nsz != dsz || msz != dsz || dsz > 3 { return 0, err_text("mismatched scalar sizes"), true; }
        if e.kind == K3_FP {
            if dsz == 1 && e.f16 { return 0x5E400400 | e.u << 29 | e.a << 23 | mm << 16 | (e.op & 7) << 11 | n << 5 | d, err_text(""), true; }
            if dsz < 2 { return 0, err_text("a scalar size this instruction does not take"), true; }
            return 0x5E200400 | e.u << 29 | e.a << 23 | (dsz & 1) << 22 | mm << 16 | e.op << 11 | n << 5 | d, err_text(""), true;
        }
        if (e.sm & (1 << dsz)) == 0 { return 0, err_text("a scalar size this instruction does not take"), true; }
        return 0x5E200400 | e.u << 29 | dsz << 22 | mm << 16 | e.op << 11 | n << 5 | d, err_text(""), true;
    }
    let rd, ok1 = parse_vec_reg(ops[0]);
    let rn, ok2 = parse_vec_reg(ops[1]);
    let rm, ok3 = parse_vec_reg(ops[2]);
    if !ok1 || !ok2 || !ok3 { return 0, err_text(""), false; }
    if rd.q != rn.q || rd.q != rm.q || rd.size != rn.size || rd.size != rm.size { return 0, err_text("SIMD arrangement mismatch"), true; }
    if e.kind == K3_FP {
        if rd.size == 1 && e.f16 {
            return rd.q << 30 | e.u << 29 | 0x0E400400 | e.a << 23 | rm.num << 16 | (e.op & 7) << 11 | rn.num << 5 | rd.num, err_text(""), true;
        }
        if (e.vm & ar_bit(rd)) == 0 { return 0, err_text("invalid arrangement for this instruction"), true; }
        return rd.q << 30 | e.u << 29 | 0x0E200400 | e.a << 23 | (rd.size & 1) << 22 | rm.num << 16 | e.op << 11 | rn.num << 5 | rd.num, err_text(""), true;
    }
    if (e.vm & ar_bit(rd)) == 0 { return 0, err_text("invalid arrangement for this instruction"), true; }
    let size: u32 = if e.kind == K3_LOGIC { e.a } else { rd.size };
    return rd.q << 30 | e.u << 29 | 0x0E200400 | size << 22 | rm.num << 16 | e.op << 11 | rn.num << 5 | rd.num, err_text(""), true;
}

// dis_same3 decodes the three-same group (scalar when sc), and fp16 the
// half-precision one.
fn dis_same3(out: u8[>..]&, w: u32, sc: bool, fp16: bool) -> u8[>..] {
    let q = bits(w, 30, 1);
    let u = bits(w, 29, 1);
    let size = bits(w, 22, 2);
    let rm = bits(w, 16, 5);
    let rn = bits(w, 5, 5);
    let rd = bits(w, 0, 5);
    let op = if fp16 { 0x18 | bits(w, 11, 3) } else { bits(w, 11, 5) };
    let a = bits(w, 23, 1);
    for e in same3_table() {
        if e.u != u || e.op != op { continue; }
        if e.kind == K3_LOGIC && e.a != size { continue; }
        if (e.kind == K3_FP || e.kind == K3_FHM) && e.a != a { continue; }
        if e.kind == K3_FHM {
            if fp16 || sc || bits(w, 22, 1) != 0 { return unknown_word(w); }
            format(out, e.name, " ");
            put_vec(out, rd, q, 2);
            format(out, ", v", rn, if q == 1 { ".4h" } else { ".2h" }, ", v", rm, if q == 1 { ".4h" } else { ".2h" });
            return ok();
        }
        if fp16 && (e.kind != K3_FP || !e.f16) { continue; }
        format(out, e.name, " ");
        if sc {
            var sz: u32 = 0;
            if e.kind == K3_FP { sz = if fp16 { 1 } else { 2 | (size & 1) }; }
            else { sz = size; }
            let allowed = if e.kind == K3_FP { e.sm != 0 && (fp16 || true) } else { (e.sm & (1 << sz)) != 0 };
            if !allowed { out.clear(); return unknown_word(w); }
            put_scalar(out, rd, sz);
            out.append(", ");
            put_scalar(out, rn, sz);
            out.append(", ");
            put_scalar(out, rm, sz);
            return ok();
        }
        var asize: u32 = size;
        if e.kind == K3_LOGIC { asize = 0; }
        else if e.kind == K3_FP { asize = if fp16 { 1 } else { 2 | (size & 1) }; }
        let v = VecReg { q: q, size: asize };
        if e.kind != K3_FP || !fp16 {
            if (e.vm & ar_bit(v)) == 0 { out.clear(); return unknown_word(w); }
        }
        put_vec(out, rd, q, asize);
        out.append(", ");
        put_vec(out, rn, q, asize);
        out.append(", ");
        put_vec(out, rm, q, asize);
        return ok();
    }
    return unknown_word(w);
}

// A Diff3 is a mnemonic of the three-different group (0 Q U 01110 size 1
// Rm opcode 00 Rn Rd; the "2" forms take the upper halves, Q 1): U,
// opcode, its kind (D3_LONG: Vd wide from Vn, Vm narrow; D3_WIDE: Vd, Vn
// wide, Vm narrow; D3_NARROW: Vd narrow from Vn, Vm wide), the sizes it
// takes (a bit per size 0-3) and whether it has a scalar form (sqdmlal,
// sqdmlsl, sqdmull: Sd from Hn, Hm; Dd from Sn, Sm).
let D3_LONG = 0;
let D3_WIDE = 1;
let D3_NARROW = 2;

struct Diff3 {
    name:   u8[..8] = "",
    u:      u32     = 0,
    op:     u32     = 0,
    kind:   i64     = 0,
    sizes:  u32     = 7,
    scalar: bool    = false,
}

let DIFF3: const Diff3[26] = [
    Diff3 { name: "saddl", u: 0, op: 0 }, Diff3 { name: "saddw", u: 0, op: 1, kind: D3_WIDE },
    Diff3 { name: "ssubl", u: 0, op: 2 }, Diff3 { name: "ssubw", u: 0, op: 3, kind: D3_WIDE },
    Diff3 { name: "addhn", u: 0, op: 4, kind: D3_NARROW }, Diff3 { name: "sabal", u: 0, op: 5 },
    Diff3 { name: "subhn", u: 0, op: 6, kind: D3_NARROW }, Diff3 { name: "sabdl", u: 0, op: 7 },
    Diff3 { name: "smlal", u: 0, op: 8 }, Diff3 { name: "sqdmlal", u: 0, op: 9, sizes: 6, scalar: true },
    Diff3 { name: "smlsl", u: 0, op: 10 }, Diff3 { name: "sqdmlsl", u: 0, op: 11, sizes: 6, scalar: true },
    Diff3 { name: "smull", u: 0, op: 12 }, Diff3 { name: "sqdmull", u: 0, op: 13, sizes: 6, scalar: true },
    Diff3 { name: "pmull", u: 0, op: 14, sizes: 9 },
    Diff3 { name: "uaddl", u: 1, op: 0 }, Diff3 { name: "uaddw", u: 1, op: 1, kind: D3_WIDE },
    Diff3 { name: "usubl", u: 1, op: 2 }, Diff3 { name: "usubw", u: 1, op: 3, kind: D3_WIDE },
    Diff3 { name: "raddhn", u: 1, op: 4, kind: D3_NARROW }, Diff3 { name: "uabal", u: 1, op: 5 },
    Diff3 { name: "rsubhn", u: 1, op: 6, kind: D3_NARROW }, Diff3 { name: "uabdl", u: 1, op: 7 },
    Diff3 { name: "umlal", u: 1, op: 8 }, Diff3 { name: "umlsl", u: 1, op: 10 }, Diff3 { name: "umull", u: 1, op: 12 },
];

// find_diff3 reads a three-different mnemonic, with or without its "2":
// the entry and whether it is the upper half's.
fn find_diff3(m: const u8[:]) -> i64, bool {
    let two = m.len > 1 && m[m.len - 1] == '2';
    let base = if two { m[..m.len - 1] } else { m };
    for e, i in DIFF3 {
        if e.name == base { return i, two; }
    }
    return -1, false;
}

// wide_arr reads a wide arrangement (8h, 4s, 2d, or pmull's 1q) as its
// element size, 1-4.
fn wide_arr(s: const u8[:]) -> u32, u32, bool {
    let l = low(s);
    let dot = position(l[..], '.');
    if dot < 2 || l[0] != 'v' { return 0, 0, false; }
    let n, ok = dec_num(l[1..dot]);
    if !ok || n > 31 { return 0, 0, false; }
    let t = l[dot + 1..];
    if t == "8h" { return n as u32, 1, true; }
    if t == "4s" { return n as u32, 2, true; }
    if t == "2d" { return n as u32, 3, true; }
    if t == "1q" { return n as u32, 4, true; }
    return 0, 0, false;
}

fn put_wide(out: u8[>..]&, n: u32, size: u32) {
    let names: const u8[:][4] = ["8h", "4s", "2d", "1q"];
    format(out, "v", n, ".", names[size as i64]);
}

fn encode_diff3(e: Diff3, two: bool, ops: const u8[:][:]) -> u32, u8[>..], bool {
    if ops.len != 3 { return 0, err_text(""), false; }
    let d, dsz, d_sc = fp_scalar(ops[0]);
    if d_sc {
        // sqdmlal Sd, Hn, Hm and kin
        let n, nsz, ok2 = fp_scalar(ops[1]);
        let mm, msz, ok3 = fp_scalar(ops[2]);
        if !ok2 || !ok3 || !e.scalar || two { return 0, err_text(""), false; }
        if nsz != msz || dsz != nsz + 1 || nsz < 1 || nsz > 2 { return 0, err_text("scalar sizes: Sd, Hn, Hm or Dd, Sn, Sm"), true; }
        return 0x5E200000 | nsz << 22 | mm << 16 | e.op << 12 | n << 5 | d, err_text(""), true;
    }
    var q:    u32 = if two { 1 } else { 0 };
    var size: u32 = 0;
    var nd:   u32 = 0;
    var nn:   u32 = 0;
    var nm:   u32 = 0;
    if e.kind == D3_NARROW {
        let rd, ok1 = parse_vec_reg(ops[0]);
        let n, wn, ok2 = wide_arr(ops[1]);
        let mm, wm, ok3 = wide_arr(ops[2]);
        if !ok1 || !ok2 || !ok3 { return 0, err_text(""), false; }
        if rd.q != q || wn != wm || wn != rd.size + 1 || wn > 3 { return 0, err_text("arrangements: Vd narrow (its upper half for the \"2\" form), Vn and Vm wide"), true; }
        size = rd.size;
        nd = rd.num;
        nn = n;
        nm = mm;
    } else {
        let d2, wd, ok1 = wide_arr(ops[0]);
        if !ok1 { return 0, err_text(""), false; }
        var n2: u32 = 0;
        var rmv = VecReg { .. };
        if e.kind == D3_WIDE {
            let n3, wn, ok2 = wide_arr(ops[1]);
            let r3, ok3 = parse_vec_reg(ops[2]);
            if !ok2 || !ok3 { return 0, err_text(""), false; }
            if wn != wd { return 0, err_text("arrangements: Vd and Vn wide, Vm narrow"), true; }
            n2 = n3;
            rmv = r3;
        } else {
            let r2, ok2 = parse_vec_reg(ops[1]);
            let r3, ok3 = parse_vec_reg(ops[2]);
            if !ok2 || !ok3 { return 0, err_text(""), false; }
            if r2.q != r3.q || r2.size != r3.size { return 0, err_text("SIMD arrangement mismatch"), true; }
            n2 = r2.num;
            rmv = r3;
        }
        if rmv.q != q || wd != rmv.size + 1 { return 0, err_text("arrangements: Vd wide, the narrow ones half its elements' size (their upper halves for the \"2\" form)"), true; }
        size = rmv.size;
        nd = d2;
        nn = n2;
        nm = rmv.num;
    }
    if (e.sizes & (1 << size)) == 0 { return 0, err_text("an element size this instruction does not take"), true; }
    return q << 30 | e.u << 29 | 0x0E200000 | size << 22 | nm << 16 | e.op << 12 | nn << 5 | nd, err_text(""), true;
}

fn dis_diff3(out: u8[>..]&, w: u32, sc: bool) -> u8[>..] {
    let q = bits(w, 30, 1);
    let u = bits(w, 29, 1);
    let size = bits(w, 22, 2);
    let op = bits(w, 12, 4);
    let rm = bits(w, 16, 5);
    let rn = bits(w, 5, 5);
    let rd = bits(w, 0, 5);
    for e in DIFF3 {
        if e.u != u || e.op != op { continue; }
        if (e.sizes & (1 << size)) == 0 { return unknown_word(w); }
        if sc {
            if !e.scalar { return unknown_word(w); }
            format(out, e.name, " ");
            put_scalar(out, rd, size + 1);
            out.append(", ");
            put_scalar(out, rn, size);
            out.append(", ");
            put_scalar(out, rm, size);
            return ok();
        }
        format(out, e.name, if q == 1 { "2 " } else { " " });
        if e.kind == D3_NARROW {
            put_vec(out, rd, q, size);
            out.append(", ");
            put_wide(out, rn, size);
            out.append(", ");
            put_wide(out, rm, size);
        } else {
            put_wide(out, rd, size);
            out.append(", ");
            if e.kind == D3_WIDE { put_wide(out, rn, size); } else { put_vec(out, rn, q, size); }
            out.append(", ");
            put_vec(out, rm, q, size);
        }
        return ok();
    }
    return unknown_word(w);
}

// The extra three-same group (0 Q U 01110 size 0 Rm 1 opcode 1 Rn Rd): the
// rounding doubling multiply-accumulates, the dot products, the complex
// numbers' fcmla and fcadd (a rotation), the matrix multiplies, the
// bfloat16 ones. Each a fixed encoding but for Q and the registers:
// sizes says which arrangement of Vd it takes, src which of Vn and Vm.
let X3_SAME = 0;   // Vd, Vn, Vm of one arrangement (sqrdmlah, fcadd, fcmla)
let X3_DOT = 1;    // Vd.2s or .4s from .8b or .16b (sdot, udot, usdot)
let X3_MMLA = 2;   // Vd.4s from .16b (smmla, ummla, usmmla)
let X3_BF = 3;     // Vd.2s or .4s from .4h or .8h (bfdot); .4s from .8h (bfmmla)
let X3_BFMLAL = 4; // Vd.4s from .8h, Q the bottom or top halves (bfmlalb, bfmlalt)

struct Extra3 {
    name: u8[..10] = "",
    base: u32      = 0,
    vm:   u32      = 0,
    kind: i64      = 0,
    rot:  i64      = 0, // fcmla 1 (#0, 90, 180, 270), fcadd 2 (#90, 270)
}

let EXTRA3: const Extra3[14] = [
    Extra3 { name: "sqrdmlah", base: 0x2E008400, vm: M_HS },
    Extra3 { name: "sqrdmlsh", base: 0x2E008C00, vm: M_HS },
    Extra3 { name: "sdot", base: 0x0E809400, vm: M_S, kind: X3_DOT },
    Extra3 { name: "udot", base: 0x2E809400, vm: M_S, kind: X3_DOT },
    Extra3 { name: "usdot", base: 0x0E809C00, vm: M_S, kind: X3_DOT },
    Extra3 { name: "fcmla", base: 0x2E00C400, vm: 0xBC, rot: 1 },
    Extra3 { name: "fcadd", base: 0x2E00E400, vm: 0xBC, rot: 2 },
    Extra3 { name: "smmla", base: 0x4E80A400, vm: 0x20, kind: X3_MMLA },
    Extra3 { name: "ummla", base: 0x6E80A400, vm: 0x20, kind: X3_MMLA },
    Extra3 { name: "usmmla", base: 0x4E80AC00, vm: 0x20, kind: X3_MMLA },
    Extra3 { name: "bfdot", base: 0x2E40FC00, vm: M_S, kind: X3_BF },
    Extra3 { name: "bfmmla", base: 0x6E40EC00, vm: 0x20, kind: X3_BF },
    Extra3 { name: "bfmlalb", base: 0x2EC0FC00, vm: 0x20, kind: X3_BFMLAL },
    Extra3 { name: "bfmlalt", base: 0x6EC0FC00, vm: 0x20, kind: X3_BFMLAL },
];

fn find_extra3(m: const u8[:]) -> i64 {
    for e, i in EXTRA3 {
        if e.name == m { return i; }
    }
    return -1;
}

// encode_extra3 encodes one of the extra three-same group's.
fn encode_extra3(e: Extra3, ops: const u8[:][:]) -> u32, u8[>..], bool {
    let want = if e.rot > 0 { 4 } else { 3 };
    if ops.len != want { return 0, err_text(""), false; }
    let d, dsz, d_sc = fp_scalar(ops[0]);
    if d_sc {
        // sqrdmlah and sqrdmlsh of H and S scalars
        let n, nsz, ok2 = fp_scalar(ops[1]);
        let mm, msz, ok3 = fp_scalar(ops[2]);
        if !ok2 || !ok3 || e.vm != M_HS { return 0, err_text(""), false; }
        if nsz != dsz || msz != dsz || dsz < 1 || dsz > 2 { return 0, err_text("scalar sizes: H or S"), true; }
        return (e.base | 0x50000000) | dsz << 22 | mm << 16 | n << 5 | d, err_text(""), true;
    }
    let rd, ok1 = parse_vec_reg(ops[0]);
    if !ok1 { return 0, err_text(""), false; }
    var nn:   u32 = 0;
    var nm:   u32 = 0;
    var size: u32 = 0;
    if e.kind == X3_SAME {
        let rn, ok2 = parse_vec_reg(ops[1]);
        let rm, ok3 = parse_vec_reg(ops[2]);
        if !ok2 || !ok3 { return 0, err_text(""), false; }
        if rd.q != rn.q || rd.q != rm.q || rd.size != rn.size || rd.size != rm.size { return 0, err_text("SIMD arrangement mismatch"), true; }
        if (e.vm & ar_bit(rd)) == 0 { return 0, err_text("invalid arrangement for this instruction"), true; }
        nn = rn.num;
        nm = rm.num;
        size = rd.size;
    } else {
        let rn, ok2 = parse_vec_reg(ops[1]);
        let rm, ok3 = parse_vec_reg(ops[2]);
        if !ok2 || !ok3 { return 0, err_text(""), false; }
        let src: u32 = if e.kind == X3_BF || e.kind == X3_BFMLAL { 1 } else { 0 };
        if rn.q != rd.q || rm.q != rd.q || rn.size != src || rm.size != src || rd.size != 2 || (e.vm & ar_bit(rd)) == 0 {
            return 0, err_text("invalid arrangements for this instruction"), true;
        }
        nn = rn.num;
        nm = rm.num;
    }
    // bfmlalb and bfmlalt: Q is the name's
    let qb: u32 = if e.kind == X3_BFMLAL { 0 } else { rd.q };
    var w = qb << 30 | e.base | nm << 16 | nn << 5 | rd.num;
    if e.kind == X3_SAME && e.rot == 0 { w |= size << 22; }
    if e.rot > 0 {
        w |= size << 22;
        let r, okr = parse_imm(ops[3]);
        if e.rot == 1 {
            if !okr || r < 0 || r > 270 || r % 90 != 0 { return 0, err_text("fcmla rotation must be #0, #90, #180 or #270"), true; }
            w |= ((r / 90) as u32) << 11;
        } else {
            if !okr || (r != 90 && r != 270) { return 0, err_text("fcadd rotation must be #90 or #270"), true; }
            w |= (if r == 270 { 1 } else { 0 }) << 12;
        }
    }
    return w, err_text(""), true;
}

// x3_mask is the bits of an extra three-same entry's word that are its
// own: all but Rd, Rn, Rm, and Q, the size and the rotation where they
// vary.
fn x3_mask(e: Extra3) -> u32 {
    var m: u32 = 0xFFE0FC00;
    if e.kind == X3_SAME || e.kind == X3_DOT || e.name == "bfdot" { m = m & ~(1 << 30); }
    if e.kind == X3_SAME { m = m & ~(3 << 22); }
    if e.rot == 1 { m = m & ~(3 << 11); }
    if e.rot == 2 { m = m & ~(1 << 12); }
    return m;
}

// dis_extra3 decodes the extra three-same group (scalar sqrdmlah and
// sqrdmlsh when sc).
fn dis_extra3(out: u8[>..]&, w: u32, sc: bool) -> u8[>..] {
    let q = bits(w, 30, 1);
    let size = bits(w, 22, 2);
    let rm = bits(w, 16, 5);
    let rn = bits(w, 5, 5);
    let rd = bits(w, 0, 5);
    for e in EXTRA3 {
        if sc {
            if e.vm != M_HS { continue; }
            let m = 0xFF20FC00;
            if (w & m) != ((e.base | 0x50000000) & m) { continue; }
            if size < 1 || size > 2 { return unknown_word(w); }
            format(out, e.name, " ");
            put_scalar(out, rd, size);
            out.append(", ");
            put_scalar(out, rn, size);
            out.append(", ");
            put_scalar(out, rm, size);
            return ok();
        }
        let m = x3_mask(e);
        if (w & m) != (e.base & m) { continue; }
        if e.kind == X3_SAME {
            let v = VecReg { q: q, size: size };
            if (e.vm & ar_bit(v)) == 0 { return unknown_word(w); }
            format(out, e.name, " ");
            put_vec(out, rd, q, size);
            out.append(", ");
            put_vec(out, rn, q, size);
            out.append(", ");
            put_vec(out, rm, q, size);
            if e.rot == 1 { format(out, ", #", bits(w, 11, 2) * 90); }
            if e.rot == 2 { format(out, ", #", if bits(w, 12, 1) == 1 { 270 } else { 90 }); }
            return ok();
        }
        let dq: u32 = if e.kind == X3_BFMLAL { 1 } else { q };
        let v = VecReg { q: dq, size: 2 };
        if (e.vm & ar_bit(v)) == 0 { return unknown_word(w); }
        let src: u32 = if e.kind == X3_BF || e.kind == X3_BFMLAL { 1 } else { 0 };
        format(out, e.name, " ");
        put_vec(out, rd, dq, 2);
        out.append(", ");
        put_vec(out, rn, dq, src);
        out.append(", ");
        put_vec(out, rm, dq, src);
        return ok();
    }
    return unknown_word(w);
}

// An Elem is a mnemonic of the by-element group (0 Q U 01111 size L M Rm
// opcode H 0 Rn Rd, and its scalar 01 U 11111): U, opcode, its kind, and
// whether it has a scalar form. The index rides in H:L:M for H elements
// (Rm 0-15), H:L for S (Rm 0-31, M its top bit), H for D.
let E_SAME = 0;    // Vd, Vn of .4h to .4s, Vm.h or .s: mul, mla, sqdmulh, ...
let E_LONG = 1;    // Vd wide, Vn narrow (its upper half for "2"), Vm.h or .s: smull, smlal, ...
let E_FP = 2;      // Vd, Vn of .4h, .8h (size 00), .2s, .4s, .2d, Vm.h, .s or .d: fmla, fmul, ...
let E_DOT = 3;     // Vd.2s or .4s, Vn.8b or .16b, Vm.4b[i]: sdot, udot, sudot, usdot
let E_FHM = 4;     // Vd.2s or .4s, Vn.2h or .4h, Vm.h[i]: fmlal, fmlsl, fmlal2, fmlsl2
let E_BFDOT = 5;   // Vd.2s or .4s, Vn.4h or .8h, Vm.2h[i]
let E_BFMLAL = 6;  // Vd.4s, Vn.8h, Vm.h[i]; Q from the name
let E_FCMLA = 7;   // Vd, Vn of .4h, .8h or .4s, Vm.h[i] or .s[i], #rot

struct Elem {
    name:   u8[..10] = "",
    u:      u32      = 0,
    op:     u32      = 0,
    kind:   i64      = 0,
    size:   u32      = 0, // the size field of a fixed-size kind (dot products, fmlal, bf16)
    scalar: bool     = false,
}

let ELEMS: const Elem[31] = [
    Elem { name: "mul", u: 0, op: 8 }, Elem { name: "mla", u: 1, op: 0 }, Elem { name: "mls", u: 1, op: 4 },
    Elem { name: "sqdmulh", u: 0, op: 12, scalar: true }, Elem { name: "sqrdmulh", u: 0, op: 13, scalar: true },
    Elem { name: "sqrdmlah", u: 1, op: 13, scalar: true }, Elem { name: "sqrdmlsh", u: 1, op: 15, scalar: true },
    Elem { name: "smlal", u: 0, op: 2, kind: E_LONG }, Elem { name: "sqdmlal", u: 0, op: 3, kind: E_LONG, scalar: true },
    Elem { name: "smlsl", u: 0, op: 6, kind: E_LONG }, Elem { name: "sqdmlsl", u: 0, op: 7, kind: E_LONG, scalar: true },
    Elem { name: "smull", u: 0, op: 10, kind: E_LONG }, Elem { name: "sqdmull", u: 0, op: 11, kind: E_LONG, scalar: true },
    Elem { name: "umlal", u: 1, op: 2, kind: E_LONG }, Elem { name: "umlsl", u: 1, op: 6, kind: E_LONG },
    Elem { name: "umull", u: 1, op: 10, kind: E_LONG },
    Elem { name: "fmla", u: 0, op: 1, kind: E_FP, scalar: true }, Elem { name: "fmls", u: 0, op: 5, kind: E_FP, scalar: true },
    Elem { name: "fmul", u: 0, op: 9, kind: E_FP, scalar: true }, Elem { name: "fmulx", u: 1, op: 9, kind: E_FP, scalar: true },
    Elem { name: "sdot", u: 0, op: 14, kind: E_DOT, size: 2 }, Elem { name: "udot", u: 1, op: 14, kind: E_DOT, size: 2 },
    Elem { name: "sudot", u: 0, op: 15, kind: E_DOT, size: 0 }, Elem { name: "usdot", u: 0, op: 15, kind: E_DOT, size: 2 },
    Elem { name: "bfdot", u: 0, op: 15, kind: E_BFDOT, size: 1 },
    Elem { name: "bfmlalb", u: 0, op: 15, kind: E_BFMLAL, size: 3 }, Elem { name: "bfmlalt", u: 0, op: 15, kind: E_BFMLAL, size: 3 },
    Elem { name: "fmlal", u: 0, op: 0, kind: E_FHM, size: 2 }, Elem { name: "fmlsl", u: 0, op: 4, kind: E_FHM, size: 2 },
    Elem { name: "fmlal2", u: 1, op: 8, kind: E_FHM, size: 2 }, Elem { name: "fmlsl2", u: 1, op: 12, kind: E_FHM, size: 2 },
];

fn find_elem(m: const u8[:]) -> i64, bool {
    for e, i in ELEMS {
        if e.name == m { return i, false; }
    }
    // the "2" of a long one: its upper half
    if m.len > 1 && m[m.len - 1] == '2' {
        for e, i in ELEMS {
            if e.kind == E_LONG && e.name == m[..m.len - 1] { return i, true; }
        }
    }
    if m == "fcmla" { return 99, false; }
    return -1, false;
}

// An ElemOp is an indexed element as an operand, vN.T[i], with T one of b,
// h, s, d, or 4b (the dot products) or 2h (bfdot): its register, element
// size (0-3), and index.
fn elem_operand(s: const u8[:]) -> u32, u32, u32, i64, bool {
    let l = low(s);
    let dot = position(l[..], '.');
    let lb = position(l[..], '[');
    if dot < 2 || lb < dot || l[0] != 'v' || l[l.len - 1] != ']' { return 0, 0, 0, 0, false; }
    let n, ok = dec_num(l[1..dot]);
    if !ok || n > 31 { return 0, 0, 0, 0, false; }
    let t = l[dot + 1..lb];
    let idx, ok2 = dec_num(trim(l[lb + 1..l.len - 1]));
    if !ok2 { return 0, 0, 0, 0, false; }
    // the group: 1 for one element, 4 for 4b, 2 for 2h
    if t == "b" { return n as u32, 0, idx as u32, 1, true; }
    if t == "h" { return n as u32, 1, idx as u32, 1, true; }
    if t == "s" { return n as u32, 2, idx as u32, 1, true; }
    if t == "d" { return n as u32, 3, idx as u32, 1, true; }
    if t == "4b" { return n as u32, 2, idx as u32, 4, true; }
    if t == "2h" { return n as u32, 2, idx as u32, 2, true; }
    return 0, 0, 0, 0, false;
}

// elem_fields places an element's register and index: H, L, M and Rm for
// an element of sz (1 h, 2 s, 3 d); false when it does not fit.
fn elem_fields(num: u32, sz: u32, idx: u32) -> u32, bool {
    if sz == 1 {
        if num > 15 || idx > 7 { return 0, false; }
        return (idx >> 2) << 11 | ((idx >> 1) & 1) << 21 | (idx & 1) << 20 | num << 16, true;
    }
    if sz == 2 {
        if idx > 3 { return 0, false; }
        return (idx >> 1) << 11 | (idx & 1) << 21 | num << 16, true;
    }
    if idx > 1 { return 0, false; }
    return idx << 11 | num << 16, true;
}

// elem_index reads the index and register back out of a word, for an
// element of sz.
fn elem_index(w: u32, sz: u32) -> u32, u32 {
    let h = bits(w, 11, 1);
    let l = bits(w, 21, 1);
    let m = bits(w, 20, 1);
    let rm = bits(w, 16, 4);
    if sz == 1 { return h << 2 | l << 1 | m, rm; }
    if sz == 2 { return h << 1 | l, m << 4 | rm; }
    return h, m << 4 | rm;
}

fn encode_elem(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..], bool {
    let k, two = find_elem(m);
    if k < 0 { return 0, err_text(""), false; }
    let fcmla = k == 99;
    if ops.len != (if fcmla { 4 } else { 3 }) { return 0, err_text(""), false; }
    let en, esz, eidx, grp, oke = elem_operand(ops[2]);
    if !oke { return 0, err_text(""), false; }
    if fcmla {
        let rd, ok1 = parse_vec_reg(ops[0]);
        let rn, ok2 = parse_vec_reg(ops[1]);
        if !ok1 || !ok2 { return 0, err_text(""), false; }
        if rd.q != rn.q || rd.size != rn.size || esz != rd.size || grp != 1 || (rd.size != 1 && !(rd.size == 2 && rd.q == 1)) {
            return 0, err_text("fcmla by element: Vd.4h, .8h or .4s, Vm.h[i] or .s[i]"), true;
        }
        // the index of .4h is 0-1, of .8h 0-3, of .4s 0-1
        let max: u32 = if rd.size == 1 && rd.q == 1 { 3 } else { 1 };
        if eidx > max { return 0, err_text("element index out of range"), true; }
        let fl, okf = elem_fields(en, if rd.size == 1 { 2 } else { 3 }, eidx);
        if !okf { return 0, err_text("element out of range"), true; }
        let r, okr = parse_imm(ops[3]);
        if !okr || r < 0 || r > 270 || r % 90 != 0 { return 0, err_text("fcmla rotation must be #0, #90, #180 or #270"), true; }
        return rd.q << 30 | 0x2F001000 | rd.size << 22 | fl | ((r / 90) as u32) << 13 | rn.num << 5 | rd.num, err_text(""), true;
    }
    let e = ELEMS[k];
    let d, dsz, d_sc = fp_scalar(ops[0]);
    if d_sc {
        let n, nsz, ok2 = fp_scalar(ops[1]);
        if !ok2 || !e.scalar || two || grp != 1 { return 0, err_text(""), false; }
        if e.kind == E_LONG {
            if nsz != esz || dsz != nsz + 1 || nsz < 1 || nsz > 2 { return 0, err_text("scalar sizes: Sd, Hn, Vm.h[i] or Dd, Sn, Vm.s[i]"), true; }
        } else if nsz != dsz || esz != dsz {
            return 0, err_text("mismatched element sizes"), true;
        }
        var size: u32 = esz;
        if e.kind == E_FP {
            if esz == 1 { size = 0; } else if esz < 2 { return 0, err_text("an element size this instruction does not take"), true; }
        } else if esz < 1 || esz > 2 {
            return 0, err_text("an element size this instruction does not take"), true;
        }
        let fl, okf = elem_fields(en, esz, eidx);
        if !okf { return 0, err_text("element out of range"), true; }
        return 0x5F000000 | e.u << 29 | size << 22 | fl | e.op << 12 | n << 5 | d, err_text(""), true;
    }
    var q:    u32 = 0;
    var size: u32 = 0;
    var nd:   u32 = 0;
    var nn:   u32 = 0;
    if e.kind == E_LONG {
        let d2, wd, ok1 = wide_arr(ops[0]);
        let rn, ok2 = parse_vec_reg(ops[1]);
        if !ok1 || !ok2 { return 0, err_text(""), false; }
        if rn.q != (if two { 1 } else { 0 }) || wd != rn.size + 1 || esz != rn.size || grp != 1 || rn.size < 1 || rn.size > 2 {
            return 0, err_text("arrangements: Vd wide, Vn narrow (its upper half for the \"2\" form), Vm an element of Vn's size"), true;
        }
        q = rn.q;
        size = rn.size;
        nd = d2;
        nn = rn.num;
    } else if e.kind == E_FHM {
        let rd, ok1 = parse_vec_reg(ops[0]);
        let rn, qn, ok2 = half_arr(ops[1], true);
        if !ok1 || !ok2 { return 0, err_text(""), false; }
        if rd.size != 2 || rd.q != qn || esz != 1 || grp != 1 { return 0, err_text("fmlal and kin: Vd.2s or .4s, Vn.2h or .4h, Vm.h[i]"), true; }
        q = rd.q;
        size = e.size;
        nd = rd.num;
        nn = rn;
    } else {
        let rd, ok1 = parse_vec_reg(ops[0]);
        let rn, ok2 = parse_vec_reg(ops[1]);
        if !ok1 || !ok2 { return 0, err_text(""), false; }
        q = rd.q;
        nd = rd.num;
        nn = rn.num;
        if e.kind == E_SAME {
            if rd.q != rn.q || rd.size != rn.size || esz != rd.size || grp != 1 || rd.size < 1 || rd.size > 2 {
                return 0, err_text("arrangements: Vd and Vn .4h, .8h, .2s or .4s, Vm an element of their size"), true;
            }
            size = rd.size;
        } else if e.kind == E_FP {
            if rd.q != rn.q || rd.size != rn.size || esz != rd.size || grp != 1 || rd.size == 0 || (rd.size == 3 && rd.q == 0) {
                return 0, err_text("arrangements: Vd and Vn .4h, .8h, .2s, .4s or .2d, Vm an element of their size"), true;
            }
            size = if rd.size == 1 { 0 } else { rd.size };
        } else if e.kind == E_DOT {
            if rd.size != 2 || rn.q != rd.q || rn.size != 0 || grp != 4 { return 0, err_text("dot product: Vd.2s or .4s, Vn.8b or .16b, Vm.4b[i]"), true; }
            size = e.size;
        } else if e.kind == E_BFDOT {
            if rd.size != 2 || rn.q != rd.q || rn.size != 1 || grp != 2 { return 0, err_text("bfdot: Vd.2s or .4s, Vn.4h or .8h, Vm.2h[i]"), true; }
            size = e.size;
        } else {
            if rd.size != 2 || rd.q != 1 || rn.size != 1 || rn.q != 1 || esz != 1 || grp != 1 { return 0, err_text("bfmlal: Vd.4s, Vn.8h, Vm.h[i]"), true; }
            size = e.size;
            q = if e.name == "bfmlalt" { 1 } else { 0 };
        }
    }
    let fsz: u32 = if e.kind == E_DOT || e.kind == E_BFDOT { 2 } else if e.kind == E_FHM || e.kind == E_BFMLAL { 1 } else { esz };
    let fl, okf = elem_fields(en, fsz, eidx);
    if !okf { return 0, err_text("element out of range"), true; }
    return q << 30 | e.u << 29 | 0x0F000000 | size << 22 | fl | e.op << 12 | nn << 5 | nd, err_text(""), true;
}

// dis_elem decodes the by-element group (scalar when sc).
fn dis_elem(out: u8[>..]&, w: u32, sc: bool) -> u8[>..] {
    let q = bits(w, 30, 1);
    let u = bits(w, 29, 1);
    let size = bits(w, 22, 2);
    let op = bits(w, 12, 4);
    let rn = bits(w, 5, 5);
    let rd = bits(w, 0, 5);
    if !sc && u == 1 && (op & 9) == 1 {
        // fcmla: size 01 (.4h, .8h) or 10 (.4s), rotation in bits 14-13
        if size != 1 && !(size == 2 && q == 1) { return unknown_word(w); }
        let idx, rm = elem_index(w, if size == 1 { 2 } else { 3 });
        if size == 1 && q == 0 && idx > 1 { return unknown_word(w); }
        if size == 2 && bits(w, 21, 1) != 0 { return unknown_word(w); }
        out.append("fcmla ");
        put_vec(out, rd, q, size);
        out.append(", ");
        put_vec(out, rn, q, size);
        format(out, ", v", rm, ".", ELEM_LETTERS[size as i64], "[", idx, "], #", bits(w, 13, 2) * 90);
        return ok();
    }
    for e in ELEMS {
        if e.u != u || e.op != op { continue; }
        if e.kind == E_DOT || e.kind == E_BFDOT || e.kind == E_BFMLAL || e.kind == E_FHM {
            if e.size != size { continue; }
            if e.kind == E_BFMLAL && (e.name == "bfmlalt") != (q == 1) { continue; }
        }
        if sc && !e.scalar { return unknown_word(w); }
        var esz: u32 = size;
        if e.kind == E_FP { esz = if size == 0 { 1 } else { size }; if size == 1 { return unknown_word(w); } }
        else if e.kind == E_DOT || e.kind == E_BFDOT { esz = 2; }
        else if e.kind == E_FHM || e.kind == E_BFMLAL { esz = 1; }
        else if size < 1 || size > 2 { return unknown_word(w); }
        if e.kind == E_FP && size == 3 && (bits(w, 21, 1) != 0 || (!sc && q == 0)) { return unknown_word(w); }
        let idx, rm = elem_index(w, esz);
        if sc {
            format(out, e.name, " ");
            put_scalar(out, rd, if e.kind == E_LONG { esz + 1 } else { esz });
            out.append(", ");
            put_scalar(out, rn, esz);
            format(out, ", v", rm, ".", ELEM_LETTERS[esz as i64], "[", idx, "]");
            return ok();
        }
        if e.kind == E_LONG {
            format(out, e.name, if q == 1 { "2 " } else { " " });
            put_wide(out, rd, size);
            out.append(", ");
            put_vec(out, rn, q, size);
        } else if e.kind == E_FHM {
            format(out, e.name, " ");
            put_vec(out, rd, q, 2);
            format(out, ", v", rn, if q == 1 { ".4h" } else { ".2h" });
        } else if e.kind == E_DOT || e.kind == E_BFDOT {
            format(out, e.name, " ");
            put_vec(out, rd, q, 2);
            out.append(", ");
            put_vec(out, rn, q, if e.kind == E_DOT { 0 } else { 1 });
            format(out, ", v", rm, if e.kind == E_DOT { ".4b[" } else { ".2h[" }, idx, "]");
            return ok();
        } else if e.kind == E_BFMLAL {
            format(out, e.name, " ");
            put_vec(out, rd, 1, 2);
            out.append(", ");
            put_vec(out, rn, 1, 1);
        } else {
            format(out, e.name, " ");
            put_vec(out, rd, q, esz);
            out.append(", ");
            put_vec(out, rn, q, esz);
        }
        format(out, ", v", rm, ".", ELEM_LETTERS[esz as i64], "[", idx, "]");
        return ok();
    }
    return unknown_word(w);
}
