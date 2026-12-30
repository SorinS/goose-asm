// arm64.neon: Advanced SIMD (NEON) over arrangements (v0.8b ... v0.2d):
// the registers, elements and lists it reads, the dispatch to the groups
// of advsimd.goose and advsimd2.goose, and the groups kept here: the permutes,
// ext, dup, umov, smov, ins and their mov aliases; the loads and stores of
// structures are structs.goose's.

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

// is_vec_text says whether an operand is written as a vector register,
// vN.<anything>: the encoders then read its arrangement.
fn is_vec_text(s: const u8[:]) -> bool {
    let t = trim(s);
    if t.len < 4 || (t[0] != 'v' && t[0] != 'V') { return false; }
    var i = 1;
    while i < t.len && t[i] >= '0' && t[i] <= '9' { i += 1; }
    return i > 1 && i < t.len && t[i] == '.';
}

// is_simd_line says whether a line is Advanced SIMD's: a vector first (or
// a register list, or a general register for umov and smov), mov of an
// element, or a scalar register first for a mnemonic with a scalar SIMD
// form that is not scalar floating point's (fmul by an element, scvtf of
// a scalar, the fcvt roundings to a scalar are SIMD's).
fn is_simd_line(m: const u8[:], ops: const u8[:][:]) -> bool {
    if m == "umov" || m == "smov" || is_struct_mnemonic(m) { return true; }
    if ops.len > 0 && is_vec_text(ops[0]) { return true; }
    // mov Wd, Vn.S[i] and mov Xd, Vn.D[i] are umov; mov Bd, Vn.B[i] is dup
    if m == "mov" && ops.len == 2 && is_vec_operand(ops[1]) { return true; }
    if ops.len == 0 || !is_fp_scalar(ops[0]) { return false; }
    let k = find_insn(m);
    if k >= 0 && insns[k].class == CLS_FP {
        if ops.len == 3 && is_vec_text(ops[2]) { return true; }
        if (m == "scvtf" || m == "ucvtf") && ops.len >= 2 && is_fp_scalar(ops[1]) { return true; }
        let r, o, is_cvt = fcvt_int_op(m);
        return is_cvt && m != "scvtf" && m != "ucvtf";
    }
    return is_simd_name(m) || m == "addp" || m == "faddp" || m == "fmaxp" || m == "fminp" || m == "fmaxnmp" || m == "fminnmp";
}

// elem_imm5 is the imm5 of an element size and index: the lowest set bit
// marks the size (b ...1, h ..10, s .100, d 1000), the index is above it.
fn elem_imm5(sz_log: u32, index: u32) -> u32 { (index << (sz_log + 1)) | (1 << sz_log) }

fn permute_op(m: const u8[:]) -> u32, bool {
    if m == "uzp1" { return 1, true; }
    if m == "trn1" { return 2, true; }
    if m == "zip1" { return 3, true; }
    if m == "uzp2" { return 5, true; }
    if m == "trn2" { return 6, true; }
    if m == "zip2" { return 7, true; }
    return 0, false;
}

// encode_simd encodes an Advanced SIMD instruction: the first group whose
// form the operands have (by element, three same, three different, the
// extra three-same ones, two registers, across lanes, pairwise, a shift,
// a modified immediate, tbl), else the permutes, ext, the copies and moves,
// and the structure loads and stores.
fn encode_simd(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..] {
    if is_struct_mnemonic(m) { return encode_ld_st_struct(m, ops); }
    let wc, ec, okc = encode_crypto(m, ops);
    if okc { return wc, ec; }
    let we, ee, oke = encode_elem(m, ops);
    if oke { return we, ee; }
    let k3 = find_same3(m);
    if k3 >= 0 {
        let w, e, ok = encode_same3(same3_table()[k3], ops);
        if ok { return w, e; }
    }
    let kd, two = find_diff3(m);
    if kd >= 0 {
        let w, e, ok = encode_diff3(DIFF3[kd], two, ops);
        if ok { return w, e; }
    }
    let kx = find_extra3(m);
    if kx >= 0 {
        let w, e, ok = encode_extra3(EXTRA3[kx], ops);
        if ok { return w, e; }
    }
    let km, twom = find_misc2(m);
    if km >= 0 {
        let w, e, ok = encode_misc2(misc2_table()[km], twom, ops);
        if ok { return w, e; }
    }
    let ka = find_across(m);
    if ka >= 0 {
        let w, e, ok = encode_across(ACROSS[ka], ops);
        if ok { return w, e; }
    }
    if m == "addp" || m == "faddp" || m == "fmaxp" || m == "fminp" || m == "fmaxnmp" || m == "fminnmp" {
        let w, e, ok = encode_pairwise(m, ops);
        if ok { return w, e; }
    }
    let ks, twos = find_shift(m);
    if ks >= 0 {
        let w, e, ok = encode_shift(SHIFTS[ks], twos, ops);
        if ok { return w, e; }
    }
    if m == "sxtl" || m == "uxtl" || m == "sxtl2" || m == "uxtl2" {
        // sxtl Vd, Vn is sshll Vd, Vn, #0
        if ops.len != 2 { return fail("expected Vd, Vn"); }
        var ops2: const u8[:][>..] = [];
        ops2.push(ops[0]);
        ops2.push(ops[1]);
        ops2.push("#0");
        let k, t = find_shift(str(if m[0] == 's' { "sshll" } else { "ushll" }, if m.len == 5 { "2" } else { "" }));
        let w, e, ok = encode_shift(SHIFTS[k], t, ops2);
        if ok { return w, e; }
        return fail("bad operands for a lengthening move");
    }
    if m == "movi" || m == "mvni" || m == "orr" || m == "bic" || m == "fmov" {
        let w, e, ok = encode_modimm(m, ops);
        if ok { return w, e; }
    }
    if m == "tbl" || m == "tbx" {
        let w, e, ok = encode_tbl(m, ops);
        if ok { return w, e; }
    }
    if m == "mvn" {
        // mvn Vd.T, Vn.T is not
        let k, t = find_misc2("not");
        let w, e, ok = encode_misc2(misc2_table()[k], false, ops);
        if ok { return w, e; }
    }
    let pop, is_p = permute_op(m);
    if is_p { return encode_simd_permute(pop, ops); }
    if m == "ext" { return encode_ext(ops); }
    if m == "dup" || m == "mov" {
        let w, e, ok = encode_dup_scalar(ops);
        if ok { return w, e; }
    }
    if m == "dup" { return encode_dup(ops); }
    if m == "umov" || m == "smov" { return encode_mov_to_gpr(m, ops); }
    if m == "ins" { return encode_ins(ops); }
    if m == "mov" { return encode_simd_mov(ops); }
    if m == "fmov" { return encode_fmov(ops); }
    if is_simd_name(m) { return 0, str("bad operands for ", m); }
    return 0, str("unsupported SIMD op ", quoted(m));
}

// is_simd_name says whether a mnemonic has an Advanced SIMD form.
fn is_simd_name(m: const u8[:]) -> bool {
    if find_same3(m) >= 0 || find_extra3(m) >= 0 || find_across(m) >= 0 || find_crypto(m) >= 0 { return true; }
    let kd, two = find_diff3(m);
    let km, twom = find_misc2(m);
    let ks, twos = find_shift(m);
    let ke, twoe = find_elem(m);
    if kd >= 0 || km >= 0 || ks >= 0 || ke >= 0 { return true; }
    let pop, is_p = permute_op(m);
    return is_p || is_struct_mnemonic(m) || m == "ext" || m == "dup" || m == "umov" || m == "smov" || m == "ins" ||
           m == "movi" || m == "mvni" || m == "tbl" || m == "tbx" || m == "sxtl" || m == "uxtl" || m == "sxtl2" || m == "uxtl2";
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
