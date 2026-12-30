// arm64.structs: the Advanced SIMD loads and stores of structures, and
// their decoding: ld1 to ld4 and st1 to st4 of whole registers (multiple
// structures), of one lane ({v0.s, v1.s}[1]), and ld1r to ld4r, which load
// one structure into every lane:
//
//     0 Q 0011000 L 000000 opcode size Rn Rt     multiple, no offset
//     0 Q 0011001 L 0 Rm opcode size Rn Rt       multiple, post-index
//     0 Q 0011010 L R 00000 opc S size Rn Rt     one lane or replicate
//     0 Q 0011011 L R Rm opc S size Rn Rt        the same, post-index
//
// A post-index by an immediate is Rm 31: the immediate must be the size of
// what is transferred.

namespace arm64;

import std;

// The multiple-structure opcodes by the number of registers, for ld1/st1
// (1 to 4 registers) and for ld2-ld4/st2-st4 (2 to 4).
fn multi_opcode(selem: i64, nregs: i64) -> u32 {
    if selem == 1 { return if nregs == 1 { 7 } else if nregs == 2 { 10 } else if nregs == 3 { 6 } else { 2 }; }
    return if selem == 2 { 8 } else if selem == 3 { 4 } else { 0 };
}

// struct_name reads ld1-ld4, st1-st4 and ld1r-ld4r: whether it loads, the
// number of elements in a structure (1-4) and whether it replicates.
fn struct_name(m: const u8[:]) -> bool, i64, bool, bool {
    if m.len < 3 || m.len > 4 || (m[0] != 'l' && m[0] != 's') || (m[1] != 'd' && m[1] != 't') { return false, 0, false, false; }
    if (m[0] == 'l') != (m[1] == 'd') { return false, 0, false, false; }
    let n = m[2] as i64 - '0';
    if n < 1 || n > 4 { return false, 0, false, false; }
    if m.len == 4 {
        if m[3] != 'r' || m[0] != 'l' { return false, 0, false, false; }
        return true, n, true, true;
    }
    return m[0] == 'l', n, false, true;
}

fn is_struct_mnemonic(m: const u8[:]) -> bool {
    let load, n, rep, ok = struct_name(m);
    return ok;
}

// A LaneList is a register list of elements without a count, {v0.s, v1.s},
// and the lane after it: its first register, how many, the element size's
// log2, and the index.
struct LaneList {
    first:  u32 = 0,
    n:      i64 = 0,
    sz_log: u32 = 0,
    index:  u32 = 0,
}

// parse_lane_list reads {vA.T, ...}[index] or {vA.T-vB.T}[index], T one of
// b, h, s, d.
fn parse_lane_list(s: const u8[:]) -> LaneList, bool {
    let t = trim(s);
    let close = position(t, '}');
    if t.len < 4 || t[0] != '{' || close < 0 { return LaneList {}, false; }
    let rest = trim(t[close + 1..]);
    if rest.len < 3 || rest[0] != '[' || rest[rest.len - 1] != ']' { return LaneList {}, false; }
    let idx, oki = dec_num(trim(rest[1..rest.len - 1]));
    if !oki { return LaneList {}, false; }
    let body = trim(t[1..close]);
    var nums: u32[..4] = [];
    var sz:   i64      = -1;
    fn elem(e: const u8[:], num: u32&, size: i64&) -> bool {
        let l = low(e);
        let dot = position(l[..], '.');
        if dot < 2 || l[0] != 'v' || dot + 2 != l.len { return false; }
        let n, ok = dec_num(l[1..dot]);
        if !ok || n > 31 { return false; }
        let c = l[dot + 1];
        let k: i64 = if c == 'b' { 0 } else if c == 'h' { 1 } else if c == 's' { 2 } else if c == 'd' { 3 } else { -1 };
        if k < 0 { return false; }
        num = n as u32;
        size = k;
        return true;
    }
    let dash = position(body, '-');
    if dash >= 0 {
        var a:  u32 = 0;
        var b:  u32 = 0;
        var sa: i64 = 0;
        var sb: i64 = 0;
        if !elem(body[..dash], a, sa) || !elem(body[dash + 1..], b, sb) || sa != sb { return LaneList {}, false; }
        let n = ((b + 32 - a) % 32) as i64 + 1;
        if n > 4 { return LaneList {}, false; }
        for i in n { nums.push((a + i as u32) % 32); }
        sz = sa;
    } else {
        for part in split(body, ',') {
            var r: u32 = 0;
            var k: i64 = 0;
            if nums.len == 4 || !elem(part, r, k) { return LaneList {}, false; }
            if sz >= 0 && k != sz { return LaneList {}, false; }
            sz = k;
            nums.push(r);
        }
    }
    if nums.len < 1 { return LaneList {}, false; }
    for i in 1..nums.len {
        if nums[i] != (nums[0] + i as u32) % 32 { return LaneList {}, false; }
    }
    if idx >= (16 >> sz) { return LaneList {}, false; }
    return LaneList { first: nums[0], n: nums.len, sz_log: sz as u32, index: idx as u32 }, true;
}

// struct_post reads a post-index operand: an immediate, which must be
// total, or an X register other than xzr. It gives the Rm field.
fn struct_post(m: const u8[:], s: const u8[:], total: i64) -> u32, u8[>..] {
    if is_imm_operand(s) {
        let imm, ok = parse_imm(s);
        if !ok || imm != total { return 0, str(m, " post-index immediate must be ", total); }
        return 31, err_text("");
    }
    let rm, ok = parse_reg(s);
    if !ok || !rm.is64 || rm.num == 31 { return 0, str("bad ", m, " post-index operand ", quoted(s)); }
    return rm.num, err_text("");
}

// encode_ld_st_struct encodes ld1-ld4, st1-st4 (whole registers or a lane)
// and ld1r-ld4r.
fn encode_ld_st_struct(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..] {
    let load, selem, rep, okn = struct_name(m);
    if !okn { return 0, str("unknown instruction ", quoted(m)); }
    if ops.len < 2 || ops.len > 3 { return 0, str(m, " expects {list}, [Xn|SP]{, #imm|Xm}"); }
    let inner, okb = bracketed(ops[1]);
    let base, okr = is_base(inner);
    if !okb || !okr { return 0, str(m, " needs a [Xn|SP] base, got ", quoted(ops[1])); }
    let l: u32 = if load { 1 } else { 0 };
    let lanes, is_lane = parse_lane_list(ops[0]);
    if is_lane {
        if rep { return 0, str(m, " loads every lane: no index"); }
        if lanes.n != selem { return 0, str(m, " needs a list of ", selem, " register", if selem > 1 { "s" } else { "" }); }
        // opc: b 00x, h 01x, s and d 10x, x for an odd number of elements
        // past 1 (ld3, ld4); R for two or four
        let r:   u32 = if selem == 2 || selem == 4 { 1 } else { 0 };
        let odd: u32 = if selem >= 3 { 1 } else { 0 };
        let idx = lanes.index;
        var q:    u32 = 0;
        var s:    u32 = 0;
        var size: u32 = 0;
        var opc:  u32 = 0;
        if lanes.sz_log == 0 { opc = odd; q = idx >> 3; s = (idx >> 2) & 1; size = idx & 3; }
        else if lanes.sz_log == 1 { opc = 2 | odd; q = idx >> 2; s = (idx >> 1) & 1; size = (idx & 1) << 1; }
        else if lanes.sz_log == 2 { opc = 4 | odd; q = idx >> 1; s = idx & 1; size = 0; }
        else { opc = 4 | odd; q = idx; s = 0; size = 1; }
        var w = q << 30 | 0x0D000000 | l << 22 | r << 21 | opc << 13 | s << 12 | size << 10 | base.num << 5 | lanes.first;
        if ops.len == 2 { return w, err_text(""); }
        let rm, err = struct_post(m, ops[2], selem << lanes.sz_log);
        if err.len > 0 { return 0, err; }
        return w | 1 << 23 | rm << 16, err_text("");
    }
    var regs: VecReg[..4] = [];
    if !parse_reg_list(ops[0], regs) { return 0, str("bad register list ", quoted(ops[0])); }
    let first = regs[0];
    if rep {
        if regs.len != selem { return 0, str(m, " needs a list of ", selem, " register", if selem > 1 { "s" } else { "" }); }
        let r:   u32 = if selem == 2 || selem == 4 { 1 } else { 0 };
        let opc: u32 = if selem >= 3 { 7 } else { 6 };
        let w = first.q << 30 | 0x0D400000 | r << 21 | opc << 13 | first.size << 10 | base.num << 5 | first.num;
        if ops.len == 2 { return w, err_text(""); }
        let rm, err = struct_post(m, ops[2], selem << first.size);
        if err.len > 0 { return 0, err; }
        return w | 1 << 23 | rm << 16, err_text("");
    }
    if selem > 1 && regs.len != selem { return 0, str(m, " needs a list of ", selem, " registers"); }
    // .1d is ld1's and st1's alone
    if selem > 1 && first.size == 3 && first.q == 0 { return fail("invalid .1d arrangement"); }
    let w = first.q << 30 | 0x0C000000 | l << 22 | multi_opcode(selem, regs.len) << 12 | first.size << 10 | base.num << 5 | first.num;
    if ops.len == 2 { return w, err_text(""); }
    let rm, err = struct_post(m, ops[2], (8 << first.q) * regs.len);
    if err.len > 0 { return 0, err; }
    return w | 1 << 23 | rm << 16, err_text("");
}

fn put_post(out: u8[>..]&, rm: u32, total: i64) {
    if rm == 31 { format(out, ", #", total); return; }
    out.append(", ");
    put_reg(out, rm, true, false);
}

// dis_ld_st_multi decodes the multiple-structure loads and stores.
fn dis_ld_st_multi(out: u8[>..]&, w: u32) -> u8[>..] {
    let q = bits(w, 30, 1);
    let load = bits(w, 22, 1) == 1;
    let post = bits(w, 23, 1) == 1;
    let rm = bits(w, 16, 5);
    let opcode = bits(w, 12, 4);
    let size = bits(w, 10, 2);
    let rn = bits(w, 5, 5);
    let rt = bits(w, 0, 5);
    if bits(w, 21, 1) != 0 || (!post && rm != 0) { return unknown_word(w); }
    var selem = 0;
    var count = 0;
    if opcode == 7 { selem = 1; count = 1; } else if opcode == 10 { selem = 1; count = 2; }
    else if opcode == 6 { selem = 1; count = 3; } else if opcode == 2 { selem = 1; count = 4; }
    else if opcode == 8 { selem = 2; count = 2; } else if opcode == 4 { selem = 3; count = 3; }
    else if opcode == 0 { selem = 4; count = 4; }
    else { return unknown_word(w); }
    if selem > 1 && size == 3 && q == 0 { return unknown_word(w); }
    format(out, if load { "ld" } else { "st" }, selem, " {");
    for i in count {
        if i > 0 { out.append(", "); }
        put_vec(out, (rt + i as u32) % 32, q, size);
    }
    out.append("}, [");
    put_reg(out, rn, true, true);
    out.push(']');
    if post { put_post(out, rm, (8 << q) * count); }
    return ok();
}

// dis_ld_st_single decodes the loads and stores of one lane, and the
// replicating loads.
fn dis_ld_st_single(out: u8[>..]&, w: u32) -> u8[>..] {
    let q = bits(w, 30, 1);
    let post = bits(w, 23, 1) == 1;
    let load = bits(w, 22, 1) == 1;
    let r = bits(w, 21, 1);
    let rm = bits(w, 16, 5);
    let opc = bits(w, 13, 3);
    let s = bits(w, 12, 1);
    let size = bits(w, 10, 2);
    let rn = bits(w, 5, 5);
    let rt = bits(w, 0, 5);
    if !post && rm != 0 { return unknown_word(w); }
    let selem = ((opc & 1) << 1 | r) as i64 + 1;
    if opc >= 6 {
        // ld1r-ld4r: loads only, S 0
        if !load || s != 0 { return unknown_word(w); }
        format(out, "ld", selem, "r {");
        for i in selem {
            if i > 0 { out.append(", "); }
            put_vec(out, (rt + i as u32) % 32, q, size);
        }
        out.append("}, [");
        put_reg(out, rn, true, true);
        out.push(']');
        if post { put_post(out, rm, selem << size); }
        return ok();
    }
    var sz:  u32 = 0;
    var idx: u32 = 0;
    if opc < 2 { sz = 0; idx = q << 3 | s << 2 | size; }
    else if opc < 4 {
        if (size & 1) != 0 { return unknown_word(w); }
        sz = 1;
        idx = q << 2 | s << 1 | size >> 1;
    } else if size == 0 { sz = 2; idx = q << 1 | s; }
    else if size == 1 && s == 0 { sz = 3; idx = q; }
    else { return unknown_word(w); }
    format(out, if load { "ld" } else { "st" }, selem, " {");
    for i in selem {
        if i > 0 { out.append(", "); }
        format(out, "v", (rt + i as u32) % 32, ".", ELEM_LETTERS[sz as i64]);
    }
    format(out, "}[", idx, "], [");
    put_reg(out, rn, true, true);
    out.push(']');
    if post { put_post(out, rm, selem << sz); }
    return ok();
}
