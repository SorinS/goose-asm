// arm64.disasm_neon: the SIMD and floating-point half of the disassembler:
// the vector groups the assembler encodes, scalar floating point, and the
// FP/SIMD loads and stores. Each decoder checks the fields that tell its
// instructions from their neighbours, so a word of another instruction is
// an unknown encoding, never misread as one of these.

namespace arm64;

import std;

fn arr_name(q: u32, size: u32) -> const u8[:] {
    let names: const u8[:][8] = ["8b", "16b", "4h", "8h", "2s", "4s", "1d", "2d"];
    return names[(size * 2 + q) as i64];
}

fn put_vec(out: u8[>..]&, n: u32, q: u32, size: u32) {
    format(out, "v", n, ".", arr_name(q, size));
}

let ELEM_LETTERS: const u8[:][4] = ["b", "h", "s", "d"];

fn put_elem(out: u8[>..]&, n: u32, sz_log: u32, index: u32) {
    format(out, "v", n, ".", ELEM_LETTERS[sz_log as i64], "[", index, "]");
}

// put_fp_reg names a scalar SIMD&FP register of a width in bits.
fn put_fp_reg(out: u8[>..]&, n: u32, nbits: i64) {
    let c: u8 = if nbits == 8 { 'b' } else if nbits == 16 { 'h' } else if nbits == 32 { 's' } else if nbits == 64 { 'd' } else { 'q' };
    out.push(c);
    format(out, n);
}

// The Advanced SIMD data groups the assembler encodes: across lanes, two
// registers miscellaneous, permutes, ext, three same, copy.
fn dis_simd(out: u8[>..]&, w: u32) -> u8[>..] {
    if bits(w, 17, 5) == 0x18 && bits(w, 10, 2) == 2 { return dis_across(out, w); }
    if bits(w, 17, 5) == 0x10 && bits(w, 10, 2) == 2 { return dis_misc(out, w); }
    if bits(w, 29, 1) == 0 && bits(w, 21, 1) == 0 && bits(w, 15, 1) == 0 && bits(w, 10, 2) == 2 { return dis_permute(out, w); }
    if bits(w, 29, 1) == 1 && bits(w, 21, 3) == 0 && bits(w, 15, 1) == 0 && bits(w, 10, 1) == 0 { return dis_ext(out, w); }
    if bits(w, 21, 1) == 1 && bits(w, 10, 1) == 1 { return dis_simd3(out, w); }
    if bits(w, 21, 3) == 0 && bits(w, 15, 1) == 0 && bits(w, 10, 1) == 1 { return dis_copy(out, w); }
    return unknown_word(w);
}

fn dis_ext(out: u8[>..]&, w: u32) -> u8[>..] {
    let q = bits(w, 30, 1);
    let index = bits(w, 11, 4);
    if q == 0 && index > 7 { return unknown_word(w); }
    out.append("ext ");
    put_vec(out, bits(w, 0, 5), q, 0);
    out.append(", ");
    put_vec(out, bits(w, 5, 5), q, 0);
    out.append(", ");
    put_vec(out, bits(w, 16, 5), q, 0);
    format(out, ", #", index);
    return ok();
}

fn dis_permute(out: u8[>..]&, w: u32) -> u8[>..] {
    let q = bits(w, 30, 1);
    let size = bits(w, 22, 2);
    let opcode = bits(w, 12, 3);
    let names: const u8[:][8] = ["", "uzp1", "trn1", "zip1", "", "uzp2", "trn2", "zip2"];
    let name = names[opcode as i64];
    if name.len == 0 || (size == 3 && q == 0) { return unknown_word(w); }
    format(out, name, " ");
    put_vec(out, bits(w, 0, 5), q, size);
    out.append(", ");
    put_vec(out, bits(w, 5, 5), q, size);
    out.append(", ");
    put_vec(out, bits(w, 16, 5), q, size);
    return ok();
}

// dis_misc decodes abs, neg, cnt and not, and the conversions scvtf, ucvtf,
// fcvtzs and fcvtzu.
fn dis_misc(out: u8[>..]&, w: u32) -> u8[>..] {
    let q = bits(w, 30, 1);
    let u = bits(w, 29, 1);
    let size = bits(w, 22, 2);
    let opcode = bits(w, 12, 5);
    let rn = bits(w, 5, 5);
    let rd = bits(w, 0, 5);
    if (opcode == 0x1D && bits(w, 23, 1) == 0) || (opcode == 0x1B && bits(w, 23, 1) == 1) {
        // bit 22 alone is the element size: .2s/.4s single, .2d double
        let sz = bits(w, 22, 1);
        if sz == 1 && q == 0 { return unknown_word(w); }
        var name: const u8[:] = "";
        if opcode == 0x1D { name = if u == 0 { "scvtf" } else { "ucvtf" }; }
        else { name = if u == 0 { "fcvtzs" } else { "fcvtzu" }; }
        let fsize = 2 | sz;
        format(out, name, " ");
        put_vec(out, rd, q, fsize);
        out.append(", ");
        put_vec(out, rn, q, fsize);
        return ok();
    }
    var name: const u8[:] = "";
    if opcode == 0x0B {
        if size == 3 && q == 0 { return unknown_word(w); }
        name = if u == 0 { "abs" } else { "neg" };
    } else if opcode == 0x05 && size == 0 {
        name = if u == 0 { "cnt" } else { "not" };
    } else {
        return unknown_word(w);
    }
    format(out, name, " ");
    put_vec(out, rd, q, size);
    out.append(", ");
    put_vec(out, rn, q, size);
    return ok();
}

fn dis_across(out: u8[>..]&, w: u32) -> u8[>..] {
    let q = bits(w, 30, 1);
    let u = bits(w, 29, 1);
    let size = bits(w, 22, 2);
    let opcode = bits(w, 12, 5);
    var name: const u8[:] = "";
    if opcode == 0x1B && u == 0 { name = "addv"; }
    else if opcode == 0x0A { name = if u == 0 { "smaxv" } else { "umaxv" }; }
    else if opcode == 0x1A { name = if u == 0 { "sminv" } else { "uminv" }; }
    else { return unknown_word(w); }
    if size == 3 || (size == 2 && q == 0) { return unknown_word(w); }
    format(out, name, " ");
    put_fp_reg(out, bits(w, 0, 5), 8 << size);
    out.append(", ");
    put_vec(out, bits(w, 5, 5), q, size);
    return ok();
}

// dis_copy decodes dup, umov, smov and ins.
fn dis_copy(out: u8[>..]&, w: u32) -> u8[>..] {
    let q = bits(w, 30, 1);
    let op = bits(w, 29, 1);
    let imm5 = bits(w, 16, 5);
    let imm4 = bits(w, 11, 4);
    let rn = bits(w, 5, 5);
    let rd = bits(w, 0, 5);
    var sz: u32 = 0;
    while sz < 4 && (imm5 & (1 << sz)) == 0 { sz += 1; }
    if sz > 3 { return unknown_word(w); }
    let index = imm5 >> (sz + 1);
    if op == 1 {
        // ins (element): the source index is imm4 above the element size
        if q == 0 || (imm4 & ((1 << sz) - 1)) != 0 { return unknown_word(w); }
        out.append("ins ");
        put_elem(out, rd, sz, index);
        out.append(", ");
        put_elem(out, rn, sz, imm4 >> sz);
        return ok();
    }
    if imm4 == 0 {
        if sz == 3 && q == 0 { return unknown_word(w); }
        out.append("dup ");
        put_vec(out, rd, q, sz);
        out.append(", ");
        put_elem(out, rn, sz, index);
        return ok();
    }
    if imm4 == 1 {
        if sz == 3 && q == 0 { return unknown_word(w); }
        out.append("dup ");
        put_vec(out, rd, q, sz);
        out.append(", ");
        put_reg(out, rn, sz == 3, false);
        return ok();
    }
    if imm4 == 3 {
        if q == 0 { return unknown_word(w); }
        out.append("ins ");
        put_elem(out, rd, sz, index);
        out.append(", ");
        put_reg(out, rn, sz == 3, false);
        return ok();
    }
    if imm4 == 7 {
        if (q == 1) != (sz == 3) { return unknown_word(w); }
        out.append("umov ");
        put_reg(out, rd, q == 1, false);
        out.append(", ");
        put_elem(out, rn, sz, index);
        return ok();
    }
    if imm4 == 5 {
        if sz > (if q == 1 { 2 } else { 1 }) { return unknown_word(w); }
        out.append("smov ");
        put_reg(out, rd, q == 1, false);
        out.append(", ");
        put_elem(out, rn, sz, index);
        return ok();
    }
    return unknown_word(w);
}

// dis_by_elem decodes mul, mla, mls, fmul, fmla and fmls by element.
fn dis_by_elem(out: u8[>..]&, w: u32) -> u8[>..] {
    let q = bits(w, 30, 1);
    let u = bits(w, 29, 1);
    let size = bits(w, 22, 2);
    let l = bits(w, 21, 1);
    let m = bits(w, 20, 1);
    let rm4 = bits(w, 16, 4);
    let opcode = bits(w, 12, 4);
    let h = bits(w, 11, 1);
    var name: const u8[:] = "";
    var fp = false;
    if u == 0 && opcode == 8 { name = "mul"; }
    else if u == 1 && opcode == 0 { name = "mla"; }
    else if u == 1 && opcode == 4 { name = "mls"; }
    else if u == 0 && opcode == 9 { name = "fmul"; fp = true; }
    else if u == 0 && opcode == 1 { name = "fmla"; fp = true; }
    else if u == 0 && opcode == 5 { name = "fmls"; fp = true; }
    else { return unknown_word(w); }
    if fp {
        if size < 2 || (size == 3 && (l == 1 || q == 0)) { return unknown_word(w); }
    } else if size != 1 && size != 2 {
        return unknown_word(w);
    }
    var index: u32 = 0;
    var rm:    u32 = 0;
    if size == 1 { index = h << 2 | l << 1 | m; rm = rm4; }
    else if size == 2 { index = h << 1 | l; rm = m << 4 | rm4; }
    else { index = h; rm = m << 4 | rm4; }
    format(out, name, " ");
    put_vec(out, bits(w, 0, 5), q, size);
    out.append(", ");
    put_vec(out, bits(w, 5, 5), q, size);
    out.append(", ");
    put_elem(out, rm, size, index);
    return ok();
}

// dis_mod_imm decodes movi and mvni (the modified-immediate forms the
// assembler encodes).
fn dis_mod_imm(out: u8[>..]&, w: u32) -> u8[>..] {
    let q = bits(w, 30, 1);
    let op = bits(w, 29, 1);
    let cmode = bits(w, 12, 4);
    let imm8 = bits(w, 16, 3) << 5 | bits(w, 5, 5);
    let rd = bits(w, 0, 5);
    if bits(w, 11, 1) != 0 { return unknown_word(w); }
    if cmode == 0xE && op == 1 {
        if q == 0 { return unknown_word(w); }
        var v: u64 = 0;
        for i in 8 {
            if (imm8 & (1 << i)) != 0 { v = v | ((0xFF as u64) << (8 * i)); }
        }
        out.append("movi ");
        put_vec(out, rd, q, 3);
        out.append(", #");
        put_hex(out, v);
        return ok();
    }
    if cmode == 0xE {
        out.append("movi ");
        put_vec(out, rd, q, 0);
        out.append(", #");
        put_hex(out, imm8);
        return ok();
    }
    var size:  u32 = 0;
    var shift: u32 = 0;
    if (cmode & 0xD) == 0x8 { size = 1; shift = ((cmode >> 1) & 1) * 8; }
    else if (cmode & 0x9) == 0 { size = 2; shift = ((cmode >> 1) & 3) * 8; }
    else { return unknown_word(w); }
    out.append(if op == 1 { "mvni " } else { "movi " });
    put_vec(out, rd, q, size);
    out.append(", #");
    put_hex(out, imm8);
    if shift != 0 { format(out, ", lsl #", shift); }
    return ok();
}

// dis_shift_imm decodes shl, sshr, ushr, ssra and usra (and with immh 0,
// the modified immediates).
fn dis_shift_imm(out: u8[>..]&, w: u32) -> u8[>..] {
    let q = bits(w, 30, 1);
    let u = bits(w, 29, 1);
    let immh = bits(w, 19, 4);
    let immb = bits(w, 16, 3);
    let opcode = bits(w, 11, 5);
    if immh == 0 { return dis_mod_imm(out, w); }
    var name: const u8[:] = "";
    if opcode == 0x0A && u == 0 { name = "shl"; }
    else if opcode == 0x00 { name = if u == 0 { "sshr" } else { "ushr" }; }
    else if opcode == 0x02 { name = if u == 0 { "ssra" } else { "usra" }; }
    else { return unknown_word(w); }
    var size: u32 = 0;
    var b = immh;
    while b > 1 { size += 1; b = b >> 1; }
    if size == 3 && q == 0 { return unknown_word(w); }
    let esize: i64 = 8 << size;
    let immhb = (immh << 3 | immb) as i64;
    let shift = if opcode == 0x0A { immhb - esize } else { 2 * esize - immhb };
    format(out, name, " ");
    put_vec(out, bits(w, 0, 5), q, size);
    out.append(", ");
    put_vec(out, bits(w, 5, 5), q, size);
    format(out, ", #", shift);
    return ok();
}

// dis_simd3 decodes the integer three-same instructions the assembler
// encodes (and hands the floating-point ones to dis_simd3f).
fn dis_simd3(out: u8[>..]&, w: u32) -> u8[>..] {
    let q = bits(w, 30, 1);
    let u = bits(w, 29, 1);
    let size = bits(w, 22, 2);
    let opcode = bits(w, 11, 5);
    if opcode >= 0x18 { return dis_simd3f(out, w); }
    var name: const u8[:] = "";
    var asize = size;
    var max: u32 = 3;
    if opcode == 0x10 { name = if u == 0 { "add" } else { "sub" }; }
    else if opcode == 0x13 && u == 0 { name = "mul"; max = 2; }
    else if opcode == 0x06 { name = if u == 0 { "cmgt" } else { "cmhi" }; }
    else if opcode == 0x07 { name = if u == 0 { "cmge" } else { "cmhs" }; }
    else if opcode == 0x11 { name = if u == 0 { "cmtst" } else { "cmeq" }; }
    else if opcode == 0x17 && u == 0 { name = "addp"; }
    else if opcode == 0x0C { name = if u == 0 { "smax" } else { "umax" }; max = 2; }
    else if opcode == 0x0D { name = if u == 0 { "smin" } else { "umin" }; max = 2; }
    else if opcode == 0x14 { name = if u == 0 { "smaxp" } else { "umaxp" }; max = 2; }
    else if opcode == 0x15 { name = if u == 0 { "sminp" } else { "uminp" }; max = 2; }
    else if opcode == 0x03 {
        // the logical ones: the size field picks the operation; .8b or .16b
        asize = 0;
        if u == 1 {
            if size != 0 { return unknown_word(w); }
            name = "eor";
        } else {
            let names: const u8[:][4] = ["and", "bic", "orr", "orn"];
            name = names[size as i64];
        }
    } else {
        return unknown_word(w);
    }
    if opcode != 0x03 && (size > max || (size == 3 && q == 0)) { return unknown_word(w); }
    format(out, name, " ");
    put_vec(out, bits(w, 0, 5), q, asize);
    out.append(", ");
    put_vec(out, bits(w, 5, 5), q, asize);
    out.append(", ");
    put_vec(out, bits(w, 16, 5), q, asize);
    return ok();
}

// dis_simd3f decodes the floating-point three-same instructions: .2s, .4s
// (bit 22 0) or .2d (1).
fn dis_simd3f(out: u8[>..]&, w: u32) -> u8[>..] {
    let q = bits(w, 30, 1);
    let u = bits(w, 29, 1);
    let a = bits(w, 23, 1);
    let sz = bits(w, 22, 1);
    let opcode = bits(w, 11, 5);
    let k = u << 6 | a << 5 | opcode;
    var name: const u8[:] = "";
    if k == 0x1A { name = "fadd"; }
    else if k == (1 << 5 | 0x1A) { name = "fsub"; }
    else if k == (1 << 6 | 0x1B) { name = "fmul"; }
    else if k == (1 << 6 | 0x1F) { name = "fdiv"; }
    else if k == 0x1E { name = "fmax"; }
    else if k == (1 << 5 | 0x1E) { name = "fmin"; }
    else if k == 0x18 { name = "fmaxnm"; }
    else if k == (1 << 5 | 0x18) { name = "fminnm"; }
    else if k == 0x1C { name = "fcmeq"; }
    else if k == (1 << 6 | 0x1C) { name = "fcmge"; }
    else if k == (1 << 6 | 1 << 5 | 0x1C) { name = "fcmgt"; }
    else if k == (1 << 6 | 0x1A) { name = "faddp"; }
    else if k == (1 << 6 | 0x1E) { name = "fmaxp"; }
    else if k == (1 << 6 | 1 << 5 | 0x1E) { name = "fminp"; }
    else { return unknown_word(w); }
    if sz == 1 && q == 0 { return unknown_word(w); }
    let size = 2 | sz;
    format(out, name, " ");
    put_vec(out, bits(w, 0, 5), q, size);
    out.append(", ");
    put_vec(out, bits(w, 5, 5), q, size);
    out.append(", ");
    put_vec(out, bits(w, 16, 5), q, size);
    return ok();
}

// fp_width is the width in bits of an ftype: S 00, D 01, H 11; 0 for the
// reserved 10.
fn fp_width(ftype: u32) -> i64 {
    if ftype == 0 { return 32; }
    if ftype == 1 { return 64; }
    if ftype == 3 { return 16; }
    return 0;
}

fn dis_fp_arith3(out: u8[>..]&, w: u32) -> u8[>..] {
    let wd = fp_width(bits(w, 22, 2));
    if wd == 0 || bits(w, 29, 3) != 0 { return unknown_word(w); }
    let names: const u8[:][4] = ["fmadd", "fmsub", "fnmadd", "fnmsub"];
    let op = bits(w, 21, 1) << 1 | bits(w, 15, 1);
    format(out, names[op as i64], " ");
    put_fp_reg(out, bits(w, 0, 5), wd);
    out.append(", ");
    put_fp_reg(out, bits(w, 5, 5), wd);
    out.append(", ");
    put_fp_reg(out, bits(w, 16, 5), wd);
    out.append(", ");
    put_fp_reg(out, bits(w, 10, 5), wd);
    return ok();
}

// dis_fp_data decodes scalar floating point with 1 or 2 sources, compare,
// conditional compare and select, and conversions to and from general
// registers.
fn dis_fp_data(out: u8[>..]&, w: u32) -> u8[>..] {
    if bits(w, 29, 1) != 0 { return unknown_word(w); }
    if bits(w, 21, 1) == 0 { return dis_fp_fixed(out, w); }
    let k = bits(w, 10, 2);
    let sfb = bits(w, 31, 1);
    if k != 0 || bits(w, 10, 6) != 0 {
        // everything but the conversions has sf 0
        if sfb != 0 { return unknown_word(w); }
    }
    if k == 2 { return dis_fp_arith2(out, w); }
    if k == 3 { return dis_fp_csel(out, w); }
    if k == 1 { return dis_fp_ccmp(out, w); }
    let field6 = bits(w, 10, 6);
    if field6 == 0 { return dis_fp_conv_int(out, w); }
    if (field6 & 7) == 4 {
        // fmov of an immediate: imm8 in bits 20-13, bits 9-5 zero
        let wd = fp_width(bits(w, 22, 2));
        if wd == 0 || bits(w, 5, 5) != 0 { return unknown_word(w); }
        out.append("fmov ");
        put_fp_reg(out, bits(w, 0, 5), wd);
        out.append(", ");
        put_fp_imm(out, bits(w, 13, 8));
        return ok();
    }
    if (field6 & 0x1F) == 0x10 { return dis_fp_arith1(out, w); }
    if (field6 & 0xF) == 0x8 && bits(w, 14, 2) == 0 { return dis_fp_compare(out, w); }
    return unknown_word(w);
}

fn dis_fp_arith2(out: u8[>..]&, w: u32) -> u8[>..] {
    let wd = fp_width(bits(w, 22, 2));
    let opcode = bits(w, 12, 4);
    if wd == 0 || opcode > 8 { return unknown_word(w); }
    let names: const u8[:][9] = ["fmul", "fdiv", "fadd", "fsub", "fmax", "fmin", "fmaxnm", "fminnm", "fnmul"];
    format(out, names[opcode as i64], " ");
    put_fp_reg(out, bits(w, 0, 5), wd);
    out.append(", ");
    put_fp_reg(out, bits(w, 5, 5), wd);
    out.append(", ");
    put_fp_reg(out, bits(w, 16, 5), wd);
    return ok();
}

fn dis_fp_arith1(out: u8[>..]&, w: u32) -> u8[>..] {
    let opcode = bits(w, 15, 6);
    let ftype = bits(w, 22, 2);
    let rn = bits(w, 5, 5);
    let rd = bits(w, 0, 5);
    if opcode == 6 && ftype == 1 {
        out.append("bfcvt ");
        put_fp_reg(out, rd, 16);
        out.append(", ");
        put_fp_reg(out, rn, 32);
        return ok();
    }
    if (opcode >> 2) == 1 {
        // fcvt: the source's width in ftype, the destination's in the opcode
        let src = fp_width(ftype);
        let dst = fp_width(opcode & 3);
        if src == 0 || dst == 0 || src == dst { return unknown_word(w); }
        out.append("fcvt ");
        put_fp_reg(out, rd, dst);
        out.append(", ");
        put_fp_reg(out, rn, src);
        return ok();
    }
    if opcode > 19 { return unknown_word(w); }
    let name = FP_ARITH1_NAMES[opcode as i64];
    let wd = fp_width(ftype);
    if name.len == 0 || wd == 0 || (opcode >= 16 && wd == 16) { return unknown_word(w); }
    format(out, name, " ");
    put_fp_reg(out, rd, wd);
    out.append(", ");
    put_fp_reg(out, rn, wd);
    return ok();
}

fn dis_fp_conv_int(out: u8[>..]&, w: u32) -> u8[>..] {
    let rmode = bits(w, 19, 2);
    let opcode = bits(w, 16, 3);
    let is64 = bits(w, 31, 1) == 1;
    let ftype = bits(w, 22, 2);
    let wd = fp_width(ftype);
    let rn = bits(w, 5, 5);
    let rd = bits(w, 0, 5);
    if ftype == 2 && is64 && rmode == 1 && (opcode == 6 || opcode == 7) {
        // fmov between an X register and the top half of a vector
        out.append("fmov ");
        if opcode == 7 {
            format(out, "v", rd, ".d[1], ");
            put_reg(out, rn, true, false);
        } else {
            put_reg(out, rd, true, false);
            format(out, ", v", rn, ".d[1]");
        }
        return ok();
    }
    if ftype == 1 && !is64 && rmode == 3 && opcode == 6 {
        out.append("fjcvtzs ");
        put_reg(out, rd, false, false);
        out.append(", ");
        put_fp_reg(out, rn, 64);
        return ok();
    }
    if wd == 0 { return unknown_word(w); }
    let k = rmode << 3 | opcode;
    if k == 7 || k == 6 {
        // fmov between a general register and S (W), D (X) or H (either)
        if (wd == 32 && is64) || (wd == 64 && !is64) { return unknown_word(w); }
        out.append("fmov ");
        if k == 7 {
            put_fp_reg(out, rd, wd);
            out.append(", ");
            put_reg(out, rn, is64, false);
        } else {
            put_reg(out, rd, is64, false);
            out.append(", ");
            put_fp_reg(out, rn, wd);
        }
        return ok();
    }
    if k == 2 || k == 3 {
        format(out, if k == 2 { "scvtf " } else { "ucvtf " });
        put_fp_reg(out, rd, wd);
        out.append(", ");
        put_reg(out, rn, is64, false);
        return ok();
    }
    let name = fcvt_int_name(rmode, opcode);
    if name.len > 0 {
        format(out, name, " ");
        put_reg(out, rd, is64, false);
        out.append(", ");
        put_fp_reg(out, rn, wd);
        return ok();
    }
    return unknown_word(w);
}

// dis_fp_fixed decodes the conversions to and from fixed point: scvtf and
// ucvtf (rmode 00, opcode 010 and 011), fcvtzs and fcvtzu (11, 000 and
// 001), the bits after the point 64 - scale (1-32 for a W register).
fn dis_fp_fixed(out: u8[>..]&, w: u32) -> u8[>..] {
    let is64 = bits(w, 31, 1) == 1;
    let wd = fp_width(bits(w, 22, 2));
    let rmode = bits(w, 19, 2);
    let opcode = bits(w, 16, 3);
    let scale = bits(w, 10, 6);
    if wd == 0 || (!is64 && scale < 32) { return unknown_word(w); }
    let to_fp = rmode == 0 && (opcode == 2 || opcode == 3);
    if !to_fp && !(rmode == 3 && opcode < 2) { return unknown_word(w); }
    format(out, fcvt_int_name(rmode, opcode), " ");
    if to_fp {
        put_fp_reg(out, bits(w, 0, 5), wd);
        out.append(", ");
        put_reg(out, bits(w, 5, 5), is64, false);
    } else {
        put_reg(out, bits(w, 0, 5), is64, false);
        out.append(", ");
        put_fp_reg(out, bits(w, 5, 5), wd);
    }
    format(out, ", #", 64 - scale);
    return ok();
}

fn dis_fp_compare(out: u8[>..]&, w: u32) -> u8[>..] {
    let wd = fp_width(bits(w, 22, 2));
    let opcode2 = bits(w, 0, 5);
    if wd == 0 || (opcode2 & 7) != 0 { return unknown_word(w); }
    out.append(if (opcode2 & 16) != 0 { "fcmpe " } else { "fcmp " });
    put_fp_reg(out, bits(w, 5, 5), wd);
    if (opcode2 & 8) != 0 {
        if bits(w, 16, 5) != 0 { return unknown_word(w); }
        out.append(", #0.0");
    } else {
        out.append(", ");
        put_fp_reg(out, bits(w, 16, 5), wd);
    }
    return ok();
}

fn dis_fp_ccmp(out: u8[>..]&, w: u32) -> u8[>..] {
    let wd = fp_width(bits(w, 22, 2));
    if wd == 0 { return unknown_word(w); }
    out.append(if bits(w, 4, 1) == 1 { "fccmpe " } else { "fccmp " });
    put_fp_reg(out, bits(w, 5, 5), wd);
    out.append(", ");
    put_fp_reg(out, bits(w, 16, 5), wd);
    format(out, ", #", bits(w, 0, 4), ", ", COND_NAMES[bits(w, 12, 4) as i64]);
    return ok();
}

fn dis_fp_csel(out: u8[>..]&, w: u32) -> u8[>..] {
    let wd = fp_width(bits(w, 22, 2));
    if wd == 0 { return unknown_word(w); }
    out.append("fcsel ");
    put_fp_reg(out, bits(w, 0, 5), wd);
    out.append(", ");
    put_fp_reg(out, bits(w, 5, 5), wd);
    out.append(", ");
    put_fp_reg(out, bits(w, 16, 5), wd);
    format(out, ", ", COND_NAMES[bits(w, 12, 4) as i64]);
    return ok();
}

// dis_fp_load_store decodes ldr, str, ldur and stur of B, H, S, D and Q
// registers.
fn dis_fp_load_store(out: u8[>..]&, w: u32) -> u8[>..] {
    let size = bits(w, 30, 2);
    let opc = bits(w, 22, 2);
    var nbits: i64 = 0;
    if size == 0 { nbits = if (opc >> 1) == 1 { 128 } else { 8 }; }
    else {
        if (opc >> 1) == 1 { return unknown_word(w); }
        nbits = 8 << size;
    }
    var rt: u8[>..] = [];
    put_fp_reg(rt, bits(w, 0, 5), nbits);
    let scale = nbits / 8;
    return dis_ls_mode(out, w, (opc & 1) == 0, "", rt, log2_of(scale), scale);
}
