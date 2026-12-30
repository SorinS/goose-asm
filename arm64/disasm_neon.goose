// arm64.disasm_neon: the SIMD and floating-point half of the disassembler:
// the dispatch to the Advanced SIMD groups (whose decoders are beside
// their tables, in advsimd.goose and advsimd2.goose), the permutes, ext and the
// copies, scalar floating point, and the FP/SIMD loads and stores. Each decoder checks the fields that tell its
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

// The Advanced SIMD vector groups (0 Q U 01110 ...), told apart by their
// fixed bits: three same (bit 21 and bit 10 set), three different (bit 21,
// bits 11-10 00), two registers (bits 21-17 10000) and its half-precision
// form (bits 22-17 111100), across lanes (11000), the AES ones (10100,
// crypto.goose's),
// half-precision three same (bits 22-21 10, bits 15-14 00, bit 10), the
// extra three-same group (bit 21 0, bits 15 and 10), the permutes, ext,
// the copies, tbl and tbx.
fn dis_simd(out: u8[>..]&, w: u32) -> u8[>..] {
    if bits(w, 21, 1) == 1 && bits(w, 10, 1) == 1 { return dis_same3(out, w, false, false); }
    if bits(w, 21, 1) == 1 && bits(w, 10, 2) == 0 { return dis_diff3(out, w, false); }
    if bits(w, 17, 5) == 0x10 && bits(w, 10, 2) == 2 { return dis_misc2(out, w, false, false); }
    if bits(w, 17, 5) == 0x18 && bits(w, 10, 2) == 2 { return dis_across(out, w); }
    if bits(w, 17, 5) == 0x14 && bits(w, 10, 2) == 2 { return dis_crypto(out, w); }
    if bits(w, 17, 6) == 0x3C && bits(w, 10, 2) == 2 { return dis_misc2(out, w, false, true); }
    if bits(w, 21, 2) == 2 && bits(w, 14, 2) == 0 && bits(w, 10, 1) == 1 { return dis_same3(out, w, false, true); }
    if bits(w, 21, 1) == 0 && bits(w, 15, 1) == 1 && bits(w, 10, 1) == 1 { return dis_extra3(out, w, false); }
    if bits(w, 29, 1) == 0 && bits(w, 21, 1) == 0 && bits(w, 15, 1) == 0 && bits(w, 10, 2) == 2 { return dis_permute(out, w); }
    if bits(w, 29, 1) == 1 && bits(w, 21, 3) == 0 && bits(w, 15, 1) == 0 && bits(w, 10, 1) == 0 { return dis_ext(out, w); }
    if bits(w, 21, 3) == 0 && bits(w, 15, 1) == 0 && bits(w, 10, 1) == 1 { return dis_copy(out, w); }
    if bits(w, 29, 1) == 0 && bits(w, 21, 3) == 0 && bits(w, 15, 1) == 0 && bits(w, 10, 2) == 0 { return dis_tbl(out, w); }
    return unknown_word(w);
}

// The scalar groups (01 U 11110 ...): as the vector ones, and pairwise
// (bits 21-17 11000), dup of an element (bits 23-21 000, bit 10).
fn dis_simd_scalar(out: u8[>..]&, w: u32) -> u8[>..] {
    if bits(w, 21, 1) == 1 && bits(w, 10, 1) == 1 { return dis_same3(out, w, true, false); }
    if bits(w, 21, 1) == 1 && bits(w, 10, 2) == 0 { return dis_diff3(out, w, true); }
    if bits(w, 17, 5) == 0x10 && bits(w, 10, 2) == 2 { return dis_misc2(out, w, true, false); }
    if bits(w, 17, 5) == 0x18 && bits(w, 10, 2) == 2 { return dis_pairwise(out, w); }
    if bits(w, 17, 6) == 0x3C && bits(w, 10, 2) == 2 { return dis_misc2(out, w, true, true); }
    if bits(w, 21, 2) == 2 && bits(w, 14, 2) == 0 && bits(w, 10, 1) == 1 { return dis_same3(out, w, true, true); }
    if bits(w, 21, 1) == 0 && bits(w, 15, 1) == 1 && bits(w, 10, 1) == 1 { return dis_extra3(out, w, true); }
    if bits(w, 21, 3) == 0 && bits(w, 15, 1) == 0 && bits(w, 10, 1) == 1 { return dis_dup_scalar(out, w); }
    // the SHA ones: three registers (bit 21 0, bit 15 0, bits 11-10 00), two
    // (bits 21-17 10100)
    if bits(w, 21, 1) == 0 && bits(w, 15, 1) == 0 && bits(w, 10, 2) == 0 { return dis_crypto(out, w); }
    if bits(w, 17, 5) == 0x14 && bits(w, 10, 2) == 2 { return dis_crypto(out, w); }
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
