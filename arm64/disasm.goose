// arm64.disasm: one 32-bit word to the instruction's text, for exactly the
// forms the assembler encodes, so that assembling the text gives the word
// back. The text is canonical: the instruction itself, never an alias (cmp
// is subs xzr, mov is orr or add, lsl is ubfm), immediates in decimal but
// for the logical, move-wide and vector ones in hexadecimal, as llvm-mc
// writes them, and a PC-relative target as the offset from the
// instruction, "#n", which assembles to the same word anywhere.
//
// This file: the dispatch and the integer instructions; disasm_neon.goose
// has the SIMD and floating-point ones.

namespace arm64;

import std;

// disassemble is the text of one instruction word, or an error.
fn disassemble(w: u32) -> u8[>..], u8[>..] {
    var out: u8[>..] = [];
    let err = dis_word(out, w);
    if err.len > 0 { out.clear(); }
    return out, err;
}

// disassemble_bytes is the text of the instruction in 4 bytes,
// little-endian.
fn disassemble_bytes(b: const u8[:]) -> u8[>..], u8[>..] {
    if b.len != 4 {
        var out: u8[>..] = [];
        return out, str("arm64 disasm: need 4 bytes, got ", b.len);
    }
    let w: u32 = b[0] | (b[1] as u32) << 8 | (b[2] as u32) << 16 | (b[3] as u32) << 24;
    return disassemble(w);
}

fn unknown_word(w: u32) -> u8[>..] {
    var e: u8[>..] = [];
    e.append("arm64 disasm: unknown encoding ");
    format_uint(e, w, 16, 8, '0');
    return e;
}

fn bits(w: u32, lo: i64, n: i64) -> u32 { (w >> lo) & ((1 << n) - 1) }

// sext is the low n bits of v, sign-extended.
fn sext(v: u32, n: i64) -> i64 {
    let shift = 32 - n;
    return (v << shift) as! i32 >> shift;
}

// put_reg is register n's name: x or w by is64; 31 is sp/wsp when sp, else
// xzr/wzr.
fn put_reg(out: u8[>..]&, n: u32, is64: bool, sp: bool) {
    if n == 31 {
        if sp { out.append(if is64 { "sp" } else { "wsp" }); }
        else { out.append(if is64 { "xzr" } else { "wzr" }); }
        return;
    }
    out.push(if is64 { 'x' } else { 'w' });
    format(out, n);
}

fn put_hex(out: u8[>..]&, v: u64) {
    out.append("0x");
    format_uint(out, v, 16);
}

let SHIFT_NAMES_D: const u8[:][4] = ["lsl", "lsr", "asr", "ror"];
let EXTEND_NAMES:  const u8[:][8] = ["uxtb", "uxth", "uxtw", "uxtx", "sxtb", "sxth", "sxtw", "sxtx"];

// dis_word appends the text of w to out: an error, or "".
fn dis_word(out: u8[>..]&, w: u32) -> u8[>..] {
    if (w >> 16) == 0 {
        format(out, "udf #", w);
        return ok();
    }
    let op0 = bits(w, 23, 6);
    if op0 == 0x22 { return dis_add_sub_imm(out, w); }
    if op0 == 0x23 {
        if bits(w, 22, 1) == 0 { return dis_addg(out, w); }
        return dis_cssc_imm(out, w);
    }
    if bits(w, 24, 6) == 0x08 { return dis_excl(out, w); }
    if bits(w, 24, 6) == 0x19 {
        // ldapur and stlur (bit 21 0, bits 11-10 0); the tag loads and stores
        // (size 3, bit 21 1)
        if bits(w, 21, 1) == 0 && bits(w, 10, 2) == 0 { return dis_unscaled_family(out, w, true); }
        if bits(w, 30, 2) == 3 && bits(w, 21, 1) == 1 { return dis_mte_mem(out, w); }
        return unknown_word(w);
    }
    if bits(w, 21, 10) == 0x1D6 && bits(w, 10, 6) == 0 { return dis_subp(out, w); }
    if op0 == 0x24 { return dis_logical_imm(out, w); }
    if op0 == 0x25 { return dis_move_wide(out, w); }
    if op0 == 0x26 { return dis_bitfield(out, w); }
    if op0 == 0x27 { return dis_extr(out, w); }
    if bits(w, 24, 5) == 0x10 { return dis_adr(out, w); }
    if bits(w, 21, 8) == 0xD0 { return dis_carry(out, w); }
    if bits(w, 21, 8) == 0xD2 { return dis_cond_cmp(out, w); }
    if bits(w, 21, 8) == 0xD4 { return dis_cond_sel(out, w); }
    if bits(w, 24, 7) == 0x1B { return dis_mul(out, w); }
    if bits(w, 21, 10) == 0x0D6 { return dis_dp2(out, w); }
    if bits(w, 21, 10) == 0x2D6 { return dis_dp1(out, w); }
    if bits(w, 24, 5) == 0x0B { return dis_add_sub_reg(out, w); }
    if bits(w, 24, 5) == 0x0A { return dis_logical_reg(out, w); }
    if (w & 0x3B000000) == 0x18000000 { return dis_literal(out, w); }
    if bits(w, 24, 6) == 0x38 {
        // the atomic operations (bit 21 1, bits 11-10 00), ldraa and ldrab
        // (bit 21 1, bit 10 1), the unprivileged loads and stores (bit 21 0,
        // bits 11-10 10)
        if bits(w, 21, 1) == 1 && bits(w, 10, 2) == 0 { return dis_lse(out, w); }
        if bits(w, 21, 1) == 1 && bits(w, 10, 1) == 1 {
            if bits(w, 30, 2) != 3 { return unknown_word(w); }
            return dis_ldra(out, w);
        }
        if bits(w, 21, 1) == 0 && bits(w, 10, 2) == 2 { return dis_unscaled_family(out, w, false); }
    }
    if bits(w, 24, 6) == 0x39 || bits(w, 24, 6) == 0x38 {
        if bits(w, 30, 2) == 3 && bits(w, 22, 2) == 2 { return dis_prfm(out, w); }
        return dis_load_store(out, w);
    }
    if bits(w, 24, 6) == 0x3C || bits(w, 24, 6) == 0x3D { return dis_fp_load_store(out, w); }
    if bits(w, 24, 7) & 0x5F == 0x1E { return dis_fp_data(out, w); }
    if bits(w, 24, 7) & 0x5F == 0x1F { return dis_fp_arith3(out, w); }
    if (w >> 24) & 0x9F == 0x0E { return dis_simd(out, w); }
    if (w >> 24) & 0xBF == 0x0C { return dis_ld_st_multi(out, w); }
    if (w >> 24) & 0xBF == 0x0D { return dis_ld_st_single(out, w); }
    if (w >> 24) & 0x9F == 0x0F {
        if bits(w, 10, 1) == 0 { return dis_elem(out, w, false); }
        if bits(w, 23, 1) == 0 {
            if bits(w, 19, 4) == 0 { return dis_modimm(out, w); }
            return dis_shift(out, w, false);
        }
        return unknown_word(w);
    }
    if (w >> 24) & 0xDF == 0x5E { return dis_simd_scalar(out, w); }
    if (w >> 24) == 0xCE { return dis_crypto(out, w); }
    if (w >> 24) & 0xDF == 0x5F {
        if bits(w, 10, 1) == 0 { return dis_elem(out, w, true); }
        if bits(w, 23, 1) == 0 && bits(w, 19, 4) != 0 { return dis_shift(out, w, true); }
        return unknown_word(w);
    }
    if bits(w, 25, 5) == 0x14 || bits(w, 25, 5) == 0x16 { return dis_pair(out, w); }
    if bits(w, 26, 5) == 0x05 { return dis_branch_imm(out, w); }
    if (w >> 24) == 0x54 { return dis_branch_cond(out, w); }
    if bits(w, 25, 6) == 0x1A { return dis_cmp_branch(out, w); }
    if bits(w, 25, 6) == 0x1B { return dis_test_branch(out, w); }
    if (w >> 24) == 0xD4 { return dis_exception(out, w); }
    if (w >> 24) == 0xD5 { return dis_system(out, w); }
    if bits(w, 25, 7) == 0x6B { return dis_branch_reg(out, w); }
    return unknown_word(w);
}

fn ok() -> u8[>..] { return err_text(""); }

fn dis_add_sub_imm(out: u8[>..]&, w: u32) -> u8[>..] {
    let is64 = bits(w, 31, 1) == 1;
    let op = bits(w, 30, 1);
    let s = bits(w, 29, 1);
    let names: const u8[:][4] = ["add", "adds", "sub", "subs"];
    out.append(names[(op << 1 | s) as i64]);
    out.push(' ');
    // Rd is the stack pointer for add and sub, the zero register for adds and
    // subs; Rn is always the stack pointer.
    put_reg(out, bits(w, 0, 5), is64, s == 0);
    out.append(", ");
    put_reg(out, bits(w, 5, 5), is64, true);
    format(out, ", #", bits(w, 10, 12));
    if bits(w, 22, 1) == 1 { out.append(", lsl #12"); }
    return ok();
}

fn dis_add_sub_reg(out: u8[>..]&, w: u32) -> u8[>..] {
    let is64 = bits(w, 31, 1) == 1;
    let op = bits(w, 30, 1);
    let s = bits(w, 29, 1);
    let rm = bits(w, 16, 5);
    let rn = bits(w, 5, 5);
    let rd = bits(w, 0, 5);
    let names: const u8[:][4] = ["add", "adds", "sub", "subs"];
    if bits(w, 21, 1) == 1 {
        // the extended register: option and imm3 (0-4)
        if bits(w, 22, 2) != 0 { return unknown_word(w); }
        let option = bits(w, 13, 3);
        let imm3 = bits(w, 10, 3);
        if imm3 > 4 { return unknown_word(w); }
        out.append(names[(op << 1 | s) as i64]);
        out.push(' ');
        put_reg(out, rd, is64, s == 0);
        out.append(", ");
        put_reg(out, rn, is64, true);
        out.append(", ");
        // a 64-bit Rm with uxtx and sxtx, a W register with the others
        put_reg(out, rm, is64 && (option & 3) == 3, false);
        // lsl where the stack pointer is named and the extension is the
        // register's own size (uxtx, uxtw for 32 bits)
        let lsl_ok = (rd == 31 && s == 0) || rn == 31;
        if lsl_ok && option == (if is64 { 3 } else { 2 }) {
            if imm3 != 0 { format(out, ", lsl #", imm3); }
        } else {
            format(out, ", ", EXTEND_NAMES[option as i64]);
            if imm3 != 0 { format(out, " #", imm3); }
        }
        return ok();
    }
    let shift = bits(w, 22, 2);
    let imm6 = bits(w, 10, 6);
    if shift == 3 || (!is64 && imm6 > 31) { return unknown_word(w); }
    out.append(names[(op << 1 | s) as i64]);
    out.push(' ');
    put_reg(out, rd, is64, false);
    out.append(", ");
    put_reg(out, rn, is64, false);
    out.append(", ");
    put_reg(out, rm, is64, false);
    if imm6 != 0 || shift != 0 { format(out, ", ", SHIFT_NAMES_D[shift as i64], " #", imm6); }
    return ok();
}

fn dis_logical_reg(out: u8[>..]&, w: u32) -> u8[>..] {
    let is64 = bits(w, 31, 1) == 1;
    let opc = bits(w, 29, 2);
    let n = bits(w, 21, 1);
    let shift = bits(w, 22, 2);
    let imm6 = bits(w, 10, 6);
    if !is64 && imm6 > 31 { return unknown_word(w); }
    let names: const u8[:][8] = ["and", "orr", "eor", "ands", "bic", "orn", "eon", "bics"];
    out.append(names[(opc + n * 4) as i64]);
    out.push(' ');
    put_reg(out, bits(w, 0, 5), is64, false);
    out.append(", ");
    put_reg(out, bits(w, 5, 5), is64, false);
    out.append(", ");
    put_reg(out, bits(w, 16, 5), is64, false);
    if imm6 != 0 || shift != 0 { format(out, ", ", SHIFT_NAMES_D[shift as i64], " #", imm6); }
    return ok();
}

fn dis_logical_imm(out: u8[>..]&, w: u32) -> u8[>..] {
    let is64 = bits(w, 31, 1) == 1;
    let opc = bits(w, 29, 2);
    let n = bits(w, 22, 1);
    if !is64 && n == 1 { return unknown_word(w); }
    let val, okv = decode_bitmask(n, bits(w, 10, 6), bits(w, 16, 6), if is64 { 64 } else { 32 });
    if !okv { return unknown_word(w); }
    let names: const u8[:][4] = ["and", "orr", "eor", "ands"];
    out.append(names[opc as i64]);
    out.push(' ');
    // Rd is the stack pointer for and, orr, eor, the zero register for ands;
    // Rn is the zero register.
    put_reg(out, bits(w, 0, 5), is64, opc != 3);
    out.append(", ");
    put_reg(out, bits(w, 5, 5), is64, false);
    out.append(", #");
    put_hex(out, val);
    return ok();
}

fn dis_move_wide(out: u8[>..]&, w: u32) -> u8[>..] {
    let is64 = bits(w, 31, 1) == 1;
    let opc = bits(w, 29, 2);
    let hw = bits(w, 21, 2);
    if opc == 1 || (!is64 && hw > 1) { return unknown_word(w); }
    out.append(if opc == 0 { "movn " } else if opc == 2 { "movz " } else { "movk " });
    put_reg(out, bits(w, 0, 5), is64, false);
    out.append(", #");
    put_hex(out, bits(w, 5, 16));
    if hw != 0 { format(out, ", lsl #", hw * 16); }
    return ok();
}

fn dis_bitfield(out: u8[>..]&, w: u32) -> u8[>..] {
    let is64 = bits(w, 31, 1) == 1;
    let opc = bits(w, 29, 2);
    let n = bits(w, 22, 1);
    let immr = bits(w, 16, 6);
    let imms = bits(w, 10, 6);
    if opc == 3 || (n == 1) != is64 || (!is64 && (immr > 31 || imms > 31)) { return unknown_word(w); }
    out.append(if opc == 0 { "sbfm " } else if opc == 1 { "bfm " } else { "ubfm " });
    put_reg(out, bits(w, 0, 5), is64, false);
    out.append(", ");
    put_reg(out, bits(w, 5, 5), is64, false);
    format(out, ", #", immr, ", #", imms);
    return ok();
}

fn dis_extr(out: u8[>..]&, w: u32) -> u8[>..] {
    let is64 = bits(w, 31, 1) == 1;
    let n = bits(w, 22, 1);
    let imms = bits(w, 10, 6);
    if bits(w, 29, 2) != 0 || bits(w, 21, 1) != 0 || (n == 1) != is64 || (!is64 && imms > 31) { return unknown_word(w); }
    out.append("extr ");
    put_reg(out, bits(w, 0, 5), is64, false);
    out.append(", ");
    put_reg(out, bits(w, 5, 5), is64, false);
    out.append(", ");
    put_reg(out, bits(w, 16, 5), is64, false);
    format(out, ", #", imms);
    return ok();
}

fn dis_adr(out: u8[>..]&, w: u32) -> u8[>..] {
    let imm = sext(bits(w, 5, 19) << 2 | bits(w, 29, 2), 21);
    if bits(w, 31, 1) == 1 {
        out.append("adrp ");
        put_reg(out, bits(w, 0, 5), true, false);
        format(out, ", #", imm << 12);
    } else {
        out.append("adr ");
        put_reg(out, bits(w, 0, 5), true, false);
        format(out, ", #", imm);
    }
    return ok();
}

fn dis_carry(out: u8[>..]&, w: u32) -> u8[>..] {
    if bits(w, 10, 6) != 0 { return dis_flagm(out, w); }
    let is64 = bits(w, 31, 1) == 1;
    let names: const u8[:][4] = ["adc", "adcs", "sbc", "sbcs"];
    out.append(names[(bits(w, 30, 1) << 1 | bits(w, 29, 1)) as i64]);
    out.push(' ');
    put_reg(out, bits(w, 0, 5), is64, false);
    out.append(", ");
    put_reg(out, bits(w, 5, 5), is64, false);
    out.append(", ");
    put_reg(out, bits(w, 16, 5), is64, false);
    return ok();
}

fn dis_cond_cmp(out: u8[>..]&, w: u32) -> u8[>..] {
    if bits(w, 29, 1) != 1 || bits(w, 10, 1) != 0 || bits(w, 4, 1) != 0 { return unknown_word(w); }
    let is64 = bits(w, 31, 1) == 1;
    out.append(if bits(w, 30, 1) == 1 { "ccmp " } else { "ccmn " });
    put_reg(out, bits(w, 5, 5), is64, false);
    out.append(", ");
    if bits(w, 11, 1) == 1 {
        format(out, "#", bits(w, 16, 5));
    } else {
        put_reg(out, bits(w, 16, 5), is64, false);
    }
    format(out, ", #", bits(w, 0, 4), ", ", COND_NAMES[bits(w, 12, 4) as i64]);
    return ok();
}

fn dis_cond_sel(out: u8[>..]&, w: u32) -> u8[>..] {
    if bits(w, 29, 1) != 0 || bits(w, 11, 1) != 0 { return unknown_word(w); }
    let is64 = bits(w, 31, 1) == 1;
    let k = bits(w, 30, 1) << 1 | bits(w, 10, 1);
    let names: const u8[:][4] = ["csel", "csinc", "csinv", "csneg"];
    out.append(names[k as i64]);
    out.push(' ');
    put_reg(out, bits(w, 0, 5), is64, false);
    out.append(", ");
    put_reg(out, bits(w, 5, 5), is64, false);
    out.append(", ");
    put_reg(out, bits(w, 16, 5), is64, false);
    format(out, ", ", COND_NAMES[bits(w, 12, 4) as i64]);
    return ok();
}

fn dis_mul(out: u8[>..]&, w: u32) -> u8[>..] {
    let is64 = bits(w, 31, 1) == 1;
    let op = bits(w, 21, 3) << 1 | bits(w, 15, 1);
    let rd = bits(w, 0, 5);
    let rn = bits(w, 5, 5);
    let rm = bits(w, 16, 5);
    let ra = bits(w, 10, 5);
    if bits(w, 29, 2) != 0 { return unknown_word(w); }
    if op == 0 || op == 1 {
        out.append(if op == 0 { "madd " } else { "msub " });
        put_reg(out, rd, is64, false);
        out.append(", ");
        put_reg(out, rn, is64, false);
        out.append(", ");
        put_reg(out, rm, is64, false);
        out.append(", ");
        put_reg(out, ra, is64, false);
        return ok();
    }
    if !is64 { return unknown_word(w); }
    var name: const u8[:] = "";
    if op == 2 { name = "smaddl"; } else if op == 3 { name = "smsubl"; }
    else if op == 10 { name = "umaddl"; } else if op == 11 { name = "umsubl"; }
    if name.len > 0 {
        format(out, name, " ");
        put_reg(out, rd, true, false);
        out.append(", ");
        put_reg(out, rn, false, false);
        out.append(", ");
        put_reg(out, rm, false, false);
        out.append(", ");
        put_reg(out, ra, true, false);
        return ok();
    }
    if (op == 4 || op == 12) && ra == 31 {
        out.append(if op == 4 { "smulh " } else { "umulh " });
        put_reg(out, rd, true, false);
        out.append(", ");
        put_reg(out, rn, true, false);
        out.append(", ");
        put_reg(out, rm, true, false);
        return ok();
    }
    return unknown_word(w);
}

fn dis_dp2(out: u8[>..]&, w: u32) -> u8[>..] {
    if bits(w, 29, 1) != 0 { return unknown_word(w); }
    let is64 = bits(w, 31, 1) == 1;
    let opc = bits(w, 10, 6);
    let rd = bits(w, 0, 5);
    let rn = bits(w, 5, 5);
    let rm = bits(w, 16, 5);
    if opc >= 0x10 && opc <= 0x17 {
        // crc32: sf for the doubleword ones alone
        let sz = opc & 3;
        if is64 != (sz == 3) { return unknown_word(w); }
        let names: const u8[:][4] = ["b", "h", "w", "x"];
        format(out, if (opc & 4) != 0 { "crc32c" } else { "crc32" }, names[sz as i64], " ");
        put_reg(out, rd, false, false);
        out.append(", ");
        put_reg(out, rn, false, false);
        out.append(", ");
        put_reg(out, rm, sz == 3, false);
        return ok();
    }
    if opc >= 0x18 && opc <= 0x1B {
        let names: const u8[:][4] = ["smax", "umax", "smin", "umin"];
        format(out, names[(opc - 0x18) as i64], " ");
        put_reg(out, rd, is64, false);
        out.append(", ");
        put_reg(out, rn, is64, false);
        out.append(", ");
        put_reg(out, rm, is64, false);
        return ok();
    }
    if opc == 0 || opc == 4 || opc == 5 || opc == 0xC {
        if !is64 { return unknown_word(w); }
        if opc == 0 { return dis_subp(out, w); }
        if opc == 0xC {
            out.append("pacga ");
            put_reg(out, rd, true, false);
            out.append(", ");
            put_reg(out, rn, true, false);
            out.append(", ");
            put_reg(out, rm, true, true);
            return ok();
        }
        if opc == 4 {
            out.append("irg ");
            put_reg(out, rd, true, true);
            out.append(", ");
            put_reg(out, rn, true, true);
            if rm != 31 {
                out.append(", ");
                put_reg(out, rm, true, false);
            }
            return ok();
        }
        out.append("gmi ");
        put_reg(out, rd, true, false);
        out.append(", ");
        put_reg(out, rn, true, true);
        out.append(", ");
        put_reg(out, rm, true, false);
        return ok();
    }
    var name: const u8[:] = "";
    if opc == 2 { name = "udiv"; } else if opc == 3 { name = "sdiv"; }
    else if opc == 8 { name = "lslv"; } else if opc == 9 { name = "lsrv"; }
    else if opc == 10 { name = "asrv"; } else if opc == 11 { name = "rorv"; }
    else { return unknown_word(w); }
    format(out, name, " ");
    put_reg(out, bits(w, 0, 5), is64, false);
    out.append(", ");
    put_reg(out, bits(w, 5, 5), is64, false);
    out.append(", ");
    put_reg(out, bits(w, 16, 5), is64, false);
    return ok();
}

// dis_subp decodes subp and subps (the 2-source group's opcode 0, sf set,
// S for subps).
fn dis_subp(out: u8[>..]&, w: u32) -> u8[>..] {
    if bits(w, 31, 1) != 1 { return unknown_word(w); }
    format(out, if bits(w, 29, 1) == 1 { "subps " } else { "subp " });
    put_reg(out, bits(w, 0, 5), true, false);
    out.append(", ");
    put_reg(out, bits(w, 5, 5), true, true);
    out.append(", ");
    put_reg(out, bits(w, 16, 5), true, true);
    return ok();
}

fn dis_dp1(out: u8[>..]&, w: u32) -> u8[>..] {
    if bits(w, 16, 5) == 1 { return dis_pac(out, w); }
    if bits(w, 29, 1) != 0 || bits(w, 16, 5) != 0 { return unknown_word(w); }
    let is64 = bits(w, 31, 1) == 1;
    let opc = bits(w, 10, 6);
    var name: const u8[:] = "";
    if opc == 6 { name = "ctz"; }
    else if opc == 7 { name = "cnt"; }
    else if opc == 8 { name = "abs"; }
    else if opc == 0 { name = "rbit"; }
    else if opc == 1 { name = "rev16"; }
    else if opc == 2 { name = if is64 { "rev32" } else { "rev" }; }
    else if opc == 3 && is64 { name = "rev"; }
    else if opc == 4 { name = "clz"; }
    else if opc == 5 { name = "cls"; }
    else { return unknown_word(w); }
    format(out, name, " ");
    put_reg(out, bits(w, 0, 5), is64, false);
    out.append(", ");
    put_reg(out, bits(w, 5, 5), is64, false);
    return ok();
}

// ls_suffix reverses ls_form: from size and opc, the mnemonic's suffix
// (b, h, sb, sh, sw or none), the data register's width, and whether it is
// a store.
fn ls_suffix(size: u32, opc: u32) -> const u8[:], bool, bool, bool {
    if opc == 0 {
        if size == 0 { return "b", false, true, true; }
        if size == 1 { return "h", false, true, true; }
        return "", size == 3, true, true;
    }
    if opc == 1 {
        if size == 0 { return "b", false, false, true; }
        if size == 1 { return "h", false, false, true; }
        return "", size == 3, false, true;
    }
    if opc == 2 {
        if size == 0 { return "sb", true, false, true; }
        if size == 1 { return "sh", true, false, true; }
        if size == 2 { return "sw", true, false, true; }
        return "", false, false, false;
    }
    if size == 0 { return "sb", false, false, true; }
    if size == 1 { return "sh", false, false, true; }
    return "", false, false, false;
}

// put_mem appends [base] or [base, #off].
fn put_mem(out: u8[>..]&, rn: u32, off: i64) {
    out.push('[');
    put_reg(out, rn, true, true);
    if off != 0 { format(out, ", #", off); }
    out.push(']');
}

// dis_load_store decodes a general-register load or store; dis_fp_load_store
// the FP/SIMD ones. Both share dis_ls_mode for the addressing.
fn dis_load_store(out: u8[>..]&, w: u32) -> u8[>..] {
    let size = bits(w, 30, 2);
    let opc = bits(w, 22, 2);
    let suffix, rt64, store, okf = ls_suffix(size, opc);
    if !okf { return unknown_word(w); }
    // a written-back base that is also the transfer register is
    // unpredictable, and the assembler refuses it
    let mode = bits(w, 10, 2);
    if bits(w, 24, 1) == 0 && bits(w, 21, 1) == 0 && (mode == 1 || mode == 3) && bits(w, 0, 5) == bits(w, 5, 5) && bits(w, 0, 5) != 31 {
        return unknown_word(w);
    }
    var rt: u8[>..] = [];
    put_reg(rt, bits(w, 0, 5), rt64, false);
    return dis_ls_mode(out, w, store, suffix, rt, size, 1 << size);
}

fn dis_ls_mode(out: u8[>..]&, w: u32, store: bool, suffix: const u8[:], rt: const u8[:], shift_log2: i64, scale: i64) -> u8[>..] {
    let rn = bits(w, 5, 5);
    let base = if store { "str" } else { "ldr" };
    if bits(w, 24, 1) == 1 {
        // unsigned offset
        format(out, base, suffix, " ", rt, ", ");
        put_mem(out, rn, bits(w, 10, 12) * scale);
        return ok();
    }
    if bits(w, 21, 1) == 1 {
        if bits(w, 10, 2) != 2 { return unknown_word(w); }
        // register offset
        let option = bits(w, 13, 3);
        let s = bits(w, 12, 1);
        if option != 2 && option != 3 && option != 6 && option != 7 { return unknown_word(w); }
        format(out, base, suffix, " ", rt, ", [");
        put_reg(out, rn, true, true);
        out.append(", ");
        put_reg(out, bits(w, 16, 5), (option & 1) == 1, false);
        if option == 3 {
            if s == 1 { format(out, ", lsl #", shift_log2); }
        } else {
            format(out, ", ", EXTEND_NAMES[option as i64]);
            if s == 1 { format(out, " #", shift_log2); }
        }
        out.push(']');
        return ok();
    }
    let imm9 = sext(bits(w, 12, 9), 9);
    let mode = bits(w, 10, 2);
    if mode == 0 {
        format(out, if store { "stur" } else { "ldur" }, suffix, " ", rt, ", ");
        put_mem(out, rn, imm9);
        return ok();
    }
    if mode == 1 {
        format(out, base, suffix, " ", rt, ", [");
        put_reg(out, rn, true, true);
        format(out, "], #", imm9);
        return ok();
    }
    if mode == 3 {
        format(out, base, suffix, " ", rt, ", [");
        put_reg(out, rn, true, true);
        format(out, ", #", imm9, "]!");
        return ok();
    }
    return unknown_word(w);
}

// dis_literal decodes ldr (literal) and ldrsw (literal), of general and
// FP registers.
fn dis_literal(out: u8[>..]&, w: u32) -> u8[>..] {
    let opc = bits(w, 30, 2);
    let v = bits(w, 26, 1) == 1;
    if opc == 3 && !v { return dis_prfm_literal(out, w); }
    let off = sext(bits(w, 5, 19), 19) << 2;
    let rt = bits(w, 0, 5);
    if v {
        if opc == 3 { return unknown_word(w); }
        out.append("ldr ");
        put_fp_reg(out, rt, if opc == 0 { 32 } else if opc == 1 { 64 } else { 128 });
    } else {
        if opc == 3 { return unknown_word(w); }
        out.append(if opc == 2 { "ldrsw " } else { "ldr " });
        put_reg(out, rt, opc != 0, false);
    }
    format(out, ", #", off);
    return ok();
}

// dis_pair decodes ldp, stp and ldpsw, of general registers and of S, D
// and Q registers.
fn dis_pair(out: u8[>..]&, w: u32) -> u8[>..] {
    let opc = bits(w, 30, 2);
    let v = bits(w, 26, 1) == 1;
    let l = bits(w, 22, 1);
    let mode = bits(w, 23, 2);
    if opc == 1 && !v && l == 0 && mode != 0 { return dis_stgp(out, w); }
    let imm7 = sext(bits(w, 15, 7), 7);
    var name:  const u8[:] = if mode == 0 { if l == 1 { "ldnp" } else { "stnp" } } else { if l == 1 { "ldp" } else { "stp" } };
    var scale: i64         = 0;
    var rt1:   u8[>..]     = [];
    var rt2:   u8[>..]     = [];
    if v {
        if opc == 3 { return unknown_word(w); }
        let fbits: i64 = 32 << opc;
        scale = fbits / 8;
        put_fp_reg(rt1, bits(w, 0, 5), fbits);
        put_fp_reg(rt2, bits(w, 10, 5), fbits);
    } else {
        var is64 = false;
        if opc == 0 { scale = 4; }
        else if opc == 1 {
            if l == 0 || mode == 0 { return unknown_word(w); }
            name = "ldpsw";
            is64 = true;
            scale = 4;
        } else if opc == 2 { is64 = true; scale = 8; }
        else { return unknown_word(w); }
        put_reg(rt1, bits(w, 0, 5), is64, false);
        put_reg(rt2, bits(w, 10, 5), is64, false);
    }
    let off = imm7 * scale;
    let rn = bits(w, 5, 5);
    let t1 = bits(w, 0, 5);
    let t2 = bits(w, 10, 5);
    // unpredictable: a pair load of one register twice, a written-back base
    // that is also a transfer register
    if l == 1 && t1 == t2 && mode != 0 { return unknown_word(w); }
    if !v && mode != 2 && mode != 0 && rn != 31 && (t1 == rn || t2 == rn) { return unknown_word(w); }
    format(out, name, " ", rt1, ", ", rt2, ", ");
    if mode == 2 || mode == 0 {
        put_mem(out, rn, off);
    } else if mode == 3 {
        out.push('[');
        put_reg(out, rn, true, true);
        format(out, ", #", off, "]!");
    } else {
        out.push('[');
        put_reg(out, rn, true, true);
        format(out, "], #", off);
    }
    return ok();
}

fn put_sysreg(out: u8[>..]&, field: u32) {
    let o0 = bits(field, 19, 1);
    let op1 = bits(field, 16, 3);
    let crn = bits(field, 12, 4);
    let crm = bits(field, 8, 4);
    let op2 = bits(field, 5, 3);
    for r in SYSREGS {
        if r.o0 == o0 && r.op1 == op1 && r.crn == crn && r.crm == crm && r.op2 == op2 {
            out.append(r.name);
            return;
        }
    }
    format(out, "s", o0 + 2, "_", op1, "_c", crn, "_c", crm, "_", op2);
}

fn dis_system(out: u8[>..]&, w: u32) -> u8[>..] {
    if (w >> 20) == 0xD53 {
        out.append("mrs ");
        put_reg(out, bits(w, 0, 5), true, false);
        out.append(", ");
        put_sysreg(out, w & 0x000FFFE0);
        return ok();
    }
    if (w >> 20) == 0xD51 {
        out.append("msr ");
        put_sysreg(out, w & 0x000FFFE0);
        out.append(", ");
        put_reg(out, bits(w, 0, 5), true, false);
        return ok();
    }
    if (w & 0xFFF8F01F) == 0xD500401F {
        let op1 = bits(w, 16, 3);
        let op2 = bits(w, 5, 3);
        if op1 == 0 && op2 <= 2 {
            // cfinv, xaflag, axflag
            if bits(w, 8, 4) != 0 { return unknown_word(w); }
            out.append(if op2 == 0 { "cfinv" } else if op2 == 1 { "xaflag" } else { "axflag" });
            return ok();
        }
        for f in PSTATE_FIELDS {
            if f.op1 == op1 && f.op2 == op2 {
                format(out, "msr ", f.name, ", #", bits(w, 8, 4));
                return ok();
            }
        }
        return unknown_word(w);
    }
    if (w & 0xFFFFF01F) == 0xD503201F {
        put_hint(out, bits(w, 8, 4) << 3 | bits(w, 5, 3));
        return ok();
    }
    if (w & 0xFFFFFFC0) == 0xD5031000 {
        out.append(if bits(w, 5, 1) == 1 { "wfit " } else { "wfet " });
        put_reg(out, bits(w, 0, 5), true, false);
        return ok();
    }
    if (w & 0xFFF80000) == 0xD5280000 {
        out.append("sysl ");
        put_reg(out, bits(w, 0, 5), true, false);
        format(out, ", #", bits(w, 16, 3), ", c", bits(w, 12, 4), ", c", bits(w, 8, 4), ", #", bits(w, 5, 3));
        return ok();
    }
    if (w & 0xFFFFF01F) == 0xD503301F {
        let op2 = bits(w, 5, 3);
        let crm = bits(w, 8, 4);
        if op2 == 6 {
            out.append("isb");
            if crm != 15 { format(out, " #", crm); }
            return ok();
        }
        if op2 == 2 {
            out.append("clrex");
            if crm != 15 { format(out, " #", crm); }
            return ok();
        }
        if op2 == 7 && crm == 0 { out.append("sb"); return ok(); }
        if op2 != 4 && op2 != 5 { return unknown_word(w); }
        // dsb #0 and #4 are ssbb and pssbb; dmb's are free
        if op2 == 4 && crm == 0 { out.append("ssbb"); return ok(); }
        if op2 == 4 && crm == 4 { out.append("pssbb"); return ok(); }
        out.append(if op2 == 4 { "dsb " } else { "dmb " });
        let name = BARRIER_NAMES[crm as i64];
        if name.len > 0 { out.append(name); } else { format(out, "#", crm); }
        return ok();
    }
    if (w & 0xFFF80000) == 0xD5080000 {
        // sys: tlbi by its name, else sys #op1, Cn, Cm, #op2, Xt
        let op1 = bits(w, 16, 3);
        let crn = bits(w, 12, 4);
        let crm = bits(w, 8, 4);
        let op2 = bits(w, 5, 3);
        let rt = bits(w, 0, 5);
        if crn == 7 && put_sys_op(out, op1, crm, op2, rt) { return ok(); }
        if crn == 8 {
            for t in TLBI_OPS {
                if t.op1 == op1 && t.crm == crm && t.op2 == op2 && (t.reg || rt == 31) {
                    format(out, "tlbi ", t.name);
                    if t.reg {
                        out.append(", ");
                        put_reg(out, rt, true, false);
                    }
                    return ok();
                }
            }
        }
        format(out, "sys #", op1, ", c", crn, ", c", crm, ", #", op2);
        if rt != 31 {
            out.append(", ");
            put_reg(out, rt, true, false);
        }
        return ok();
    }
    return unknown_word(w);
}

fn dis_exception(out: u8[>..]&, w: u32) -> u8[>..] {
    let imm = bits(w, 5, 16);
    let k = bits(w, 21, 3) << 2 | bits(w, 0, 2);
    if bits(w, 2, 3) != 0 { return unknown_word(w); }
    if k == 1 { format(out, "svc #", imm); }
    else if k == 2 { format(out, "hvc #", imm); }
    else if k == 3 { format(out, "smc #", imm); }
    else if k == 4 { format(out, "brk #", imm); }
    else if k == 8 { format(out, "hlt #", imm); }
    else if k >= 21 && k <= 23 {
        format(out, "dcps", k - 20);
        if imm != 0 { format(out, " #", imm); }
    }
    else { return unknown_word(w); }
    return ok();
}

fn dis_branch_imm(out: u8[>..]&, w: u32) -> u8[>..] {
    let off = sext(bits(w, 0, 26), 26) << 2;
    format(out, if bits(w, 31, 1) == 1 { "bl #" } else { "b #" }, off);
    return ok();
}

fn dis_branch_cond(out: u8[>..]&, w: u32) -> u8[>..] {
    if bits(w, 4, 1) != 0 { return unknown_word(w); }
    let off = sext(bits(w, 5, 19), 19) << 2;
    format(out, "b.", COND_NAMES[bits(w, 0, 4) as i64], " #", off);
    return ok();
}

fn dis_cmp_branch(out: u8[>..]&, w: u32) -> u8[>..] {
    let is64 = bits(w, 31, 1) == 1;
    out.append(if bits(w, 24, 1) == 1 { "cbnz " } else { "cbz " });
    put_reg(out, bits(w, 0, 5), is64, false);
    format(out, ", #", sext(bits(w, 5, 19), 19) << 2);
    return ok();
}

fn dis_test_branch(out: u8[>..]&, w: u32) -> u8[>..] {
    let b5 = bits(w, 31, 1);
    let bit = b5 << 5 | bits(w, 19, 5);
    out.append(if bits(w, 24, 1) == 1 { "tbnz " } else { "tbz " });
    put_reg(out, bits(w, 0, 5), b5 == 1, false);
    format(out, ", #", bit, ", #", sext(bits(w, 5, 14), 14) << 2);
    return ok();
}

fn dis_branch_reg(out: u8[>..]&, w: u32) -> u8[>..] {
    if w == 0xD69F03E0 { out.append("eret"); return ok(); }
    if w == 0xD6BF03E0 { out.append("drps"); return ok(); }
    if bits(w, 11, 5) == 1 { return dis_pac_branch(out, w); }
    let rn = bits(w, 5, 5);
    if (w & 0xFE1FFC1F) != 0xD61F0000 { return unknown_word(w); }
    let opc = bits(w, 21, 4);
    if opc == 0 { out.append("br "); }
    else if opc == 1 { out.append("blr "); }
    else if opc == 2 {
        if rn == 30 { out.append("ret"); return ok(); }
        out.append("ret ");
    } else { return unknown_word(w); }
    put_reg(out, rn, true, false);
    return ok();
}
