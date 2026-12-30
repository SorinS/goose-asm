// arm64.loadstore: loads and stores of one register and of a pair.
//
// The mnemonic gives the access size and opc (a store, a zero-extending
// load, a sign-extending one); the memory operand gives the addressing
// mode and so the form:
//
//     [Xn, #pimm]      unsigned offset, scaled, not negative
//     [Xn, #simm]      unscaled (stur, ldur), signed 9 bits
//     [Xn, #simm]!     pre-index, signed 9 bits, written back
//     [Xn], #simm      post-index, signed 9 bits, written back
//     [Xn, Xm{, ext}]  register offset
//     [Xn, :lo12:sym]  unsigned offset, the low 12 bits of an address
//     label            PC-relative literal (ldr, ldrsw, and the FP loads)
//
// ldr and str take the unsigned offset when the offset is a multiple of
// the access size in range, else the unscaled form, as llvm-mc and GNU as
// do; stur and ldur always take the unscaled one.

namespace arm64;

import std;

// ls_form gives a general-register load or store's size (0-3) and opc,
// and whether its mnemonic asks for the unscaled form.
fn ls_form(m: const u8[:], rt: Reg) -> u32, u32, bool, bool {
    let sopc:  u32 = if rt.is64 { 2 } else { 3 };  // sign-extend to 64 or to 32 bits
    let wsize: u32 = if rt.is64 { 3 } else { 2 };
    if m == "strb" { return 0, 0, false, true; }
    if m == "ldrb" { return 0, 1, false, true; }
    if m == "ldrsb" { return 0, sopc, false, true; }
    if m == "strh" { return 1, 0, false, true; }
    if m == "ldrh" { return 1, 1, false, true; }
    if m == "ldrsh" { return 1, sopc, false, true; }
    if m == "ldrsw" { return 2, 2, false, true; }
    if m == "str" { return wsize, 0, false, true; }
    if m == "ldr" { return wsize, 1, false, true; }
    if m == "sturb" { return 0, 0, true, true; }
    if m == "ldurb" { return 0, 1, true, true; }
    if m == "ldursb" { return 0, sopc, true, true; }
    if m == "sturh" { return 1, 0, true, true; }
    if m == "ldurh" { return 1, 1, true, true; }
    if m == "ldursh" { return 1, sopc, true, true; }
    if m == "ldursw" { return 2, 2, true, true; }
    if m == "stur" { return wsize, 0, true, true; }
    if m == "ldur" { return wsize, 1, true, true; }
    return 0, 0, false, false;
}

// fp_ls_form gives an FP/SIMD register load or store's size and opc, the
// access's size in bytes, and whether the mnemonic asks for the unscaled
// form. A Q register is size 0 with opc's high bit set.
fn fp_ls_form(m: const u8[:], bits: i64) -> u32, u32, i64, bool, bool {
    var load = false;
    var unscaled = false;
    if m == "ldr" { load = true; }
    else if m == "str" {}
    else if m == "ldur" { load = true; unscaled = true; }
    else if m == "stur" { unscaled = true; }
    else { return 0, 0, 0, false, false; }
    let lo: u32 = if load { 1 } else { 0 };
    if bits == 8 { return 0, lo, 1, unscaled, true; }
    if bits == 16 { return 1, lo, 2, unscaled, true; }
    if bits == 32 { return 2, lo, 4, unscaled, true; }
    if bits == 64 { return 3, lo, 8, unscaled, true; }
    if bits == 128 { return 0, 2 | lo, 16, unscaled, true; }
    return 0, 0, 0, false, false;
}

// lo12_type is the LDST*_ABS_LO12_NC relocation of an access of that many
// bytes.
fn lo12_type(scale: i64) -> i64 {
    if scale == 1 { return R_AARCH64_LDST8_ABS_LO12_NC; }
    if scale == 2 { return R_AARCH64_LDST16_ABS_LO12_NC; }
    if scale == 4 { return R_AARCH64_LDST32_ABS_LO12_NC; }
    if scale == 8 { return R_AARCH64_LDST64_ABS_LO12_NC; }
    return R_AARCH64_LDST128_ABS_LO12_NC;
}

fn log2_of(n: i64) -> i64 {
    var k = 0;
    while (1 << k) < n { k += 1; }
    return k;
}

// is_base reads a memory operand's base: an X register or sp.
fn is_base(s: const u8[:]) -> Reg, bool {
    let r, ok = parse_reg(s);
    if !ok || !r.is64 || (r.num == 31 && !r.sp) { return Reg {}, false; }
    return r, true;
}

fn bracketed(s: const u8[:]) -> const u8[:], bool {
    let t = trim(s);
    if t.len < 2 || t[0] != '[' || t[t.len - 1] != ']' { return t, false; }
    return trim(t[1..t.len - 1]), true;
}

fn encode_load_store(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len < 2 || ops.len > 3 { return fail("expected 2-3 operands"); }
    var rt = Reg { .. };
    var size: u32 = 0;
    var opc:  u32 = 0;
    var vbit: u32 = 0;
    var unscaled = false;
    var scale: i64 = 1;
    let fp, is_fp = parse_fp_reg(ops[0]);
    if is_fp {
        let fsize, fopc, fscale, funscaled, ok = fp_ls_form(m, fp.bits);
        if !ok {
            return 0, str("unsupported FP load/store ", quoted(m), " ", ops[0]);
        }
        size = fsize;
        opc = fopc;
        scale = fscale;
        unscaled = funscaled;
        rt = Reg { num: fp.num };
        vbit = 1 << 26;
    } else {
        let r, ok = parse_reg(ops[0]);
        if !ok || r.sp {
            return 0, str("bad register operand ", quoted(ops[0]));
        }
        rt = r;
        let lsize, lopc, lunscaled, ok2 = ls_form(m, rt);
        if !ok2 {
            return 0, str("unknown load/store ", quoted(m));
        }
        // the byte, halfword and word stores and zero-extending loads take a W
        // register; ldrsw an X
        if (lopc == 0 || lopc == 1) && lsize < 2 && rt.is64 { return fail("bad register operand"); }
        if m == "ldrsw" || m == "ldursw" {
            if !rt.is64 { return fail("bad register operand"); }
        }
        size = lsize;
        opc = lopc;
        unscaled = lunscaled;
        scale = 1 << size;
    }

    // post-index: [Xn], #imm arrives as two operands
    if ops.len == 3 {
        let inner, ok = bracketed(ops[1]);
        let base, okb = is_base(inner);
        if !ok || !okb {
            return 0, str("post-index needs [Xn], #imm; got ", quoted(ops[1]));
        }
        let imm, ok2 = parse_imm(ops[2]);
        if !ok2 {
            return 0, str("bad post-index immediate ", quoted(ops[2]));
        }
        if unscaled { return fail("unscaled loads and stores have no post-index form"); }
        if !is_fp && rt.num == base.num && rt.num != 31 { return fail("unpredictable: the written-back base is also the transfer register"); }
        return ls_imm9(vbit, size, opc, base, rt, imm, 1);
    }

    let mem = trim(ops[1]);
    if mem.len > 0 && mem[0] != '[' {
        // a PC-relative literal: ldr Wt, Xt, St, Dt, Qt and ldrsw
        return encode_literal(m, is_fp, size, opc, vbit, rt, mem);
    }
    // pre-index: [Xn, #imm]!
    if mem.len > 0 && mem[mem.len - 1] == '!' {
        let inner, ok = bracketed(mem[..mem.len - 1]);
        var parts: const u8[:][>..] = [];
        split_operands(inner, parts);
        if !ok || parts.len != 2 {
            return 0, str("bad pre-index operand ", quoted(mem));
        }
        let base, okb = is_base(parts[0]);
        let imm, oki = parse_imm(parts[1]);
        if !okb || !oki {
            return 0, str("bad pre-index operand ", quoted(mem));
        }
        if unscaled { return fail("unscaled loads and stores have no pre-index form"); }
        if !is_fp && rt.num == base.num && rt.num != 31 { return fail("unpredictable: the written-back base is also the transfer register"); }
        return ls_imm9(vbit, size, opc, base, rt, imm, 3);
    }
    let inner, ok = bracketed(mem);
    if !ok {
        return 0, str("bad memory operand ", quoted(mem));
    }
    var parts: const u8[:][>..] = [];
    split_operands(inner, parts);
    let base, okb = is_base(parts[0]);
    if !okb {
        return 0, str("bad base register in ", quoted(mem));
    }
    if parts.len == 1 {
        if unscaled { return ls_imm9(vbit, size, opc, base, rt, 0, 0); }
        return ls_uimm(vbit, size, opc, base, rt, 0, scale);
    }
    let fw, rest = first_word(parts[1]);
    if is_reg(fw) && !has_hash(parts[1]) {
        var extra: const u8[:][>..] = [];
        for p in parts[1..] { extra.push(p); }
        return ls_reg_offset(vbit, size, opc, base, rt, extra, log2_of(scale));
    }
    if parts.len != 2 {
        return 0, str("bad memory operand ", quoted(mem));
    }
    if has_modifier(parts[1]) {
        if unscaled { return fail("a relocated offset needs ldr or str"); }
        let field, err = lo12_value(parts[1], lo12_type(scale), log2_of(scale));
        if err.len > 0 { return 0, err; }
        return 0x39000000 | vbit | size << 30 | opc << 22 | (field as u32) << 10 | base.num << 5 | rt.num, err_text("");
    }
    let imm, oki = parse_imm(parts[1]);
    if !oki {
        return 0, str("bad offset in ", quoted(mem));
    }
    if !unscaled && imm >= 0 && imm % scale == 0 && imm / scale <= 0xFFF {
        return ls_uimm(vbit, size, opc, base, rt, imm, scale);
    }
    return ls_imm9(vbit, size, opc, base, rt, imm, 0);
}

// The unsigned-offset form (bits 25-24 01); v is the SIMD&FP bit.
fn ls_uimm(v: u32, size: u32, opc: u32, base: Reg, rt: Reg, imm: i64, scale: i64) -> u32, u8[>..] {
    if imm < 0 || imm % scale != 0 || imm / scale > 0xFFF {
        return 0, str("offset ", imm, " is not a non-negative multiple of ", scale, " within range");
    }
    return 0x39000000 | v | size << 30 | opc << 22 | ((imm / scale) as u32) << 10 | base.num << 5 | rt.num, err_text("");
}

// The unscaled, pre-index and post-index forms (bits 25-24 00): mode 0
// unscaled, 1 post-index, 3 pre-index.
fn ls_imm9(v: u32, size: u32, opc: u32, base: Reg, rt: Reg, imm: i64, mode: u32) -> u32, u8[>..] {
    if imm < -256 || imm > 255 {
        return 0, str("offset ", imm, " out of signed 9-bit range");
    }
    let imm9 = ((imm & 0x1FF) as u32) << 12;
    return 0x38000000 | v | size << 30 | opc << 22 | imm9 | mode << 10 | base.num << 5 | rt.num, err_text("");
}

// The register-offset form (bit 21 1, bits 11-10 10): an X index with lsl
// (uxtx) or sxtx, a W index with uxtw or sxtw, shifted by 0 or the access
// size's log2.
fn ls_reg_offset(v: u32, size: u32, opc: u32, base: Reg, rt: Reg, extra: const u8[:][:], shift_log2: i64) -> u32, u8[>..] {
    let idx, ok = parse_reg(extra[0]);
    if !ok || idx.sp {
        return 0, str("bad index register ", quoted(extra[0]));
    }
    if extra.len > 2 { return fail("bad register offset"); }
    var option: u32 = if idx.is64 { 3 } else { 2 };
    var s:      u32 = 0;
    if extra.len == 2 {
        let kw, amt_text = first_word(extra[1]);
        let k = low(kw);
        if k == "lsl" || k == "uxtx" { option = 3; }
        else if k == "uxtw" { option = 2; }
        else if k == "sxtw" { option = 6; }
        else if k == "sxtx" { option = 7; }
        else {
            return 0, str("bad index extend ", quoted(kw));
        }
        if k == "lsl" && amt_text.len == 0 { return fail("lsl needs an amount"); }
        if amt_text.len > 0 {
            let amt, ok2 = parse_imm(amt_text);
            if !ok2 {
                return 0, str("bad index shift amount ", quoted(amt_text));
            }
            if amt == shift_log2 { s = 1; }
            else if amt != 0 {
                return 0, str("index shift must be 0 or ", shift_log2);
            }
        }
    } else if !idx.is64 {
        // a W index must be extended
        return fail("a W index register needs uxtw or sxtw");
    }
    // uxtw and sxtw extend a W index; lsl and sxtx take an X
    if ((option & 1) == 1) != idx.is64 { return fail("mismatched index register and extend"); }
    return 0x38200000 | v | size << 30 | opc << 22 | idx.num << 16 | option << 13 | s << 12 | 2 << 10 | base.num << 5 | rt.num, err_text("");
}

// encode_literal encodes a PC-relative literal load: ldr Wt, Xt, St, Dt or
// Qt, or ldrsw Xt, of a label or offset (19 bits of words).
fn encode_literal(m: const u8[:], is_fp: bool, size: u32, opc: u32, v: u32, rt: Reg, target: const u8[:]) -> u32, u8[>..] {
    var opc2: u32 = 0;
    if is_fp {
        if m != "ldr" { return fail("bad memory operand"); }
        // S 00, D 01, Q 10
        if size == 2 && opc == 1 { opc2 = 0; }
        else if size == 3 && opc == 1 { opc2 = 1; }
        else if size == 0 && opc == 3 { opc2 = 2; }
        else { return fail("a literal load takes an S, D or Q register"); }
    } else if m == "ldr" {
        opc2 = if rt.is64 { 1 } else { 0 };
    } else if m == "ldrsw" {
        opc2 = 2;
    } else {
        return 0, str("bad memory operand ", quoted(target));
    }
    let off, err = target_offset(target, R_AARCH64_LD_PREL_LO19);
    if err.len > 0 { return 0, err; }
    if off % 4 != 0 || off < -(1 << 20) || off >= (1 << 20) { return fail("literal offset out of range or unaligned"); }
    let imm19 = ((off >> 2) & 0x7FFFF) as u32;
    return opc2 << 30 | 0x18000000 | v | imm19 << 5 | rt.num, err_text("");
}

// encode_pair encodes ldp, stp and ldpsw, of general registers or (ldp,
// stp) of S, D or Q registers: a signed 7-bit offset scaled by the access
// size, with the three addressing modes picked by the syntax as for one
// register.
fn encode_pair(m0: const u8[:], ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len < 3 || ops.len > 4 { return fail("expected 3-4 operands"); }
    // ldnp and stnp, the non-temporal pairs, are ldp's and stp's offset form
    // with mode 0
    let nt = m0 == "ldnp" || m0 == "stnp";
    let m = if m0 == "ldnp" { "ldp" } else if m0 == "stnp" { "stp" } else { m0 };
    var opc:     u32 = 0;
    var l:       u32 = 0;
    var v:       u32 = 0;
    var scale:   i64 = 8;
    var rt_num:  u32 = 0;
    var rt2_num: u32 = 0;
    let f1, fp1 = parse_fp_reg(ops[0]);
    let f2, fp2 = parse_fp_reg(ops[1]);
    if fp1 || fp2 {
        if !fp1 || !fp2 || f1.bits != f2.bits || m == "ldpsw" { return fail("bad register operand"); }
        v = 1 << 26;
        if f1.bits == 32 { opc = 0; scale = 4; }
        else if f1.bits == 64 { opc = 1; scale = 8; }
        else if f1.bits == 128 { opc = 2; scale = 16; }
        else { return fail("a pair of FP registers is S, D or Q"); }
        l = if m == "ldp" { 1 } else { 0 };
        rt_num = f1.num;
        rt2_num = f2.num;
    } else {
        let rt, ok1 = parse_reg(ops[0]);
        let rt2, ok2 = parse_reg(ops[1]);
        if !ok1 || !ok2 || rt.sp || rt2.sp { return fail("bad register operand"); }
        if rt.is64 != rt2.is64 { return fail("mismatched register widths"); }
        if m == "stp" || m == "ldp" {
            l = if m == "ldp" { 1 } else { 0 };
            if rt.is64 { opc = 2; } else { opc = 0; scale = 4; }
        } else if m == "ldpsw" {
            // a pair of words, sign-extended into X registers
            if !rt.is64 { return fail("bad register operand"); }
            opc = 1;
            l = 1;
            scale = 4;
        } else {
            return fail("unknown pair op");
        }
        rt_num = rt.num;
        rt2_num = rt2.num;
    }
    var mode: u32 = 0;
    var base = Reg { .. };
    var imm: i64 = 0;
    if ops.len == 4 {
        // post-index: Rt, Rt2, [Xn], #imm
        let inner, ok = bracketed(ops[2]);
        let b, okb = is_base(inner);
        if !ok || !okb {
            return 0, str("post-index needs [Xn], #imm; got ", quoted(ops[2]));
        }
        let x, ok2 = parse_imm(ops[3]);
        if !ok2 {
            return 0, str("bad post-index immediate ", quoted(ops[3]));
        }
        mode = 1;
        base = b;
        imm = x;
    } else {
        var mem = trim(ops[2]);
        mode = 2;
        if mem.len > 0 && mem[mem.len - 1] == '!' {
            mode = 3;
            mem = mem[..mem.len - 1];
        }
        let inner, ok = bracketed(mem);
        var parts: const u8[:][>..] = [];
        split_operands(inner, parts);
        if !ok || parts.len < 1 || parts.len > 2 || (mode == 3 && parts.len != 2) {
            return 0, str("bad memory operand ", quoted(ops[2]));
        }
        let b, okb = is_base(parts[0]);
        if !okb {
            return 0, str("bad memory operand ", quoted(ops[2]));
        }
        base = b;
        if parts.len == 2 {
            let x, oki = parse_imm(parts[1]);
            if !oki {
                return 0, str("bad memory operand ", quoted(ops[2]));
            }
            imm = x;
        }
    }
    if imm % scale != 0 {
        return 0, str("pair offset ", imm, " not a multiple of ", scale);
    }
    // unpredictable: a pair load of one register twice, a written-back base
    // that is also a transfer register (as llvm-mc refuses them; GNU as warns)
    if nt && mode != 2 { return 0, str(m0, " takes an offset, not a written-back base"); }
    if l == 1 && rt_num == rt2_num && !nt { return fail("unpredictable: a pair load of one register twice"); }
    if v == 0 && mode != 2 && base.num != 31 && (rt_num == base.num || rt2_num == base.num) {
        return fail("unpredictable: the written-back base is also a transfer register");
    }
    let off = imm / scale;
    if off < -64 || off > 63 {
        return 0, str("pair offset ", imm, " out of range");
    }
    let imm7 = (off & 0x7F) as u32;
    let mode_bits: u32 = if nt { 0 } else { mode };
    return opc << 30 | 5 << 27 | v | mode_bits << 23 | l << 22 | imm7 << 15 | rt2_num << 10 | base.num << 5 | rt_num, err_text("");
}
