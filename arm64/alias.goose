// arm64.alias: the assembler's aliases, rewritten to the instruction they
// stand for before it is encoded, as text: cmp is subs with the zero
// register as destination, mov a register is orr from the zero register (or
// add #0 when the stack pointer is named), lsl by an immediate is ubfm with
// the fields worked out, cset is csinc of the inverted condition, and so on.
// mov of an immediate picks movz, movn or orr as both assemblers do.

namespace arm64;

import std;

fn zero_reg(is64: bool) -> const u8[:] { if is64 { "xzr" } else { "wzr" } }

// x_name is a register's 64-bit name: "w3" is "x3", "wzr" "xzr".
fn x_name(out: u8[>..]&, r: Reg) {
    if r.num == 31 { out.append(if r.sp { "sp" } else { "xzr" }); return; }
    out.push('x');
    format(out, r.num);
}

fn join_ops(out: u8[>..]&, mnem: const u8[:], ops: const u8[:][:]) {
    out.append(mnem);
    for o, i in ops {
        out.append(if i == 0 { " " } else { ", " });
        out.append(o);
    }
}

// expand_alias writes the instruction an alias stands for into out and
// says whether mnem with these operands is one.
fn expand_alias(out: u8[>..]&, mnem: const u8[:], ops: const u8[:][:]) -> bool {
    out.clear();
    if mnem == "mov" {
        if ops.len != 2 { return false; }
        let rd, okd = parse_reg(ops[0]);
        if !okd { return false; }
        let rm, okm = parse_reg(ops[1]);
        if okm {
            // mov Xd, Xm is orr Xd, xzr, Xm, but add Xd, Xm, #0 when the stack
            // pointer is one of them (the zero register cannot be named there)
            if rd.sp || rm.sp { format(out, "add ", ops[0], ", ", ops[1], ", #0"); return true; }
            format(out, "orr ", ops[0], ", ", zero_reg(rd.is64), ", ", ops[1]);
            return true;
        }
        return mov_imm(out, rd, ops);
    }
    if mnem == "cmp" { return discard_dest(out, "subs", ops); }
    if mnem == "cmn" { return discard_dest(out, "adds", ops); }
    if mnem == "tst" { return discard_dest(out, "ands", ops); }
    if mnem == "neg" { return zero_source(out, "sub", ops); }
    if mnem == "negs" { return zero_source(out, "subs", ops); }
    if mnem == "mvn" { return zero_source(out, "orn", ops); }
    if mnem == "ngc" { return zero_source(out, "sbc", ops); }
    if mnem == "ngcs" { return zero_source(out, "sbcs", ops); }
    if mnem == "mul" { return zero_accum(out, "madd", ops); }
    if mnem == "mneg" { return zero_accum(out, "msub", ops); }
    if mnem == "smull" || mnem == "umull" || mnem == "smnegl" || mnem == "umnegl" {
        if ops.len != 3 { return false; }
        let base = if mnem == "smull" { "smaddl" } else if mnem == "umull" { "umaddl" } else if mnem == "smnegl" { "smsubl" } else { "umsubl" };
        format(out, base, " ", ops[0], ", ", ops[1], ", ", ops[2], ", xzr");
        return true;
    }
    if mnem == "lsl" || mnem == "lsr" || mnem == "asr" {
        if ops.len != 3 { return false; }
        if is_reg(ops[2]) {
            join_ops(out, if mnem == "lsl" { "lslv" } else if mnem == "lsr" { "lsrv" } else { "asrv" }, ops);
            return true;
        }
        return bitfield_alias(out, mnem, ops);
    }
    if mnem == "ror" {
        if ops.len != 3 { return false; }
        if is_reg(ops[2]) { join_ops(out, "rorv", ops); return true; }
        format(out, "extr ", ops[0], ", ", ops[1], ", ", ops[1], ", ", ops[2]);
        return true;
    }
    if mnem == "ubfx" || mnem == "sbfx" || mnem == "bfxil" || mnem == "ubfiz" || mnem == "sbfiz" || mnem == "bfi" ||
       mnem == "uxtb" || mnem == "uxth" || mnem == "sxtb" || mnem == "sxth" || mnem == "sxtw" {
        return bitfield_alias(out, mnem, ops);
    }
    if mnem == "cset" || mnem == "csetm" {
        // cset Rd, cond is csinc Rd, ZR, ZR, invert(cond)
        if ops.len != 2 { return false; }
        let rd, ok = parse_reg(ops[0]);
        let c, ok2 = cond_code(ops[1]);
        if !ok || !ok2 || c >= 14 { return false; }
        let z = zero_reg(rd.is64);
        format(out, if mnem == "cset" { "csinc" } else { "csinv" }, " ", ops[0], ", ", z, ", ", z, ", ", COND_NAMES[(c ^ 1) as i64]);
        return true;
    }
    if mnem == "bfc" {
        // bfc Rd, #lsb, #width is bfm Rd, ZR, #(-lsb mod size), #(width - 1)
        if ops.len != 3 { return false; }
        let rd, ok = parse_reg(ops[0]);
        let lsb, ok2 = parse_imm(ops[1]);
        let width, ok3 = parse_imm(ops[2]);
        if !ok || !ok2 || !ok3 || width < 1 { return false; }
        let r: i64 = if rd.is64 { 64 } else { 32 };
        if lsb < 0 || lsb >= r || width > r - lsb { return false; }
        format(out, "bfm ", ops[0], ", ", zero_reg(rd.is64), ", #", (r - lsb) & (r - 1), ", #", width - 1);
        return true;
    }
    if mnem == "rev64" {
        // rev64 Xd, Xn is rev of a doubleword
        if ops.len != 2 { return false; }
        let rd, ok = parse_reg(ops[0]);
        if !ok || !rd.is64 { return false; }
        join_ops(out, "rev", ops);
        return true;
    }
    if mnem == "cmpp" {
        // cmpp Xn|SP, Xm|SP is subps xzr, Xn|SP, Xm|SP
        if ops.len != 2 { return false; }
        format(out, "subps xzr, ", ops[0], ", ", ops[1]);
        return true;
    }
    if mnem == "cinc" || mnem == "cinv" || mnem == "cneg" {
        // cinc Rd, Rn, cond is csinc Rd, Rn, Rn, invert(cond)
        if ops.len != 3 { return false; }
        let c, ok = cond_code(ops[2]);
        if !ok || c >= 14 { return false; }
        let base = if mnem == "cinc" { "csinc" } else if mnem == "cinv" { "csinv" } else { "csneg" };
        format(out, base, " ", ops[0], ", ", ops[1], ", ", ops[1], ", ", COND_NAMES[(c ^ 1) as i64]);
        return true;
    }
    return false;
}

// discard_dest puts the zero register of the first operand's width first:
// cmp Xn, op is subs xzr, Xn, op.
fn discard_dest(out: u8[>..]&, base: const u8[:], ops: const u8[:][:]) -> bool {
    if ops.len < 2 { return false; }
    let rn, ok = parse_reg(ops[0]);
    if !ok { return false; }
    format(out, base, " ", zero_reg(rn.is64));
    for o in ops { format(out, ", ", o); }
    return true;
}

// zero_source puts the zero register of the destination's width as the
// first source: neg Xd, op is sub Xd, xzr, op.
fn zero_source(out: u8[>..]&, base: const u8[:], ops: const u8[:][:]) -> bool {
    if ops.len < 2 { return false; }
    let rd, ok = parse_reg(ops[0]);
    if !ok { return false; }
    format(out, base, " ", ops[0], ", ", zero_reg(rd.is64));
    for o in ops[1..] { format(out, ", ", o); }
    return true;
}

// zero_accum adds the zero register as the accumulator: mul Xd, Xn, Xm is
// madd Xd, Xn, Xm, xzr.
fn zero_accum(out: u8[>..]&, base: const u8[:], ops: const u8[:][:]) -> bool {
    if ops.len != 3 { return false; }
    let rd, ok = parse_reg(ops[0]);
    if !ok { return false; }
    format(out, base, " ", ops[0], ", ", ops[1], ", ", ops[2], ", ", zero_reg(rd.is64));
    return true;
}

// bitfield_alias rewrites the bitfield aliases to sbfm, bfm or ubfm with
// immr and imms worked out from the shift, or the lsb and width.
fn bitfield_alias(out: u8[>..]&, mnem: const u8[:], ops: const u8[:][:]) -> bool {
    if mnem == "lsl" || mnem == "lsr" || mnem == "asr" {
        if ops.len != 3 { return false; }
        let rd, ok = parse_reg(ops[0]);
        let shift, ok2 = parse_imm(ops[2]);
        if !ok || !ok2 { return false; }
        let r: i64 = if rd.is64 { 64 } else { 32 };
        if shift < 0 || shift >= r { return false; }
        if mnem == "lsl" { format(out, "ubfm ", ops[0], ", ", ops[1], ", #", (r - shift) & (r - 1), ", #", r - 1 - shift); }
        else if mnem == "lsr" { format(out, "ubfm ", ops[0], ", ", ops[1], ", #", shift, ", #", r - 1); }
        else { format(out, "sbfm ", ops[0], ", ", ops[1], ", #", shift, ", #", r - 1); }
        return true;
    }
    if mnem == "ubfx" || mnem == "sbfx" || mnem == "bfxil" || mnem == "ubfiz" || mnem == "sbfiz" || mnem == "bfi" {
        if ops.len != 4 { return false; }
        let rd, ok = parse_reg(ops[0]);
        let lsb, ok2 = parse_imm(ops[2]);
        let width, ok3 = parse_imm(ops[3]);
        if !ok || !ok2 || !ok3 || width < 1 { return false; }
        let r: i64 = if rd.is64 { 64 } else { 32 };
        if lsb < 0 || lsb >= r || width > r - lsb { return false; }
        let base = if mnem == "ubfx" || mnem == "ubfiz" { "ubfm" } else if mnem == "sbfx" || mnem == "sbfiz" { "sbfm" } else { "bfm" };
        if mnem == "ubfx" || mnem == "sbfx" || mnem == "bfxil" {
            format(out, base, " ", ops[0], ", ", ops[1], ", #", lsb, ", #", lsb + width - 1);
        } else {
            format(out, base, " ", ops[0], ", ", ops[1], ", #", (r - lsb) & (r - 1), ", #", width - 1);
        }
        return true;
    }
    if mnem == "uxtb" || mnem == "uxth" || mnem == "sxtb" || mnem == "sxth" || mnem == "sxtw" {
        if ops.len != 2 { return false; }
        let rd, ok = parse_reg(ops[0]);
        let rn, ok2 = parse_reg(ops[1]);
        if !ok || !ok2 { return false; }
        // the source is a W register; a 64-bit destination reads it as its X
        if rn.is64 { return false; }
        if (mnem == "uxtb" || mnem == "uxth") && rd.is64 { return false; }
        if mnem == "sxtw" && !rd.is64 { return false; }
        let base = if mnem[0] == 'u' { "ubfm" } else { "sbfm" };
        let imms = if mnem == "uxtb" || mnem == "sxtb" { 7 } else if mnem == "uxth" || mnem == "sxth" { 15 } else { 31 };
        format(out, base, " ", ops[0], ", ");
        if rd.is64 { x_name(out, rn); } else { out.append(ops[1]); }
        format(out, ", #0, #", imms);
        return true;
    }
    return false;
}

// mov_imm rewrites mov Rd, #imm: movz when the value is one 16-bit chunk in
// place, else movn when its inverse is, else orr from the zero register
// when it is a logical immediate.
fn mov_imm(out: u8[>..]&, rd: Reg, ops: const u8[:][:]) -> bool {
    if !is_imm_operand(ops[1]) || has_modifier(ops[1]) { return false; }
    let v, ok = parse_imm(ops[1]);
    if !ok { return false; }
    var u = v as! u64;
    let size = if rd.is64 { 64 } else { 32 };
    if size == 32 {
        if (u >> 32) == 0xFFFFFFFF && (u & 0x80000000) != 0 { u = u & 0xFFFFFFFF; }
        if (u >> 32) != 0 { return false; }
    }
    let mask: u64 = if size == 32 { 0xFFFFFFFF } else { 0xFFFFFFFFFFFFFFFF };
    if !rd.sp {
        for hw in size / 16 {
            let sh = hw * 16;
            if (u & ~((0xFFFF as u64) << sh)) == 0 {
                format(out, "movz ", ops[0], ", #", (u >> sh) & 0xFFFF);
                if sh > 0 { format(out, ", lsl #", sh); }
                return true;
            }
        }
        let inv = ~u & mask;
        for hw in size / 16 {
            let sh = hw * 16;
            if (inv & ~((0xFFFF as u64) << sh)) == 0 {
                format(out, "movn ", ops[0], ", #", (inv >> sh) & 0xFFFF);
                if sh > 0 { format(out, ", lsl #", sh); }
                return true;
            }
        }
    }
    let n, immr, imms, ok2 = encode_bitmask(u, size);
    if !ok2 { return false; }
    format(out, "orr ", ops[0], ", ", zero_reg(rd.is64), ", #");
    format_uint(out, u);
    return true;
}
