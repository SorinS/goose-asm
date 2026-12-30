// arm64.memory: the loads and stores besides ldr, str, ldp and stp, and
// their decoding: the RCpc load-acquire and store-release of a signed
// offset (ldapur, stlur and their sizes), the unprivileged loads and stores
// (ldtr, sttr and theirs), prefetch (prfm, prfum), the authenticated loads
// (ldraa, ldrab), and the memory-tagging loads and stores (ldg, stg, stzg,
// st2g, stz2g, stgp, ldgm, stgm, stzgm). ldnp and stnp are the pair forms
// of loadstore.goose.
//
// ldapur and stlur take the sizes and sign extensions of ldur and stur, as
// ldtr and sttr do, in groups of their own:
//
//     size 011001 opc 0 imm9 00 Rn Rt      ldapur, stlur
//     size 111000 opc 0 imm9 10 Rn Rt      ldtr, sttr

namespace arm64;

import std;

// unscaled_equiv is the ldur or stur form whose size and opc an RCpc or
// unprivileged mnemonic shares (ldapursb is ldursb's, sttrh sturh's), and
// whether m is one: 1 for ldapur and stlur, 2 for ldtr and sttr.
fn unscaled_equiv(m: const u8[:]) -> u8[..8], i64 {
    var e: u8[..8] = [];
    if starts_with(m, "ldapur") { e.append("ldur"); e.append(m[6..]); return e, 1; }
    if starts_with(m, "stlur") { e.append("stur"); e.append(m[5..]); return e, 1; }
    if starts_with(m, "ldtr") { e.append("ldur"); e.append(m[4..]); return e, 2; }
    if starts_with(m, "sttr") { e.append("stur"); e.append(m[4..]); return e, 2; }
    return e, 0;
}

// is_unscaled_family says whether m is an RCpc or unprivileged load or
// store the assembler knows (a size or extension ldur takes).
fn is_unscaled_family(m: const u8[:]) -> bool {
    let e, k = unscaled_equiv(m);
    if k == 0 { return false; }
    let size, opc, unscaled, ok = ls_form(e, Reg { is64: true });
    return ok;
}

// base_offset reads [Xn|SP] or [Xn|SP, #imm] (no write-back): the base and
// the offset, and whether it read.
fn base_offset(s: const u8[:]) -> Reg, i64, bool {
    let inner, ok = bracketed(s);
    if !ok { return Reg {}, 0, false; }
    var parts: const u8[:][>..] = [];
    split_operands(inner, parts);
    if parts.len < 1 || parts.len > 2 { return Reg {}, 0, false; }
    let base, okb = is_base(parts[0]);
    if !okb { return Reg {}, 0, false; }
    if parts.len == 1 { return base, 0, true; }
    if !is_imm_operand(parts[1]) { return Reg {}, 0, false; }
    let v, oki = parse_imm(parts[1]);
    if !oki { return Reg {}, 0, false; }
    return base, v, true;
}

// encode_unscaled_family encodes ldapur, stlur, ldtr, sttr and their sizes:
// Rt, [Xn|SP{, #simm9}].
fn encode_unscaled_family(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..] {
    let e, k = unscaled_equiv(m);
    if ops.len != 2 { return 0, str(m, " expects Rt, [Xn|SP{, #simm9}]"); }
    let rt, okr = gpr_nosp(ops[0]);
    if !okr { return fail("bad register operand"); }
    let size, opc, unscaled, ok = ls_form(e, rt);
    if !ok { return 0, str("unknown instruction ", quoted(m)); }
    // as ldur: the byte and halfword stores and zero-extending loads take a W
    // register, the word sign extension an X
    if (opc == 0 || opc == 1) && size < 2 && rt.is64 { return fail("bad register operand"); }
    if size == 2 && opc == 2 && !rt.is64 { return fail("bad register operand"); }
    let base, off, okm = base_offset(ops[1]);
    if !okm { return 0, str("bad memory operand ", quoted(ops[1])); }
    if off < -256 || off > 255 { return 0, str("offset ", off, " out of signed 9-bit range"); }
    let fixed: u32 = if k == 1 { 0x19000000 } else { 0x38000800 };
    return size << 30 | fixed | opc << 22 | ((off & 0x1FF) as u32) << 12 | base.num << 5 | rt.num, err_text("");
}

// dis_unscaled_family decodes ldapur, stlur, ldtr and sttr: rcpc for the
// first two.
fn dis_unscaled_family(out: u8[>..]&, w: u32, rcpc: bool) -> u8[>..] {
    let size = bits(w, 30, 2);
    let opc = bits(w, 22, 2);
    let suffix, rt64, store, okf = ls_suffix(size, opc);
    if !okf { return unknown_word(w); }
    let base = if rcpc { if store { "stlur" } else { "ldapur" } } else { if store { "sttr" } else { "ldtr" } };
    format(out, base, suffix, " ");
    put_reg(out, bits(w, 0, 5), rt64, false);
    out.append(", ");
    put_mem(out, bits(w, 5, 5), sext(bits(w, 12, 9), 9));
    return ok();
}

// The prefetch operations by number: the type (pld 0, pli 1, pst 2), the
// target (l1, l2, l3, slc) and the policy (keep, strm), type:target:policy;
// 24 is ir in prfm's unsigned-offset form (ir_ok), as GNU as names it,
// and #24 in the others; 25-31 have no name.
fn prfop_name<B>(out: B&, n: u32, ir_ok: bool) -> bool {
    if n == 24 && ir_ok { out.append("ir"); return true; }
    if n >= 24 { return false; }
    let types:   const u8[:][3] = ["pld", "pli", "pst"];
    let targets: const u8[:][4] = ["l1", "l2", "l3", "slc"];
    format(out, types[(n >> 3) as i64], targets[((n >> 1) & 3) as i64], if (n & 1) == 0 { "keep" } else { "strm" });
    return true;
}

// parse_prfop reads a prefetch operation: its name, or #0-31.
fn parse_prfop(s: const u8[:], ir_ok: bool) -> u32, bool {
    let l = low(s);
    for n in 25 {
        var nm: u8[..16] = [];
        if prfop_name(nm, n as u32, ir_ok) && l == nm { return n as u32, true; }
    }
    if !has_hash(s) && !is_imm_operand(s) { return 0, false; }
    let v, ok = parse_imm(s);
    if !ok || v < 0 || v > 31 { return 0, false; }
    return v as u32, true;
}

fn put_prfop(out: u8[>..]&, n: u32, ir_ok: bool) {
    if !prfop_name(out, n, ir_ok) { format(out, "#", n); }
}

// encode_prfm encodes prfm (an unsigned offset scaled by 8, a register
// offset, a literal, or an offset it cannot scale, which is prfum's) and
// prfum (a signed 9-bit offset).
fn encode_prfm(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..] {
    if m == "rprfm" { return encode_rprfm(ops); }
    if ops.len != 2 { return 0, str(m, " expects an operation and an address"); }
    let op, okp = parse_prfop(ops[0], true);
    if !okp { return 0, str("bad prefetch operation ", quoted(ops[0])); }
    let rt = Reg { num: op };
    let mem = trim(ops[1]);
    // ir is prfm's unsigned offset's alone, as GNU as takes it
    let by_ir = low(ops[0]) == "ir";
    if by_ir && (m == "prfum" || (mem.len > 0 && mem[0] != '[')) { return fail("ir is for prfm with an unsigned offset"); }
    if m == "prfum" {
        let base, off, okm = base_offset(mem);
        if !okm { return 0, str("bad memory operand ", quoted(mem)); }
        return ls_imm9(0, 3, 2, base, rt, off, 0);
    }
    if mem.len > 0 && mem[0] != '[' {
        let off, err = target_offset(mem, R_AARCH64_LD_PREL_LO19);
        if err.len > 0 { return 0, err; }
        if off % 4 != 0 || off < -(1 << 20) || off >= (1 << 20) { return fail("literal offset out of range or unaligned"); }
        return 0xD8000000 | (((off >> 2) & 0x7FFFF) as u32) << 5 | op, err_text("");
    }
    let inner, ok = bracketed(mem);
    if !ok { return 0, str("bad memory operand ", quoted(mem)); }
    var parts: const u8[:][>..] = [];
    split_operands(inner, parts);
    let base, okb = is_base(parts[0]);
    if !okb { return 0, str("bad base register in ", quoted(mem)); }
    if parts.len == 1 { return ls_uimm(0, 3, 2, base, rt, 0, 8); }
    let fw, rest = first_word(parts[1]);
    if is_reg(fw) && !has_hash(parts[1]) {
        // operations 24-31 of a register offset are rprfm's (as GNU as
        // refuses them; llvm-mc writes rprfm's word)
        if op >= 24 { return fail("the register-offset form of prfm takes no operation 24-31 (see rprfm)"); }
        var extra: const u8[:][>..] = [];
        for p in parts[1..] { extra.push(p); }
        return ls_reg_offset(0, 3, 2, base, rt, extra, 3);
    }
    if parts.len != 2 { return 0, str("bad memory operand ", quoted(mem)); }
    if has_modifier(parts[1]) {
        let field, err = lo12_value(parts[1], R_AARCH64_LDST64_ABS_LO12_NC, 3);
        if err.len > 0 { return 0, err; }
        return 0xF9800000 | (field as u32) << 10 | base.num << 5 | op, err_text("");
    }
    let imm, oki = parse_imm(parts[1]);
    if !oki { return 0, str("bad offset in ", quoted(mem)); }
    if imm >= 0 && imm % 8 == 0 && imm / 8 <= 0xFFF { return ls_uimm(0, 3, 2, base, rt, imm, 8); }
    if by_ir { return fail("ir is for prfm with an unsigned offset"); }
    return ls_imm9(0, 3, 2, base, rt, imm, 0);
}

// dis_prfm decodes prfm and prfum (ldr's size 3 with opc 2): w's form by
// bits 24 and 21 and the mode, as dis_ls_mode reads them.
fn dis_prfm(out: u8[>..]&, w: u32) -> u8[>..] {
    let rn = bits(w, 5, 5);
    let op = bits(w, 0, 5);
    if bits(w, 24, 1) == 1 {
        out.append("prfm ");
        put_prfop(out, op, true);
        out.append(", ");
        put_mem(out, rn, bits(w, 10, 12) * 8);
        return ok();
    }
    if bits(w, 21, 1) == 1 {
        let option = bits(w, 13, 3);
        let s = bits(w, 12, 1);
        if bits(w, 10, 2) != 2 || (option != 2 && option != 3 && option != 6 && option != 7) { return unknown_word(w); }
        if op >= 24 { return dis_rprfm(out, w); }
        out.append("prfm ");
        put_prfop(out, op, false);
        out.append(", [");
        put_reg(out, rn, true, true);
        out.append(", ");
        put_reg(out, bits(w, 16, 5), (option & 1) == 1, false);
        if option == 3 {
            if s == 1 { out.append(", lsl #3"); }
        } else {
            format(out, ", ", EXTEND_NAMES[option as i64]);
            if s == 1 { out.append(" #3"); }
        }
        out.push(']');
        return ok();
    }
    if bits(w, 10, 2) != 0 { return unknown_word(w); }
    out.append("prfum ");
    put_prfop(out, op, false);
    out.append(", ");
    put_mem(out, rn, sext(bits(w, 12, 9), 9));
    return ok();
}

fn dis_prfm_literal(out: u8[>..]&, w: u32) -> u8[>..] {
    out.append("prfm ");
    put_prfop(out, bits(w, 0, 5), false);
    format(out, ", #", sext(bits(w, 5, 19), 19) << 2);
    return ok();
}

// encode_ldra encodes ldraa and ldrab: Xt, [Xn|SP{, #simm10*8}]{!}.
fn encode_ldra(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len != 2 { return 0, str(m, " expects Xt, [Xn|SP{, #imm}]{!}"); }
    let rt, okr = gpr_nosp(ops[0]);
    if !okr || !rt.is64 { return fail("bad register operand"); }
    var mem = trim(ops[1]);
    var wb: u32 = 0;
    if mem.len > 0 && mem[mem.len - 1] == '!' {
        wb = 1;
        mem = trim(mem[..mem.len - 1]);
    }
    let base, off, okm = base_offset(mem);
    if !okm { return 0, str("bad memory operand ", quoted(ops[1])); }
    if off % 8 != 0 || off < -4096 || off > 4088 { return 0, str("offset ", off, " is not a multiple of 8 in -4096..4088"); }
    if wb == 1 && base.num == rt.num && base.num != 31 { return fail("unpredictable: the written-back base is also the transfer register"); }
    let imm10 = ((off >> 3) & 0x3FF) as u32;
    let mb: u32 = if m == "ldrab" { 1 } else { 0 };
    return 0xF8200400 | mb << 23 | (imm10 >> 9) << 22 | (imm10 & 0x1FF) << 12 | wb << 11 | base.num << 5 | rt.num, err_text("");
}

fn dis_ldra(out: u8[>..]&, w: u32) -> u8[>..] {
    let m = bits(w, 23, 1);
    let wb = bits(w, 11, 1);
    let rn = bits(w, 5, 5);
    let rt = bits(w, 0, 5);
    if wb == 1 && rn == rt && rn != 31 { return unknown_word(w); }
    let off = sext(bits(w, 22, 1) << 9 | bits(w, 12, 9), 10) * 8;
    format(out, if m == 1 { "ldrab " } else { "ldraa " });
    put_reg(out, rt, true, false);
    out.append(", ");
    if wb == 1 {
        out.push('[');
        put_reg(out, rn, true, true);
        format(out, ", #", off, "]!");
    } else {
        put_mem(out, rn, off);
    }
    return ok();
}

// The memory-tagging loads and stores of one tag or two (opc, bits 23-22):
// ldg (01, op2 00), stg (00), stzg (01), st2g (10), stz2g (11) with a signed
// offset scaled by 16 (op2 10), pre-index (11) or post-index (01); and
// with op2 00 and no offset, stzgm (00), stgm (10), ldgm (11).
fn mte_tag_opc(m: const u8[:]) -> u32, bool {
    if m == "stg" || m == "stzgm" { return 0, true; }
    if m == "stzg" || m == "ldg" { return 1, true; }
    if m == "st2g" || m == "stgm" { return 2, true; }
    if m == "stz2g" || m == "ldgm" { return 3, true; }
    return 0, false;
}

fn encode_mte_mem(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..] {
    if m == "stgp" { return encode_stgp(ops); }
    let opc, okm = mte_tag_opc(m);
    if !okm { return 0, str("unknown instruction ", quoted(m)); }
    let bulk = m == "stzgm" || m == "stgm" || m == "ldgm";
    if ops.len < 2 || ops.len > 3 || ((bulk || m == "ldg") && ops.len != 2) { return 0, str("bad operands for ", m); }
    // stg and its kin store the tag of an address, which may be sp
    let rt, okr = parse_reg(ops[0]);
    if !okr || !rt.is64 { return fail("bad register operand"); }
    let store_tag = !bulk && m != "ldg";
    if store_tag && rt.num == 31 && !rt.sp { return fail("bad register operand"); }
    if !store_tag && rt.sp { return fail("bad register operand"); }
    var op2: u32 = 2;
    var base = Reg { .. };
    var off: i64 = 0;
    if ops.len == 3 {
        // post-index: [Xn|SP], #imm
        let inner, ok = bracketed(ops[1]);
        let b, okb = is_base(inner);
        let v, oki = parse_imm(ops[2]);
        if !ok || !okb || !oki { return 0, str("bad memory operand ", quoted(ops[1])); }
        base = b;
        off = v;
        op2 = 1;
    } else {
        var mem = trim(ops[1]);
        if mem.len > 0 && mem[mem.len - 1] == '!' {
            if bulk || m == "ldg" { return 0, str("bad memory operand ", quoted(mem)); }
            op2 = 3;
            mem = trim(mem[..mem.len - 1]);
        }
        let b, v, ok = base_offset(mem);
        if !ok { return 0, str("bad memory operand ", quoted(ops[1])); }
        base = b;
        off = v;
    }
    if bulk {
        if off != 0 { return fail("the optional offset can only be 0"); }
        return 0xD9200000 | opc << 22 | base.num << 5 | rt.num, err_text("");
    }
    if m == "ldg" { op2 = 0; }
    if off % 16 != 0 || off < -4096 || off > 4080 { return 0, str("offset ", off, " is not a multiple of 16 in -4096..4080"); }
    return 0xD9200000 | opc << 22 | (((off >> 4) & 0x1FF) as u32) << 12 | op2 << 10 | base.num << 5 | rt.num, err_text("");
}

// stgp Xt, Xt2, [Xn|SP{, #simm7*16}] (and pre- and post-index): the pair
// group's opc 01 with L 0.
fn encode_stgp(ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len < 3 || ops.len > 4 { return fail("stgp expects Xt, Xt2, [Xn|SP{, #imm}]"); }
    let rt, ok1 = gpr_nosp(ops[0]);
    let rt2, ok2 = gpr_nosp(ops[1]);
    if !ok1 || !ok2 || !rt.is64 || !rt2.is64 { return fail("bad register operand"); }
    var mode: u32 = 2;
    var base = Reg { .. };
    var off: i64 = 0;
    if ops.len == 4 {
        let inner, ok = bracketed(ops[2]);
        let b, okb = is_base(inner);
        let v, oki = parse_imm(ops[3]);
        if !ok || !okb || !oki { return 0, str("bad memory operand ", quoted(ops[2])); }
        base = b;
        off = v;
        mode = 1;
    } else {
        var mem = trim(ops[2]);
        if mem.len > 0 && mem[mem.len - 1] == '!' {
            mode = 3;
            mem = trim(mem[..mem.len - 1]);
        }
        let b, v, ok = base_offset(mem);
        if !ok { return 0, str("bad memory operand ", quoted(ops[2])); }
        base = b;
        off = v;
    }
    if off % 16 != 0 || off < -1024 || off > 1008 { return 0, str("offset ", off, " is not a multiple of 16 in -1024..1008"); }
    return 0x68000000 | mode << 23 | (((off >> 4) & 0x7F) as u32) << 15 | rt2.num << 10 | base.num << 5 | rt.num, err_text("");
}

// dis_mte_mem decodes the tag loads and stores (11011001 opc 1 imm9 op2).
fn dis_mte_mem(out: u8[>..]&, w: u32) -> u8[>..] {
    let opc = bits(w, 22, 2);
    let op2 = bits(w, 10, 2);
    let imm9 = bits(w, 12, 9);
    let rn = bits(w, 5, 5);
    let rt = bits(w, 0, 5);
    if op2 == 0 {
        if opc == 1 {
            out.append("ldg ");
            put_reg(out, rt, true, false);
            out.append(", ");
            put_mem(out, rn, sext(imm9, 9) * 16);
            return ok();
        }
        if imm9 != 0 { return unknown_word(w); }
        let names: const u8[:][4] = ["stzgm", "", "stgm", "ldgm"];
        format(out, names[opc as i64], " ");
        put_reg(out, rt, true, false);
        out.append(", ");
        put_mem(out, rn, 0);
        return ok();
    }
    let names: const u8[:][4] = ["stg", "stzg", "st2g", "stz2g"];
    format(out, names[opc as i64], " ");
    put_reg(out, rt, true, true);
    out.append(", ");
    let off = sext(imm9, 9) * 16;
    if op2 == 2 {
        put_mem(out, rn, off);
    } else if op2 == 3 {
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

// dis_stgp decodes stgp (the pair group's opc 01, V 0, L 0).
fn dis_stgp(out: u8[>..]&, w: u32) -> u8[>..] {
    let mode = bits(w, 23, 2);
    let rn = bits(w, 5, 5);
    let off = sext(bits(w, 15, 7), 7) * 16;
    out.append("stgp ");
    put_reg(out, bits(w, 0, 5), true, false);
    out.append(", ");
    put_reg(out, bits(w, 10, 5), true, false);
    out.append(", ");
    if mode == 2 {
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

// rprfm (rprfop|#imm6), Xm, [Xn|SP], the range prefetch: prfm's register
// offset with an operation 24-31, imm6 option<2>:option<0>:S:Rt<2:0>
// (option<1> is 1). 0 is pldkeep, 1 pstkeep, 4 pldstrm, 5 pststrm.
fn rprfop_name(n: u32) -> const u8[:] {
    if n == 0 { return "pldkeep"; }
    if n == 1 { return "pstkeep"; }
    if n == 4 { return "pldstrm"; }
    if n == 5 { return "pststrm"; }
    return "";
}

fn encode_rprfm(ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len != 3 { return fail("rprfm expects an operation, Xm, [Xn|SP]"); }
    let l = low(ops[0]);
    var op: i64 = -1;
    for n in 6 {
        let nm = rprfop_name(n as u32);
        if nm.len > 0 && l == nm { op = n; }
    }
    if op < 0 {
        let v, ok = parse_imm(ops[0]);
        if !ok || v < 0 || v > 63 { return 0, str("bad range prefetch operation ", quoted(ops[0])); }
        op = v;
    }
    let rm, okm = gpr_nosp(ops[1]);
    if !okm || !rm.is64 { return fail("bad register operand"); }
    let base, off, okb = base_offset(ops[2]);
    if !okb || off != 0 { return 0, str("bad memory operand ", quoted(ops[2])); }
    let o = op as u32;
    return 0xF8A04818 | rm.num << 16 | (o >> 5) << 15 | ((o >> 4) & 1) << 13 | ((o >> 3) & 1) << 12 | base.num << 5 | (o & 7), err_text("");
}

fn dis_rprfm(out: u8[>..]&, w: u32) -> u8[>..] {
    let op = bits(w, 15, 1) << 5 | bits(w, 13, 1) << 4 | bits(w, 12, 1) << 3 | bits(w, 0, 3);
    let nm = rprfop_name(op);
    out.append("rprfm ");
    if nm.len > 0 { out.append(nm); } else { format(out, "#", op); }
    out.append(", ");
    put_reg(out, bits(w, 16, 5), true, false);
    out.append(", [");
    put_reg(out, bits(w, 5, 5), true, true);
    out.push(']');
    return ok();
}
