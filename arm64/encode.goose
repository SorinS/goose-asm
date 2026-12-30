// arm64.encode: one instruction to its 32-bit word. AArch64 has a fixed
// instruction width and a regular field layout, so the instructions are a
// table of mnemonics, each in a class with an encoder of its own, rather
// than a table of forms as for x86.
//
// This file: the table, the dispatch, add and sub, the logical
// instructions, the move-wide ones, branches, and the logical (bitmask)
// immediate.

namespace arm64;

import std;
import dictionary;

// An instruction's class: which encoder takes it.
let CLS_ADDSUB = 1;      // add, adds, sub, subs: shifted register, extended register or immediate
let CLS_LOGICAL = 2;     // and, orr, eor, ands, bic, orn, eon, bics
let CLS_MOVEWIDE = 3;    // movz, movn, movk
let CLS_LOADSTORE = 4;   // ldr, str and their sizes, the unscaled forms
let CLS_BRANCH = 5;      // b, bl
let CLS_CMPBRANCH = 6;   // cbz, cbnz
let CLS_TESTBRANCH = 7;  // tbz, tbnz
let CLS_BRANCHREG = 8;   // br, blr, ret, eret
let CLS_PAIR = 9;        // ldp, stp, ldpsw
let CLS_MUL = 10;        // madd, msub, smaddl, ..., smulh, umulh
let CLS_DP2 = 11;        // udiv, sdiv, lslv, lsrv, asrv, rorv
let CLS_DP1 = 12;        // rbit, rev16, rev32, rev, clz, cls
let CLS_BITFIELD = 13;   // sbfm, bfm, ubfm
let CLS_EXTR = 14;       // extr
let CLS_CONDSEL = 15;    // csel, csinc, csinv, csneg
let CLS_ADR = 16;        // adr, adrp
let CLS_CARRY = 17;      // adc, adcs, sbc, sbcs
let CLS_CONDCMP = 18;    // ccmp, ccmn
let CLS_SYSTEM = 19;     // hints, barriers, mrs, msr, tlbi
let CLS_EXCEPTION = 20;  // svc, hvc, smc, brk, hlt
let CLS_FP = 21;         // scalar floating point
let CLS_EXCL = 22;       // the exclusives, load-acquire and store-release, cas, casp (atomic.goose)
let CLS_LSE = 23;        // the atomic operations: ld<op>, swp, ldapr (atomic.goose)
let CLS_UNSCALED = 24;   // ldapur, stlur, ldtr, sttr and their sizes (memory.goose)
let CLS_PRFM = 25;       // prfm, prfum
let CLS_LDRA = 26;       // ldraa, ldrab
let CLS_MTE_MEM = 27;    // ldg, stg, stzg, st2g, stz2g, stgp, ldgm, stgm, stzgm
let CLS_MTE_DP = 28;     // irg, gmi, subp, subps, addg, subg (integer.goose)
let CLS_PAC = 29;        // pacia to autdzb, xpaci, xpacd, pacga
let CLS_PAC_BRANCH = 30; // braa to eretab
let CLS_CRC = 31;        // crc32b to crc32cx
let CLS_CSSC = 32;       // abs, cnt, ctz, smax, smin, umax, umin
let CLS_FLAGM = 33;      // cfinv, xaflag, axflag, rmif, setf8, setf16
let CLS_SYSTEM2 = 34;    // clrex, the speculation barriers, dc, ic, at, sysl, wfet, wfit, the named hints
let CLS_DCPS = 35;       // dcps1, dcps2, dcps3
let CLS_UDF = 36;        // udf

// An Insn is a mnemonic's encoding facts; which fields apply depends on its
// class. op: add/sub 0 add, 1 sub; branch 0 b, 1 bl; compare/test branch 0
// on zero, 1 on non-zero. s: add/sub's flag-setting bit. opc, n: the
// logical and move-wide opc and the logical N bit. base: a register
// branch's word without Rn.
struct Insn {
    name:  u8[..12] = "",
    class: i64      = 0,
    op:    u32      = 0,
    s:     u32      = 0,
    opc:   u32      = 0,
    n:     u32      = 0,
    base:  u32      = 0,
}

var insns: Insn[>..];
var insn_index = dictionary<u8[..16], i64> {};

fn add_insn(name: const u8[:], class: i64) -> Insn& {
    let i = insns.len;
    insns.push(Insn { name: name, class: class });
    var key: u8[..16] = [];
    key.append(name);
    insn_index.insert(key, i);
    return insns[i];
}

fn add_names(names: const u8[:][:], class: i64) {
    for n in names { add_insn(n, class); }
}

// build_insns fills the table, once.
fn build_insns() {
    if insns.len > 0 { return; }
    add_insn("add", CLS_ADDSUB);
    add_insn("adds", CLS_ADDSUB).s = 1;
    add_insn("sub", CLS_ADDSUB).op = 1;
    let subs .= add_insn("subs", CLS_ADDSUB);
    subs.op = 1;
    subs.s = 1;
    let logical: const u8[:][8] = ["and", "bic", "orr", "orn", "eor", "eon", "ands", "bics"];
    for name, k in logical {
        let li .= add_insn(name, CLS_LOGICAL);
        li.opc = (k / 2) as u32;
        li.n = (k % 2) as u32;
    }
    add_insn("movn", CLS_MOVEWIDE).opc = 0;
    add_insn("movz", CLS_MOVEWIDE).opc = 2;
    add_insn("movk", CLS_MOVEWIDE).opc = 3;
    add_names(["str", "ldr", "strb", "ldrb", "strh", "ldrh", "ldrsb", "ldrsh", "ldrsw",
               "stur", "ldur", "sturb", "ldurb", "sturh", "ldurh", "ldursb", "ldursh", "ldursw"], CLS_LOADSTORE);
    add_names(["stp", "ldp", "ldpsw", "stnp", "ldnp"], CLS_PAIR);
    add_names(["madd", "msub", "smaddl", "smsubl", "umaddl", "umsubl", "smulh", "umulh"], CLS_MUL);
    add_names(["udiv", "sdiv", "lslv", "lsrv", "asrv", "rorv"], CLS_DP2);
    add_names(["rbit", "rev16", "rev32", "rev", "clz", "cls"], CLS_DP1);
    add_names(["sbfm", "bfm", "ubfm"], CLS_BITFIELD);
    add_insn("extr", CLS_EXTR);
    add_names(["csel", "csinc", "csinv", "csneg"], CLS_CONDSEL);
    add_names(["adr", "adrp"], CLS_ADR);
    add_names(["adc", "adcs", "sbc", "sbcs"], CLS_CARRY);
    add_names(["ccmp", "ccmn"], CLS_CONDCMP);
    add_names(["nop", "yield", "wfe", "wfi", "sev", "sevl", "hint", "dmb", "dsb", "isb",
               "mrs", "msr", "tlbi", "sys"], CLS_SYSTEM);
    add_names(["svc", "hvc", "smc", "brk", "hlt"], CLS_EXCEPTION);
    add_names(["fadd", "fsub", "fmul", "fdiv", "fmax", "fmin", "fmaxnm", "fminnm", "fnmul",
               "fabs", "fneg", "fsqrt", "fmov", "fcvt", "scvtf", "ucvtf", "fcvtzs", "fcvtzu",
               "fcmp", "fcmpe", "fcsel", "fccmp", "fccmpe", "fmadd", "fmsub", "fnmadd", "fnmsub",
               "frintn", "frintp", "frintm", "frintz", "frinta", "frintx", "frinti",
               "fcvtns", "fcvtnu", "fcvtas", "fcvtau", "fcvtps", "fcvtpu", "fcvtms", "fcvtmu", "fjcvtzs",
               "frint32x", "frint32z", "frint64x", "frint64z", "bfcvt"], CLS_FP);
    add_insn("b", CLS_BRANCH).op = 0;
    add_insn("bl", CLS_BRANCH).op = 1;
    add_insn("cbz", CLS_CMPBRANCH).op = 0;
    add_insn("cbnz", CLS_CMPBRANCH).op = 1;
    add_insn("tbz", CLS_TESTBRANCH).op = 0;
    add_insn("tbnz", CLS_TESTBRANCH).op = 1;
    add_insn("br", CLS_BRANCHREG).base = 0xD61F0000;
    add_insn("blr", CLS_BRANCHREG).base = 0xD63F0000;
    add_insn("ret", CLS_BRANCHREG).base = 0xD65F0000;
    add_insn("eret", CLS_BRANCHREG).base = 0xD69F03E0;
    add_insn("drps", CLS_BRANCHREG).base = 0xD6BF03E0;
    for f in ex_table_built() { add_insn(f.name, CLS_EXCL); }
    let sizes: const u8[:][3] = ["", "b", "h"];
    for sz in sizes {
        for o in LSE_ORDERS {
            for op in LSE_OPS {
                add_insn(str("ld", op, o, sz), CLS_LSE);
                if o.len == 0 || o == "l" { add_insn(str("st", op, o, sz), CLS_LSE); }
            }
            add_insn(str("swp", o, sz), CLS_LSE);
        }
        add_insn(str("ldapr", sz), CLS_LSE);
    }
    add_names(["ldapur", "ldapurb", "ldapurh", "ldapursb", "ldapursh", "ldapursw", "stlur", "stlurb", "stlurh",
               "ldtr", "ldtrb", "ldtrh", "ldtrsb", "ldtrsh", "ldtrsw", "sttr", "sttrb", "sttrh"], CLS_UNSCALED);
    add_names(["prfm", "prfum", "rprfm"], CLS_PRFM);
    add_names(["ldraa", "ldrab"], CLS_LDRA);
    add_names(["ldg", "stg", "stzg", "st2g", "stz2g", "stgp", "ldgm", "stgm", "stzgm"], CLS_MTE_MEM);
    add_names(["irg", "gmi", "subp", "subps", "addg", "subg"], CLS_MTE_DP);
    add_names(["pacia", "pacib", "pacda", "pacdb", "autia", "autib", "autda", "autdb", "paciza", "pacizb", "pacdza",
               "pacdzb", "autiza", "autizb", "autdza", "autdzb", "xpaci", "xpacd", "pacga"], CLS_PAC);
    add_names(["braa", "brab", "blraa", "blrab", "braaz", "brabz", "blraaz", "blrabz", "retaa", "retab", "eretaa", "eretab"],
              CLS_PAC_BRANCH);
    add_names(["crc32b", "crc32h", "crc32w", "crc32x", "crc32cb", "crc32ch", "crc32cw", "crc32cx"], CLS_CRC);
    add_names(["abs", "cnt", "ctz", "smax", "smin", "umax", "umin"], CLS_CSSC);
    add_names(["cfinv", "xaflag", "axflag", "rmif", "setf8", "setf16"], CLS_FLAGM);
    add_names(["clrex", "ssbb", "pssbb", "sb", "dc", "ic", "at", "sysl", "wfet", "wfit"], CLS_SYSTEM2);
    for h in NAMED_HINTS {
        if find_insn_raw(h.name) < 0 { add_insn(h.name, CLS_SYSTEM2); }
    }
    add_names(["dcps1", "dcps2", "dcps3"], CLS_DCPS);
    add_insn("udf", CLS_UDF);
}

// find_insn_raw looks a mnemonic up while the table is being built.
fn find_insn_raw(m: const u8[:]) -> i64 {
    if m.len > 16 { return -1; }
    var key: u8[..16] = [];
    key.append(m);
    let hit = insn_index.get(key);
    if hit { return hit; }
    return -1;
}

fn find_insn(m: const u8[:]) -> i64 {
    build_insns();
    if m.len > 16 { return -1; }
    var key: u8[..16] = [];
    key.append(m);
    let hit = insn_index.get(key);
    if hit { return hit; }
    return -1;
}

// err_text makes an encoder's error.
fn err_text(msg: const u8[:]) -> u8[>..] {
    var e: u8[>..] = [];
    e.append(msg);
    return e;
}

fn fail(msg: const u8[:]) -> u32, u8[>..] { return 0, err_text(msg); }

// encode_insn encodes one instruction, its mnemonic in lower case and its
// operands: the word, or an error without the line (assemble_word adds it).
fn encode_insn(mnem: const u8[:], ops: const u8[:][:]) -> u32, u8[>..] {
    // b.<cond>: the condition rides in the mnemonic.
    if mnem.len > 2 && mnem[0] == 'b' && mnem[1] == '.' {
        return encode_branch_cond(mnem[2..], ops);
    }
    // Advanced SIMD goes before the aliases and the scalar table: add, mul,
    // orr and the rest are shared with the scalar instructions, and umov and
    // smov take a general register first.
    if is_simd_line(mnem, ops) { return encode_simd(mnem, ops); }
    var text: u8[>..] = [];
    if expand_alias(text, mnem, ops) {
        let m2, rest = split_line(text);
        var ops2: const u8[:][>..] = [];
        split_operands(rest, ops2);
        return encode_table(m2, ops2);
    }
    return encode_table(mnem, ops);
}

fn encode_table(mnem: const u8[:], ops: const u8[:][:]) -> u32, u8[>..] {
    let k = find_insn(mnem);
    if k < 0 {
        return 0, str("unknown instruction ", quoted(mnem));
    }
    let ins = insns[k];
    let c = ins.class;
    if c == CLS_ADDSUB { return encode_add_sub(ins, ops); }
    if c == CLS_LOGICAL { return encode_logical(ins, ops); }
    if c == CLS_MOVEWIDE { return encode_move_wide(ins, ops); }
    if c == CLS_LOADSTORE { return encode_load_store(ins.name, ops); }
    if c == CLS_PAIR { return encode_pair(ins.name, ops); }
    if c == CLS_MUL { return encode_mul(ins.name, ops); }
    if c == CLS_DP2 { return encode_dp2(ins.name, ops); }
    if c == CLS_DP1 { return encode_dp1(ins.name, ops); }
    if c == CLS_BITFIELD { return encode_bitfield(ins.name, ops); }
    if c == CLS_EXTR { return encode_extr(ops); }
    if c == CLS_CONDSEL { return encode_cond_sel(ins.name, ops); }
    if c == CLS_ADR { return encode_adr(ins.name, ops); }
    if c == CLS_CARRY { return encode_carry(ins.name, ops); }
    if c == CLS_CONDCMP { return encode_cond_cmp(ins.name, ops); }
    if c == CLS_SYSTEM { return encode_system(ins.name, ops); }
    if c == CLS_EXCEPTION { return encode_exception(ins.name, ops); }
    if c == CLS_FP { return encode_fp(ins.name, ops); }
    if c == CLS_BRANCH { return encode_branch(ins, ops); }
    if c == CLS_CMPBRANCH { return encode_cmp_branch(ins, ops); }
    if c == CLS_TESTBRANCH { return encode_test_branch(ins, ops); }
    if c == CLS_BRANCHREG { return encode_branch_reg(ins, ops); }
    if c == CLS_EXCL { return encode_excl(ins.name, ops); }
    if c == CLS_LSE { return encode_lse(ins.name, ops); }
    if c == CLS_UNSCALED { return encode_unscaled_family(ins.name, ops); }
    if c == CLS_PRFM { return encode_prfm(ins.name, ops); }
    if c == CLS_LDRA { return encode_ldra(ins.name, ops); }
    if c == CLS_MTE_MEM { return encode_mte_mem(ins.name, ops); }
    if c == CLS_MTE_DP { return encode_mte_dp(ins.name, ops); }
    if c == CLS_PAC { return encode_pac(ins.name, ops); }
    if c == CLS_PAC_BRANCH { return encode_pac_branch(ins.name, ops); }
    if c == CLS_CRC { return encode_crc32(ins.name, ops); }
    if c == CLS_CSSC { return encode_cssc(ins.name, ops); }
    if c == CLS_FLAGM { return encode_flagm(ins.name, ops); }
    if c == CLS_SYSTEM2 { return encode_system_ext(ins.name, ops); }
    if c == CLS_DCPS { return encode_dcps(ins.name, ops); }
    if c == CLS_UDF {
        if ops.len != 1 { return fail("udf expects #imm16"); }
        let v, ok = parse_imm(ops[0]);
        if !ok || v < 0 || v > 0xFFFF { return fail("udf immediate must be 0..65535"); }
        return v as u32, err_text("");
    }
    return fail("unhandled class");
}

// The register checks: 31 means the zero register or the stack pointer as
// the field decides, so a register written as the other is refused.
fn not_sp(r: Reg) -> bool { !r.sp }
fn not_zr(r: Reg) -> bool { r.num != 31 || r.sp }

fn regs3(ops: const u8[:][:]) -> Reg, Reg, Reg, bool {
    let a, ok1 = parse_reg(ops[0]);
    let b, ok2 = parse_reg(ops[1]);
    let c, ok3 = parse_reg(ops[2]);
    return a, b, c, ok1 && ok2 && ok3;
}

// add and sub. The third operand picks the form: an immediate (12 bits,
// optionally shifted left 12), a register (shifted by lsl, lsr or asr), or
// a register extended (uxtb ... sxtx, or lsl as the register's own
// extension), which is also the form the stack pointer needs, as SP cannot
// be named in the shifted-register form (31 is the zero register there).
fn encode_add_sub(ins: Insn, ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len < 3 || ops.len > 4 { return fail("expected 3-4 operands"); }
    let rd, ok1 = parse_reg(ops[0]);
    let rn, ok2 = parse_reg(ops[1]);
    if !ok1 || !ok2 { return fail("bad register operand"); }
    if rd.is64 != rn.is64 { return fail("mismatched register widths"); }
    if is_imm_operand(ops[2]) || has_modifier(ops[2]) {
        // Rn is the stack pointer here; Rd too, but for adds and subs, whose
        // 31 is the zero register.
        if !not_zr(rn) || (ins.s == 0 && !not_zr(rd)) || (ins.s == 1 && !not_sp(rd)) {
            return fail("bad register operand");
        }
        var op = ins.op;
        var imm: i64 = 0;
        var sh:  u32 = 0;
        if has_modifier(ops[2]) {
            // add alone takes one, with lsl #12 or the operator's own shift
            if ins.op != 0 || ins.s != 0 { return fail("a relocation operator is for add"); }
            var lsl12 = false;
            if ops.len == 4 {
                let t, amt, ok3 = parse_shift(ops[3], false);
                if !ok3 || t != 0 || (amt != 0 && amt != 12) { return fail("add/sub immediate shift must be lsl #0 or lsl #12"); }
                lsl12 = amt == 12;
            }
            let v, hi, err = add_lo12_value(ops[2]);
            if err.len > 0 { return 0, err; }
            imm = v;
            if lsl12 || hi { sh = 1; }
        } else {
            let v, ok = parse_imm(ops[2]);
            if !ok { return fail("bad immediate"); }
            imm = v;
            if ops.len == 4 {
                let t, amt, ok3 = parse_shift(ops[3], false);
                if !ok3 || t != 0 || (amt != 0 && amt != 12) {
                    return fail("add/sub immediate shift must be lsl #0 or lsl #12");
                }
                if amt == 12 { sh = 1; }
            } else {
                // A negative immediate is the other operation's, and one with
                // only bits 12-23 set is shifted, as both assemblers take them.
                if imm < 0 && imm >= -0xFFFFFF {
                    imm = 0 - imm;
                    op = 1 - op;
                }
                if imm > 0xFFF && imm <= 0xFFFFFF && (imm & 0xFFF) == 0 {
                    imm = imm >> 12;
                    sh = 1;
                }
            }
        }
        if imm < 0 || imm > 0xFFF { return fail("immediate out of 12-bit range"); }
        return 0x11000000 | sf(rd) | op << 30 | ins.s << 29 | sh << 22 | (imm as u32) << 10 | rn.num << 5 | rd.num, err_text("");
    }
    let rm, ok3 = parse_reg(ops[2]);
    if !ok3 { return fail("bad register operand"); }
    if !not_sp(rm) { return fail("bad register operand"); }
    let common = sf(rd) | ins.op << 30 | ins.s << 29 | rn.num << 5 | rd.num;
    // The extended-register form: an extend written, a 32-bit Rm with a
    // 64-bit Rd, or the stack pointer as Rd (add, sub) or Rn.
    var option: u32 = 8;
    var amount: i64 = 0;
    if ops.len == 4 {
        let o, a, ok = extend_option(ops[3]);
        if !ok { return fail("bad extend amount"); }
        option = o;
        amount = a;
    }
    let uses_sp = (rd.sp && ins.s == 0) || rn.sp;
    if rd.sp && ins.s == 1 { return fail("bad register operand"); }
    if option < 8 || uses_sp || (rd.is64 && !rm.is64) {
        if !not_zr(rn) || (ins.s == 0 && !not_zr(rd)) { return fail("bad register operand"); }
        if option == 8 {
            // lsl as the extension of the register's own size (uxtx for 64
            // bits, uxtw for 32), allowed when the stack pointer is named
            option = if rd.is64 { 3 } else { 2 };
            amount = 0;
            if ops.len == 4 {
                let t, amt, ok = parse_shift(ops[3], false);
                if !ok || t != 0 { return fail("add/sub with sp allows only lsl #0..#4"); }
                amount = amt;
            }
        }
        if amount < 0 || amount > 4 { return fail("extend amount must be 0..4"); }
        // A 64-bit Rm only with uxtx/sxtx; a 32-bit one only with the others.
        let x_opt = (option & 3) == 3;
        if rd.is64 && rm.is64 != x_opt { return fail("mismatched register widths"); }
        if !rd.is64 && rm.is64 { return fail("mismatched register widths"); }
        return 0x0B200000 | common | rm.num << 16 | option << 13 | (amount as u32) << 10, err_text("");
    }
    if rd.is64 != rm.is64 { return fail("mismatched register widths"); }
    var shift:  u32 = 0;
    var amount: u32 = 0;
    if ops.len == 4 {
        let t, amt, ok = parse_shift(ops[3], false);
        if !ok { return fail("bad shift"); }
        if !rd.is64 && amt > 31 { return fail("shift amount out of range"); }
        shift = t;
        amount = amt;
    }
    return 0x0B000000 | common | shift << 22 | rm.num << 16 | amount << 10, err_text("");
}

// extend_option reads an add or sub's extend, "uxtw #2": the option
// (0-7), its amount (0 when none is written), and whether it read; option 8
// for something else (a shift, read by the caller).
fn extend_option(s: const u8[:]) -> u32, i64, bool {
    let kw, rest = first_word(s);
    let k = low(kw);
    let names: const u8[:][8] = ["uxtb", "uxth", "uxtw", "uxtx", "sxtb", "sxth", "sxtw", "sxtx"];
    for n, i in names {
        if k == n {
            if rest.len == 0 { return i as u32, 0, true; }
            let a, ok = parse_imm(rest);
            return i as u32, a, ok;
        }
    }
    return 8, 0, true;
}

// The logical instructions: shifted register, or (and, orr, eor, ands) a
// bitmask immediate. bic, orn, eon and bics have no immediate form.
fn encode_logical(ins: Insn, ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len < 3 || ops.len > 4 { return fail("expected 3-4 operands"); }
    let rd, ok1 = parse_reg(ops[0]);
    let rn, ok2 = parse_reg(ops[1]);
    if !ok1 || !ok2 { return fail("bad register operand"); }
    if rd.is64 != rn.is64 { return fail("mismatched register widths"); }
    if ops.len == 3 && is_imm_operand(ops[2]) {
        if ins.n == 1 {
            return 0, str(ins.name, " has no immediate form");
        }
        // Rd is the stack pointer for and, orr, eor; ands writes the zero
        // register; Rn is the zero register.
        if !not_sp(rn) || (ins.opc != 3 && !not_zr(rd)) || (ins.opc == 3 && !not_sp(rd)) {
            return fail("bad register operand");
        }
        let imm, ok = parse_imm(ops[2]);
        if !ok { return fail("bad immediate"); }
        let size = if rd.is64 { 64 } else { 32 };
        var u = imm as! u64;
        // A 32-bit register takes the value's low 32 bits when the rest are
        // all zeros or all ones (a negative number).
        if size == 32 && (u >> 32) == 0xFFFFFFFF { u = u & 0xFFFFFFFF; }
        let n, immr, imms, ok3 = encode_bitmask(u, size);
        if !ok3 {
            var e: u8[>..] = [];
            hex_u64(e, imm as! u64);
            e.append(" is not a valid logical immediate");
            return 0, e;
        }
        return 0x12000000 | sf(rd) | ins.opc << 29 | n << 22 | immr << 16 | imms << 10 | rn.num << 5 | rd.num, err_text("");
    }
    let rm, ok3 = parse_reg(ops[2]);
    if !ok3 { return fail("bad register operand"); }
    if !not_sp(rd) || !not_sp(rn) || !not_sp(rm) { return fail("bad register operand"); }
    if rd.is64 != rm.is64 { return fail("mismatched register widths"); }
    var shift:  u32 = 0;
    var amount: u32 = 0;
    if ops.len == 4 {
        let t, amt, ok = parse_shift(ops[3], true);
        if !ok { return fail("bad shift"); }
        if !rd.is64 && amt > 31 { return fail("shift amount out of range"); }
        shift = t;
        amount = amt;
    }
    return 0x0A000000 | sf(rd) | ins.opc << 29 | shift << 22 | ins.n << 21 | rm.num << 16 | amount << 10 | rn.num << 5 | rd.num, err_text("");
}

// movz, movn, movk: a 16-bit immediate and its place (lsl #0, 16, 32, 48;
// #0 or #16 for a 32-bit register), or a MOVW relocation operator.
fn encode_move_wide(ins: Insn, ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len < 2 || ops.len > 3 { return fail("expected 2-3 operands"); }
    let rd, ok = parse_reg(ops[0]);
    if !ok || !not_sp(rd) { return fail("bad register operand"); }
    var imm: i64 = 0;
    var hw:  u32 = 0;
    var opc = ins.opc;
    if has_modifier(ops[1]) {
        if ops.len == 3 { return fail("a relocated immediate takes no shift"); }
        let v, g, opc2, err = movw_value(ops[1], ins.opc);
        if err.len > 0 { return 0, err; }
        imm = v;
        hw = g as u32;
        opc = opc2;
    } else {
        let v, ok2 = parse_imm(ops[1]);
        if !ok2 || v < 0 || v > 0xFFFF { return fail("move-wide immediate must be 0..0xFFFF (use the hw shift for high halves)"); }
        imm = v;
        if ops.len == 3 {
            let t, amt, ok3 = parse_shift(ops[2], false);
            if !ok3 || t != 0 || amt % 16 != 0 || amt > 48 { return fail("move-wide shift must be lsl #0/#16/#32/#48"); }
            hw = amt / 16;
        }
    }
    if !rd.is64 && hw > 1 { return fail("32-bit move-wide shift must be lsl #0 or #16"); }
    return 0x12800000 | sf(rd) | opc << 29 | hw << 21 | (imm as u32) << 5 | rd.num, err_text("");
}

// b and bl: a 26-bit word offset.
fn encode_branch(ins: Insn, ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len != 1 { return fail("expected 1 operand"); }
    let off, err = target_offset(ops[0], if ins.op == 1 { R_AARCH64_CALL26 } else { R_AARCH64_JUMP26 });
    if err.len > 0 { return 0, err; }
    if off % 4 != 0 { return fail("branch offset must be 4-byte aligned"); }
    if off < -(1 << 27) || off >= (1 << 27) { return fail("branch out of range"); }
    let imm26 = ((off >> 2) & 0x3FFFFFF) as u32;
    return 0x14000000 | ins.op << 31 | imm26, err_text("");
}

// b.<cond>: a 19-bit word offset.
fn encode_branch_cond(cond: const u8[:], ops: const u8[:][:]) -> u32, u8[>..] {
    let c, ok = cond_code(cond);
    if !ok {
        return 0, str("unknown condition ", quoted(cond));
    }
    if ops.len != 1 { return fail("expected 1 operand"); }
    let off, err = target_offset(ops[0], R_AARCH64_CONDBR19);
    if err.len > 0 { return 0, err; }
    if off % 4 != 0 { return fail("branch offset must be 4-byte aligned"); }
    if off < -(1 << 20) || off >= (1 << 20) { return fail("branch out of range"); }
    let imm19 = ((off >> 2) & 0x7FFFF) as u32;
    return 0x54000000 | imm19 << 5 | c, err_text("");
}

// cbz and cbnz: a register and a 19-bit word offset.
fn encode_cmp_branch(ins: Insn, ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len != 2 { return fail("expected 2 operands"); }
    let rt, ok = parse_reg(ops[0]);
    if !ok || !not_sp(rt) { return fail("bad register operand"); }
    let off, err = target_offset(ops[1], R_AARCH64_CONDBR19);
    if err.len > 0 { return 0, err; }
    if off % 4 != 0 { return fail("branch offset must be 4-byte aligned"); }
    if off < -(1 << 20) || off >= (1 << 20) { return fail("branch out of range"); }
    let imm19 = ((off >> 2) & 0x7FFFF) as u32;
    return 0x34000000 | sf(rt) | ins.op << 24 | imm19 << 5 | rt.num, err_text("");
}

// tbz and tbnz: a register, the bit (0-63, below 32 for a W register; bit
// 5 of it is b5, bit 31 of the word) and a 14-bit word offset.
fn encode_test_branch(ins: Insn, ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len != 3 { return fail("expected Rt, #bit, target"); }
    let rt, ok = parse_reg(ops[0]);
    if !ok || !not_sp(rt) { return fail("bad register operand"); }
    let bit, ok2 = parse_imm(ops[1]);
    if !ok2 || bit < 0 || bit > 63 { return fail("bit position must be 0..63"); }
    if !rt.is64 && bit > 31 { return fail("bit position must be 0..31 for a W register"); }
    let off, err = target_offset(ops[2], R_AARCH64_TSTBR14);
    if err.len > 0 { return 0, err; }
    if off % 4 != 0 || off < -(1 << 15) || off >= (1 << 15) { return fail("branch offset out of range or unaligned"); }
    let b5 = ((bit >> 5) & 1) as u32;
    let b40 = (bit & 0x1F) as u32;
    let imm14 = ((off >> 2) & 0x3FFF) as u32;
    return 0x36000000 | b5 << 31 | ins.op << 24 | b40 << 19 | imm14 << 5 | rt.num, err_text("");
}

// br, blr, ret (x30 by default) and eret.
fn encode_branch_reg(ins: Insn, ops: const u8[:][:]) -> u32, u8[>..] {
    if ins.name == "eret" || ins.name == "drps" {
        if ops.len != 0 { return 0, str(ins.name, " takes no operands"); }
        return ins.base, err_text("");
    }
    var rn = Reg { num: 30, is64: true };
    if ops.len == 1 {
        let r, ok = parse_reg(ops[0]);
        if !ok || !r.is64 || !not_sp(r) { return fail("bad register operand"); }
        rn = r;
    } else if ops.len != 0 {
        return fail("expected 0-1 operands");
    } else if ins.name != "ret" {
        return fail("expected 1 operand");
    }
    return ins.base | rn.num << 5, err_text("");
}

// The logical immediate (the bitmask immediate). and, orr, eor and ands do
// not carry the value: it must be an element of 2, 4, 8, 16, 32 or 64 bits
// repeated across the register, each element a rotation of a run of ones
// (neither all zeros nor all ones), and is encoded as N (1 bit), immr (the
// rotation) and imms (the element size and the run's length).

// ror_elem rotates the low esize bits of v right by r.
fn ror_elem(v: u64, r: i64, esize: i64) -> u64 {
    let all: u64 = 0xFFFFFFFFFFFFFFFF;
    let mask = all >> (64 - esize);
    let x = v & mask;
    let rr = r % esize;
    if rr == 0 { return x; }
    return ((x >> rr) | (x << (esize - rr))) & mask;
}

// encode_bitmask encodes imm as a logical immediate for a register of
// size bits (32 or 64): N, immr, imms, and false when it is none.
fn encode_bitmask(imm0: u64, size: i64) -> u32, u32, u32, bool {
    var imm = imm0;
    if size == 32 {
        if (imm >> 32) != 0 { return 0, 0, 0, false; }
        imm = imm | (imm << 32);
    }
    if imm == 0 || imm == 0xFFFFFFFFFFFFFFFF { return 0, 0, 0, false; }
    // the element size: the smallest power-of-two period of the pattern
    var esize = 64;
    loop {
        let half = esize / 2;
        let mask: u64 = (1 << half) - 1;
        if (imm & mask) != ((imm >> half) & mask) { break; }
        esize = half;
        if esize <= 2 { break; }
    }
    let all: u64 = 0xFFFFFFFFFFFFFFFF;
    let elt = imm & (all >> (64 - esize));
    let ones = popcount(elt);
    if ones == 0 || ones == esize { return 0, 0, 0, false; }
    let base: u64 = (1 << ones) - 1;
    var rot = -1;
    for r in esize {
        if ror_elem(base, r, esize) == elt { rot = r; break; }
    }
    if rot < 0 { return 0, 0, 0, false; }
    var n:    u32 = 0;
    var imms: u32 = (ones - 1) as u32;
    if esize == 64 { n = 1; }
    else if esize == 16 { imms |= 0x20; }
    else if esize == 8 { imms |= 0x30; }
    else if esize == 4 { imms |= 0x38; }
    else if esize == 2 { imms |= 0x3C; }
    return n, rot as u32, imms, true;
}

// decode_bitmask is its inverse: the immediate N, imms and immr give for a
// register of size bits, and false for fields that are no logical
// immediate.
fn decode_bitmask(n: u32, imms: u32, immr: u32, size: i64) -> u64, bool {
    let combined = (n << 6) | ((~imms) & 0x3F);
    if combined == 0 { return 0, false; }
    let length = 63 - clz(combined);
    if length < 1 || length > 6 { return 0, false; }
    let esize = 1 << length;
    if esize > size { return 0, false; }
    let levels = ((1 << length) - 1) as u32;
    let s = imms & levels;
    let r = immr & levels;
    if s == levels { return 0, false; }
    let elem = ror_elem((1 << (s + 1)) - 1, r, esize);
    var value: u64 = 0;
    var i = 0;
    while i < size {
        value = value | (elem << i);
        i += esize;
    }
    return value, true;
}
