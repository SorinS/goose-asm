// arm64.system: hints (nop, yield, wfe, ...), barriers (dmb, dsb, isb),
// moves to and from system registers and PSTATE fields (mrs, msr), TLB
// maintenance (tlbi, an alias of sys), and exception generation (svc,
// hvc, smc, brk, hlt).

namespace arm64;

import std;

let HINT_NAMES: const u8[:][6] = ["nop", "yield", "wfe", "wfi", "sev", "sevl"];

// The barrier options by CRm (empty where there is none).
let BARRIER_NAMES: const u8[:][16] = ["", "oshld", "oshst", "osh", "", "nshld", "nshst", "nsh",
                                      "", "ishld", "ishst", "ish", "", "ld", "st", "sy"];

// The PSTATE fields msr (immediate) writes: name, op1, op2. Each encoding
// was taken from clang: msr pan, #1 is d500419f, msr daifset, #2 d50342df.
// tco needs the memory-tagging extension in both assemblers.
struct PstateField {
    name: u8[..8] = "",
    op1:  u32     = 0,
    op2:  u32     = 0,
}

let PSTATE_FIELDS: const PstateField[8] = [
    PstateField { name: "spsel", op1: 0, op2: 5 },
    PstateField { name: "daifset", op1: 3, op2: 6 },
    PstateField { name: "daifclr", op1: 3, op2: 7 },
    PstateField { name: "uao", op1: 0, op2: 3 },
    PstateField { name: "pan", op1: 0, op2: 4 },
    PstateField { name: "dit", op1: 3, op2: 2 },
    PstateField { name: "ssbs", op1: 3, op2: 1 },
    PstateField { name: "tco", op1: 3, op2: 4 },
];

// The system registers known by name: their encoding fields o0 (op0 - 2),
// op1, CRn, CRm, op2. Others are written S<op0>_<op1>_C<n>_C<m>_<op2>.
struct Sysreg {
    name: u8[..12] = "",
    o0:   u32      = 0,
    op1:  u32      = 0,
    crn:  u32      = 0,
    crm:  u32      = 0,
    op2:  u32      = 0,
}

let SYSREGS: const Sysreg[26] = [
    Sysreg { name: "nzcv", o0: 1, op1: 3, crn: 4, crm: 2, op2: 0 },
    Sysreg { name: "fpcr", o0: 1, op1: 3, crn: 4, crm: 4, op2: 0 },
    Sysreg { name: "fpsr", o0: 1, op1: 3, crn: 4, crm: 4, op2: 1 },
    Sysreg { name: "tpidr_el0", o0: 1, op1: 3, crn: 13, crm: 0, op2: 2 },
    Sysreg { name: "tpidrro_el0", o0: 1, op1: 3, crn: 13, crm: 0, op2: 3 },
    Sysreg { name: "midr_el1", o0: 1, op1: 0, crn: 0, crm: 0, op2: 0 },
    Sysreg { name: "mpidr_el1", o0: 1, op1: 0, crn: 0, crm: 0, op2: 5 },
    Sysreg { name: "ctr_el0", o0: 1, op1: 3, crn: 0, crm: 0, op2: 1 },
    Sysreg { name: "dczid_el0", o0: 1, op1: 3, crn: 0, crm: 0, op2: 7 },
    Sysreg { name: "cntfrq_el0", o0: 1, op1: 3, crn: 14, crm: 0, op2: 0 },
    Sysreg { name: "cntvct_el0", o0: 1, op1: 3, crn: 14, crm: 0, op2: 2 },
    Sysreg { name: "sctlr_el1", o0: 1, op1: 0, crn: 1, crm: 0, op2: 0 },
    Sysreg { name: "ttbr0_el1", o0: 1, op1: 0, crn: 2, crm: 0, op2: 0 },
    Sysreg { name: "ttbr1_el1", o0: 1, op1: 0, crn: 2, crm: 0, op2: 1 },
    Sysreg { name: "tcr_el1", o0: 1, op1: 0, crn: 2, crm: 0, op2: 2 },
    Sysreg { name: "mair_el1", o0: 1, op1: 0, crn: 10, crm: 2, op2: 0 },
    Sysreg { name: "vbar_el1", o0: 1, op1: 0, crn: 12, crm: 0, op2: 0 },
    Sysreg { name: "esr_el1", o0: 1, op1: 0, crn: 5, crm: 2, op2: 0 },
    Sysreg { name: "far_el1", o0: 1, op1: 0, crn: 6, crm: 0, op2: 0 },
    Sysreg { name: "spsr_el1", o0: 1, op1: 0, crn: 4, crm: 0, op2: 0 },
    Sysreg { name: "elr_el1", o0: 1, op1: 0, crn: 4, crm: 0, op2: 1 },
    Sysreg { name: "sp_el0", o0: 1, op1: 0, crn: 4, crm: 1, op2: 0 },
    Sysreg { name: "spsel", o0: 1, op1: 0, crn: 4, crm: 2, op2: 0 },
    Sysreg { name: "currentel", o0: 1, op1: 0, crn: 4, crm: 2, op2: 2 },
    Sysreg { name: "daif", o0: 1, op1: 3, crn: 4, crm: 2, op2: 1 },
    // PAN is both a PSTATE field (msr pan, #1) and this register: mrs x0, pan
    // is d5384260.
    Sysreg { name: "pan", o0: 1, op1: 0, crn: 4, crm: 2, op2: 3 },
];

// The TLBI operations: name, op1, CRm, op2 (CRn is 8), and whether it
// takes a register (the by-address and by-ASID ones do).
struct TlbiOp {
    name: u8[..12] = "",
    op1:  u32      = 0,
    crm:  u32      = 0,
    op2:  u32      = 0,
    reg:  bool     = false,
}

let TLBI_OPS: const TlbiOp[10] = [
    TlbiOp { name: "vmalle1", op1: 0, crm: 7, op2: 0 },
    TlbiOp { name: "vmalle1is", op1: 0, crm: 3, op2: 0 },
    TlbiOp { name: "alle1", op1: 4, crm: 7, op2: 4 },
    TlbiOp { name: "alle1is", op1: 4, crm: 3, op2: 4 },
    TlbiOp { name: "vae1", op1: 0, crm: 7, op2: 1, reg: true },
    TlbiOp { name: "vae1is", op1: 0, crm: 3, op2: 1, reg: true },
    TlbiOp { name: "vaae1", op1: 0, crm: 7, op2: 3, reg: true },
    TlbiOp { name: "vaae1is", op1: 0, crm: 3, op2: 3, reg: true },
    TlbiOp { name: "aside1", op1: 0, crm: 7, op2: 2, reg: true },
    TlbiOp { name: "vale1", op1: 0, crm: 7, op2: 5, reg: true },
];

fn encode_system(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..] {
    for name, n in HINT_NAMES {
        if m == name {
            if ops.len != 0 {
                return 0, str(m, " takes no operands");
            }
            return hint_word(n as u32), err_text("");
        }
    }
    if m == "hint" {
        if ops.len != 1 { return fail("hint expects #imm"); }
        let n, ok = parse_imm(ops[0]);
        if !ok || n < 0 || n > 127 { return fail("hint number must be 0..127"); }
        return hint_word(n as u32), err_text("");
    }
    if m == "dmb" || m == "dsb" || m == "isb" { return encode_barrier(m, ops); }
    if m == "mrs" { return encode_mrs(ops); }
    if m == "msr" { return encode_msr(ops); }
    if m == "tlbi" { return encode_tlbi(ops); }
    if m == "sys" { return encode_sys(ops); }
    return 0, str("unknown system op ", quoted(m));
}

// hint_word is HINT #n (CRm:op2).
fn hint_word(n: u32) -> u32 { 0xD503201F | (n >> 3) << 8 | (n & 7) << 5 }

fn encode_barrier(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..] {
    let op2: u32 = if m == "dsb" { 4 } else if m == "dmb" { 5 } else { 6 };
    var crm: u32 = 15; // sy, the default
    if ops.len == 1 {
        let opt = low(ops[0]);
        var found = false;
        if m != "isb" {
            for name, k in BARRIER_NAMES {
                if name.len > 0 && opt == name { crm = k as u32; found = true; }
            }
        } else if opt == "sy" {
            found = true;
        }
        if !found {
            let n, ok = parse_imm(ops[0]);
            if ok && n >= 0 && n <= 15 { crm = n as u32; found = true; }
        }
        if !found {
            return 0, str("bad barrier option ", quoted(ops[0]));
        }
    } else if ops.len != 0 {
        return 0, str(m, " expects at most one option");
    } else if m != "isb" {
        return 0, str(m, " expects an option");
    }
    return 0xD503301F | crm << 8 | op2 << 5, err_text("");
}

fn encode_mrs(ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len != 2 { return fail("mrs expects Xt, sysreg"); }
    let rt, ok = parse_reg(ops[0]);
    if !ok || !rt.is64 || rt.sp { return fail("mrs destination must be a 64-bit register"); }
    let field, ok2 = parse_sysreg(ops[1]);
    if !ok2 {
        return 0, str("unknown system register ", quoted(ops[1]));
    }
    return 0xD5300000 | field | rt.num, err_text("");
}

fn encode_msr(ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len != 2 { return fail("msr expects sysreg, Xt or a PSTATE field, #imm"); }
    // msr (immediate), the PSTATE form, picked by the second operand: SPSel
    // is both a PSTATE field and a system register.
    if has_hash(ops[1]) {
        let name = low(ops[0]);
        for f in PSTATE_FIELDS {
            if name == f.name {
                let imm, ok = parse_imm(ops[1]);
                // daifset and daifclr take 4 bits, the others one
                let max = if f.op2 == 6 || f.op2 == 7 { 15 } else { 1 };
                if !ok || imm < 0 || imm > max {
                    return 0, str("msr ", name, " expects #imm in 0..", max);
                }
                return pstate_word(f.op1, imm as u32, f.op2), err_text("");
            }
        }
        return 0, str("unknown PSTATE field ", quoted(ops[0]));
    }
    let field, ok = parse_sysreg(ops[0]);
    if !ok {
        return 0, str("unknown system register ", quoted(ops[0]));
    }
    let rt, ok2 = parse_reg(ops[1]);
    if !ok2 || !rt.is64 || rt.sp { return fail("msr source must be a 64-bit register"); }
    return 0xD5100000 | field | rt.num, err_text("");
}

// pstate_word is msr (immediate): the PSTATE field op1, op2 written with CRm
// as the immediate.
fn pstate_word(op1: u32, crm: u32, op2: u32) -> u32 { 0xD500401F | op1 << 16 | crm << 8 | op2 << 5 }

fn sysreg_bits(r: Sysreg) -> u32 { r.o0 << 19 | r.op1 << 16 | r.crn << 12 | r.crm << 8 | r.op2 << 5 }

// parse_sysreg reads a system register, by name or as
// S<op0>_<op1>_C<n>_C<m>_<op2>: its fields in place (bits 19-5).
fn parse_sysreg(s: const u8[:]) -> u32, bool {
    let l = low(s);
    for r in SYSREGS {
        if l == r.name { return sysreg_bits(r), true; }
    }
    if l.len < 2 || l[0] != 's' { return 0, false; }
    let parts = split(l[1..], '_');
    if parts.len != 5 { return 0, false; }
    let op0, e0 = dec_num(parts[0]);
    let op1, e1 = dec_num(parts[1]);
    var crn = 0;
    var crm = 0;
    var e2 = false;
    var e3 = false;
    if parts[2].len > 1 && parts[2][0] == 'c' { crn, e2 = dec_num(parts[2][1..]); }
    if parts[3].len > 1 && parts[3][0] == 'c' { crm, e3 = dec_num(parts[3][1..]); }
    let op2, e4 = dec_num(parts[4]);
    if !e0 || !e1 || !e2 || !e3 || !e4 || op0 < 2 || op0 > 3 || op1 > 7 || crn > 15 || crm > 15 || op2 > 7 { return 0, false; }
    return ((op0 - 2) << 19 | op1 << 16 | crn << 12 | crm << 8 | op2 << 5) as u32, true;
}

fn encode_tlbi(ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len < 1 { return fail("tlbi expects an operation"); }
    let name = low(ops[0]);
    for f in TLBI_OPS {
        if name == f.name {
            var rt: u32 = 31; // xzr when there is no register
            if f.reg {
                if ops.len != 2 {
                    return 0, str("tlbi ", name, " expects a register operand");
                }
                let r, ok = parse_reg(ops[1]);
                if !ok || !r.is64 || r.sp {
                    return 0, str("bad TLBI register ", quoted(ops[1]));
                }
                rt = r.num;
            } else if ops.len != 1 {
                return 0, str("tlbi ", name, " takes no register operand");
            }
            // SYS with CRn 8
            return 0xD5080000 | 8 << 12 | f.op1 << 16 | f.crm << 8 | f.op2 << 5 | rt, err_text("");
        }
    }
    return 0, str("unknown TLBI operation ", quoted(ops[0]));
}

// c_num reads a CRn or CRm operand, c0 to c15.
fn c_num(s: const u8[:]) -> u32, bool {
    let l = low(s);
    if l.len < 2 || l[0] != 'c' { return 0, false; }
    let n, ok = dec_num(l[1..]);
    if !ok || n > 15 { return 0, false; }
    return n as u32, true;
}

// sys #op1, Cn, Cm, #op2{, Xt}: the instruction tlbi, dc, ic and at are
// aliases of (only tlbi's operations are known by name here).
fn encode_sys(ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len != 4 && ops.len != 5 { return fail("sys expects #op1, Cn, Cm, #op2{, Xt}"); }
    let op1, ok1 = parse_imm(ops[0]);
    let crn, ok2 = c_num(ops[1]);
    let crm, ok3 = c_num(ops[2]);
    let op2, ok4 = parse_imm(ops[3]);
    if !ok1 || !ok2 || !ok3 || !ok4 || op1 < 0 || op1 > 7 || op2 < 0 || op2 > 7 { return fail("bad sys operands"); }
    var rt: u32 = 31;
    if ops.len == 5 {
        let r, ok = parse_reg(ops[4]);
        if !ok || !r.is64 || r.sp { return fail("bad sys register"); }
        rt = r.num;
    }
    return 0xD5080000 | (op1 as u32) << 16 | crn << 12 | crm << 8 | (op2 as u32) << 5 | rt, err_text("");
}

fn encode_exception(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..] {
    var base: u32 = 0;
    if m == "svc" { base = 0xD4000001; }
    else if m == "hvc" { base = 0xD4000002; }
    else if m == "smc" { base = 0xD4000003; }
    else if m == "brk" { base = 0xD4200000; }
    else if m == "hlt" { base = 0xD4400000; }
    else { return fail("unknown exception op"); }
    if ops.len != 1 {
        return 0, str(m, " expects #imm16");
    }
    let imm, ok = parse_imm(ops[0]);
    if !ok || imm < 0 || imm > 0xFFFF {
        return 0, str(m, " immediate must be 0..0xFFFF");
    }
    return base | (imm as u32) << 5, err_text("");
}

// The hints with names besides nop to sevl: their number, mnemonic and
// the one operand each takes, if any (psb csync, bti c, chkfeat x16). The
// first of a number is how it is written: bti r, also taken as bti.
struct NamedHint {
    num:  u32      = 0,
    name: u8[..12] = "",
    arg:  u8[..8]  = "",
}

let NAMED_HINTS: const NamedHint[26] = [
    NamedHint { num: 6, name: "dgh" },
    NamedHint { num: 7, name: "xpaclri" },
    NamedHint { num: 8, name: "pacia1716" },
    NamedHint { num: 10, name: "pacib1716" },
    NamedHint { num: 12, name: "autia1716" },
    NamedHint { num: 14, name: "autib1716" },
    NamedHint { num: 16, name: "esb" },
    NamedHint { num: 17, name: "psb", arg: "csync" },
    NamedHint { num: 18, name: "tsb", arg: "csync" },
    NamedHint { num: 19, name: "gcsb", arg: "dsync" },
    NamedHint { num: 20, name: "csdb" },
    NamedHint { num: 22, name: "clrbhb" },
    NamedHint { num: 24, name: "paciaz" },
    NamedHint { num: 25, name: "paciasp" },
    NamedHint { num: 26, name: "pacibz" },
    NamedHint { num: 27, name: "pacibsp" },
    NamedHint { num: 28, name: "autiaz" },
    NamedHint { num: 29, name: "autiasp" },
    NamedHint { num: 30, name: "autibz" },
    NamedHint { num: 31, name: "autibsp" },
    NamedHint { num: 32, name: "bti", arg: "r" },
    NamedHint { num: 32, name: "bti" },
    NamedHint { num: 34, name: "bti", arg: "c" },
    NamedHint { num: 36, name: "bti", arg: "j" },
    NamedHint { num: 38, name: "bti", arg: "jc" },
    NamedHint { num: 40, name: "chkfeat", arg: "x16" },
];

fn is_named_hint(m: const u8[:]) -> bool {
    for h in NAMED_HINTS {
        if h.name == m { return true; }
    }
    return false;
}

// encode_named_hint encodes a hint by its name and operand.
fn encode_named_hint(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len > 1 { return 0, str(m, " takes at most one operand"); }
    let arg = if ops.len == 1 { low(ops[0]) } else { low("") };
    for h in NAMED_HINTS {
        if h.name == m && h.arg == arg { return hint_word(h.num), err_text(""); }
    }
    if ops.len == 0 { return 0, str(m, " needs an operand"); }
    return 0, str("bad operand ", quoted(ops[0]), " for ", m);
}

// put_hint writes hint #n by its name, nop to sevl or a named hint, or as
// hint #n.
fn put_hint(out: u8[>..]&, n: u32) {
    if n < 6 { out.append(HINT_NAMES[n as i64]); return; }
    for h in NAMED_HINTS {
        if h.num == n {
            out.append(h.name);
            if h.arg.len > 0 { format(out, " ", h.arg); }
            return;
        }
    }
    format(out, "hint #", n);
}

// The cache, address-translation and instruction-cache maintenance
// operations: sys aliases with CRn 7, by name: dc and at take a register,
// ic ivau too, ic iallu and ialluis none.
struct SysOp {
    kind: u8      = 0, // 0 dc, 1 ic, 2 at
    name: u8[..8] = "",
    op1:  u32     = 0,
    crm:  u32     = 0,
    op2:  u32     = 0,
    reg:  bool    = true,
}

let SYS_KINDS: const u8[:][3] = ["dc", "ic", "at"];

let SYS_OPS: const SysOp[48] = [
    SysOp { kind: 0, name: "ivac", op1: 0, crm: 6, op2: 1 },
    SysOp { kind: 0, name: "isw", op1: 0, crm: 6, op2: 2 },
    SysOp { kind: 0, name: "igvac", op1: 0, crm: 6, op2: 3 },
    SysOp { kind: 0, name: "igsw", op1: 0, crm: 6, op2: 4 },
    SysOp { kind: 0, name: "igdvac", op1: 0, crm: 6, op2: 5 },
    SysOp { kind: 0, name: "igdsw", op1: 0, crm: 6, op2: 6 },
    SysOp { kind: 0, name: "csw", op1: 0, crm: 10, op2: 2 },
    SysOp { kind: 0, name: "cgsw", op1: 0, crm: 10, op2: 4 },
    SysOp { kind: 0, name: "cgdsw", op1: 0, crm: 10, op2: 6 },
    SysOp { kind: 0, name: "cisw", op1: 0, crm: 14, op2: 2 },
    SysOp { kind: 0, name: "cigsw", op1: 0, crm: 14, op2: 4 },
    SysOp { kind: 0, name: "cigdsw", op1: 0, crm: 14, op2: 6 },
    SysOp { kind: 0, name: "zva", op1: 3, crm: 4, op2: 1 },
    SysOp { kind: 0, name: "gva", op1: 3, crm: 4, op2: 3 },
    SysOp { kind: 0, name: "gzva", op1: 3, crm: 4, op2: 4 },
    SysOp { kind: 0, name: "cvac", op1: 3, crm: 10, op2: 1 },
    SysOp { kind: 0, name: "cgvac", op1: 3, crm: 10, op2: 3 },
    SysOp { kind: 0, name: "cgdvac", op1: 3, crm: 10, op2: 5 },
    SysOp { kind: 0, name: "cvau", op1: 3, crm: 11, op2: 1 },
    SysOp { kind: 0, name: "cvap", op1: 3, crm: 12, op2: 1 },
    SysOp { kind: 0, name: "cgvap", op1: 3, crm: 12, op2: 3 },
    SysOp { kind: 0, name: "cgdvap", op1: 3, crm: 12, op2: 5 },
    SysOp { kind: 0, name: "cvadp", op1: 3, crm: 13, op2: 1 },
    SysOp { kind: 0, name: "cgvadp", op1: 3, crm: 13, op2: 3 },
    SysOp { kind: 0, name: "cgdvadp", op1: 3, crm: 13, op2: 5 },
    SysOp { kind: 0, name: "civac", op1: 3, crm: 14, op2: 1 },
    SysOp { kind: 0, name: "cigvac", op1: 3, crm: 14, op2: 3 },
    SysOp { kind: 0, name: "cigdvac", op1: 3, crm: 14, op2: 5 },
    SysOp { kind: 1, name: "ialluis", op1: 0, crm: 1, op2: 0, reg: false },
    SysOp { kind: 1, name: "iallu", op1: 0, crm: 5, op2: 0, reg: false },
    SysOp { kind: 1, name: "ivau", op1: 3, crm: 5, op2: 1 },
    SysOp { kind: 2, name: "s1e1r", op1: 0, crm: 8, op2: 0 },
    SysOp { kind: 2, name: "s1e1w", op1: 0, crm: 8, op2: 1 },
    SysOp { kind: 2, name: "s1e0r", op1: 0, crm: 8, op2: 2 },
    SysOp { kind: 2, name: "s1e0w", op1: 0, crm: 8, op2: 3 },
    SysOp { kind: 2, name: "s1e1rp", op1: 0, crm: 9, op2: 0 },
    SysOp { kind: 2, name: "s1e1wp", op1: 0, crm: 9, op2: 1 },
    SysOp { kind: 2, name: "s1e1a", op1: 0, crm: 9, op2: 2 },
    SysOp { kind: 2, name: "s1e2r", op1: 4, crm: 8, op2: 0 },
    SysOp { kind: 2, name: "s1e2w", op1: 4, crm: 8, op2: 1 },
    SysOp { kind: 2, name: "s12e1r", op1: 4, crm: 8, op2: 4 },
    SysOp { kind: 2, name: "s12e1w", op1: 4, crm: 8, op2: 5 },
    SysOp { kind: 2, name: "s12e0r", op1: 4, crm: 8, op2: 6 },
    SysOp { kind: 2, name: "s12e0w", op1: 4, crm: 8, op2: 7 },
    SysOp { kind: 2, name: "s1e2a", op1: 4, crm: 9, op2: 2 },
    SysOp { kind: 2, name: "s1e3r", op1: 6, crm: 8, op2: 0 },
    SysOp { kind: 2, name: "s1e3w", op1: 6, crm: 8, op2: 1 },
    SysOp { kind: 2, name: "s1e3a", op1: 6, crm: 9, op2: 2 },
];

// encode_sys_op encodes dc, ic and at: an operation by name, and a
// register when the operation takes one.
fn encode_sys_op(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len < 1 || ops.len > 2 { return 0, str(m, " expects an operation{, Xt}"); }
    let name = low(ops[0]);
    for f in SYS_OPS {
        if SYS_KINDS[f.kind as i64] != m || f.name != name { continue; }
        var rt: u32 = 31;
        if f.reg {
            if ops.len != 2 { return 0, str(m, " ", name, " needs a register"); }
            let r, ok = gpr_nosp(ops[1]);
            if !ok || !r.is64 { return 0, str("bad register ", quoted(ops[1])); }
            rt = r.num;
        } else if ops.len != 1 {
            return 0, str(m, " ", name, " takes no register");
        }
        return 0xD5087000 | f.op1 << 16 | f.crm << 8 | f.op2 << 5 | rt, err_text("");
    }
    return 0, str("unknown ", m, " operation ", quoted(ops[0]));
}

// put_sys_op writes sys #op1, C7, Cm, #op2{, Xt} by its dc, ic or at name,
// and says whether it has one.
fn put_sys_op(out: u8[>..]&, op1: u32, crm: u32, op2: u32, rt: u32) -> bool {
    for f in SYS_OPS {
        if f.op1 != op1 || f.crm != crm || f.op2 != op2 { continue; }
        if !f.reg && rt != 31 { return false; }
        format(out, SYS_KINDS[f.kind as i64], " ", f.name);
        if f.reg {
            out.append(", ");
            put_reg(out, rt, true, false);
        }
        return true;
    }
    return false;
}

// encode_sysl encodes sysl Xt, #op1, Cn, Cm, #op2.
fn encode_sysl(ops: const u8[:][:]) -> u32, u8[>..] {
    if ops.len != 5 { return fail("sysl expects Xt, #op1, Cn, Cm, #op2"); }
    let rt, ok0 = gpr_nosp(ops[0]);
    let op1, ok1 = parse_imm(ops[1]);
    let crn, ok2 = c_num(ops[2]);
    let crm, ok3 = c_num(ops[3]);
    let op2, ok4 = parse_imm(ops[4]);
    if !ok0 || !rt.is64 { return fail("bad register operand"); }
    if !ok1 || !ok2 || !ok3 || !ok4 || op1 < 0 || op1 > 7 || op2 < 0 || op2 > 7 { return fail("bad sysl operands"); }
    return 0xD5280000 | (op1 as u32) << 16 | crn << 12 | crm << 8 | (op2 as u32) << 5 | rt.num, err_text("");
}

// encode_system_ext encodes the system instructions besides those of
// encode_system: clrex, the speculation barriers, dc, ic, at, sysl, wfet,
// wfit and the named hints.
fn encode_system_ext(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..] {
    if m == "clrex" {
        if ops.len > 1 { return fail("clrex takes at most #imm"); }
        var crm: i64 = 15;
        if ops.len == 1 {
            let v, ok = parse_imm(ops[0]);
            if !ok || v < 0 || v > 15 { return fail("clrex immediate must be 0..15"); }
            crm = v;
        }
        return 0xD503305F | (crm as u32) << 8, err_text("");
    }
    if m == "ssbb" || m == "pssbb" || m == "sb" {
        if ops.len != 0 { return 0, str(m, " takes no operands"); }
        return if m == "ssbb" { 0xD503309F } else if m == "pssbb" { 0xD503349F } else { 0xD50330FF }, err_text("");
    }
    if m == "dc" || m == "ic" || m == "at" { return encode_sys_op(m, ops); }
    if m == "sysl" { return encode_sysl(ops); }
    if m == "wfet" || m == "wfit" {
        if ops.len != 1 { return 0, str(m, " expects Xt"); }
        let rt, ok = gpr_nosp(ops[0]);
        if !ok || !rt.is64 { return fail("bad register operand"); }
        return (if m == "wfet" { 0xD5031000 } else { 0xD5031020 }) | rt.num, err_text("");
    }
    if is_named_hint(m) { return encode_named_hint(m, ops); }
    return 0, str("unknown system op ", quoted(m));
}

// The debug state instructions: dcps1, dcps2, dcps3 {#imm16}.
fn encode_dcps(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..] {
    let ll: u32 = if m == "dcps1" { 1 } else if m == "dcps2" { 2 } else { 3 };
    var imm: i64 = 0;
    if ops.len > 1 { return 0, str(m, " takes at most #imm16"); }
    if ops.len == 1 {
        let v, ok = parse_imm(ops[0]);
        if !ok || v < 0 || v > 0xFFFF { return 0, str(m, " immediate must be 0..0xFFFF"); }
        imm = v;
    }
    return 0xD4A00000 | (imm as u32) << 5 | ll, err_text("");
}
