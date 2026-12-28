// asm.matching: matching an instruction to a form as nasm's matches() and
// find_match() do (asm/assemble.c), with nasm's operand types
// (include/opflags.h).
//
// An operand type is a set of bits: what kind of operand (register,
// immediate, memory), the register class, a subclass (a particular
// register, a register number of 0, an immediate's range: 1, a signed byte,
// a signed or unsigned dword), the size, and modifiers (near, far, short,
// to, colon, strict). A form's operand types are read from the table as
// nasm's insns.pl reads them, and an instruction's from its operands as
// nasm's parser sets them; a form takes an operand when the form's type,
// sizes aside, is a subset of the operand's, and then the sizes are
// matched under the form's size flags (SB … SZ, OSIZE, ASIZE, SX, ANYSIZE,
// the ARn and SMn operand sets).
//
// The SIMD forms are matched by match_simd (vector.goose), which follows
// the same function; the forms here are the rest: the integer
// instructions, x87, and the segment, control and debug registers.

namespace asm;

import std;
import text;
import operands;

// ---------------------------------------------------------------------------
// Operand types (nasm's opflags_t, bit for bit)
// ---------------------------------------------------------------------------

let T_REGISTER: u64 = 1;
let T_IMMEDIATE: u64 = 2;
let T_REGMEM: u64 = 4;
let T_MEMORY: u64 = 8 | 4;

let T_TO: u64 = 1 << 4;
let T_COLON: u64 = 1 << 5;
let T_STRICT: u64 = 1 << 6;

let C_CDT: u64 = 1 << 7;
let C_GPR: u64 = 1 << 8;
let C_SREG: u64 = 1 << 9;
let C_FPUREG: u64 = 1 << 10;
let C_MMX: u64 = 1 << 11;
let C_XMM: u64 = 1 << 12;
let C_YMM: u64 = 1 << 13;
let C_ZMM: u64 = 1 << 14;
let C_OPMASK: u64 = 1 << 15;
let C_BND: u64 = 1 << 16;
let C_TMM: u64 = 1 << 17;

fn sub(n: i64) -> u64 { 1 as u64 << (18 + n) }

let T_BITS8: u64 = 1 << 32;
let T_BITS16: u64 = 1 << 33;
let T_BITS32: u64 = 1 << 34;
let T_BITS64: u64 = 1 << 35;
let T_BITS80: u64 = 1 << 36;
let T_BITS128: u64 = 1 << 37;
let T_BITS256: u64 = 1 << 38;
let T_BITS512: u64 = 1 << 39;
let T_FAR: u64 = 1 << 40;
let T_NEAR: u64 = 1 << 41;
let T_SHORT: u64 = 1 << 42;
let T_ABS: u64 = 1 << 43;
let T_SIZE_MASK: u64 = 0xFFFF << 32;
let T_JSIZE_MASK: u64 = 0xF << 40;
let T_MSIZE_MASK: u64 = (0xFFFF << 32) & ~(0xF << 40);
let T_REGSET_MASK: u64 = 0x1F << 48;

let T_RN_L16: u64 = 1 << 28;              // sub(10)
let T_RN_ZERO: u64 = (1 << 29) | (1 << 28); // sub(11) | RN_L16
let T_RN_NZERO: u64 = 1 << 30;            // sub(12)
let T_RM_SEL: u64 = (1 << 31) | 4;        // sub(13) | REGMEM

let T_REG_EA: u64 = 4 | 1;
let T_RM_GPR: u64 = (1 << 8) | 4;
let T_REG_GPR: u64 = (1 << 8) | 5;
let T_REG_ZERO: u64 = (1 << 29) | (1 << 28) | 1;
let T_REG_NZERO: u64 = (1 << 30) | 1;
let T_REG_1_15: u64 = (1 << 30) | (1 << 28) | 1;

let T_MEM_OFFS: u64 = (1 << 18) | 12;
let T_IP_REL: u64 = (1 << 19) | 12;
let T_XMEM: u64 = (1 << 20) | 12;
let T_YMEM: u64 = (1 << 21) | 12;
let T_ZMEM: u64 = (1 << 22) | 12;

let T_IMM_NORMAL: u64 = (1 << 18) | 2;
let T_UNITY: u64 = (1 << 19) | 2;
let T_SBYTEWORD: u64 = (1 << 20) | 2;
let T_SBYTEDWORD: u64 = (1 << 21) | 2;
let T_SDWORD: u64 = (1 << 22) | 2;
let T_UDWORD: u64 = (1 << 23) | 2;
let T_FOURBITS: u64 = (1 << 24) | 2;
let T_IMM_KNOWN: u64 = (1 << 25) | 2;
let T_BYTEEXTMASK: u64 = (1 << 20) | (1 << 21);
let T_DWORDEXTMASK: u64 = (1 << 22) | (1 << 23);

let T_MEMORY_ANY: u64 = 12 | (1 << 8) | (1 << 11) | (1 << 12) | (1 << 13) | (1 << 14) | (1 << 28) | (1 << 29) |
                        (1 << 30) | (1 << 15) | (1 << 16);

// bits_flag is the size bit of a size in bits (8 … 512), 0 for another.
fn bits_flag(bits: i64) -> u64 {
    if bits == 8 { return T_BITS8; }
    if bits == 16 { return T_BITS16; }
    if bits == 32 { return T_BITS32; }
    if bits == 64 { return T_BITS64; }
    if bits == 80 { return T_BITS80; }
    if bits == 128 { return T_BITS128; }
    if bits == 256 { return T_BITS256; }
    if bits == 512 { return T_BITS512; }
    return 0;
}

// type_name is the operand type insns.pl's names stand for (the macros of
// opflags.h, in lower case), 0 for a name it does not know.
fn type_name(n: const u8[:]) -> u64 {
    let gpr = T_REG_GPR;
    let reg8 = gpr | T_BITS8;
    let reg16 = gpr | T_BITS16 | T_RM_SEL;
    let reg32 = gpr | T_BITS32 | T_RM_SEL;
    let reg64 = gpr | T_BITS64 | T_RM_SEL;
    let accum = gpr | T_REG_ZERO;
    let count = gpr | T_REG_1_15 | sub(0);
    let data = gpr | T_REG_1_15 | sub(1);
    let base = gpr | T_REG_1_15 | sub(2);
    let sreg = C_SREG | T_RN_L16 | 1 | T_BITS16;
    let cdt = C_CDT | 1;
    if n == "rm_gpr" { return T_RM_GPR; }
    if n == "reg_gpr" { return gpr; }
    if n == "reg_na" { return gpr | T_REG_NZERO; }
    if n == "reg_al" { return accum | reg8; }
    if n == "reg_ax" { return accum | reg16; }
    if n == "reg_eax" { return accum | reg32; }
    if n == "reg_rax" { return accum | reg64; }
    if n == "reg_cl" { return count | reg8; }
    if n == "reg_cx" { return count | reg16; }
    if n == "reg_ecx" { return count | reg32; }
    if n == "reg_rcx" { return count | reg64; }
    if n == "reg_dl" { return data | reg8; }
    if n == "reg_dx" { return data | reg16; }
    if n == "reg_edx" { return data | reg32; }
    if n == "reg_rdx" { return data | reg64; }
    if n == "reg_bl" { return base | reg8; }
    if n == "reg_bx" { return base | reg16; }
    if n == "reg_ebx" { return base | reg32; }
    if n == "reg_rbx" { return base | reg64; }
    if n == "reg_sreg" { return sreg; }
    if n == "reg_es" { return sub(0) | sub(2) | sreg; }
    if n == "reg_cs" { return sub(1) | sub(2) | sreg; }
    if n == "reg_ss" { return sub(0) | sub(3) | sreg; }
    if n == "reg_ds" { return sub(1) | sub(3) | sreg; }
    if n == "reg_fs" { return sub(0) | sub(4) | sreg; }
    if n == "reg_gs" { return sub(1) | sub(4) | sreg; }
    if n == "reg_fsgs" { return sub(4) | sreg; }
    if n == "reg_seg67" { return sub(5) | sreg; }
    if n == "reg_creg" { return sub(0) | cdt; }
    if n == "reg_dreg" { return sub(1) | cdt; }
    if n == "reg_treg" { return sub(2) | cdt; }
    if n == "fpureg" { return C_FPUREG | 1; }
    if n == "mmxreg" { return C_MMX | T_REG_EA; }
    if n == "rm_mmx" { return C_MMX | 4; }
    if n == "xmmreg" { return C_XMM | T_REG_EA; }
    if n == "rm_xmm" { return C_XMM | 4; }
    if n == "ymmreg" { return C_YMM | T_REG_EA; }
    if n == "rm_ymm" { return C_YMM | 4; }
    if n == "zmmreg" { return C_ZMM | T_REG_EA; }
    if n == "rm_zmm" { return C_ZMM | 4; }
    if n == "tmmreg" { return C_TMM | T_REG_EA; }
    if n == "opmaskreg" { return C_OPMASK | T_REG_EA; }
    if n == "rm_opmask" { return C_OPMASK | 4; }
    if n == "bndreg" { return C_BND | T_REG_EA; }
    if n == "memory" { return T_MEMORY; }
    if n == "mem_offs" { return T_MEM_OFFS; }
    if n == "xmem" { return T_XMEM; }
    if n == "ymem" { return T_YMEM; }
    if n == "zmem" { return T_ZMEM; }
    if n == "rm_sel" { return T_RM_SEL; }
    if n == "imm_normal" { return T_IMM_NORMAL; }
    if n == "immediate" { return T_IMMEDIATE; }
    if n == "unity" { return T_UNITY; }
    if n == "sbyteword" { return T_SBYTEWORD; }
    if n == "sbytedword" { return T_SBYTEDWORD; }
    if n == "sdword" { return T_SDWORD; }
    if n == "udword" { return T_UDWORD; }
    if n == "fourbits" { return T_FOURBITS; }
    if n == "imm_known" { return T_IMM_KNOWN; }
    if n == "near" { return T_NEAR; }
    if n == "far" { return T_FAR; }
    if n == "short" { return T_SHORT; }
    if n == "abs" { return T_ABS; }
    if n == "to" { return T_TO; }
    if n == "colon" { return T_COLON; }
    if n == "rn_zero" { return T_RN_ZERO; }
    if n == "rs2" { return 1 << 48; }
    if n == "rs4" { return 1 << 49; }
    return 0;
}

// The decorations a form's operand takes (FormInfo.deco).
let D_MASK = 1;
let D_Z = 2;
let D_ER = 4;
let D_SAE = 8;
let D_B16 = 16;
let D_B32 = 32;
let D_B64 = 64;

// tmpl_type reads one operand of a form as insns.pl does ("rm64|near",
// "reg32na", "sbytedword64", "xmm0", "fpu0", "imm16" and the first half of
// "imm16:imm16" given colon): its type and decorations, and false for a
// name it does not know.
fn tmpl_type(tok: const u8[:], colon: bool) -> u64, i64, bool {
    var t: u64 = if colon { T_COLON } else { 0 };
    var deco = 0;
    var start = 0;
    for j in tok.len + 1 {
        if j < tok.len && tok[j] != '|' { continue; }
        var p = tok[start..j];
        start = j + 1;
        p = trim_right_set(p, "*?");
        if p.len == 0 { continue; }
        if p == "b16" { deco |= D_B16; continue; }
        if p == "b32" { deco |= D_B32; continue; }
        if p == "b64" { deco |= D_B64; continue; }
        if p == "mask" { deco |= D_MASK; continue; }
        if p == "z" { deco |= D_Z; continue; }
        if p == "er" { deco |= D_ER; continue; }
        if p == "sae" { deco |= D_SAE; continue; }
        var name: u8[..24] = [];
        // reg32na is reg_na32.
        if p.len >= 5 && has_prefix(p, "reg") && has_suffix(p, "na") {
            name.append("reg_na");
            name.append(p[3..p.len - 2]);
        } else {
            name.append(p);
        }
        // A size at the end: ([^0-9]0?)(8|16|32|64|80|128|256|512)$.
        let sizes: const i64[8] = [512, 256, 128, 80, 64, 32, 16, 8];
        for sz in sizes {
            var digits: u8[..4] = [];
            format(digits, sz);
            if name.len > digits.len && has_suffix(name, digits) {
                let before = name.len - digits.len;
                let c = name[before - 1];
                let c2 = if before >= 2 { name[before - 2] } else { '0' };
                if (c < '0' || c > '9') || (c == '0' && (c2 < '0' || c2 > '9')) {
                    t |= bits_flag(sz);
                    name.resize(before);
                    break;
                }
            }
        }
        if name.len > 0 && name[name.len - 1] == '0' {
            name.pop();
            t |= T_RN_ZERO;
            if index_of(name, "reg") < 0 { name.append("reg"); }
        }
        if name == "memory_offs" { name.clear(); name.append("mem_offs"); }
        if name == "mem" { name.clear(); name.append("memory"); }
        if name == "spec4" || name == "imm4" {
            name.resize(name.len - 1);
            t |= T_FOURBITS;
        }
        if name == "spec" { name.clear(); name.append("immediate"); }
        if name == "imm" { name.clear(); name.append("imm_normal"); }
        if name == "unity" || name == "sbyteword" || name == "sbytedword" || name == "sdword" || name == "udword" {
            t |= T_IMM_NORMAL;
        }
        // xmmrm is rm_xmm, rm and reg are rm_gpr and reg_gpr, krm is
        // rm_opmask, kreg opmaskreg.
        if name.len > 2 && has_suffix(name, "rm") {
            var all_letters = true;
            for c in name[..name.len - 2] { if c < 'a' || c > 'z' { all_letters = false; } }
            if all_letters {
                var r: u8[..24] = [];
                r.append("rm_");
                r.append(name[..name.len - 2]);
                name.clear();
                name.append(r);
            }
        }
        if name == "rm" || name == "reg" { name.append("_gpr"); }
        if name == "rm_k" { name.clear(); name.append("rm_opmask"); }
        if name == "kreg" { name.clear(); name.append("opmaskreg"); }
        let v = type_name(name);
        if v == 0 { return t, deco, false; }
        t |= v;
    }
    return t, deco, true;
}

// ---------------------------------------------------------------------------
// The forms' types and flags, read when a mnemonic is first looked up
// ---------------------------------------------------------------------------

// A FormInfo is what matching needs of a form: its operands' types and
// decorations, the operands its ARn and SMn flags cover (all of them for a
// size flag or SM without numbers), the size an SB … SZ flag gives, and
// the FI_ flags.
struct FormInfo {
    nops:   i64    = 0,
    opd:    u64[5] = [0; 5],
    deco:   i64[5] = [0; 5],
    armask: i64    = 0,
    smmask: i64    = 0,
    arsize: u64    = 0,
    fl:     i64    = 0,
}

let FI_OSIZE = 1;
let FI_ASIZE = 2;
let FI_ANYSIZE = 4;
let FI_SX = 8;
let FI_SDWORD = 16;
let FI_NWSIZE = 32;
let FI_JMP_RELAX = 64;
let FI_JCC8 = 128;      // the relaxable form is a Jcc's (jcc8), else a JMP's (jmp8)
let FI_BND = 256;
let FI_NOHLE = 512;
let FI_NF_R = 1024;
let FI_BADTYPE = 2048;  // an operand type this matcher does not know: never taken
let FI_LONG = 4096;
let FI_NOLONG = 8192;

// form_info holds the FormInfo of each form whose mnemonic has been looked
// up, form_info_at the index of a form's (-1 before), both filled by
// fill_form_bits.
var form_info: FormInfo[>..];
var form_info_at: i32[>..];

// fill_form_info reads form k's types and flags.
fn fill_form_info(k: i64) {
    let f = &table[k];
    var fi = FormInfo { .. };
    let n = f.operands.len;
    // An operand written "imm16:imm16" is two, the first with a colon; the
    // table keeps it as one token, so the colon is found here.
    var oi = 0;
    for tok in f.operands {
        let c = index_byte(tok, ':');
        if c >= 0 {
            let t1, d1, ok1 = tmpl_type(tok[..c], true);
            let t2, d2, ok2 = tmpl_type(tok[c + 1..], false);
            if !ok1 || !ok2 { fi.fl |= FI_BADTYPE; }
            if oi < 5 { fi.opd[oi] = t1; fi.deco[oi] = d1; }
            if oi + 1 < 5 { fi.opd[oi + 1] = t2; fi.deco[oi + 1] = d2; }
            oi += 2;
            continue;
        }
        let t, d, ok = tmpl_type(tok, false);
        if !ok { fi.fl |= FI_BADTYPE; }
        if oi < 5 { fi.opd[oi] = t; fi.deco[oi] = d; }
        oi++;
    }
    let nops = oi;
    let sflags: const u8[:][8] = ["SB", "SW", "SD", "SQ", "ST", "SO", "SY", "SZ"];
    let sbits: const u64[8] = [T_BITS8, T_BITS16, T_BITS32, T_BITS64, T_BITS80, T_BITS128, T_BITS256, T_BITS512];
    var sized = false;
    for sf, j in sflags {
        if has_flag(f, sf) { fi.arsize = sbits[j]; sized = true; }
    }
    if has_flag(f, "OSIZE") { fi.fl |= FI_OSIZE; sized = true; }
    if has_flag(f, "ASIZE") { fi.fl |= FI_ASIZE; sized = true; }
    if has_flag(f, "ANYSIZE") { fi.fl |= FI_ANYSIZE; sized = true; }
    if has_flag(f, "SX") { fi.fl |= FI_SX; sized = true; }
    if has_flag(f, "SDWORD") { fi.fl |= FI_SDWORD; }
    if has_flag(f, "JMP_RELAX") { fi.fl |= FI_JMP_RELAX; }
    if has_flag(f, "BND") { fi.fl |= FI_BND; }
    if has_flag(f, "NOHLE") { fi.fl |= FI_NOHLE; }
    if has_flag(f, "NF!") || has_flag(f, "NF_R") { fi.fl |= FI_NF_R; }
    fi.armask = operand_flags(f.flags, "AR");
    if fi.armask == 0 && sized { fi.armask = (1 << nops) - 1; }
    fi.smmask = operand_flags(f.flags, "SM");
    if has_flag(f, "SM") { fi.smmask = (1 << nops) - 1; }
    fi.armask &= (1 << nops) - 1;
    fi.smmask &= (1 << nops) - 1;
    // NWSIZE from the code's nw or o64nw; NOLONG and LONG as nasm implies
    // them (a16 or rex.l for NOLONG, o64, o64nw, a64, rex or rex2 for LONG;
    // an APX form is LONG).
    let c: const u8[:] = f.code;
    for t in fields(c) {
        if t == "nw" || t == "o64nw" { fi.fl |= FI_NWSIZE; }
        if t == "jcc8" { fi.fl |= FI_JCC8; }
    }
    if has_flag(f, "NOLONG") || has_word(c, "a16") || has_word(c, "rex.l") { fi.fl |= FI_NOLONG; }
    if has_flag(f, "LONG") || has_flag(f, "APX") { fi.fl |= FI_LONG; }
    if fi.fl & FI_NOLONG == 0 {
        var i = 0;
        while i < c.len {
            if at_boundary(c, i) &&
               ((has_at(c, i, "o64") && (at_boundary(c, i + 3) || (has_at(c, i + 3, "nw") && at_boundary(c, i + 5)))) ||
                has_at(c, i, "rex") || (has_at(c, i, "a64") && at_boundary(c, i + 3))) {
                fi.fl |= FI_LONG;
                break;
            }
            i++;
        }
    }
    if nops > 5 { fi.fl |= FI_BADTYPE; }
    fi.nops = nops;
    form_info_at[k] = form_info.len as! i32;
    form_info.push(fi);
}

// ---------------------------------------------------------------------------
// An instruction's operand types
// ---------------------------------------------------------------------------

// A MatchCtx is what matching an instruction needs besides its operands:
// the mode, the operand and address sizes its prefixes and memory operands
// give it, its location and its rep-family prefix, whether jumps may be
// relaxed, the default for memory operands (default rel), and the first
// pass (when an unknown value is taken optimistically).
struct MatchCtx {
    bits:      i64  = 64,
    op_size:   i64  = 32,
    addr_size: i64  = 64,
    loc_seg:   i64  = 0,
    loc_off:   i64  = 0,
    rep:       i64  = 0,
    no_relax:  bool = false,
    rel_mask:  i64  = 0,    // default rel: the eaflags it applies to (EAF_NOTFSGS, EAF_FS, EAF_GS)
    force:     i64  = 0,
}

let EAF_NOTFSGS = 256;

// reg_type is the type of a register operand (nasm's nasm_reg_flags).
fn reg_type(o: const operand&) -> u64 {
    let n = o.reg;
    let rn: u64 = (if n == 0 { T_RN_ZERO } else { T_RN_NZERO }) | (if n < 16 { T_RN_L16 } else { 0 });
    let gpr = T_REG_GPR;
    if o.cls == RC_GPR {
        var t: u64 = 0;
        if o.size == 8 {
            if o.high_byte { t = gpr | T_BITS8 | T_REG_1_15 | sub(3); }
            else if n == 0 { t = gpr | T_REG_ZERO | T_BITS8; }
            else if n == 1 && !o.need_rex { t = gpr | T_REG_1_15 | sub(0) | T_BITS8; }
            else if n == 2 && !o.need_rex { t = gpr | T_REG_1_15 | sub(1) | T_BITS8; }
            else if n == 3 && !o.need_rex { t = gpr | T_REG_1_15 | sub(2) | T_BITS8; }
            else { t = gpr | T_BITS8; }
        } else {
            let sz = bits_flag(o.size) | T_RM_SEL;
            if n == 0 { t = gpr | T_REG_ZERO | sz; }
            else if n == 1 { t = gpr | T_REG_1_15 | sub(0) | sz; }
            else if n == 2 { t = gpr | T_REG_1_15 | sub(1) | sz; }
            else if n == 3 { t = gpr | T_REG_1_15 | sub(2) | sz; }
            else { t = gpr | sz; }
        }
        return t | rn;
    }
    let sreg = C_SREG | T_RN_L16 | 1 | T_BITS16;
    if o.cls == RC_SREG {
        let subs: const u64[8] = [sub(0) | sub(2), sub(1) | sub(2), sub(0) | sub(3), sub(1) | sub(3), sub(0) | sub(4),
                                  sub(1) | sub(4), sub(0) | sub(5), sub(1) | sub(5)];
        return sreg | subs[n & 7] | rn;
    }
    if o.cls == RC_CREG { return sub(0) | C_CDT | 1 | rn; }
    if o.cls == RC_DREG { return sub(1) | C_CDT | 1 | rn; }
    if o.cls == RC_TREG { return sub(2) | C_CDT | 1 | rn; }
    if o.cls == RC_FPU { return C_FPUREG | 1 | rn; }
    if o.cls == RC_MMX { return C_MMX | T_REG_EA | rn; }
    if o.cls == RC_XMM { return C_XMM | T_REG_EA | rn; }
    if o.cls == RC_YMM { return C_YMM | T_REG_EA | rn; }
    if o.cls == RC_ZMM { return C_ZMM | T_REG_EA | rn; }
    if o.cls == RC_TMM { return C_TMM | T_REG_EA | rn; }
    if o.cls == RC_KREG { return C_OPMASK | T_REG_EA | rn; }
    return 0;
}

// imm_flags is the range subclasses of an immediate (nasm's
// set_imm_flags): an unknown value is taken optimistically (every range),
// a relocatable one has none, and a number those it is in; strict keeps a
// sized one to its size.
fn imm_flags(o: const operand&, t: u64) -> u64 {
    let strict = o.mods & MOD_STRICT != 0;
    var r = t;
    if o.unknown {
        if !strict || t & T_SIZE_MASK == 0 { r |= T_UNITY | T_FOURBITS; }
        if !strict { r |= T_SBYTEDWORD | T_SBYTEWORD | T_UDWORD | T_SDWORD; }
        return r | T_IMM_KNOWN;
    }
    if !o.simple { return r; }
    r |= T_IMM_KNOWN;
    let n = o.imm;
    if !strict || t & T_SIZE_MASK == 0 {
        if n == 1 { r |= T_UNITY; }
        if n >= -16 && n <= 15 { r |= T_FOURBITS; }
    }
    if strict { return r; }
    let n32 = ((n as! u64) & 0xFFFFFFFF) as! i64;
    let s32 = if n32 >= 0x80000000 { n32 - 0x100000000 } else { n32 };
    let n16 = n & 0xFFFF;
    let s16 = if n16 >= 0x8000 { n16 - 0x10000 } else { n16 };
    let n8 = n & 0xFF;
    let s8 = if n8 >= 0x80 { n8 - 0x100 } else { n8 };
    if s32 == s8 { r |= T_SBYTEDWORD; }
    if s16 == s8 { r |= T_SBYTEWORD; }
    if n >= 0 && n <= 0xFFFFFFFF { r |= T_UDWORD; }
    if n >= -0x80000000 && n <= 0x7FFFFFFF { r |= T_SDWORD; }
    return r;
}

// op_type is an instruction operand's type, as nasm's parser and add_asp
// leave it.
fn op_type(o: const operand&, ctx: const MatchCtx&) -> u64 {
    if o.kind == OP_REG {
        var t = reg_type(o) | (o.mods & (T_TO | T_COLON));
        if o.regset > 0 {
            var rs = 0;
            while (2 << rs) < o.regset { rs++; }
            t |= 1 as u64 << (48 + rs);
        }
        if o.xsize != 0 && t & T_MSIZE_MASK == 0 { t |= bits_flag(o.xsize); }
        return t;
    }
    if o.kind == OP_IMM {
        let t = T_IMM_NORMAL | bits_flag(o.xsize) | o.mods;
        return imm_flags(o, t);
    }
    if o.kind == OP_MEM {
        var t = T_MEMORY_ANY | bits_flag(o.xsize) | o.mods;
        if o.base_id == 0 && o.index_id == 0 {
            var flag = T_MEM_OFFS;
            if ctx.bits == 64 {
                let ea = o.eaflags | (if o.eaflags & (EAF_FS | EAF_GS) == 0 { EAF_NOTFSGS } else { 0 });
                if o.eaflags & EAF_ABS != 0 {
                } else if o.eaflags & EAF_REL != 0 {
                    flag = T_IP_REL;
                } else if ctx.rel_mask & ea != 0 {
                    flag = T_IP_REL;
                }
            }
            // A mem_offs's displacement must have the address size (add_asp).
            let defdisp = if ctx.addr_size == 16 { 16 } else { 32 };
            let ds = if o.disp_size != 0 { o.disp_size } else { defdisp };
            if flag == T_MEM_OFFS && ds != ctx.addr_size { flag = T_MEMORY; }
            t |= flag;
        }
        if o.index_id != 0 {
            let ic = reg_cls(o.index_id);
            if ic == RC_XMM { t |= T_XMEM; } else if ic == RC_YMM { t |= T_YMEM; } else if ic == RC_ZMM { t |= T_ZMEM; }
        }
        let size = t & T_SIZE_MASK;
        if size == 0 || size == T_BITS16 { t |= T_RM_SEL; }
        return t;
    }
    return 0;
}

// ---------------------------------------------------------------------------
// matches()
// ---------------------------------------------------------------------------

// The match results, in nasm's order: the errors from least to most
// specific, then success.
let MERR_INVALOP = 0;
let MERR_OPSIZEINVAL = 1;
let MERR_OPSIZEMISSING = 2;
let MERR_OPSIZEMISMATCH = 3;
let MERR_MASKNOTHERE = 4;
let MERR_BRNOTHERE = 5;
let MERR_BRNUMMISMATCH = 6;
let MERR_DECONOTHERE = 7;
let MERR_BADZU = 8;
let MERR_MEMZU = 9;
let MERR_BADNF = 10;
let MERR_REQNF = 11;
let MERR_BADCPU = 12;
let MERR_BADMODE = 13;
let MERR_BADHLE = 14;
let MERR_ENCMISMATCH = 15;
let MERR_BADBND = 16;
let MERR_BADREPNE = 17;
let MERR_REGSETSIZE = 18;
let MERR_REGSET = 19;
let MERR_WRONGIMM = 20;
let MOK_GOOD = 30;

// match_int is nasm's matches() for form k of the forms match_simd does not
// take: the instruction's operands, their types, and the context.
fn match_int(k: i64, ops: const operand[:], types: const u64[:], ctx: const MatchCtx&) -> i64 {
    let fi = &form_info[form_info_at[k]];
    let n = ops.len;
    if fi.fl & FI_BADTYPE != 0 { return MERR_INVALOP; }
    var isize: u64[5] = [0; 5];
    var itype: u64[5] = [0; 5];
    var tsize: u64[5] = [0; 5];
    for i in n {
        isize[i] = types[i] & T_MSIZE_MASK;
        itype[i] = types[i] & ~isize[i];
        if types[i] & ~fi.opd[i] & (T_COLON | T_TO) != 0 { return MERR_INVALOP; }
    }
    var op_size = ctx.op_size;
    if ctx.bits == 64 && fi.fl & FI_NWSIZE != 0 && op_size == 32 { op_size = 64; }
    let opsize = bits_flag(op_size);
    let anysize = fi.fl & FI_ANYSIZE != 0;
    let sx = fi.fl & FI_SX != 0;
    for i in n {
        let ttype = fi.opd[i];
        let o = &ops[i];
        if o.bcst != 0 {
            // Broadcasts are SIMD; no form here takes one.
            return MERR_BRNOTHERE;
        }
        tsize[i] = ttype & T_MSIZE_MASK;
        if ttype & (T_NEAR | T_SHORT) != 0 {
            if isize[i] == T_BITS8 {
                itype[i] |= T_SHORT;
                isize[i] = 0;
            }
            if itype[i] & T_SHORT != 0 { itype[i] &= ~T_NEAR; }
            if itype[i] & (T_FAR | T_SHORT) == 0 { itype[i] |= ttype & T_NEAR; }
            if ttype & (T_NEAR | T_SHORT) == T_NEAR | T_SHORT {
                if itype[i] & (T_FAR | T_ABS) == 0 { itype[i] |= T_NEAR | T_SHORT; }
            }
        }
        if itype[i] & ttype & T_IMMEDIATE != 0 {
            // An explicitly sized immediate may match an extending pattern.
            if isize[i] == T_BITS8 {
                if ttype & T_BYTEEXTMASK != 0 {
                    isize[i] = tsize[i];
                    itype[i] |= T_BYTEEXTMASK;
                }
            } else if isize[i] == T_BITS32 {
                if ttype & T_DWORDEXTMASK != 0 { isize[i] = tsize[i]; }
            }
            if fi.fl & FI_SDWORD == 0 { itype[i] |= T_SDWORD; }
        }
        if ttype & ~itype[i] & ~(T_MSIZE_MASK | T_REGSET_MASK) != 0 { return MERR_INVALOP; }
        if o.mask != 0 && fi.deco[i] & D_MASK == 0 { return MERR_MASKNOTHERE; }
        if (o.zero && fi.deco[i] & D_Z == 0) || (o.rc_er && fi.deco[i] & D_ER == 0) || (o.rc_sae && fi.deco[i] & D_SAE == 0) {
            return MERR_DECONOTHERE;
        }
        if ~ttype & itype[i] & T_REGSET_MASK != 0 {
            return if ttype & T_REGSET_MASK != 0 { MERR_REGSETSIZE } else { MERR_REGSET };
        }
    }
    var arsize = fi.arsize;
    if fi.fl & FI_OSIZE != 0 { arsize = opsize; }
    else if fi.fl & FI_ASIZE != 0 { arsize = bits_flag(ctx.addr_size); }
    let armask = fi.armask;
    let smmask = fi.smmask;
    if !sx {
        for i in n {
            if isize[i] != 0 { continue; }
            let is_reg = itype[i] & T_REGISTER != 0;
            if is_reg && tsize[i] != 0 { isize[i] = tsize[i]; }
            else if armask & (1 << i) != 0 { isize[i] = arsize; }
        }
    }
    var smsize = T_MSIZE_MASK;
    var sm_missing = false;
    if smmask != 0 {
        var nosize = 0;
        for i in n {
            let is_reg = itype[i] & T_REGISTER != 0;
            if isize[i] != 0 {
                if smmask & (1 << i) != 0 { smsize &= isize[i]; }
            } else if tsize[i] != 0 && !is_reg {
                nosize |= 1 << i;
            }
        }
        sm_missing = smmask & ~nosize == 0;
    }
    for i in n {
        let is_reg = itype[i] & T_REGISTER != 0;
        let has_ar = armask & (1 << i) != 0;
        let has_sm = smmask & (1 << i) != 0;
        if tsize[i] != 0 {
            if isize[i] != tsize[i] {
                var ok = false;
                if has_ar {
                    if anysize { ok = true; }
                    else if sx && !is_reg { return MERR_OPSIZEINVAL; }
                }
                if !ok && isize[i] != 0 { return if is_reg { MERR_INVALOP } else { MERR_OPSIZEINVAL }; }
            }
            if has_sm { smsize &= tsize[i]; }
        } else if sx && has_ar && isize[i] != 0 {
            return MERR_OPSIZEINVAL;
        }
    }
    if smmask != 0 {
        if smsize == 0 { return MERR_OPSIZEMISMATCH; }
        if smsize & (smsize - 1) != 0 || (sx && sm_missing) { return MERR_OPSIZEMISSING; }
    }
    if ctx.bits == 64 && fi.fl & FI_NOLONG != 0 { return MERR_BADMODE; }
    if ctx.bits != 64 && fi.fl & FI_LONG != 0 { return MERR_BADMODE; }
    if fi.fl & FI_NOHLE != 0 && (ctx.rep == PX_XACQUIRE || ctx.rep == PX_XRELEASE) { return MERR_BADHLE; }
    if fi.fl & FI_NF_R != 0 { return MERR_REQNF; }
    if fi.fl & FI_BND == 0 && (ctx.rep == PX_BND || ctx.rep == PX_NOBND) { return MERR_BADBND; }
    if fi.fl & FI_BND != 0 && (ctx.rep == PX_REPNE || ctx.rep == PX_REPNZ) { return MERR_BADREPNE; }
    if fi.fl & FI_JMP_RELAX != 0 { return jmp_match(k, ops, ctx); }
    return MOK_GOOD;
}

// jmp_match decides a relaxable jump (nasm's jmp_match): the short form is
// taken for a target not yet known (on a first pass), and for one in the
// same section that a byte can reach from the end of the short form.
fn jmp_match(k: i64, ops: const operand[:], ctx: const MatchCtx&) -> i64 {
    let o = &ops[0];
    if o.mods & MOD_STRICT != 0 { return MERR_INVALOP; }
    if ctx.no_relax { return MERR_INVALOP; }
    if o.unknown { return MOK_GOOD; }
    if o.seg != ctx.loc_seg || o.selfrel { return MERR_INVALOP; }
    let delta = wrap_sub(o.imm, ctx.loc_off);
    if delta < -128 + 2 || delta > 127 + 15 { return MERR_INVALOP; }
    if delta >= -128 + 15 && delta <= 127 + 2 { return MOK_GOOD; }
    // Borderline: the short form's length decides.
    let isize = short_jump_size(k, ctx);
    if isize < 0 { return MERR_INVALOP; }
    let d = wrap_sub(delta, isize);
    if d < -128 || d > 127 { return MERR_INVALOP; }
    return MOK_GOOD;
}

// short_jump_size is the length of form k (a short jump) with ctx's
// prefixes: its opcode and rel8, an operand-size prefix in 16 bits where
// the form's code asks one, a rep-family prefix.
fn short_jump_size(k: i64, ctx: const MatchCtx&) -> i64 {
    var n = 2;
    for t in fields(table[k].code) {
        if t == "0f" { n++; }
        if t == "o16" && ctx.bits != 16 { n++; }
        if t == "a16" || t == "a32" {
            if (t == "a16" && ctx.bits != 16) || (t == "a32" && ctx.bits != 32) { n++; }
        }
    }
    if ctx.rep != 0 { n++; }
    return n;
}

// match_error is the message for the best failure of an instruction.
fn match_error(m: i64) -> const u8[:] {
    if m == MERR_OPSIZEMISSING { return "operation size not specified"; }
    if m == MERR_OPSIZEMISMATCH { return "mismatch in operand sizes"; }
    if m == MERR_BRNOTHERE { return "broadcast not permitted on this operand"; }
    if m == MERR_BRNUMMISMATCH { return "mismatch in the number of broadcasting elements"; }
    if m == MERR_MASKNOTHERE { return "mask not permitted on this operand"; }
    if m == MERR_DECONOTHERE { return "unsupported mode decorator for instruction"; }
    if m == MERR_BADCPU { return "no instruction for this cpu level"; }
    if m == MERR_BADMODE { return "instruction not supported in this mode"; }
    if m == MERR_ENCMISMATCH { return "specific encoding scheme not available"; }
    if m == MERR_BADBND { return "bnd prefix is not allowed"; }
    if m == MERR_BADREPNE { return "repne prefix is not allowed with this instruction"; }
    if m == MERR_REGSETSIZE { return "invalid register set size"; }
    if m == MERR_REGSET { return "register set not valid for operand"; }
    if m == MERR_REQNF { return "{nf} required for this instruction"; }
    if m == MERR_BADHLE { return "xacquire/xrelease not allowed with this instruction"; }
    return "no matching encoding form";
}
