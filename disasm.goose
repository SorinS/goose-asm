// asm.disasm: an x86 and x86-64 disassembler, in 16-, 32- and 64-bit
// mode, driven by the instruction table the assembler encodes from.
//
// The assembler interprets a form's code string to write bytes; the
// disassembler compiles the same code string into a small program and runs
// it the other way, as nasm's ndisasm runs its byte codes (disasm.c's
// matches): literal bytes to compare, a ModRM to read into the operands its
// roles name, immediates of the sizes the tokens give, the operand and
// address sizes the prefixes and the mode make, VEX, XOP and EVEX fields to
// compare, decorations to read. The forms a byte sequence could be are
// found by an index of their encoding, map and opcode byte, tried in the
// table's order, and the one that leaves the fewest prefixes unexplained
// is taken (the first of those; one flagged BESTDIS ends the search); a
// byte no form explains is written as data.
//
// The text is NASM's syntax as ndisasm writes it (sizes where the operands
// do not say them, nasm's names for the condition codes, prefixes nothing
// explains written as prefixes), so that the assembler takes it back: for
// the bytes nasm itself writes, assembling the text gives them again.
// Where ndisasm writes what nasm cannot assemble or does not decode, this
// disassembler differs (README).

namespace asm;

import std;
import text;

// ---------------------------------------------------------------------------
// The forms, compiled for decoding
// ---------------------------------------------------------------------------

// The encodings an index entry is for.
let DE_LEGACY = 0;
let DE_VEX = 1;
let DE_XOP = 2;
let DE_EVEX = 3;

// The ops of a compiled code string (a DForm's prog), each a byte followed
// by its arguments.
let X_LIT = 1;      // b: a literal byte
let X_PLUSR = 2;    // op, b: an opcode byte whose low three bits are operand op's register
let X_MODRM = 3;    // r, m: a ModRM, its reg field operand r's, its r/m operand m's
let X_DIGIT = 4;    // m, d: a ModRM with d in its reg field, its r/m operand m's
let X_FIXRM = 5;    // r, b: a ModRM equal to b but its reg field, operand r's
let X_IMM = 6;      // op, kind (IM_): an immediate
let X_IS4 = 7;      // s, i: a byte whose top nibble is operand s's register, its low nibble operand i's (255: none)
let X_VEX = 8;      // kind (DE_), v (255: none), map, w (0, 1, 2 for wig, 3 for ww), l (0-2, 3 for lig), pp, tuple
let X_O16 = 9;
let X_O32 = 10;
let X_ODF = 11;
let X_O64 = 12;
let X_NW = 13;
let X_O64NW = 14;
let X_A16 = 15;
let X_A32 = 16;
let X_ADF = 17;
let X_A64 = 18;
let X_NOOSP = 19;
let X_NOASP = 20;
let X_OSP = 21;
let X_F2 = 22;
let X_F3 = 23;
let X_66 = 24;
let X_REXL = 25;
let X_NOREXB = 26;
let X_NOREXX = 27;
let X_NOREXR = 28;
let X_NOREXW = 29;
let X_REPE = 30;
let X_NOHI = 31;
let X_NOF3 = 32;
let X_NOREP = 33;
let X_WAIT = 34;
let X_OSM = 35;
let X_REXB = 36;
let X_REXX = 37;
let X_REXR = 38;
let X_REXW = 39;
let X_NP = 40;
let X_HLEXR = 41;
let X_HLENL = 42;
let X_HLE = 43;
let X_VSIB = 44;    // class (RC_XMM, RC_YMM, RC_ZMM)

// The immediates (X_IMM's kind).
let IM_IB = 1;      // a byte
let IM_IBU = 2;     // an unsigned byte
let IM_IBS = 3;     // a byte sign-extended to the operand size
let IM_IW = 4;
let IM_ID = 5;
let IM_IDS = 6;     // a dword sign-extended to the operand size
let IM_IQ = 7;
let IM_IWD = 8;     // a word or a dword, by the operand size
let IM_IWDQ = 9;    // an address of the address size (a moffs)
let IM_REL8 = 10;
let IM_REL16 = 11;
let IM_REL32 = 12;
let IM_REL = 13;    // a word or a dword, by the operand size (a dword in 64-bit mode)
let IM_IBN = 14;    // a hinting NOP's opcode byte

// An operand's kind, as the decoder reads its type.
let DK_NONE = 0;
let DK_REG = 1;     // a register
let DK_RM = 2;      // a register or memory
let DK_MEM = 3;     // memory
let DK_IMM = 4;     // an immediate (or a branch's target, near or short)
let DK_ONE = 5;     // the constant 1
let DK_MOFFS = 6;   // an absolute address (mem_offs)

// A DSpec is an operand type of a form as the decoder reads it: its kind,
// register class, size in bits (a general register's width, a memory
// operand's or an immediate's size; 0 for none), a fixed register's number
// (-1 for none), a VSIB index's class, and the decorations and modifiers
// it takes.
struct DSpec {
    kind:  i64  = DK_NONE,
    rc:    i64  = RC_GPR,
    size:  i64  = 0,
    fixed: i64  = -1,
    vsib:  i64  = 0,
    mask:  bool = false,
    z:     bool = false,
    bsize: i64  = 0,
    er:    bool = false,
    sae:   bool = false,
    rs:    i64  = 0,
    near:  bool = false,
    short: bool = false,
    far:   bool = false,
    to:    bool = false,
    colon: bool = false,    // the first half of a far pointer (seg:off)
    sel:   bool = false,    // rm_sel: a 16-bit register, or memory of no size
    sbyte: bool = false,    // sbyteword, sbytedword: a byte sign-extended
}

// A DForm is a form compiled for decoding: its index in table(), the next
// form of its index entry (-1 after the last), its program, its operands'
// types, and what choosing and writing it needs.
struct DForm {
    k:       i64      = 0,
    next:    i64      = -1,
    prog:    u8[..40] = [],
    nspec:   i64      = 0,
    specs:   DSpec[5] = [DSpec { .. }; 5],
    best:    bool     = false,   // BESTDIS: ends the search when it is the best so far
    lock:    bool     = false,   // LOCK, LOCK1: takes a LOCK prefix
    bnd:     bool     = false,   // BND: an F2 is a bnd prefix
    jcc:     bool     = false,   // JCC_HINT: a 2E or 3E is a branch hint
    latevex: bool     = false,
    wig:     bool     = false,
    lig:     bool     = false,
    ww:      bool     = false,
    smmask:  i64      = 0,       // the operands whose sizes must agree (SM): one with a size the others print without
    vexmn:   bool     = false,   // EVEX encoded, and its mnemonic has a VEX form: written with {evex} where nothing else needs EVEX
    tuple:   u8[..6]  = "",
    // Tried only where no other form decodes the bytes: nasm's ND forms,
    // and a form an earlier one of its mnemonic with the same operands
    // shadows (its text would assemble to the earlier one: VPCMPGTB's
    // 0F3A 3F /r 06 is its 66 0F 64 when assembled).
    late:    bool     = false,
    long:    bool     = false,   // LONG: 64-bit mode only
    nolong:  bool     = false,   // NOLONG: not in 64-bit mode
    // An earlier form of the mnemonic has its two operands the other way
    // round (MOV rm32,reg32 for MOV reg32,rm32): with two registers its
    // text is the earlier form's, which the decoder checks.
    flip:    bool     = false,
    obsolete: bool    = false,   // OBSOLETE or UNDOC
    has66:   bool     = false,   // a mandatory 66, which is no operand size
    alias:   bool     = false,   // late as another mnemonic's code and operands (SAL): never a different text's bytes
    optw:    bool     = false,   // optw: the operation is the same at every operand size (nasm writes no 66 for o16)
    np:      bool     = false,   // np: no 66, F2 or F3
    // An earlier form of the mnemonic takes some of the same operands (its
    // text may be that form's), with the r/m operand a register, memory.
    overlap_reg: bool = false,
    overlap_mem: bool = false,
}

var dforms: DForm[>..];
var dindex: i64[>..];            // per (encoding, map, opcode), the first form, -1 for none
var dlate: bool[>..];            // per (encoding, map, opcode), whether a late form is there
var dready = false;
var dskipped = 0;                // forms the decoder cannot run (counted for the tests)

fn dindex_key(enc: i64, map: i64, op: i64) -> i64 { ((enc * 32) + (map & 31)) * 256 + (op & 255) }

// dis_cond_name is the condition nasm's ndisasm names a condition code by.
let dis_cond_names: const u8[:][16] = ["O", "NO", "C", "NC", "Z", "NZ", "NA", "A", "S", "NS", "PE", "PO", "L", "NL", "NG", "G"];

// dis_alias_cc reports whether a mnemonic is a condition-code template's
// form under a condition name ndisasm does not write (JE for JZ, SETNB for
// SETNC, CMOVP for CMOVPE, CMPAEXADD …): nasm marks those ND.
fn dis_alias_cc(m: const u8[:]) -> bool {
    var cc: const u8[:] = "";
    if has_prefix(m, "CMOV") { cc = m[4..]; }
    else if has_prefix(m, "SET") { cc = m[3..]; }
    else if has_prefix(m, "J") && m != "JMP" && m != "JMPE" && m != "JCXZ" && m != "JECXZ" && m != "JRCXZ" { cc = m[1..]; }
    else if has_prefix(m, "CMP") && m.len > 7 && m[m.len - 4..] == "XADD" { cc = m[3..m.len - 4]; }
    else { return false; }
    if cc.len == 0 { return false; }
    for c in cond_codes {
        if c.name != cc { continue; }
        for n in dis_cond_names { if n == cc { return false; } }
        return true;
    }
    return false;
}

// dis_gpr_fixed reads a fixed general register's name (reg_al …): its
// number and size, or false.
fn dis_gpr_fixed(n: const u8[:]) -> i64, i64, bool {
    let names: const u8[:][16] = ["al", "ax", "eax", "rax", "cl", "cx", "ecx", "rcx", "dl", "dx", "edx", "rdx", "bl", "bx", "ebx", "rbx"];
    let sizes: const i64[4] = [8, 16, 32, 64];
    for nm, i in names {
        if nm == n { return i / 4, sizes[i % 4], true; }
    }
    return 0, 0, false;
}

// dis_spec reads an operand type of the table for the decoder, or false
// for one it does not decode (MPX's bnd registers, APX's).
fn dis_spec(tok0: const u8[:]) -> DSpec, bool {
    var sp = DSpec { .. };
    var base = tok0;
    let bar = index_byte(tok0, '|');
    if bar >= 0 {
        base = tok0[..bar];
        for d in split(tok0[bar + 1..], '|') {
            if d == "mask" { sp.mask = true; }
            else if d == "z" { sp.z = true; }
            else if d == "b16" { sp.bsize = 16; }
            else if d == "b32" { sp.bsize = 32; }
            else if d == "b64" { sp.bsize = 64; }
            else if d == "er" { sp.er = true; }
            else if d == "sae" { sp.sae = true; }
            else if d == "rs2" { sp.rs = 2; }
            else if d == "rs4" { sp.rs = 4; }
            else if d == "near" { sp.near = true; }
            else if d == "short" { sp.short = true; }
            else if d == "far" { sp.far = true; }
            else if d == "to" { sp.to = true; }
            else if d == "abs" { }
            else { return sp, false; }
        }
    }
    base = trim_right_set(base, "*?");
    let classes: const SpecClass[5] = [SpecClass { "xmm", RC_XMM }, SpecClass { "ymm", RC_YMM }, SpecClass { "zmm", RC_ZMM },
                                       SpecClass { "tmm", RC_TMM }, SpecClass { "mmx", RC_MMX }];
    for &c in classes {
        if !has_prefix(base, c.name) { continue; }
        let rest = base[c.name.len..];
        sp.rc = c.rc;
        if rest == "reg" { sp.kind = DK_REG; return sp, true; }
        if rest == "0" { sp.kind = DK_REG; sp.fixed = 0; return sp, true; }
        if has_prefix(rest, "rm") {
            let n, ok = digits_at(rest, 2);
            if !ok { return sp, false; }
            sp.kind = DK_RM;
            sp.size = n;
            return sp, true;
        }
        return sp, false;
    }
    if has_prefix(base, "kreg") || has_prefix(base, "krm") {
        let isreg = has_prefix(base, "kreg");
        let n, ok = digits_at(base, if isreg { 4 } else { 3 });
        if !ok { return sp, false; }
        sp.kind = if isreg { DK_REG } else { DK_RM };
        sp.rc = RC_KREG;
        sp.size = if isreg { 0 } else { n };
        return sp, true;
    }
    if base.len > 4 && (base[0] == 'x' || base[0] == 'y' || base[0] == 'z') && base[1..4] == "mem" {
        let n, ok = digits_at(base, 4);
        if !ok { return sp, false; }
        sp.kind = DK_MEM;
        sp.vsib = if base[0] == 'x' { RC_XMM } else if base[0] == 'y' { RC_YMM } else { RC_ZMM };
        sp.size = n;
        return sp, true;
    }
    if base == "mem_offs" { sp.kind = DK_MOFFS; return sp, true; }
    if has_prefix(base, "mem") {
        let n, ok = digits_at(base, 3);
        if !ok { return sp, false; }
        sp.kind = DK_MEM;
        sp.size = n;
        return sp, true;
    }
    if base == "fpureg" { sp.kind = DK_REG; sp.rc = RC_FPU; return sp, true; }
    if base == "fpu0" { sp.kind = DK_REG; sp.rc = RC_FPU; sp.fixed = 0; return sp, true; }
    if base == "reg_sreg" { sp.kind = DK_REG; sp.rc = RC_SREG; return sp, true; }
    if base == "reg_creg" { sp.kind = DK_REG; sp.rc = RC_CREG; return sp, true; }
    if base == "reg_dreg" { sp.kind = DK_REG; sp.rc = RC_DREG; return sp, true; }
    if base == "reg_treg" { sp.kind = DK_REG; sp.rc = RC_TREG; return sp, true; }
    if base == "rm_sel" { sp.kind = DK_RM; sp.sel = true; return sp, true; }
    if has_prefix(base, "reg_") {
        let name = base[4..];
        for sn, i in seg_names {
            if sn == name { sp.kind = DK_REG; sp.rc = RC_SREG; sp.fixed = i; return sp, true; }
        }
        let n, size, ok = dis_gpr_fixed(name);
        if !ok { return sp, false; }
        sp.kind = DK_REG;
        sp.fixed = n;
        sp.size = size;
        return sp, true;
    }
    if base == "reg32na" { sp.kind = DK_REG; sp.size = 32; return sp, true; }
    if has_prefix(base, "reg") || has_prefix(base, "rm") {
        let isreg = has_prefix(base, "reg");
        let n, ok = digits_at(base, if isreg { 3 } else { 2 });
        if !ok || (n != 8 && n != 16 && n != 32 && n != 64) { return sp, false; }
        sp.kind = if isreg { DK_REG } else { DK_RM };
        sp.size = n;
        return sp, true;
    }
    if base == "unity" { sp.kind = DK_ONE; return sp, true; }
    if base == "imm" || base == "imm_known8" { sp.kind = DK_IMM; sp.size = if base == "imm" { 0 } else { 8 }; return sp, true; }
    if base == "sbyteword16" || base == "sbytedword32" || base == "sbytedword64" {
        sp.kind = DK_IMM;
        sp.sbyte = true;
        sp.size = if base == "sbyteword16" { 16 } else if base == "sbytedword32" { 32 } else { 64 };
        return sp, true;
    }
    if base == "sdword64" || base == "udword64" { sp.kind = DK_IMM; sp.size = 64; return sp, true; }
    if has_prefix(base, "imm") {
        let n, ok = digits_at(base, 3);
        if !ok { return sp, false; }
        sp.kind = DK_IMM;
        sp.size = n;
        return sp, true;
    }
    return sp, false;
}

// dis_compile compiles form k of table() (f) for the decoder: false for a
// form the decoder does not take (nasm's ND and pseudo-instructions, APX's,
// the relaxed forms the assembler makes, condition names ndisasm does not
// write, operands it does not decode).
fn dis_compile(df: DForm&, f: const Form&, enc: i64&, map: i64&, op0: i64&) -> bool {
    if f.code.len == 0 { return false; }
    if has_flag(f, "PSEUDO") || has_flag(f, "NF!") || index_byte(f.enc_order, 'x') >= 0 { return false; }
    df.late = has_flag(f, "ND");
    df.long = has_flag(f, "LONG");
    df.nolong = has_flag(f, "NOLONG");
    df.obsolete = has_flag(f, "OBSOLETE") || has_flag(f, "UNDOC");
    // (Cyrix's MMX extensions share their opcodes with SSE's, which ndisasm
    // writes: theirs only where nothing else decodes the bytes; and so do
    // the names insns.dat gives VMOVDQA, VMOVDQU and VMOVNTDQ of 256 bits,
    // which no other tool writes.)
    if has_flag(f, "CYRIX") || f.mnemonic == "VMOVQQA" || f.mnemonic == "VMOVQQU" || f.mnemonic == "VMOVNTQQ" { df.late = true; }
    if is_apx_form(f) { return false; }
    if index_byte(f.enc_order, '+') >= 0 { return false; }
    if dis_alias_cc(f.mnemonic) { return false; }
    // The operands, and the roles their order gives them.
    var n = 0;
    for o in f.operands {
        let colon = index_byte(o, ':');
        if colon >= 0 {
            if n + 2 > 5 { return false; }
            let a, aok = dis_spec(o[..colon]);
            let b, bok = dis_spec(o[colon + 1..]);
            if !aok || !bok { return false; }
            df.specs[n] = a;
            df.specs[n].colon = true;
            df.specs[n + 1] = b;
            n += 2;
            continue;
        }
        if n >= 5 { return false; }
        let s, ok = dis_spec(o);
        if !ok { return false; }
        df.specs[n] = s;
        n++;
    }
    df.nspec = n;
    // (A register written "to st1" is never the form ndisasm writes: its
    // register's type lacks the modifier.)
    for i in n { if df.specs[i].to { return false; } }
    var pos: i64[128] = [255; 128];      // per role letter, its operand
    var k = 0;
    for c in f.enc_order {
        if c != '-' { pos[c] = k; }
        k++;
    }
    let ro = pos['r'];
    let mo = if pos['m'] != 255 { pos['m'] } else { pos['n'] };
    let vo = if pos['v'] != 255 { pos['v'] } else { pos['w'] };
    let so = pos['s'];
    var imm_next = 'i';

    df.best = has_flag(f, "BESTDIS");
    df.lock = has_flag(f, "LOCK") || has_flag(f, "LOCK1");
    df.bnd = has_flag(f, "BND");
    df.jcc = has_flag(f, "JCC_HINT");
    df.latevex = has_flag(f, "LATEVEX");
    df.smmask = operand_flags(f.flags, "SM");
    if has_flag(f, "SM") { df.smmask = (1 << n) - 1; }
    df.tuple.append(f.tuple);

    enc = DE_LEGACY;
    map = 0;
    op0 = -1;
    var prefix_ok = true;
    let p .= df.prog;
    fn put(b: i64) -> bool {
        if p.len >= p.cap { return false; }
        p.push(b as! u8);
        return true;
    }
    for t in fields(f.code) {
        var ok = true;
        if t == "optw" { df.optw = true; continue; }
        if t == "np" { df.np = true; }
        if t == "o8" || t == "osz" || t == "mustrep" || t == "mustrepne" || t == "optd" || t == "jcc8" || t == "jmp8" { continue; }
        if t == "o16" { ok = put(X_O16); }
        else if t == "o32" { ok = put(X_O32); }
        else if t == "odf" { ok = put(X_ODF); }
        else if t == "o64" || t == "w1" { ok = put(X_O64); }
        else if t == "w0" || t == "norexw" { ok = put(X_NOREXW); }
        else if t == "a16" { ok = put(X_A16); }
        else if t == "a32" { ok = put(X_A32); }
        else if t == "adf" || t == "asz" || t == "asm" { ok = put(X_ADF); }
        else if t == "a64" { ok = put(X_A64); }
        else if t == "!osp" { ok = put(X_NOOSP); }
        else if t == "!asp" { ok = put(X_NOASP); }
        else if t == "osp" { ok = put(X_OSP); }
        else if t == "f2i" { ok = put(X_F2); }
        else if t == "f3i" { ok = put(X_F3); }
        else if t == "rex.l" { ok = put(X_REXL); }
        else if t == "norexb" { ok = put(X_NOREXB); }
        else if t == "norexx" { ok = put(X_NOREXX); }
        else if t == "norexr" { ok = put(X_NOREXR); }
        else if t == "repe" { ok = put(X_REPE); }
        else if t == "nohi" { ok = put(X_NOHI); }
        else if t == "nof3" { ok = put(X_NOF3); }
        else if t == "norep" { ok = put(X_NOREP); }
        else if t == "wait" { ok = put(X_WAIT); }
        else if t == "osm" { ok = put(X_OSM); }
        else if t == "rex.b" { ok = put(X_REXB); }
        else if t == "rex.x" { ok = put(X_REXX); }
        else if t == "rex.r" { ok = put(X_REXR); }
        else if t == "rex.w" { ok = put(X_REXW); }
        else if t == "np" { ok = put(X_NP); }
        else if t == "hlexr" { ok = put(X_HLEXR); }
        else if t == "hlenl" { ok = put(X_HLENL); }
        else if t == "hle" { ok = put(X_HLE); }
        else if t == "vsibx" || t == "vm32x" || t == "vm64x" { ok = put(X_VSIB) && put(RC_XMM); }
        else if t == "vsiby" || t == "vm32y" || t == "vm64y" { ok = put(X_VSIB) && put(RC_YMM); }
        else if t == "vsibz" || t == "vm32z" || t == "vm64z" { ok = put(X_VSIB) && put(RC_ZMM); }
        else if t == "nw" { ok = put(X_NW); }
        else if t == "o64nw" { ok = put(X_O64NW); }
        else if prefix_ok && (t == "66" || t == "f2" || t == "f3") {
            if t == "66" { df.has66 = true; }
            ok = put(if t == "66" { X_66 } else if t == "f2" { X_F2 } else { X_F3 });
        } else if prefix_ok && (t == "0f" || t == "0f38" || t == "0f3a" || t == "m0" || t == "m1" || t == "m2" || t == "m3") {
            map = if t == "0f" || t == "m1" { 1 } else if t == "0f38" || t == "m2" { 2 } else if t == "0f3a" || t == "m3" { 3 } else { 0 };
            prefix_ok = false;
        } else if is_hex_byte(t) {
            let hb = hex_byte(t);
            if map == 1 && op0 < 0 && (hb == 0x38 || hb == 0x3A) && enc == DE_LEGACY {
                // "0f 38" spelled apart: the 0F38 map (as the prefixes are
                // read).
                map = if hb == 0x38 { 2 } else { 3 };
                continue;
            }
            if op0 < 0 { op0 = hb; }
            ok = put(X_LIT) && put(hb);
            prefix_ok = false;
        } else if t == "/r" {
            if ro == 255 || mo == 255 { return false; }
            ok = put(X_MODRM) && put(ro) && put(mo);
            prefix_ok = false;
        } else if t.len == 2 && t[0] == '/' && t[1] >= '0' && t[1] <= '7' {
            if mo == 255 { return false; }
            ok = put(X_DIGIT) && put(mo) && put(t[1] - '0');
            prefix_ok = false;
        } else if t.len == 4 && t[0] == '/' && t[1] >= '0' && t[1] <= '3' && t[2] == 'r' && t[3] >= '0' && t[3] <= '7' {
            if ro == 255 { return false; }
            ok = put(X_FIXRM) && put(ro) && put(((t[1] - '0') << 6) | (t[3] - '0'));
            prefix_ok = false;
        } else if t[0] == 'v' && has_prefix(t, "vex.") || t[0] == 'x' && has_prefix(t, "xop.") || t[0] == 'e' && has_prefix(t, "evex.") ||
                  t[0] == 'v' && has_prefix(t, "vex+.") {
            let v, vok = parse_vex(t);
            if !vok || v.apx { return false; }
            enc = if v.kind == VX_EVEX { DE_EVEX } else if v.kind == VX_XOP { DE_XOP } else { DE_VEX };
            map = v.map;
            let wfield = if v.ww { 3 } else if str_contains(t, ".wig") { 2 } else { v.w };
            let lfield = if v.lig { 3 } else { v.l };
            df.wig = wfield == 2;
            df.lig = v.lig;
            df.ww = v.ww;
            ok = put(X_VEX) && put(enc) && put(vo) && put(v.map) && put(wfield) && put(lfield) && put(v.pp);
            prefix_ok = false;
        } else if t == "ib" || t == "ib,u" || t == "ib,s" || t == "iw" || t == "iw,s" || t == "iw,u" || t == "id" || t == "id,s" ||
                  t == "id,u" || t == "iq" || t == "iq,s" || t == "iq,u" || t == "iwd" || t == "iwdq" || t == "rel8" || t == "rel16" ||
                  t == "rel32" || t == "rel" || t == "ibn" {
            let o = pos[imm_next];
            if o == 255 { return false; }
            imm_next++;
            let kind = if t == "ib" { IM_IB } else if t == "ib,u" { IM_IBU } else if t == "ib,s" { IM_IBS }
                       else if t == "iw" || t == "iw,s" || t == "iw,u" { IM_IW } else if t == "id" { IM_ID }
                       else if t == "id,s" { IM_IDS } else if t == "id,u" { IM_ID } else if t == "iq" || t == "iq,s" || t == "iq,u" { IM_IQ }
                       else if t == "iwd" { IM_IWD } else if t == "iwdq" { IM_IWDQ } else if t == "rel8" { IM_REL8 }
                       else if t == "rel16" { IM_REL16 } else if t == "rel32" { IM_REL32 } else if t == "rel" { IM_REL } else { IM_IBN };
            ok = put(X_IMM) && put(o) && put(kind);
            // A hinting NOP's opcode is its immediate (0F 18-1F, 0F 0D):
            // indexed under each of them.
            if kind == IM_IBN && op0 < 0 { op0 = 0x100; }
            prefix_ok = false;
        } else if t == "/is4" {
            if so == 255 { return false; }
            let io = pos['i'];
            if io != 255 { imm_next++; }
            ok = put(X_IS4) && put(so) && put(io);
            prefix_ok = false;
        } else if t.len == 4 && t[2..] == "+r" && is_hex_byte(t[..2]) {
            if ro == 255 { return false; }
            if op0 < 0 { op0 = (hex_byte(t[..2]) & 0xF8); }
            ok = put(X_PLUSR) && put(ro) && put(hex_byte(t[..2]));
            prefix_ok = false;
        } else {
            // resb, jlen, seg, ib^ and anything else: not decoded.
            return false;
        }
        if !ok { return false; }
    }
    return op0 >= 0;
}

// dis_build compiles every form the decoder takes, and indexes them.
fn dis_build() {
    dready = true;
    dindex.push_n(-1, 4 * 32 * 256);
    dlate.push_n(false, 4 * 32 * 256);
    let t = table();
    // The mnemonics with a VEX form, for {evex}.
    var vexm = dictionary<const u8[:], bool> {};
    for &f in t {
        if is_vex_code(f.code) && !is_evex_form(f) && !is_apx_form(f) { vexm.insert(f.mnemonic, true); }
    }
    var tail: i64[>..] = [];             // per index entry, its last form
    tail.push_n(-1, 4 * 32 * 256);
    // Each mnemonic's forms so far, for the shadowed ones; and each code
    // string's first form, for aliases (SAL is SHL's code and operands).
    var firsts = dictionary<const u8[:], i64> {};
    var codes = dictionary<const u8[:], i64> {};
    var next_same: i64[>..] = [];        // per form of t, the next earlier form of its mnemonic, -1 for none
    next_same.push_n(-1, t.len);
    for &f, k in t {
        var df = DForm { k: k, .. };
        var enc = 0;
        var map = 0;
        var op0 = 0;
        // Shadowed: an earlier form of the mnemonic, for the same mode,
        // with the same operands and another encoding, that the assembler
        // takes (not APX's, nor NF!'s, nor a LATEVEX one).
        var shadowed = false;
        var flip = false;
        var overlap_reg = false;
        var overlap_mem = false;
        var g = -1;
        let g0 = firsts.get(f.mnemonic);
        if g0 { g = g0; }
        while g >= 0 {
            let e = &t[g];
            let takes = e.code != f.code && e.code.len > 0 && !has_flag(e, "NF!") && !has_flag(e, "LATEVEX") &&
                        !has_flag(e, "PSEUDO") && !(has_flag(e, "NOLONG") && has_flag(f, "LONG")) &&
                        !(has_flag(e, "LONG") && has_flag(f, "NOLONG")) && !is_apx_form(e);
            if takes && e.operands == f.operands { shadowed = true; }
            if takes && e.operands.len == 2 && f.operands.len == 2 && e.operands[0] == f.operands[1] && e.operands[1] == f.operands[0] {
                flip = true;
            }
            if takes {
                let vr, vm = dis_forms_overlap(e, f);
                if vr { overlap_reg = true; }
                if vm { overlap_mem = true; }
            }
            g = next_same[g];
        }
        let prev = firsts.get(f.mnemonic);
        if prev { next_same[k] = prev; }
        firsts.insert(f.mnemonic, k);
        if !dis_compile(df, f, enc, map, op0) {
            // (Counted: a form the decoder could take and does not, but
            // nasm's pseudo-instructions, APX's, NF!'s, MPX's, the relaxed
            // forms, the condition names ndisasm does not write, "to".)
            if f.code.len > 0 && !has_flag(f, "PSEUDO") && !has_flag(f, "NF!") && !is_apx_form(f) &&
               index_byte(f.enc_order, '+') < 0 && index_byte(f.enc_order, 'x') < 0 && !dis_alias_cc(f.mnemonic) &&
               !str_contains(f.code, "jlen") && !str_contains(f.code, " seg") && !str_contains(f.code, "ib^") &&
               !str_contains(f.code, "resb") {
                var to = false;
                for o in f.operands { if str_contains(o, "|to") || str_contains(o, "bnd") { to = true; } }
                if !to { dskipped++; }
            }
            continue;
        }
        if enc == DE_EVEX && vexm.get(f.mnemonic) { df.vexmn = true; }
        if shadowed { df.late = true; }
        // An alias: an earlier form, of another mnemonic, has its code and
        // operands.
        let c0 = codes.get(f.code);
        if c0 {
            let e = &t[c0];
            if e.mnemonic != f.mnemonic && e.operands == f.operands && e.enc_order == f.enc_order {
                df.late = true;
                df.alias = true;
            }
        } else if !df.late {
            codes.insert(f.code, k);
        }
        df.flip = flip;
        df.overlap_reg = overlap_reg;
        df.overlap_mem = overlap_mem;
        let di = dforms.len;
        dforms.push(df);
        // A +r opcode is eight opcodes, a hinting NOP's nine.
        let plusr = df.prog.len > 0 && dis_has_plusr(df.prog);
        var count = if plusr && enc == DE_LEGACY && dis_plusr_first(df.prog) { 8 } else { 1 };
        let hint = op0 == 0x100;
        if hint { count = 9; }
        // (An index entry per opcode byte: each of a +r form's eight gets
        // its own copy of the form.)
        for r in count {
            var idx = di;
            if r > 0 {
                idx = dforms.len;
                dforms.push(df);
            }
            let key = dindex_key(enc, map, if hint { if r == 8 { 0x0D } else { 0x18 + r } } else { op0 + r });
            if tail[key] < 0 { dindex[key] = idx; } else { dforms[tail[key]].next = idx; }
            tail[key] = idx;
            if df.late { dlate[key] = true; }
        }
    }
}

// dis_forms_overlap reports whether an earlier form e takes some of the
// operands a later form f of its mnemonic does (at each place a register of
// a class and size both take, or memory of a size both take, or an
// immediate): f's text may then be e's. The two results say it for f's
// register-or-memory operands as registers, and as memory.
fn dis_forms_overlap(e: const Form&, f: const Form&) -> bool, bool {
    var via_reg = dis_forms_overlap_as(e, f, false);
    var via_mem = dis_forms_overlap_as(e, f, true);
    return via_reg, via_mem;
}

// dis_forms_overlap_as is dis_forms_overlap with f's register-or-memory
// operands taken as memory (mem) or as registers.
fn dis_forms_overlap_as(e: const Form&, f: const Form&, mem: bool) -> bool {
    if e.operands.len != f.operands.len { return false; }
    var regmem = false;     // some place overlaps as a register or memory (immediates alone are the assembler's to size)
    for k in e.operands.len {
        if index_byte(e.operands[k], ':') >= 0 || index_byte(f.operands[k], ':') >= 0 { return false; }
        let a, aok = dis_spec(e.operands[k]);
        let b, bok = dis_spec(f.operands[k]);
        if !aok || !bok { return false; }
        let aimm = a.kind == DK_IMM || a.kind == DK_ONE;
        let bimm = b.kind == DK_IMM || b.kind == DK_ONE;
        if aimm || bimm {
            if aimm != bimm { return false; }
            continue;
        }
        let areg = a.kind == DK_REG || a.kind == DK_RM;
        let breg = b.kind == DK_REG || (b.kind == DK_RM && !mem);
        let amem = a.kind == DK_MEM || a.kind == DK_RM;
        let bmem = b.kind == DK_MEM || (b.kind == DK_RM && mem);
        var any = false;
        if areg && breg && a.rc == b.rc && (a.rc != RC_GPR || a.size == b.size || a.size == 0 || b.size == 0) &&
           (a.fixed < 0 || b.fixed < 0 || a.fixed == b.fixed) {
            any = true;
        }
        if amem && bmem && a.vsib == b.vsib && (a.size == b.size || a.size == 0 || b.size == 0) { any = true; }
        if !any { return false; }
        regmem = true;
    }
    return regmem;
}

// dis_has_plusr reports whether a program has a +r opcode.
fn dis_has_plusr(prog: const u8[:]) -> bool {
    var i = 0;
    while i < prog.len {
        let op = prog[i];
        if op == X_PLUSR { return true; }
        i += 1 + dis_args(op);
    }
    return false;
}

// dis_plusr_first reports whether a program's first opcode byte is its +r
// one (the index is by the first opcode byte).
fn dis_plusr_first(prog: const u8[:]) -> bool {
    var i = 0;
    while i < prog.len {
        let op = prog[i];
        if op == X_LIT { return false; }
        if op == X_PLUSR { return true; }
        i += 1 + dis_args(op);
    }
    return false;
}

// dis_args is how many argument bytes an op of a program has.
fn dis_args(op: u8) -> i64 {
    if op == X_LIT || op == X_VSIB { return 1; }
    if op == X_PLUSR || op == X_MODRM || op == X_DIGIT || op == X_FIXRM || op == X_IMM || op == X_IS4 { return 2; }
    if op == X_VEX { return 6; }
    return 0;
}

// ---------------------------------------------------------------------------
// Prefixes
// ---------------------------------------------------------------------------

// The prefix that comes last before an opcode, its kind.
let RT_NONE = 0;
let RT_REX = 1;
let RT_VEX = 2;     // VEX and XOP
let RT_EVEX = 3;

// REX bits, of a prefix and as an instruction uses them (ndisasm's rex
// flags): W R X B, any REX, nohi, a 64-bit operand size without REX.W,
// VEX (and XOP), EVEX.
let RF_B = 1;
let RF_X = 2;
let RF_R = 4;
let RF_W = 8;
let RF_P = 16;
let RF_NH = 32;
let RF_NW = 64;
let RF_V = 128;
let RF_EV = 256;

// A DPre is an instruction's prefixes, as ndisasm's parse_prefixes reads
// them: WAIT (as the first byte only), the last F2 or F3, LOCK, the last
// segment override, 66 and 67 with the sizes they make, and the REX, VEX,
// XOP or EVEX prefix with the register bits each register field takes
// from it; and where the opcode is.
struct DPre {
    wait:    bool = false,
    rep:     i64  = 0,
    lock:    bool = false,
    seg:     i64  = 0,       // the segment override's byte
    segover: i64  = -1,      // its register, -1 for none
    osp:     bool = false,
    asp:     bool = false,
    osize:   i64  = 32,
    asize:   i64  = 64,
    rtype:   i64  = RT_NONE,
    rflags:  i64  = 0,
    xop:     bool = false,
    map:     i64  = 0,
    pp:      i64  = 0,
    l:       i64  = 0,
    w:       i64  = 0,
    vreg:    i64  = 0,       // the v register; vregxv for a VSIB instruction (EVEX's V' then a VSIB index's)
    vregxv:  i64  = 0,
    rreg:    i64  = 0,       // added to a ModRM reg field
    breg:    i64  = 0,       // to an r/m field (bregbv: of a vector register, EVEX's X its bit 4)
    bregbv:  i64  = 0,
    xreg:    i64  = 0,       // to a SIB index (xregxv: a VSIB index's)
    xregxv:  i64  = 0,
    aaa:     i64  = 0,
    z:       i64  = 0,
    b:       i64  = 0,
    raw:     i64  = 0,       // the VEX, XOP or EVEX prefix's bytes, little-endian
    at:      i64  = 0,       // the opcode byte
}

// dis_byte is code[i], or 0 past its end.
fn dis_byte(code: const u8[:], i: i64) -> i64 { if i >= 0 && i < code.len { code[i] } else { 0 } }

// dis_prefixes reads an instruction's prefixes at code[at..] in a mode:
// false where the bytes cannot start an instruction (prefixes running past
// 15 bytes, a VEX or EVEX prefix after 66, F2 or F3).
fn dis_prefixes(pf: DPre&, code: const u8[:], at: i64, bits: i64) -> bool {
    var p = at;
    var maxp = at + 14;
    pf.asize = bits;
    pf.osize = if bits == 64 { 32 } else { bits };
    if dis_byte(code, p) == 0x9B && p + 1 < code.len {
        pf.wait = true;
        p++;
        maxp++;
    }
    loop {
        if p >= code.len { return false; }
        let b = code[p] as i64;
        if b == 0xF2 || b == 0xF3 {
            pf.rep = b;
            p++;
        } else if b == 0xF0 {
            pf.lock = true;
            p++;
        } else if b == 0x26 || b == 0x2E || b == 0x36 || b == 0x3E || b == 0x64 || b == 0x65 {
            pf.segover = if b == 0x26 { 0 } else if b == 0x2E { 1 } else if b == 0x36 { 2 } else if b == 0x3E { 3 } else if b == 0x64 { 4 } else { 5 };
            pf.seg = b;
            p++;
        } else if b == 0x66 {
            pf.osize = if bits == 16 { 32 } else { 16 };
            pf.osp = true;
            p++;
        } else if b == 0x67 {
            pf.asize = if bits == 32 { 16 } else { 32 };
            pf.asp = true;
            p++;
        } else if b >= 0x40 && b <= 0x4F {
            if bits == 64 {
                pf.rtype = RT_REX;
                pf.rflags = RF_P | (b & 15);
                pf.rreg = if b & 4 != 0 { 8 } else { 0 };
                pf.xreg = if b & 2 != 0 { 8 } else { 0 };
                pf.breg = if b & 1 != 0 { 8 } else { 0 };
                pf.bregbv = pf.breg;
                pf.xregxv = pf.xreg;
                pf.w = (b >> 3) & 1;
                p++;
            }
            break;
        } else if b == 0xC4 || b == 0xC5 || b == 0x62 || (b == 0x8F && dis_byte(code, p + 1) & 0x18 != 0) {
            // VEX, XOP, EVEX; outside 64-bit mode only where the next byte
            // cannot be a ModRM of LES, LDS, BOUND (mod 3), or POP's /0.
            let n1 = dis_byte(code, p + 1);
            if bits != 64 && n1 & 0xC0 != 0xC0 { break; }
            if b == 0x62 {
                if p + 4 > code.len { return false; }
                dis_evex(pf, code, p);
                p += 4;
            } else {
                let three = b != 0xC5;
                if p + (if three { 3 } else { 2 }) > code.len { return false; }
                pf.rtype = RT_VEX;
                pf.xop = b == 0x8F;
                var b1 = 0;
                var b2 = 0;
                if three {
                    b1 = code[p + 1];
                    b2 = code[p + 2];
                    pf.raw = b | (b1 << 8) | (b2 << 16);
                    pf.map = b1 & 31;
                } else {
                    // C5 R̄vvvvLpp is C4 with R̄X̄B̄ 1, map 1 and W 0.
                    let c1 = code[p + 1] as i64;
                    b1 = (c1 & 0x80) | 0x61;
                    b2 = c1 & 0x7F;
                    pf.raw = b | (c1 << 8);
                    pf.map = 1;
                }
                pf.rreg = if b1 & 0x80 == 0 { 8 } else { 0 };
                pf.xreg = if b1 & 0x40 == 0 { 8 } else { 0 };
                pf.breg = if b1 & 0x20 == 0 { 8 } else { 0 };
                pf.w = (b2 >> 7) & 1;
                pf.vreg = (~b2 >> 3) & 15;
                pf.l = (b2 >> 2) & 1;
                pf.pp = b2 & 3;
                pf.vregxv = pf.vreg;
                pf.bregbv = pf.breg;
                pf.xregxv = pf.xreg;
                pf.rflags = RF_P | RF_V | ((~b1 >> 5) & 7) | (pf.w << 3);
                p += if three { 3 } else { 2 };
            }
            break;
        } else {
            break;
        }
        if p > maxp { return false; }
    }
    if pf.rtype == RT_VEX || pf.rtype == RT_EVEX {
        if pf.osp || pf.rep != 0 { return false; }
    } else {
        if pf.rtype == RT_REX {
            // Of several REX prefixes the last is the one the processor
            // takes (ndisasm takes the first).
            while p < code.len && code[p] & 0xF0 == 0x40 {
                let b = code[p];
                pf.rflags = RF_P | (b & 15);
                pf.rreg = if b & 4 != 0 { 8 } else { 0 };
                pf.xreg = if b & 2 != 0 { 8 } else { 0 };
                pf.breg = if b & 1 != 0 { 8 } else { 0 };
                pf.bregbv = pf.breg;
                pf.xregxv = pf.xreg;
                pf.w = (b >> 3) & 1;
                p++;
                if p > maxp { return false; }
            }
        }
        if dis_byte(code, p) == 0x0F {
            pf.map = 1;
            p++;
            let b2 = dis_byte(code, p);
            if b2 == 0x38 { pf.map = 2; p++; } else if b2 == 0x3A { pf.map = 3; p++; }
        }
    }
    if p > maxp || p >= code.len { return false; }
    pf.at = p;
    return true;
}

// dis_evex reads an EVEX prefix (62 P0 P1 P2) at code[p..].
fn dis_evex(pf: DPre&, code: const u8[:], p: i64) {
    let p0 = code[p + 1] as i64;
    let p1 = code[p + 2] as i64;
    let p2 = code[p + 3] as i64;
    pf.rtype = RT_EVEX;
    pf.raw = 0x62 | (p0 << 8) | (p1 << 16) | (p2 << 24);
    let r3 = if p0 & 0x80 == 0 { 8 } else { 0 };
    let x3 = if p0 & 0x40 == 0 { 8 } else { 0 };
    let b3 = if p0 & 0x20 == 0 { 8 } else { 0 };
    let r4 = if p0 & 0x10 == 0 { 16 } else { 0 };
    let v4 = if p2 & 0x08 == 0 { 16 } else { 0 };
    pf.map = p0 & 7;
    pf.rreg = r3 + r4;
    pf.xreg = x3;
    pf.xregxv = x3 + v4;
    pf.breg = b3;
    pf.bregbv = b3 + (if x3 != 0 { 16 } else { 0 });
    pf.vregxv = (~p1 >> 3) & 15;
    pf.vreg = pf.vregxv + v4;
    pf.w = (p1 >> 7) & 1;
    pf.pp = p1 & 3;
    pf.aaa = p2 & 7;
    pf.z = (p2 >> 7) & 1;
    pf.l = (p2 >> 5) & 3;
    pf.b = (p2 >> 4) & 1;
    pf.rflags = RF_EV | RF_P | ((~p0 >> 5) & 7) | (pf.w << 3);
}

// ---------------------------------------------------------------------------
// Matching a form
// ---------------------------------------------------------------------------

// A decoded operand's kind.
let VK_NONE = 0;
let VK_REG = 1;
let VK_MEM = 2;
let VK_IMM = 3;

// A DVal is an operand as decoded: a register (its class, number and, for
// a general one, size), a memory reference (base and index registers'
// numbers, of the address size, or -1; the index's class, VSIB's vector
// one; the scale, the displacement and its size in bits, 0 for none, and
// whether it is RIP-relative), or an immediate (its value, field size,
// whether its byte was sign-extended, whether it is a branch's
// displacement).
struct DVal {
    kind:   i64  = VK_NONE,
    rc:     i64  = RC_GPR,
    num:    i64  = 0,
    gsize:  i64  = 0,
    base:   i64  = -1,
    index:  i64  = -1,
    xrc:    i64  = RC_GPR,
    scale:  i64  = 1,
    disp:   i64  = 0,
    dsize:  i64  = 0,
    rip:    bool = false,
    asize:  i64  = 0,
    imm:    i64  = 0,
    isize:  i64  = 0,
    signed: bool = false,
    rel:    bool = false,
}

// The prefixes an instruction is written with, by ndisasm's slots.
let PO_O16 = 1;
let PO_O32 = 2;
let PO_O64 = 3;
let PO_OSP = 4;
let PR_REP = 1;
let PR_REPE = 2;
let PR_REPNE = 3;
let PR_BND = 4;
let PR_XACQUIRE = 5;
let PR_XRELEASE = 6;
let PE_VEX = 1;
let PE_VEX3 = 2;
let PE_EVEX = 3;
let PE_REX = 4;

// A DInsn is an instruction as a form decodes it: the form, its operands,
// the operand and address sizes, the REX bits it uses, the prefixes
// nothing in it explains (written as prefixes), its length from the
// opcode, and its EVEX tuple's displacement shift.
struct DInsn {
    df:      i64     = -1,
    nops:    i64     = 0,
    ops:     DVal[5] = [DVal { .. }; 5],
    rflags:  i64     = 0,
    osize:   i64     = 0,
    asize:   i64     = 0,
    p_wait:  bool    = false,
    p_seg:   i64     = -1,
    p_asize: i64     = 0,
    p_lock:  bool    = false,
    p_osize: i64     = 0,
    p_rep:   i64     = 0,
    p_enc:   i64     = 0,
    len:     i64     = 0,
    shift:   i64     = 0,
    memop:   bool    = false,
    strict:  bool    = false,    // an immediate nasm would shorten says strict
}

// dis_reg_ok reports whether a register of a class exists by its number
// (the general ones by size: 0-15, the vector ones 0-31, the mask, MMX,
// x87, tile and test registers 0-7, the segment registers 0-7, the control
// and debug ones 0-15).
fn dis_reg_ok(rc: i64, num: i64) -> bool {
    if num < 0 { return false; }
    if rc == RC_GPR || rc == RC_CREG || rc == RC_DREG { return num < 16; }
    if rc == RC_XMM || rc == RC_YMM || rc == RC_ZMM { return num < 32; }
    return num < 8;
}

// dis_set_reg makes v a register of spec sp's class: number n, a general
// one of sp's size or else the operand size.
fn dis_set_reg(v: DVal&, sp: const DSpec&, n: i64, osize: i64) -> bool {
    var rc = sp.rc;
    v.kind = VK_REG;
    v.rc = rc;
    v.num = n;
    if rc == RC_GPR { v.gsize = if sp.sel { 16 } else if sp.size != 0 { sp.size } else { osize }; }
    return dis_reg_ok(rc, n);
}

// dis_vector_class reports whether a register class is a vector one, whose
// r/m registers take EVEX's X as their bit 4.
fn dis_vector_class(rc: i64) -> bool { rc == RC_XMM || rc == RC_YMM || rc == RC_ZMM || rc == RC_TMM }

// dis_ea decodes a ModRM's r/m (and a SIB and a displacement after it, at
// code[pos..]) into v for spec sp: the position after them, or -1 where
// the form cannot take them (a register where it takes memory, memory
// where it takes a register, a VSIB without a SIB, a VSIB in 16-bit
// addressing).
fn dis_ea(v: DVal&, code: const u8[:], pos0: i64, modrm: i64, sp: const DSpec&, pf: const DPre&, ins: const DInsn&, bits: i64,
          vsib: i64) -> i64 {
    var pos = pos0;
    let md = modrm >> 6;
    let rm = modrm & 7;
    if md == 3 {
        if sp.kind == DK_MEM || sp.kind == DK_MOFFS || sp.kind == DK_IMM { return -1; }
        let add = if dis_vector_class(sp.rc) { pf.bregbv } else { pf.breg };
        if !dis_set_reg(v, sp, rm + add, ins.osize) { return -1; }
        return pos;
    }
    if sp.kind == DK_REG { return -1; }
    v.kind = VK_MEM;
    let asize = ins.asize;
    v.asize = asize;
    if asize == 16 {
        if vsib != 0 { return -1; }
        // [bx+si] [bx+di] [bp+si] [bp+di] [si] [di] [bp] [bx]
        let bases: const i64[8] = [3, 3, 5, 5, 6, 7, 5, 3];
        let indexes: const i64[8] = [6, 7, 6, 7, -1, -1, -1, -1];
        v.base = bases[rm];
        v.index = indexes[rm];
        if md == 0 && rm == 6 {
            v.base = -1;
            if pos + 2 > code.len { return -1; }
            v.disp = ((code[pos]) | ((code[pos + 1] as i64) << 8));
            if v.disp >= 0x8000 { v.disp -= 0x10000; }
            v.dsize = 16;
            return pos + 2;
        }
        if md == 1 {
            if pos >= code.len { return -1; }
            var d = code[pos] as i64;
            if d >= 0x80 { d -= 0x100; }
            v.disp = d << ins.shift;
            v.dsize = 8;
            return pos + 1;
        }
        if md == 2 {
            if pos + 2 > code.len { return -1; }
            v.disp = ((code[pos]) | ((code[pos + 1] as i64) << 8));
            if v.disp >= 0x8000 { v.disp -= 0x10000; }
            v.dsize = 16;
            return pos + 2;
        }
        return pos;
    }
    var base = rm;
    var have_sib = false;
    if rm == 4 {
        if pos >= code.len { return -1; }
        let sib = code[pos] as i64;
        pos++;
        have_sib = true;
        let sc = (sib >> 6) & 3;
        var index = (sib >> 3) & 7;
        base = sib & 7;
        v.scale = 1 << sc;
        if vsib != 0 {
            index += pf.xregxv;
            v.index = index;
            v.xrc = vsib;
        } else {
            index += pf.xreg;
            if index != 4 { v.index = index; }
        }
    } else if vsib != 0 {
        return -1;
    }
    var d32 = false;
    if base == 5 && md == 0 {
        if !have_sib && bits == 64 { v.rip = true; }
        v.base = -1;
        d32 = true;
    } else {
        v.base = base + pf.breg;
    }
    if md == 1 {
        if pos >= code.len { return -1; }
        var d = code[pos] as i64;
        if d >= 0x80 { d -= 0x100; }
        v.disp = d << ins.shift;
        v.dsize = 8;
        pos++;
    } else if md == 2 || d32 {
        if pos + 4 > code.len { return -1; }
        var d: i64 = 0;
        for i in 4 { d |= (code[pos + i] as i64) << (8 * i); }
        if d >= 0x80000000 { d -= 0x100000000; }
        v.disp = d;
        v.dsize = 32;
        pos += 4;
    }
    return pos;
}

// dis_read reads an n-byte little-endian number at code[pos..], or false.
fn dis_read(code: const u8[:], pos: i64, n: i64) -> i64, bool {
    if pos + n > code.len { return 0, false; }
    var v: u64 = 0;
    for i in n { v |= (code[pos + i] as u64) << ((8 * i) as! u64); }
    return v as! i64, true;
}

// dis_sext is the low n bits of v, sign-extended.
fn dis_sext(v: i64, nbits: i64) -> i64 {
    if nbits >= 64 { return v; }
    let s = (64 - nbits) as! u64;
    return (v << s) >> s;
}

// dis_match decodes the instruction at pf.at with form di (f) as ndisasm's
// matches does: into ins, true if the bytes are an instruction of that
// form.
fn dis_match(ins: DInsn&, di: i64, f: const Form&, code: const u8[:], pf: const DPre&, bits: i64) -> bool {
    let df = &dforms[di];
    var pos = pf.at;
    var a_used = false;
    var o_used = false;
    var w_used = false;     // a form token explains REX.W (o64, rex.w)
    var drep = 0;
    var dwait = pf.wait;
    var dlock = pf.lock;
    var osize = pf.osize;
    let asize = pf.asize;
    let defosize = if bits == 16 { 16 } else { 32 };
    var vsib = 0;
    let regmask = if bits == 64 { 31 } else { 7 };
    // (A mandatory 66 makes no operand size of its own: WRUSSD is o32 66
    // 0F38 F5, one 66 in 16-bit mode too.)
    if df.has66 && pf.osp { osize = 32; }
    if bits == 64 && pf.w != 0 && (pf.rtype < RT_VEX || df.ww) { osize = 64; }
    ins.df = di;
    ins.asize = asize;
    ins.osize = osize;
    ins.nops = df.nspec;
    ins.rflags = pf.rflags;
    var deco = false;
    for i in df.nspec {
        let sp = &df.specs[i];
        if sp.kind == DK_MOFFS { a_used = true; }
        if sp.mask || sp.z || sp.bsize != 0 || sp.er || sp.sae { deco = true; }
    }
    if deco && pf.rtype != RT_EVEX { return false; }
    if (bits == 64 && df.nolong) || (bits != 64 && df.long) { return false; }
    if pf.rep == 0xF2 { drep = if df.bnd { PR_BND } else { PR_REPNE }; }
    else if pf.rep == 0xF3 { drep = PR_REP; }
    let prog: const u8[:] = df.prog;
    var i = 0;
    while i < prog.len {
        let op = prog[i];
        let a1 = if i + 1 < prog.len { prog[i + 1] as i64 } else { 0 };
        let a2 = if i + 2 < prog.len { prog[i + 2] as i64 } else { 0 };
        i += 1 + dis_args(op);
        if op == X_LIT {
            if pos >= code.len || code[pos] != a1 { return false; }
            pos++;
        } else if op == X_PLUSR {
            if pos >= code.len { return false; }
            let d = code[pos] as i64;
            pos++;
            if d < a2 || d > a2 + 7 { return false; }
            let sp = &df.specs[a1];
            let add = if dis_vector_class(sp.rc) { pf.bregbv } else { pf.breg };
            if !dis_set_reg(ins.ops[a1], sp, d - a2 + add, ins.osize) { return false; }
        } else if op == X_MODRM || op == X_DIGIT {
            if pos >= code.len { return false; }
            let modrm = code[pos] as i64;
            pos++;
            let mo = if op == X_MODRM { a2 } else { a1 };
            if op == X_DIGIT && (modrm >> 3) & 7 != a2 { return false; }
            ins.memop = modrm >> 6 != 3;
            let np = dis_ea(ins.ops[mo], code, pos, modrm, df.specs[mo], pf, ins, bits, vsib);
            if np < 0 { return false; }
            pos = np;
            if ins.ops[mo].kind == VK_MEM { a_used = true; }
            if op == X_MODRM {
                let sp = &df.specs[a1];
                if sp.kind != DK_REG && sp.kind != DK_RM { return false; }
                if !dis_set_reg(ins.ops[a1], sp, ((modrm >> 3) & 7) + pf.rreg, ins.osize) { return false; }
            }
        } else if op == X_FIXRM {
            if pos >= code.len { return false; }
            let d = code[pos] as i64;
            pos++;
            if (d ^ a2) & 0xC7 != 0 { return false; }
            if !dis_set_reg(ins.ops[a1], df.specs[a1], ((d >> 3) & 7) + pf.rreg, ins.osize) { return false; }
        } else if op == X_IMM {
            let v .= ins.ops[a1];
            v.kind = VK_IMM;
            var n = 0;
            var signed = false;
            if a2 == IM_IB || a2 == IM_IBU || a2 == IM_IBN { n = 1; }
            else if a2 == IM_IBS { n = 1; signed = true; }
            else if a2 == IM_IW { n = 2; }
            else if a2 == IM_ID { n = 4; }
            else if a2 == IM_IDS { n = 4; signed = true; }
            else if a2 == IM_IQ { n = 8; }
            else if a2 == IM_IWD { n = if osize == 32 { 4 } else { 2 }; }
            else if a2 == IM_IWDQ { n = asize / 8; }
            else if a2 == IM_REL8 { n = 1; signed = true; v.rel = true; v.asize = bits; }
            else if a2 == IM_REL16 { n = 2; signed = true; v.rel = true; v.asize = 16; }
            else if a2 == IM_REL32 { n = 4; signed = true; v.rel = true; v.asize = if bits == 64 { 64 } else { 32 }; }
            else if a2 == IM_REL {
                v.rel = true;
                signed = true;
                if bits == 64 { n = 4; v.asize = 64; } else if osize == 32 { n = 4; v.asize = 32; } else { n = 2; v.asize = 16; }
            }
            let x, ok = dis_read(code, pos, n);
            if !ok { return false; }
            if a2 == IM_IBN && !((x & 0xF8) == 0x18 || x == 0x0D) { return false; }
            pos += n;
            v.imm = if signed { dis_sext(x, 8 * n) } else { x };
            v.isize = 8 * n;
            v.signed = a2 == IM_IBS;
            if df.specs[a1].kind == DK_MOFFS {
                // An absolute address (mem_offs): memory of no register.
                v.kind = VK_MEM;
                v.disp = x;
                v.dsize = 8 * n;
                v.asize = asize;
            }
        } else if op == X_IS4 {
            if pos >= code.len { return false; }
            let x = code[pos] as i64;
            pos++;
            let nreg = ((x >> 4) + ((x & 8) << 1)) & regmask;
            if !dis_set_reg(ins.ops[a1], df.specs[a1], nreg, ins.osize) { return false; }
            if a2 != 255 {
                ins.ops[a2].kind = VK_IMM;
                ins.ops[a2].imm = x & 15;
                ins.ops[a2].isize = 8;
            }
        } else if op == X_VEX {
            let kind = a1;
            let vo = a2;
            let map = prog[i - 4] as i64;
            let wf = prog[i - 3] as i64;
            let lf = prog[i - 2] as i64;
            let pp = prog[i - 1] as i64;
            if kind == DE_EVEX {
                if pf.rtype != RT_EVEX { return false; }
                ins.rflags |= RF_EV;
                if pf.map != map || pf.pp != pp { return false; }
                if wf < 2 && pf.w != wf { return false; }
                // The ModRM after the opcode: memory or a register.
                let memop = dis_byte(code, pos + 1) >> 6 != 3;
                var bcst = false;
                var rnd = false;
                for k in df.nspec {
                    if df.specs[k].bsize != 0 { bcst = true; }
                    if df.specs[k].er || df.specs[k].sae { rnd = true; }
                }
                // EVEX.b: a broadcast of a memory operand that takes one,
                // or else rounding or SAE (as nasm writes them, a store's
                // {sae} too), whose L'L is the rounding mode, not a length.
                let broadcast = pf.b != 0 && memop && bcst;
                if pf.b != 0 && !broadcast && !rnd { return false; }
                let rounding = pf.b != 0 && !broadcast;
                if lf != 3 && !rounding && pf.l != lf { return false; }
                // (P1's bit 2 is 1, P0's bit 3 0, outside APX.)
                if (pf.raw >> 18) & 1 == 0 || (pf.raw >> 11) & 1 != 0 { return false; }
                var mask = false;
                var zero = false;
                for k in df.nspec {
                    if df.specs[k].mask { mask = true; }
                    if df.specs[k].z { zero = true; }
                }
                if pf.aaa != 0 && !mask { return false; }
                if pf.z != 0 && !zero { return false; }
                if vo == 255 {
                    // No v register: vvvv 1111, and V' too unless a VSIB's
                    // index takes it.
                    if pf.vregxv != 0 { return false; }
                    if !memop && pf.vreg != 0 { return false; }
                } else {
                    let vs = &df.specs[vo];
                    let has_vsib = dis_has_vsib(prog);
                    let n = if has_vsib { pf.vregxv } else { pf.vreg };
                    if !dis_set_reg(ins.ops[vo], vs, n & regmask, ins.osize) { return false; }
                }
                // The disp8*N scale: the tuple's, with EVEX.b, W and L'L
                // (rounding puts its value in L'L).
                // (As nasm computes it: EVEX.b and L'L as they are, the
                // rounding mode's in L'L where there is one.)
                ins.shift = disp8_shift(df.tuple, pf.b != 0, pf.w, pf.l);
            } else {
                if pf.rtype != RT_VEX || pf.xop != (kind == DE_XOP) { return false; }
                ins.rflags |= RF_V;
                if pf.map != map { return false; }
                if wf < 2 && pf.w != wf { return false; }
                if pf.pp != pp { return false; }
                if lf != 3 && pf.l != lf { return false; }
                if vo == 255 {
                    if pf.vreg != 0 { return false; }
                } else {
                    if !dis_set_reg(ins.ops[vo], df.specs[vo], pf.vreg & regmask, ins.osize) { return false; }
                }
            }
        } else if op == X_O16 || op == X_O32 || op == X_ODF {
            let want = if op == X_O16 { 16 } else if op == X_O32 { 32 } else { defosize };
            if ins.rflags & (RF_V | RF_EV) != 0 {
                osize = want;
                o_used = true;
            } else if df.optw && op != X_ODF {
                // The same at every size: any (a 66 is written as one).
            } else if op == X_O32 && df.np && bits == 16 && osize == 16 {
                // np o32 in 16-bit mode, where np allows no 66: 32 bits
                // (MOVDIRI).
                osize = 32;
                o_used = true;
            } else {
                if osize != want { return false; }
                o_used = true;
            }
        } else if op == X_NW || op == X_O64NW {
            if op == X_O64NW || bits == 64 {
                if osize != 16 { osize = 64; }
                ins.rflags |= RF_NW;
            }
        } else if op == X_O64 {
            if osize != 64 { return false; }
            o_used = true;
            w_used = true;
        } else if op == X_A16 || op == X_A32 || op == X_A64 || op == X_ADF {
            let want = if op == X_A16 { 16 } else if op == X_A32 { 32 } else if op == X_A64 { 64 } else { bits };
            if asize != want { return false; }
            a_used = true;
        } else if op == X_NOREXB { if pf.rflags & RF_B != 0 { return false; } }
        else if op == X_NOREXX { if pf.rflags & RF_X != 0 { return false; } }
        else if op == X_NOREXR { if pf.rflags & RF_R != 0 { return false; } }
        else if op == X_NOREXW { if pf.rflags & RF_W != 0 { return false; } }
        else if op == X_REPE { if drep == PR_REP { drep = PR_REPE; } }
        else if op == X_NOHI { ins.rflags |= RF_NH; }
        else if op == X_NOF3 { if pf.rep == 0xF3 { return false; } }
        else if op == X_NOREP { if pf.rep != 0 { return false; } }
        else if op == X_F2 || op == X_F3 {
            if pf.rep != (if op == X_F2 { 0xF2 } else { 0xF3 }) { return false; }
            drep = 0;
        } else if op == X_REXL {
            if bits != 64 && pf.lock {
                ins.rflags |= RF_R;
                dlock = false;
            }
        } else if op == X_WAIT {
            if !pf.wait { return false; }
            dwait = false;
        } else if op == X_OSM {
            if osize != bits { return false; }
            o_used = true;
        } else if op == X_REXB { ins.rflags |= RF_B; }
        else if op == X_REXX { ins.rflags |= RF_X; }
        else if op == X_REXR { ins.rflags |= RF_R; }
        else if op == X_REXW { ins.rflags |= RF_W; w_used = true; }
        else if op == X_NP { if pf.osp || pf.rep != 0 { return false; } }
        else if op == X_66 {
            if !pf.osp || pf.rep != 0 { return false; }
            o_used = true;
        } else if op == X_NOOSP { if pf.osp { return false; } }
        else if op == X_NOASP { if pf.asp { return false; } }
        else if op == X_OSP {
            if !pf.osp { return false; }
            o_used = true;
        } else if op == X_HLEXR { if pf.rep == 0xF3 { drep = PR_XRELEASE; } }
        else if op == X_HLENL {
            if pf.rep == 0xF2 { drep = PR_XACQUIRE; } else if pf.rep == 0xF3 { drep = PR_XRELEASE; }
        } else if op == X_HLE {
            if pf.lock {
                if pf.rep == 0xF2 { drep = PR_XACQUIRE; } else if pf.rep == 0xF3 { drep = PR_XRELEASE; }
            }
        } else if op == X_VSIB {
            vsib = a1;
        } else {
            return false;
        }
        ins.osize = osize;
    }
    // A VEX or EVEX form for a VEX or EVEX instruction only (the index has
    // them apart), and the REX bits a form asks for there.
    if (pf.rflags ^ ins.rflags) & (RF_V | RF_EV) != 0 { return false; }
    if (ins.rflags & ~pf.rflags) & (RF_B | RF_X | RF_R | RF_W) != 0 { return false; }
    // The prefixes nothing explains.
    if dlock {
        if ins.rflags & (RF_V | RF_EV) != 0 || !df.lock { return false; }
        ins.p_lock = true;
    }
    ins.p_rep = drep;
    ins.p_wait = dwait;
    if pf.w != 0 && osize == 64 && ins.rflags & RF_NW != 0 { o_used = false; }
    if !o_used {
        if pf.osp {
            ins.p_osize = if osize == 16 && bits != 16 { PO_O16 } else if osize == 32 && bits == 16 { PO_O32 } else { PO_OSP };
        } else if pf.w != 0 && osize == 64 && pf.rtype == RT_REX {
            ins.p_osize = PO_O64;
        }
    }
    // A REX.W no token explains, which ndisasm drops where a mandatory 66
    // made the operand size used (66 REX.W 0F 50 is MOVMSKPD reg64, not
    // reg32): o64, so that it counts against the form and is written.
    if pf.w != 0 && pf.rtype == RT_REX && !w_used && ins.p_osize == 0 && ins.rflags & RF_NW == 0 { ins.p_osize = PO_O64; }
    // A REX of no bits that no register needs (spl, bpl, sil, dil): {rex}.
    if pf.rtype == RT_REX && pf.rflags & 15 == 0 && ins.rflags & RF_NH == 0 { ins.p_enc = PE_REX; }
    if df.jcc && (pf.seg & 0xEF) == 0x2E { ins.p_seg = pf.segover; }
    if !a_used {
        if ins.p_seg < 0 { ins.p_seg = pf.segover; }
        if pf.asp { ins.p_asize = if asize == 16 { 16 } else { 32 }; }
    }
    if df.latevex && pf.rtype == RT_VEX { ins.p_enc = PE_VEX; }
    if pf.rtype == RT_VEX && !pf.xop && (pf.raw & 0x807FFF) == 0x0061C4 { ins.p_enc = PE_VEX3; }
    // The fixed registers.
    for k in df.nspec {
        let sp = &df.specs[k];
        if sp.kind == DK_REG && sp.fixed >= 0 && ins.ops[k].kind == VK_NONE {
            ins.ops[k].kind = VK_REG;
            ins.ops[k].rc = sp.rc;
            ins.ops[k].num = sp.fixed;
            ins.ops[k].gsize = sp.size;
        }
        if sp.kind == DK_ONE {
            ins.ops[k].kind = VK_IMM;
            ins.ops[k].imm = 1;
        }
        if ins.ops[k].kind == VK_NONE && sp.kind != DK_NONE { return false; }
    }
    if ins.p_enc == PE_REX {
        for k in ins.nops {
            let v = &ins.ops[k];
            if v.kind == VK_REG && v.rc == RC_GPR && v.gsize == 8 && v.num >= 4 && v.num < 8 { ins.p_enc = 0; }
        }
    }
    // An EVEX instruction a VEX one could be: {evex}.
    if df.vexmn && pf.rtype == RT_EVEX && pf.aaa == 0 && pf.z == 0 && pf.b == 0 && pf.l != 2 {
        var low = true;
        for k in ins.nops {
            let v = &ins.ops[k];
            if v.kind == VK_REG && v.num >= 16 { low = false; }
            if v.kind == VK_MEM && v.index >= 16 { low = false; }
        }
        if low { ins.p_enc = PE_EVEX; }
    }
    ins.len = pos - pf.at;
    return true;
}

// dis_has_vsib reports whether a program has a VSIB operand.
fn dis_has_vsib(prog: const u8[:]) -> bool {
    var i = 0;
    while i < prog.len {
        if prog[i] == X_VSIB { return true; }
        i += 1 + dis_args(prog[i]);
    }
    return false;
}

// ---------------------------------------------------------------------------
// Writing an instruction
// ---------------------------------------------------------------------------

// dis_reg_name writes a register's name: a general one by size, an 8-bit
// one of 4-7 the low byte of sp, bp, si, di where a REX prefix is there
// (rex), the high byte of ax-bx where none is.
fn dis_reg_name(out: u8[>..]&, rc: i64, num: i64, gsize: i64, rex: bool) {
    if rc == RC_GPR {
        let r64: const u8[:][8] = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"];
        let r32: const u8[:][8] = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"];
        let r16: const u8[:][8] = ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"];
        let r8: const u8[:][8] = ["al", "cl", "dl", "bl", "ah", "ch", "dh", "bh"];
        let r8x: const u8[:][4] = ["spl", "bpl", "sil", "dil"];
        if num >= 8 {
            format(out, "r", num);
            if gsize == 8 { out.push('b'); } else if gsize == 16 { out.push('w'); } else if gsize == 32 { out.push('d'); }
            return;
        }
        if gsize == 64 { out.append(r64[num]); }
        else if gsize == 32 { out.append(r32[num]); }
        else if gsize == 16 { out.append(r16[num]); }
        else if rex && num >= 4 { out.append(r8x[num - 4]); }
        else { out.append(r8[num]); }
        return;
    }
    if rc == RC_SREG {
        if num < 6 { out.append(seg_names[num]); } else { format(out, "segr", num); }
        return;
    }
    let pfx: const u8[:] = if rc == RC_XMM { "xmm" } else if rc == RC_YMM { "ymm" } else if rc == RC_ZMM { "zmm" }
                           else if rc == RC_MMX { "mm" } else if rc == RC_KREG { "k" } else if rc == RC_TMM { "tmm" }
                           else if rc == RC_FPU { "st" } else if rc == RC_CREG { "cr" } else if rc == RC_DREG { "dr" } else { "tr" };
    format(out, pfx, num);
}

// dis_hex writes a number as nasm's ndisasm does: 0x and its 64 bits in
// lower-case hexadecimal.
fn dis_hex(out: u8[>..]&, v: i64) {
    out.append("0x");
    let u = v as! u64;
    var started = false;
    var k: i64 = 15;
    while k >= 0 {
        let d = ((u >> ((4 * k) as! u64)) & 15) as! i64;
        if d != 0 || started || k == 0 {
            out.push(HEX_DIGITS[d]);
            started = true;
        }
        k--;
    }
}

// dis_size_bit is a size in bits as one bit (0 for none), for nasm's
// remove_redundant_sizes.
fn dis_size_bit(bits: i64) -> i64 {
    if bits == 8 { return 1; }
    if bits == 16 { return 2; }
    if bits == 32 { return 4; }
    if bits == 64 { return 8; }
    if bits == 80 { return 16; }
    if bits == 128 { return 32; }
    if bits == 256 { return 64; }
    if bits == 512 { return 128; }
    return 0;
}

// dis_reg_bits is the size a register's class gives it, as nasm's register
// flags have it (a general one's width; xmm 128, ymm 256, zmm 512, MMX and
// mask registers 64, x87 80, segment registers 16).
fn dis_reg_bits(v: const DVal&) -> i64 {
    if v.rc == RC_GPR { return v.gsize; }
    if v.rc == RC_XMM { return 128; }
    if v.rc == RC_YMM { return 256; }
    if v.rc == RC_ZMM { return 512; }
    if v.rc == RC_MMX || v.rc == RC_KREG { return 64; }
    if v.rc == RC_FPU { return 80; }
    if v.rc == RC_SREG { return 16; }
    return 0;
}

// dis_text writes an instruction (ins, decoded from pf at address addr in
// a mode) in NASM's syntax, as ndisasm writes it. A branch's target that
// labels names (a sorted list of addresses) is written as Lhex, its label.
fn dis_text(out: u8[>..]&, ins: const DInsn&, pf: const DPre&, addr: i64, total: i64, bits: i64, labels: const i64[:], source: bool) {
    let df = &dforms[ins.df];
    let f = &table()[df.k];
    // The prefixes, in ndisasm's slots.
    if ins.p_wait { out.append("wait "); }
    if ins.p_seg >= 0 { format(out, seg_names[ins.p_seg], " "); }
    if ins.p_asize != 0 { format(out, "a", ins.p_asize, " "); }
    if ins.p_lock { out.append("lock "); }
    if ins.p_osize != 0 {
        out.append(if ins.p_osize == PO_O16 { "o16 " } else if ins.p_osize == PO_O32 { "o32 " } else if ins.p_osize == PO_O64 { "o64 " } else { "osp " });
    }
    if ins.p_rep != 0 {
        out.append(if ins.p_rep == PR_REP { "rep " } else if ins.p_rep == PR_REPE { "repe " } else if ins.p_rep == PR_REPNE { "repne " }
                   else if ins.p_rep == PR_BND { "bnd " } else if ins.p_rep == PR_XACQUIRE { "xacquire " } else { "xrelease " });
    }
    if ins.p_enc != 0 {
        out.append(if ins.p_enc == PE_VEX { "{vex} " } else if ins.p_enc == PE_VEX3 { "{vex3} " } else if ins.p_enc == PE_REX { "{rex} " }
                   else { "{evex} " });
    }
    for c in f.mnemonic { out.push(lower_byte(c)); }
    // The sizes the operands are written with: a memory operand's or an
    // immediate's type's, but those of the operands that must agree (SM)
    // that a register or the first of them already says.
    var psize: i64[5] = [0; 5];
    for k in ins.nops {
        let v = &ins.ops[k];
        if v.kind == VK_REG { psize[k] = dis_size_bit(dis_reg_bits(v)); }
        else if v.kind == VK_MEM || v.kind == VK_IMM { psize[k] = if df.specs[k].sel { 0 } else { dis_size_bit(df.specs[k].size) }; }
    }
    if df.smmask != 0 {
        var sized = 0;
        for k in ins.nops {
            if df.smmask & (1 << k) != 0 && ins.ops[k].kind == VK_REG { sized |= psize[k]; }
        }
        for k in ins.nops {
            if sized & (sized - 1) != 0 { break; }
            if df.smmask & (1 << k) == 0 { continue; }
            if psize[k] == sized { psize[k] = 0; } else { sized |= psize[k]; }
        }
    }
    let rex = ins.rflags & (RF_P | RF_NH) != 0;
    var sep: u8 = ' ';
    for k in ins.nops {
        let v = &ins.ops[k];
        let sp = &df.specs[k];
        out.push(sep);
        sep = if sp.colon { ':' } else { ',' };
        let ps = psize[k];
        if v.kind == VK_REG {
            if sp.to { out.append("to "); }
            dis_reg_name(out, v.rc, v.num, v.gsize, rex);
            if sp.rs != 0 { format(out, "+", sp.rs - 1); }
            if sp.mask && pf.aaa != 0 {
                format(out, "{k", pf.aaa, "}");
                if sp.z && pf.z != 0 { out.append("{z}"); }
            }
            if pf.b != 0 && pf.rtype == RT_EVEX {
                let ern: const u8[:][4] = ["rn-sae", "rd-sae", "ru-sae", "rz-sae"];
                if sp.er { format(out, ",{", ern[pf.l], "}"); } else if sp.sae { out.append(",{sae}"); }
            }
        } else if v.kind == VK_IMM {
            if sp.kind == DK_ONE {
                out.push('1');
            } else if v.rel {
                let t = dis_mask(v.imm + addr + total, v.asize);
                // A branch of the other operand size says it (66 E9 in
                // 32-bit mode is jmp word); in a program, a near branch
                // nasm would make short (its target in reach of a short
                // one) says near. (To a number, as ndisasm writes the
                // target, nasm keeps a branch near, and a short one does
                // not assemble back: a listing is for reading.)
                if v.isize > 8 && bits != 64 && v.asize != bits { out.append(if v.asize == 16 { "word " } else { "dword " }); }
                if source && v.isize > 8 && dis_has_short(f.mnemonic) {
                    // A short jump backward reaches from its own end; one
                    // forward reaches its target's place after the jump got
                    // shorter, which is the near one's displacement now.
                    let back = t - dis_mask(addr + pf.at + 2, v.asize);
                    if (back >= -128 && back <= 127) || (v.imm >= -128 && v.imm <= 127) { out.append("near "); }
                }
                if !dis_label(out, t, labels) {
                    if source { dis_self(out, v.imm + total); } else { dis_hex(out, t); }
                }
            } else {
                var x = v.imm;
                if ins.strict && v.isize > 8 {
                    // strict and the field's size: mov r9, strict dword 0xff0
                    // is C7 /0, nasm's mov r9d, 0xff0 otherwise.
                    out.append(if v.isize == 16 { "strict word " } else if v.isize == 32 { "strict dword " } else { "strict qword " });
                } else if ps == 1 {
                    out.append("byte ");
                    if v.signed {
                        if x < 0 { x = -x; out.push('-'); } else { out.push('+'); }
                    }
                } else if ps == 2 { out.append("word "); }
                else if ps == 4 { out.append("dword "); }
                else if ps == 8 { out.append("qword "); }
                else if sp.near { out.append("near "); }
                else if sp.short { out.append("short "); }
                dis_hex(out, x);
            }
        } else if v.kind == VK_MEM {
            let bcst = pf.b != 0 && pf.rtype == RT_EVEX && sp.bsize != 0;
            // (A broadcast's size is its element's alone: ndisasm writes
            // "qword dword [rax]{1to2}", which nasm does not take.)
            if !bcst {
                if ps == 1 { out.append("byte "); }
                if ps == 2 { out.append("word "); }
                if ps == 4 { out.append("dword "); }
                if ps == 8 { out.append("qword "); }
                if ps == 16 { out.append("tword "); }
            }
            if bcst {
                if sp.bsize == 16 { out.append("word "); } else if sp.bsize == 32 { out.append("dword "); } else { out.append("qword "); }
            } else {
                if ps == 32 { out.append("oword "); }
                if ps == 64 { out.append("yword "); }
                if ps == 128 { out.append("zword "); }
            }
            if sp.far { out.append("far "); }
            if sp.near { out.append("near "); }
            out.push('[');
            if pf.segover >= 0 { format(out, seg_names[pf.segover], ":"); }
            var started = false;
            let ar = v.asize;
            // A displacement nasm would make smaller (or leave out) says
            // its size: [byte rbp+0x0] is not [rbp+0x0]'s 8B 45 00 but
            // the same, [dword rax+0x10] keeps a dword (ndisasm does not
            // say it).
            if v.base >= 0 && !v.rip {
                let canon = dis_disp_canon(v, ins.shift);
                if canon != v.dsize {
                    out.append(if v.dsize == 8 { "byte " } else if v.dsize == 16 { "word " } else { "dword " });
                }
            }
            // An index alone at a scale of 1 or 2, which nasm would make a
            // base ([rax*2] is [rax+rax]): nosplit.
            if v.base < 0 && v.index >= 0 && v.xrc == RC_GPR && (v.scale == 1 || v.scale == 2) && ar != 16 { out.append("nosplit "); }
            if v.base >= 0 {
                dis_reg_name(out, RC_GPR, v.base, ar, false);
                started = true;
            }
            if v.index >= 0 {
                if started { out.push('+'); }
                if v.xrc == RC_GPR { dis_reg_name(out, RC_GPR, v.index, ar, false); } else { dis_reg_name(out, v.xrc, v.index, 0, false); }
                if v.scale > 1 { format(out, "*", v.scale); }
                started = true;
            }
            if v.dsize != 0 {
                let defdisp = if ar == 16 { 16 } else { 32 };
                let nasize = (64 - ar) as! u64;
                var offs = v.disp;
                if v.rip {
                    offs = ((offs + addr + total) << nasize) >> nasize;
                    offs = (offs as! u64 << nasize >> nasize) as! i64;
                }
                let do_sign = started;
                let do_sext = do_sign || v.dsize < ar;
                var o = if do_sext { (offs << nasize) >> nasize } else { (offs as! u64 << nasize >> nasize) as! i64 };
                if v.rip { o = offs; }
                if v.rip { out.append("rel "); } else if !started && bits == 64 { out.append("abs "); }
                if v.dsize != defdisp || (!started && ar != bits) {
                    if v.dsize == 16 { out.append("word "); } else if v.dsize == 32 { out.append("dword "); } else if v.dsize == 64 { out.append("qword "); }
                }
                if do_sign {
                    if o < 0 { out.push('-'); o = -o; } else { out.push('+'); }
                }
                if v.rip {
                    if !dis_label(out, o, labels) {
                        if source { dis_self(out, v.disp + total); } else { dis_hex(out, o); }
                    }
                } else {
                    dis_hex(out, o);
                }
            }
            out.push(']');
            if bcst { format(out, "{1to", sp.size / sp.bsize, "}"); }
            if sp.mask && pf.aaa != 0 {
                format(out, "{k", pf.aaa, "}");
                if sp.z && pf.z != 0 { out.append("{z}"); }
            }
        }
    }
}

// dis_self writes an address d bytes from the instruction's start as nasm
// writes it, $+d or $-d.
fn dis_self(out: u8[>..]&, d: i64) {
    out.push('$');
    if d < 0 {
        out.push('-');
        dis_hex(out, -d);
    } else {
        out.push('+');
        dis_hex(out, d);
    }
}

// dis_has_short reports whether a mnemonic has a short form as well as its
// near one: JMP and the conditional jumps.
fn dis_has_short(m: const u8[:]) -> bool {
    if m == "JMP" { return true; }
    if m.len < 2 || m[0] != 'J' { return false; }
    for c in cond_codes { if c.name == m[1..] { return true; } }
    return false;
}

// dis_disp_canon is the displacement size nasm gives a memory operand with
// a base register (its process_ea): none for 0 but off bp, rbp, r13 (and
// 16-bit [bp]), a byte where the value fits one (EVEX's compressed by N),
// else the address size's.
fn dis_disp_canon(v: const DVal&, shift: i64) -> i64 {
    let bp = if v.asize == 16 { v.base == 5 && v.index < 0 } else { v.base & 7 == 5 };
    if v.disp == 0 && !bp { return 0; }
    let unit = 1 << shift;
    if v.disp % unit == 0 && (v.disp >> shift) >= -128 && (v.disp >> shift) <= 127 { return 8; }
    return if v.asize == 16 { 16 } else { 32 };
}

// dis_label writes the label of address a when labels has it (Lhex), and
// reports whether it did.
fn dis_label(out: u8[>..]&, a: i64, labels: const i64[:]) -> bool {
    var lo = 0;
    var hi = labels.len;
    while lo < hi {
        let mid = (lo + hi) / 2;
        if labels[mid] < a { lo = mid + 1; } else { hi = mid; }
    }
    if lo >= labels.len || labels[lo] != a { return false; }
    dis_label_name(out, a);
    return true;
}

// dis_label_name writes the name of the label of address a: L and its
// eight (or more) hexadecimal digits.
fn dis_label_name(out: u8[>..]&, a: i64) {
    out.push('L');
    var digits = 8;
    while digits < 16 && (a as! u64 >> ((4 * digits) as! u64)) != 0 { digits++; }
    var k = digits - 1;
    while k >= 0 {
        out.push(HEX_DIGITS[((a as! u64 >> ((4 * k) as! u64)) & 15) as! i64]);
        k--;
    }
}

// ---------------------------------------------------------------------------
// Disassembling
// ---------------------------------------------------------------------------

// What a Dis's target is: none, a relative branch's or call's, a
// RIP-relative operand's address.
let DT_NONE = 0;
let DT_BRANCH = 1;
let DT_MEM = 2;

// A Dis is an instruction as disassemble decodes it: its length (at least
// one byte, but for no bytes), whether it is an instruction (false: its
// first byte as data, db or a prefix's name, as ndisasm writes a byte no
// form explains), what its target is and the target, and its text.
struct Dis {
    len:    i64       = 0,
    ok:     bool      = false,
    tkind:  i64       = DT_NONE,
    target: i64       = 0,
    text:   u8[..240] = "",
    // For a program (disassemble_source): false where the instruction is
    // written as data (its text a comment), its text not assembling to
    // its bytes.
    exact:  bool      = true,
}

// dis_nprefix is how many prefixes a decoded instruction is written with
// (ndisasm takes the form that needs the fewest).
fn dis_nprefix(ins: const DInsn&) -> i64 {
    var n = 0;
    if ins.p_wait { n++; }
    if ins.p_seg >= 0 { n++; }
    if ins.p_asize != 0 { n++; }
    if ins.p_lock { n++; }
    if ins.p_osize != 0 { n++; }
    if ins.p_rep != 0 { n++; }
    if ins.p_enc == PE_VEX || ins.p_enc == PE_VEX3 { n++; }
    return n;
}

// disassemble decodes the instruction at the start of code, at address
// addr, in a mode (BITS16, BITS32, BITS64), as ndisasm writes it: a
// branch's target, and a RIP-relative operand's, as its address.
fn disassemble(code: const u8[:], mode: Mode, addr: i64) -> Dis { return dis_decode(code, mode, addr, [], false); }

// disassemble_source decodes it for a program to assemble: a branch's
// target (or a RIP-relative operand's address) that labels (sorted) has is
// written as its label (dis_label_name), any other as where it is from the
// instruction ($+0x20), as nasm assembles it the same wherever the code
// goes.
fn disassemble_source(code: const u8[:], mode: Mode, addr: i64, labels: const i64[:]) -> Dis {
    return dis_decode(code, mode, addr, labels, true);
}

// dis_decode decodes an instruction (see disassemble and
// disassemble_source).
fn dis_decode(code: const u8[:], mode: Mode, addr: i64, labels: const i64[:], source: bool) -> Dis {
    var r = Dis { .. };
    if code.len == 0 { return r; }
    if !dready { dis_build(); }
    let t = table();
    var pf = DPre { .. };
    var best = DInsn { .. };
    var found = false;
    var best_np = 1000;
    if dis_prefixes(pf, code, 0, mode) {
        let enc = if pf.rtype == RT_EVEX { DE_EVEX } else if pf.rtype == RT_VEX { if pf.xop { DE_XOP } else { DE_VEX } } else { DE_LEGACY };
        let key = dindex_key(enc, pf.map, code[pf.at]);
        let first = dindex[key];
        let maxlen = 15 + (if pf.wait { 1 } else { 0 });
        // The forms ndisasm takes; then, where none decodes the bytes, the
        // late ones. The forms as good as the best (as few prefixes) are
        // kept: where there are several, or the best is a flipped form
        // with two registers, the text the assembler takes back to these
        // bytes decides.
        var ties: i64[..8] = [];
        for late in [false, true] {
            if found { break; }
            var di = first;
            while di >= 0 {
                var cand = DInsn { .. };
                if dforms[di].late == late && dis_match(cand, di, t[dforms[di].k], code, pf, mode) && pf.at + cand.len <= maxlen {
                    let np = dis_nprefix(cand);
                    if np < best_np {
                        best = cand;
                        best_np = np;
                        found = true;
                        ties.clear();
                    }
                    // (A tie of another mnemonic: the same mnemonic's text
                    // is the same.)
                    if np == best_np && ties.len < ties.cap {
                        var other = ties.len == 0;
                        for &q in ties { if t[dforms[q].k].mnemonic != t[dforms[di].k].mnemonic { other = true; } }
                        if other { ties.push(di); }
                    }
                    // (A BESTDIS form that matches ends the search.)
                    if dforms[di].best { break; }
                }
                di = dforms[di].next;
            }
        }
        let bd = &dforms[if found { best.df } else { 0 }];
        // (A late form that decodes the bytes too, for an overlapping best:
        // its text may be the one the assembler takes back.)
        var alt = false;
        if found && ties.len <= 1 && dlate[key] && (if best.memop { bd.overlap_mem } else { bd.overlap_reg || bd.flip }) {
            var di = first;
            while di >= 0 && !alt {
                let d = &dforms[di];
                if d.late && !d.obsolete && !d.alias {
                    var cand = DInsn { .. };
                    if dis_match(cand, di, t[d.k], code, pf, mode) && cand.len == best.len { alt = true; }
                }
                di = d.next;
            }
        }
        // (A late best, none other decoding the bytes, is checked too: a
        // late form's text may be an earlier one's.)
        if found && (ties.len > 1 || alt || (bd.late && !bd.alias)) {
            let len = pf.at + best.len;
            if !dis_verify(best, pf, code[..len], mode) {
                // The others as good, then the late ones (but obsolete or
                // undocumented ones, which share their bytes with others):
                // the first whose text is these bytes.
                var done = false;
                for &di in ties {
                    if done { break; }
                    if di == best.df { continue; }
                    var cand = DInsn { .. };
                    if dis_match(cand, di, t[dforms[di].k], code, pf, mode) && pf.at + cand.len == best.len + pf.at &&
                       dis_verify(cand, pf, code[..len], mode) {
                        best = cand;
                        done = true;
                    }
                }
                var di = first;
                while di >= 0 && !done {
                    let d = &dforms[di];
                    if d.late && !d.obsolete && !d.alias && di != best.df {
                        var cand = DInsn { .. };
                        if dis_match(cand, di, t[d.k], code, pf, mode) && cand.len == best.len && dis_verify(cand, pf, code[..len], mode) {
                            best = cand;
                            done = true;
                        }
                    }
                    di = dforms[di].next;
                }
            }
        }
    }
    if found {
        // An immediate wider than its value needs, which nasm would make
        // shorter (C7 for a 64-bit mov of a small number, 81 for an add of
        // a byte's): where the text gives other bytes, strict keeps it.
        var wide = false;
        for k in best.nops {
            let v = &best.ops[k];
            if v.kind == VK_IMM && !v.rel && v.isize >= 16 && dforms[best.df].specs[k].kind == DK_IMM {
                let half = if v.isize == 64 { 32 } else { 8 };
                if dis_sext(v.imm, half) == v.imm || (v.isize == 64 && v.imm >= 0 && v.imm < 0x100000000) ||
                   (v.isize == 32 && best.osize == 64 && v.imm >= 0) {
                    wide = true;
                }
            }
        }
        if wide {
            let len = pf.at + best.len;
            if !dis_verify(best, pf, code[..len], mode) {
                var st = best;
                st.strict = true;
                if dis_verify(st, pf, code[..len], mode) { best.strict = true; }
            }
        }
        // {evex} where the text alone would be VEX: dropped where the text
        // alone is these bytes (a mask register operand, a form nasm takes
        // as EVEX by default).
        if best.p_enc == PE_EVEX {
            var plain = best;
            plain.p_enc = 0;
            if dis_verify(plain, pf, code[..pf.at + best.len], mode) { best.p_enc = 0; }
        }
        let total = pf.at + best.len;
        var s: u8[>..] = [];
        dis_text(s, best, pf, addr, total, mode, labels, source);
        // For a program, the text must be these bytes: where it is not
        // (an encoding nasm writes otherwise: 8B for a move between
        // registers, prefixes in another order or repeated, FF /6 for a
        // push), the bytes as data, the instruction as a comment.
        if source && !dis_verify(best, pf, code[..total], mode) {
            var d: u8[>..] = [];
            d.append("db ");
            for i in total {
                if i > 0 { d.push(','); }
                d.append("0x");
                push_hex(d, code[i], 2);
            }
            format(d, " ; ", s);
            s.clear();
            s.append(d);
            r.exact = false;
        }
        r.len = total;
        r.ok = true;
        r.text.append(s[..if s.len > r.text.cap { r.text.cap } else { s.len }]);
        for k in best.nops {
            let v = &best.ops[k];
            if v.kind == VK_IMM && v.rel {
                r.tkind = DT_BRANCH;
                r.target = dis_mask(v.imm + addr + total, v.asize);
            } else if v.kind == VK_MEM && v.rip {
                r.tkind = DT_MEM;
                r.target = dis_mask(v.disp + addr + total, v.asize);
            }
        }
        return r;
    }
    // A byte no form explains: a prefix's name, or data.
    let b = code[0] as i64;
    r.len = 1;
    var s: u8[>..] = [];
    if b == 0xF2 { s.append("repne"); }
    else if b == 0xF3 { s.append("rep"); }
    else if b == 0x9B { s.append("wait"); }
    else if b == 0xF0 { s.append("lock"); }
    else if b == 0x2E { s.append("cs"); }
    else if b == 0x36 { s.append("ss"); }
    else if b == 0x3E { s.append("ds"); }
    else if b == 0x26 { s.append("es"); }
    else if b == 0x64 { s.append("fs"); }
    else if b == 0x65 { s.append("gs"); }
    else if b == 0x66 { s.append(if mode == BITS16 { "o32" } else { "o16" }); }
    else if b == 0x67 { s.append(if mode == BITS32 { "a16" } else { "a32" }); }
    else {
        s.append("db 0x");
        push_hex(s, b, 2);
    }
    r.text.append(s);
    return r;
}

// dis_verify reports whether a decoded instruction's text (as a program
// writes it, its targets from $) assembles to its bytes.
fn dis_verify(ins: const DInsn&, pf: const DPre&, bytes: const u8[:], mode: i64) -> bool {
    var s: u8[>..] = [];
    dis_text(s, ins, pf, 0, bytes.len, mode, [], true);
    let b, err = assemble_mode(s, mode);
    return err.len == 0 && b == bytes;
}

// dis_mask is v's low bits bits (zero-extended), all of them for 64.
fn dis_mask(v: i64, bits: i64) -> i64 {
    if bits >= 64 || bits <= 0 { return v; }
    return v & ((1 << bits) - 1);
}

// disassemble_all decodes code from its start to its end, at address
// origin, into out.
fn disassemble_all(out: Dis[>..]&, code: const u8[:], mode: Mode, origin: i64) {
    var at = 0;
    while at < code.len {
        let d = disassemble(code[at..], mode, origin + at);
        out.push(d);
        at += if d.len > 0 { d.len } else { 1 };
    }
}

// The ways disassembly_text writes a disassembly.
let DIS_LISTING = 0;    // ndisasm's: address, bytes, instruction
let DIS_LABELS = 1;     // the same, with a label line before each instruction a branch in the code goes to, and the branches to it naming it
let DIS_SOURCE = 2;     // a program to assemble: BITS, ORG, the labels and the instructions, a byte no form explains as data

// disassembly_text writes the disassembly of code, at address origin, in a
// mode, to out, in one of the DIS_ ways.
fn disassembly_text(out: u8[>..]&, code: const u8[:], mode: Mode, origin: i64, how: i64) {
    var labels: i64[>..] = [];
    if how != DIS_LISTING {
        // The instructions' starts, and the targets in the code that are
        // one.
        var starts: i64[>..] = [];
        var targets: i64[>..] = [];
        var at = 0;
        while at < code.len {
            let d = disassemble(code[at..], mode, origin + at);
            starts.push(origin + at);
            if d.tkind != DT_NONE && d.target >= origin && d.target < origin + code.len { targets.push(d.target); }
            at += if d.len > 0 { d.len } else { 1 };
        }
        sort(targets) { a, b => a < b };
        var j = 0;
        for t in targets {
            while j < starts.len && starts[j] < t { j++; }
            if j < starts.len && starts[j] == t && (labels.len == 0 || labels[labels.len - 1] != t) { labels.push(t); }
        }
    }
    if how == DIS_SOURCE {
        format(out, "bits ", mode, "\n");
        if origin != 0 {
            out.append("org ");
            dis_hex(out, origin);
            out.push('\n');
        }
    }
    var at = 0;
    var li = 0;
    while at < code.len {
        let d = if how == DIS_SOURCE { disassemble_source(code[at..], mode, origin + at, labels) }
                else { dis_decode(code[at..], mode, origin + at, labels, false) };
        let n = if d.len > 0 { d.len } else { 1 };
        let addr = origin + at;
        while li < labels.len && labels[li] < addr { li++; }
        if li < labels.len && labels[li] == addr {
            dis_label_name(out, addr);
            out.append(":\n");
        }
        if how == DIS_SOURCE {
            format(out, "    ", d.text, "\n");
        } else {
            // ndisasm's: the address, up to eight bytes, the text; the
            // rest of the bytes on lines of their own, after a '-' under
            // the address's end.
            let a0 = out.len;
            format_hex_upper(out, addr, 8);
            out.append("  ");
            let width = out.len - a0;
            var k = 0;
            while k < n && k < 8 {
                format_hex_upper(out, code[at + k], 2);
                k++;
            }
            out.push_n(' ', (8 - k) * 2);
            format(out, "  ", d.text, "\n");
            while k < n {
                out.push_n(' ', width - 1);
                out.push('-');
                var c = 0;
                while k < n && c < 8 {
                    format_hex_upper(out, code[at + k], 2);
                    k++;
                    c++;
                }
                out.push('\n');
            }
        }
        at += n;
    }
}

// format_hex_upper writes v in upper-case hexadecimal, at least width
// digits.
fn format_hex_upper(out: u8[>..]&, v: i64, width: i64) {
    let u = v as! u64;
    var digits = 1;
    while digits < 16 && (u >> ((4 * digits) as! u64)) != 0 { digits++; }
    if digits < width { digits = width; }
    var k = digits - 1;
    while k >= 0 {
        let d = ((u >> ((4 * k) as! u64)) & 15) as! i64;
        out.push("0123456789ABCDEF"[d]);
        k--;
    }
}

// dis_form_count is how many forms the decoder takes, and how many it does
// not that it could (for the tests).
fn dis_form_count() -> i64, i64 {
    if !dready { dis_build(); }
    return dforms.len, dskipped;
}
