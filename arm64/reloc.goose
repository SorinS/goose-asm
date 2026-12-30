// arm64.reloc: operands whose value is an address, and the relocations an
// object keeps for them (ELF for the Arm 64-bit Architecture, AAELF64).
//
// A PC-relative operand (a branch's target, adr's, a literal load's) is a
// number, which is the offset itself, or an address: a label, '.', a
// symbol, plus or minus a number. In a flat image every address is known
// after the first pass. In an object, a target in another section, a
// global symbol or one no statement defines leaves the field 0 and asks
// for a relocation, as GNU as and llvm-mc do; adrp's page and the low 12
// bits of an address (":lo12:sym") always do, since they depend on where
// the linker puts the section.

namespace arm64;

import std;

// The relocation types an object uses.
let R_AARCH64_ABS64 = 257;
let R_AARCH64_ABS32 = 258;
let R_AARCH64_ABS16 = 259;
let R_AARCH64_PREL64 = 260;
let R_AARCH64_PREL32 = 261;
let R_AARCH64_PREL16 = 262;
let R_AARCH64_MOVW_UABS_G0 = 263;
let R_AARCH64_MOVW_UABS_G0_NC = 264;
let R_AARCH64_MOVW_UABS_G1 = 265;
let R_AARCH64_MOVW_UABS_G1_NC = 266;
let R_AARCH64_MOVW_UABS_G2 = 267;
let R_AARCH64_MOVW_UABS_G2_NC = 268;
let R_AARCH64_MOVW_UABS_G3 = 269;
let R_AARCH64_LD_PREL_LO19 = 273;
let R_AARCH64_ADR_PREL_LO21 = 274;
let R_AARCH64_ADR_PREL_PG_HI21 = 275;
let R_AARCH64_ADD_ABS_LO12_NC = 277;
let R_AARCH64_LDST8_ABS_LO12_NC = 278;
let R_AARCH64_TSTBR14 = 279;
let R_AARCH64_CONDBR19 = 280;
let R_AARCH64_JUMP26 = 282;
let R_AARCH64_CALL26 = 283;
let R_AARCH64_LDST16_ABS_LO12_NC = 284;
let R_AARCH64_LDST32_ABS_LO12_NC = 285;
let R_AARCH64_LDST64_ABS_LO12_NC = 286;
let R_AARCH64_LDST128_ABS_LO12_NC = 299;
let R_AARCH64_ADR_GOT_PAGE = 311;
let R_AARCH64_LD64_GOT_LO12_NC = 312;

// A Fixup is the relocation a statement asks for: its type, the symbol
// (sym >= 0) or section (sym < 0) it is against, and the addend; at, its
// offset in the statement's bytes. typ 0 is none.
struct Fixup {
    typ:    i64 = 0,
    sym:    i64 = -1,
    sect:   i64 = SECT_ABS,
    addend: i64 = 0,
    at:     i64 = 0,
}

// The relocation the instruction being encoded asks for (at most one).
var cur_fix = Fixup { .. };

// needs_reloc says whether an object must relocate a reference to v from
// the current section: v is in another section, or relative to a global,
// weak or undefined symbol.
fn needs_reloc(v: Val) -> bool {
    if v.sect != cur_sect { return true; }
    if v.sym >= 0 {
        let s = symtab.syms[v.sym];
        // (In Mach-O a global symbol is not preempted: a reference within
        // its section is resolved, as llvm-mc resolves it.)
        if (s.global && !macho_mode) || s.weak || !s.defined { return true; }
    }
    return false;
}

// What the relocations need to know of each section: whether it is
// mergeable, thread-local, in a COMDAT group (set as sections are made).
let SB_MERGE = 1;
let SB_TLS = 2;
let SB_COMDAT = 4;
var sect_bits: i64[>..];

// ask_fix records the relocation of type t for v: against v's symbol when
// GNU as keeps one (the addend is then v's offset from it), else against
// v's section (the addend is the address in it). GNU as keeps the symbol
// of a global, weak or undefined one; of a GOT entry, which is the
// symbol's; of a mergeable section with an addend, as the linker may move
// what it points into; of a COMDAT section from outside it (but a .L
// name's).
fn ask_fix(t: i64, v: Val) {
    var f = Fixup { typ: t };
    let got = t == R_AARCH64_ADR_GOT_PAGE || t == R_AARCH64_LD64_GOT_LO12_NC;
    if v.sym >= 0 {
        let s = symtab.syms[v.sym];
        let bits = if s.defined && s.sect >= 0 && s.sect < sect_bits.len { sect_bits[s.sect] } else { 0 };
        let addend = if s.defined { v.off - s.value } else { v.off };
        let named = emits_name(sym_name(v.sym));
        if s.global || s.weak || !s.defined || (got && named) || ((bits & SB_MERGE) != 0 && addend != 0) ||
           ((bits & SB_COMDAT) != 0 && s.sect != cur_sect && named) {
            f.sym = v.sym;
            f.addend = addend;
            cur_fix = f;
            return;
        }
    }
    f.sect = v.sect;
    f.addend = v.off;
    cur_fix = f;
}

// undef_error is the error for a reference to a symbol no statement
// defines, outside an object.
fn undef_error(v: Val) -> u8[>..] {
    var e: u8[>..] = [];
    if v.sym >= 0 {
        format(e, "undefined symbol ", quoted(sym_name(v.sym)));
    } else {
        e.append("undefined symbol");
    }
    return e;
}

// abs_addr is v's address in a flat image (every section placed).
fn abs_addr(v: Val) -> i64 {
    if v.sect >= 0 && v.sect < sect_base.len { return sect_base[v.sect] + v.off; }
    return v.off;
}

fn cur_addr() -> i64 {
    if cur_sect >= 0 && cur_sect < sect_base.len { return sect_base[cur_sect] + cur_pc; }
    return cur_pc;
}

// target_offset reads a PC-relative operand: the byte offset from the
// instruction to its target. In an object, a target the assembler cannot
// resolve asks for a relocation of type t and reads as 0.
fn target_offset(s: const u8[:], t: i64) -> i64, u8[>..] {
    let v, err = parse_value(s);
    if err.len > 0 { return 0, err; }
    if v.unknown && cur_pass == 1 { return 0, err; }
    if is_abs(v) { return v.off, err; }
    if v.pcrel {
        var e: u8[>..] = [];
        e.append("a PC-relative target cannot be an address less '.'");
        return 0, e;
    }
    if cur_obj {
        if needs_reloc(v) {
            ask_fix(t, v);
            return 0, err;
        }
        return v.off - cur_pc, err;
    }
    if v.sect == SECT_UNDEF { return 0, undef_error(v); }
    if v.sect == cur_sect { return v.off - cur_pc, err; }
    return abs_addr(v) - cur_addr(), err;
}

// A relocation operator before an operand: :lo12:, :got:, :got_lo12:,
// :abs_g0: and the other MOVW groups. split_modifier gives its name (empty
// for none) and the expression after it.
fn split_modifier(s: const u8[:]) -> u8[..32], const u8[:] {
    var t = trim(s);
    if t.len > 0 && t[0] == '#' { t = trim(t[1..]); }
    var name: u8[..32] = [];
    if t.len < 2 || t[0] != ':' { return name, t; }
    var i = 1;
    while i < t.len && t[i] != ':' { i += 1; }
    if i >= t.len { return name, t; }
    for c in t[1..i] {
        if name.len == 31 { break; }
        name.push(lower_byte(c));
    }
    return name, trim(t[i + 1..]);
}

fn has_modifier(s: const u8[:]) -> bool {
    let name, rest = split_modifier(s);
    return name.len > 0;
}

// lo12_value reads ":lo12:expr" (or ":got_lo12:expr"), the low 12 bits of
// an address, of which the instruction takes bits from scale_log2 up: an
// add (t ADD_ABS_LO12_NC) or a load or store of 2^scale_log2 bytes (t one of
// the LDST*_ABS_LO12_NC). In an object it asks for the relocation and reads
// as 0; in a flat image it is the address's low bits, which must be aligned
// to the access.
fn lo12_value(s: const u8[:], t: i64, scale_log2: i64) -> i64, u8[>..] {
    let name, expr = split_modifier(s);
    var err: u8[>..] = [];
    let got = name == "got_lo12";
    if name != "lo12" && !got {
        format(err, "relocation operator :", name, ": is not one this instruction takes");
        return 0, err;
    }
    if got && t != R_AARCH64_LDST64_ABS_LO12_NC {
        err.append(":got_lo12: is for a 64-bit load");
        return 0, err;
    }
    let v, e = eval_expr(expr);
    if e.len > 0 { return 0, e; }
    if v.unknown && cur_pass == 1 { return 0, err; }
    if v.pcrel {
        err.append(":lo12: of a PC-relative value");
        return 0, err;
    }
    if cur_obj && (got || !is_abs(v)) {
        ask_fix(if got { R_AARCH64_LD64_GOT_LO12_NC } else { t }, v);
        return 0, err;
    }
    if got {
        err.append(":got_lo12: needs an object (-f elf)");
        return 0, err;
    }
    if v.sect == SECT_UNDEF { return 0, undef_error(v); }
    let a = abs_addr(v) & 0xfff;
    if a & ((1 << scale_log2) - 1) != 0 {
        format(err, ":lo12: value ", a, " is not a multiple of ", 1 << scale_log2);
        return 0, err;
    }
    return a >> scale_log2, err;
}

// page_offset reads adrp's operand: the distance in 4 KB pages from the
// instruction's page to the target's. A number is the distance in bytes,
// a multiple of 4096. ":got:sym" is the page of the symbol's GOT entry,
// which only an object has.
fn page_offset(s: const u8[:]) -> i64, u8[>..] {
    let name, expr = split_modifier(s);
    var err: u8[>..] = [];
    if name.len > 0 && name != "got" && name != "pg_hi21" {
        format(err, "relocation operator :", name, ": is not one adrp takes");
        return 0, err;
    }
    let v, e = eval_expr(expr);
    if e.len > 0 { return 0, e; }
    if v.unknown && cur_pass == 1 { return 0, err; }
    if is_abs(v) && name.len == 0 {
        if v.off % 4096 != 0 {
            format(err, "adrp offset ", v.off, " must be a multiple of 4096");
            return 0, err;
        }
        return v.off >> 12, err;
    }
    if v.pcrel {
        err.append("adrp of a PC-relative value");
        return 0, err;
    }
    if cur_obj {
        ask_fix(if name == "got" { R_AARCH64_ADR_GOT_PAGE } else { R_AARCH64_ADR_PREL_PG_HI21 }, v);
        return 0, err;
    }
    if name == "got" {
        err.append(":got: needs an object (-f elf)");
        return 0, err;
    }
    if v.sect == SECT_UNDEF { return 0, undef_error(v); }
    return (abs_addr(v) >> 12) - (cur_addr() >> 12), err;
}

// movw_value reads a move-wide immediate written with a MOVW operator,
// ":abs_g0:" to ":abs_g3:" and their _nc forms: the 16 bits of the group,
// and the group (the shift, in 16-bit steps). In an object it asks for the
// relocation and reads as 0.
fn movw_value(s: const u8[:]) -> i64, i64, u8[>..] {
    let name, expr = split_modifier(s);
    var err: u8[>..] = [];
    var g = -1;
    var nc = false;
    var t = 0;
    if name == "abs_g0" { g = 0; t = R_AARCH64_MOVW_UABS_G0; }
    else if name == "abs_g0_nc" { g = 0; nc = true; t = R_AARCH64_MOVW_UABS_G0_NC; }
    else if name == "abs_g1" { g = 1; t = R_AARCH64_MOVW_UABS_G1; }
    else if name == "abs_g1_nc" { g = 1; nc = true; t = R_AARCH64_MOVW_UABS_G1_NC; }
    else if name == "abs_g2" { g = 2; t = R_AARCH64_MOVW_UABS_G2; }
    else if name == "abs_g2_nc" { g = 2; nc = true; t = R_AARCH64_MOVW_UABS_G2_NC; }
    else if name == "abs_g3" { g = 3; t = R_AARCH64_MOVW_UABS_G3; }
    if g < 0 {
        format(err, "relocation operator :", name, ": is not one a move-wide instruction takes");
        return 0, 0, err;
    }
    let v, e = eval_expr(expr);
    if e.len > 0 { return 0, 0, e; }
    if v.unknown && cur_pass == 1 { return 0, g, err; }
    if v.pcrel {
        err.append("a MOVW operator on a PC-relative value");
        return 0, 0, err;
    }
    if cur_obj && !is_abs(v) {
        ask_fix(t, v);
        return 0, g, err;
    }
    if v.sect == SECT_UNDEF { return 0, 0, undef_error(v); }
    let a = if is_abs(v) { v.off } else { abs_addr(v) };
    let u = a as! u64;
    if !nc && g < 3 && (u >> ((g + 1) * 16)) != 0 {
        format(err, "value ", a, " does not fit :", name, ":");
        return 0, 0, err;
    }
    return ((u >> (g * 16)) & 0xffff) as i64, g, err;
}
