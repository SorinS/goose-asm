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
//
// The relocation operators are GNU as's (reloc_ops): each names the
// relocation it asks for in adr, adrp, a literal load, add, a load or
// store of each size and a move-wide, where it is taken there.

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
let R_AARCH64_MOVW_PREL_G0 = 287;
let R_AARCH64_MOVW_PREL_G3 = 293;
let R_AARCH64_MOVW_GOTOFF_G0 = 300;
let R_AARCH64_MOVW_GOTOFF_G3 = 306;
let R_AARCH64_GOT_LD_PREL19 = 309;
let R_AARCH64_LD64_GOTPAGE_LO15 = 313;
let R_AARCH64_TLS_FIRST = 512;      // the TLS relocations: TLSGD, TLSLD, TLSIE, TLSLE, TLSDESC
let R_AARCH64_TLS_LAST = 575;
let R_AARCH64_TLSLE_ADD_TPREL_HI12 = 549;
let R_AARCH64_TLSDESC_CALL = 569;

// The relocations of Apple's @TLVPPAGE and @TLVPPAGEOFF, which only a
// Mach-O object has (ARM64_RELOC_TLVP_LOAD_PAGE21 and _PAGEOFF12).
let R_MACHO_TLVP_PAGE21 = 0x10008;
let R_MACHO_TLVP_PAGEOFF12 = 0x10009;

// is_got_reloc and is_tls_reloc say whether a relocation is of a GOT entry
// (which is its symbol's) or thread-local; GNU as keeps either against its
// symbol, a .L one too.
fn is_got_reloc(t: i64) -> bool { (t >= R_AARCH64_MOVW_GOTOFF_G0 && t <= R_AARCH64_MOVW_GOTOFF_G3) || (t >= R_AARCH64_GOT_LD_PREL19 && t <= R_AARCH64_LD64_GOTPAGE_LO15) }
fn is_tls_reloc(t: i64) -> bool { t >= R_AARCH64_TLS_FIRST && t <= R_AARCH64_TLS_LAST }
fn is_prel_movw(t: i64) -> bool { t >= R_AARCH64_MOVW_PREL_G0 && t <= R_AARCH64_MOVW_PREL_G3 }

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
        // In Mach-O with .subsections_via_symbols, as llvm-mc does: a
        // reference to a symbol of another atom (the linker may move it).
        if macho_mode && macho_subsections && cur_pass == 2 && !v.pcrel && emits_name(sym_name(v.sym)) &&
           v.sym != atom_at(cur_sect, cur_pc) {
            return true;
        }
    }
    return false;
}

// What the relocations need to know of each section: whether it is
// mergeable, thread-local, in a COMDAT group (set as sections are made).
let SB_MERGE = 1;
let SB_TLS = 2;
let SB_COMDAT = 4;
let SB_LITERAL = 8;     // a Mach-O section atomized by its contents (is_literal_type)
var sect_bits: i64[>..];

// ask_fix records the relocation of type t for v: against v's symbol when
// GNU as keeps one (the addend is then v's offset from it), else against
// v's section (the addend is the address in it). GNU as keeps the symbol
// of a global, weak or undefined one; of a GOT entry, which is the
// symbol's, and of a thread-local relocation or symbol (a .L one too, which
// then goes into the object); of a mergeable section with an addend, as
// the linker may move what it points into; of a COMDAT section from
// outside it (but a .L name's). A thread-local relocation makes its symbol
// STT_TLS.
fn ask_fix(t: i64, v: Val) {
    var f = Fixup { typ: t };
    let tls = is_tls_reloc(t);
    if v.sym >= 0 {
        if tls { symtab.syms[v.sym].tls = true; }
        let s = symtab.syms[v.sym];
        let bits = if s.defined && s.sect >= 0 && s.sect < sect_bits.len { sect_bits[s.sect] } else { 0 };
        let addend = if s.defined { v.off - s.value } else { v.off };
        let named = emits_name(sym_name(v.sym));
        // (a Mach-O object names a .L target by the symbol before it, but in
        // a section atomized by its contents, as llvm-mc does)
        if s.global || s.weak || !s.defined || (is_got_reloc(t) && (named || !macho_mode)) || tls || (bits & SB_TLS) != 0 ||
           ((bits & SB_MERGE) != 0 && addend != 0) || ((bits & SB_LITERAL) != 0 && !named) ||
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
    if has_modifier(s) { return op_target_offset(s, t); }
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
    if t.len >= 2 && t[0] != ':' { return apple_modifier(t); }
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

// apple_modifier reads Apple's relocation syntax, a variant after a
// symbol (sym@PAGE, sym@PAGEOFF, sym@GOTPAGE, sym@GOTPAGEOFF, sym@TLVPPAGE,
// sym@TLVPPAGEOFF, an addend before or after it): GNU's operator it stands
// for, and the expression (without the variant when it ends it; else the
// expression reader skips it). The expression reader takes the variant in
// a Mach-O object only.
fn apple_modifier(t: const u8[:]) -> u8[..32], const u8[:] {
    var name: u8[..32] = [];
    var at = 1;
    while at < t.len && !(t[at] == '@' && (is_name_byte(t[at - 1]) || t[at - 1] == ')') && at + 1 < t.len && ascii::is_alpha(t[at + 1])) {
        if t[at] == '"' || t[at] == '\'' { return name, t; }
        at += 1;
    }
    if at >= t.len { return name, t; }
    var j = at + 1;
    while j < t.len && is_name_byte(t[j]) { j += 1; }
    let v = low(t[at + 1..j]);
    if v == "page" { name.append("pg_hi21"); }
    else if v == "pageoff" { name.append("lo12"); }
    else if v == "gotpage" { name.append("got"); }
    else if v == "gotpageoff" { name.append("got_lo12"); }
    else if v == "tlvppage" { name.append("tlvppage"); }
    else if v == "tlvppageoff" { name.append("tlvppageoff"); }
    else {
        name.push('@');
        for c in v {
            if name.len < 31 { name.push(c); }
        }
    }
    // (in an ELF object the expression reader refuses the variant)
    if trim(t[j..]).len == 0 && macho_mode { return name, trim(t[..at]); }
    return name, t;
}

fn has_modifier(s: const u8[:]) -> bool {
    let name, rest = split_modifier(s);
    return name.len > 0;
}

// A RelocOp is a relocation operator, as GNU as takes it: the relocation
// it asks for in adr, adrp, a literal load, add, a load or store of 1, 2, 4,
// 8 and 16 bytes, and a move-wide (0 where it is not taken); for a
// move-wide, its group (the shift, in 16-bit steps), whether movk refuses
// it (a checked one, which the linker may switch between movz and movn),
// and whether it is signed (movz or movn by the value's sign).
struct RelocOp {
    name:   const u8[:],
    adr:    i64,
    adrp:   i64,
    lit:    i64,
    add:    i64,
    ldst:   i64[5],
    movw:   i64,
    group:  i64,
    nok:    bool,
    signed: bool,
}

let reloc_ops: const RelocOp[59] = [
    RelocOp { "lo12", 0, 0, 0, 277, [278, 284, 285, 286, 299], 0, 0, false, false },
    RelocOp { "pg_hi21", 0, 275, 0, 0, [0, 0, 0, 0, 0], 0, 0, false, false },
    RelocOp { "pg_hi21_nc", 0, 276, 0, 0, [0, 0, 0, 0, 0], 0, 0, false, false },
    RelocOp { "abs_g0", 0, 0, 0, 0, [0, 0, 0, 0, 0], 263, 0, false, false },
    RelocOp { "abs_g0_nc", 0, 0, 0, 0, [0, 0, 0, 0, 0], 264, 0, false, false },
    RelocOp { "abs_g0_s", 0, 0, 0, 0, [0, 0, 0, 0, 0], 270, 0, true, true },
    RelocOp { "abs_g1", 0, 0, 0, 0, [0, 0, 0, 0, 0], 265, 1, false, false },
    RelocOp { "abs_g1_nc", 0, 0, 0, 0, [0, 0, 0, 0, 0], 266, 1, false, false },
    RelocOp { "abs_g1_s", 0, 0, 0, 0, [0, 0, 0, 0, 0], 271, 1, true, true },
    RelocOp { "abs_g2", 0, 0, 0, 0, [0, 0, 0, 0, 0], 267, 2, false, false },
    RelocOp { "abs_g2_nc", 0, 0, 0, 0, [0, 0, 0, 0, 0], 268, 2, false, false },
    RelocOp { "abs_g2_s", 0, 0, 0, 0, [0, 0, 0, 0, 0], 272, 2, true, true },
    RelocOp { "abs_g3", 0, 0, 0, 0, [0, 0, 0, 0, 0], 269, 3, false, false },
    RelocOp { "prel_g0", 0, 0, 0, 0, [0, 0, 0, 0, 0], 287, 0, true, true },
    RelocOp { "prel_g0_nc", 0, 0, 0, 0, [0, 0, 0, 0, 0], 288, 0, false, false },
    RelocOp { "prel_g1", 0, 0, 0, 0, [0, 0, 0, 0, 0], 289, 1, true, true },
    RelocOp { "prel_g1_nc", 0, 0, 0, 0, [0, 0, 0, 0, 0], 290, 1, false, false },
    RelocOp { "prel_g2", 0, 0, 0, 0, [0, 0, 0, 0, 0], 291, 2, true, true },
    RelocOp { "prel_g2_nc", 0, 0, 0, 0, [0, 0, 0, 0, 0], 292, 2, false, false },
    RelocOp { "prel_g3", 0, 0, 0, 0, [0, 0, 0, 0, 0], 293, 3, true, true },
    RelocOp { "got", 0, 311, 309, 0, [0, 0, 0, 0, 0], 0, 0, false, false },
    RelocOp { "got_lo12", 0, 0, 0, 0, [0, 0, 0, 312, 0], 0, 0, false, false },
    RelocOp { "gotpage_lo15", 0, 0, 0, 0, [0, 0, 0, 313, 0], 0, 0, false, false },
    RelocOp { "gotoff_lo15", 0, 0, 0, 0, [0, 0, 0, 310, 0], 0, 0, false, false },
    RelocOp { "gotoff_g0_nc", 0, 0, 0, 0, [0, 0, 0, 0, 0], 301, 0, false, false },
    RelocOp { "gotoff_g1", 0, 0, 0, 0, [0, 0, 0, 0, 0], 302, 1, false, false },
    RelocOp { "gottprel", 0, 541, 543, 0, [0, 0, 0, 0, 0], 0, 0, false, false },
    RelocOp { "gottprel_lo12", 0, 0, 0, 0, [0, 0, 0, 542, 0], 0, 0, false, false },
    RelocOp { "gottprel_g0_nc", 0, 0, 0, 0, [0, 0, 0, 0, 0], 540, 0, false, false },
    RelocOp { "gottprel_g1", 0, 0, 0, 0, [0, 0, 0, 0, 0], 539, 1, false, false },
    RelocOp { "tlsgd", 512, 513, 0, 0, [0, 0, 0, 0, 0], 0, 0, false, false },
    RelocOp { "tlsgd_lo12", 0, 0, 0, 514, [0, 0, 0, 0, 0], 0, 0, false, false },
    RelocOp { "tlsgd_g0_nc", 0, 0, 0, 0, [0, 0, 0, 0, 0], 516, 0, false, false },
    RelocOp { "tlsgd_g1", 0, 0, 0, 0, [0, 0, 0, 0, 0], 515, 1, true, false },
    RelocOp { "tlsldm", 517, 518, 0, 0, [0, 0, 0, 0, 0], 0, 0, false, false },
    RelocOp { "tlsldm_lo12_nc", 0, 0, 0, 519, [0, 0, 0, 0, 0], 0, 0, false, false },
    RelocOp { "tlsdesc", 561, 562, 560, 0, [0, 0, 0, 0, 0], 0, 0, false, false },
    RelocOp { "tlsdesc_lo12", 0, 0, 0, 564, [0, 0, 0, 563, 0], 0, 0, false, false },
    RelocOp { "tlsdesc_off_g0_nc", 0, 0, 0, 0, [0, 0, 0, 0, 0], 566, 0, false, false },
    RelocOp { "tlsdesc_off_g1", 0, 0, 0, 0, [0, 0, 0, 0, 0], 565, 1, false, false },
    RelocOp { "dtprel_lo12", 0, 0, 0, 529, [531, 533, 535, 537, 0], 0, 0, false, false },
    RelocOp { "dtprel_lo12_nc", 0, 0, 0, 530, [532, 534, 536, 538, 0], 0, 0, false, false },
    RelocOp { "dtprel_hi12", 0, 0, 0, 528, [0, 0, 0, 0, 0], 0, 0, false, false },
    RelocOp { "dtprel_g0", 0, 0, 0, 0, [0, 0, 0, 0, 0], 526, 0, false, false },
    RelocOp { "dtprel_g0_nc", 0, 0, 0, 0, [0, 0, 0, 0, 0], 527, 0, false, false },
    RelocOp { "dtprel_g1", 0, 0, 0, 0, [0, 0, 0, 0, 0], 524, 1, false, false },
    RelocOp { "dtprel_g1_nc", 0, 0, 0, 0, [0, 0, 0, 0, 0], 525, 1, false, false },
    RelocOp { "dtprel_g2", 0, 0, 0, 0, [0, 0, 0, 0, 0], 523, 2, false, false },
    RelocOp { "tprel", 0, 0, 0, 550, [0, 0, 0, 0, 0], 0, 0, false, false },
    RelocOp { "tprel_lo12", 0, 0, 0, 550, [552, 554, 556, 558, 0], 0, 0, false, false },
    RelocOp { "tprel_hi12", 0, 0, 0, 549, [0, 0, 0, 0, 0], 0, 0, false, false },
    RelocOp { "tprel_lo12_nc", 0, 0, 0, 551, [553, 555, 557, 559, 0], 0, 0, false, false },
    RelocOp { "tprel_g0", 0, 0, 0, 0, [0, 0, 0, 0, 0], 547, 0, true, false },
    RelocOp { "tprel_g0_nc", 0, 0, 0, 0, [0, 0, 0, 0, 0], 548, 0, false, false },
    RelocOp { "tprel_g1", 0, 0, 0, 0, [0, 0, 0, 0, 0], 545, 1, true, false },
    RelocOp { "tprel_g1_nc", 0, 0, 0, 0, [0, 0, 0, 0, 0], 546, 1, false, false },
    RelocOp { "tprel_g2", 0, 0, 0, 0, [0, 0, 0, 0, 0], 544, 2, true, false },
    RelocOp { "tlvppage", 0, R_MACHO_TLVP_PAGE21, 0, 0, [0, 0, 0, 0, 0], 0, 0, false, false },
    RelocOp { "tlvppageoff", 0, 0, 0, 0, [0, 0, 0, R_MACHO_TLVP_PAGEOFF12, 0], 0, 0, false, false },
];

// find_reloc_op is the operator of that name (lower case), or -1.
fn find_reloc_op(name: const u8[:]) -> i64 {
    if name.len == 0 { return -1; }
    for &o, k in reloc_ops {
        if o.name == name { return k; }
    }
    return -1;
}

fn not_taken(name: const u8[:], what: const u8[:]) -> u8[>..] { str("relocation operator :", name, ": is not one ", what, " takes") }

// op_value reads an operator's expression, for relocation t in an object:
// the value, and whether it asked for the relocation (in the first pass a
// value not known yet reads as asked); an error for a value a relocation
// cannot be of, or that needs an object.
fn op_value(name: const u8[:], expr: const u8[:], t: i64) -> Val, bool, u8[>..] {
    let v, e = eval_expr(expr);
    if e.len > 0 { return v, false, e; }
    if v.unknown && cur_pass == 1 { return v, true, e; }
    if v.pcrel { return v, false, str(":", name, ": of a PC-relative value"); }
    let tlvp = t == R_MACHO_TLVP_PAGE21 || t == R_MACHO_TLVP_PAGEOFF12;
    if tlvp && !macho_mode { return v, false, err_text("@TLVPPAGE and @TLVPPAGEOFF are for a Mach-O object (-f macho)"); }
    let symbolic = is_got_reloc(t) || is_tls_reloc(t) || tlvp;
    if symbolic && v.sym < 0 { return v, false, str(":", name, ": needs a symbol"); }
    if cur_obj && (symbolic || is_prel_movw(t) || !is_abs(v)) {
        if is_abs(v) { return v, false, str(":", name, ": needs a symbol in an object"); }
        ask_fix(t, v);
        return v, true, e;
    }
    if symbolic { return v, false, str(":", name, ": needs an object (-f elf)"); }
    if v.sect == SECT_UNDEF { return v, false, undef_error(v); }
    return v, false, e;
}

// lo12_value reads the operand of a load or store of 2^scale_log2 bytes (t
// its LDST*_ABS_LO12_NC) or an add (t ADD_ABS_LO12_NC) written with a
// relocation operator (":lo12:sym"): the field. In an object it asks for
// the relocation and reads as 0; in a flat image :lo12: is the address's
// low 12 bits, which must be aligned to the access. The GOT and TLS
// operators of a load are for 64-bit ones.
fn lo12_value(s: const u8[:], t: i64, scale_log2: i64) -> i64, u8[>..] {
    let name, expr = split_modifier(s);
    let k = find_reloc_op(name);
    var typ = 0;
    if k >= 0 {
        typ = if t == R_AARCH64_ADD_ABS_LO12_NC { reloc_ops[k].add } else { reloc_ops[k].ldst[scale_log2] };
    }
    if typ == 0 {
        if k >= 0 && t != R_AARCH64_ADD_ABS_LO12_NC && reloc_ops[k].ldst[3] != 0 {
            if reloc_ops[k].ldst[2] == 0 { return 0, str(":", name, ": is for a 64-bit load"); }
            return 0, str(":", name, ": is not for a load or store of ", 1 << scale_log2, " bytes");
        }
        return 0, not_taken(name, if t == R_AARCH64_ADD_ABS_LO12_NC { "add" } else { "a load or store" });
    }
    let v, asked, err = op_value(name, expr, typ);
    if err.len > 0 || asked { return 0, err; }
    let a = abs_addr(v) & 0xfff;
    if a & ((1 << scale_log2) - 1) != 0 { return 0, str(":lo12: value ", a, " is not a multiple of ", 1 << scale_log2); }
    return a >> scale_log2, err;
}

// add_lo12_value is lo12_value for add, and whether the operator makes the
// immediate shifted by 12 (:tprel_hi12:, as GNU as encodes it).
fn add_lo12_value(s: const u8[:]) -> i64, bool, u8[>..] {
    let name, expr = split_modifier(s);
    let k = find_reloc_op(name);
    let v, err = lo12_value(s, R_AARCH64_ADD_ABS_LO12_NC, 0);
    return v, k >= 0 && reloc_ops[k].add == R_AARCH64_TLSLE_ADD_TPREL_HI12, err;
}

// page_offset reads adrp's operand: the distance in 4 KB pages from the
// instruction's page to the target's. A number is the distance in bytes,
// a multiple of 4096. ":got:sym" is the page of the symbol's GOT entry,
// which only an object has, as the TLS operators.
fn page_offset(s: const u8[:]) -> i64, u8[>..] {
    let name, expr = split_modifier(s);
    var typ = R_AARCH64_ADR_PREL_PG_HI21;
    if name.len > 0 {
        let k = find_reloc_op(name);
        typ = if k >= 0 { reloc_ops[k].adrp } else { 0 };
        if typ == 0 { return 0, not_taken(name, "adrp"); }
    }
    if name.len == 0 {
        let v0, e0 = eval_expr(expr);
        if e0.len > 0 { return 0, e0; }
        if v0.unknown && cur_pass == 1 { return 0, e0; }
        if is_abs(v0) {
            if v0.off % 4096 != 0 { return 0, str("adrp offset ", v0.off, " must be a multiple of 4096"); }
            return v0.off >> 12, e0;
        }
    }
    let v, asked, err = op_value(if name.len > 0 { name } else { "pg_hi21" }, expr, typ);
    if err.len > 0 || asked { return 0, err; }
    return (abs_addr(v) >> 12) - (cur_addr() >> 12), err;
}

// op_target_offset is target_offset for an operand with a relocation
// operator (adr's :tlsgd:, a literal load's :got:), t the instruction's
// own relocation.
fn op_target_offset(s: const u8[:], t: i64) -> i64, u8[>..] {
    let name, expr = split_modifier(s);
    let k = find_reloc_op(name);
    var typ = 0;
    if k >= 0 && t == R_AARCH64_ADR_PREL_LO21 { typ = reloc_ops[k].adr; }
    if k >= 0 && t == R_AARCH64_LD_PREL_LO19 { typ = reloc_ops[k].lit; }
    if typ == 0 {
        return 0, not_taken(name, if t == R_AARCH64_ADR_PREL_LO21 { "adr" } else if t == R_AARCH64_LD_PREL_LO19 { "a literal load" } else { "a branch" });
    }
    let v, asked, err = op_value(name, expr, typ);
    if err.len > 0 || asked { return 0, err; }
    return abs_addr(v) - cur_addr(), err;
}

// movw_value reads a move-wide immediate written with a relocation operator
// (":abs_g1:sym", ":tprel_g0_nc:sym", ...), for the instruction opc (movn
// 0, movz 2, movk 3): the 16 bits of the group, the group, and the
// instruction to encode. In an object it asks for the relocation and reads
// as 0; a signed operator's value known there picks movz or movn by its
// sign (with the bits inverted for movn), as GNU as does.
fn movw_value(s: const u8[:], opc: u32) -> i64, i64, u32, u8[>..] {
    let name, expr = split_modifier(s);
    let k = find_reloc_op(name);
    if k < 0 || reloc_ops[k].movw == 0 { return 0, 0, opc, not_taken(name, "a move-wide instruction"); }
    let typ = reloc_ops[k].movw;
    let g = reloc_ops[k].group;
    let signed = reloc_ops[k].signed;
    if opc == 3 && reloc_ops[k].nok { return 0, 0, opc, str("relocation operator :", name, ": is not allowed for movk"); }
    let v, asked, err = op_value(name, expr, typ);
    if err.len > 0 { return 0, 0, opc, err; }
    if asked { return 0, g, opc, err; }
    var a = if is_abs(v) { v.off } else { abs_addr(v) };
    if is_prel_movw(typ) { a = abs_addr(v) - cur_addr(); }
    let shift = g * 16;
    if signed {
        // a group past the value's bits is refused
        let lim: i64 = if g == 3 { 0 } else { 1 << (shift + 16) };
        if lim > 0 && (a >= lim || a < -lim) { return 0, 0, opc, str("value ", a, " does not fit :", name, ":"); }
        if a < 0 { return ((~a >> shift) & 0xffff), g, 0, err; }
        return ((a >> shift) & 0xffff), g, 2, err;
    }
    let u = a as! u64;
    let nc = name.len > 3 && name[name.len - 3..] == "_nc";
    if !nc && g < 3 && (u >> ((g + 1) * 16)) != 0 { return 0, 0, opc, str("value ", a, " does not fit :", name, ":"); }
    return ((u >> shift) & 0xffff) as i64, g, opc, err;
}
