// asm.encode: an instruction matched to a form and encoded, as nasm's
// find_match, calcsize and gencode do (asm/assemble.c).
//
// The prefixes go out in nasm's slots and order: WAIT, segment, address
// size (67), LOCK, operand size (66), the rep family (F2, F3); a form's own
// 66, F2 or F3 fills its slot unless the instruction already has another
// prefix there, as in nasm. Then REX (or VEX, XOP, EVEX), the opcode and
// its map, the ModRM, SIB and displacement chosen as nasm's process_ea
// chooses them, and the immediates. A field whose value is relocatable (a
// label, an extern) is written as zero and reported as a Fixup, for the
// program to resolve or the object file to relocate; a relative field
// whose target is in the instruction's own section is resolved here.

namespace asm;

import std;
import text;
import operands;

// A Mode is the CPU operating mode an instruction is assembled for.
type Mode = i64;

let BITS64 = 64; // long mode (default)
let BITS32 = 32; // 32-bit protected mode
let BITS16 = 16; // 16-bit real (or protected) mode

// A Fixup is a field of an instruction or of data whose value depends on
// where a section or a symbol ends up: its offset (in the instruction's
// bytes, or the statement's), its size, the value (offset off relative to
// segment seg, with a WRT target), whether it is relative to the end of the
// instruction (end, the instruction's length; a rel8/rel32 branch or a
// RIP-relative displacement) or to the field itself (selfrel: "label - $"
// in data), and whether nasm writes it signed (a sign-extended imm32 or an
// absolute disp32 in 64-bit mode, which ELF relocates as R_X86_64_32S).
struct Fixup {
    at:      i64  = 0,
    size:    i64  = 0,
    seg:     i64  = NO_SEG,
    wrt:     i64  = NO_SEG,
    off:     i64  = 0,
    rel:     bool = false,
    end:     i64  = 0,
    selfrel: bool = false,
    signed:  bool = false,
    fseg:    i64  = 0,      // the section the field is in (set by the program)
    soff:    i64  = 0,      // the field's offset in its section (set by the program)
    line:    i64  = 0,      // the statement it belongs to (set by the program)
}

// An EncCtx is where an instruction is assembled: the mode, its section
// and offset, and the default for memory operands (default rel's mask).
struct EncCtx {
    bits:     i64 = 64,
    loc_seg:  i64 = 0,
    loc_off:  i64 = 0,
    rel_mask: i64 = 0,
}

// data_width: the element byte width of a data-definition directive, or 0.
fn data_width(mnem: const u8[:]) -> i64 {
    if mnem == "DB" { return 1; }
    if mnem == "DW" { return 2; }
    if mnem == "DD" { return 4; }
    if mnem == "DQ" { return 8; }
    if mnem == "DT" { return 10; }
    if mnem == "DO" { return 16; }
    if mnem == "DY" { return 32; }
    if mnem == "DZ" { return 64; }
    return 0;
}

// ---------------------------------------------------------------------------
// Address and operand sizes
// ---------------------------------------------------------------------------

// add_asp works out an instruction's address size from its memory operands
// and its address-size prefix, as nasm's add_asp does: the mode's, or the
// other one (32 bits in 64-bit mode, 16 in 32-bit mode) with a 67 prefix,
// which it puts in ins's slot. An error for a combination that has none.
fn add_asp(ins: Insn&, bits: i64) -> i64, u8[>..] {
    var valid = if bits == 64 { 64 | 32 } else { 32 | 16 };
    let px = ins.pfx_asize;
    if px == PX_A16 { valid &= 16; }
    else if px == PX_A32 { valid &= 32; }
    else if px == PX_A64 { valid &= 64; }
    else if px == PX_ASP { valid &= if bits == 32 { 16 } else { 32 }; }
    for j in ins.nops {
        let o = &ins.ops[j];
        if o.kind != OP_MEM { continue; }
        let b = if o.base_id != 0 && reg_cls(o.base_id) == RC_GPR { reg_bits(o.base_id) } else { 0 };
        let i = if o.index_id != 0 && o.mem_scale != 0 && reg_cls(o.index_id) == RC_GPR { reg_bits(o.index_id) } else { 0 };
        let bv = o.base_id != 0;
        let iv = o.index_id != 0 && o.mem_scale != 0;
        if !bv && !iv {
            let ds = o.disp_size;
            if (bits != 64 && ds > 8) || (bits == 64 && ds == 16) { valid &= ds; }
        } else {
            if b == 16 || i == 16 { valid &= 16; }
            if b == 32 || i == 32 { valid &= 32; }
            if b == 64 || i == 64 { valid &= 64; }
            if b == 8 || i == 8 { valid = 0; }
        }
    }
    let asp_bits = if bits == 32 { 16 } else { 32 };
    if valid & bits != 0 { return bits, ""; }
    if valid & asp_bits != 0 {
        ins.pfx_asize = if bits == 32 { PX_A16 } else { PX_A32 };
        return asp_bits, "";
    }
    return bits, "impossible combination of address sizes";
}

// initial_opsize is the operand size from the mode and an operand-size
// prefix only.
fn initial_opsize(px: i64, bits: i64) -> i64 {
    if px == PX_OSP { return if bits == 16 { 32 } else { 16 }; }
    if px == PX_O16 { return 16; }
    if px == PX_O32 { return 32; }
    if px == PX_O64 { return 64; }
    return if bits == 16 { 16 } else { 32 };
}

// ---------------------------------------------------------------------------
// Matching
// ---------------------------------------------------------------------------

// form_nops is how many operands form k takes: an operand written
// "imm16:imm16" is two.
fn form_nops(k: i64) -> i64 {
    var n = 0;
    for o in table[k].operands { n += if index_byte(o, ':') >= 0 { 2 } else { 1 }; }
    return n;
}

// find_form is the form an instruction takes, as nasm's find_match picks
// it: the first form, in the table's order, that matches; with the best
// failure's error when none does.
fn find_form(ins: const Insn&, mctx: const MatchCtx&) -> i64, u8[>..] {
    let ops = ins.ops[..ins.nops];
    var types: u64[5] = [0; 5];
    for i in ins.nops { types[i] = op_type(ins.ops[i], mctx); }
    var best = -1;
    var found = -1;
    var k = first_form(ins.mnem);
    if k < 0 { return -1, str("unknown instruction ", quoted(ins.mnem)); }
    // {rex} asks for a REX prefix: 64-bit code only.
    if mctx.force == ENC_REX && mctx.bits != BITS64 { return -1, "instruction not encodable with {rex} prefix"; }
    while k >= 0 {
        let bits = form_bits[k];
        let kk = k;
        k = next_form(k);
        var m = MERR_INVALOP;
        if bits & FB_SIMD != 0 {
            let f = &table[kk];
            if f.operands.len != ins.nops { continue; }
            if match_form_simd(kk, f, ops, mctx.bits, mctx.force, bits) { m = MOK_GOOD; }
        } else {
            if form_info[form_info_at[kk]].nops != ins.nops { continue; }
            if mctx.force == ENC_REX {
                // nasm: not a form that cannot take REX, nor a VEX, EVEX or
                // REX2 one.
                let f = &table[kk];
                if has_flag(f, "NOREX") || has_flag(f, "VEX") || has_flag(f, "EVEX") || has_flag(f, "REX2") ||
                   str_contains(f.code, "rex2") {
                    m = MERR_ENCMISMATCH;
                } else {
                    m = match_int(kk, ops, types, mctx);
                }
            } else if mctx.force != ENC_NONE {
                m = MERR_ENCMISMATCH;
            } else {
                m = match_int(kk, ops, types, mctx);
            }
        }
        if m > best {
            best = m;
            found = kk;
            if m == MOK_GOOD { break; }
        }
    }
    if best == MOK_GOOD { return found, ""; }
    if mctx.force == ENC_EVEX && best <= MERR_ENCMISMATCH { return -1, "instruction not encodable with {evex} prefix"; }
    if mctx.force == ENC_REX && best <= MERR_ENCMISMATCH { return -1, "instruction not encodable with {rex} prefix"; }
    if mctx.force != ENC_NONE && best <= MERR_ENCMISMATCH { return -1, "instruction not encodable with {vex} prefix"; }
    return -1, str(match_error(best));
}

// match_form_simd reports whether SIMD form k (f) takes the operands; bits
// are its form_bits.
fn match_form_simd(k: i64, f: const Form&, ops: const operand[:], mode: Mode, force: i64, bits: u8) -> bool {
    // nasm takes an NF! form only with APX's {nf} prefix ("ror ecx, edx, 7"
    // as RORX), which goose-asm does not take.
    if bits & FB_NF != 0 { return false; }
    if mode == BITS64 && bits & FB_NOLONG != 0 { return false; }
    if mode != BITS64 && bits & FB_LONG != 0 { return false; }
    if force == ENC_REX {
        // {rex} takes a legacy form (SSE, MMX, x87 …), not a VEX or EVEX one.
        if bits & (FB_EVEX | FB_VEX) != 0 || has_flag(f, "NOREX") { return false; }
        let si = simd_info(k);
        return match_simd(simd_infos[si], ops, ENC_NONE);
    }
    if force != ENC_NONE {
        // {vex}, {vex2}, {vex3} take a VEX or XOP form, {evex} an EVEX one.
        if bits & (if force == ENC_EVEX { FB_EVEX } else { FB_VEX }) == 0 { return false; }
    }
    let si = simd_info(k);
    return match_simd(simd_infos[si], ops, force);
}

// encode_insn encodes an instruction at ctx's location: its bytes appended
// to out, its relocatable fields to fx (their offsets relative to the
// instruction's start), and an error or "". The warnings it notes
// (note_warn) have places relative to the instruction's start.
fn encode_insn(out: u8[>..]&, fx: Fixup[>..]&, ins: Insn&, ctx: const EncCtx&) -> u8[>..] {
    let asize, aerr = add_asp(ins, ctx.bits);
    if aerr.len > 0 { return aerr; }
    let mctx = MatchCtx {
        bits: ctx.bits, op_size: initial_opsize(ins.pfx_osize, ctx.bits), addr_size: asize, loc_seg: ctx.loc_seg,
        loc_off: ctx.loc_off, rep: ins.pfx_rep, no_relax: ins.no_relax, rel_mask: ctx.rel_mask, force: ins.force,
    };
    let k, err = find_form(ins, mctx);
    if err.len > 0 { return err; }
    // nasm would take an APX form here (REX2, or EVEX for the new data
    // destination, {nf}, {zu} or a register r16-r31): not encoded.
    if form_more[k].apx { return "APX encodings are not supported"; }
    if form_bits[k] & FB_OBSOLETE != 0 { warn_obsolete(k); }
    return encode_form(out, fx, k, table[k], ins, mctx);
}

// ---------------------------------------------------------------------------
// Encoding
// ---------------------------------------------------------------------------

// The prefix-slot requirements a form's code sets (nasm's need_pfx): none,
// none allowed (PFE_NULL), or a byte.
let PFE_NULL = -1;

// prefix_value is the byte a prefix in a slot stands for in a mode, or
// PFE_NULL for none (nasm's prefix_byte); -2 for one not valid there.
fn prefix_value(px: i64, bits: i64) -> i64 {
    if px == 0 { return PFE_NULL; }
    if px == PX_WAIT { return 0x9B; }
    if px == PX_LOCK { return 0xF0; }
    if px == PX_REPNE || px == PX_REPNZ || px == PX_XACQUIRE || px == PX_BND { return 0xF2; }
    if px == PX_REP || px == PX_REPE || px == PX_REPZ || px == PX_XRELEASE { return 0xF3; }
    if px == PX_A16 { return if bits == 64 { -2 } else if bits == 32 { 0x67 } else { PFE_NULL }; }
    if px == PX_A32 { return if bits != 32 { 0x67 } else { PFE_NULL }; }
    if px == PX_A64 { return if bits == 64 { PFE_NULL } else { -2 }; }
    if px == PX_ASP { return 0x67; }
    if px == PX_O16 { return if bits != 16 { 0x66 } else { PFE_NULL }; }
    if px == PX_O32 { return if bits == 16 { 0x66 } else { PFE_NULL }; }
    if px == PX_O64 { return if bits == 64 { PFE_NULL } else { -2 }; }
    if px == PX_OSP { return 0x66; }
    if px == PX_NOBND { return PFE_NULL; }
    return PFE_NULL;
}

let seg_prefix_bytes: const u8[8] = [0x26, 0x2E, 0x36, 0x3E, 0x64, 0x65, 0, 0];

// slot_byte resolves one prefix slot as nasm's emit_prefixes does: the
// instruction's prefix px against the form's requirement need (0 for
// none). The form's requirement wins over no prefix or a size prefix;
// another prefix stays (nasm warns: slot_conflict). The result is a byte,
// or PFE_NULL.
// slot_conflict reports whether a slot's result c (slot_byte's) is not the
// form's requirement need: a prefix that stayed against it.
fn slot_conflict(need: i64, c: i64) -> bool { need != 0 && need != c && !(need <= 0 && c <= 0) }

fn slot_byte(px: i64, need: i64, bits: i64, is_size_slot: bool) -> i64 {
    var c = prefix_value(px, bits);
    if need != 0 && need != c && !(need <= 0 && c <= 0) {
        let overridable = px == 0 || px == PX_O16 || px == PX_O32 || px == PX_O64 || px == PX_A16 || px == PX_A32 ||
                          px == PX_A64;
        if overridable { c = need; }
    }
    return c;
}

// A FieldRec is an immediate, displacement or relative field of the
// instruction being built: which part it is in (1 the ModRM part, 2 the
// immediates), where in that part, its size, the operand it holds, and
// whether it is relative to the instruction's end, signed, or an EA's.
struct FieldRec { part: i64 = 0, pos: i64 = 0, size: i64 = 0, op: i64 = 0, rel: bool = false, signed: bool = false }

// encode_form interprets a form's code string for the operands: the bytes
// to out, the relocatable fields to fx. Operand roles come from the form's
// enc_order ("mr", "rm", "mi", "rvm", …; a '+' gives the operand before it
// a second role, as in "r+vm"; n is an immediate encoded as a memory
// address, w a v).
fn encode_form(out: u8[>..]&, fx: Fixup[>..]&, fk: i64, f: const Form&, ins: Insn&, mctx: const MatchCtx&) -> u8[>..] {
    let bits = mctx.bits;
    // An immediate's warning is noted with -(its place in imm + 1) until the
    // instruction's layout is known (imm_warned says there may be one).
    var imm_warned = false;
    let ops = ins.ops[..ins.nops];
    // Each role's operand, by index: a role letter takes the next operand,
    // and a '+' steps back so that the next letter takes the same one.
    var ri = -1;
    var mi = -1;
    var ii = -1;
    var ji = -1;
    var vi = -1;
    var si = -1;
    var k = 0;
    for role in f.enc_order {
        if role == '+' { k--; continue; }
        if role == 'r' { ri = k; }
        else if role == 'm' || role == 'n' { mi = k; }
        else if role == 'i' { ii = k; }
        // The second immediate: ENTER (iw ib,u), far JMP and CALL ptr16:16/32
        // (i# iw), EXTRQ and INSERTQ (ib,u ib,u).
        else if role == 'j' { ji = k; }
        else if role == 'v' || role == 'w' { vi = k; }
        else if role == 's' { si = k; }
        k++;
    }
    fn has(i: i64) -> bool { i >= 0 && i < ins.nops }

    // The immediate tokens take the i operand, then the j operand; one
    // with no operand left reuses the i operand.
    var imm_idx = 0;
    fn next_imm_op() -> i64 {
        let q = if has(ji) { 2 } else { 1 };
        if imm_idx < q {
            let n = imm_idx;
            imm_idx++;
            if n == 0 { return ii; }
            return ji;
        }
        return ii;
    }

    // Prefix slots and their requirements.
    var need_rep = 0;
    var need_osize = 0;
    var need_asize = 0;
    var pfx_osize = ins.pfx_osize;
    var pfx_asize = ins.pfx_asize;
    var pfx_wait = ins.pfx_wait;
    var op_size = initial_opsize(ins.pfx_osize, bits);
    var addr_size = mctx.addr_size;
    var opt_opsize = 0;

    var rex_w = false;
    var rex_r = false;
    var rex_x = false;
    var rex_b = false;
    var rex_p = false;          // REX forced (spl/bpl/sil/dil, r8-r15 bytes)
    var rex_nw = false;         // nw: 64-bit default operand size, no REX.W for it
    var rex_l = false;          // rex.l: in 32-bit mode, LOCK is REX.R (cr8)
    var rex_nh = false;         // nohi: spl/bpl/sil/dil without REX
    var rex_r1 = false;         // EVEX: bit 4 of the reg field's register (R')
    var rex_b1 = false;         // EVEX: bit 4 of a vector r/m register (X)
    var rex_x1 = false;         // EVEX: bit 4 of a VSIB index (V')
    var rex_h = false;          // a high-byte register appears
    var map: u8[..2] = [];      // the legacy opcode map bytes (0f, 0f 38, 0f 3a)
    var opcode: u8[>..] = [];
    var modrm: u8[>..] = [];
    var imm: u8[>..] = [];
    var frecs: FieldRec[..6] = [];
    var have_modrm = false;
    var reg_field: u8 = 0;
    var rm_fixed = -1;          // /3rN: the r/m field fixed, mod 3
    var prefix_ok = true;       // no opcode byte or map yet
    var vx = VexFields { .. };  // a VEX, XOP or EVEX prefix's fields
    var vsib = 0;               // the VSIB index class the form takes
    var jmp8 = false;

    for o in ops {
        if o.kind == OP_REG && o.cls == RC_GPR && o.high_byte { rex_h = true; }
    }

    fn imm_field(n: i64, size: i64, signed: bool, kind: i64) {
        // An immediate token: its operand's value (a mem_offs's address),
        // or a fixup. kind is nasm's check of the value against the field
        // (overflow_warn's).
        let o = if has(n) { ops[n] } else { operand { .. } };
        if (o.kind == OP_IMM || o.kind == OP_MEM) && (o.seg != NO_SEG || o.wrt != NO_SEG || o.selfrel) &&
           frecs.len < frecs.cap {
            frecs.push(FieldRec { part: 2, pos: imm.len, size: size, op: n, signed: signed, .. });
            for b in size { imm.push(0); }
            return;
        }
        let v = if o.kind == OP_MEM { o.mem_disp } else { o.imm };
        // (A byte's worth, -128 to 127, fits every field; of either sign
        // when the field is as wide as the mode's addresses.)
        if (v < -128 || v > 127) && o.kind == OP_IMM && !o.unknown {
            overflow_warn(v, size, if size >= bits / 8 { 0 } else { kind }, -(imm.len + 1));
            imm_warned = true;
        }
        append_le(imm, v, size);
    }
    fn rel_field(n: i64, size: i64) {
        if frecs.len < frecs.cap { frecs.push(FieldRec { part: 2, pos: imm.len, size: size, op: n, rel: true, .. }); }
        for b in size { imm.push(0); }
    }

    // (The code's tokens, fields(f.code), read once.)
    form_tokens(fk);
    let code: const u8[:] = f.code;
    let spans: const u8[:] = form_more[fk].toks;
    for ti in spans.len / 2 {
        let ta = spans[2 * ti] as i64;
        let tb = spans[2 * ti + 1] as i64;
        let tok = code[ta..tb];
        let t0 = tok[0];
        if prefix_ok && (tok == "66" || tok == "f2" || tok == "f3") {
            // A prefix used as an opcode extension.
            if tok == "66" { need_rep = PFE_NULL; need_osize = 0x66; }
            else if tok == "f2" { need_rep = 0xF2; }
            else { need_rep = 0xF3; }
        } else if prefix_ok && (tok == "0f" || tok == "0f38" || tok == "0f3a" || tok == "m0" || tok == "m1" ||
                                tok == "m2" || tok == "m3") {
            if tok == "0f" || tok == "m1" { map.push(0x0f); }
            else if tok == "0f38" || tok == "m2" { map.push(0x0f); map.push(0x38); }
            else if tok == "0f3a" || tok == "m3" { map.push(0x0f); map.push(0x3a); }
            prefix_ok = false;
        } else if is_hex_byte(tok) {
            // A byte after the ModRM or an immediate (the predicate of
            // CMPEQPS, "0f c2 /r 00"; ENTER's "iw 00") follows it, as nasm
            // writes the code in order.
            let b = hex_byte(tok);
            if have_modrm || imm.len > 0 { imm.push(b); } else { opcode.push(b); }
            prefix_ok = false;
        } else if t0 == 'v' && has_prefix(tok, "vex.") || t0 == 'x' && has_prefix(tok, "xop.") ||
                  t0 == 'e' && has_prefix(tok, "evex.") || t0 == 'v' && has_prefix(tok, "vex+.") {
            let v, vok = parse_vex(tok);
            if !vok || v.apx { return str("unsupported code token ", quoted(tok), " (in ", quoted(f.code), ")"); }
            vx = v;
            prefix_ok = false;
        } else if tok.len == 4 && tok[2..] == "+r" && is_hex_byte(tok[..2]) {
            let b = hex_byte(tok[..2]) as u64;
            let r = if has(ri) { ops[ri] } else if has(mi) { ops[mi] } else { operand { .. } };
            if r.kind != OP_REG { return "+r needs a register operand"; }
            opcode.push((b + (r.reg & 7) as u64) as! u8);
            if r.reg & 8 != 0 { rex_b = true; }
            if r.need_rex { rex_p = true; }
            prefix_ok = false;
        } else if tok == "/r" {
            if !has(ri) { return "/r needs a reg operand"; }
            let r = ops[ri];
            have_modrm = true;
            reg_field = (r.reg & 7) as u8;
            if r.reg & 8 != 0 { rex_r = true; }
            if r.reg & 16 != 0 { rex_r1 = true; }
            if r.need_rex { rex_p = true; }
            prefix_ok = false;
        } else if tok.len == 2 && t0 == '/' && tok[1] >= '0' && tok[1] <= '7' {
            have_modrm = true;
            reg_field = tok[1] - '0';
            prefix_ok = false;
        } else if tok.len == 4 && t0 == '/' && tok[1] == '3' && tok[2] == 'r' && tok[3] >= '0' && tok[3] <= '7' {
            // /3rN: a ModRM of mod 3, the reg field from the r operand and
            // the r/m field N (TILEZERO).
            if !has(ri) { return "/r needs a reg operand"; }
            let r = ops[ri];
            have_modrm = true;
            reg_field = (r.reg & 7) as u8;
            if r.reg >= 8 { rex_r = true; }
            rm_fixed = tok[3] - '0';
            prefix_ok = false;
        } else if tok == "o16" {
            op_size = 16;
            if bits != 16 && pfx_osize == PX_OSP {
            } else if pfx_osize != 0 && pfx_osize != PX_O16 {
            } else if opt_opsize & 16 == 0 {
                pfx_osize = PX_O16;
            }
        } else if tok == "o32" {
            op_size = 32;
            if rex_nw { return "instruction not valid with 32-bit operand size"; }
            if bits == 16 && pfx_osize == PX_OSP {
            } else if pfx_osize != 0 && pfx_osize != PX_O32 {
            } else if opt_opsize & 32 == 0 {
                pfx_osize = PX_O32;
            }
        } else if tok == "nw" {
            if bits == 64 {
                rex_nw = true;
                if op_size == 32 { op_size = 64; }
            }
        } else if tok == "o64nw" || tok == "o64" || tok == "w1" {
            if tok == "o64nw" { rex_nw = true; }
            op_size = 64;
            if pfx_osize == PX_OSP {
                if !rex_nw { rex_w = true; }
            } else if pfx_osize != 0 && pfx_osize != PX_O64 {
            } else if opt_opsize & 64 == 0 {
                pfx_osize = PX_O64;
            }
        } else if tok == "osz" || tok == "osm" {
            // The operand size of the instruction (osz) or of the mode (osm).
            var sz = if tok == "osm" { bits } else { op_size };
            if tok == "osz" {
                if pfx_osize == PX_OSP { sz = if bits == 16 { 32 } else { 16 }; }
                else if pfx_osize == PX_O16 { sz = 16; }
                else if pfx_osize == PX_O32 { sz = 32; }
                else if pfx_osize == PX_O64 { sz = 64; }
            }
            op_size = sz;
            if sz == 16 {
                if !(bits != 16 && pfx_osize == PX_OSP) && (pfx_osize == 0 || pfx_osize == PX_O16) && opt_opsize & 16 == 0 {
                    pfx_osize = PX_O16;
                }
            } else if sz == 32 {
                if rex_nw { return "instruction not valid with 32-bit operand size"; }
                if !(bits == 16 && pfx_osize == PX_OSP) && (pfx_osize == 0 || pfx_osize == PX_O32) && opt_opsize & 32 == 0 {
                    pfx_osize = PX_O32;
                }
            } else {
                if pfx_osize == PX_OSP {
                    if !rex_nw { rex_w = true; }
                } else if (pfx_osize == 0 || pfx_osize == PX_O64) && opt_opsize & 64 == 0 {
                    pfx_osize = PX_O64;
                }
            }
        } else if tok == "a16" {
            addr_size = 16;
            if bits == 64 { return "16-bit addressing is not supported in 64-bit mode"; }
            if pfx_asize != 0 {
                if !(pfx_asize == PX_A16 || (bits == 32 && pfx_asize == PX_ASP)) { return "invalid address size prefix"; }
            } else {
                pfx_asize = PX_A16;
            }
        } else if tok == "a32" {
            addr_size = 32;
            if pfx_asize != 0 {
                if !(pfx_asize == PX_A32 || (bits != 32 && pfx_asize == PX_ASP)) { return "invalid address size prefix"; }
            } else {
                pfx_asize = PX_A32;
            }
        } else if tok == "a64" {
            addr_size = 64;
            if bits != 64 || (pfx_asize != 0 && pfx_asize != PX_A64) { return "64-bit addressing is only supported in 64-bit mode"; }
            pfx_asize = PX_A64;
        } else if tok == "optw" || tok == "mustrep" {
            // The operation is the same at 16, 32 and 64 bits (moves of a
            // segment register): nasm leaves out the size prefix.
            opt_opsize = 16 | 32 | 64;
        } else if tok == "optd" || tok == "mustrepne" {
            opt_opsize = 64;
        } else if tok == "rex.l" {
            rex_l = true;
        } else if tok == "rex.w" {
            rex_p = true;
            rex_w = true;
        } else if tok == "rex.b" || tok == "rex.x" || tok == "rex.r" {
            rex_p = true;
            if tok == "rex.b" { rex_b = true; } else if tok == "rex.x" { rex_x = true; } else { rex_r = true; }
        } else if tok == "nohi" {
            rex_nh = true;
        } else if tok == "f3i" {
            need_rep = 0xF3;
        } else if tok == "f2i" {
            need_rep = 0xF2;
        } else if tok == "66i" {
            need_osize = 0x66;
        } else if tok == "norep" {
            need_rep = PFE_NULL;
        } else if tok == "np" {
            need_rep = PFE_NULL;
            need_osize = PFE_NULL;
        } else if tok == "!osp" {
            need_osize = PFE_NULL;
        } else if tok == "!asp" {
            need_asize = PFE_NULL;
        } else if tok == "osp" {
            need_osize = 0x66;
        } else if tok == "wait" {
            pfx_wait = true; // x87 FWAIT (F-variant of FNxxx), before every prefix as nasm writes it
        } else if tok == "jmp8" {
            jmp8 = true;
        } else if tok == "ib,s" {
            // A byte sign-extended to the operand size: nasm checks the
            // value against that size, and writes the byte as it is.
            let n = next_imm_op();
            if has(n) && ops[n].kind == OP_IMM && ops[n].seg == NO_SEG && ops[n].wrt == NO_SEG && !ops[n].selfrel {
                let v = ops[n].imm;
                if (v < -128 || v > 127) && !ops[n].unknown {
                    warn_sbyte(v, op_size, ops[n].xsize == 8, imm.len);
                    imm_warned = true;
                }
                imm.push(v as! u8);
            } else {
                imm_field(n, 1, false, 0);
            }
            prefix_ok = false;
        } else if tok == "ib" || tok == "ib,u" {
            imm_field(next_imm_op(), 1, false, if tok == "ib,u" { 2 } else { 0 });
            prefix_ok = false;
        } else if has_prefix(tok, "ib^") || has_prefix(tok, "ib,u^") || has_prefix(tok, "ib,s^") {
            // An immediate XORed with a constant (ROLX is RORX with the count
            // reflected).
            let x, xok = parse_uint(tok[index_byte(tok, '^') + 1..], 16, 8);
            if !xok { return str("unsupported code token ", quoted(tok), " (in ", quoted(f.code), ")"); }
            let n = next_imm_op();
            let v = if has(n) { ops[n].imm } else { 0 };
            imm.push((v ^ x as i64) as! u8);
            prefix_ok = false;
        } else if tok == "ibn" {
            // A hinting NOP's opcode, the immediate.
            let n = next_imm_op();
            opcode.push((if has(n) { ops[n].imm } else { 0 }) as! u8);
            prefix_ok = false;
        } else if tok == "iw" {
            imm_field(next_imm_op(), 2, false, 0);
            prefix_ok = false;
        } else if tok == "id" || tok == "id,u" {
            imm_field(next_imm_op(), 4, false, if tok == "id,u" { 2 } else { 0 });
            prefix_ok = false;
        } else if tok == "id,s" {
            imm_field(next_imm_op(), 4, true, 1);
            prefix_ok = false;
        } else if tok == "iq" || tok == "iq,s" || tok == "iq,u" {
            imm_field(next_imm_op(), 8, false, 0);
            prefix_ok = false;
        } else if tok == "iwd" {
            let n = next_imm_op();
            let sz = if has(n) && ops[n].xsize == 16 { 2 } else if has(n) && ops[n].xsize == 32 { 4 }
                     else if op_size == 16 { 2 } else { 4 };
            imm_field(n, sz, false, 0);
            prefix_ok = false;
        } else if tok == "iwdq" {
            imm_field(next_imm_op(), addr_size >> 3, false, 0);
            prefix_ok = false;
        } else if tok == "seg" {
            return "far references need a segmented output format";
        } else if tok == "/is4" {
            // A register in the immediate's high nibble: the s operand, with
            // the low nibble the i operand's (or 0).
            if !has(si) || ops[si].kind != OP_REG { return "/is4 needs a register operand"; }
            let s = ops[si];
            var low: i64 = 0;
            if has(ii) { let n = next_imm_op(); low = ops[n].imm & 15; }
            imm.push(((s.reg << 4) | ((s.reg & 0x10) >> 1) | low) as! u8);
            prefix_ok = false;
        } else if tok == "vsibx" || tok == "vm32x" || tok == "vm64x" {
            vsib = RC_XMM;
        } else if tok == "vsiby" || tok == "vm32y" || tok == "vm64y" {
            vsib = RC_YMM;
        } else if tok == "vsibz" || tok == "vm32z" || tok == "vm64z" {
            vsib = RC_ZMM;
        } else if tok == "rel8" {
            rel_field(ii, 1);
        } else if tok == "rel" {
            let n = ii;
            let sz = if has(n) && ops[n].xsize == 16 { 2 } else if has(n) && (ops[n].xsize == 32 || ops[n].xsize == 64) { 4 }
                     else if op_size == 16 { 2 } else { 4 };
            rel_field(n, sz);
        } else if tok == "rel16" {
            rel_field(ii, 2);
        } else if tok == "rel32" {
            rel_field(ii, 4);
        } else if tok == "jlen" {
            imm.push(if bits == 16 { 3 } else { 5 });
        } else if is_silent_token(tok) {
            // Markers with no byte of their own.
        } else {
            return str("unsupported code token ", quoted(tok), " (in ", quoted(f.code), ")");
        }
    }

    // A vector register numbered 16-31 needs EVEX; a high-byte register
    // cannot be in a VEX, XOP or EVEX instruction.
    for &o in ops {
        if vx.kind != VX_EVEX && o.kind == OP_REG && o.cls != RC_GPR && o.reg >= 16 {
            return "registers 16-31 need an EVEX encoding";
        }
        if vx.kind != 0 && o.kind == OP_REG && o.high_byte {
            return "cannot use a high byte register in a VEX instruction";
        }
    }

    // ModRM, SIB and displacement, built once the reg field and the rm
    // operand are known.
    if have_modrm {
        if rm_fixed >= 0 {
            modrm.push(0xC0 | reg_field << 3 | rm_fixed as! u8);
        } else {
            if !has(mi) { return "ModRM needs an rm operand"; }
            var m = ops[mi];
            var imm_mem = false;
            if m.kind == OP_IMM {
                // An immediate encoded as a memory address (LEA's "rn" forms).
                imm_mem = true;
                m.kind = OP_MEM;
                m.mem_disp = m.imm;
                m.base_id = 0;
                m.index_id = 0;
                m.mem_base = -1;
                m.mem_index = -1;
            }
            if m.kind == OP_REG {
                if m.bcst != 0 { return "broadcast not allowed with register operand"; }
                modrm.push(0xC0 | reg_field << 3 | (m.reg & 7) as u8);
                if m.reg & 8 != 0 { rex_b = true; }
                if m.reg & 16 != 0 { rex_b1 = true; }
                if m.need_rex { rex_p = true; }
            } else {
                if m.rc != 0 { return "embedded rounding is available only with register-register operations"; }
                if m.index_cls != RC_GPR && m.mem_index & 16 != 0 { rex_x1 = true; }
                // EVEX's compressed displacement: disp8 counts units of N
                // bytes, N from the form's tuple type, vector length, W and
                // EVEX.b (nasm's get_disp8_shift). As in nasm, a rounding or
                // SAE decoration elsewhere in the instruction has set b and
                // put its value in the length field by then.
                var shift = 0;
                if vx.kind == VX_EVEX {
                    var rc = 0;
                    for &o in ops { if o.rc != 0 && rc == 0 { rc = o.rc; } }
                    if rc != 0 {
                        shift = disp8_shift(f.tuple, true, vx.w, if rc == RC_SAE { 0 } else { rc - 1 });
                    } else {
                        shift = disp8_shift(f.tuple, m.bcst != 0, vx.w, vx.l);
                    }
                }
                let ea, err = encode_ea(m, reg_field, bits, addr_size, vsib, has_flag(f, "SIB"), shift, mctx, imm_mem);
                if err.len > 0 { return err; }
                modrm.push(ea.modrm);
                if ea.has_sib { modrm.push(ea.sib); }
                if ea.bytes == 1 {
                    modrm.push(ea.disp8 as! u8);
                } else if ea.bytes > 1 {
                    if ea.rip || m.seg != NO_SEG || m.wrt != NO_SEG || m.selfrel {
                        if frecs.len < frecs.cap {
                            frecs.push(FieldRec { part: 1, pos: modrm.len, size: ea.bytes, op: mi, rel: ea.rip,
                                                   signed: !ea.rip && addr_size > ea.bytes * 8 });
                        }
                        for b in ea.bytes { modrm.push(0); }
                    } else {
                        append_le(modrm, m.mem_disp, ea.bytes);
                    }
                }
                rex_x = rex_x || ea.rex_x;
                rex_b = rex_b || ea.rex_b;
            }
        }
    } else if vsib != 0 {
        return "VSIB needs a memory operand";
    }

    // nasm's warnings for LOCK and a segment override.
    if ins.pfx_lock || (ins.pfx_seg >= 0 && bits == 64) { prefix_warnings(f, ins, bits); }

    // The legacy prefixes, in nasm's slots.
    var pre: u8[..8] = [];
    let is_vex = vx.kind != 0;
    if pfx_wait { pre.push(0x9B); }
    if ins.pfx_seg >= 0 { pre.push(seg_prefix_bytes[ins.pfx_seg & 7]); }
    let ab = slot_byte(pfx_asize, need_asize, bits, true);
    if slot_conflict(need_asize, ab) { warn_invalid_prefix(pfx_asize); }
    if ab == -2 { return "invalid use of address size prefix"; }
    if ab >= 0 { pre.push(ab as! u8); }
    if ins.pfx_lock { pre.push(0xF0); }
    var ob = slot_byte(pfx_osize, need_osize, bits, true);
    if slot_conflict(need_osize, ob) { warn_invalid_prefix(pfx_osize); }
    if ob == -2 { return "64-bit operand size is only supported in 64-bit mode"; }
    if is_vex && ob == 0x66 { ob = PFE_NULL; }
    if ob >= 0 { pre.push(ob as! u8); }
    var rb = slot_byte(ins.pfx_rep, need_rep, bits, false);
    if slot_conflict(need_rep, rb) { warn_invalid_prefix(ins.pfx_rep); }
    if jmp8 && ins.pfx_rep == PX_BND { rb = PFE_NULL; } // jmp short cannot take bnd: dropped
    if is_vex && (rb == 0xF2 || rb == 0xF3) { rb = PFE_NULL; }
    if rb >= 0 { pre.push(rb as! u8); }
    if pfx_osize == PX_O64 && !rex_nw { rex_w = true; }

    var body: u8[>..] = [];
    if vx.kind == VX_EVEX {
        let err = evex_prefix(body, f, ops, vx, rex_w, rex_r, rex_x, rex_b, rex_r1, rex_b1, rex_x1, if has(vi) { ops[vi].reg } else { 0 },
                              if has(mi) { ops[mi].kind == OP_MEM && ops[mi].bcst != 0 } else { false }, bits);
        if err.len > 0 { return err; }
    } else if vx.kind != 0 {
        let err = vex_prefix(body, vx, rex_w, rex_r, rex_x, rex_b, if has(vi) { ops[vi].reg } else { 0 }, bits, ins.force);
        if err.len > 0 { return err; }
    } else {
        if rex_nh {
            if rex_h { return "instruction cannot use high registers"; }
            rex_p = false;
        }
        if ins.force == ENC_REX { rex_p = true; }
        let any_rex = rex_w || rex_r || rex_x || rex_b || rex_p;
        if any_rex {
            if rex_h { return "cannot use high byte register in this instruction"; }
            if bits == 64 {
                var rex: u8 = 0x40;
                if rex_w { rex |= 0x08; }
                if rex_r { rex |= 0x04; }
                if rex_x { rex |= 0x02; }
                if rex_b { rex |= 0x01; }
                body.push(rex);
            } else if rex_l && rex_r && !rex_w && !rex_x && !rex_b {
                // LOCK as REX.R (a control register 8-15 in 32-bit mode).
                if ins.pfx_lock { return "invalid lock prefix"; }
                body.push(0xF0);
            } else {
                return str("invalid operands in ", bits, "-bit mode");
            }
        }
        body.append(map);
    }
    let head = pre.len + body.len + opcode.len;
    let total = head + modrm.len + imm.len;

    // The fields that need the instruction's length or a fixup.
    for &fr in frecs {
        let at = if fr.part == 1 { head + fr.pos } else { head + modrm.len + fr.pos };
        let o = ops[fr.op];
        let off = if o.kind == OP_MEM { o.mem_disp } else { o.imm };
        if fr.rel {
            if o.unknown { continue; }
            if o.seg == mctx.loc_seg && o.wrt == NO_SEG && !o.selfrel {
                // A target in this section: the distance from the end.
                let d = wrap_sub(off, wrap_add(mctx.loc_off, total));
                if fr.size == 1 && (d < -128 || d > 127) { return "short jump is out of range"; }
                for b in fr.size {
                    if fr.part == 1 { modrm[fr.pos + b] = (d >> (8 * b)) as! u8; } else { imm[fr.pos + b] = (d >> (8 * b)) as! u8; }
                }
                continue;
            }
            if o.seg == NO_SEG && o.wrt == NO_SEG && !o.selfrel {
                // A number: an absolute address, for the program to resolve
                // against the section's.
                fx.push(Fixup { at: at, size: fr.size, seg: NO_SEG, off: off, rel: true, end: total, .. });
                continue;
            }
            fx.push(Fixup { at: at, size: fr.size, seg: o.seg, wrt: o.wrt, off: off, rel: true, end: total, selfrel: o.selfrel, .. });
            continue;
        }
        if o.unknown { continue; }
        fx.push(Fixup { at: at, size: fr.size, seg: o.seg, wrt: o.wrt, off: off, selfrel: o.selfrel, signed: fr.signed, end: total, .. });
    }
    // The immediates' warnings, at their places in the instruction.
    if imm_warned { place_imm_warns(head + modrm.len); }
    out.append(pre);
    out.append(body);
    out.append(opcode);
    out.append(modrm);
    out.append(imm);
    return "";
}

// place_imm_warns puts the immediates' warnings (their places noted as
// -(place in the immediates + 1)) at their places in the instruction, the
// immediates starting at imm_at.
recursive fn place_imm_warns(imm_at: i64) {
    for i in pending_pos.len {
        if pending_pos[i] < 0 { pending_pos[i] = enc_base + imm_at + (-pending_pos[i] - 1); }
    }
}

// warn_obsolete is nasm's warning for an obsolete form k (NEVER implies
// OBSOLETE), at its default CPU.
recursive fn warn_obsolete(k: i64) {
    let never = has_flag(table[k], "NEVER");
    let what: const u8[:] = if never { "never implemented" } else { "obsolete" };
    if has_flag(table[k], "NOP") { note_enc_warn(str("instruction ", what, " and is a noop on the target CPU [-w+obsolete-nop]"), 0); }
    else { note_enc_warn(str("instruction ", what, if never { " and invalid on" } else { " and removed from" }, " the target CPU [-w+obsolete-removed]"), 0); }
}

// prefix_warnings gives nasm's warnings for LOCK on a form that cannot take
// it (calcsize's) and for an es, cs, ss or ds override in 64-bit mode
// (emit_prefixes', but for a branch hint).
recursive fn prefix_warnings(f: const Form&, ins: const Insn&, bits: i64) {
    let ops = ins.ops[..ins.nops];
    if ins.pfx_lock {
        let lockable = (has_flag(f, "LOCK") && ops.len > 0 && ops[0].kind == OP_MEM) ||
                       (has_flag(f, "LOCK1") && ops.len > 1 && ops[1].kind == OP_MEM);
        if !lockable { note_enc_warn("instruction is not lockable [-w+prefix-lock-error]", 0); }
        else if f.mnemonic == "XCHG" { note_enc_warn("superfluous LOCK prefix on XCHG instruction [-w+prefix-lock-xchg]", 0); }
    }
    if ins.pfx_seg >= 0 && bits == 64 && ins.pfx_seg < 4 && !((ins.pfx_seg & 1) == 1 && has_flag(f, "JCC_HINT")) {
        warn_seg_ignored(ins.pfx_seg);
    }
}

recursive fn warn_ea_absolute() { note_enc_warn("absolute address can not be RIP-relative [-w+ea-absolute]", 0); }

// warn_sbyte is nasm's check of a byte sign-extended to the operand size
// (op_size), the byte at place at of the immediates: its warning, as for
// the size it stands for unless the operand was sized a byte.
recursive fn warn_sbyte(v: i64, op_size: i64, byte_sized: bool, at: i64) {
    let uv = v as! u64;
    let um: u64 = if op_size >= 64 { 0 } else { (2 as u64) << ((op_size - 1) as! u64) };
    let minus128: u64 = 0xFFFFFFFFFFFFFF80;
    if uv > 127 && uv < minus128 && (uv < um - 128 || uv > um - 1) {
        note_warn(str(if byte_sized { "signed byte" } else if op_size == 16 { "word" } else if op_size == 32 { "dword" }
                      else { "signed dword" }, " exceeds bounds [-w+number-overflow]"), -(at + 1));
    }
}

// warn_invalid_prefix is nasm's warning for a prefix a form's slot cannot
// take.
recursive fn warn_invalid_prefix(px: i64) {
    note_enc_warn(str("invalid prefix ", prefix_name(px), " for instruction, result may be unexpected [-w+prefix-invalid]"), 0);
}

// warn_seg_ignored is nasm's warning for an es, cs, ss or ds override in
// 64-bit mode.
recursive fn warn_seg_ignored(seg: i64) {
    let names: const u8[:][4] = ["es", "cs", "ss", "ds"];
    note_enc_warn(str(names[seg & 3], " segment override will be ignored in 64-bit mode [-w+prefix-seg]"), 0);
}

// The code-string tokens that emit nothing of their own.
fn is_silent_token(tok: const u8[:]) -> bool {
    return tok == "o8" || tok == "odf" || tok == "adf" || tok == "asz" || tok == "asm" || tok == "w0" ||
        has_prefix(tok, "norex") || tok == "nof3" || tok == "repe" || tok == "rep" ||
        tok == "hle" || tok == "hlexr" || tok == "hlenl" || tok == "jcc8" || tok == "resb" || tok == "os";
}

// An EA is a memory operand's ModRM, SIB and displacement as nasm's
// process_ea chooses them: the bytes of displacement (0, 1, 2 or 4), the
// 8-bit one (compressed for EVEX), whether it is RIP-relative, and the REX
// bits the registers need.
struct EA {
    modrm:   u8   = 0,
    sib:     u8   = 0,
    has_sib: bool = false,
    bytes:   i64  = 0,
    disp8:   i64  = 0,
    rip:     bool = false,
    rex_x:   bool = false,
    rex_b:   bool = false,
}

fn modrm_byte(m: i64, reg: u8, rm: i64) -> u8 { ((m << 6) | (((reg as i64) & 7) << 3) | (rm & 7)) as! u8 }
fn sib_byte(s: i64, i: i64, b: i64) -> u8 { ((s << 6) | ((i & 7) << 3) | (b & 7)) as! u8 }

// memory_mod picks the ModRM mod for a displacement o (nasm's
// memory_mod): 2 for [dword …] or a displacement not known now, 1 for
// [byte …] or one a (compressed) byte holds, 0 for none where zero is
// allowed; disp8 is the byte.
fn memory_mod(eaflags: i64, o: i64, known: bool, zerook: bool, shift: i64, addr_size: i64) -> i64, i64 {
    if eaflags & EAF_WORDOFFS != 0 { return 2, 0; }
    let d8 = (o >> shift) & 0xFF;
    let disp8 = if d8 >= 0x80 { d8 - 0x100 } else { d8 };
    // The address-size sign extension of o, which disp8 << shift must equal.
    let ext = if addr_size == 16 { (o & 0xFFFF) - (if o & 0x8000 != 0 { 0x10000 } else { 0 }) }
              else if addr_size == 32 { ((o as! u64) & 0xFFFFFFFF) as! i64 - (if o & 0x80000000 != 0 { 0x100000000 } else { 0 }) }
              else { o };
    let ok = known && (disp8 << shift) == ext;
    if eaflags & EAF_BYTEOFFS != 0 { return 1, disp8; }
    if !known { return 2, 0; }
    if o == 0 && zerook { return 0, 0; }
    return if ok { 1 } else { 2 }, disp8;
}

// encode_ea chooses a memory operand's encoding as nasm's process_ea does,
// for the ModRM reg field rfield, in mode bits with address size asize;
// vsib is the vector index class a VSIB form takes (0 for none), force_sib
// a form that takes its operand through a SIB only, shift EVEX's disp8*N.
fn encode_ea(m: const operand&, rfield: u8, bits: i64, asize: i64, vsib: i64, force_sib: bool, shift: i64,
             mctx: const MatchCtx&, imm_mem: bool) -> EA, u8[>..] {
    var ea = EA { .. };
    let long_mode = bits == 64;
    let vector_index = m.index_id != 0 && m.index_cls != RC_GPR;
    if vector_index != (vsib != 0) || (vsib != 0 && m.index_cls != vsib) { return ea, bad_ea(asize); }
    let eaflags = m.eaflags | (if force_sib { EAF_SIB } else { 0 });
    if m.base_id == 0 && (m.index_id == 0 || m.mem_scale == 0) {
        // A pure offset: RIP-relative in 64-bit mode where [rel …] or default
        // rel asks it, unless it is a number (an absolute address cannot be
        // RIP-relative), else absolute.
        var rip = false;
        if long_mode {
            let ea2 = m.eaflags | (if m.eaflags & (EAF_FS | EAF_GS) == 0 { EAF_NOTFSGS } else { 0 });
            if m.eaflags & EAF_ABS == 0 && (m.eaflags & EAF_REL != 0 || mctx.rel_mask & ea2 != 0 || (imm_mem && mctx.rel_mask != 0)) {
                rip = true;
            }
            if rip && !m.unknown && m.seg == NO_SEG && m.wrt == NO_SEG && !m.selfrel {
                rip = false;
                warn_ea_absolute();
            }
            if rip && eaflags & EAF_SIB != 0 { return ea, "instruction requires SIB encoding, cannot be RIP-relative"; }
        }
        if eaflags & EAF_SIB != 0 || (long_mode && !rip) {
            ea.has_sib = true;
            ea.sib = sib_byte(0, 4, 5);
            ea.bytes = 4;
            ea.modrm = modrm_byte(0, rfield, 4);
        } else {
            ea.bytes = if asize != 16 { 4 } else { 2 };
            ea.modrm = modrm_byte(0, rfield, if asize != 16 { 5 } else { 6 });
            ea.rip = long_mode;
        }
        return ea, "";
    }
    let known = !m.unknown && m.seg == NO_SEG;
    let o = m.mem_disp;
    var s = m.mem_scale;
    var b = m.base_id;
    var i = if s == 0 { 0 } else { m.index_id };
    var bt = if b != 0 { reg_num(b) } else { -1 };
    var it = if i != 0 { reg_num(i) } else { -1 };
    let hb = m.hint_reg;
    let ht = m.hint_kind;
    if vector_index {
        // A vector SIB: the vector register is the index, a general register
        // (32 or 64 bits) the base.
        if it == -1 || (b != 0 && reg_cls(b) != RC_GPR) {
            if s == 0 { s = 1; } else if s != 1 { return ea, bad_ea(asize); }
            let tb = b;
            b = i;
            i = tb;
            let t2 = bt;
            bt = it;
            it = t2;
        }
        if b != 0 {
            if reg_cls(b) != RC_GPR { return ea, bad_ea(asize); }
            let bs = reg_bits(b);
            if bs != 32 && bs != 64 { return ea, bad_ea(asize); }
            if bs != asize { return ea, bad_ea(asize); }
        }
        if m.disp_size == 16 || m.disp_size == 64 { return ea, bad_ea(asize); }
        if asize == 16 { return ea, bad_ea(asize); }
        if it & 8 != 0 { ea.rex_x = true; }
        if b != 0 && bt & 8 != 0 { ea.rex_b = true; }
        let scale = if s == 1 { 0 } else if s == 2 { 1 } else if s == 4 { 2 } else if s == 8 { 3 } else { -1 };
        if scale < 0 { return ea, bad_ea(asize); }
        var md = 0;
        var base = 5;
        if b != 0 {
            base = bt & 7;
            let mm, d8 = memory_mod(eaflags, o, known, base != 5, shift, asize);
            md = mm;
            ea.disp8 = d8;
        }
        ea.has_sib = true;
        ea.bytes = if b == 0 || md == 2 { 4 } else { md };
        ea.modrm = modrm_byte(md, rfield, 4);
        ea.sib = sib_byte(scale, it, base);
        return ea, "";
    }
    let bsize = if b != 0 { reg_bits(b) } else { 0 };
    let isize = if i != 0 { reg_bits(i) } else { 0 };
    if (b != 0 && bsize == 16) || (i != 0 && isize == 16) || asize == 16 {
        return encode_ea16(m, rfield, asize, eaflags, known, o);
    }
    // 32- and 64-bit addressing.
    if b != 0 && (bsize != 32 && bsize != 64) { return ea, bad_ea(asize); }
    if i != 0 && (isize != 32 && isize != 64) { return ea, bad_ea(asize); }
    if b != 0 && i != 0 && bsize != isize { return ea, bad_ea(asize); }
    if m.disp_size == 16 || m.disp_size == 64 { return ea, bad_ea(asize); }
    let rsize = if b != 0 { bsize } else { isize };
    if rsize != asize { return ea, bad_ea(asize); }
    // Base and index as nasm reorganizes them.
    if s == 1 && bt != it && bt != -1 && it != -1 &&
       ((hb == b && ht == EAH_NOTBASE) || (hb == i && ht == EAH_MAKEBASE)) {
        let t = bt; bt = it; it = t;
        let t2 = b; b = i; i = t2;
    }
    if bt == -1 && s == 1 && !(hb == i && ht == EAH_NOTBASE) {
        // A single register is the base, unless a hint says otherwise.
        bt = it;
        b = i;
        it = -1;
        i = 0;
    }
    if ((s == 2 && it != 4 && (eaflags & EAF_TIMESTWO == 0 || ht == EAH_SUMMED)) || s == 3 || s == 5 || s == 9) && bt == -1 {
        // 3*EAX is EAX+2*EAX.
        bt = it;
        b = i;
        s--;
    }
    if it == -1 && (bt & 7) != 4 && eaflags & EAF_TIMESTWO != 0 && hb == b && ht == EAH_NOTBASE {
        // [nosplit eax*1] is a SIB with no base: [eax*1+0].
        it = bt;
        i = b;
        bt = -1;
        b = 0;
        s = 1;
    }
    if s == 1 && it == 4 {
        // esp cannot be an index: it goes in the base.
        let t = it; it = bt; bt = t;
        let t2 = i; i = b; b = t2;
    }
    if it == 4 || (s != 1 && s != 2 && s != 4 && s != 8 && it != -1) { return ea, bad_ea(asize); }
    if it != -1 && it & 8 != 0 { ea.rex_x = true; }
    if bt != -1 && bt & 8 != 0 { ea.rex_b = true; }
    if it == -1 && (bt & 7) != 4 && eaflags & EAF_SIB == 0 {
        // No SIB.
        var md = 0;
        var rm = 5;
        if bt != -1 {
            rm = bt & 7;
            let mm, d8 = memory_mod(eaflags, o, known, rm != 5, shift, asize);
            md = mm;
            ea.disp8 = d8;
        }
        ea.bytes = if bt == -1 || md == 2 { 4 } else { md };
        ea.modrm = modrm_byte(md, rfield, rm);
        return ea, "";
    }
    // A SIB.
    var index = 4;
    if it == -1 { s = 1; } else { index = it & 7; }
    let scale = if s == 1 { 0 } else if s == 2 { 1 } else if s == 4 { 2 } else if s == 8 { 3 } else { -1 };
    if scale < 0 { return ea, bad_ea(asize); }
    var md = 0;
    var base = 5;
    if bt != -1 {
        base = bt & 7;
        let mm, d8 = memory_mod(eaflags, o, known, base != 5, shift, asize);
        md = mm;
        ea.disp8 = d8;
    }
    ea.has_sib = true;
    ea.bytes = if bt == -1 || md == 2 { 4 } else { md };
    ea.modrm = modrm_byte(md, rfield, 4);
    ea.sib = sib_byte(scale, index, base);
    return ea, "";
}

fn bad_ea(asize: i64) -> u8[>..] { str("invalid ", asize, "-bit effective address") }

// encode_ea16 is process_ea's 16-bit addressing: [bx+si], [bp+di+8] and
// the rest of the eight ModRM forms, in 32-bit mode with a 67 prefix.
fn encode_ea16(m: const operand&, rfield: u8, asize: i64, eaflags: i64, known: bool, o: i64) -> EA, u8[>..] {
    var ea = EA { .. };
    if asize == 64 { return ea, bad_ea(asize); }
    // bx, bp, si, di are numbers 3, 5, 6, 7.
    var b = if m.base_id != 0 { reg_num(m.base_id) } else { -1 };
    var i = if m.index_id != 0 && m.mem_scale != 0 { reg_num(m.index_id) } else { -1 };
    for r in [b, i] {
        if r != -1 && r != 3 && r != 5 && r != 6 && r != 7 { return ea, bad_ea(asize); }
    }
    if (m.base_id != 0 && reg_bits(m.base_id) != 16) || (i != -1 && reg_bits(m.index_id) != 16) { return ea, bad_ea(asize); }
    if m.disp_size == 32 || m.disp_size == 64 { return ea, bad_ea(asize); }
    if m.mem_scale != 1 && i != -1 { return ea, bad_ea(asize); }
    if b == -1 && i != -1 { b = i; i = -1; }
    if (b == 6 || b == 7) && i != -1 { let t = b; b = i; i = t; }
    if b == i { return ea, bad_ea(asize); }
    if i != -1 && b != -1 && (i == 5 || i == 3 || b == 6 || b == 7) { return ea, bad_ea(asize); }
    if b == -1 { return ea, bad_ea(asize); }
    var rm = -1;
    if i != -1 {
        if i == 6 && b == 3 { rm = 0; } else if i == 7 && b == 3 { rm = 1; }
        else if i == 6 && b == 5 { rm = 2; } else if i == 7 && b == 5 { rm = 3; }
    } else {
        if b == 6 { rm = 4; } else if b == 7 { rm = 5; } else if b == 5 { rm = 6; } else if b == 3 { rm = 7; }
    }
    if rm == -1 { return ea, bad_ea(asize); }
    let md, d8 = memory_mod(eaflags, o, known, rm != 6, 0, 16);
    ea.bytes = md;
    ea.disp8 = d8;
    ea.modrm = modrm_byte(md, rfield, rm);
    return ea, "";
}

// vex_prefix appends the VEX or XOP prefix: two bytes (C5) where the map is
// 0F and X, B and W are clear, as nasm chooses, otherwise three (C4, or 8F
// for XOP).
fn vex_prefix(out: u8[>..]&, vx: const VexFields&, rex_w0: bool, rex_r: bool, rex_x: bool, rex_b: bool, vreg: i64, mode: Mode,
              force: i64) -> u8[>..] {
    // W is the form's, or REX.W (the operand size) for a ww form.
    let w = if vx.ww { rex_w0 } else { vx.w != 0 };
    if mode != BITS64 && (rex_r || rex_x || rex_b || vreg > 7 || (vx.ww && w)) {
        return "invalid operands in non-64-bit mode";
    }
    let vvvv = (~vreg & 15) as! u8;
    let lpp = ((vx.l & 1) << 2 | vx.pp) as! u8;
    if vx.kind == VX_VEX && vx.map == 1 && !rex_x && !rex_b && !w && force != ENC_VEX3 {
        out.push(0xC5);
        out.push((if rex_r { 0 } else { 0x80 }) | vvvv << 3 | lpp);
        return "";
    }
    if force == ENC_VEX2 { return "instruction not encodable with {vex2} prefix"; }
    out.push(if vx.kind == VX_XOP { 0x8F } else { 0xC4 });
    var b1 = (vx.map & 31) as! u8;
    if !rex_r { b1 |= 0x80; }
    if !rex_x { b1 |= 0x40; }
    if !rex_b { b1 |= 0x20; }
    out.push(b1);
    out.push((if w { 0x80 } else { 0 }) | vvvv << 3 | lpp);
    return "";
}

// evex_prefix appends the EVEX prefix, 62 P0 P1 P2, as nasm builds it: P0
// is R X B R' 0 mmm (inverted register bits; X is a vector r/m register's
// bit 4), P1 W vvvv 1 pp, P2 z L'L b V' aaa, where V' is the v register's
// bit 4 or a VSIB index's, aaa and z come from the first operand's {k} and
// {z}, and b is a broadcast, or embedded rounding or SAE, which take L'L
// (the rounding mode, or 0 for SAE) and need 512-bit vectors unless the
// form ignores the length.
fn evex_prefix(out: u8[>..]&, f: const Form&, ops: const operand[:], vx: const VexFields&, rex_w: bool, rex_r: bool,
               rex_x: bool, rex_b: bool, rex_r1: bool, rex_b1: bool, rex_x1: bool, vreg: i64, bcst: bool, mode: Mode) -> u8[>..] {
    if mode != BITS64 && (rex_r || rex_x || rex_b || rex_r1 || rex_b1 || rex_x1 || vreg > 7) {
        return "invalid operands in non-64-bit mode";
    }
    var ll = vx.l;
    var b = false;
    var rc = 0;
    for &o in ops {
        if o.rc != 0 && rc == 0 { rc = o.rc; }
    }
    if rc != 0 {
        if !vx.lig && vx.l != 2 {
            return str(if rc == RC_SAE { "suppress all exceptions" } else { "embedded rounding" }, " not possible for ",
                       128 << vx.l, "-bit vectors");
        }
        ll = if rc == RC_SAE { 0 } else { rc - 1 };
        b = true;
    } else if bcst {
        b = true;
    }
    var p0 = (vx.map & 7) as! u8 | 0xF0;
    if rex_r { p0 ^= 0x80; }
    if rex_x || rex_b1 { p0 ^= 0x40; }
    if rex_b { p0 ^= 0x20; }
    if rex_r1 { p0 ^= 0x10; }
    var p1 = vx.pp as! u8 | 0x7C;
    p1 ^= ((vreg & 15) << 3) as! u8;
    if vx.w != 0 { p1 |= 0x80; }
    var p2 = (ll << 5) as! u8 | 0x08;
    if vreg & 16 != 0 || rex_x1 { p2 ^= 0x08; }
    if b { p2 |= 0x10; }
    if ops.len > 0 {
        p2 |= (ops[0].mask & 7) as! u8;
        if ops[0].zero { p2 |= 0x80; }
    }
    out.push(0x62);
    out.push(p0);
    out.push(p1);
    out.push(p2);
    return "";
}

fn append_le(b: u8[>..]&, v: i64, n: i64) {
    for i in n {
        b.push((v >> (8 * i)) as! u8);
    }
}

// hex_byte is the value of two hex digits (an is_hex_byte token), as
// parse_uint(tok, 16, 8) reads them.
fn hex_byte(tok: const u8[:]) -> u8 { (digit_value(tok[0]) * 16 + digit_value(tok[1])) as! u8 }

fn is_hex_byte(tok: const u8[:]) -> bool {
    if tok.len != 2 { return false; }
    for c in tok {
        if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) { return false; }
    }
    return true;
}
