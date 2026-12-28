// asm.encode: matching an instruction to a table form and encoding it.

namespace asm;

import std;
import text;
import operands;

// A Mode is the CPU operating mode an instruction is assembled for. It
// selects which table forms are valid and how the encoder emits prefixes
// (REX, address-size, absolute vs RIP-relative memory).
type Mode = i64;

let BITS64 = 64; // long mode (default)
let BITS32 = 32; // 32-bit protected mode

// assemble encodes a single NASM/Intel-syntax instruction, in 64-bit mode,
// to machine code: the bytes, and an error or "". Coverage is data-driven
// from the NASM table and grows as code-string tokens are implemented;
// unsupported forms return an error rather than wrong bytes. Byte-exactness
// is checked against nasm in the differential tests.
fn assemble(src: const u8[:]) -> u8[>..], u8[>..] { return assemble_mode(src, BITS64); }

// data_width: the element byte width of a data-definition directive, or 0.
fn data_width(mnem: const u8[:]) -> i64 {
    if mnem == "DB" { return 1; }
    if mnem == "DW" { return 2; }
    if mnem == "DD" { return 4; }
    if mnem == "DQ" { return 8; }
    return 0;
}

// prefix_byte: a leading repeat/lock prefix mnemonic (upper-case) and its
// group-1 legacy prefix byte. These prefix an
// instruction on the same line — "rep stosb", "lock add [rax], 1" — and are
// emitted before the rest of the encoding (REX/66/67 follow), matching
// nasm's byte order.
fn prefix_byte(word: const u8[:]) -> u8, bool {
    if equal_fold(word, "REP") || equal_fold(word, "REPE") || equal_fold(word, "REPZ") { return 0xF3, true; }
    if equal_fold(word, "REPNE") || equal_fold(word, "REPNZ") { return 0xF2, true; }
    if equal_fold(word, "LOCK") { return 0xF0, true; }
    return 0, false;
}

// split_prefix reports a leading rep/repe/repne/lock prefix on a source line
// and returns the prefix byte plus the remaining instruction text (comment
// stripped). ok is false when the line has no such prefix (or is bare).
fn split_prefix(src: const u8[:]) -> u8, const u8[:], bool {
    let s = trim_space(strip_comment(src));
    let sp = index_any(s, " \t");
    if sp < 0 { return 0, "", false; }
    let b, is_pfx = prefix_byte(s[..sp]);
    if is_pfx { return b, trim_space(s[sp + 1..]), true; }
    return 0, "", false;
}

// assemble_mode is assemble for an explicit CPU mode (BITS32 or BITS64).
fn assemble_mode(src: const u8[:], mode: Mode) -> u8[>..], u8[>..] {
    var out: u8[>..] = [];
    let err = assemble_mode_to(out, src, mode);
    if err.len > 0 { return [], copy(err); }
    return out, "";
}

// assemble_mode_to is assemble_mode appending to out; on an error, what it
// appended is not to be used. A prefix is assembled by recursion.
recursive fn assemble_mode_to(out: u8[>..]&, src: const u8[:], mode: Mode) -> u8[>..] {
    let pfx, rest, ok = split_prefix(src);
    if ok {
        out.push(pfx);
        return assemble_mode_to(out, rest, mode);
    }
    return assemble_mode_body(out, src, mode);
}

// The encoding prefixes nasm takes before an instruction or before its
// first operand: {vex} (a VEX or XOP form), {vex2} and {vex3} (with a two-
// or three-byte prefix) and {evex}. nasm needs {vex} for the VEX forms of
// AVX-VNNI, AVX-IFMA, AVX-NE-CONVERT and AVX-VNNI-INT8/INT16, which it
// otherwise leaves to their EVEX forms.
let ENC_NONE = 0;
let ENC_VEX = 1;
let ENC_VEX2 = 2;
let ENC_VEX3 = 3;
let ENC_EVEX = 4;

// enc_prefix reads a leading braced prefix of s: the ENC_ value (0 when s
// does not start with '{'), the rest of s, and an error or "".
fn enc_prefix(s0: const u8[:]) -> i64, const u8[:], u8[>..] {
    let s = trim_space(s0);
    if s.len == 0 || s[0] != '{' { return ENC_NONE, s, ""; }
    let close = index_byte(s, '}');
    if close < 0 { return ENC_NONE, s, "unterminated braces"; }
    let t = str_lower(trim_space(s[1..close]));
    let rest = trim_space(s[close + 1..]);
    if t == "vex" { return ENC_VEX, rest, ""; }
    if t == "vex2" { return ENC_VEX2, rest, ""; }
    if t == "vex3" { return ENC_VEX3, rest, ""; }
    if t == "evex" { return ENC_EVEX, rest, ""; }
    return ENC_NONE, rest, str("the {", t, "} prefix is not supported");
}

// split_enc_prefixes takes the encoding prefix off a line, where nasm takes
// one: before the mnemonic or before the first operand. It returns the
// ENC_ value, the mnemonic and the operands, and an error or "".
fn split_enc_prefixes(src: const u8[:]) -> i64, u8[>..], const u8[:][>..], u8[>..] {
    let force, body, perr = enc_prefix(strip_comment(src));
    if perr.len > 0 { return 0, [], [], copy(perr); }
    var mnem, op_strs = parse_insn(body);
    if op_strs.len > 0 && op_strs[0].len > 0 && op_strs[0][0] == '{' {
        let f2, rest, err2 = enc_prefix(op_strs[0]);
        if err2.len > 0 { return 0, [], [], copy(err2); }
        if force != ENC_NONE { return 0, [], [], "instruction has conflicting prefixes"; }
        op_strs[0] = rest;
        if rest.len == 0 { op_strs.remove_at(0); }
        return f2, mnem, op_strs, "";
    }
    if force != ENC_NONE && body.len > 0 && body[0] == '{' { return 0, [], [], "instruction has conflicting prefixes"; }
    return force, mnem, op_strs, "";
}

// assemble_mode_body is the rest of assemble_mode_to, for a line with no
// prefix: a function of its own, since a recursive function may not store
// references and the operands hold views of the source.
fn assemble_mode_body(out: u8[>..]&, src: const u8[:], mode: Mode) -> u8[>..] {
    let force, mnem, op_strs, perr = split_enc_prefixes(src);
    if perr.len > 0 { return str("asm ", quoted(src), ": ", perr); }
    if mnem.len == 0 { return ""; }
    let w = data_width(mnem);
    if w != 0 { return assemble_data_to(out, w, op_strs); }
    var ops: operand[>..] = [];
    for s in op_strs {
        if attach_rounding(ops, s) { continue; }
        let op, pok = parse_operand(s);
        if !pok { return str("asm ", quoted(src), ": cannot parse operand ", quoted(s)); }
        ops.push(op);
    }
    return encode_ops_to(out, src, mnem, ops, mode, force);
}

// attach_rounding handles an operand that is only a rounding or SAE
// decoration ({rn-sae}, {sae}): nasm applies it to the operand before, and
// it counts as no operand of its own; a second one on the same operand
// replaces the rounding mode, as in nasm. It reports whether s was one; one
// with no operand before it is left to fail as an operand that cannot be
// parsed.
fn attach_rounding(ops: operand[>..]&, s: const u8[:]) -> bool {
    let rc = rounding_decoration(s);
    if rc == 0 || ops.len == 0 { return false; }
    let o .= ops[ops.len - 1];
    o.rc = rc;
    if rc == RC_SAE { o.rc_sae = true; } else { o.rc_er = true; }
    return true;
}

// encode_ops finds the matching table form for parsed operands and encodes
// it.
fn encode_ops(src: const u8[:], mnem: const u8[:], ops: operand[:], mode: Mode, force: i64 = 0) -> u8[>..], u8[>..] {
    var out: u8[>..] = [];
    let err = encode_ops_to(out, src, mnem, ops, mode, force);
    if err.len > 0 { return [], copy(err); }
    return out, "";
}

fn encode_ops_to(out: u8[>..]&, src: const u8[:], mnem: const u8[:], ops: operand[:], mode: Mode, force: i64 = 0) -> u8[>..] {
    // nasm peephole: "mov r64, imm" with imm in [0, 0xFFFFFFFF] is emitted as
    // the 32-bit "mov r32, imm" (which zero-extends to 64 bits) — 5-6 bytes
    // instead of the REX.W imm32 form's 7. Negative or wider immediates keep
    // the 64-bit form. 64-bit-only (no r64 in 32-bit mode).
    if mode == BITS64 && mnem == "MOV" && ops.len == 2 && ops[0].kind == OP_REG && ops[0].size == 64 &&
       ops[1].kind == OP_IMM && ops[1].imm >= 0 && ops[1].imm <= 0xFFFFFFFF {
        ops[0].size = 32;
    }

    var first_err: u8[>..] = [];
    var k = first_form(mnem);
    while k >= 0 {
        let f = &table[k];
        let bits = form_bits[k];
        k = next_form(k);
        if f.operands.len != ops.len { continue; }
        if !match_form(f, ops, mode, force, bits) { continue; }
        let b, err = encode_form(f, ops, mode, force);
        if err.len == 0 {
            out.append(b);
            return "";
        }
        // The first SIMD form that matches is the one, as in nasm: an error
        // encoding it is the instruction's error.
        if bits & FB_SIMD != 0 { return str("asm ", quoted(src), ": ", err); }
        if first_err.len == 0 { first_err.append(err); }
    }
    if first_err.len > 0 { return str("asm ", quoted(src), ": ", first_err); }
    if force == ENC_EVEX { return str("asm ", quoted(src), ": instruction not encodable with {evex} prefix"); }
    if force != ENC_NONE { return str("asm ", quoted(src), ": instruction not encodable with {vex} prefix"); }
    return str("asm ", quoted(src), ": no matching encoding form");
}

// assemble_data emits the bytes for a db/dw/dd/dq directive: comma-separated
// integers, and (for db) simple "…"/'…' string literals.
fn assemble_data(width: i64, args: const u8[:][:]) -> u8[>..], u8[>..] {
    var out: u8[>..] = [];
    let err = assemble_data_to(out, width, args);
    if err.len > 0 { return [], copy(err); }
    return out, "";
}

fn assemble_data_to(out: u8[>..]&, width: i64, args: const u8[:][:]) -> u8[>..] {
    for a0 in args {
        let a = trim_space(a0);
        if a.len == 0 { continue; }
        if width == 1 && a.len >= 2 && (a[0] == '"' || a[0] == '\'') && a[a.len - 1] == a[0] {
            out.append(a[1..a.len - 1]); // simple string literal (no escapes)
            continue;
        }
        let v, ok = parse_imm(a);
        if !ok { return str("asm: bad data value ", quoted(a)); }
        for i in width {
            out.push((v as! u64 >> (8 * i)) as! u8);
        }
    }
    return "";
}

// parse_insn splits a source line into an upper-case mnemonic and operands.
fn parse_insn(src0: const u8[:]) -> u8[>..], const u8[:][>..] {
    var ops: const u8[:][>..] = [];
    let src = trim_space(strip_comment(src0));
    if src.len == 0 { return [], ops; }
    let sp = index_any(src, " \t");
    if sp < 0 { return str_upper(src), ops; }
    for o0 in split_operands(src[sp + 1..]) {
        let o = trim_space(o0);
        if o.len > 0 { ops.push(o); }
    }
    return str_upper(src[..sp]), ops;
}

// split_operands splits an operand list on commas that are not inside a
// string literal, so "db 'hello, world', 10" is two operands rather than
// three.
fn split_operands(s: const u8[:]) -> const u8[:][>..] {
    var out: const u8[:][>..] = [];
    var start = 0;
    var quote: u8 = 0;
    for c, i in s {
        if quote != 0 {
            if c == quote { quote = 0; }
        } else if c == '\'' || c == '"' {
            quote = c;
        } else if c == ',' {
            out.push(s[start..i]);
            start = i + 1;
        }
    }
    out.push(s[start..]);
    return out;
}

// match_form reports whether form f takes the operands; bits are the
// form's form_bits.
fn match_form(f: const Form&, ops: const operand[:], mode: Mode, force: i64, bits: u8) -> bool {
    if f.operands.len != ops.len { return false; }
    // nasm takes an NF! form only with APX's {nf} prefix ("ror ecx, edx, 7"
    // as RORX), which goose-asm does not take.
    if bits & FB_NF != 0 { return false; }
    // NOLONG: not valid in 64-bit (long) mode. LONG: valid only in long
    // mode (i.e. not in 32-bit). Filter by the target mode.
    if mode == BITS64 && bits & FB_NOLONG != 0 { return false; }
    if mode != BITS64 && bits & FB_LONG != 0 { return false; }
    if force != ENC_NONE {
        // {vex}, {vex2}, {vex3} take a VEX or XOP form, {evex} an EVEX one.
        if bits & FB_SIMD == 0 { return false; }
        if bits & (if force == ENC_EVEX { FB_EVEX } else { FB_VEX }) == 0 { return false; }
    }
    if bits & FB_SIMD != 0 { return match_simd(f, ops, force); }
    for tok, i in f.operands {
        if decorated(ops[i]) || ops[i].to != str_contains(tok, "|to") || !match_operand(strip_mods(tok), ops[i]) {
            return false;
        }
    }
    return true;
}

// strip_mods removes operand-type modifiers we don't yet act on.
fn strip_mods(tok0: const u8[:]) -> const u8[:] {
    var tok = tok0;
    let i = index_byte(tok, '|');
    if i >= 0 { tok = tok[..i]; }
    return trim_right_set(tok, "?*");
}

fn match_operand(tok: const u8[:], op: const operand&) -> bool {
    // The x87, segment, control, debug and test registers.
    if tok == "fpureg" { return op.kind == OP_REG && op.cls == RC_FPU; }
    if tok == "fpu0" { return op.kind == OP_REG && op.cls == RC_FPU && op.reg == 0; }
    if tok == "reg_sreg" { return op.kind == OP_REG && op.cls == RC_SREG; }
    if tok == "reg_creg" { return op.kind == OP_REG && op.cls == RC_CREG; }
    if tok == "reg_dreg" { return op.kind == OP_REG && op.cls == RC_DREG; }
    if tok == "reg_treg" { return op.kind == OP_REG && op.cls == RC_TREG; }
    if tok.len == 6 && has_prefix(tok, "reg_") && tok[5] == 's' {
        for sn, i in seg_names {
            if tok[4..] == sn { return op.kind == OP_REG && op.cls == RC_SREG && op.reg == i; }
        }
    }
    if op.kind == OP_REG && op.cls != RC_GPR { return false; }
    if has_prefix(tok, "reg_") {
        if op.kind != OP_REG { return false; }
        let g, ok = lookup_gpr(tok[4..]);
        return ok && op.reg == g.num && op.size == g.size && op.high_byte == g.high_byte;
    }
    if tok == "reg8" || tok == "reg16" || tok == "reg32" || tok == "reg64" {
        return op.kind == OP_REG && op.size == reg_tok_size(tok);
    }
    if tok == "rm8" || tok == "rm16" || tok == "rm32" || tok == "rm64" {
        let n = reg_tok_size(tok);
        if op.kind == OP_REG { return op.size == n; }
        return op.kind == OP_MEM && (op.mem_size == n || op.mem_size == 0);
    }
    if tok == "mem" { return op.kind == OP_MEM; }
    if tok == "mem8" || tok == "mem16" || tok == "mem32" || tok == "mem64" {
        return op.kind == OP_MEM && (op.mem_size == reg_tok_size(tok) || op.mem_size == 0);
    }
    // The wider memory operands (mem80 of the x87 loads and stores, mem128
    // of CMPXCHG16B, …).
    if tok == "mem80" || tok == "mem128" || tok == "mem256" || tok == "mem512" {
        let n, _ = atoi(tok[3..]);
        return op.kind == OP_MEM && (op.mem_size == n || op.mem_size == 0);
    }
    if tok == "imm" { return op.kind == OP_IMM; }
    if tok == "imm8" || tok == "imm16" || tok == "imm32" {
        return op.kind == OP_IMM && fits_imm(op.imm, reg_tok_size(tok));
    }
    if tok == "imm64" { return op.kind == OP_IMM; }
    if tok == "unity" { return op.kind == OP_IMM && op.imm == 1; }
    if tok == "sbyteword16" || tok == "sbytedword32" || tok == "sbytedword64" {
        return op.kind == OP_IMM && fits_signed(op.imm, 8);
    }
    if tok == "sdword64" { return op.kind == OP_IMM && fits_signed(op.imm, 32); }
    if tok == "short" || tok == "near" || tok == "near|short" { return op.kind == OP_TARGET; }
    return false;
}

fn reg_tok_size(tok: const u8[:]) -> i64 {
    if has_suffix(tok, "8") { return 8; }
    if has_suffix(tok, "16") { return 16; }
    if has_suffix(tok, "32") { return 32; }
    if has_suffix(tok, "64") { return 64; }
    return 0;
}

// The code-string tokens that emit nothing in this mode: prefix and
// constraint markers.
fn is_silent_token(tok: const u8[:]) -> bool {
    return tok == "o32" || tok == "o8" || tok == "osz" || tok == "osm" || tok == "odf" || tok == "nw" || tok == "o64nw" ||
        tok == "a16" || tok == "a32" || tok == "a64" || tok == "asz" || tok == "adf" ||
        has_prefix(tok, "norex") || has_prefix(tok, "nof") || has_prefix(tok, "norep") ||
        tok == "repe" || tok == "repne" || tok == "rep" ||
        tok == "nohi" || tok == "np" || tok == "hle" || tok == "hlexr" || has_prefix(tok, "hlen") ||
        tok == "wait" || tok == "resb" || tok == "!osp" || tok == "!asp";
}

// encode_form interprets a form's code-string into machine code for the
// given operands. Operand roles come from the form's enc_order ("mr", "rm",
// "mi", "rvm", …; a '+' gives the operand before it a second role, as in
// "r+vm").
fn encode_form(f: const Form&, ops: const operand[:], mode: Mode, force: i64 = 0) -> u8[>..], u8[>..] {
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
        else if role == 'm' { mi = k; }
        else if role == 'i' { ii = k; }
        // The second immediate. Four shapes in insns.dat carry one: ENTER
        // (iw ib,u), far JMP and CALL ptr16:16/32 (i# iw), and EXTRQ/INSERTQ
        // (ib,u ib,u). Until this case existed the role was unhandled, every
        // immediate token read the first operand, and each of those
        // instructions assembled with its first immediate emitted twice —
        // `enter 16, 3` became `enter 16, 16`, a working instruction with the
        // wrong nesting level, which is the kind of wrong that runs.
        else if role == 'j' { ji = k; }
        else if role == 'v' { vi = k; }
        else if role == 's' { si = k; }
        k++;
    }
    var reg_op:  const operand? = null;
    var rm_op:   const operand? = null;
    var imm_op:  const operand? = null;
    var imm2_op: const operand? = null;
    var vex_op:  const operand? = null;
    var is4_op:  const operand? = null;
    for &o, i in ops {
        if i == ri { reg_op .= o; }
        if i == mi { rm_op .= o; }
        if i == ii { imm_op .= o; }
        if i == ji { imm2_op .= o; }
        if i == vi { vex_op .= o; }
        if i == si { is4_op .= o; }
    }

    // Immediate tokens consume these in order. The fallback when the queue
    // runs dry is the old behaviour — reuse the first immediate — so forms
    // with a single immediate encode exactly as they did.
    let queue_len = if imm2_op != null { 2 } else { 1 };
    var imm_idx = 0;
    fn next_imm() -> i64 {
        if imm_idx < queue_len {
            let k = imm_idx;
            imm_idx++;
            if k == 0 { return imm_val(imm_op); }
            return imm_val(imm2_op);
        }
        return imm_val(imm_op);
    }

    // The legacy prefixes, in nasm's order: 67, 66, then F2 or F3. A 66,
    // F2 or F3 written before the opcode (and its map) is a mandatory
    // prefix of the instruction, and goes before REX with the others.
    var pwait = false;
    var p67 = false;
    var p66 = false;
    var prep: u8 = 0;
    var rex_w = false;
    var rex_r = false;
    var rex_x = false;
    var rex_b = false;
    var rex_forced = false;
    var opt_mask = 0;           // optw, optd: operand sizes whose prefix is left out
    var rex_l = false;          // rex.l: in 32-bit mode, LOCK is REX.R (cr8)
    var rex_r1 = false;         // EVEX: bit 4 of the reg field's register (R')
    var rex_b1 = false;         // EVEX: bit 4 of a vector r/m register (X)
    var rex_x1 = false;         // EVEX: bit 4 of a VSIB index (V')
    var opcode: u8[>..] = [];
    var imm:    u8[>..] = [];
    var have_modrm = false;
    var reg_field: u8 = 0;
    var rm_fixed = -1;          // /mrb: the r/m field fixed, mod 3
    var prefix_ok = true;       // no opcode byte or map yet
    var vx = VexFields { .. };  // a VEX, XOP or EVEX prefix's fields
    var vsib = 0;               // the VSIB index class the form takes
    let is_simd = is_simd_form(f);

    var no_w = false;
    for t in fields(f.code) {
        if t == "nw" || t == "o64nw" { no_w = true; }
    }

    for tok in fields(f.code) {
        if prefix_ok && (tok == "66" || tok == "f2" || tok == "f3") {
            if tok == "66" { p66 = true; } else if tok == "f2" { prep = 0xF2; } else { prep = 0xF3; }
        } else if is_hex_byte(tok) {
            // A byte after the ModRM (the predicate of CMPEQPS, "0f c2 /r
            // 00") follows it, as nasm writes the code in order.
            let b, _ = parse_uint(tok, 16, 8);
            if have_modrm { imm.push(b as! u8); } else { opcode.push(b as! u8); }
            prefix_ok = false;
        } else if tok == "0f" {
            opcode.push(0x0f);
            prefix_ok = false;
        } else if tok == "0f38" {
            opcode.push(0x0f);
            opcode.push(0x38);
            prefix_ok = false;
        } else if tok == "0f3a" {
            opcode.push(0x0f);
            opcode.push(0x3a);
            prefix_ok = false;
        } else if has_prefix(tok, "vex.") || has_prefix(tok, "xop.") || has_prefix(tok, "evex.") {
            let v, vok = parse_vex(tok);
            if !vok || v.apx { return [], str("unsupported code token ", quoted(tok), " (in ", quoted(f.code), ")"); }
            vx = v;
            prefix_ok = false;
        } else if tok == "wait" {
            pwait = true; // x87 FWAIT (F-variant of FNxxx), before every prefix as nasm writes it
        } else if tok.len == 4 && tok[2..] == "+r" && is_hex_byte(tok[..2]) {
            let b, _ = parse_uint(tok[..2], 16, 8);
            var r = reg_op;
            if r == null { r .= rm_op; }
            guard r && r.kind == OP_REG else { return [], "+r needs a register operand"; }
            opcode.push((b + (r.reg & 7) as u64) as! u8);
            if r.reg >= 8 { rex_b = true; }
            if r.need_rex { rex_forced = true; }
            prefix_ok = false;
        } else if tok == "/r" {
            let r = reg_op;
            guard r else { return [], "/r needs a reg operand"; }
            have_modrm = true;
            reg_field = (r.reg & 7) as u8;
            if r.reg & 8 != 0 { rex_r = true; }
            if r.reg & 16 != 0 { rex_r1 = true; }
            if r.need_rex { rex_forced = true; }
            prefix_ok = false;
        } else if tok.len == 2 && tok[0] == '/' && tok[1] >= '0' && tok[1] <= '7' {
            have_modrm = true;
            reg_field = tok[1] - '0';
            prefix_ok = false;
        } else if tok.len == 4 && tok[0] == '/' && tok[1] == '3' && tok[2] == 'r' && tok[3] >= '0' && tok[3] <= '7' {
            // /3rN: a ModRM of mod 3, the reg field from the r operand and
            // the r/m field N (TILEZERO).
            let r = reg_op;
            guard r else { return [], "/r needs a reg operand"; }
            have_modrm = true;
            reg_field = (r.reg & 7) as u8;
            if r.reg >= 8 { rex_r = true; }
            rm_fixed = tok[3] - '0';
            prefix_ok = false;
        } else if tok == "o16" {
            if opt_mask & 16 == 0 { p66 = true; }
        } else if tok == "o64" || tok == "w1" {
            if opt_mask & 64 == 0 { rex_w = true; }
        } else if tok == "optw" {
            // The operation is the same at 16, 32 and 64 bits (moves of a
            // segment register): nasm leaves out the size prefix.
            opt_mask = 16 | 32 | 64;
        } else if tok == "optd" {
            opt_mask = 64;
        } else if tok == "rex.l" {
            rex_l = true;
        } else if tok == "w0" {
            // REX.W not used (nasm's norexw): no byte.
        } else if tok == "f3i" {
            prep = 0xF3;
        } else if tok == "f2i" {
            prep = 0xF2;
        } else if tok == "66i" {
            p66 = true;
        } else if tok == "ib" || tok == "ib,s" || tok == "ib,u" {
            imm.push(next_imm() as! u8);
            prefix_ok = false;
        } else if has_prefix(tok, "ib^") || has_prefix(tok, "ib,u^") || has_prefix(tok, "ib,s^") {
            // An immediate XORed with a constant (ROLX is RORX with the count
            // reflected).
            let x, xok = parse_uint(tok[index_byte(tok, '^') + 1..], 16, 8);
            if !xok { return [], str("unsupported code token ", quoted(tok), " (in ", quoted(f.code), ")"); }
            imm.push((next_imm() ^ x as i64) as! u8);
            prefix_ok = false;
        } else if tok == "iw" {
            append_le(imm, next_imm(), 2);
            prefix_ok = false;
        } else if tok == "id" || tok == "id,s" {
            append_le(imm, next_imm(), 4);
            prefix_ok = false;
        } else if tok == "iq" {
            append_le(imm, next_imm(), 8);
            prefix_ok = false;
        } else if tok == "/is4" {
            // A register in the immediate's high nibble: the s operand, with
            // the low nibble the i operand's (or 0).
            let s = is4_op;
            guard s && s.kind == OP_REG else { return [], "/is4 needs a register operand"; }
            var low: i64 = 0;
            if imm_op != null { low = next_imm() & 15; }
            imm.push(((s.reg << 4) | ((s.reg & 0x10) >> 1) | low) as! u8);
            prefix_ok = false;
        } else if tok == "vsibx" || tok == "vm32x" || tok == "vm64x" {
            vsib = RC_XMM;
        } else if tok == "vsiby" || tok == "vm32y" || tok == "vm64y" {
            vsib = RC_YMM;
        } else if tok == "vsibz" || tok == "vm32z" || tok == "vm64z" {
            vsib = RC_ZMM;
        } else if tok == "rel8" {
            imm.push(imm_val(imm_op) as! u8); // branch displacement (rel8)
        } else if tok == "rel" || tok == "rel32" {
            append_le(imm, imm_val(imm_op), 4); // branch displacement (rel32)
        } else if tok == "os" {
            // branch operand-size marker — no prefix in 64-bit mode.
        } else if is_silent_token(tok) {
            // Prefix/constraint markers with no byte output in this mode.
        } else {
            return [], str("unsupported code token ", quoted(tok), " (in ", quoted(f.code), ")");
        }
    }

    // A vector register numbered 16-31 needs EVEX; a high-byte register
    // cannot be in a VEX, XOP or EVEX instruction.
    for &o in ops {
        if vx.kind != VX_EVEX && o.kind == OP_REG && o.cls != RC_GPR && o.reg >= 16 {
            return [], "registers 16-31 need an EVEX encoding";
        }
        if vx.kind != 0 && o.kind == OP_REG && o.high_byte {
            return [], "cannot use a high byte register in a VEX instruction";
        }
    }

    // ModRM (+ SIB + displacement), built once the reg field and rm operand
    // are known.
    var modrm: u8[>..] = [];
    if have_modrm {
        let m = rm_op;
        if rm_fixed >= 0 {
            modrm.push(0xC0 | reg_field << 3 | rm_fixed as! u8);
        } else {
            guard m else { return [], "ModRM needs an rm operand"; }
            if m.kind == OP_REG {
                if m.bcst != 0 { return [], "broadcast not allowed with register operand"; }
                modrm.push(0xC0 | reg_field << 3 | (m.reg & 7) as u8);
                if m.reg & 8 != 0 { rex_b = true; }
                if m.reg & 16 != 0 { rex_b1 = true; }
                if m.need_rex { rex_forced = true; }
            } else {
                if m.rc != 0 { return [], "embedded rounding is available only with register-register operations"; }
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
                let rx, rb, err = encode_mem(modrm, m, reg_field, mode, vsib, is_simd, has_flag(f, "SIB"), shift);
                if err.len > 0 { return [], copy(err); }
                rex_x = rex_x || rx;
                rex_b = rex_b || rb;
                // Address-size override (0x67) is needed when the memory operand's
                // register width differs from the mode's default address size:
                // 32-bit registers in 64-bit mode, or 16-bit in 32-bit mode (the
                // latter unsupported here).
                if mode == BITS64 && m.base_size == 32 { p67 = true; }
            }
        }
    } else if vsib != 0 {
        return [], "VSIB needs a memory operand";
    }

    var out: u8[>..] = [];
    if vx.kind == VX_EVEX {
        let err = evex_prefix(out, f, ops, vx, p67, rex_r, rex_x, rex_b, rex_r1, rex_b1, rex_x1, vex_op, rm_op, mode);
        if err.len > 0 { return [], copy(err); }
        out.append(opcode);
        out.append(modrm);
        out.append(imm);
        return out, "";
    }
    if vx.kind != 0 {
        let err = vex_prefix(out, vx, p67, rex_w, rex_r, rex_x, rex_b, vex_op, mode, force);
        if err.len > 0 { return [], copy(err); }
        out.append(opcode);
        out.append(modrm);
        out.append(imm);
        return out, "";
    }

    if no_w { rex_w = false; }
    // In 32-bit mode a control register numbered 8-15 takes LOCK for
    // REX.R (rex.l), as nasm writes it.
    var plock = false;
    if mode != BITS64 && rex_l && rex_r && !rex_w && !rex_x && !rex_b && !rex_forced {
        plock = true;
        rex_r = false;
    }
    // 32-bit protected mode has no REX prefix: a form that needs one (a
    // 64-bit operand via o64, or an extended register r8–r15 / SPL-style byte
    // reg) is simply not encodable here.
    if mode != BITS64 && (rex_w || rex_r || rex_x || rex_b || rex_forced) {
        return [], "form requires REX (64-bit only), not valid in 32-bit mode";
    }
    if pwait { out.push(0x9b); }
    if p67 { out.push(0x67); }
    if plock { out.push(0xF0); }
    if p66 { out.push(0x66); }
    if prep != 0 { out.push(prep); }
    if rex_w || rex_r || rex_x || rex_b || rex_forced {
        var rex: u8 = 0x40;
        if rex_w { rex |= 0x08; }
        if rex_r { rex |= 0x04; }
        if rex_x { rex |= 0x02; }
        if rex_b { rex |= 0x01; }
        out.push(rex);
    }
    out.append(opcode);
    out.append(modrm);
    out.append(imm);
    return out, "";
}

// vex_prefix appends 67 if the address size needs it and the VEX or XOP
// prefix: two bytes (C5) where the map is 0F and X, B and W are clear, as
// nasm chooses, otherwise three (C4, or 8F for XOP).
fn vex_prefix(out: u8[>..]&, vx: const VexFields&, p67: bool, rex_w0: bool, rex_r: bool, rex_x: bool, rex_b: bool,
              vex_op: const operand?, mode: Mode, force: i64) -> u8[>..] {
    var vreg: i64 = 0;
    if vex_op != null { vreg = vex_op.reg; }
    // W is the form's, or REX.W (the operand size) for a ww form.
    let w = if vx.ww { rex_w0 } else { vx.w != 0 };
    if mode != BITS64 && (rex_r || rex_x || rex_b || vreg > 7 || (vx.ww && w)) {
        return "invalid operands in non-64-bit mode";
    }
    if p67 { out.push(0x67); }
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

// evex_prefix appends 67 if the address size needs it and the EVEX prefix,
// 62 P0 P1 P2, as nasm builds it: P0 is R X B R' 0 mmm (inverted register
// bits; X is a vector r/m register's bit 4), P1 W vvvv 1 pp, P2 z L'L b V'
// aaa, where V' is the v register's bit 4 or a VSIB index's, aaa and z come
// from the first operand's {k} and {z}, and b is a broadcast, or embedded
// rounding or SAE, which take L'L (the rounding mode, or 0 for SAE) and
// need 512-bit vectors unless the form ignores the length.
fn evex_prefix(out: u8[>..]&, f: const Form&, ops: const operand[:], vx: const VexFields&, p67: bool, rex_r: bool,
               rex_x: bool, rex_b: bool, rex_r1: bool, rex_b1: bool, rex_x1: bool, vex_op: const operand?,
               rm_op: const operand?, mode: Mode) -> u8[>..] {
    var vreg: i64 = 0;
    if vex_op != null { vreg = vex_op.reg; }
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
    } else if rm_op != null && rm_op.kind == OP_MEM && rm_op.bcst != 0 {
        b = true;
    }
    if p67 { out.push(0x67); }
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

// encode_mem appends the ModRM (+ SIB + displacement) bytes for a memory
// operand, given the ModRM.reg field value, and reports whether REX.X /
// REX.B are needed, and an error or "". vsib is the class of vector index a
// VSIB form takes (0 for none: a vector index is then an error, as in nasm).
// is_simd selects nasm's rule for a zero displacement, [rax+0] with no
// displacement byte, for the SIMD forms; the integer forms keep theirs.
// force_sib is for a form that takes its memory operand through a SIB
// byte only (the AMX loads and stores, nasm's SIB flag). shift is EVEX's
// disp8*N as a power of two: an 8-bit displacement counts units of N.
fn encode_mem(out: u8[>..]&, m: const operand&, reg: u8, mode: Mode, vsib: i64, is_simd: bool, force_sib: bool = false,
              shift: i64 = 0) -> bool, bool, u8[>..] {
    var rex_x = false;
    var rex_b = false;
    let vector_index = m.mem_index >= 0 && m.index_cls != RC_GPR;
    if vector_index != (vsib != 0) || (vsib != 0 && m.index_cls != vsib) {
        return false, false, str("invalid ", if mode == BITS64 { 64 } else { 32 }, "-bit effective address");
    }
    if m.mem_rip {
        if mode != BITS64 { return false, false, "RIP-relative addressing is 64-bit only"; }
        if vsib != 0 { return false, false, "invalid 64-bit effective address"; }
        if force_sib { return false, false, "instruction requires SIB encoding, cannot be RIP-relative"; }
        out.push(reg << 3 | 0x05); // mod=00, rm=101 → RIP-relative disp32
        append_le(out, m.mem_disp, 4);
        return false, false, "";
    }
    let base = m.mem_base;
    let index = m.mem_index;
    if index == 4 && !vector_index { return false, false, "rsp cannot be an index register"; }
    if index >= 0 && m.index_rex { rex_x = true; }
    if base >= 0 && m.base_rex { rex_b = true; }

    // A no-base absolute [disp32]: in 64-bit mode mod=00/rm=101 means
    // RIP-relative, so an absolute address must go through a SIB with no
    // base. In 32-bit mode mod=00/rm=101 *is* absolute disp32, so use it
    // directly (unless there's an index, which still needs a SIB).
    if base < 0 && index < 0 && mode != BITS64 {
        out.push(reg << 3 | 0x05);
        append_le(out, m.mem_disp, 4);
        return rex_x, rex_b, "";
    }

    let use_sib = index >= 0 || base < 0 || (base & 7) == 4 || force_sib;

    var mod:  u8      = 0;
    var disp: u8[>..] = [];
    let no_disp = if is_simd { m.mem_disp == 0 } else { !m.mem_has_disp };
    if base < 0 {
        append_le(disp, m.mem_disp, 4); // disp32, no base
    } else if no_disp && (base & 7) != 5 {
        mod = 0;
    } else if fits_signed(m.mem_disp >> shift, 8) && (m.mem_disp >> shift) << shift == m.mem_disp {
        mod = 1;
        disp.push((m.mem_disp >> shift) as! u8);
    } else {
        mod = 2;
        append_le(disp, m.mem_disp, 4);
    }
    if base >= 0 && (base & 7) == 5 && mod == 0 { // rbp/r13: force disp8=0
        mod = 1;
        disp.clear();
        disp.push(0);
    }

    if use_sib {
        var scale_bits: u8 = 0;
        if m.mem_scale == 2 { scale_bits = 1; }
        else if m.mem_scale == 4 { scale_bits = 2; }
        else if m.mem_scale == 8 { scale_bits = 3; }
        var idx: u8 = 4; // 100 = no index
        if index >= 0 { idx = (index & 7) as u8; }
        var bse: u8 = 5; // 101 = no base (with mod=00 → disp32)
        if base >= 0 { bse = (base & 7) as u8; }
        out.push(mod << 6 | reg << 3 | 4); // rm=100 → SIB follows
        out.push(scale_bits << 6 | idx << 3 | bse);
    } else {
        out.push(mod << 6 | reg << 3 | (base & 7) as u8);
    }
    out.append(disp);
    return rex_x, rex_b, "";
}

fn imm_val(o: const operand?) -> i64 {
    guard o else { return 0; }
    return o.imm;
}

fn append_le(b: u8[>..]&, v: i64, n: i64) {
    for i in n {
        b.push((v >> (8 * i)) as! u8);
    }
}

fn is_hex_byte(tok: const u8[:]) -> bool {
    if tok.len != 2 { return false; }
    for c in tok {
        if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) { return false; }
    }
    return true;
}
