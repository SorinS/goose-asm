// asm.operands: an instruction's prefixes and operands, read as nasm's
// parse_line reads them (asm/parser.c).
//
// An operand is a register, an immediate or a memory reference, each with
// the sizes, modifiers and decorations written on it. The expressions in it
// are evaluated (eval.goose) where the line is assembled, so an immediate
// or a displacement carries what nasm's operand carries: its offset, the
// segment it is relative to (a section, an extern) or none, a WRT target,
// and whether it was a plain number, self-relative or not yet known.

namespace asm;

import std;
import dictionary;
import text;

// An operand's kind.
let OP_NONE = 0;
let OP_REG = 1;     // a register (its class in cls)
let OP_IMM = 2;     // an immediate
let OP_MEM = 3;     // a memory reference

// A register class: an operand's cls, a memory operand's index_cls.
let RC_GPR = 0;     // rax … r15 and their parts
let RC_XMM = 1;     // xmm0-31
let RC_YMM = 2;     // ymm0-31
let RC_ZMM = 3;     // zmm0-31
let RC_MMX = 4;     // mm0-7
let RC_KREG = 5;    // k0-7, the AVX-512 mask registers
let RC_TMM = 6;     // tmm0-7, the AMX tiles
let RC_FPU = 7;     // st0-7, the x87 stack
let RC_SREG = 8;    // es, cs, ss, ds, fs, gs (0-5), segr6, segr7
let RC_CREG = 9;    // cr0-15
let RC_DREG = 10;   // dr0-15
let RC_TREG = 11;   // tr0-7

// The rounding and SAE decorations (operand.rc), as nasm writes them after
// an operand: {rn-sae}, {rd-sae}, {ru-sae}, {rz-sae} (EVEX.RC 0 to 3, plus
// one) and {sae}.
let RC_SAE = 5;

// A memory reference's flags, as nasm's eaflags: [rel …], [abs …],
// [byte …] and [word|dword|qword …] (the displacement's size), [nosplit …],
// and an fs or gs override.
let EAF_REL = 1;
let EAF_ABS = 2;
let EAF_BYTEOFFS = 4;
let EAF_WORDOFFS = 8;
let EAF_TIMESTWO = 16;
let EAF_FS = 32;
let EAF_GS = 64;
let EAF_SIB = 128;

// The modifiers an operand may carry (operand.mods), as nasm's operand
// type bits: far, near, short and abs, and to, colon and strict.
let MOD_FAR: u64 = 1 << 40;
let MOD_NEAR: u64 = 1 << 41;
let MOD_SHORT: u64 = 1 << 42;
let MOD_ABS: u64 = 1 << 43;
let MOD_TO: u64 = 1 << 4;
let MOD_COLON: u64 = 1 << 5;
let MOD_STRICT: u64 = 1 << 6;

// An operand is a parsed source operand.
struct operand {
    kind:      i64  = OP_NONE,
    reg:       i64  = 0,      // register number 0..31 (OP_REG)
    cls:       i64  = RC_GPR, // register class (OP_REG)
    size:      i64  = 0,      // GPR width in bits: 8/16/32/64 (OP_REG); 0 for the other classes
    high_byte: bool = false,  // ah/ch/dh/bh — legacy high-byte registers (no REX)
    need_rex:  bool = false,  // spl/bpl/sil/dil or r8..r15 — presence forces/uses REX
    xsize:     i64  = 0,      // the size a keyword gave it (byte … zword), in bits; 0 for none
    mods:      u64  = 0,      // MOD_ bits

    // The value of an immediate, or a memory reference's displacement: its
    // offset (imm, mem_disp), the segment it is relative to (NO_SEG for a
    // number), its WRT target, and whether it was a plain number (simple),
    // depended on a symbol not yet defined (unknown, forward), or had the
    // current section subtracted ("label - $": selfrel).
    imm:     i64  = 0,
    seg:     i64  = NO_SEG,
    wrt:     i64  = NO_SEG,
    simple:  bool = false,
    unknown: bool = false,
    forward: bool = false,
    selfrel: bool = false,

    // A memory reference (OP_MEM): [base + index*scale + disp], as nasm's
    // parse_mref leaves it (base_id and index_id are register ids, 0 for
    // none; the encoder chooses the encoding as process_ea does), and the
    // fields the encoder reads: the registers' numbers (-1 for none), their
    // REX bits and width, and the index's class (a vector register makes
    // it VSIB).
    base_id:   i64  = 0,
    index_id:  i64  = 0,
    mem_base:  i64  = -1,
    mem_index: i64  = -1,
    mem_scale: i64  = 0,
    mem_disp:  i64  = 0,
    mem_size:  i64  = 0,      // the size keyword's, in bits (xsize)
    mem_rip:   bool = false,  // RIP-relative ([rel …] or default rel)
    base_rex:  bool = false,
    index_rex: bool = false,
    base_size: i64  = 0,      // the address registers' width: 16, 32 or 64; 0 for none
    index_cls: i64  = RC_GPR,
    eaflags:   i64  = 0,      // EAF_ bits
    disp_size: i64  = 0,      // the displacement's size keyword ([dword …]), in bits
    hint_reg:  i64  = 0,      // nasm's base-register hint (eval.goose)
    hint_kind: i64  = 0,

    // Decorations (EVEX), as nasm writes them after an operand: {k1}-{k7},
    // {z}, {1toN}, and a separate {rn-sae} … or {sae}, which applies to the
    // operand before it. regset is a register set's size, "zmm4+3" is 4.
    mask:   i64  = 0,     // opmask register 1-7, 0 for none
    zero:   bool = false, // {z}
    bcst:   i64  = 0,     // N of {1toN}, 0 for none
    rc:     i64  = 0,     // 1-4 for {rn,rd,ru,rz-sae}, RC_SAE for {sae}, 0 for none (the last written)
    rc_er:  bool = false, // some rounding decoration was written
    rc_sae: bool = false, // {sae} was written
    regset: i64  = 0,
    to:     bool = false, // nasm's "to" before an x87 register ("fadd to st1")
}

// decorated reports whether op carries any decoration.
fn decorated(op: const operand&) -> bool { op.mask != 0 || op.zero || op.bcst != 0 || op.rc != 0 || op.regset != 0 }

// seg_names are the segment registers by number.
let seg_names: const u8[:][6] = ["es", "cs", "ss", "ds", "fs", "gs"];

// apply_brace records the decoration of a {…} that follows an operand
// ({k1}-{k7}, {z}, {1to2}-{1to32}), reporting false for a malformed or
// repeated one, or one nasm takes only on its own ({rn-sae}, {sae}), as
// nasm refuses those. Written twice, a broadcast's counts are ORed (1to2 is
// 0, 1to4 1, …, 1to32 4), as nasm does.
fn apply_brace(op: operand&, brace: const u8[:]) -> bool {
    if brace.len < 2 { return false; }
    let t = str_lower(trim_space(brace[1..brace.len - 1]));
    if t.len == 2 && t[0] == 'k' && t[1] >= '1' && t[1] <= '7' {
        if op.mask != 0 { return false; }
        op.mask = t[1] - '0';
        return true;
    }
    if t == "z" { op.zero = true; return true; }
    if t == "1to2" || t == "1to4" || t == "1to8" || t == "1to16" || t == "1to32" {
        let n, _ = atoi(t[3..]);
        var code = 0;
        while (2 << code) < n { code++; }
        var old = 0;
        if op.bcst != 0 { while (2 << old) < op.bcst { old++; } }
        op.bcst = 2 << (code | old);
        return true;
    }
    return false;
}

// rounding_decoration reads an operand that is only a rounding or SAE
// decoration ("{rz-sae}", "{sae}"): its rc value, or 0.
fn rounding_decoration(s0: const u8[:]) -> i64 {
    let s = trim_space(s0);
    if s.len < 3 || s[0] != '{' || s[s.len - 1] != '}' { return 0; }
    let t = str_lower(trim_space(s[1..s.len - 1]));
    if t == "rn-sae" { return 1; }
    if t == "rd-sae" { return 2; }
    if t == "ru-sae" { return 3; }
    if t == "rz-sae" { return 4; }
    if t == "sae" { return RC_SAE; }
    return 0;
}

// A gpr is a general-purpose register's encoding facts.
struct gpr { num: i64, size: i64, high_byte: bool, need_rex: bool }

// lookup_gpr reads the name of a general register (lower case).
fn lookup_gpr(name: const u8[:]) -> gpr, bool {
    let id = lookup_reg(name);
    if id == 0 || reg_cls(id) != RC_GPR { return gpr { 0, 0, false, false }, false; }
    return gpr { reg_num(id), reg_bits(id), reg_high(id), reg_rex(id) }, true;
}

fn lookup_gpr_lower(name: const u8[:]) -> gpr, bool { return lookup_gpr(name); }

// set_reg makes op the register a register id names.
fn set_reg(op: operand&, id: i64) {
    op.kind = OP_REG;
    op.cls = reg_cls(id);
    op.reg = reg_num(id);
    op.size = if op.cls == RC_GPR { reg_bits(id) } else { 0 };
    op.high_byte = reg_high(id);
    op.need_rex = reg_rex(id);
}

// ---------------------------------------------------------------------------
// Instructions
// ---------------------------------------------------------------------------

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
let ENC_REX = 5;

// An Insn is an instruction line, parsed: its prefixes, in nasm's slots,
// its mnemonic and its operands.
struct Insn {
    mnem:      u8[..24]   = [],
    nops:      i64        = 0,
    pfx_wait:  bool       = false,
    pfx_seg:   i64        = -1,     // a segment override's register number, or -1
    pfx_asize: i64        = 0,      // PX_A16, PX_A32, PX_A64 or PX_ASP, 0 for none
    pfx_lock:  bool       = false,
    pfx_osize: i64        = 0,      // PX_O16, PX_O32, PX_O64 or PX_OSP
    pfx_rep:   i64        = 0,      // PX_REP … PX_NOBND
    force:     i64        = ENC_NONE,
    no_relax:  bool       = false,  // a byte, near or short operand: no jump relaxation
    ops:       operand[5] = [operand { .. }; 5],
}

// add_prefix puts a prefix keyword (PX_) into its slot: an error for one
// that conflicts with the slot's, "" otherwise (a repeated one is taken
// once, as nasm takes it, with a warning).
fn add_prefix(ins: Insn&, px: i64) -> u8[>..] {
    if px == PX_WAIT { ins.pfx_wait = true; return ""; }
    if px == PX_LOCK { ins.pfx_lock = true; return ""; }
    if px >= PX_A16 && px <= PX_ASP {
        if ins.pfx_asize != 0 && ins.pfx_asize != px { return "instruction has conflicting prefixes"; }
        ins.pfx_asize = px;
        return "";
    }
    if px >= PX_O16 && px <= PX_OSP {
        if ins.pfx_osize != 0 && ins.pfx_osize != px { return "instruction has conflicting prefixes"; }
        ins.pfx_osize = px;
        return "";
    }
    if px >= PX_REP && px <= PX_NOBND && px != PX_WAIT && px != PX_LOCK {
        if ins.pfx_rep != 0 && ins.pfx_rep != px { return "instruction has conflicting prefixes"; }
        ins.pfx_rep = px;
        return "";
    }
    return "invalid prefix";
}

// prefix_redundant reports whether an instruction has the prefix px
// already (nasm warns, and keeps one).
fn prefix_redundant(ins: const Insn&, px: i64) -> bool {
    if px == PX_WAIT { return ins.pfx_wait; }
    if px == PX_LOCK { return ins.pfx_lock; }
    if px >= PX_A16 && px <= PX_ASP { return ins.pfx_asize == px; }
    if px >= PX_O16 && px <= PX_OSP { return ins.pfx_osize == px; }
    if px >= PX_REP && px <= PX_NOBND { return ins.pfx_rep == px; }
    return false;
}

// prefix_name is a prefix's name, as nasm's prefix_name has it.
fn prefix_name(px: i64) -> const u8[:] {
    for &k in keywords {
        if k.kind == TK_PREFIX && k.num == px { return k.word; }
    }
    return "?";
}

// enc_brace is the ENC_ value a braced encoding prefix names ({vex},
// {vex2}, {vex3}, {evex}, {rex}), 0 for another brace, and whether the
// brace names any prefix nasm knows (APX's {rex2}, {nf} … are known, and
// refused here).
fn enc_brace(brace: const u8[:]) -> i64, bool {
    if brace.len < 2 { return 0, false; }
    let t = str_lower(trim_space(brace[1..brace.len - 1]));
    if t == "vex" { return ENC_VEX, true; }
    if t == "vex2" { return ENC_VEX2, true; }
    if t == "vex3" { return ENC_VEX3, true; }
    if t == "evex" { return ENC_EVEX, true; }
    if t == "rex" { return ENC_REX, true; }
    if t == "rex2" || t == "nf" || t == "zu" || t == "pt" || t == "pn" { return 0, true; }
    return 0, false;
}

// parse_operands reads an instruction's operands into ins, sc at the first
// token after the mnemonic, evaluating their expressions in ctx: an error,
// or "". It follows nasm's operand loop: size and modifier keywords, then
// a memory reference in brackets (with its own keywords, a segment
// override and the displacement[registers] form) or an expression, then
// decorations; a ':' separates a far pointer's parts, a ',' operands, and
// an operand that is only a rounding decoration belongs to the one before.
fn parse_operands(ins: Insn&, sc: Scanner&, ctx: const EvalCtx&) -> u8[>..] {
    var n = 0;
    loop {
        // Braced prefixes may come between the mnemonic and the first
        // operand.
        while n == 0 && sc.tok.kind == TK_BRACE {
            let e, known = enc_brace(sc.tok.text);
            if !known { break; }
            if e == 0 { return str("the ", sc.tok.text, " prefix is not supported"); }
            if ins.force != ENC_NONE { return "instruction has conflicting prefixes"; }
            ins.force = e;
            scan(sc);
        }
        if sc.tok.kind == TK_EOS { break; }
        if sc.tok.kind == TK_BRACE {
            // A rounding or SAE decoration, as an operand of its own: it
            // applies to the operand before.
            let rc = rounding_decoration(sc.tok.text);
            if rc == 0 || n == 0 { return str("invalid decorator ", quoted(sc.tok.text)); }
            let o .= ins.ops[n - 1];
            o.rc = rc;
            if rc == RC_SAE { o.rc_sae = true; } else { o.rc_er = true; }
            scan(sc);
        } else {
            if n >= 5 { return "too many operands"; }
            let err = parse_one(ins, ins.ops[n], sc, ctx);
            if err.len > 0 { return err; }
            n++;
        }
        if sc.tok.kind == TK_EOS { break; }
        if tok_is(sc, ',') || tok_is(sc, ':') {
            scan(sc);
            continue;
        }
        return str("comma, colon, decorator or end of line expected after operand, not ", quoted(sc.s[sc.tok.at..]));
    }
    ins.nops = n;
    return "";
}

// parse_one reads one operand into op (see parse_operands).
fn parse_one(ins: Insn&, op: operand&, sc: Scanner&, ctx: const EvalCtx&) -> u8[>..] {
    op = operand { .. };
    var setsize = false;
    while sc.tok.kind == TK_SIZE || sc.tok.kind == TK_SPECIAL {
        let k = sc.tok.num;
        if sc.tok.kind == TK_SIZE {
            if !setsize {
                if k == 8 { ins.no_relax = true; }
                op.xsize = k;
            }
            setsize = true;
        } else if k == SP_TO { op.mods |= MOD_TO; }
        else if k == SP_STRICT { op.mods |= MOD_STRICT; }
        else if k == SP_FAR { op.mods |= MOD_FAR; }
        else if k == SP_NEAR { op.mods |= MOD_NEAR; ins.no_relax = true; }
        else if k == SP_SHORT { op.mods |= MOD_SHORT; ins.no_relax = true; }
        else if k == SP_ABS { op.mods |= MOD_ABS; }
        else { return str("invalid operand size specification ", quoted(sc.tok.text)); }
        scan(sc);
    }
    // MASM's "ptr" ("qword ptr [rax]"), which nasm warns about, is taken as
    // nothing.
    if sc.tok.kind == TK_ID && equal_fold(sc.tok.text, "ptr") { scan(sc); }
    var mref = false;
    var bracket = 0;
    if tok_is(sc, '[') {
        mref = true;
        bracket = 1;
        scan(sc);
    }
    var acc = ExprVal { .. };   // a displacement[registers] operand's first part
    var have_acc = false;
    var value = ExprVal { .. };
    var hint = Hint { .. };
    loop {
        if mref {
            loop {
                let t = sc.tok;
                if t.kind == TK_SPECIAL && t.num == SP_NOSPLIT { op.eaflags |= EAF_TIMESTWO; }
                else if t.kind == TK_SPECIAL && t.num == SP_REL { op.eaflags |= EAF_REL; }
                else if t.kind == TK_SPECIAL && t.num == SP_ABS { op.eaflags |= EAF_ABS; }
                else if t.kind == TK_SIZE && t.num == 8 { op.disp_size = 8; op.eaflags |= EAF_BYTEOFFS; }
                else if t.kind == TK_SIZE && (t.num == 16 || t.num == 32 || t.num == 64) {
                    op.disp_size = t.num;
                    op.eaflags |= EAF_WORDOFFS;
                } else if t.kind == TK_PREFIX && t.num >= PX_A16 && t.num <= PX_A64 {
                    if ins.pfx_asize != 0 && ins.pfx_asize != t.num { return "conflicting address size specifications"; }
                    ins.pfx_asize = t.num;
                } else if t.kind == TK_SIZE || t.kind == TK_SPECIAL || t.kind == TK_PREFIX {
                    return "invalid size specification in effective address";
                } else if tok_is(sc, '[') {
                    bracket++;
                } else {
                    break;
                }
                scan(sc);
            }
        }
        // A register or a number alone, outside brackets, is what
        // evaluate would make of it, without the descent through every
        // level of the grammar.
        var quick = false;
        if !mref && bracket == 0 && (sc.tok.kind == TK_REG || sc.tok.kind == TK_NUM) {
            var s2 = sc;
            scan(s2);
            if s2.tok.kind == TK_EOS || tok_is(s2, ',') {
                if sc.tok.kind == TK_NUM {
                    value = val_num(sc.tok.num);
                } else {
                    value = ExprVal { .. };
                    value.regs.push(RegTerm { reg: sc.tok.num, k: 1 });
                }
                sc = s2;
                quick = true;
            }
        }
        if !quick {
            let v, fwd, err = evaluate(sc, ctx, hint);
            if err.len > 0 { return err; }
            value = v;
            if fwd { op.forward = true; }
        }
        if tok_is(sc, '[') && bracket == 0 {
            // displacement[registers]
            acc = if have_acc { val_add(acc, value) } else { value };
            have_acc = true;
            mref = true;
            continue;
        }
        if tok_is(sc, ':') {
            let ok_reg = value.regs.len == 1 && value.regs[0].k == 1 && value.segs.len == 0 && !value.unknown &&
                         !value.has_num;
            let sreg = ok_reg && reg_cls(value.regs[0].reg) == RC_SREG;
            if !mref && ok_reg && !sreg {
                // A register pair (APX's push2 r1:r2): the colon ends it.
            } else if mref || sreg {
                if !ok_reg || !sreg { return "invalid segment override"; }
                if ins.pfx_seg >= 0 { return "instruction has conflicting segment overrides"; }
                ins.pfx_seg = reg_num(value.regs[0].reg);
                if ins.pfx_seg == 4 { op.eaflags |= EAF_FS; }
                if ins.pfx_seg == 5 { op.eaflags |= EAF_GS; }
                mref = true;
                scan(sc);
                continue;
            }
        }
        break;
    }
    if have_acc { value = val_add(acc, value); }
    if mref {
        if bracket == 1 {
            if !tok_is(sc, ']') { return "expecting ] at end of memory operand"; }
            scan(sc);
        } else if bracket > 1 {
            return "excess brackets in memory operand";
        }
        while sc.tok.kind == TK_BRACE {
            if !apply_brace(op, sc.tok.text) { return str("invalid decorator ", quoted(sc.tok.text)); }
            scan(sc);
        }
        if !tok_is(sc, ',') && sc.tok.kind != TK_EOS {
            return str("comma, decorator or end of line expected, got ", quoted(sc.s[sc.tok.at..]));
        }
        return set_mem(op, value, hint, ctx);
    }
    if tok_is(sc, ':') { op.mods |= MOD_COLON; }
    while sc.tok.kind == TK_BRACE && rounding_decoration(sc.tok.text) == 0 {
        if !apply_brace(op, sc.tok.text) { return str("invalid decorator ", quoted(sc.tok.text)); }
        scan(sc);
    }
    if value.regs.len == 0 {
        // An immediate: a number, or something relocatable.
        if !value.unknown && !is_reloc(value, ctx.here_seg) {
            return "invalid operand type";
        }
        op.kind = OP_IMM;
        op.imm = if value.unknown { 0 } else { value.num };
        op.seg = reloc_seg(value);
        op.wrt = value.wrt;
        op.unknown = value.unknown;
        op.selfrel = is_self_relative(value, ctx.here_seg);
        op.simple = is_simple(value);
        return "";
    }
    // A register, or a register set (zmm4+3).
    if value.regs.len != 1 || value.regs[0].k != 1 || value.segs.len > 0 || value.unknown || value.wrt != NO_SEG {
        return "invalid operand type";
    }
    set_reg(op, value.regs[0].reg);
    if value.has_num && value.num != 0 {
        let rs = value.num + 1;
        if rs & (rs - 1) != 0 || rs >= 32 { return "invalid register set size"; }
        op.regset = rs;
    }
    if op.mods & MOD_TO != 0 { op.to = true; }
    // A size keyword on a register: ignored where the register has a size,
    // kept where it has none ("oword xmm0").
    return "";
}

// set_mem makes op the memory reference value stands for, as nasm's
// parse_mref and mref_set_optype do: a general register with multiplier 1
// is the base if there is none yet, a register is otherwise the index (its
// multiplier the scale), and the rest is the displacement.
fn set_mem(op: operand&, value: const ExprVal&, hint: const Hint&, ctx: const EvalCtx&) -> u8[>..] {
    op.kind = OP_MEM;
    op.mem_size = op.xsize;
    var b = 0;
    var i = 0;
    var s = 0;
    for &t in value.regs {
        let is_gpr = reg_cls(t.reg) == RC_GPR;
        if is_gpr && t.k == 1 && b == 0 {
            b = t.reg;
        } else if i == 0 {
            i = t.reg;
            s = t.k;
        } else if b == 0 {
            return "invalid effective address: two index registers";
        } else if !is_gpr {
            return "invalid effective address: impossible register";
        } else {
            return "invalid effective address: too many registers";
        }
    }
    op.base_id = b;
    op.index_id = i;
    op.mem_scale = s;
    op.hint_reg = hint.reg;
    op.hint_kind = hint.kind;
    op.unknown = value.unknown;
    op.mem_disp = if value.unknown { 0 } else { value.num };
    op.wrt = value.wrt;
    if !value.unknown {
        var minus = false;
        for &t in value.segs {
            if t.k == 1 {
                if op.seg != NO_SEG { return "invalid effective address: multiple base segments"; }
                op.seg = t.seg;
            } else if t.k == -1 && t.seg == ctx.here_seg && !minus {
                minus = true;
                op.selfrel = true;
            } else {
                return "invalid effective address: impossible segment base multiplier";
            }
        }
    }
    op.simple = !value.unknown && value.segs.len == 0 && value.wrt == NO_SEG;
    // The encoder's view of the registers.
    if b != 0 {
        op.mem_base = reg_num(b);
        op.base_rex = reg_rex(b);
        op.base_size = reg_bits(b);
    }
    if i != 0 {
        op.mem_index = reg_num(i);
        op.index_cls = reg_cls(i);
        if op.index_cls == RC_GPR {
            op.index_rex = reg_rex(i);
            if op.base_size == 0 { op.base_size = reg_bits(i); }
        } else {
            op.index_rex = op.mem_index & 8 != 0;
        }
    }
    if op.eaflags & EAF_REL != 0 { op.mem_rip = true; }
    return "";
}

// parse_operand reads one operand from text, with no symbols (a name is an
// error): the operand and whether it is one. nasm's "to" is for an x87
// register only.
fn parse_operand(s: const u8[:]) -> operand, bool {
    var ins = Insn { .. };
    var sc = scanner(s);
    let ctx = EvalCtx { .. };
    let err = parse_operands(ins, sc, ctx);
    if err.len > 0 || ins.nops != 1 { return operand { .. }, false; }
    let op = ins.ops[0];
    if op.to && !(op.kind == OP_REG && op.cls == RC_FPU) { return op, false; }
    return op, true;
}

// parse_imm parses a number with an optional sign.
fn parse_imm(s0: const u8[:]) -> i64, bool {
    var s = trim_space(s0);
    var neg = false;
    if has_prefix(s, "-") {
        neg = true;
        s = s[1..];
    } else if has_prefix(s, "+") {
        s = s[1..];
    }
    if s.len == 0 || !((s[0] >= '0' && s[0] <= '9') || s[0] == '$') { return 0, false; }
    let v, ok = read_number(s);
    if !ok || (s.len > 16 && number_overflows(s)) { return 0, false; } // the scanner warns of it
    var e = 0;
    while e < s.len && (is_num_char(s[e]) || (e == 0 && s[e] == '$')) { e++; }
    if e != s.len { return 0, false; }
    if neg { return wrap_neg(v), true; }
    return v, true;
}

fn fits_signed(v: i64, bits: i64) -> bool {
    if bits >= 64 { return true; }
    return v >= -1 << (bits - 1) && v <= (1 << (bits - 1)) - 1;
}

fn fits_imm(v: i64, bits: i64) -> bool {
    if bits >= 64 { return true; }
    return v >= -1 << (bits - 1) && v <= (1 << bits) - 1;
}
