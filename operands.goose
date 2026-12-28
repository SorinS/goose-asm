// asm.operands: source operands.

namespace asm;

import std;
import dictionary;
import text;

// An operand's kind classifies a parsed source operand.
let OP_NONE = 0;
let OP_REG = 1;     // a register (its class in cls)
let OP_IMM = 2;     // an integer immediate
let OP_MEM = 3;     // a memory reference
let OP_TARGET = 4;  // a relative branch target (imm holds the displacement)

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

// An operand is a parsed source operand. Its strings are views of the
// source line it was parsed from.
struct operand {
    kind:      i64         = OP_NONE,
    reg:       i64         = 0,     // register number 0..31 (OP_REG)
    cls:       i64         = RC_GPR, // register class (OP_REG)
    size:      i64         = 0,     // GPR width in bits: 8/16/32/64 (OP_REG); 0 for the other classes
    high_byte: bool        = false, // ah/ch/dh/bh — legacy high-byte registers (no REX)
    need_rex:  bool        = false, // spl/bpl/sil/dil or r8..r15 — presence forces/uses REX
    imm:       i64         = 0,     // immediate value (OP_IMM)
    imm_sym:   const u8[:] = "",    // unresolved symbol used as an immediate ("mov rsi, msg")

    // Memory reference (OP_MEM): [base + index*scale + disp].
    mem_base:     i64         = 0, // base register 0..15, or -1 for none
    mem_index:    i64         = 0, // index register 0..15, or -1 for none
    mem_scale:    i64         = 0, // 1/2/4/8
    mem_disp:     i64         = 0, // displacement
    mem_has_disp: bool        = false,
    mem_size:     i64         = 0,     // operand size from a size keyword (byte/word/…); 0 if absent
    mem_rip:      bool        = false, // RIP-relative ([rel …] / [rip+…])
    mem_sym:      const u8[:] = "",    // unresolved symbol in the address ([rel arr], [arr+…]); "" if none
    base_rex:     bool        = false, // base is r8..r15
    index_rex:    bool        = false, // index is r8..r15
    base_size:    i64         = 0,     // address-register width (32 → needs 67 prefix; default 64)
    index_cls:    i64         = RC_GPR, // the index's class: a vector register makes it VSIB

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

// A vreg is a vector, mask or tile register's class and number.
struct vreg { cls: i64, num: i64 }

// seg_names are the segment registers by number.
let seg_names: const u8[:][6] = ["es", "cs", "ss", "ds", "fs", "gs"];

// lookup_vreg reads the name of a register other than a GPR, in any case:
// xmm0-31, ymm0-31, zmm0-31, mm0-7, k0-7, tmm0-7, st0-7, the segment
// registers, cr0-15, dr0-15, tr0-7 (nasm's spellings, so no leading zeros).
fn lookup_vreg(name: const u8[:]) -> vreg, bool {
    if name.len == 2 {
        for sn, i in seg_names {
            if equal_fold(name, sn) { return vreg { RC_SREG, i }, true; }
        }
    }
    if name.len == 5 && equal_fold(name[..4], "segr") && (name[4] == '6' || name[4] == '7') {
        return vreg { RC_SREG, name[4] - '0' }, true;
    }
    var cls = -1;
    var p = 0;
    var top = 31;
    if name.len >= 4 && equal_fold(name[..3], "xmm") { cls = RC_XMM; p = 3; }
    else if name.len >= 4 && equal_fold(name[..3], "ymm") { cls = RC_YMM; p = 3; }
    else if name.len >= 4 && equal_fold(name[..3], "zmm") { cls = RC_ZMM; p = 3; }
    else if name.len >= 4 && equal_fold(name[..3], "tmm") { cls = RC_TMM; p = 3; top = 7; }
    else if name.len >= 3 && equal_fold(name[..2], "mm") { cls = RC_MMX; p = 2; top = 7; }
    else if name.len >= 2 && lower_byte(name[0]) == 'k' { cls = RC_KREG; p = 1; top = 7; }
    else if name.len >= 3 && equal_fold(name[..2], "st") { cls = RC_FPU; p = 2; top = 7; }
    else if name.len >= 3 && equal_fold(name[..2], "cr") { cls = RC_CREG; p = 2; top = 15; }
    else if name.len >= 3 && equal_fold(name[..2], "dr") { cls = RC_DREG; p = 2; top = 15; }
    else if name.len >= 3 && equal_fold(name[..2], "tr") { cls = RC_TREG; p = 2; top = 7; }
    if cls < 0 { return vreg { 0, 0 }, false; }
    let d = name[p..];
    if d.len == 0 || d.len > 2 || (d.len == 2 && d[0] == '0') { return vreg { 0, 0 }, false; }
    var n = 0;
    for c in d {
        if c < '0' || c > '9' { return vreg { 0, 0 }, false; }
        n = n * 10 + (c as i64 - '0');
    }
    if n > top { return vreg { 0, 0 }, false; }
    return vreg { cls, n }, true;
}

// parse_decorations removes the decorations that follow an operand ({k1},
// {z}, {1to16}, in any order and with spaces) from s, recording them in op.
// ok is false for a malformed or repeated one, or one nasm takes only on
// its own ({rn-sae}, {sae}), as nasm refuses those.
fn parse_decorations(op: operand&, s0: const u8[:]) -> const u8[:], bool {
    var s = trim_space(s0);
    while s.len > 0 && s[s.len - 1] == '}' {
        let open = rindex_byte(s, '{');
        if open < 0 { return s, false; }
        let t = str_lower(trim_space(s[open + 1..s.len - 1]));
        s = trim_space(s[..open]);
        if t.len == 2 && t[0] == 'k' && t[1] >= '1' && t[1] <= '7' {
            if op.mask != 0 { return s, false; }
            op.mask = t[1] - '0';
        } else if t == "z" {
            op.zero = true;
        } else if t == "1to2" || t == "1to4" || t == "1to8" || t == "1to16" || t == "1to32" {
            // nasm ORs the element counts' codes (1to2 is 0, 1to4 1, …, 1to32
            // 4) when one is written twice.
            let n, _ = atoi(t[3..]);
            var code = 0;
            while (2 << code) < n { code++; }
            var old = 0;
            if op.bcst != 0 { while (2 << old) < op.bcst { old++; } }
            op.bcst = 2 << (code | old);
        } else {
            return s, false;
        }
    }
    return s, true;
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

fn rindex_byte(s: const u8[:], c: u8) -> i64 {
    var i = s.len - 1;
    while i >= 0 {
        if s[i] == c { return i; }
        i--;
    }
    return -1;
}

// A gpr is a general-purpose register's encoding facts.
struct gpr { num: i64, size: i64, high_byte: bool, need_rex: bool }

let gpr_by_name: dictionary<const u8[:], gpr> = build_gpr_table();

fn build_gpr_table() -> dictionary<const u8[:], gpr> {
    var m = dictionary<const u8[:], gpr> {};
    m.reserve(80);
    fn add(name: const u8[:], num: i64, size: i64, high: bool, rex: bool) { m.insert(name, gpr { num, size, high, rex }); }
    let r64: const u8[:][8] = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"];
    let r32: const u8[:][8] = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"];
    let r16: const u8[:][8] = ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"];
    let r8l: const u8[:][4] = ["al", "cl", "dl", "bl"];
    let r8h: const u8[:][4] = ["ah", "ch", "dh", "bh"];
    let r8x: const u8[:][4] = ["spl", "bpl", "sil", "dil"];
    for n, i in r64 { add(n, i, 64, false, false); }
    for n, i in r32 { add(n, i, 32, false, false); }
    for n, i in r16 { add(n, i, 16, false, false); }
    for n, i in r8l { add(n, i, 8, false, false); }
    for n, i in r8h { add(n, i + 4, 8, true, false); }
    for n, i in r8x { add(n, i + 4, 8, false, true); }
    // r8..r15 and their d, w and b forms.
    let rq: const u8[:][8] = ["r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];
    let rd: const u8[:][8] = ["r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d"];
    let rw: const u8[:][8] = ["r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w"];
    let rb: const u8[:][8] = ["r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b"];
    for k in 8 {
        add(rq[k], k + 8, 64, false, true);
        add(rd[k], k + 8, 32, false, true);
        add(rw[k], k + 8, 16, false, true);
        add(rb[k], k + 8, 8, false, true);
    }
    return m;
}

// lookup_gpr is gprByName[name]: name must already be lower case.
fn lookup_gpr(name: const u8[:]) -> gpr, bool {
    let g = gpr_by_name.get(name);
    if g { return g, true; }
    return gpr { 0, 0, false, false }, false;
}

// lookup_gpr_lower is gprByName[strings.ToLower(name)].
fn lookup_gpr_lower(name: const u8[:]) -> gpr, bool { return lookup_gpr(str_lower(name)); }

// size_keywords maps NASM operand-size keywords to bit widths.
struct SizeKeyword { word: const u8[:], bits: i64 }

let size_keywords: const SizeKeyword[8] = [
    SizeKeyword { "byte", 8 }, SizeKeyword { "word", 16 }, SizeKeyword { "dword", 32 }, SizeKeyword { "qword", 64 },
    SizeKeyword { "tword", 80 }, SizeKeyword { "oword", 128 }, SizeKeyword { "yword", 256 }, SizeKeyword { "zword", 512 },
];

// parse_operand classifies one source operand string.
fn parse_operand(s0: const u8[:]) -> operand, bool {
    var dec = operand { .. };
    var s, dok = parse_decorations(dec, s0);
    if !dok { return operand { .. }, false; }
    // nasm's "to", for the x87 forms that store into the register named
    // ("fadd to st1").
    var to = false;
    if s.len > 3 && equal_fold(s[..2], "to") && (s[2] == ' ' || s[2] == '\t') {
        to = true;
        s = trim_space(s[3..]);
    }
    var op, ok = parse_plain_operand(s);
    op.mask = dec.mask;
    op.zero = dec.zero;
    op.bcst = dec.bcst;
    if to {
        op.to = true;
        return op, ok && op.kind == OP_REG && op.cls == RC_FPU;
    }
    return op, ok;
}

// parse_plain_operand classifies an operand without its decorations.
fn parse_plain_operand(s0: const u8[:]) -> operand, bool {
    var s = trim_space(s0);
    var size = 0;
    for &kw in size_keywords {
        if has_prefix_fold(s, kw.word) && s.len > kw.word.len && (s[kw.word.len] == ' ' || s[kw.word.len] == '[') {
            size = kw.bits;
            s = trim_space(s[kw.word.len..]);
            break;
        }
    }
    // Accept the MASM-style "ptr" keyword (as emitted by x/arch's Intel
    // syntax: "qword ptr [rax]", "ptr [rax]") — treat it as a no-op.
    if has_prefix_fold(s, "ptr ") || has_prefix_fold(s, "ptr[") {
        s = trim_space(s[3..]);
    }
    if has_prefix(s, "[") && has_suffix(s, "]") && s.len >= 2 {
        return parse_mem(s[1..s.len - 1], size);
    }
    let g, isreg = lookup_gpr_lower(s);
    if isreg {
        return operand { kind: OP_REG, reg: g.num, size: g.size, high_byte: g.high_byte, need_rex: g.need_rex, .. }, true;
    }
    let vr, isvreg = lookup_vreg(s);
    if isvreg {
        return operand { kind: OP_REG, reg: vr.num, cls: vr.cls, .. }, true;
    }
    // A register set, nasm's "zmm4+3" (zmm4 to zmm7): the count is a power
    // of two.
    let plus = index_byte(s, '+');
    if plus > 0 {
        let sr, sok = lookup_vreg(trim_space(s[..plus]));
        let n, nok = parse_imm(s[plus + 1..]);
        if sok && nok && n >= 1 && n <= 15 && (n + 1) & n == 0 {
            return operand { kind: OP_REG, reg: sr.num, cls: sr.cls, regset: n + 1, .. }, true;
        }
    }
    let v, isimm = parse_imm(s);
    if isimm {
        return operand { kind: OP_IMM, imm: v, .. }, true;
    }
    // A plausible label name is an immediate whose value is its address; the
    // caller resolves it, and reports it undefined if there is no such label.
    if is_label_name(s) {
        return operand { kind: OP_IMM, imm_sym: s, .. }, true;
    }
    return operand { .. }, false;
}

// parse_mem parses the inside of a memory reference: base + index*scale + disp.
fn parse_mem(inner0: const u8[:], size: i64) -> operand, bool {
    var op = operand { kind: OP_MEM, mem_base: -1, mem_index: -1, mem_scale: 1, mem_size: size, base_size: 64, .. };
    var inner = trim_space(inner0);
    // NASM keywords: [rel sym] is RIP-relative, [abs sym] is the (default) absolute.
    let rest, isrel = cut_word(inner, "rel");
    if isrel {
        op.mem_rip = true;
        inner = rest;
    } else {
        let rest2, isabs = cut_word(inner, "abs");
        if isabs { inner = rest2; }
    }
    // The terms, as views of inner: a term ends at a '+', which goes, or
    // before a '-', which starts the next term (its sign).
    var start = 0;
    var j = 0;
    while j <= inner.len {
        var term0 = inner[0..0];
        if j == inner.len || inner[j] == '+' {
            term0 = inner[start..j];
            start = j + 1;
        } else if inner[j] == '-' {
            term0 = inner[start..j];
            start = j;
        } else {
            j++;
            continue;
        }
        j++;
        var term = trim_space(term0);
        if term.len == 0 { continue; }
        var neg = false;
        if has_prefix(term, "-") {
            neg = true;
            term = trim_space(term[1..]);
        }
        let star = index_byte(term, '*');
        if star >= 0 { // index*scale
            let scale, sok = atoi(trim_space(term[star + 1..]));
            if !sok || (scale != 1 && scale != 2 && scale != 4 && scale != 8) || op.mem_index != -1 { return op, false; }
            let iname = trim_space(term[..star]);
            let g, gok = lookup_gpr_lower(iname);
            if gok {
                op.mem_index = g.num;
                op.mem_scale = scale;
                op.index_rex = g.need_rex;
                op.base_size = g.size;
                continue;
            }
            let vr, vok = lookup_vreg(iname);
            if !vok || (vr.cls != RC_XMM && vr.cls != RC_YMM && vr.cls != RC_ZMM) { return op, false; }
            op.mem_index = vr.num;
            op.mem_scale = scale;
            op.index_cls = vr.cls;
            op.index_rex = vr.num & 8 != 0;
            continue;
        }
        if equal_fold(term, "rip") {
            op.mem_rip = true;
            continue;
        }
        let g, gok = lookup_gpr_lower(term);
        if gok {
            if op.mem_base == -1 {
                op.mem_base = g.num;
                op.base_rex = g.need_rex;
                op.base_size = g.size;
            } else if op.mem_index == -1 {
                op.mem_index = g.num;
                op.mem_scale = 1;
                op.index_rex = g.need_rex;
            } else {
                return op, false;
            }
            continue;
        }
        // A vector register is a VSIB index (nasm makes it the index
        // wherever it is written, with a scale of 1 if it has none).
        let vr, vok = lookup_vreg(term);
        if vok {
            if (vr.cls != RC_XMM && vr.cls != RC_YMM && vr.cls != RC_ZMM) || op.mem_index != -1 { return op, false; }
            op.mem_index = vr.num;
            op.mem_scale = 1;
            op.index_cls = vr.cls;
            op.index_rex = vr.num & 8 != 0;
            continue;
        }
        let v0, iok = parse_imm(term);
        if iok {
            var v = v0;
            if neg { v = wrap_neg(v); }
            op.mem_disp = wrap_add(op.mem_disp, v);
            op.mem_has_disp = true;
            continue;
        }
        // A bare identifier is a symbol reference (resolved at program assembly
        // against the label table). At most one per address.
        if op.mem_sym.len > 0 || neg || !is_label_name(term) {
            return op, false;
        }
        op.mem_sym = term;
    }
    return op, true;
}

// cut_word removes a leading space-separated keyword (case-insensitive) from
// s, returning the remainder and whether the keyword was present.
fn cut_word(s: const u8[:], word: const u8[:]) -> const u8[:], bool {
    if s.len > word.len && equal_fold(s[..word.len], word) &&
       (s[word.len] == ' ' || s[word.len] == '\t') {
        return trim_space(s[word.len + 1..]), true;
    }
    return s, false;
}

// parse_imm parses a decimal or 0x-hex integer literal with optional sign.
fn parse_imm(s0: const u8[:]) -> i64, bool {
    var s = trim_space(s0);
    var neg = false;
    if has_prefix(s, "-") {
        neg = true;
        s = s[1..];
    } else if has_prefix(s, "+") {
        s = s[1..];
    }
    let v, ok = parse_number(s);
    if !ok { return 0, false; }
    if neg { return wrap_neg(v), true; }
    return v, true;
}

// num_prefixes and num_suffix are nasm's radix markers. Both spellings exist
// for each base: the C-style prefix (0x1f) and nasm's own suffix (1Fh),
// which is what older and tutorial-style assembly tends to use.
struct NumPrefix { pfx: const u8[:], base: i64 }

let num_prefixes: const NumPrefix[8] = [
    NumPrefix { "0x", 16 }, NumPrefix { "0h", 16 },
    NumPrefix { "0b", 2 }, NumPrefix { "0y", 2 },
    NumPrefix { "0o", 8 }, NumPrefix { "0q", 8 },
    NumPrefix { "0d", 10 }, NumPrefix { "0t", 10 },
];

// num_suffix: the base a lower-case radix suffix names, or 0.
fn num_suffix(c: u8) -> i64 {
    if c == 'h' { return 16; }
    if c == 'b' || c == 'y' { return 2; }
    if c == 'o' || c == 'q' { return 8; }
    if c == 'd' || c == 't' { return 10; }
    return 0;
}

// parse_number reads a nasm numeric literal in any of its radix spellings.
//
// Prefixes are tried before suffixes so "0x1b" stays hex rather than being
// read as a binary literal with a 'b' suffix; the suffix pass then still
// catches "0Bh", where the prefix reading fails. A suffixed literal must
// start with a digit — that is how nasm keeps "0FFh" (a number) distinct
// from "ffh" (an identifier), and it is what stops a label being mistaken
// for one here.
fn parse_number(s: const u8[:]) -> i64, bool {
    for &f in num_prefixes {
        if s.len > 2 && has_prefix_fold(s, f.pfx) {
            let u, ok = parse_uint(s[2..], f.base, 64);
            if ok { return u as! i64, true; }
        }
    }
    if s.len > 1 && s[0] >= '0' && s[0] <= '9' {
        let base = num_suffix(lower_byte(s[s.len - 1]));
        if base != 0 {
            let u, ok = parse_uint(s[..s.len - 1], base, 64);
            if ok { return u as! i64, true; }
        }
    }
    let v, ok = parse_int(s, 10, 64);
    if ok { return v, true; }
    return 0, false;
}

fn fits_signed(v: i64, bits: i64) -> bool {
    if bits >= 64 { return true; }
    return v >= -1 << (bits - 1) && v <= (1 << (bits - 1)) - 1;
}

fn fits_imm(v: i64, bits: i64) -> bool {
    if bits >= 64 { return true; }
    return v >= -1 << (bits - 1) && v <= (1 << bits) - 1;
}
