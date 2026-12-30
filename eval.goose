// asm.eval: the tokens of a line and the values of expressions, as nasm
// reads them (asm/stdscan.c, asm/eval.c).
//
// An expression's value is nasm's expression vector reduced to what an
// operand needs: a number, the registers it names with their multipliers
// (a memory reference's base and index), the segments it is relative to
// (a label's section, an extern; with -1, "minus the current section" for
// "label - $"), a WRT target, and whether it depends on a symbol not yet
// defined (a forward reference on a first pass). The operators are nasm's,
// at its precedences:
//
//     ? :      || ^^ &&      == != <> < > <= >= <=>      | ^ &
//     << <<< >> >>>      + -      * / % // %%      unary - + ~ ! seg
//
// with nasm's arithmetic: / and % and >> unsigned, // and %% and >>>
// signed, shift counts taken modulo 64, all of it wrapping at 64 bits.

namespace asm;

import std;
import dictionary;
import text;

// ---------------------------------------------------------------------------
// Registers
// ---------------------------------------------------------------------------

// A register id packs what the encoder needs to know about a register:
// class << 16 | bytes << 8 | need_rex << 6 | high_byte << 5 | number, where
// bytes is a general register's width in bytes (0 for the other classes).
// No id is 0.
fn reg_id(cls: i64, bytes: i64, rex: bool, high: bool, num: i64) -> i64 {
    return (cls + 1) << 16 | bytes << 8 | (if rex { 64 } else { 0 }) | (if high { 32 } else { 0 }) | num;
}

fn reg_cls(id: i64) -> i64 { (id >> 16) - 1 }
fn reg_num(id: i64) -> i64 { id & 31 }
fn reg_bits(id: i64) -> i64 { ((id >> 8) & 255) * 8 }
fn reg_high(id: i64) -> bool { id & 32 != 0 }
fn reg_rex(id: i64) -> bool { id & 64 != 0 }

// The registers by name, built by the first lookup (reg_keys and reg_vals,
// below): the general ones from their names below, the others (xmm0-31,
// ymm0-31, zmm0-31, cr0-15, dr0-15, tr0-7, st0-7, mm0-7, tmm0-7, k0-7)
// from names written as they are put in.
let reg_name_prefixes: const u8[:][10] = ["xmm", "ymm", "zmm", "cr", "dr", "tr", "st", "mm", "tmm", "k"];

fn build_reg_table() {
    reg_ready = true;
    let r64: const u8[:][8] = ["rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi"];
    let r32: const u8[:][8] = ["eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi"];
    let r16: const u8[:][8] = ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"];
    let r8l: const u8[:][4] = ["al", "cl", "dl", "bl"];
    let r8h: const u8[:][4] = ["ah", "ch", "dh", "bh"];
    let r8x: const u8[:][4] = ["spl", "bpl", "sil", "dil"];
    for n, i in r64 { reg_insert(n, reg_id(RC_GPR, 8, false, false, i)); }
    for n, i in r32 { reg_insert(n, reg_id(RC_GPR, 4, false, false, i)); }
    for n, i in r16 { reg_insert(n, reg_id(RC_GPR, 2, false, false, i)); }
    for n, i in r8l { reg_insert(n, reg_id(RC_GPR, 1, false, false, i)); }
    for n, i in r8h { reg_insert(n, reg_id(RC_GPR, 1, false, true, i + 4)); }
    for n, i in r8x { reg_insert(n, reg_id(RC_GPR, 1, true, false, i + 4)); }
    let rq: const u8[:][8] = ["r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"];
    let rd: const u8[:][8] = ["r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d"];
    let rw: const u8[:][8] = ["r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w"];
    let rb: const u8[:][8] = ["r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b"];
    for k in 8 {
        reg_insert(rq[k], reg_id(RC_GPR, 8, true, false, k + 8));
        reg_insert(rd[k], reg_id(RC_GPR, 4, true, false, k + 8));
        reg_insert(rw[k], reg_id(RC_GPR, 2, true, false, k + 8));
        reg_insert(rb[k], reg_id(RC_GPR, 1, true, false, k + 8));
    }
    for sn, i in seg_names { reg_insert(sn, reg_id(RC_SREG, 0, false, false, i)); }
    reg_insert("segr6", reg_id(RC_SREG, 0, false, false, 6));
    reg_insert("segr7", reg_id(RC_SREG, 0, false, false, 7));
    let fams: const i64[10] = [RC_XMM, RC_YMM, RC_ZMM, RC_CREG, RC_DREG, RC_TREG, RC_FPU, RC_MMX, RC_TMM, RC_KREG];
    let counts: const i64[10] = [32, 32, 32, 16, 16, 8, 8, 8, 8, 8];
    for fam in 10 {
        for i in counts[fam] {
            var name: u8[..8] = [];
            format(name, reg_name_prefixes[fam], i);
            reg_insert(name, reg_id(fams[fam], 0, false, false, i));
        }
    }
}

// lookup_reg is the id of the register a name (of any case) names, or 0.
// (The scanner asks it of every word: the registers are an open-addressed
// table, reg_slots, of reg_key and the id in one number each.)
fn lookup_reg(name: const u8[:]) -> i64 {
    if name.len < 2 || name.len > 5 { return 0; }
    if !reg_ready { build_reg_table(); }
    let key = reg_key(name);
    var s = reg_hash(key);
    loop {
        let e = reg_slots[s];
        if e == 0 { return 0; }
        if e & REG_KEY_MASK == key { return (e >> 43) as i64; }
        s = (s + 1) & (REG_SLOTS - 1);
    }
}

// A slot is a key (the low 43 bits) and an id (a register id is under 2^20)
// above it, 0 for none. (A fixed array, which the program's start does not
// set up as it does a growable global's region; reg_hash's mask is
// REG_SLOTS - 1.)
let REG_SLOTS = 512;
let REG_KEY_MASK: u64 = (1 as u64 << 43) - 1;
var reg_slots: u64[512];
var reg_ready: bool = false;

// reg_key is a name of 2 to 5 bytes as a number: its bytes in lower case,
// and its length above them (bits 40-42).
fn reg_key(name: const u8[:]) -> u64 {
    var key = (name.len as u64) << 40;
    for c, i in name { key |= (lower_byte(c) as u64) << ((8 * i) as u64); }
    return key;
}

// reg_hash is a key's first slot: the top 9 bits of its product with
// 2^64 over the golden ratio (a register is found in 1.5 probes, on
// average, and another word in under 3).
fn reg_hash(key: u64) -> i64 { ((key * 0x9E3779B97F4A7C15) >> 55) as i64 }

// reg_insert puts a register's name (2 to 5 bytes) and id into reg_slots.
fn reg_insert(n: const u8[:], id: i64) {
    let key = reg_key(n);
    var s = reg_hash(key);
    while reg_slots[s] != 0 && reg_slots[s] & REG_KEY_MASK != key { s = (s + 1) & (REG_SLOTS - 1); }
    reg_slots[s] = key | (id as u64) << 43;
}

// ---------------------------------------------------------------------------
// Tokens
// ---------------------------------------------------------------------------

let TK_EOS = 0;
let TK_NUM = 1;       // num
let TK_FLOAT = 2;     // text: the literal
let TK_STR = 3;       // text: the literal, quotes included
let TK_ID = 4;        // text: the name
let TK_REG = 5;       // num: the register id
let TK_HERE = 6;      // $
let TK_BASE = 7;      // $$
let TK_SIZE = 8;      // num: the size in bits
let TK_SPECIAL = 9;   // num: SP_ABS, SP_FAR, ...
let TK_SEG = 10;
let TK_WRT = 11;
let TK_PREFIX = 12;   // num: PX_...
let TK_BRACE = 13;    // text: the {...} sequence
let TK_ERRNUM = 14;   // a malformed number
let TK_ERRSTR = 15;   // an unterminated string
let TK_FLOATIZE = 16; // num: FZ_...
let TK_CHAR = 17;     // num: the character (operators of one byte)
let TK_SHL = 18;      // << <<<
let TK_SHR = 19;      // >>
let TK_SAR = 20;      // >>>
let TK_SDIV = 21;     // //
let TK_SMOD = 22;     // %%
let TK_EQ = 23;       // ==
let TK_NE = 24;       // != <>
let TK_LE = 25;
let TK_GE = 26;
let TK_LEG = 27;      // <=>
let TK_DBL_AND = 28;
let TK_DBL_XOR = 29;
let TK_DBL_OR = 30;
let TK_DUP = 31;      // dup, in data

// The special words (TK_SPECIAL).
let SP_ABS = 1;
let SP_FAR = 2;
let SP_NEAR = 3;
let SP_NOSPLIT = 4;
let SP_REL = 5;
let SP_SHORT = 6;
let SP_STRICT = 7;
let SP_TO = 8;

// The prefixes (TK_PREFIX), and their slots.
let PX_A16 = 1;
let PX_A32 = 2;
let PX_A64 = 3;
let PX_ASP = 4;
let PX_O16 = 5;
let PX_O32 = 6;
let PX_O64 = 7;
let PX_OSP = 8;
let PX_LOCK = 9;
let PX_REP = 10;
let PX_REPE = 11;
let PX_REPZ = 12;
let PX_REPNE = 13;
let PX_REPNZ = 14;
let PX_WAIT = 15;
let PX_XACQUIRE = 16;
let PX_XRELEASE = 17;
let PX_BND = 18;
let PX_NOBND = 19;
let PX_TIMES = 20;

// The float functions (TK_FLOATIZE): __?float8?__ to __?float128h?__.
let FZ_8 = 1;
let FZ_16 = 2;
let FZ_32 = 3;
let FZ_64 = 4;
let FZ_80M = 5;
let FZ_80E = 6;
let FZ_128L = 7;
let FZ_128H = 8;
let FZ_B16 = 9;

struct Keyword { word: const u8[:], kind: i64, num: i64 }

// The keywords, grouped by their first letter (kw_ranges).
let keywords: const Keyword[49] = [
    Keyword { "__?float8?__", TK_FLOATIZE, FZ_8 }, Keyword { "__?float16?__", TK_FLOATIZE, FZ_16 },
    Keyword { "__?float32?__", TK_FLOATIZE, FZ_32 }, Keyword { "__?float64?__", TK_FLOATIZE, FZ_64 },
    Keyword { "__?float80m?__", TK_FLOATIZE, FZ_80M }, Keyword { "__?float80e?__", TK_FLOATIZE, FZ_80E },
    Keyword { "__?float128l?__", TK_FLOATIZE, FZ_128L }, Keyword { "__?float128h?__", TK_FLOATIZE, FZ_128H },
    Keyword { "__?bfloat16?__", TK_FLOATIZE, FZ_B16 }, Keyword { "abs", TK_SPECIAL, SP_ABS },
    Keyword { "a16", TK_PREFIX, PX_A16 }, Keyword { "a32", TK_PREFIX, PX_A32 }, Keyword { "a64", TK_PREFIX, PX_A64 },
    Keyword { "asp", TK_PREFIX, PX_ASP }, Keyword { "byte", TK_SIZE, 8 }, Keyword { "bnd", TK_PREFIX, PX_BND },
    Keyword { "dword", TK_SIZE, 32 }, Keyword { "dup", TK_DUP, 0 }, Keyword { "far", TK_SPECIAL, SP_FAR },
    Keyword { "lock", TK_PREFIX, PX_LOCK }, Keyword { "long", TK_SIZE, 32 }, Keyword { "near", TK_SPECIAL, SP_NEAR },
    Keyword { "nosplit", TK_SPECIAL, SP_NOSPLIT }, Keyword { "nobnd", TK_PREFIX, PX_NOBND },
    Keyword { "oword", TK_SIZE, 128 }, Keyword { "o16", TK_PREFIX, PX_O16 }, Keyword { "o32", TK_PREFIX, PX_O32 },
    Keyword { "o64", TK_PREFIX, PX_O64 }, Keyword { "osp", TK_PREFIX, PX_OSP }, Keyword { "qword", TK_SIZE, 64 },
    Keyword { "rel", TK_SPECIAL, SP_REL }, Keyword { "rep", TK_PREFIX, PX_REP },
    Keyword { "repe", TK_PREFIX, PX_REPE }, Keyword { "repz", TK_PREFIX, PX_REPZ },
    Keyword { "repne", TK_PREFIX, PX_REPNE }, Keyword { "repnz", TK_PREFIX, PX_REPNZ },
    Keyword { "short", TK_SPECIAL, SP_SHORT }, Keyword { "strict", TK_SPECIAL, SP_STRICT },
    Keyword { "seg", TK_SEG, 0 }, Keyword { "tword", TK_SIZE, 80 }, Keyword { "to", TK_SPECIAL, SP_TO },
    Keyword { "times", TK_PREFIX, PX_TIMES }, Keyword { "word", TK_SIZE, 16 }, Keyword { "wrt", TK_WRT, 0 },
    Keyword { "wait", TK_PREFIX, PX_WAIT }, Keyword { "xacquire", TK_PREFIX, PX_XACQUIRE },
    Keyword { "xrelease", TK_PREFIX, PX_XRELEASE }, Keyword { "yword", TK_SIZE, 256 },
    Keyword { "zword", TK_SIZE, 512 },
];

// kw_lo and kw_hi are, per first byte, the range of keywords that start
// with it (kw_ranges fills them on the first lookup).
var kw_lo: i64[>..];
var kw_hi: i64[>..];

fn kw_ranges() {
    kw_lo.push_n(0, 256);
    kw_hi.push_n(0, 256);
    for &k, i in keywords {
        let c = k.word[0] as i64;
        if kw_hi[c] == 0 { kw_lo[c] = i; }
        kw_hi[c] = i + 1;
    }
}

// lookup_keyword classifies a word that is a keyword (any case): its kind
// and number, or TK_ID. The float functions are also known by their older
// names (__float32__).
fn lookup_keyword(w: const u8[:]) -> i64, i64 {
    if w.len < 2 || w.len > 16 { return TK_ID, 0; }
    if kw_lo.len == 0 { kw_ranges(); }
    let c = lower_byte(w[0]);
    for k in kw_lo[c]..kw_hi[c] {
        let kw = &keywords[k];
        if kw.word.len == w.len && equal_fold(kw.word, w) { return kw.kind, kw.num; }
    }
    if w.len > 7 && has_prefix(w, "__float") && has_suffix(w, "__") {
        // __float32__ is __?float32?__.
        let mid = w[7..w.len - 2];
        for &k in keywords {
            if k.kind == TK_FLOATIZE && k.word.len == mid.len + 11 && k.word[8..k.word.len - 3] == mid { return k.kind, k.num; }
        }
    }
    if w == "__bfloat16__" { return TK_FLOATIZE, FZ_B16; }
    return TK_ID, 0;
}

// is_id_start and is_id_char are nasm's: letters (any byte past ASCII too),
// '_', '.', '@' and '?' start a name; digits, '$', '#' and '~' may follow.
fn is_id_start(c: u8) -> bool {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '.' || c == '@' || c == '?' || c >= 0x80;
}

fn is_id_char(c: u8) -> bool { is_id_start(c) || (c >= '0' && c <= '9') || c == '$' || c == '#' || c == '~' }

fn is_num_char(c: u8) -> bool { (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' }

// A Token is one token of a line: its kind, a number (a value, a register
// id, a keyword's number), its text (a view of the line), and where it
// starts in the line.
struct Token {
    kind: i64         = TK_EOS,
    num:  i64         = 0,
    text: const u8[:] = "",
    at:   i64         = 0,
}

// A Scanner reads the tokens of a line, one ahead: tok is the current one.
struct Scanner {
    s:   const u8[:],
    pos: i64   = 0,
    tok: Token = Token { .. },
}

fn scanner(s: const u8[:]) -> Scanner {
    var sc = Scanner { s: s, .. };
    scan(sc);
    return sc;
}

// scan_at restarts a scanner at byte p of its line.
fn scan_at(sc: Scanner&, p: i64) {
    sc.pos = p;
    scan(sc);
}

// scan reads the next token into sc.tok, as stdscan does.
fn scan(sc: Scanner&) {
    let s = sc.s;
    var i = sc.pos;
    while i < s.len && (s[i] == ' ' || s[i] == '\t' || s[i] == '\r' || s[i] == 12 || s[i] == 11) { i++; }
    sc.tok = Token { at: i, .. };
    if i >= s.len || s[i] == ';' {
        sc.pos = s.len;
        sc.tok.kind = TK_EOS;
        return;
    }
    let c = s[i];
    fn set(kind: i64, end: i64) {
        sc.tok.kind = kind;
        sc.tok.text = s[i..end];
        sc.pos = end;
    }
    if is_id_start(c) {
        var j = i + 1;
        while j < s.len && is_id_char(s[j]) { j++; }
        set(TK_ID, j);
        if j == i + 1 && c == '?' {
            sc.tok.kind = TK_CHAR;
            sc.tok.num = c;
            return;
        }
        if is_float_special(s[i..j]) {
            sc.tok.kind = TK_FLOAT;
            return;
        }
        let kind, num = lookup_keyword(s[i..j]);
        if kind != TK_ID {
            sc.tok.kind = kind;
            sc.tok.num = num;
            return;
        }
        let r = lookup_reg(s[i..j]);
        if r != 0 {
            sc.tok.kind = TK_REG;
            sc.tok.num = r;
        }
        return;
    }
    if c == '$' && !(i + 1 < s.len && s[i + 1] >= '0' && s[i + 1] <= '9') {
        // $ (here), $$ (the section's start), or $name: a name, even one
        // that is a keyword or a register.
        if i + 1 < s.len && s[i + 1] == '$' && !(i + 2 < s.len && is_id_char(s[i + 2])) {
            set(TK_BASE, i + 2);
            return;
        }
        if i + 1 < s.len && is_id_char(s[i + 1]) {
            var j = i + 2;
            while j < s.len && is_id_char(s[j]) { j++; }
            sc.tok.kind = TK_ID;
            sc.tok.text = s[i + 1..j];
            sc.pos = j;
            return;
        }
        set(TK_HERE, i + 1);
        return;
    }
    if (c >= '0' && c <= '9') || c == '$' {
        var j = i;
        var is_hex = false;
        var is_float = false;
        var has_e = false;
        if c == '$' { j++; is_hex = true; }
        loop {
            if j >= s.len { break; }
            let d = s[j];
            j++;
            if !is_hex && (d == 'e' || d == 'E') {
                has_e = true;
                if j < s.len && (s[j] == '+' || s[j] == '-') {
                    is_float = true;
                    j++;
                }
            } else if d == 'H' || d == 'h' || d == 'X' || d == 'x' {
                is_hex = true;
            } else if d == 'P' || d == 'p' {
                is_float = true;
                if j < s.len && (s[j] == '+' || s[j] == '-') { j++; }
            } else if is_num_char(d) {
            } else if d == '.' {
                is_float = true;
            } else {
                j--;
                break;
            }
        }
        if has_e && !is_hex { is_float = true; }
        set(if is_float { TK_FLOAT } else { TK_NUM }, j);
        if !is_float {
            let v, ok = read_number(s[i..j]);
            if !ok { sc.tok.kind = TK_ERRNUM; } else { sc.tok.num = v; }
            // (Sixteen characters or fewer never exceed 64 bits.)
            if ok && scan_warns && j - i > 16 && number_overflows(s[i..j]) {
                note_parse_warn(str("numeric constant ", s[i..j], " does not fit in 64 bits [-w+number-overflow]"));
            }
        }
        return;
    }
    if c == '\'' || c == '"' || c == '`' {
        let e = quote_end(s, i);
        if e >= s.len {
            set(TK_ERRSTR, s.len);
            return;
        }
        set(TK_STR, e + 1);
        return;
    }
    if c == '{' {
        let e = index_byte(s[i..], '}');
        if e < 0 { set(TK_ERRSTR, s.len); return; }
        set(TK_BRACE, i + e + 1);
        return;
    }
    let c1 = if i + 1 < s.len { s[i + 1] } else { 0 };
    let c2 = if i + 2 < s.len { s[i + 2] } else { 0 };
    if c == '>' && c1 == '>' { if c2 == '>' { set(TK_SAR, i + 3); } else { set(TK_SHR, i + 2); } return; }
    if c == '<' && c1 == '<' { set(TK_SHL, if c2 == '<' { i + 3 } else { i + 2 }); return; }
    if c == '/' && c1 == '/' { set(TK_SDIV, i + 2); return; }
    if c == '%' && c1 == '%' { set(TK_SMOD, i + 2); return; }
    if c == '=' && c1 == '=' { set(TK_EQ, i + 2); return; }
    if c == '<' && c1 == '>' { set(TK_NE, i + 2); return; }
    if c == '!' && c1 == '=' { set(TK_NE, i + 2); return; }
    if c == '<' && c1 == '=' { if c2 == '>' { set(TK_LEG, i + 3); } else { set(TK_LE, i + 2); } return; }
    if c == '>' && c1 == '=' { set(TK_GE, i + 2); return; }
    if c == '&' && c1 == '&' { set(TK_DBL_AND, i + 2); return; }
    if c == '^' && c1 == '^' { set(TK_DBL_XOR, i + 2); return; }
    if c == '|' && c1 == '|' { set(TK_DBL_OR, i + 2); return; }
    set(TK_CHAR, i + 1);
    sc.tok.num = c;
}

fn tok_is(sc: const Scanner&, c: u8) -> bool { sc.tok.kind == TK_CHAR && sc.tok.num == c }

// is_float_special reports whether a name is one of nasm's float
// constants: __?infinity?__, __?nan?__, __?qnan?__, __?snan?__, or their
// older spellings (__Infinity__, __NaN__, __QNaN__, __SNaN__).
fn is_float_special(w: const u8[:]) -> bool {
    if w.len < 7 || w[0] != '_' || w[1] != '_' { return false; }
    return equal_fold(w, "__?infinity?__") || equal_fold(w, "__?nan?__") || equal_fold(w, "__?qnan?__") ||
        equal_fold(w, "__?snan?__") || w == "__Infinity__" || w == "__NaN__" || w == "__QNaN__" || w == "__SNaN__";
}

// quote_end is the index of the quote that closes the string starting at
// s[i], or s.len when none does. A backquoted string's backslash escapes
// its next byte.
fn quote_end(s: const u8[:], i: i64) -> i64 {
    let q = s[i];
    var j = i + 1;
    while j < s.len {
        if s[j] == q { return j; }
        if q == '`' && s[j] == '\\' && j + 1 < s.len { j++; }
        j++;
    }
    return s.len;
}

// unquote appends the bytes a string literal stands for (its quotes
// included in lit) to out: a '...' or "..." string as it is, a `...` string
// with C's escapes as nasm reads them (\n, \t, \xNN, \NNN octal, \u and \U
// as UTF-8, \e, \^C, \d decimal).
fn unquote(out: u8[>..]&, lit: const u8[:]) {
    if lit.len < 2 { return; }
    let q = lit[0];
    let body = lit[1..lit.len - 1];
    if q != '`' {
        out.append(body);
        return;
    }
    var i = 0;
    while i < body.len {
        let c = body[i];
        i++;
        if c != '\\' || i >= body.len { out.push(c); continue; }
        let e = body[i];
        i++;
        if e == 'a' { out.push(7); }
        else if e == 'b' { out.push(8); }
        else if e == 'e' { out.push(27); }
        else if e == 'f' { out.push(12); }
        else if e == 'n' { out.push(10); }
        else if e == 'r' { out.push(13); }
        else if e == 't' { out.push(9); }
        else if e == 'v' { out.push(11); }
        else if e == '^' {
            if i >= body.len { out.push('\\'); out.push('^'); continue; }
            let d = body[i];
            i++;
            out.push(if d == '?' { 0x7f } else { d & 0x9f });
        } else if e == 'x' || e == 'X' || e == 'd' || e == 'o' || e == 'u' || e == 'U' || (e >= '0' && e <= '7') {
            var base = 16;
            var ndig = 2;
            if e == 'd' { base = 10; ndig = 3; }
            else if e == 'o' || (e >= '0' && e <= '7') { base = 8; ndig = 3; }
            else if e == 'u' { ndig = 4; }
            else if e == 'U' { ndig = 8; }
            if e >= '0' && e <= '7' { i--; }
            var braced = false;
            if i < body.len && body[i] == '{' { braced = true; i++; }
            let start = i;
            var v: u64 = 0;
            while i < body.len && (braced || i - start < ndig) {
                let dv = digit_value(body[i]);
                if dv >= base { break; }
                v = v * base as u64 + dv as u64;
                i++;
            }
            if braced && (i >= body.len || body[i] != '}') || i == start {
                // An invalid sequence stands for itself.
                out.push('\\');
                i = start - (if braced { 1 } else { 0 }) - (if e >= '0' && e <= '7' { 0 } else { 0 });
                if !(e >= '0' && e <= '7') { out.push(e); }
                continue;
            }
            if braced { i++; }
            if e == 'u' || e == 'U' { push_utf8(out, v); } else { out.push(v as! u8); }
        } else {
            out.push(e);
        }
    }
}

// push_utf8 appends code point v as UTF-8.
fn push_utf8(out: u8[>..]&, v: u64) {
    if v < 0x80 { out.push(v as! u8); return; }
    if v < 0x800 { out.push((0xC0 | (v >> 6)) as! u8); out.push((0x80 | (v & 0x3F)) as! u8); return; }
    if v < 0x10000 {
        out.push((0xE0 | (v >> 12)) as! u8);
        out.push((0x80 | ((v >> 6) & 0x3F)) as! u8);
        out.push((0x80 | (v & 0x3F)) as! u8);
        return;
    }
    out.push((0xF0 | ((v >> 18) & 7)) as! u8);
    out.push((0x80 | ((v >> 12) & 0x3F)) as! u8);
    out.push((0x80 | ((v >> 6) & 0x3F)) as! u8);
    out.push((0x80 | (v & 0x3F)) as! u8);
}

// radix_letter is the base a radix letter names (h, x 16; d, t 10; o, q 8;
// b, y 2), in either case, or 0.
fn radix_letter(c: u8) -> i64 {
    let l = lower_byte(c);
    if l == 'h' || l == 'x' { return 16; }
    if l == 'd' || l == 't' { return 10; }
    if l == 'o' || l == 'q' { return 8; }
    if l == 'b' || l == 'y' { return 2; }
    return 0;
}

// read_number reads a nasm number as readnum does: a radix prefix (0x, 0h,
// 0d, 0t, 0o, 0q, 0b, 0y, or $ for 16), a radix suffix (h, x, d, t, o, q,
// b, y), the larger of the two winning, else decimal; underscores ignored,
// and a value too large for 64 bits wrapping (nasm warns). ok is false for
// a digit outside the radix.
fn read_number(s0: const u8[:]) -> i64, bool {
    var s = s0;
    var neg = false;
    if s.len > 0 && s[0] == '-' { neg = true; s = s[1..]; }
    var q = 0;
    while q < s.len && (is_num_char(s[q]) || (q == 0 && s[q] == '$')) { q++; }
    if q == 0 { return 0, false; }
    var r = 0;
    var end = q;
    var pradix = 0;
    var sradix = 0;
    var plen = 0;
    if end > 2 && s[0] == '0' {
        pradix = radix_letter(s[1]);
        if pradix != 0 { plen = 2; }
    } else if end > 1 && s[0] == '$' {
        pradix = 16;
        plen = 1;
    }
    if end > 1 { sradix = radix_letter(s[end - 1]); }
    var radix = 10;
    if pradix > sradix { radix = pradix; r = plen; }
    else if sradix > pradix { radix = sradix; end -= 1; }
    var v: u64 = 0;
    while r < end {
        let c = s[r];
        r++;
        if c == '_' { continue; }
        if c < '0' || (c > '9' && c < 'A') { return 0, false; }
        let d = digit_value(c);
        if d >= radix { return 0, false; }
        v = v * radix as u64 + d as u64;
    }
    let iv = v as! i64;
    return if neg { wrap_neg(iv) } else { iv }, true;
}

// number_overflows reports whether a number (as read_number takes it) is
// too large for 64 bits, by nasm's readnum's test.
fn number_overflows(s: const u8[:]) -> bool {
    var q = 0;
    while q < s.len && (is_num_char(s[q]) || (q == 0 && s[q] == '$')) { q++; }
    var r = 0;
    var end = q;
    var pradix = 0;
    var sradix = 0;
    var plen = 0;
    if end > 2 && s[0] == '0' {
        pradix = radix_letter(s[1]);
        if pradix != 0 { plen = 2; }
    } else if end > 1 && s[0] == '$' {
        pradix = 16;
        plen = 1;
    }
    if end > 1 { sradix = radix_letter(s[end - 1]); }
    var radix = 10;
    if pradix > sradix { radix = pradix; r = plen; }
    else if sradix > pradix { radix = sradix; end -= 1; }
    let top: u64 = 0x8000000000000000;
    let checklimit: u64 = top / ((radix >> 1) as u64);
    let last = if radix == 10 { 6 } else { 0 };
    var v: u64 = 0;
    while r < end {
        let c = s[r];
        r++;
        if c == '_' { continue; }
        let d = digit_value(c);
        if d >= radix { return false; }
        if v > checklimit || (v == checklimit && d >= last) { return true; }
        v = v * radix as u64 + d as u64;
    }
    return false;
}

// char_constant is the number a string stands for in an expression: its
// bytes, the first lowest, at most eight of them (nasm warns past that).
// strfunc_kind is the string function a name is (nasm's __?utf16?__ and
// the rest, with or without the question marks): 1 UTF-16LE, 2 UTF-16BE, 3
// UTF-32LE, 4 UTF-32BE; 0 for none.
fn strfunc_kind(name: const u8[:]) -> i64 {
    if name.len < 9 || name.len > 15 || name[0] != '_' || name[1] != '_' { return 0; }
    var low: u8[..16] = [];
    for c in name {
        if c != '?' { low.push(lower_byte(c)); }
    }
    let l: const u8[:] = low;
    if l == "__utf16__" || l == "__utf16le__" { return 1; }
    if l == "__utf16be__" { return 2; }
    if l == "__utf32__" || l == "__utf32le__" { return 3; }
    if l == "__utf32be__" { return 4; }
    return 0;
}

// utf_transform appends a UTF-8 string's code points in the encoding of a
// string function: false for a string that is not UTF-8.
fn utf_transform(out: u8[>..]&, s: const u8[:], kind: i64) -> bool {
    var i = 0;
    while i < s.len {
        let c = s[i] as i64;
        var v = 0;
        var n = 0;
        var vmin = 0;
        if c < 0x80 { v = c; n = 0; }
        else if c < 0xC0 || c >= 0xF8 { return false; }
        else if c < 0xE0 { v = c & 0x1F; n = 1; vmin = 0x80; }
        else if c < 0xF0 { v = c & 0x0F; n = 2; vmin = 0x800; }
        else { v = c & 0x07; n = 3; vmin = 0x10000; }
        i++;
        for k in n {
            if i >= s.len || s[i] & 0xC0 != 0x80 { return false; }
            v = (v << 6) | ((s[i] as i64) & 0x3F);
            i++;
        }
        if n > 0 && (v < vmin || v > 0x10FFFF || (v >= 0xD800 && v <= 0xDFFF)) { return false; }
        fn put16(x: i64) {
            if kind == 1 { out.push(x as! u8); out.push((x >> 8) as! u8); }
            else { out.push((x >> 8) as! u8); out.push(x as! u8); }
        }
        if kind <= 2 {
            if v > 0xFFFF {
                let w = v - 0x10000;
                put16(0xD800 | (w >> 10));
                put16(0xDC00 | (w & 0x3FF));
            } else {
                put16(v);
            }
        } else if kind == 3 {
            for b in 4 { out.push((v >> (8 * b)) as! u8); }
        } else {
            var b = 3;
            while b >= 0 { out.push((v >> (8 * b)) as! u8); b--; }
        }
    }
    return true;
}

// pending_warns collects the warnings the statement being assembled gives
// as its bytes are made (a line each, once for each TIMES repetition, as
// nasm's out does), with each one's place in pending_pos (where the bytes
// it concerns go: in the pass's bytes once the program has them; the
// listing writes a warning before the line those bytes start);
// pending_parse_warns those its parsing gives (once). The program takes
// both after each statement, the parser's first. scan_warns is set while
// the scanner reads a statement being assembled, so that it warns of a
// number too large for 64 bits as nasm's readnum does.
var pending_warns: u8[>..<];
var pending_pos: i64[>..<];
var pending_parse_warns: u8[>..<];
var have_warns: bool = false; // whether either holds a warning
var scan_warns: bool = false;

recursive fn note_warn(text: const u8[:], pos: i64) {
    have_warns = true;
    pending_warns.append(text);
    pending_warns.push('\n');
    pending_pos.push(pos);
}

// note_enc_warn notes an encoder's warning, its place counted from the
// instruction's start (enc_base, in the pass's bytes, which the program
// sets before it encodes).
var enc_base: i64 = 0;

recursive fn note_enc_warn(text: const u8[:], pos: i64) { note_warn(text, enc_base + pos); }

recursive fn note_parse_warn(text: const u8[:]) {
    have_warns = true;
    pending_parse_warns.append(text);
    pending_parse_warns.push('\n');
}

// overflow_warn notes nasm's number-overflow warning for a constant field of
// size bytes: kind 0 for a value of either sign, 1 signed, 2 unsigned.
recursive fn overflow_warn(v: i64, size: i64, kind: i64, pos: i64) {
    if size >= 8 || size <= 0 { return; }
    let bits = size * 8;
    let mask = (1 as i64 << bits) - 1;
    let sext = ((v & mask) << (64 - bits)) >> (64 - bits);
    let zext = v & mask;
    var bad = false;
    if kind == 1 { bad = sext != v; }
    else if kind == 2 { bad = zext != v; }
    else { bad = zext != v && ((0 - v) & mask) != (0 - v); }
    if !bad { return; }
    let names: const u8[:][9] = ["", "byte", "word", "", "dword", "", "", "", "qword"];
    note_warn(str(if kind == 1 { "signed " } else if kind == 2 { "unsigned " } else { "" }, names[size],
                  " exceeds bounds [-w+number-overflow]"), pos);
}

fn char_constant(lit: const u8[:]) -> i64 {
    var b: u8[>..] = [];
    unquote(b, lit);
    if b.len > 8 { note_parse_warn("character constant too long [-w+other]"); }
    var v: u64 = 0;
    var k = min(b.len, 8) - 1;
    while k >= 0 {
        v = v << 8 | b[k];
        k--;
    }
    return v as! i64;
}

// ---------------------------------------------------------------------------
// Values
// ---------------------------------------------------------------------------

let NO_SEG = -1;

// A RegTerm is a register and its multiplier, a SegTerm a segment and its.
struct RegTerm { reg: i64, k: i64 }
struct SegTerm { seg: i64, k: i64 }

// An ExprVal is an expression's value. has_num records whether nasm's
// vector would hold a number term (a number, a label's offset, $), which
// decides, as in nasm, whether adding two values sums two terms.
struct ExprVal {
    num:     i64          = 0,
    has_num: bool         = false,
    unknown: bool         = false,  // depends on a symbol not yet defined
    wrt:     i64          = NO_SEG, // the WRT target segment
    regs:    RegTerm[..4] = [],
    segs:    SegTerm[..4] = [],
}

fn val_num(n: i64) -> ExprVal { ExprVal { num: n, has_num: true, .. } }

fn val_unknown() -> ExprVal { ExprVal { unknown: true, .. } }

// is_simple: a plain number (nasm's is_simple and is_really_simple).
fn is_simple(e: const ExprVal&) -> bool { !e.unknown && e.regs.len == 0 && e.segs.len == 0 && e.wrt == NO_SEG }

// is_just_unknown: depends on an undefined symbol and nothing else.
fn is_just_unknown(e: const ExprVal&) -> bool { e.unknown && e.regs.len == 0 }

// is_scalar: a number now or one later (the operands of the operators that
// take numbers only).
fn is_scalar(e: const ExprVal&) -> bool { is_simple(e) || is_just_unknown(e) }

// reloc_seg is the segment a value is relative to (multiplier 1), or
// NO_SEG.
fn reloc_seg(e: const ExprVal&) -> i64 {
    for &t in e.segs { if t.k == 1 { return t.seg; } }
    return NO_SEG;
}

// is_reloc reports whether a value is something an operand can hold: no
// registers and nothing unknown, at most one segment with multiplier 1 and
// at most one with -1, that one the current segment (cur).
fn is_reloc(e: const ExprVal&, cur: i64) -> bool {
    if e.unknown || e.regs.len > 0 { return false; }
    var plus = 0;
    var minus = 0;
    for &t in e.segs {
        if t.k == 1 { plus++; }
        else if t.k == -1 && t.seg == cur { minus++; }
        else { return false; }
    }
    return plus <= 1 && minus <= 1;
}

// is_self_relative: "label - $", the current segment subtracted once.
fn is_self_relative(e: const ExprVal&, cur: i64) -> bool {
    for &t in e.segs { if t.k == -1 && t.seg == cur { return true; } }
    return false;
}

// val_add is p + q (nasm's add_vectors): the terms summed, a term that
// sums to zero dropped, and a value that depends on an undefined symbol
// keeping only its registers. summed is set when two terms of one kind
// (one register, two numbers, one segment) summed to something other than
// zero, which nasm notes for the choice of base register.
fn val_add_s(p: const ExprVal&, q: const ExprVal&, summed: bool&) -> ExprVal {
    var r = ExprVal { .. };
    for &t in p.regs { add_reg(r, t.reg, t.k, summed); }
    for &t in q.regs { add_reg(r, t.reg, t.k, summed); }
    if p.unknown || q.unknown {
        r.unknown = true;
        return r;
    }
    r.num = wrap_add(p.num, q.num);
    r.has_num = p.has_num || q.has_num;
    if p.has_num && q.has_num {
        if r.num == 0 { r.has_num = false; } else { summed = true; }
    }
    for &t in p.segs { add_seg(r, t.seg, t.k, summed); }
    for &t in q.segs { add_seg(r, t.seg, t.k, summed); }
    r.wrt = if p.wrt != NO_SEG { p.wrt } else { q.wrt };
    return r;
}

fn val_add(p: const ExprVal&, q: const ExprVal&) -> ExprVal {
    var summed = false;
    return val_add_s(p, q, summed);
}

fn add_reg(r: ExprVal&, reg: i64, k: i64, summed: bool&) {
    for i in r.regs.len {
        if r.regs[i].reg == reg {
            r.regs[i].k = wrap_add(r.regs[i].k, k);
            if r.regs[i].k == 0 { r.regs.remove_at(i); } else { summed = true; }
            return;
        }
    }
    if k == 0 { return; }
    // Kept in nasm's register order, which is the names' order.
    var at = r.regs.len;
    for i in r.regs.len { if at == r.regs.len && reg_before(reg, r.regs[i].reg) { at = i; } }
    if r.regs.len < r.regs.cap { r.regs.insert_at(at, RegTerm { reg, k }); }
}

fn add_seg(r: ExprVal&, seg: i64, k: i64, summed: bool&) {
    for i in r.segs.len {
        if r.segs[i].seg == seg {
            r.segs[i].k = wrap_add(r.segs[i].k, k);
            if r.segs[i].k == 0 { r.segs.remove_at(i); } else { summed = true; }
            return;
        }
    }
    if k != 0 && r.segs.len < r.segs.cap { r.segs.push(SegTerm { seg, k }); }
}

// reg_before reports whether register a comes before b in nasm's register
// order: their names' (R_EAX, R_EBX, R_ECX, ...).
fn reg_before(a: i64, b: i64) -> bool {
    var na: u8[..6] = [];
    var nb: u8[..6] = [];
    reg_name(na, a);
    reg_name(nb, b);
    return compare(na, nb) < 0;
}

// reg_name writes a register's name, lower case.
fn reg_name(out: u8[..6]&, id: i64) {
    let cls = reg_cls(id);
    let n = reg_num(id);
    if cls == RC_GPR {
        let bits = reg_bits(id);
        if n >= 8 {
            out.push('r');
            format(out, n);
            if bits == 32 { out.push('d'); } else if bits == 16 { out.push('w'); } else if bits == 8 { out.push('b'); }
            return;
        }
        let r16: const u8[:][8] = ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"];
        if bits == 64 { out.push('r'); out.append(r16[n]); return; }
        if bits == 32 { out.push('e'); out.append(r16[n]); return; }
        if bits == 16 { out.append(r16[n]); return; }
        if reg_high(id) { out.push(r16[n - 4][0]); out.push('h'); return; }
        if n < 4 { out.push(r16[n][0]); out.push('l'); return; }
        out.append(r16[n]);
        out.push('l');
        return;
    }
    if cls == RC_SREG {
        if n < 6 { out.append(seg_names[n]); } else { format(out, "segr", n); }
        return;
    }
    let fams: const i64[10] = [RC_XMM, RC_YMM, RC_ZMM, RC_CREG, RC_DREG, RC_TREG, RC_FPU, RC_MMX, RC_TMM, RC_KREG];
    for f, k in fams {
        if f == cls { out.append(reg_name_prefixes[k]); format(out, n); return; }
    }
}

// val_scale is e * k (nasm's scalar_mult); multiplying an unknown value by
// zero makes it a known zero, as nasm's zero terms are ignored.
fn val_scale(e: const ExprVal&, k: i64) -> ExprVal {
    var r = ExprVal { .. };
    if k == 0 { r.has_num = true; return r; }
    r.unknown = e.unknown;
    r.num = wrap_mul(e.num, k);
    r.has_num = e.has_num;
    r.wrt = e.wrt;
    for &t in e.regs { r.regs.push(RegTerm { t.reg, wrap_mul(t.k, k) }); }
    for &t in e.segs { r.segs.push(SegTerm { t.seg, wrap_mul(t.k, k) }); }
    return r;
}

fn wrap_add(a: i64, b: i64) -> i64 { (a as! u64 + b as! u64) as! i64 }
fn wrap_sub(a: i64, b: i64) -> i64 { (a as! u64 - b as! u64) as! i64 }
fn wrap_mul(a: i64, b: i64) -> i64 { (a as! u64 * b as! u64) as! i64 }
fn wrap_neg(a: i64) -> i64 { (0 - a as! u64) as! i64 }

// wrap_rem: a % b for b != 0, with the dividend's sign.
fn wrap_rem(a: i64, b: i64) -> i64 {
    if b == -1 { return 0; }
    return rem(a, b);
}

// The operators' arithmetic, as nasm computes it in C on x86: / % >>
// unsigned, // %% >>> signed (i64.min // -1 wrapping, %% giving 0), shift
// counts modulo 64.
fn op_udiv(a: i64, b: i64) -> i64 { (a as! u64 / b as! u64) as! i64 }
fn op_umod(a: i64, b: i64) -> i64 { (a as! u64 % b as! u64) as! i64 }
fn op_sdiv(a: i64, b: i64) -> i64 { if b == -1 { wrap_neg(a) } else { a / b } }
fn op_smod(a: i64, b: i64) -> i64 { if b == -1 { 0 } else { rem(a, b) } }
fn op_shl(a: i64, b: i64) -> i64 { (a as! u64 << (b & 63)) as! i64 }
fn op_shr(a: i64, b: i64) -> i64 { (a as! u64 >> (b & 63)) as! i64 }
fn op_sar(a: i64, b: i64) -> i64 { a >> (b & 63) }

// ---------------------------------------------------------------------------
// Symbols
// ---------------------------------------------------------------------------

// The kinds of symbol.
let SYM_LABEL = 1;   // an address in a section
let SYM_EQU = 2;     // a constant (or a label's value) defined by EQU
let SYM_EXTERN = 3;  // declared extern: a segment of its own
let SYM_SPECIAL = 4; // an output format's special name (..plt, ..got, ...)
let SYM_COMMON = 5;  // declared common

// A SymEntry is what a name stands for in the pass it was last defined in.
struct SymEntry {
    name:    const u8[:] = "", // a view of the table's own copy
    kind:    i64 = 0,
    seg:     i64 = NO_SEG,
    off:     i64 = 0,
    defined: i64 = 0,     // the pass that last defined it, 0 for none yet
    used:    i64 = 0,     // the last pass that referred to it
    global:  i64 = 0,     // GL_NONE, GL_GLOBAL, GL_EXTERN, GL_COMMON, GL_REQUIRED: what a directive declared
    attrs:   const u8[:] = "", // the text after the name's colon in global/extern ("function", "data 4")
    size:    i64 = 0,     // a common's size
    order:   i64 = 0,     // when it was first defined in the defining pass, for the output's order
    line:    i64 = -1,    // the line that defines it
}

let GL_NONE = 0;
let GL_GLOBAL = 1;
let GL_EXTERN = 2;
let GL_COMMON = 3;
let GL_REQUIRED = 4;

// A SymTab holds the symbols: their names (back to back), an index from
// name to entry, and the entries.
root struct SymTab {
    names:   u8[>..]                       = [],
    index:   dictionary<const u8[:], i64> = dictionary<const u8[:], i64> {},
    entries: SymEntry[>..]                 = [],
    // Where the statements whose size follows the location (align, alignb,
    // a TIMES that names a symbol) were in the last pass, ordered by
    // section and offset, and in this pass, in the order met: a label past
    // one is not taken to have moved with the statements before it (see
    // lookup_symbol).
    soaks:     SoakAt[>..] = [],
    soaks_now: SoakAt[>..] = [],
}

// A SoakAt is a statement whose size follows the location: its section and
// offset.
struct SoakAt { seg: i64, off: i64 }

// soaked reports whether one of the last pass's soaks lies in section seg
// after from and at or before to.
fn soaked(t: const SymTab&, seg: i64, from: i64, to: i64) -> bool {
    var lo = 0;
    var hi = t.soaks.len;
    // The first soak past (seg, from).
    while lo < hi {
        let mid = (lo + hi) / 2;
        let s = t.soaks[mid];
        if s.seg < seg || (s.seg == seg && s.off <= from) { lo = mid + 1; } else { hi = mid; }
    }
    return lo < t.soaks.len && t.soaks[lo].seg == seg && t.soaks[lo].off <= to;
}

// next_soaks makes this pass's soaks the last pass's, for the next pass.
fn next_soaks(t: SymTab&) {
    t.soaks.clear();
    for &s in t.soaks_now { t.soaks.push(s); }
    t.soaks_now.clear();
    sort(t.soaks) { a, b => a.seg < b.seg || (a.seg == b.seg && a.off < b.off) };
}

// sym_find is the entry of a name, or -1.
fn sym_find(t: const SymTab&, name: const u8[:]) -> i64 {
    let k = t.index.get(name);
    if k { return k; }
    return -1;
}

// sym_add adds a name (copied) and returns its entry's number.
fn sym_add(t: SymTab&, name: const u8[:]) -> i64 {
    let k = sym_find(t, name);
    if k >= 0 { return k; }
    let n0 = t.names.len;
    t.names.append(name);
    t.entries.push(SymEntry { name: t.names[n0..], .. });
    t.index.insert(t.names[n0..], t.entries.len - 1);
    return t.entries.len - 1;
}

// The special segments: WRT targets, and the flat image's extern stubs.
// Section segments count up from 0, extern segments from EXTERN_SEG.
let SEG_WRT_BASE = 0x40000000;
let WRT_PLT = 0x40000001;
let WRT_GOT = 0x40000002;
let WRT_GOTPC = 0x40000003;
let WRT_GOTOFF = 0x40000004;
let WRT_SYM = 0x40000005;
let WRT_GOTTPOFF = 0x40000006;
let WRT_TLSIE = 0x40000007;
let WRT_GOTPCREL = 0x40000008;
let WRT_IMAGEBASE = 0x40000009; // win64's ..imagebase
let WRT_SYMTAB = 0x4000000A;    // COFF's ..symtab
let WRT_TLVP = 0x4000000B;      // Mach-O's ..tlvp
let EXTERN_SEG = 0x10000000;

// An EvalCtx is what an expression's names and $ mean where it is
// evaluated: the symbols (null for none), the location ($ is here_seg:
// here_off, $$ is here_seg:0), the local-label scope (the last label that
// does not start with a dot), and whether an undefined name is an error
// (critical: the final pass, and a line assembled alone) or a forward
// reference.
struct EvalCtx {
    syms:      SymTab?     = null,
    here_seg:  i64         = 0,
    here_off:  i64         = 0,
    scope:     const u8[:] = "",
    critical:  bool        = true,
    pass:      i64         = 1,
    wrt_names: i64         = 0,     // the format's WRT targets: 1 ELF's (..plt, ..got, …), 64 win64's (..imagebase, ..symtab), 32 win32's (..symtab), 2 Mach-O's (..gotpcrel, ..tlvp), 0 none
    // shift is how far this pass has moved the current statement from where
    // the last pass had it; a label of this section not yet defined in this
    // pass is taken to have moved as far (see lookup_symbol).
    shift:     i64         = 0,
}

// local_name writes the full name of a name that may be a local label
// (".loop" in the scope "f" is "f.loop") to out.
fn local_name(out: u8[>..]&, name: const u8[:], scope: const u8[:]) {
    if name.len > 1 && name[0] == '.' && name[1] != '.' { out.append(scope); }
    out.append(name);
}

// wrt_special is the WRT segment of a special name, or NO_SEG.
fn wrt_special(name: const u8[:]) -> i64 {
    if name == "..plt" { return WRT_PLT; }
    if name == "..got" { return WRT_GOT; }
    if name == "..gotpc" { return WRT_GOTPC; }
    if name == "..gotoff" { return WRT_GOTOFF; }
    if name == "..sym" { return WRT_SYM; }
    if name == "..gottpoff" { return WRT_GOTTPOFF; }
    if name == "..tlsie" { return WRT_TLSIE; }
    if name == "..gotpcrel" { return WRT_GOTPCREL; }
    return NO_SEG;
}

// lookup_symbol is the value of a name in ctx: a label is its segment plus
// its offset, a constant its value, an undefined name unknown (forward set)
// or, where undefined names are errors, the error.
fn lookup_symbol(ctx: const EvalCtx&, name: const u8[:], forward: bool&) -> ExprVal, u8[>..] {
    if ctx.wrt_names != 0 {
        var w = NO_SEG;
        if ctx.wrt_names == 1 { w = wrt_special(name); }
        else if ctx.wrt_names == 2 {
            if name == "..gotpcrel" { w = WRT_GOTPCREL; } else if name == "..tlvp" { w = WRT_TLVP; }
        }
        else if name == "..symtab" { w = WRT_SYMTAB; }
        else if ctx.wrt_names == 64 && name == "..imagebase" { w = WRT_IMAGEBASE; }
        if w != NO_SEG {
            var v = ExprVal { .. };
            v.segs.push(SegTerm { w, 1 });
            return v, "";
        }
    }
    let t = ctx.syms;
    if t {
        var full: u8[>..] = [];
        local_name(full, name, ctx.scope);
        let k = sym_find(t, full);
        if k >= 0 {
            let e .= t.entries[k];
            e.used = ctx.pass;
            if e.defined > 0 {
                var v = ExprVal { num: e.off, has_num: true, .. };
                if e.seg != NO_SEG { v.segs.push(SegTerm { e.seg, 1 }); }
                // A label ahead of the statement, where the last pass put it:
                // moved by as much as this pass has moved the statement so
                // far. Sizes only grow from pass to pass, so this is still
                // no more than where the label ends up, and the passes
                // settle where nasm's do, in far fewer of them (nasm takes
                // the last pass's place as it is).
                // Not past a statement whose size follows the location: nasm's
                // place, then, as it is.
                if e.defined < ctx.pass && e.kind == SYM_LABEL && e.seg == ctx.here_seg && e.seg != NO_SEG &&
                   ctx.shift != 0 && !soaked(t, e.seg, wrap_sub(ctx.here_off, ctx.shift), e.off) {
                    v.num = wrap_add(v.num, ctx.shift);
                }
                return v, "";
            }
        }
    }
    if ctx.critical { return ExprVal { .. }, str("undefined symbol ", quoted(name)); }
    forward = true;
    return val_unknown(), "";
}


// ---------------------------------------------------------------------------
// Evaluation
// ---------------------------------------------------------------------------

// The hints nasm keeps while it evaluates a memory reference, for the
// choice of base register: the first register written, made the base
// (MAKEBASE) unless it was multiplied (NOTBASE), or neither once two terms
// of one kind were summed (SUMMED).
let EAH_NOHINT = 0;
let EAH_MAKEBASE = 1;
let EAH_NOTBASE = 2;
let EAH_SUMMED = 3;

struct Hint { reg: i64 = 0, kind: i64 = EAH_NOHINT }

// evaluate reads an expression from sc (starting at its current token) in
// ctx, as nasm's evaluate does, stopping at the first token that cannot
// continue it: the value, whether it referred to an undefined name, and an
// error or "". A WRT suffix (expr WRT expr6) is part of it. hint receives
// nasm's base-register hint.
fn evaluate(sc: Scanner&, ctx: const EvalCtx&, hint: Hint&) -> ExprVal, bool, u8[>..] {
    var forward = false;
    var depth = 0;
    hint = Hint { .. };

    // add and mul are val_add and val_scale with nasm's hints.
    fn add(p: ExprVal, q: ExprVal) -> ExprVal {
        var summed = false;
        let r = val_add_s(p, q, summed);
        if summed { hint.kind = EAH_SUMMED; }
        return r;
    }
    fn mul(e: ExprVal, k: i64) -> ExprVal {
        if hint.kind == EAH_MAKEBASE {
            for &t in e.regs { if t.reg == hint.reg { hint.kind = EAH_NOTBASE; } }
        }
        return val_scale(e, k);
    }

    fn fail(msg: const u8[:]) { return ExprVal { .. }, false, str(msg) from evaluate; }

    recursive fn bexpr() -> ExprVal { return cexpr(); }

    // cexpr: rexp0 [ ? bexpr : cexpr ]
    recursive fn cexpr() -> ExprVal {
        var e = rexp0();
        if tok_is(sc, '?') {
            scan(sc);
            let f = bexpr();
            if !tok_is(sc, ':') { fail("`?' without matching `:'"); }
            scan(sc);
            let g = cexpr();
            if is_simple(e) { return if e.num != 0 { f } else { g }; }
            if is_just_unknown(e) { return val_unknown(); }
            fail("the left-hand side of `?' must be a scalar value");
        }
        return e;
    }

    recursive fn rexp0() -> ExprVal {
        var e = rexp1();
        while sc.tok.kind == TK_DBL_OR {
            scan(sc);
            let f = rexp1();
            if !is_scalar(e) || !is_scalar(f) { fail("`|' operator may only be applied to scalar values"); }
            if is_just_unknown(e) || is_just_unknown(f) { e = val_unknown(); }
            else { e = val_num(if e.num != 0 || f.num != 0 { 1 } else { 0 }); }
        }
        return e;
    }

    recursive fn rexp1() -> ExprVal {
        var e = rexp2();
        while sc.tok.kind == TK_DBL_XOR {
            scan(sc);
            let f = rexp2();
            if !is_scalar(e) || !is_scalar(f) { fail("`^' operator may only be applied to scalar values"); }
            if is_just_unknown(e) || is_just_unknown(f) { e = val_unknown(); }
            else { e = val_num(if (e.num == 0) != (f.num == 0) { 1 } else { 0 }); }
        }
        return e;
    }

    recursive fn rexp2() -> ExprVal {
        var e = rexp3();
        while sc.tok.kind == TK_DBL_AND {
            scan(sc);
            let f = rexp3();
            if !is_scalar(e) || !is_scalar(f) { fail("`&' operator may only be applied to scalar values"); }
            if is_just_unknown(e) || is_just_unknown(f) { e = val_unknown(); }
            else { e = val_num(if e.num != 0 && f.num != 0 { 1 } else { 0 }); }
        }
        return e;
    }

    recursive fn rexp3() -> ExprVal {
        var e = expr0();
        loop {
            let tt = sc.tok.kind;
            if !(tt == TK_EQ || tt == TK_NE || tt == TK_LE || tt == TK_GE || tt == TK_LEG ||
                 (tt == TK_CHAR && (sc.tok.num == '<' || sc.tok.num == '>' || sc.tok.num == '='))) {
                break;
            }
            let op = if tt == TK_CHAR { if sc.tok.num == '=' { TK_EQ } else { sc.tok.num } } else { tt };
            scan(sc);
            let f = expr0();
            let d = add(e, val_scale(f, -1));
            var v = 0;
            if d.unknown {
                e = val_unknown();
                continue;
            }
            let rs = d.regs.len == 0 && d.segs.len == 0 && d.wrt == NO_SEG;
            if op == TK_EQ || op == TK_NE {
                let differ = !rs || d.num != 0;
                v = if (op == TK_NE) == differ { 1 } else { 0 };
            } else {
                if !rs { fail("operands of a comparison differ by a non-scalar"); }
                let vv = d.num;
                if op == TK_LEG { v = if vv < 0 { -1 } else if vv > 0 { 1 } else { 0 }; }
                else if vv == 0 { v = if op == TK_LE || op == TK_GE { 1 } else { 0 }; }
                else if vv > 0 { v = if op == TK_GE || op == '>' { 1 } else { 0 }; }
                else { v = if op == TK_LE || op == '<' { 1 } else { 0 }; }
            }
            e = val_num(v);
        }
        return e;
    }

    // The bitwise operators: | ^ &, then the shifts.
    recursive fn expr0() -> ExprVal {
        var e = expr1();
        while tok_is(sc, '|') {
            scan(sc);
            let f = expr1();
            if !is_scalar(e) || !is_scalar(f) { fail("`|' operator may only be applied to scalar values"); }
            e = if is_just_unknown(e) || is_just_unknown(f) { val_unknown() } else { val_num(e.num | f.num) };
        }
        return e;
    }

    recursive fn expr1() -> ExprVal {
        var e = expr2();
        while tok_is(sc, '^') {
            scan(sc);
            let f = expr2();
            if !is_scalar(e) || !is_scalar(f) { fail("`^' operator may only be applied to scalar values"); }
            e = if is_just_unknown(e) || is_just_unknown(f) { val_unknown() } else { val_num(e.num ^ f.num) };
        }
        return e;
    }

    recursive fn expr2() -> ExprVal {
        var e = expr3();
        while tok_is(sc, '&') {
            scan(sc);
            let f = expr3();
            if !is_scalar(e) || !is_scalar(f) { fail("`&' operator may only be applied to scalar values"); }
            e = if is_just_unknown(e) || is_just_unknown(f) { val_unknown() } else { val_num(e.num & f.num) };
        }
        return e;
    }

    recursive fn expr3() -> ExprVal {
        var e = expr4();
        while sc.tok.kind == TK_SHL || sc.tok.kind == TK_SHR || sc.tok.kind == TK_SAR {
            let tt = sc.tok.kind;
            scan(sc);
            let f = expr4();
            if !is_scalar(e) || !is_scalar(f) { fail("shift operator may only be applied to scalar values"); }
            if is_just_unknown(e) || is_just_unknown(f) { e = val_unknown(); }
            else if tt == TK_SHL { e = val_num(op_shl(e.num, f.num)); }
            else if tt == TK_SHR { e = val_num(op_shr(e.num, f.num)); }
            else { e = val_num(op_sar(e.num, f.num)); }
        }
        return e;
    }

    recursive fn expr4() -> ExprVal {
        var e = expr5();
        while tok_is(sc, '+') || tok_is(sc, '-') {
            let neg = tok_is(sc, '-');
            scan(sc);
            let f = expr5();
            e = add(e, if neg { val_scale(f, -1) } else { f });
        }
        return e;
    }

    recursive fn expr5() -> ExprVal {
        var e = expr6();
        loop {
            let tt = sc.tok.kind;
            let is_mul = tok_is(sc, '*');
            let is_div = tok_is(sc, '/') || tok_is(sc, '%') || tt == TK_SDIV || tt == TK_SMOD;
            if !is_mul && !is_div { break; }
            let op = if tt == TK_CHAR { sc.tok.num } else { tt };
            scan(sc);
            let f = expr6();
            if is_mul {
                if is_simple(e) { e = mul(f, e.num); }
                else if is_simple(f) { e = mul(e, f.num); }
                else if is_just_unknown(e) && is_just_unknown(f) { e = val_unknown(); }
                else { fail("unable to multiply two non-scalar objects"); }
                continue;
            }
            if !is_scalar(e) || !is_scalar(f) { fail("division operator may only be applied to scalar values"); }
            if !is_just_unknown(f) && f.num == 0 { fail("division by zero"); }
            if is_just_unknown(e) || is_just_unknown(f) { e = val_unknown(); continue; }
            if op == '/' { e = val_num(op_udiv(e.num, f.num)); }
            else if op == '%' { e = val_num(op_umod(e.num, f.num)); }
            else if op == TK_SDIV { e = val_num(op_sdiv(e.num, f.num)); }
            else { e = val_num(op_smod(e.num, f.num)); }
        }
        return e;
    }

    recursive fn expr6() -> ExprVal {
        depth++;
        if depth > 10000 { fail("expression too long"); }
        let t = sc.tok;
        if t.kind == TK_CHAR {
            if t.num == '-' {
                scan(sc);
                let e = expr6();
                return val_scale(e, -1);
            }
            if t.num == '+' {
                scan(sc);
                return expr6();
            }
            if t.num == '~' || t.num == '!' {
                scan(sc);
                let e = expr6();
                if is_just_unknown(e) { return val_unknown(); }
                if !is_simple(e) {
                    fail(if t.num == '~' { "`~' operator may only be applied to scalar values" }
                         else { "`!' operator may only be applied to scalar values" });
                }
                return val_num(if t.num == '~' { ~e.num } else if e.num == 0 { 1 } else { 0 });
            }
            if t.num == '(' {
                scan(sc);
                let e = bexpr();
                if !tok_is(sc, ')') { fail("expecting `)'"); }
                scan(sc);
                return e;
            }
        }
        if t.kind == TK_SEG {
            scan(sc);
            let e = expr6();
            if is_just_unknown(e) { return val_unknown(); }
            fail("cannot apply SEG: this output format has no segment bases");
        }
        if t.kind == TK_NUM {
            scan(sc);
            return val_num(t.num);
        }
        if t.kind == TK_STR {
            scan(sc);
            return val_num(char_constant(t.text));
        }
        if t.kind == TK_REG {
            scan(sc);
            var e = ExprVal { .. };
            e.regs.push(RegTerm { t.num, 1 });
            if hint.kind == EAH_NOHINT { hint.reg = t.num; hint.kind = EAH_MAKEBASE; }
            return e;
        }
        if t.kind == TK_HERE || t.kind == TK_BASE {
            scan(sc);
            var e = ExprVal { num: if t.kind == TK_HERE { ctx.here_off } else { 0 }, has_num: true, .. };
            if ctx.here_seg != NO_SEG { e.segs.push(SegTerm { ctx.here_seg, 1 }); }
            return e;
        }
        if t.kind == TK_ID && strfunc_kind(t.text) != 0 {
            // A string function: the string it makes, as a character
            // constant.
            scan(sc);
            let parens = tok_is(sc, '(');
            if parens { scan(sc); }
            if sc.tok.kind != TK_STR { fail(str("expecting string as argument to ", t.text)); }
            var raw: u8[>..] = [];
            unquote(raw, sc.tok.text);
            var conv: u8[>..] = [];
            if !utf_transform(conv, raw, strfunc_kind(t.text)) { fail(str("invalid input string to ", t.text)); }
            scan(sc);
            if parens {
                if !tok_is(sc, ')') { fail("expecting `)'"); }
                scan(sc);
            }
            var v: u64 = 0;
            var k = min(conv.len, 8) - 1;
            while k >= 0 {
                v = v << 8 | conv[k];
                k--;
            }
            return val_num(v as! i64);
        }
        if t.kind == TK_ID {
            scan(sc);
            let v, err = lookup_symbol(ctx, t.text, forward);
            if err.len > 0 { return ExprVal { .. }, false, copy(err) from evaluate; }
            return v;
        }
        if t.kind == TK_FLOATIZE {
            fail("the float functions are not supported here");
        }
        if t.kind == TK_ERRNUM { fail(str("invalid number ", quoted(t.text))); }
        if t.kind == TK_ERRSTR { fail("unterminated string"); }
        if t.kind == TK_EOS { fail("expression syntax error: unexpected end of expression"); }
        fail(str("expression syntax error at ", quoted(t.text)));
    }

    var e = bexpr();
    if sc.tok.kind == TK_WRT {
        scan(sc);
        let f = expr6();
        if is_just_unknown(f) {
            e = add(e, val_unknown());
        } else {
            let w = reloc_seg(f);
            if w == NO_SEG || f.regs.len > 0 { fail("invalid right-hand operand to WRT"); }
            e.wrt = w;
        }
    }
    return e, forward, "";
}

// eval_text evaluates the whole of s as one expression in ctx: the value,
// whether it referred to an undefined name, and an error or "" (an error
// when something follows the expression).
fn eval_text(s: const u8[:], ctx: const EvalCtx&) -> ExprVal, bool, u8[>..] {
    var sc = scanner(s);
    var hint = Hint { .. };
    let v, fwd, err = evaluate(sc, ctx, hint);
    if err.len > 0 { return v, fwd, err; }
    if sc.tok.kind != TK_EOS { return v, fwd, str("trailing ", quoted(sc.s[sc.tok.at..])); }
    return v, fwd, "";
}
