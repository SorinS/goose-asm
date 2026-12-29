// arm64.core: the parts of an instruction line, as GNU as and llvm-mc read
// them: the mnemonic and its operands, general-purpose registers, condition
// codes, shifts, immediates.
//
// An operand is text until an encoder asks for it as a register, an
// immediate or an address; the encoder that knows what the instruction
// takes decides how to read it, so add's third operand is a register or an
// immediate by its text, as in the assemblers.

namespace arm64;

import std;

// A Reg is a general-purpose register operand: its number 0-31 and width.
// 31 is the zero register (xzr, wzr) or the stack pointer (sp, wsp): both
// encode as 31, and the instruction decides which the field means, so an
// encoder need not tell them apart, except where the stack pointer picks
// another form (add and sub with sp take the extended-register one).
struct Reg {
    num:  u32  = 0,
    is64: bool = false,
    sp:   bool = false, // sp or wsp, not xzr or wzr
}

fn lower_byte(c: u8) -> u8 { if c >= 'A' && c <= 'Z' { c + 32 } else { c } }

fn is_space(c: u8) -> bool { c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == 12 || c == 11 }

// low is s trimmed and in lower case, cut at 63 bytes: every name an
// encoder compares (registers, keywords, conditions, system registers) is
// shorter.
fn low(s: const u8[:]) -> u8[..64] {
    var out: u8[..64] = [];
    for c in trim(s) {
        if out.len == 63 { break; }
        out.push(lower_byte(c));
    }
    return out;
}

// dec_num reads a decimal number without sign or leading zeros (but "0"):
// the number in a register's name.
fn dec_num(s: const u8[:]) -> i64, bool {
    if s.len == 0 || s.len > 4 || (s[0] == '0' && s.len > 1) { return 0, false; }
    var n = 0;
    for c in s {
        if c < '0' || c > '9' { return 0, false; }
        n = n * 10 + (c - 0x30);
    }
    return n, true;
}

// parse_reg reads a general-purpose register: x0-x30, w0-w30, xzr, wzr,
// sp, wsp, and lr (x30) and fp (x29).
fn parse_reg(s: const u8[:]) -> Reg, bool {
    let l = low(s);
    if l == "xzr" { return Reg { num: 31, is64: true }, true; }
    if l == "wzr" { return Reg { num: 31 }, true; }
    if l == "sp" { return Reg { num: 31, is64: true, sp: true }, true; }
    if l == "wsp" { return Reg { num: 31, sp: true }, true; }
    if l == "lr" { return Reg { num: 30, is64: true }, true; }
    if l == "fp" { return Reg { num: 29, is64: true }, true; }
    if l.len < 2 || (l[0] != 'x' && l[0] != 'w') { return Reg {}, false; }
    let n, ok = dec_num(l[1..]);
    if !ok || n > 30 { return Reg {}, false; }
    return Reg { num: n as u32, is64: l[0] == 'x' }, true;
}

fn is_reg(s: const u8[:]) -> bool {
    let r, ok = parse_reg(s);
    return ok;
}

// sf is the 64-bit size flag, bit 31, of a register's width.
fn sf(r: Reg) -> u32 { if r.is64 { 1 << 31 } else { 0 } }

// The condition codes by number, and cond_code's reading of a name (cs and
// hs are 2, cc and lo 3).
let COND_NAMES: const u8[:][16] = ["eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc",
                                   "hi", "ls", "ge", "lt", "gt", "le", "al", "nv"];

fn cond_code(s: const u8[:]) -> u32, bool {
    let l = low(s);
    if l == "hs" { return 2, true; }
    if l == "lo" { return 3, true; }
    for n, i in COND_NAMES {
        if l == n { return i as u32, true; }
    }
    return 0, false;
}

let SHIFT_NAMES: const u8[:][4] = ["lsl", "lsr", "asr", "ror"];

// parse_shift reads a trailing "lsl|lsr|asr|ror #amount" operand: the
// shift's type and amount (0-63). allow_ror admits ror (the logical
// instructions take it, add and sub do not).
fn parse_shift(s: const u8[:], allow_ror: bool) -> u32, u32, bool {
    let t = trim(s);
    var sp = 0;
    while sp < t.len && !is_space(t[sp]) && t[sp] != '#' { sp += 1; }
    let kw = low(t[..sp]);
    var typ: u32 = 4;
    for n, i in SHIFT_NAMES {
        if kw == n { typ = i as u32; }
    }
    if typ == 4 || (typ == 3 && !allow_ror) { return 0, 0, false; }
    let rest = trim(t[sp..]);
    if rest.len == 0 { return 0, 0, false; }
    let amt, ok = parse_imm(rest);
    if !ok || amt < 0 || amt > 63 { return 0, 0, false; }
    return typ, amt as u32, true;
}

// first_word is s's first run of bytes up to a space or '#', and the rest
// after it, trimmed: "uxtw #3" is "uxtw" and "#3".
fn first_word(s: const u8[:]) -> const u8[:], const u8[:] {
    let t = trim(s);
    var sp = 0;
    while sp < t.len && !is_space(t[sp]) && t[sp] != '#' { sp += 1; }
    return t[..sp], trim(t[sp..]);
}

// is_label_name says whether s is a symbol's name: letters, digits, '_',
// '.' and '$', not starting with a digit.
fn is_label_name(s: const u8[:]) -> bool {
    let t = trim(s);
    if t.len == 0 { return false; }
    let c = t[0];
    if !(c == '_' || c == '.' || c == '$' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) { return false; }
    for d in t[1..] {
        if !(d == '_' || d == '.' || d == '$' || (d >= '0' && d <= '9') || (d >= 'a' && d <= 'z') || (d >= 'A' && d <= 'Z')) {
            return false;
        }
    }
    return true;
}

// split_operands splits s at the commas outside brackets, braces and
// quotes, each part trimmed; an empty s has no operands.
fn split_operands(s: const u8[:], out: const u8[:][>..]&) {
    out.clear();
    let t = trim(s);
    if t.len == 0 { return; }
    var depth = 0;
    var start = 0;
    var i = 0;
    while i < t.len {
        let c = t[i];
        if c == '[' || c == '{' || c == '(' { depth += 1; }
        else if c == ']' || c == '}' || c == ')' { depth -= 1; }
        else if c == '"' {
            i += 1;
            while i < t.len && t[i] != '"' {
                if t[i] == '\\' { i += 1; }
                i += 1;
            }
        } else if c == ',' && depth == 0 {
            out.push(trim(t[start..i]));
            start = i + 1;
        }
        i += 1;
    }
    out.push(trim(t[start..]));
}

// split_line splits an instruction into its mnemonic, in lower case, and
// its operand text. The mnemonic is empty for a blank line.
fn split_line(src: const u8[:]) -> u8[..32], const u8[:] {
    let t = trim(src);
    var sp = 0;
    while sp < t.len && !is_space(t[sp]) { sp += 1; }
    var m: u8[..32] = [];
    for c in t[..sp] {
        if m.len == 31 { break; }
        m.push(lower_byte(c));
    }
    return m, t[sp..];
}

// has_hash says whether an operand is written as an immediate: '#' first.
fn has_hash(s: const u8[:]) -> bool {
    let t = trim(s);
    return t.len > 0 && t[0] == '#';
}

// is_imm_operand says whether an operand reads as an immediate: '#' first,
// or a number or expression that is not a register, as "add x0, x1, 8".
fn is_imm_operand(s: const u8[:]) -> bool {
    if has_hash(s) { return true; }
    if is_reg(s) { return false; }
    let t = trim(s);
    if t.len == 0 { return false; }
    let c = t[0];
    return (c >= '0' && c <= '9') || c == '-' || c == '+' || c == '(' || c == '~' || c == '\'' || c == ':';
}

// quote is s in double quotes, with '"' and '\' escaped: the line an error
// message names.
fn quote(out: u8[>..]&, s: const u8[:]) {
    out.push('"');
    for c in s {
        if c == '"' || c == '\\' { out.push('\\'); }
        out.push(c);
    }
    out.push('"');
}

fn quoted(s: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    quote(out, s);
    return out;
}

// hex_u64 is v in hexadecimal with 0x, as an error message shows a value.
fn hex_u64(out: u8[>..]&, v: u64) {
    out.append("0x");
    format_uint(out, v, 16);
}
