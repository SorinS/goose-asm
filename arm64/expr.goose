// arm64.expr: expressions, as GNU as and llvm-mc evaluate them, and the
// symbols they name.
//
// An expression is a number, a character constant, a symbol, '.' (the
// address of the statement), or operators over them with GNU's precedence,
// as llvm-mc's GNU mode has it, lowest first:
//
//     ||    &&    == != <> < <= > >=    + -    | & ^ !    * / % << >>
//
// with unary - + ~ ! and parentheses. Numbers are decimal, 0x hexadecimal,
// 0b binary, or octal with a leading 0; a character constant is 'c'. A
// value is a number, or an offset from a symbol: a label in a section, or a
// symbol no statement defines, which an object refers to by name.
//
// The program being assembled (program.goose) keeps its symbols and the
// place of the statement in the globals below, and an encoder reads an
// operand through them; a single instruction has no symbols, and '.' is 0.

namespace arm64;

import std;

// The section of a value that is a number, and of one relative to a symbol
// not defined (yet).
let SECT_ABS = -1;
let SECT_UNDEF = -2;

// A Val is an expression's value. A number has sect SECT_ABS and the
// number in off. A value relative to a symbol has the symbol in sym and
// sect its section (SECT_UNDEF while it is not defined), and off is the
// offset in that section (a label's address plus the addend; for an
// undefined symbol, the addend). '.' is the statement's section and
// address, with no sym. pcrel marks "x - ." (or less a label of the current
// section): pcref is then the address subtracted, in the current section.
// unknown says a symbol it reads was not defined yet, in pass 1.
struct Val {
    off:     i64  = 0,
    sect:    i64  = SECT_ABS,
    sym:     i64  = -1,
    pcrel:   bool = false,
    pcref:   i64  = 0,
    unknown: bool = false,
}

fn is_abs(v: Val) -> bool { v.sect == SECT_ABS && !v.pcrel }

// A Sym is a symbol: a label, an .equ or .set constant, or a name used and
// not defined, which an object names as an external. Its name is in
// symtab.names. order is when it was made, which an object's symbol table
// keeps.
struct Sym {
    name_at:  i64  = 0,
    name_len: i64  = 0,
    sect:     i64  = SECT_UNDEF, // its section; SECT_ABS for a constant
    value:    i64  = 0,          // its address in the section, or the constant's value
    defined:  bool = false,
    global:   bool = false,      // .globl
    weak:     bool = false,      // .weak
    local:    bool = false,      // .local
    typ:      u8   = 0,          // its ELF type: STT_NOTYPE, STT_OBJECT, STT_FUNC, ...
    vis:      u8   = 0,          // its ELF visibility: STV_DEFAULT, STV_HIDDEN, ...
    size:     i64  = 0,
    sized:    bool = false,      // .size gave it a size
    rel_sym:  i64  = -1,         // an .equ of a value relative to an undefined or global symbol: that symbol
    common:   bool = false,      // .comm made it (value: its alignment; size: its size)
    tls:      bool = false,      // a thread-local relocation names it (it is STT_TLS)
    nodead:   bool = false,      // .no_dead_strip (a Mach-O object's N_NO_DEAD_STRIP)
    used:     bool = false,      // a statement refers to it
    order:    i64  = 0,          // when it was first named (an object keeps that order)
}

root struct SymTab {
    names: u8[>..]  = [],
    syms:  Sym[>..] = [],
    slots: i64[>..] = [], // an open-addressed hash of the names: a symbol's index plus 1, 0 for none
}

var symtab = SymTab { .. };

fn sym_name(i: i64) -> const u8[:] {
    let s = symtab.syms[i];
    return symtab.names[s.name_at..s.name_at + s.name_len];
}

fn name_hash(name: const u8[:]) -> u64 {
    var h: u64 = 14695981039346656037;
    for c in name { h = (h ^ c) * 1099511628211; }
    return h;
}

// find_slot is the slot of that name: where it is, or the empty one where
// it would go.
fn find_slot(name: const u8[:]) -> i64 {
    let mask = symtab.slots.len - 1;
    var k = (name_hash(name) & (mask as u64)) as i64;
    loop {
        let v = symtab.slots[k];
        if v == 0 || sym_name(v - 1) == name { return k; }
        k = (k + 1) & mask;
    }
}

// find_sym is the symbol of that name, or -1.
fn find_sym(name: const u8[:]) -> i64 {
    if symtab.slots.len == 0 { return -1; }
    return symtab.slots[find_slot(name)] - 1;
}

// grow_slots doubles the hash (64 slots at first) and puts every symbol in
// it again.
fn grow_slots() {
    let n = if symtab.slots.len == 0 { 64 } else { symtab.slots.len * 2 };
    symtab.slots.clear();
    for i in n { symtab.slots.push(0); }
    for i in symtab.syms.len { symtab.slots[find_slot(sym_name(i))] = i + 1; }
}

// intern_sym is the symbol of that name, made (undefined) if new.
fn intern_sym(name: const u8[:]) -> i64 {
    let k = find_sym(name);
    if k >= 0 { return k; }
    let at = symtab.names.len;
    symtab.names.append(name);
    let i = symtab.syms.len;
    symtab.syms.push(Sym { name_at: at, name_len: name.len, order: next_order() });
    if (symtab.syms.len * 2 > symtab.slots.len) { grow_slots(); }
    else { symtab.slots[find_slot(symtab.names[at..at + name.len])] = i + 1; }
    return i;
}

// The order in which symbols, sections and mapping symbols are made, as an
// object's symbol table lists them.
var order_next: i64 = 0;

fn next_order() -> i64 {
    order_next += 1;
    return order_next;
}

fn reset_symbols() {
    symtab.slots.clear();
    symtab.syms.clear();
    symtab.names.clear();
}

// Where the statement being assembled is: its section and its address in
// it, the pass (1 while addresses are being found: a symbol not defined yet
// reads as 0; 2 for the bytes), and whether an object is being made (a
// reference outside the section is a relocation). base gives each
// section's address in a flat image, after pass 1.
var cur_sect:  i64  = 0;
var cur_pc:    i64  = 0;
var cur_pass:  i64  = 2;
var cur_obj:   bool = false;
var sect_base: i64[>..];

// The numeric local labels: the definitions of N: so far (local_count[N])
// and the symbol of each, named "\x02N\x01K" as GNU as names them inside.
var local_count: i64[>..];

fn local_name<B>(out: B&, n: i64, k: i64) {
    out.push(2);
    format(out, n);
    out.push(1);
    format(out, k);
}

// An expression's text is read by a Lexer from pos.
struct Lexer {
    pos: i64 = 0,
}

fn skip_space(s: const u8[:], lx: Lexer&) {
    while lx.pos < s.len && is_space(s[lx.pos]) { lx.pos += 1; }
}

fn is_name_start(c: u8) -> bool { c == '_' || c == '.' || c == '$' || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') }
fn is_name_byte(c: u8) -> bool { is_name_start(c) || (c >= '0' && c <= '9') }

// eval_expr evaluates the whole of s: its value, or an error.
fn eval_expr(s: const u8[:]) -> Val, u8[>..] {
    var lx = Lexer { .. };
    var err: u8[>..] = [];
    let v = binary(s, lx, 1, err);
    if err.len > 0 { return v, err; }
    skip_space(s, lx);
    if lx.pos < s.len {
        return v, str("junk at end of expression: ", quoted(s[lx.pos..]));
    }
    return v, err;
}

// The binary operators: the precedence (1 lowest, 6 highest) and length of
// the operator at s[i..], 0 for none.
fn binop_at(s: const u8[:], i: i64) -> i64, i64 {
    if i >= s.len { return 0, 0; }
    let c = s[i];
    let d: u8 = if i + 1 < s.len { s[i + 1] } else { 0 };
    if c == '|' && d == '|' { return 1, 2; }
    if c == '&' && d == '&' { return 2, 2; }
    if (c == '=' && d == '=') || (c == '!' && d == '=') || (c == '<' && d == '>') || (c == '<' && d == '=') || (c == '>' && d == '=') { return 3, 2; }
    if c == '<' && d == '<' { return 6, 2; }
    if c == '>' && d == '>' { return 6, 2; }
    if c == '<' || c == '>' { return 3, 1; }
    if c == '+' || c == '-' { return 4, 1; }
    if c == '|' || c == '&' || c == '^' || c == '!' { return 5, 1; }
    if c == '*' || c == '/' || c == '%' { return 6, 1; }
    return 0, 0;
}

recursive fn binary(s: const u8[:], lx: Lexer&, min_prec: i64, err: u8[>..]&) -> Val {
    var lhs = unary(s, lx, err);
    loop {
        if err.len > 0 { return lhs; }
        skip_space(s, lx);
        let prec, n = binop_at(s, lx.pos);
        if prec == 0 || prec < min_prec { return lhs; }
        let op = s[lx.pos..lx.pos + n];
        lx.pos += n;
        let rhs = binary(s, lx, prec + 1, err);
        if err.len > 0 { return lhs; }
        lhs = apply(op, lhs, rhs, err);
    }
}

// apply is lhs op rhs. Two numbers give a number; a symbol's offset may
// have a number added or taken away; two offsets in one section differ by
// a number; anything less the address of a statement in the current
// section is PC-relative.
fn apply(op: const u8[:], a: Val, b: Val, err: u8[>..]&) -> Val {
    let unknown = a.unknown || b.unknown;
    if op == "+" {
        if is_abs(b) { var r = a; r.off += b.off; r.unknown = unknown; return r; }
        if is_abs(a) { var r = b; r.off += a.off; r.unknown = unknown; return r; }
    } else if op == "-" {
        if is_abs(b) { var r = a; r.off -= b.off; r.unknown = unknown; return r; }
        if !a.pcrel && !b.pcrel && b.sect >= 0 && a.sect == b.sect {
            return Val { off: a.off - b.off, unknown: unknown };
        }
        if !a.pcrel && !b.pcrel && b.sect == cur_sect && b.sect >= 0 {
            var r = a;
            r.pcrel = true;
            r.pcref = b.off;
            r.unknown = unknown;
            return r;
        }
        if unknown && cur_pass == 1 { return Val { unknown: true }; }
    }
    if !is_abs(a) || !is_abs(b) {
        if unknown && cur_pass == 1 { return Val { unknown: true }; }
        err.append("invalid operands to an operator: only a symbol plus or minus a number, or the difference of two symbols of a section, can be relocated");
        return a;
    }
    let x = a.off;
    let y = b.off;
    var v: i64 = 0;
    // + - * << wrap, as GNU as's 64-bit arithmetic does
    if op == "+" { v = ((x as! u64) + (y as! u64)) as! i64; }
    else if op == "-" { v = ((x as! u64) - (y as! u64)) as! i64; }
    else if op == "*" { v = ((x as! u64) * (y as! u64)) as! i64; }
    else if op == "/" || op == "%" {
        if y == 0 {
            if unknown && cur_pass == 1 { return Val { unknown: true }; }
            err.append("division by zero");
            return a;
        }
        if y == -1 { v = if op == "/" { ((0 - (x as! u64)) as! i64) } else { 0 }; }
        else if op == "/" { v = x / y; } else { v = rem(x, y); }
    }
    else if op == "<<" { v = if y >= 64 || y < 0 { 0 } else { ((x as! u64) << y) as! i64 }; }
    else if op == ">>" { v = if y >= 64 || y < 0 { if x < 0 { -1 } else { 0 } } else { x >> y }; }
    else if op == "|" { v = x | y; }
    else if op == "&" { v = x & y; }
    else if op == "^" { v = x ^ y; }
    else if op == "!" { v = x | ~y; }
    else if op == "==" { v = if x == y { 1 } else { 0 }; }
    else if op == "!=" || op == "<>" { v = if x != y { 1 } else { 0 }; }
    else if op == "<" { v = if x < y { 1 } else { 0 }; }
    else if op == "<=" { v = if x <= y { 1 } else { 0 }; }
    else if op == ">" { v = if x > y { 1 } else { 0 }; }
    else if op == ">=" { v = if x >= y { 1 } else { 0 }; }
    else if op == "&&" { v = if x != 0 && y != 0 { 1 } else { 0 }; }
    else if op == "||" { v = if x != 0 || y != 0 { 1 } else { 0 }; }
    return Val { off: v, unknown: unknown };
}

recursive fn unary(s: const u8[:], lx: Lexer&, err: u8[>..]&) -> Val {
    skip_space(s, lx);
    if lx.pos >= s.len {
        err.append("missing expression");
        return Val { .. };
    }
    let c = s[lx.pos];
    if c == '-' || c == '+' || c == '~' || c == '!' {
        lx.pos += 1;
        var v = unary(s, lx, err);
        if err.len > 0 { return v; }
        if c == '+' { return v; }
        if !is_abs(v) {
            if v.unknown && cur_pass == 1 { return Val { unknown: true }; }
            err.append("a unary operator on a relocatable value");
            return v;
        }
        // (wrapping, as GNU as's 64-bit arithmetic does)
        if c == '-' { v.off = (0 - (v.off as! u64)) as! i64; }
        else if c == '~' { v.off = ~v.off; }
        else { v.off = if v.off == 0 { 1 } else { 0 }; }
        return v;
    }
    if c == '(' {
        lx.pos += 1;
        let v = binary(s, lx, 1, err);
        if err.len > 0 { return v; }
        skip_space(s, lx);
        if lx.pos >= s.len || s[lx.pos] != ')' {
            err.append("missing ')'");
            return v;
        }
        lx.pos += 1;
        return v;
    }
    if c == '\'' {
        // 'c', or GNU's 'c with no closing quote; \ escapes as in a string.
        lx.pos += 1;
        if lx.pos >= s.len {
            err.append("bad character constant");
            return Val { .. };
        }
        var ch: i64 = s[lx.pos];
        lx.pos += 1;
        if ch == '\\' && lx.pos < s.len {
            let e = s[lx.pos];
            lx.pos += 1;
            ch = if e == 'n' { 10 } else if e == 't' { 9 } else if e == 'r' { 13 } else if e == '0' { 0 } else if e == 'b' { 8 } else if e == 'f' { 12 } else { e };
        }
        if lx.pos < s.len && s[lx.pos] == '\'' { lx.pos += 1; }
        return Val { off: ch };
    }
    if c >= '0' && c <= '9' {
        return number(s, lx, err);
    }
    if is_name_start(c) {
        let start = lx.pos;
        while lx.pos < s.len && is_name_byte(s[lx.pos]) { lx.pos += 1; }
        let name = s[start..lx.pos];
        if name == "." { return Val { off: cur_pc, sect: cur_sect }; }
        // Apple's relocation syntax, sym@PAGE (whose operator the operand's
        // reader took): in a Mach-O object
        if lx.pos + 1 < s.len && s[lx.pos] == '@' && ascii::is_alpha(s[lx.pos + 1]) {
            if !macho_mode {
                var e: u8[>..] = [];
                format(e, "Apple's relocation syntax (", s[start..], ") is for a Mach-O object (-f macho)");
                err.append(e);
                return Val { .. };
            }
            lx.pos += 1;
            while lx.pos < s.len && is_name_byte(s[lx.pos]) { lx.pos += 1; }
        }
        return symbol_value(name, err);
    }
    var e: u8[>..] = [];
    format(e, "bad expression: ", quoted(s[lx.pos..]));
    err.append(e);
    return Val { .. };
}

// number reads a number at lx: decimal, 0x hexadecimal, 0b binary, octal
// with a leading 0, or a numeric local label's reference (1b, 2f).
fn number(s: const u8[:], lx: Lexer&, err: u8[>..]&) -> Val {
    let start = lx.pos;
    while lx.pos < s.len && is_name_byte(s[lx.pos]) { lx.pos += 1; }
    let t = s[start..lx.pos];
    let last = t[t.len - 1];
    if t.len >= 2 && (last == 'b' || last == 'f' || last == 'B' || last == 'F') {
        var all_dec = true;
        for d in t[..t.len - 1] { if d < '0' || d > '9' { all_dec = false; } }
        let hexy = t.len > 2 && (t[1] == 'x' || t[1] == 'X' || t[1] == 'b' || t[1] == 'B');
        if all_dec && !hexy {
            let n, ok = parse_int(t[..t.len - 1], 10);
            return local_ref(n, last == 'f' || last == 'F', err);
        }
    }
    var base = 10;
    var digits = t;
    if t.len > 2 && t[0] == '0' && (t[1] == 'x' || t[1] == 'X') { base = 16; digits = t[2..]; }
    else if t.len > 2 && t[0] == '0' && (t[1] == 'b' || t[1] == 'B') { base = 2; digits = t[2..]; }
    else if t.len > 1 && t[0] == '0' { base = 8; digits = t[1..]; }
    let u, ok = parse_uint(digits, base);
    if !ok {
        var e: u8[>..] = [];
        format(e, "bad number: ", quoted(t));
        err.append(e);
        return Val { .. };
    }
    return Val { off: u as! i64 };
}

// local_ref is the value of Nb (the last N: before) or Nf (the next).
fn local_ref(n: i64, forward: bool, err: u8[>..]&) -> Val {
    while local_count.len <= n { local_count.push(0); }
    let k = if forward { local_count[n] + 1 } else { local_count[n] };
    if k == 0 {
        var e: u8[>..] = [];
        format(e, "no local label ", n, ": before ", n, "b");
        err.append(e);
        return Val { .. };
    }
    var name: u8[..48] = [];
    local_name(name, n, k);
    return symbol_value(name, err);
}

// symbol_value is a symbol's value: a constant's number, a label's section
// and address, or for a symbol not defined, the symbol itself (made as an
// undefined one), which pass 1 reads as unknown.
fn symbol_value(name: const u8[:], err: u8[>..]&) -> Val {
    let k = intern_sym(name);
    symtab.syms[k].used = true;
    let sy = symtab.syms[k];
    if sy.defined {
        if sy.sect == SECT_ABS { return Val { off: sy.value }; }
        if sy.rel_sym >= 0 {
            // an .equ of a value relative to an undefined or global symbol
            return Val { off: sy.value, sect: symtab.syms[sy.rel_sym].sect, sym: sy.rel_sym };
        }
        return Val { off: sy.value, sect: sy.sect, sym: k };
    }
    return Val { sect: SECT_UNDEF, sym: k, unknown: cur_pass == 1 };
}

// parse_imm reads an immediate operand: an optional '#' and an expression
// whose value is a number. In pass 1 a symbol not yet defined reads as 0.
fn parse_imm(s: const u8[:]) -> i64, bool {
    var t = trim(s);
    if t.len > 0 && t[0] == '#' { t = trim(t[1..]); }
    if t.len == 0 { return 0, false; }
    // a register is not an immediate, though it reads as a symbol
    if is_reg(t) { return 0, false; }
    let v, err = eval_expr(t);
    if err.len > 0 { return 0, false; }
    if v.unknown && cur_pass == 1 { return 0, true; }
    if !is_abs(v) { return 0, false; }
    return v.off, true;
}

// parse_value reads an operand as an expression: '#' optional.
fn parse_value(s: const u8[:]) -> Val, u8[>..] {
    var t = trim(s);
    if t.len > 0 && t[0] == '#' { t = trim(t[1..]); }
    if t.len == 0 {
        var e: u8[>..] = [];
        e.append("missing operand");
        return Val { .. }, e;
    }
    return eval_expr(t);
}
