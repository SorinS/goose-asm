// asm.expr: constant expressions and EQU.
//
// Constant-expression evaluation, following nasm's operator set and
// precedence.
//
// A value is not just a number: it is a number plus whether it relocates.
// "msg" moves with the load address; "msgend-msg" is a length and must not.
// nasm's rules, which this follows:
//
//     relocatable ± absolute    -> relocatable
//     relocatable - relocatable -> absolute (the difference cancels)
//     anything else involving a relocatable is an error
//
// Getting this wrong is quiet rather than loud — a length silently gaining
// the load address still assembles — so relocatability is tracked in the
// value type rather than inferred by the caller.
//
// The arithmetic is 64-bit two's complement, as the wrap_* functions do it:
// it wraps on overflow (Goose's own aborts in a --debug build), a shift by
// 64 or more gives 0 or -1 (Goose masks the count), / truncates and % keeps
// the dividend's sign (Goose's is Euclidean).

namespace asm;

import std;
import dictionary;
import text;

// ---------------------------------------------------------------------------
// 64-bit arithmetic
// ---------------------------------------------------------------------------

fn wrap_add(a: i64, b: i64) -> i64 { (a as! u64 + b as! u64) as! i64 }
fn wrap_sub(a: i64, b: i64) -> i64 { (a as! u64 - b as! u64) as! i64 }
fn wrap_mul(a: i64, b: i64) -> i64 { (a as! u64 * b as! u64) as! i64 }
fn wrap_neg(a: i64) -> i64 { (0 - a as! u64) as! i64 }

// wrap_div: a / b for b != 0, truncated; i64.min / -1 wraps.
fn wrap_div(a: i64, b: i64) -> i64 {
    if b == -1 { return wrap_neg(a); }
    return a / b;
}

// wrap_rem: a % b for b != 0, with the dividend's sign.
fn wrap_rem(a: i64, b: i64) -> i64 {
    if b == -1 { return 0; }
    return rem(a, b);
}

// wrap_shl and wrap_shr shift by b taken as unsigned: a count of 64 or
// more, which includes every negative one, shifts everything out.
fn wrap_shl(a: i64, b: i64) -> i64 {
    if b as! u64 >= 64 { return 0; }
    return (a as! u64 << b) as! i64;
}

fn wrap_shr(a: i64, b: i64) -> i64 {
    if b as! u64 >= 64 { return if a < 0 { -1 } else { 0 }; }
    return a >> b;
}

// ---------------------------------------------------------------------------
// Values and symbols
// ---------------------------------------------------------------------------

// An exprValue is the result of evaluating an expression.
struct exprValue {
    v:     i64  = 0,
    reloc: bool = false, // true if v is an address that moves with the load origin
}

// A SymMap is a table of names and their values. Its keys are views of text
// that outlives it.
type SymMap = dictionary<const u8[:], i64>;

// symbols is what an expression can refer to: labels (addresses,
// relocatable) and constants defined by EQU (absolute). The maps are the
// caller's; null is no map, which finds nothing.
struct symbols {
    labels:    SymMap? = null,
    constants: SymMap? = null,

    // here is the address of the line being assembled ("$"), and
    // section_start the address its section began at ("$$"). Both are
    // relocatable: they are addresses, and "$-msg" is a length only because
    // the subtraction cancels.
    here:          i64 = 0,
    section_start: i64 = 0,
}

fn lookup(s: symbols, name: const u8[:]) -> exprValue, bool {
    if name == "$" { return exprValue { v: s.here, reloc: true }, true; }
    if name == "$$" { return exprValue { v: s.section_start, reloc: true }, true; }
    let c = s.constants;
    if c {
        let v = c.get(name);
        if v { return exprValue { v: v, reloc: false }, true; }
    }
    let l = s.labels;
    if l {
        let v = l.get(name);
        if v { return exprValue { v: v, reloc: true }, true; }
    }
    return exprValue { .. }, false;
}

// ---------------------------------------------------------------------------
// lexer
// ---------------------------------------------------------------------------

struct exprToken {
    kind: u8          = 0,  // 'n' number, 'i' identifier, 'o' operator, 0 end
    text: const u8[:] = "", // a view of the expression; "" for a number
    num:  i64         = 0,
}

// lex_expr splits an expression into tokens, appending them to out, and
// returns an error or "". Operators are matched longest-first so "<<" is
// not read as two "<".
fn lex_expr(out: exprToken[>..]&, s: const u8[:]) -> u8[>..] {
    var i = 0;
    while i < s.len {
        let c = s[i];
        if c == ' ' || c == '\t' {
            i++;
        } else if c == '(' || c == ')' || c == '+' || c == '-' || c == '*' || c == '/' ||
                  c == '%' || c == '&' || c == '|' || c == '^' || c == '~' {
            out.push(exprToken { kind: 'o', text: s[i..i + 1], .. });
            i++;
        } else if c == '<' || c == '>' {
            if i + 1 < s.len && s[i + 1] == c {
                out.push(exprToken { kind: 'o', text: s[i..i + 2], .. });
                i += 2;
            } else {
                return str("stray ", quoted_byte(c));
            }
        } else if c == '\'' || c == '"' {
            // A character constant: 'A' is 65. nasm allows multiple characters,
            // packed little-endian; that is rare enough to reject clearly.
            var j = i + 1;
            while j < s.len && s[j] != c { j++; }
            if j >= s.len { return "unterminated character constant"; }
            let lit = s[i + 1..j];
            if lit.len == 0 || lit.len > 8 { return str("bad character constant ", quoted(lit)); }
            var v: u64 = 0;
            var k = lit.len - 1;
            while k >= 0 {
                v = v << 8 | lit[k];
                k--;
            }
            out.push(exprToken { kind: 'n', num: v as! i64, .. });
            i = j + 1;
        } else if is_ident_char(c) {
            var j = i;
            while j < s.len && is_ident_char(s[j]) { j++; }
            let word = s[i..j];
            let n, ok = parse_number(word);
            if ok {
                out.push(exprToken { kind: 'n', num: n, .. });
            } else {
                out.push(exprToken { kind: 'i', text: word, .. });
            }
            i = j;
        } else {
            return str("unexpected ", quoted_byte(c));
        }
    }
    out.push(exprToken { kind: 0, .. });
    return "";
}

// ---------------------------------------------------------------------------
// parser
// ---------------------------------------------------------------------------

// binary_prec gives each binary operator its precedence, lowest binding
// first — nasm's ordering: |, ^, &, shifts, +-, */%. 0 for none.
fn binary_prec(op: const u8[:]) -> i64 {
    if op == "|" { return 1; }
    if op == "^" { return 2; }
    if op == "&" { return 3; }
    if op == "<<" || op == ">>" { return 4; }
    if op == "+" || op == "-" { return 5; }
    if op == "*" || op == "/" || op == "%" { return 6; }
    return 0;
}

// An exprParser holds the tokens and where it is; the symbols are passed
// beside it, since a struct of references to maps is not stored inside
// another. A failing step writes its error to err and
// returns false, which every caller passes on: the parser recurses, and
// Goose's recursion holds nothing growable but this.
struct exprParser {
    toks: const exprToken[:],
    pos:  i64     = 0,
    err:  u8[>..] = [],
}

fn peek(p: const exprParser&) -> exprToken { p.toks[p.pos] }

// parse_binary is precedence climbing: parse a unary term, then keep folding
// in operators that bind at least as tightly as min_prec.
recursive fn parse_binary(p: exprParser&, syms: symbols, min_prec: i64) -> exprValue, bool {
    var lhs, ok = parse_unary(p, syms);
    if !ok { return exprValue { .. }, false; }
    loop {
        let t = peek(p);
        if t.kind != 'o' { return lhs, true; }
        let prec = binary_prec(t.text);
        if prec == 0 || prec < min_prec { return lhs, true; }
        p.pos++;
        let rhs, rok = parse_binary(p, syms, prec + 1); // left-associative
        if !rok { return exprValue { .. }, false; }
        let v, aok = apply_binary(p, t.text, lhs, rhs);
        if !aok { return exprValue { .. }, false; }
        lhs = v;
    }
}

recursive fn parse_unary(p: exprParser&, syms: symbols) -> exprValue, bool {
    let t = peek(p);
    if t.kind == 'o' {
        if t.text == "-" {
            p.pos++;
            let v, ok = parse_unary(p, syms);
            if !ok { return exprValue { .. }, false; }
            if v.reloc {
                format(p.err, "cannot negate the address ", quoted("expression"));
                return exprValue { .. }, false;
            }
            return exprValue { v: wrap_neg(v.v) }, true;
        }
        if t.text == "+" {
            p.pos++;
            return parse_unary(p, syms);
        }
        if t.text == "~" {
            p.pos++;
            let v, ok = parse_unary(p, syms);
            if !ok { return exprValue { .. }, false; }
            if v.reloc {
                p.err.append("cannot complement an address");
                return exprValue { .. }, false;
            }
            return exprValue { v: ~v.v }, true;
        }
        if t.text == "(" {
            p.pos++;
            let v, ok = parse_binary(p, syms, 1);
            if !ok { return exprValue { .. }, false; }
            let n = peek(p);
            if n.kind != 'o' || n.text != ")" {
                p.err.append("missing )");
                return exprValue { .. }, false;
            }
            p.pos++;
            return v, true;
        }
    }
    if t.kind == 'n' {
        p.pos++;
        return exprValue { v: t.num }, true;
    }
    if t.kind == 'i' {
        p.pos++;
        let v, ok = lookup(syms, t.text);
        if !ok {
            format(p.err, "undefined symbol ", quoted(t.text));
            return exprValue { .. }, false;
        }
        return v, true;
    }
    p.err.append("unexpected end of expression");
    return exprValue { .. }, false;
}

// apply_binary combines two values, enforcing nasm's relocatability rules.
fn apply_binary(p: exprParser&, op: const u8[:], a: exprValue, b: exprValue) -> exprValue, bool {
    if op == "+" {
        if a.reloc && b.reloc {
            p.err.append("cannot add two addresses");
            return exprValue { .. }, false;
        }
        return exprValue { v: wrap_add(a.v, b.v), reloc: a.reloc || b.reloc }, true;
    }
    if op == "-" {
        if a.reloc && b.reloc {
            // The difference of two addresses is a length: absolute.
            return exprValue { v: wrap_sub(a.v, b.v) }, true;
        }
        if b.reloc {
            p.err.append("cannot subtract an address from a constant");
            return exprValue { .. }, false;
        }
        return exprValue { v: wrap_sub(a.v, b.v), reloc: a.reloc }, true;
    }
    if a.reloc || b.reloc {
        format(p.err, "operator ", quoted(op), " needs constant operands, not an address");
        return exprValue { .. }, false;
    }
    if op == "*" { return exprValue { v: wrap_mul(a.v, b.v) }, true; }
    if op == "/" {
        if b.v == 0 {
            p.err.append("division by zero");
            return exprValue { .. }, false;
        }
        return exprValue { v: wrap_div(a.v, b.v) }, true;
    }
    if op == "%" {
        if b.v == 0 {
            p.err.append("division by zero");
            return exprValue { .. }, false;
        }
        return exprValue { v: wrap_rem(a.v, b.v) }, true;
    }
    if op == "<<" { return exprValue { v: wrap_shl(a.v, b.v) }, true; }
    if op == ">>" { return exprValue { v: wrap_shr(a.v, b.v) }, true; }
    if op == "&" { return exprValue { v: a.v & b.v }, true; }
    if op == "|" { return exprValue { v: a.v | b.v }, true; }
    if op == "^" { return exprValue { v: a.v ^ b.v }, true; }
    format(p.err, "unknown operator ", quoted(op));
    return exprValue { .. }, false;
}

// eval_expr evaluates a constant expression against the available symbols:
// the value, and an error or "".
fn eval_expr(s0: const u8[:], syms: symbols) -> exprValue, u8[>..] {
    let s = trim_space(s0);
    if s.len == 0 { return exprValue { .. }, "empty expression"; }
    var toks: exprToken[>..] = [];
    let lerr = lex_expr(toks, s);
    if lerr.len > 0 { return exprValue { .. }, copy(lerr); }
    var p = exprParser { toks: toks, .. };
    let v, ok = parse_binary(p, syms, 1);
    if !ok { return exprValue { .. }, copy(p.err); }
    let t = peek(p);
    if t.kind != 0 { return exprValue { .. }, str("trailing ", quoted(t.text)); }
    return v, "";
}

// ---------------------------------------------------------------------------
// EQU
// ---------------------------------------------------------------------------

// split_equ recognises a constant definition in either nasm spelling —
// "NAME equ EXPR" and "NAME: equ EXPR" — returning the name and the
// expression.
fn split_equ(line0: const u8[:]) -> const u8[:], const u8[:], bool {
    var line = trim_space(strip_comment(line0));
    if line.len == 0 { return "", "", false; }
    var name = line[0..0];
    let c = index_byte(line, ':');
    if c >= 0 && is_label_name(line[..c]) {
        name = trim_space(line[..c]);
        line = trim_space(line[c + 1..]);
    } else {
        let f = fields(line);
        if f.len < 2 || !is_label_name(f[0]) { return "", "", false; }
        name = f[0];
        line = trim_space(line[index_of(line, f[0]) + f[0].len..]);
    }
    var rest, is_equ = cut_prefix(trim_space(line), "equ");
    if !is_equ {
        let r, iu = cut_prefix(trim_space(line), "EQU");
        if iu {
            rest = r;
            is_equ = true;
        }
    }
    if !is_equ || rest.len == 0 || (rest[0] != ' ' && rest[0] != '\t') { return "", "", false; }
    return name, trim_space(rest), true;
}

// is_equ_line reports whether a line defines a constant, so callers can skip
// it: an EQU emits no bytes and its name is not an address.
fn is_equ_line(line: const u8[:]) -> bool {
    let _, _, ok = split_equ(line);
    return ok;
}

// An equDef is a constant definition together with the address it sits at,
// which is what "$" means inside it — "msglen equ $-msg" is the whole
// reason the address has to be carried rather than evaluated out of context.
struct equDef {
    name: const u8[:],
    expr: const u8[:],
    addr: i64 = 0,
}

// resolve_constants evaluates each EQU against the labels known so far,
// into consts (empty to start with). It iterates because one constant may be
// defined in terms of another (or of a label), and definitions need not
// precede their use.
//
// The names are copied into names, and consts' keys are views of it: a key
// read out of defs could not be shown to outlive consts.
fn resolve_constants(consts: SymMap&, names: u8[>..]&, defs: const equDef[:], labels: SymMap?) {
    if defs.len == 0 { return; }
    for pass in defs.len + 1 {
        var progress = false;
        for &d in defs {
            if consts.contains(d.name) { continue; }
            let syms = symbols { labels: labels, constants: consts, here: d.addr, .. };
            let v, err = eval_expr(d.expr, syms);
            if err.len == 0 {
                let n0 = names.len;
                names.append(d.name);
                consts.insert(names[n0..], v.v);
                progress = true;
            }
        }
        if !progress { break; } // the rest are undefined or circular; the use site reports it
    }
}

// collect_constants is the single-line entry point (editor diagnostics),
// where no address context exists. consts' keys are views of names.
fn collect_constants(consts: SymMap&, names: u8[>..]&, src: const u8[:], labels: SymMap?) {
    var defs: equDef[>..] = [];
    for raw in split(src, '\n') {
        let name, e, ok = split_equ(raw);
        if ok { defs.push(equDef { name: name, expr: e, .. }); }
    }
    resolve_constants(consts, names, defs, labels);
}
