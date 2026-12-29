// asm.text: the text handling the assembler reads its input and words its
// errors with.
//
// - Whitespace is Unicode's: the six ASCII spaces, U+0085, U+00A0 and the
//   other space separators (U+1680, U+2000 to U+200A, U+2028, U+2029,
//   U+202F, U+205F, U+3000), read from UTF-8 a character at a time; a byte
//   that does not start a valid sequence is a character of its own.
// - Case mapping and case folding are ASCII only, as nasm's are.
// - The number parsers take an explicit base: no prefix and no underscores;
//   parse_int takes one sign, parse_uint none.
// - quote writes a string in double quotes with C-like escapes: \n, \t,
//   \", \\, \xNN for a byte that is not UTF-8, \uNNNN for a character
//   that is not printable. A character past ASCII that a valid sequence
//   encodes is written as it is unless it is a control, a separator or a
//   format character.

namespace asm;

import std;

// ---------------------------------------------------------------------------
// UTF-8 and whitespace
// ---------------------------------------------------------------------------

// utf8_width is the byte count of the character at s[i]: 2 to 4 for a
// valid UTF-8 sequence, 1 for ASCII and for any byte that does not start
// one.
fn utf8_width(s: const u8[:], i: i64) -> i64 {
    let c = s[i];
    if c < 0x80 { return 1; }
    let n = s.len - i;
    // The second byte's range depends on the first (no overlong forms, no
    // surrogates, nothing past U+10FFFF); later bytes are 80..BF.
    var w = 0;
    var lo: u8 = 0x80;
    var hi: u8 = 0xBF;
    if c >= 0xC2 && c <= 0xDF { w = 2; }
    else if c == 0xE0 { w = 3; lo = 0xA0; }
    else if c >= 0xE1 && c <= 0xEC { w = 3; }
    else if c == 0xED { w = 3; hi = 0x9F; }
    else if c >= 0xEE && c <= 0xEF { w = 3; }
    else if c == 0xF0 { w = 4; lo = 0x90; }
    else if c >= 0xF1 && c <= 0xF3 { w = 4; }
    else if c == 0xF4 { w = 4; hi = 0x8F; }
    else { return 1; }
    if n < w { return 1; }
    let c1 = s[i + 1];
    if c1 < lo || c1 > hi { return 1; }
    for k in 2..w {
        let ck = s[i + k];
        if ck < 0x80 || ck > 0xBF { return 1; }
    }
    return w;
}

// utf8_rune decodes the valid sequence of w bytes at s[i].
fn utf8_rune(s: const u8[:], i: i64, w: i64) -> i64 {
    let c = s[i] as i64;
    if w == 1 { return c; }
    if w == 2 { return (c & 0x1F) << 6 | ((s[i + 1] as i64) & 0x3F); }
    if w == 3 { return (c & 0x0F) << 12 | ((s[i + 1] as i64) & 0x3F) << 6 | ((s[i + 2] as i64) & 0x3F); }
    return (c & 0x07) << 18 | ((s[i + 1] as i64) & 0x3F) << 12 | ((s[i + 2] as i64) & 0x3F) << 6 | ((s[i + 3] as i64) & 0x3F);
}

// is_space_rune: whether a code point is whitespace (see the top).
fn is_space_rune(r: i64) -> bool {
    if r < 0x80 { return r == ' ' || (r >= '\t' && r <= '\r'); }
    return r == 0x85 || r == 0xA0 || r == 0x1680 || (r >= 0x2000 && r <= 0x200A) ||
        r == 0x2028 || r == 0x2029 || r == 0x202F || r == 0x205F || r == 0x3000;
}

fn is_ascii_space(c: u8) -> bool { c == ' ' || (c >= '\t' && c <= '\r') }

// space_at is the width of the whitespace rune at s[i], or 0 when s[i]
// does not start one.
fn space_at(s: const u8[:], i: i64) -> i64 {
    let c = s[i];
    if c < 0x80 { return if is_ascii_space(c) { 1 } else { 0 }; }
    let w = utf8_width(s, i);
    if w == 1 { return 0; }
    return if is_space_rune(utf8_rune(s, i, w)) { w } else { 0 };
}

// space_before is the width of a whitespace rune that ends s[..j], or 0.
// A multi-byte space is a lead byte and its continuation bytes, so it is
// found from its lead byte.
fn space_before(s: const u8[:], j: i64) -> i64 {
    if j <= 0 { return 0; }
    if s[j - 1] < 0x80 { return if is_ascii_space(s[j - 1]) { 1 } else { 0 }; }
    for w in 2..4 {
        if j - w >= 0 && s[j - w] >= 0xC0 && utf8_width(s, j - w) == w {
            return if is_space_rune(utf8_rune(s, j - w, w)) { w } else { 0 };
        }
    }
    return 0;
}

// trim_space trims whitespace from both ends.
fn trim_space(s: const u8[:]) -> const u8[:] {
    var a = 0;
    while a < s.len {
        let w = space_at(s, a);
        if w == 0 { break; }
        a += w;
    }
    var b = s.len;
    while b > a {
        let w = space_before(s, b);
        if w == 0 { break; }
        b -= w;
    }
    return s[a..b];
}

// field_spans appends the start and the end of each of fields(s)'s runs
// to out, a byte each (s is a form's code, at most 48 bytes).
fn field_spans(out: u8[..48]&, s: const u8[:]) {
    var i = 0;
    var start = -1;
    while i < s.len {
        let sw = space_at(s, i);
        if sw > 0 {
            if start >= 0 {
                out.push(start as! u8);
                out.push(i as! u8);
                start = -1;
            }
            i += sw;
            continue;
        }
        if start < 0 { start = i; }
        i += utf8_width(s, i);
    }
    if start >= 0 {
        out.push(start as! u8);
        out.push(s.len as! u8);
    }
}

// fields: the runs between whitespace, none empty.
fn fields(s: const u8[:]) -> const u8[:][>..] {
    var out: const u8[:][>..] = [];
    var i = 0;
    var start = -1;
    while i < s.len {
        let sw = space_at(s, i);
        if sw > 0 {
            if start >= 0 { out.push(s[start..i]); start = -1; }
            i += sw;
            continue;
        }
        if start < 0 { start = i; }
        i += utf8_width(s, i);
    }
    if start >= 0 { out.push(s[start..]); }
    return out;
}

// ---------------------------------------------------------------------------
// strings
// ---------------------------------------------------------------------------

fn in_set(c: u8, set: const u8[:]) -> bool {
    for x in set { if x == c { return true; } }
    return false;
}

// trim_right_set and trim_left_set trim the bytes of an ASCII set from one
// end.
fn trim_right_set(s: const u8[:], set: const u8[:]) -> const u8[:] {
    var b = s.len;
    while b > 0 && in_set(s[b - 1], set) { b--; }
    return s[..b];
}

fn trim_left_set(s: const u8[:], set: const u8[:]) -> const u8[:] {
    var a = 0;
    while a < s.len && in_set(s[a], set) { a++; }
    return s[a..];
}

// index_byte: the first c in s, or -1.
fn index_byte(s: const u8[:], c: u8) -> i64 {
    for x, i in s { if x == c { return i; } }
    return -1;
}

// index_any: the first byte of s in an ASCII set, or -1.
fn index_any(s: const u8[:], set: const u8[:]) -> i64 {
    for x, i in s { if in_set(x, set) { return i; } }
    return -1;
}

// index_of: the first sub in s, or -1; 0 for an empty sub.
fn index_of(s: const u8[:], sub: const u8[:]) -> i64 {
    if sub.len == 0 { return 0; }
    return find(s, sub);
}

fn str_contains(s: const u8[:], sub: const u8[:]) -> bool { index_of(s, sub) >= 0 }

fn contains_any(s: const u8[:], set: const u8[:]) -> bool { index_any(s, set) >= 0 }

fn has_prefix(s: const u8[:], p: const u8[:]) -> bool { s.len >= p.len && s[..p.len] == p }

fn has_suffix(s: const u8[:], p: const u8[:]) -> bool { s.len >= p.len && s[s.len - p.len..] == p }

fn trim_prefix(s: const u8[:], p: const u8[:]) -> const u8[:] {
    if has_prefix(s, p) { return s[p.len..]; }
    return s;
}

fn trim_suffix(s: const u8[:], p: const u8[:]) -> const u8[:] {
    if has_suffix(s, p) { return s[..s.len - p.len]; }
    return s;
}

// cut_prefix and cut_suffix: s without p at that end, and whether it was
// there.
fn cut_prefix(s: const u8[:], p: const u8[:]) -> const u8[:], bool {
    if has_prefix(s, p) { return s[p.len..], true; }
    return s, false;
}

fn cut_suffix(s: const u8[:], p: const u8[:]) -> const u8[:], bool {
    if has_suffix(s, p) { return s[..s.len - p.len], true; }
    return s, false;
}

fn upper_byte(c: u8) -> u8 { if c >= 'a' && c <= 'z' { c - 32 } else { c } }

fn lower_byte(c: u8) -> u8 { if c >= 'A' && c <= 'Z' { c + 32 } else { c } }

// str_upper and str_lower: ASCII upper and lower case, as fresh strings
// (std's to_upper and to_lower work in place).
fn str_upper(s: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    for c in s { out.push(upper_byte(c)); }
    return out;
}

fn str_lower(s: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    for c in s { out.push(lower_byte(c)); }
    return out;
}

// equal_fold: equal but for ASCII case.
fn equal_fold(a: const u8[:], b: const u8[:]) -> bool {
    if a.len != b.len { return false; }
    for c, i in a { if lower_byte(c) != lower_byte(b[i]) { return false; } }
    return true;
}

// has_prefix_fold: s starts with p, ignoring ASCII case.
fn has_prefix_fold(s: const u8[:], p: const u8[:]) -> bool { s.len >= p.len && equal_fold(s[..p.len], p) }

// replace_n: the first n non-overlapping old in s
// replaced by new (every one for n < 0). old is never empty here.
fn replace_n(s: const u8[:], old: const u8[:], new: const u8[:], n: i64) -> u8[>..] {
    var out: u8[>..] = [];
    var done = 0;
    var i = 0;
    while i < s.len {
        if (n < 0 || done < n) && old.len > 0 && has_prefix(s[i..], old) {
            out.append(new);
            i += old.len;
            done++;
            continue;
        }
        out.push(s[i]);
        i++;
    }
    return out;
}

fn replace_all(s: const u8[:], old: const u8[:], new: const u8[:]) -> u8[>..] { replace_n(s, old, new, -1) }

// join_strs: parts joined by sep.
fn join_strs(parts: const u8[:][:], sep: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    for p, i in parts {
        if i > 0 { out.append(sep); }
        out.append(p);
    }
    return out;
}

// ---------------------------------------------------------------------------
// numbers
// ---------------------------------------------------------------------------

fn digit_value(c: u8) -> i64 {
    if c >= '0' && c <= '9' { return c - '0'; }
    if c >= 'a' && c <= 'z' { return (c - 'a') as i64 + 10; }
    if c >= 'A' && c <= 'Z' { return (c - 'A') as i64 + 10; }
    return 99;
}

// parse_uint reads s as digits in a base of 2 to 36, with no sign, prefix
// or underscore: the value and whether s is such a number that fits in
// bits.
fn parse_uint(s: const u8[:], base: i64, bits: i64) -> u64, bool {
    if s.len == 0 { return 0, false; }
    let max: u64 = if bits >= 64 { 0xFFFF_FFFF_FFFF_FFFF } else { (1 as u64 << bits) - 1 };
    let b = base as u64;
    var v: u64 = 0;
    for c in s {
        let d = digit_value(c);
        if d >= base { return 0, false; }
        if v > (max - d as u64) / b { return max, false; }
        v = v * b + d as u64;
    }
    return v, true;
}

// parse_int: one optional sign, then digits as parse_uint reads them; the
// value and whether it fits in a signed integer of bits.
fn parse_int(s: const u8[:], base: i64, bits: i64) -> i64, bool {
    if s.len == 0 { return 0, false; }
    var neg = false;
    var t = s;
    if s[0] == '+' { t = s[1..]; } else if s[0] == '-' { neg = true; t = s[1..]; }
    let un, ok = parse_uint(t, base, 64);
    if !ok { return 0, false; }
    let cutoff: u64 = 1 as u64 << (bits - 1);
    if !neg && un >= cutoff { return 0, false; }
    if neg && un > cutoff { return 0, false; }
    return if neg { (0 - un) as! i64 } else { un as! i64 }, true;
}

// atoi: a decimal integer with an optional sign.
fn atoi(s: const u8[:]) -> i64, bool { return parse_int(s, 10, 64); }

// ---------------------------------------------------------------------------
// quoting
// ---------------------------------------------------------------------------

let HEX_DIGITS = "0123456789abcdef";

fn push_hex(out: u8[>..]&, v: i64, digits: i64) {
    var k = digits - 1;
    while k >= 0 {
        out.push(HEX_DIGITS[(v >> (4 * k)) & 15]);
        k--;
    }
}

// hex2: v >= 0 in lower-case hexadecimal, at least two digits.
fn hex2(v: i64) -> u8[>..] {
    var out: u8[>..] = [];
    format_int(out, v, 16, 2, '0');
    return out;
}

// is_print: whether quote writes a code point as it is. Printable ASCII,
// and past ASCII everything but the C1 controls, the separators other than
// space, the format characters, private use and the non-characters.
fn is_print(r: i64) -> bool {
    if r < 0x80 { return r >= 0x20 && r < 0x7F; }
    if r < 0xA0 || r == 0xA0 || r == 0xAD { return false; }
    if r == 0x1680 || r == 0x180E || (r >= 0x2000 && r <= 0x200F) { return false; }
    if (r >= 0x2028 && r <= 0x202F) || (r >= 0x205F && r <= 0x206F) { return false; }
    if r == 0x3000 || r == 0xFEFF || (r >= 0xFFF9 && r <= 0xFFFB) { return false; }
    if r == 0xFFFE || r == 0xFFFF { return false; }
    if (r >= 0xE000 && r <= 0xF8FF) || r >= 0xF0000 { return false; }
    return true;
}

// escape_rune appends r escaped for a literal quoted by q.
fn escape_rune(out: u8[>..]&, r: i64, raw: const u8[:], q: u8) {
    if r == q || r == '\\' {
        out.push('\\');
        out.push(r as u8);
        return;
    }
    if is_print(r) {
        out.append(raw);
        return;
    }
    if r == 7 { out.append("\\a"); }
    else if r == 8 { out.append("\\b"); }
    else if r == 12 { out.append("\\f"); }
    else if r == '\n' { out.append("\\n"); }
    else if r == '\r' { out.append("\\r"); }
    else if r == '\t' { out.append("\\t"); }
    else if r == 11 { out.append("\\v"); }
    else if r < ' ' || r == 0x7F { out.append("\\x"); push_hex(out, r, 2); }
    else if r < 0x10000 { out.append("\\u"); push_hex(out, r, 4); }
    else { out.append("\\U"); push_hex(out, r, 8); }
}

// quote appends s in double quotes, escaped (see the top); a byte that is
// not UTF-8 is \xNN.
fn quote(out: u8[>..]&, s: const u8[:]) {
    out.push('"');
    var i = 0;
    while i < s.len {
        let w = utf8_width(s, i);
        if w == 1 && s[i] >= 0x80 {
            out.append("\\x");
            push_hex(out, s[i], 2);
        } else {
            escape_rune(out, utf8_rune(s, i, w), s[i..i + w], '"');
        }
        i += w;
    }
    out.push('"');
}

fn quoted(s: const u8[:]) -> u8[>..] {
    var out: u8[>..] = [];
    quote(out, s);
    return out;
}

// quote_byte appends a byte as the character literal of the code point
// with its value ('A', '\t', 'Ã' for 0xC3).
fn quote_byte(out: u8[>..]&, c: u8) {
    out.push('\'');
    var raw: u8[..2] = [];
    if c < 0x80 { raw.push(c); } else { raw.push(0xC0 | (c >> 6)); raw.push(0x80 | (c & 0x3F)); }
    escape_rune(out, c, raw, '\'');
    out.push('\'');
}

fn quoted_byte(c: u8) -> u8[>..] {
    var out: u8[>..] = [];
    quote_byte(out, c);
    return out;
}
