// arm64.floats: floating-point numbers as GNU as writes them for .float,
// .double and .float16: the decimal number converted exactly (in big
// integers), then rounded to the format's precision as GNU as rounds, to
// nearest with ties away from zero (it looks at the first bit cut off
// alone), or for a Mach-O object as llvm-mc rounds, to nearest with ties
// to even; subnormals where the exponent is too small; refused when the
// number is beyond the format before rounding, an infinity when rounding
// carries it there.
//
// (The x86 half's conversion, nasm's, rounds ties to even and is not exact
// for every decimal number, so it is not shared.)

namespace arm64;

import std;

// A Big is a natural number in u64 limbs of 32 bits each, the least
// significant first, with no zero limb at the top.

fn big_norm(a: u64[>..]&) {
    while a.len > 0 && a[a.len - 1] == 0 { a.pop(); }
}

// big_mul_add sets a to a * m + c, m and c below 2^32.
fn big_mul_add(a: u64[>..]&, m: u64, c: u64) {
    var carry = c;
    for i in a.len {
        let t = a[i] * m + carry;
        a[i] = t & 0xFFFFFFFF;
        carry = t >> 32;
    }
    while carry != 0 {
        a.push(carry & 0xFFFFFFFF);
        carry = carry >> 32;
    }
}

fn big_bits(a: const u64[:]) -> i64 {
    if a.len == 0 { return 0; }
    var n: i64 = 0;
    var top = a[a.len - 1];
    while top != 0 {
        n += 1;
        top = top >> 1;
    }
    return (a.len - 1) * 32 + n;
}

// big_shl shifts a left by n bits.
fn big_shl(a: u64[>..]&, n: i64) {
    if a.len == 0 || n <= 0 { return; }
    let words = n / 32;
    let bits = n % 32;
    var out: u64[>..] = [];
    for i in words { out.push(0); }
    var carry: u64 = 0;
    for x in a {
        out.push(((x << bits) | carry) & 0xFFFFFFFF);
        carry = if bits == 0 { 0 } else { x >> (32 - bits) };
    }
    if carry != 0 { out.push(carry); }
    a.clear();
    a.append(out);
}

fn big_shr1(a: u64[>..]&) {
    for i in a.len {
        let hi: u64 = if i + 1 < a.len { a[i + 1] & 1 } else { 0 };
        a[i] = (a[i] >> 1) | (hi << 31);
    }
    big_norm(a);
}

fn big_cmp(a: const u64[:], b: const u64[:]) -> i64 {
    if a.len != b.len { return if a.len < b.len { -1 } else { 1 }; }
    var i = a.len - 1;
    while i >= 0 {
        if a[i] != b[i] { return if a[i] < b[i] { -1 } else { 1 }; }
        i -= 1;
    }
    return 0;
}

// big_sub sets a to a - b (a >= b).
fn big_sub(a: u64[>..]&, b: const u64[:]) {
    var borrow: u64 = 0;
    for i in a.len {
        let y: u64 = (if i < b.len { b[i] } else { 0 }) + borrow;
        if a[i] >= y {
            a[i] = a[i] - y;
            borrow = 0;
        } else {
            a[i] = a[i] + 0x100000000 - y;
            borrow = 1;
        }
    }
    big_norm(a);
}

// big_quotient is n / d, rounded down, when it is below 2^64, and whether
// there was a remainder.
fn big_quotient(n: const u64[:], d: const u64[:]) -> u64, bool {
    var r: u64[>..] = [];
    r.append(n);
    var dd: u64[>..] = [];
    dd.append(d);
    big_shl(dd, 63);
    var q: u64 = 0;
    for i in 64 {
        if big_cmp(r, dd) >= 0 {
            big_sub(r, dd);
            q |= (1 as u64) << (63 - i);
        }
        big_shr1(dd);
    }
    return q, r.len > 0;
}

fn bit_len(x: u64) -> i64 {
    var n: i64 = 0;
    var v = x;
    while v != 0 {
        n += 1;
        v = v >> 1;
    }
    return n;
}

// round_bits rounds q, whose last bit is the first bit cut off (sticky:
// whether any below it were not zero), as GNU as does or with ties to even.
fn round_bits(q: u64, sticky: bool, ties_even: bool) -> u64 {
    let m = q >> 1;
    if q & 1 == 0 { return m; }
    if ties_even && !sticky && m & 1 == 0 { return m; }
    return m + 1;
}

// float_bits converts a decimal number (digits, a point, digits, an
// exponent: GNU's form, its sign taken off) to the IEEE format of size
// bytes (2, 4 or 8): its bits, or an error.
fn float_bits(t: const u8[:], size: i64, ties_even: bool) -> u64, u8[>..] {
    let ebits: i64 = if size == 2 { 5 } else if size == 4 { 8 } else { 11 };
    let mbits = size * 8 - 1 - ebits;
    let bias: i64 = (1 << (ebits - 1)) - 1;
    // the digits as a big number, and the power of ten they are times
    var d:   u64[>..] = [];
    var e10: i64      = 0;
    var i = 0;
    var after = false;
    while i < t.len && ((t[i] >= '0' && t[i] <= '9') || (t[i] == '.' && !after)) {
        if t[i] == '.' {
            after = true;
        } else {
            big_mul_add(d, 10, t[i] - '0');
            big_norm(d);
            if after { e10 -= 1; }
        }
        i += 1;
    }
    if i < t.len && (t[i] == 'e' || t[i] == 'E') {
        i += 1;
        var neg = false;
        if i < t.len && (t[i] == '+' || t[i] == '-') {
            neg = t[i] == '-';
            i += 1;
        }
        var x: i64 = 0;
        while i < t.len && t[i] >= '0' && t[i] <= '9' {
            if x < 100000 { x = x * 10 + (t[i] - '0'); }
            i += 1;
        }
        e10 += if neg { -x } else { x };
    }
    if i < t.len { return 0, str("bad floating-point number ", quoted(t)); }
    if d.len == 0 { return 0, err_text(""); }
    let digits = big_bits(d);
    // far beyond any format, or far below its smallest
    if e10 * 33 / 10 + digits > 20000 { return 0, err_text("cannot create floating-point number"); }
    if e10 * 33 / 10 + digits < -20000 { return 0, err_text(""); }
    // the value is n / f
    var n: u64[>..] = [];
    n.append(d);
    var f: u64[>..] = [1];
    for k in (if e10 > 0 { e10 } else { 0 }) { big_mul_add(n, 10, 0); }
    for k in (if e10 < 0 { -e10 } else { 0 }) { big_mul_add(f, 10, 0); }
    // q = n * 2^s / f with mbits + 2 or mbits + 3 bits: the significand,
    // its first bit cut off, and one more
    let prec = mbits + 1;
    let s = prec + 1 - (big_bits(n) - big_bits(f));
    var nn: u64[>..] = [];
    nn.append(n);
    var ff: u64[>..] = [];
    ff.append(f);
    if s > 0 { big_shl(nn, s); } else { big_shl(ff, -s); }
    var q, rem = big_quotient(nn, ff);
    let e2 = bit_len(q) - 1 - s;
    if e2 > bias { return 0, err_text("cannot create floating-point number"); }
    var bits: u64 = 0;
    if e2 >= 1 - bias {
        let cut = bit_len(q) - (prec + 1);
        let sticky = rem || (cut > 0 && q & ((((1 as u64) << cut) - 1)) != 0);
        q = q >> cut;
        var m = round_bits(q, sticky, ties_even);
        var e = e2;
        if m >> prec != 0 {
            m = m >> 1;
            e += 1;
        }
        if e > bias { return ((1 << ebits) - 1) << mbits, err_text(""); }
        bits = (((e + bias) as u64) << mbits) | (m & (((1 as u64) << mbits) - 1));
    } else {
        // a subnormal: n * 2^(mbits + bias) / f, its first bit cut off
        // the one more; a carry makes it the smallest normal number
        var sn: u64[>..] = [];
        sn.append(n);
        big_shl(sn, mbits + bias);
        let qd, rd2 = big_quotient(sn, f);
        bits = round_bits(qd, rd2, ties_even);
    }
    return bits, err_text("");
}
