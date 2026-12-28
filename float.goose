// asm.float: floating-point constants, converted as nasm's float_const
// does (asm/floats.c): a decimal significand read into a multi-limb binary
// fraction and scaled by powers of five, or a hexadecimal, octal or binary
// one with a binary exponent; rounded to nearest, ties to even, into the
// format of the data's element: 8-bit, IEEE half, single and double, the
// x87's 80-bit extended, and IEEE quad; the special values __?infinity?__,
// __?nan?__, __?qnan?__ and __?snan?__.

namespace asm;

import std;
import text;

let FP_LIMBS = 6;           // 112 bits + 64 bits for accuracy + 16 bits for rounding
let FP_DIGITS = 52;         // 52 decimal digits fit in 176 bits
let FP_TOP: u64 = 0x80000000;
let FP_MASK: u64 = 0xFFFFFFFF;

// An FpFormat is a floating-point format: its size in bytes, its
// significand's bits (without an implicit integer bit), whether the integer
// bit is explicit, and its exponent's bits.
struct FpFormat { bytes: i64, mantissa: i64, explicit: i64, exponent: i64 }

// fp_format is the format of a data element of size bytes (db 8-bit, dw
// half, dd single, dq double, dt extended, do quad), with ok false for a
// size that has none.
fn fp_format(bytes: i64) -> FpFormat, bool {
    if bytes == 1 { return FpFormat { 1, 3, 0, 4 }, true; }
    if bytes == 2 { return FpFormat { 2, 10, 0, 5 }, true; }
    if bytes == 4 { return FpFormat { 4, 23, 0, 8 }, true; }
    if bytes == 8 { return FpFormat { 8, 52, 0, 11 }, true; }
    if bytes == 10 { return FpFormat { 10, 63, 1, 15 }, true; }
    if bytes == 16 { return FpFormat { 16, 112, 0, 15 }, true; }
    return FpFormat { 0, 0, 0, 0 }, false;
}

// fp_multiply sets to = to * from (the top bit of from set), shifted left
// by one when the product's top bit is clear: the shift (0 or -1).
fn fp_multiply(to: u64[6]&, from: const u64[6]&) -> i64 {
    var temp: u64[12] = [0; 12];
    for i in FP_LIMBS {
        for j in FP_LIMBS {
            let n = to[i] * from[j];
            temp[i + j] += n >> 32;
            temp[i + j + 1] += n & FP_MASK;
        }
    }
    var i = FP_LIMBS * 2 - 1;
    while i > 0 {
        temp[i - 1] += temp[i] >> 32;
        temp[i] &= FP_MASK;
        i--;
    }
    if temp[0] & FP_TOP != 0 {
        for k in FP_LIMBS { to[k] = temp[k] & FP_MASK; }
        return 0;
    }
    for k in FP_LIMBS {
        to[k] = ((temp[k] << 1) + (if temp[k + 1] & FP_TOP != 0 { 1 } else { 0 })) & FP_MASK;
    }
    return -1;
}

// read_fp_exponent reads an exponent (a sign, digits, underscores),
// capped at max either way; ok false for another character.
fn read_fp_exponent(s0: const u8[:], max: i64) -> i64, bool {
    var s = s0;
    var neg = false;
    if s.len > 0 && s[0] == '+' { s = s[1..]; } else if s.len > 0 && s[0] == '-' { neg = true; s = s[1..]; }
    var i = 0;
    for c in s {
        if c >= '0' && c <= '9' {
            i = i * 10 + (c as i64 - '0');
            if i > max { i = max; }
        } else if c != '_' {
            return 0, false;
        }
    }
    return if neg { -i } else { i }, true;
}

// fp_decimal reads a decimal significand with an optional exponent into
// mant, a binary fraction in [0.5, 1) times 2 to the returned exponent (or
// zero), as nasm's ieee_flconvert.
fn fp_decimal(s: const u8[:], mant: u64[6]&) -> i64, u8[>..] {
    var digits: u8[..52] = [];
    var tenpwr = 0;
    var started = false;
    var seendot = false;
    var i = 0;
    while i < s.len && s[i] != 'E' && s[i] != 'e' {
        let c = s[i];
        if c == '.' {
            if seendot { return 0, "too many periods in floating-point constant"; }
            seendot = true;
        } else if c >= '0' && c <= '9' {
            if c == '0' && !started {
                if seendot { tenpwr--; }
            } else {
                started = true;
                if digits.len < FP_DIGITS { digits.push(c - '0'); }
                if !seendot { tenpwr++; }
            }
        } else if c != '_' {
            return 0, str("invalid character in floating-point constant significand: ", quoted(s[i..i + 1]));
        }
        i++;
    }
    if i < s.len {
        let e, ok = read_fp_exponent(s[i + 1..], 5000);
        if !ok { return 0, "invalid character in floating-point constant exponent"; }
        tenpwr += e;
    }
    // X = 0.digits * 10^tenpwr; digits to binary.
    for k in FP_LIMBS { mant[k] = 0; }
    var bit = FP_TOP;
    var m = 0;
    var p = digits.len;
    var q = 0;
    var twopwr = 0;
    started = false;
    while m < FP_LIMBS {
        var carry = 0;
        while p > q && digits[p - 1] == 0 { p--; }
        if p <= q { break; }
        var r = p;
        while r > q {
            r--;
            var d = 2 * (digits[r] as i64) + carry;
            if d >= 10 { carry = 1; d -= 10; } else { carry = 0; }
            digits[r] = d as! u8;
        }
        if carry != 0 {
            mant[m] |= bit;
            started = true;
        }
        if started {
            if bit == 1 { bit = FP_TOP; m++; } else { bit >>= 1; }
        } else {
            twopwr--;
        }
    }
    twopwr += tenpwr;
    // Times 5^tenpwr.
    var mult: u64[6] = [0; 6];
    var extratwos = 0;
    if tenpwr < 0 {
        for k in FP_LIMBS - 1 { mult[k] = 0xCCCCCCCC; }
        mult[FP_LIMBS - 1] = 0xCCCCCCCD;
        extratwos = -2;
        tenpwr = -tenpwr;
    } else if tenpwr > 0 {
        mult[0] = 5 as u64 << 29;
        extratwos = 3;
    }
    while tenpwr != 0 {
        if tenpwr & 1 != 0 { twopwr += extratwos + fp_multiply(mant, mult); }
        extratwos = extratwos * 2 + fp_multiply(mult, mult);
        tenpwr >>= 1;
    }
    return twopwr, "";
}

// fp_binary reads a significand in radix 2^bits (hexadecimal, octal,
// binary) with an optional binary exponent (p), as nasm's
// ieee_flconvert_bin.
fn fp_binary(s: const u8[:], bits: i64, mant: u64[6]&) -> i64, u8[>..] {
    let log2tbl: const i64[16] = [-1, 0, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 3, 3, 3, 3];
    var mult: u64[7] = [0; 7];
    var mp = 0;
    var ms = 0;
    var twopwr = 0;
    var seendot = false;
    var seendigit = false;
    let radix = 1 << bits;
    var i = 0;
    while i < s.len {
        let c = s[i];
        i++;
        let v = digit_value(c);
        if c == '.' {
            if seendot { return 0, "too many periods in floating-point constant"; }
            seendot = true;
        } else if v < radix && v < 16 {
            if !seendigit && v != 0 {
                let l = log2tbl[v];
                seendigit = true;
                mp = 0;
                ms = 31 - l;
                twopwr += l + 1 - bits;
            }
            if seendigit {
                if ms < 0 {
                    mult[mp] |= (v as u64) >> (-ms);
                    mp++;
                    if mp > FP_LIMBS { mp = FP_LIMBS; }
                    ms += 32;
                }
                mult[mp] |= ((v as u64) << ms) & FP_MASK;
                ms -= bits;
                if !seendot { twopwr += bits; }
            } else if seendot {
                twopwr -= bits;
            }
        } else if c == 'p' || c == 'P' {
            let e, ok = read_fp_exponent(s[i..], 20000);
            if !ok { return 0, "invalid character in floating-point constant exponent"; }
            twopwr += e;
            break;
        } else if c != '_' {
            return 0, str("floating-point constant: ", quoted(s[i - 1..i]), " is an invalid character");
        }
    }
    if !seendigit {
        for k in FP_LIMBS { mant[k] = 0; }
        return 0, "";
    }
    for k in FP_LIMBS { mant[k] = mult[k]; }
    return twopwr, "";
}

fn fp_test_bit(mant: const u64[6]&, bit: i64) -> bool { (mant[bit / 32] >> (31 - bit % 32)) & 1 != 0 }
fn fp_set_bit(mant: u64[6]&, bit: i64) { mant[bit / 32] |= 1 as u64 << (31 - bit % 32); }

fn fp_is_zero(mant: const u64[6]&) -> bool {
    for k in FP_LIMBS { if mant[k] != 0 { return false; } }
    return true;
}

// fp_round rounds mant to its first bits bits, to nearest, ties to even;
// true when the rounding carried out of the top.
fn fp_round(mant: u64[6]&, bits: i64) -> bool {
    var i = bits / 32;
    let p = bits % 32;
    let bit = FP_TOP >> p;
    if mant[i] & bit == 0 {
        // Down.
        mant[i] &= ~(bit - 1);
        mant[i] &= FP_MASK;
        for j in i + 1..FP_LIMBS { mant[j] = 0; }
        return false;
    }
    mant[i] &= ~bit;
    var m = mant[i] & (2 * bit - 1);
    for j in i + 1..FP_LIMBS { m |= mant[j]; }
    mant[i] |= bit;
    if m != 0 || fp_test_bit(mant, bits - 1) {
        // Up.
        mant[i] = ((mant[i] & ~(bit - 1)) + bit) & FP_MASK;
        for j in i + 1..FP_LIMBS { mant[j] = 0; }
        while i > 0 && mant[i] == 0 {
            i--;
            mant[i] = (mant[i] + 1) & FP_MASK;
        }
        return mant[0] == 0;
    }
    mant[i] &= ~(bit - 1);
    mant[i] &= FP_MASK;
    for j in i + 1..FP_LIMBS { mant[j] = 0; }
    return false;
}

// fp_shr shifts mant right by n bits.
fn fp_shr(mant: u64[6]&, n: i64) {
    let sr = n % 32;
    let sl = 32 - sr;
    let offs = n / 32;
    var j = 0;
    if sr == 0 {
        if offs != 0 {
            j = FP_LIMBS - 1;
            while j >= offs {
                mant[j] = mant[j - offs];
                j--;
            }
        } else {
            j = -1;
        }
    } else if FP_LIMBS - 1 - offs < 0 {
        j = FP_LIMBS - 1;
    } else {
        var nn = mant[FP_LIMBS - 1 - offs] >> sr;
        j = FP_LIMBS - 1;
        while j > offs {
            let m = mant[j - offs - 1];
            mant[j] = ((m << sl) | nn) & FP_MASK;
            nn = m >> sr;
            j--;
        }
        mant[j] = nn;
        j--;
    }
    while j >= 0 {
        mant[j] = 0;
        j--;
    }
}

// float_bytes appends the encoding of a floating-point literal (its text,
// a sign of -1 or 1) in the format of a data element of elem bytes to out:
// an error or "".
fn float_bytes(out: u8[..16]&, lit: const u8[:], sign: i64, elem: i64) -> u8[>..] {
    let fmt, ok = fp_format(elem);
    if !ok { return str("no ", elem * 8, "-bit floating-point format supported"); }
    var mant: u64[6] = [0; 6];
    var exponent = 0;
    let expmax = 1 << (fmt.exponent - 1);
    let one_mask = FP_TOP >> ((fmt.exponent + fmt.explicit) % 32);
    let one_pos = (fmt.exponent + fmt.explicit) / 32;
    let minus = sign < 0;
    let bits = fmt.bytes * 8;
    // The kinds of value.
    let ZERO = 0;
    let DENORMAL = 1;
    let NORMAL = 2;
    let INFINITY = 3;
    let QNAN = 4;
    let SNAN = 5;
    var kind = ZERO;
    if lit.len > 0 && lit[0] == '_' {
        let c = if lit.len > 3 { lower_byte(lit[3]) } else { 'n' };
        let c2 = if lit.len > 2 { lower_byte(lit[2]) } else { 'n' };
        let k = if c2 == '?' { c } else { c2 };
        if k == 'n' || k == 'q' { kind = QNAN; } else if k == 's' { kind = SNAN; } else { kind = INFINITY; }
    } else {
        var e2 = 0;
        var err: u8[>..] = [];
        if lit.len > 1 && lit[0] == '0' && (lit[1] == 'x' || lit[1] == 'X' || lit[1] == 'h' || lit[1] == 'H') {
            let e, er = fp_binary(lit[2..], 4, mant);
            e2 = e;
            err.append(er);
        } else if lit.len > 1 && lit[0] == '0' && (lit[1] == 'o' || lit[1] == 'O' || lit[1] == 'q' || lit[1] == 'Q') {
            let e, er = fp_binary(lit[2..], 3, mant);
            e2 = e;
            err.append(er);
        } else if lit.len > 1 && lit[0] == '0' && (lit[1] == 'b' || lit[1] == 'B' || lit[1] == 'y' || lit[1] == 'Y') {
            let e, er = fp_binary(lit[2..], 1, mant);
            e2 = e;
            err.append(er);
        } else if lit.len > 1 && lit[0] == '0' && (lit[1] == 'd' || lit[1] == 'D' || lit[1] == 't' || lit[1] == 'T') {
            let e, er = fp_decimal(lit[2..], mant);
            e2 = e;
            err.append(er);
        } else if lit.len > 0 && lit[0] == '$' {
            let e, er = fp_binary(lit[1..], 4, mant);
            e2 = e;
            err.append(er);
        } else {
            let e, er = fp_decimal(lit, mant);
            e2 = e;
            err.append(er);
        }
        if err.len > 0 { return err; }
        exponent = e2;
        if mant[0] & FP_TOP != 0 {
            exponent--;
            if exponent >= 2 - expmax && exponent <= expmax {
                kind = NORMAL;
            } else if exponent > 0 {
                kind = INFINITY;
            } else {
                kind = DENORMAL;
            }
        } else {
            kind = ZERO;
        }
    }
    if kind == DENORMAL {
        let shift = -(exponent + expmax - 2 - fmt.exponent) + fmt.explicit;
        fp_shr(mant, shift);
        fp_round(mant, bits);
        if mant[one_pos] & one_mask != 0 {
            exponent = 1;
            if fmt.explicit == 0 { mant[one_pos] &= ~one_mask; }
            mant[0] |= (exponent as u64) << (31 - fmt.exponent);
        } else if fp_is_zero(mant) {
            kind = ZERO;
        }
    } else if kind == NORMAL {
        exponent += expmax - 1;
        fp_shr(mant, fmt.exponent + fmt.explicit);
        fp_round(mant, bits);
        if fp_test_bit(mant, fmt.exponent + fmt.explicit - 1) {
            fp_shr(mant, 1);
            exponent++;
            if exponent >= (expmax << 1) - 1 { kind = INFINITY; }
        }
        if kind == NORMAL {
            if fmt.explicit == 0 { mant[one_pos] &= ~one_mask; }
            mant[0] |= (exponent as u64) << (31 - fmt.exponent);
        }
    }
    if kind == ZERO {
        for k in FP_LIMBS { mant[k] = 0; }
    } else if kind == INFINITY || kind == QNAN || kind == SNAN {
        for k in FP_LIMBS { mant[k] = 0; }
        mant[0] = (((1 as u64) << fmt.exponent) - 1) << (31 - fmt.exponent);
        if fmt.explicit != 0 { mant[one_pos] |= one_mask; }
        if kind == QNAN { fp_set_bit(mant, fmt.exponent + fmt.explicit + 1); }
        else if kind == SNAN { fp_set_bit(mant, fmt.exponent + fmt.explicit + fmt.mantissa); }
    }
    if minus { mant[0] |= FP_TOP; }
    var i = fmt.bytes - 1;
    while i >= 0 {
        out.push((mant[i / 4] >> ((3 - i % 4) * 8)) as! u8);
        i--;
    }
    return "";
}
