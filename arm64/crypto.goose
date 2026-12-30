// arm64.crypto: the cryptographic instructions (AES, SHA-1, SHA-256,
// SHA-512, SHA-3, SM3, SM4), and their decoding. Each has one form of
// operands, so the table gives each a base word and its operands as
// tokens, each a kind and a field, which the encoder fills and the decoder
// reads back; the bits no operand takes are the instruction's own:
//
//     16b@d  a vector .16b in Rd (d bits 4-0, n 9-5, m 20-16, a 14-10)
//     4s@n   a vector .4s, 2d@m one .2d
//     q@d    a Q register, s@n an S register
//     s[]@m  an element vN.s[i]: N in Rm, i in bits 13-12
//     #6@10  an immediate of 6 bits at bit 10 (xar's rotation)

namespace arm64;

import std;

struct Crypto {
    name: u8[..10] = "",
    base: u32      = 0,
    ops:  u8[..32] = "",
}

let CRYPTO: const Crypto[31] = [
    Crypto { name: "aese", base: 0x4E284800, ops: "16b@d 16b@n" },
    Crypto { name: "aesd", base: 0x4E285800, ops: "16b@d 16b@n" },
    Crypto { name: "aesmc", base: 0x4E286800, ops: "16b@d 16b@n" },
    Crypto { name: "aesimc", base: 0x4E287800, ops: "16b@d 16b@n" },
    Crypto { name: "sha1c", base: 0x5E000000, ops: "q@d s@n 4s@m" },
    Crypto { name: "sha1p", base: 0x5E001000, ops: "q@d s@n 4s@m" },
    Crypto { name: "sha1m", base: 0x5E002000, ops: "q@d s@n 4s@m" },
    Crypto { name: "sha1su0", base: 0x5E003000, ops: "4s@d 4s@n 4s@m" },
    Crypto { name: "sha256h", base: 0x5E004000, ops: "q@d q@n 4s@m" },
    Crypto { name: "sha256h2", base: 0x5E005000, ops: "q@d q@n 4s@m" },
    Crypto { name: "sha256su1", base: 0x5E006000, ops: "4s@d 4s@n 4s@m" },
    Crypto { name: "sha1h", base: 0x5E280800, ops: "s@d s@n" },
    Crypto { name: "sha1su1", base: 0x5E281800, ops: "4s@d 4s@n" },
    Crypto { name: "sha256su0", base: 0x5E282800, ops: "4s@d 4s@n" },
    Crypto { name: "sha512h", base: 0xCE608000, ops: "q@d q@n 2d@m" },
    Crypto { name: "sha512h2", base: 0xCE608400, ops: "q@d q@n 2d@m" },
    Crypto { name: "sha512su1", base: 0xCE608800, ops: "2d@d 2d@n 2d@m" },
    Crypto { name: "rax1", base: 0xCE608C00, ops: "2d@d 2d@n 2d@m" },
    Crypto { name: "sm3partw1", base: 0xCE60C000, ops: "4s@d 4s@n 4s@m" },
    Crypto { name: "sm3partw2", base: 0xCE60C400, ops: "4s@d 4s@n 4s@m" },
    Crypto { name: "sm4ekey", base: 0xCE60C800, ops: "4s@d 4s@n 4s@m" },
    Crypto { name: "sha512su0", base: 0xCEC08000, ops: "2d@d 2d@n" },
    Crypto { name: "sm4e", base: 0xCEC08400, ops: "4s@d 4s@n" },
    Crypto { name: "eor3", base: 0xCE000000, ops: "16b@d 16b@n 16b@m 16b@a" },
    Crypto { name: "bcax", base: 0xCE200000, ops: "16b@d 16b@n 16b@m 16b@a" },
    Crypto { name: "sm3ss1", base: 0xCE400000, ops: "4s@d 4s@n 4s@m 4s@a" },
    Crypto { name: "sm3tt1a", base: 0xCE408000, ops: "4s@d 4s@n s[]@m" },
    Crypto { name: "sm3tt1b", base: 0xCE408400, ops: "4s@d 4s@n s[]@m" },
    Crypto { name: "sm3tt2a", base: 0xCE408800, ops: "4s@d 4s@n s[]@m" },
    Crypto { name: "sm3tt2b", base: 0xCE408C00, ops: "4s@d 4s@n s[]@m" },
    Crypto { name: "xar", base: 0xCE800000, ops: "2d@d 2d@n 2d@m #6@10" },
];

fn find_crypto(m: const u8[:]) -> i64 {
    for e, i in CRYPTO {
        if e.name == m { return i; }
    }
    return -1;
}

// tok_field is a token's register field's place: d 0, n 5, m 16, a 10.
fn tok_field(c: u8) -> u32 { if c == 'd' { 0 } else if c == 'n' { 5 } else if c == 'm' { 16 } else { 10 } }

// tok_mask is the bits a token takes.
fn tok_mask(tok: const u8[:]) -> u32 {
    if tok[0] == '#' { return 0x3F << 10; }
    let f = tok_field(tok[tok.len - 1]);
    var m: u32 = 0x1F << f;
    if tok[0] == 's' && tok.len > 1 && tok[1] == '[' { m |= 3 << 12; }
    return m;
}

// tok_arr is a vector token's arrangement: Q 1 and the size (16b 0, 4s 2, 2d
// 3).
fn tok_size(tok: const u8[:]) -> u32 { if tok[0] == '1' { 0 } else if tok[0] == '4' { 2 } else { 3 } }

fn encode_crypto(m: const u8[:], ops: const u8[:][:]) -> u32, u8[>..], bool {
    let k = find_crypto(m);
    if k < 0 { return 0, err_text(""), false; }
    let e = CRYPTO[k];
    let toks = split(e.ops[..], ' ');
    if ops.len != toks.len { return 0, str(m, " expects ", toks.len, " operands: ", e.ops), true; }
    var w = e.base;
    for tok, i in toks {
        let op = ops[i];
        if tok[0] == '#' {
            let v, ok = parse_imm(op);
            if !ok || v < 0 || v > 63 { return 0, err_text("the rotation must be 0..63"), true; }
            w |= (v as u32) << 10;
            continue;
        }
        let f = tok_field(tok[tok.len - 1]);
        if tok[0] == 'q' || (tok[0] == 's' && tok[1] == '@') {
            let r, ok = parse_fp_reg(op);
            if !ok || r.bits != (if tok[0] == 'q' { 128 } else { 32 }) { return 0, str("operands: ", e.ops), true; }
            w |= r.num << f;
            continue;
        }
        if tok[0] == 's' {
            let el, ok = parse_vec_elem(op);
            if !ok || el.sz_log != 2 { return 0, str("operands: ", e.ops), true; }
            w |= el.num << 16 | el.index << 12;
            continue;
        }
        let v, ok = parse_vec_reg(op);
        if !ok || v.q != 1 || v.size != tok_size(tok) { return 0, str("operands: ", e.ops), true; }
        w |= v.num << f;
    }
    return w, err_text(""), true;
}

// dis_crypto decodes a cryptographic instruction, or says it is none.
fn dis_crypto(out: u8[>..]&, w: u32) -> u8[>..] {
    for e in CRYPTO {
        let toks = split(e.ops[..], ' ');
        var mask: u32 = 0xFFFFFFFF;
        for tok in toks { mask = mask & ~tok_mask(tok); }
        if (w & mask) != e.base { continue; }
        format(out, e.name, " ");
        for tok, i in toks {
            if i > 0 { out.append(", "); }
            if tok[0] == '#' {
                format(out, "#", bits(w, 10, 6));
                continue;
            }
            let n = bits(w, tok_field(tok[tok.len - 1]) as i64, 5);
            if tok[0] == 'q' { format(out, "q", n); }
            else if tok[0] == 's' && tok[1] == '@' { format(out, "s", n); }
            else if tok[0] == 's' { format(out, "v", n, ".s[", bits(w, 12, 2), "]"); }
            else { put_vec(out, n, 1, tok_size(tok)); }
        }
        return ok();
    }
    return unknown_word(w);
}
