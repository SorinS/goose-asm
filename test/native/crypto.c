// crypto.s's functions against known answers: AES-128 of FIPS-197's
// example (C.1), encrypted and decrypted; the SHA-1 and SHA-256 digests of
// "abc" (FIPS 180's examples); SHA-512's and SHA-3's instructions against
// their definitions in the Arm architecture's pseudocode, on random
// operands; pmull against a carry-less multiply. Prints "crypto: ok",
// else each failure, and exits 1.

#include <stdint.h>
#include <stdio.h>
#include <string.h>

void a64_aes128_enc(const uint8_t *, const uint8_t *, uint8_t *), a64_aes128_dec(const uint8_t *, const uint8_t *, uint8_t *);
void a64_sha256_block(uint32_t *, const uint8_t *, const uint32_t *), a64_sha1_block(uint32_t *, const uint8_t *);
#define C1(n) void a64c_##n(const uint64_t *, const uint64_t *, uint64_t *);
C1(sha512h) C1(sha512h2) C1(sha512su0) C1(sha512su1) C1(rax1) C1(xar) C1(eor3) C1(bcax) C1(pmull) C1(pmull2)

static int failed;
#define CHECK(c, ...) do { if (!(c)) { printf("  FAIL  "); printf(__VA_ARGS__); printf("\n"); failed = 1; } } while (0)

static const uint8_t sbox[256] = {
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
};

// FIPS-197's key expansion for AES-128: 11 round keys of 16 bytes.
static void aes128_keys(const uint8_t key[16], uint8_t rk[176]) {
    memcpy(rk, key, 16);
    uint8_t rcon = 1;
    for (int i = 16; i < 176; i += 4) {
        uint8_t t[4] = { rk[i - 4], rk[i - 3], rk[i - 2], rk[i - 1] };
        if (i % 16 == 0) {
            uint8_t u = t[0];
            t[0] = sbox[t[1]] ^ rcon; t[1] = sbox[t[2]]; t[2] = sbox[t[3]]; t[3] = sbox[u];
            rcon = (uint8_t)((rcon << 1) ^ ((rcon & 0x80) ? 0x1b : 0));
        }
        for (int k = 0; k < 4; k++) rk[i + k] = rk[i - 16 + k] ^ t[k];
    }
}

static const uint32_t K256[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,
    0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,
    0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,
    0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2,
};

static uint64_t ror(uint64_t x, int n) { return (x >> n) | (x << (64 - n)); }
static uint64_t sig0(uint64_t x) { return ror(x, 1) ^ ror(x, 8) ^ (x >> 7); }
static uint64_t sig1(uint64_t x) { return ror(x, 19) ^ ror(x, 61) ^ (x >> 6); }
static uint64_t rng = 0x243f6a8885a308d3ull;
static uint64_t next(void) { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; return rng; }

// a carry-less multiply of two doublewords: lo, hi
static void clmul(uint64_t a, uint64_t b, uint64_t *lo, uint64_t *hi) {
    uint64_t l = 0, h = 0;
    for (int i = 0; i < 64; i++) if (b & (1ull << i)) { l ^= a << i; if (i) h ^= a >> (64 - i); }
    *lo = l; *hi = h;
}

int main(void) {
    // AES-128, FIPS-197 C.1
    const uint8_t key[16] = { 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15 };
    const uint8_t pt[16] = { 0x00,0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff };
    const uint8_t ct[16] = { 0x69,0xc4,0xe0,0xd8,0x6a,0x7b,0x04,0x30,0xd8,0xcd,0xb7,0x80,0x70,0xb4,0xc5,0x5a };
    uint8_t rk[176], out[16], back[16];
    aes128_keys(key, rk);
    a64_aes128_enc(rk, pt, out);
    CHECK(memcmp(out, ct, 16) == 0, "aese, aesmc: AES-128 of FIPS-197 C.1");
    a64_aes128_dec(rk, ct, back);
    CHECK(memcmp(back, pt, 16) == 0, "aesd, aesimc: AES-128 decryption of FIPS-197 C.1");

    // SHA-256 and SHA-1 of "abc", one padded block
    uint8_t blk[64] = { 'a', 'b', 'c', 0x80 };
    blk[63] = 24;
    uint32_t h256[8] = { 0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19 };
    a64_sha256_block(h256, blk, K256);
    const uint32_t d256[8] = { 0xba7816bf,0x8f01cfea,0x414140de,0x5dae2223,0xb00361a3,0x96177a9c,0xb410ff61,0xf20015ad };
    CHECK(memcmp(h256, d256, 32) == 0, "sha256h, sha256h2, sha256su0, sha256su1: SHA-256(\"abc\")");
    uint32_t h1[5] = { 0x67452301,0xefcdab89,0x98badcfe,0x10325476,0xc3d2e1f0 };
    a64_sha1_block(h1, blk);
    const uint32_t d1[5] = { 0xa9993e36,0x4706816a,0xba3e2571,0x7850c26c,0x9cd0d89d };
    CHECK(memcmp(h1, d1, 20) == 0, "sha1c, sha1p, sha1m, sha1h, sha1su0, sha1su1: SHA-1(\"abc\")");

    // SHA-512's and SHA-3's instructions, and pmull, on random operands:
    // a in Vn, b in Vm, d in Vd (and Va for eor3 and bcax)
    for (int k = 0; k < 1000; k++) {
        uint64_t a[2] = { next(), next() }, b[2] = { next(), next() }, d0[2] = { next(), next() }, d[2], w[2];
#define RUN(n) do { memcpy(d, d0, 16); a64c_##n(a, b, d); } while (0)
        RUN(sha512h);
        {
            uint64_t s1 = ror(b[1], 14) ^ ror(b[1], 18) ^ ror(b[1], 41);
            uint64_t hi = ((b[1] & a[0]) ^ (~b[1] & a[1])) + s1 + d0[1];
            uint64_t t = hi + b[0];
            uint64_t s2 = ror(t, 14) ^ ror(t, 18) ^ ror(t, 41);
            w[1] = hi;
            w[0] = ((t & b[1]) ^ (~t & a[0])) + s2 + d0[0];
        }
        CHECK(memcmp(d, w, 16) == 0, "sha512h");
        RUN(sha512h2);
        {
            uint64_t n0 = ror(b[0], 28) ^ ror(b[0], 34) ^ ror(b[0], 39);
            uint64_t hi = ((a[0] & b[1]) ^ (a[0] & b[0]) ^ (b[1] & b[0])) + n0 + d0[1];
            uint64_t n1 = ror(hi, 28) ^ ror(hi, 34) ^ ror(hi, 39);
            w[1] = hi;
            w[0] = ((hi & b[0]) ^ (hi & b[1]) ^ (b[1] & b[0])) + n1 + d0[0];
        }
        CHECK(memcmp(d, w, 16) == 0, "sha512h2");
        RUN(sha512su0); w[0] = d0[0] + sig0(d0[1]); w[1] = d0[1] + sig0(a[0]); CHECK(memcmp(d, w, 16) == 0, "sha512su0");
        RUN(sha512su1); w[0] = d0[0] + sig1(a[0]) + b[0]; w[1] = d0[1] + sig1(a[1]) + b[1]; CHECK(memcmp(d, w, 16) == 0, "sha512su1");
        RUN(rax1); for (int i = 0; i < 2; i++) w[i] = a[i] ^ ror(b[i], 63); CHECK(memcmp(d, w, 16) == 0, "rax1");
        RUN(xar); for (int i = 0; i < 2; i++) w[i] = ror(a[i] ^ b[i], 17); CHECK(memcmp(d, w, 16) == 0, "xar #17");
        RUN(eor3); for (int i = 0; i < 2; i++) w[i] = a[i] ^ b[i] ^ d0[i]; CHECK(memcmp(d, w, 16) == 0, "eor3");
        RUN(bcax); for (int i = 0; i < 2; i++) w[i] = a[i] ^ (b[i] & ~d0[i]); CHECK(memcmp(d, w, 16) == 0, "bcax");
        RUN(pmull); clmul(a[0], b[0], &w[0], &w[1]); CHECK(memcmp(d, w, 16) == 0, "pmull .1q");
        RUN(pmull2); clmul(a[1], b[1], &w[0], &w[1]); CHECK(memcmp(d, w, 16) == 0, "pmull2 .1q");
        if (failed) break;
    }
    if (failed) return 1;
    printf("crypto: ok\n");
    return 0;
}
