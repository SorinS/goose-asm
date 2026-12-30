// base.s's functions against what they must give: CRC32 against a table,
// the atomic operations against the memory they leave, the exclusives in
// a loop, the structure loads and stores against the arrays, the flags.
// Prints "base: ok" when all agree, else each that does not, and exits 1.

#include <stdint.h>
#include <stdio.h>
#include <string.h>

uint32_t a64_crc32b(uint32_t, uint8_t), a64_crc32h(uint32_t, uint16_t), a64_crc32w(uint32_t, uint32_t), a64_crc32x(uint32_t, uint64_t);
uint32_t a64_crc32cb(uint32_t, uint8_t), a64_crc32ch(uint32_t, uint16_t), a64_crc32cw(uint32_t, uint32_t), a64_crc32cx(uint32_t, uint64_t);
uint64_t a64_ldadd(uint64_t *, uint64_t), a64_ldclr(uint64_t *, uint64_t), a64_ldeor(uint64_t *, uint64_t), a64_ldset(uint64_t *, uint64_t);
uint64_t a64_ldsmax(uint64_t *, uint64_t), a64_ldsmin(uint64_t *, uint64_t), a64_ldumax(uint64_t *, uint64_t), a64_ldumin(uint64_t *, uint64_t);
uint64_t a64_swp(uint64_t *, uint64_t), a64_cas(uint64_t *, uint64_t, uint64_t);
uint32_t a64_ldaddw(uint32_t *, uint32_t), a64_ldaddh(uint16_t *, uint16_t), a64_ldaddb(uint8_t *, uint8_t);
uint32_t a64_swpb(uint8_t *, uint8_t), a64_casb(uint8_t *, uint8_t, uint8_t);
void a64_stadd(uint64_t *, uint64_t), a64_stsmaxh(uint16_t *, uint16_t);
void a64_casp(uint64_t *, const uint64_t *, const uint64_t *, uint64_t *);
uint64_t a64_excl_inc(uint64_t *, uint64_t);
uint32_t a64_excl_incb(uint8_t *);
void a64_excl_swap(uint64_t *);
void a64_stlr(uint64_t *, uint64_t);
uint64_t a64_ldapr(uint64_t *), a64_rcpc2(uint64_t *), a64_ldnp(const uint64_t *), a64_ldtr(uint64_t *);
void a64_stnp(uint64_t *, uint64_t, uint64_t), a64_prfm(const void *);
void a64_ld2(const uint32_t *, uint32_t *, uint32_t *), a64_st3(const uint8_t *, const uint8_t *, const uint8_t *, uint8_t *);
void a64_ld4r(const uint16_t *, uint16_t *), a64_lanes(uint32_t *, const uint32_t *, uint32_t *);
uint64_t a64_pac(uint64_t, uint64_t), a64_xpac(uint64_t, uint64_t), a64_frame(uint64_t);
uint64_t a64_cfinv(void), a64_rmif(uint64_t), a64_setf8(uint32_t), a64_dczid(void);
void a64_dczva(void *);

static int failed;
#define CHECK(c, ...) do { if (!(c)) { printf("  FAIL  "); printf(__VA_ARGS__); printf("\n"); failed = 1; } } while (0)

// The CRC32 (polynomial 0xedb88320) and CRC32C (0x82f63b78) of bytes,
// bit-reflected, one bit at a time.
static uint32_t crc_bytes(uint32_t crc, const uint8_t *p, int n, uint32_t poly) {
    for (int i = 0; i < n; i++) {
        crc ^= p[i];
        for (int k = 0; k < 8; k++) crc = (crc >> 1) ^ (poly & (0u - (crc & 1)));
    }
    return crc;
}

int main(void) {
    // CRC32 and CRC32C of each size, against the bitwise definition (the
    // operand's bytes little-endian)
    uint64_t x = 0x0123456789abcdefull;
    uint8_t b[8];
    memcpy(b, &x, 8);
    for (uint32_t seed = 0; seed < 3; seed++) {
        uint32_t c = seed * 0x9e3779b9u;
        CHECK(a64_crc32b(c, b[0]) == crc_bytes(c, b, 1, 0xedb88320u), "crc32b");
        CHECK(a64_crc32h(c, (uint16_t)x) == crc_bytes(c, b, 2, 0xedb88320u), "crc32h");
        CHECK(a64_crc32w(c, (uint32_t)x) == crc_bytes(c, b, 4, 0xedb88320u), "crc32w");
        CHECK(a64_crc32x(c, x) == crc_bytes(c, b, 8, 0xedb88320u), "crc32x");
        CHECK(a64_crc32cb(c, b[0]) == crc_bytes(c, b, 1, 0x82f63b78u), "crc32cb");
        CHECK(a64_crc32ch(c, (uint16_t)x) == crc_bytes(c, b, 2, 0x82f63b78u), "crc32ch");
        CHECK(a64_crc32cw(c, (uint32_t)x) == crc_bytes(c, b, 4, 0x82f63b78u), "crc32cw");
        CHECK(a64_crc32cx(c, x) == crc_bytes(c, b, 8, 0x82f63b78u), "crc32cx");
    }
    // "123456789" has the check values 0xcbf43926 and 0xe3069283
    uint32_t c1 = 0xffffffffu, c2 = 0xffffffffu;
    for (const char *s = "123456789"; *s; s++) { c1 = a64_crc32b(c1, (uint8_t)*s); c2 = a64_crc32cb(c2, (uint8_t)*s); }
    CHECK(~c1 == 0xcbf43926u && ~c2 == 0xe3069283u, "crc32 check values: %08x %08x", ~c1, ~c2);

    // the atomic operations: the old value back, the new one in memory
    uint64_t m = 40;
    CHECK(a64_ldadd(&m, 2) == 40 && m == 42, "ldaddal");
    CHECK(a64_ldclr(&m, 0x2) == 42 && m == 40, "ldclral");
    CHECK(a64_ldeor(&m, 0xff) == 40 && m == (40 ^ 0xff), "ldeorl");
    CHECK(a64_ldset(&m, 0x100) == (40 ^ 0xff) && m == ((40 ^ 0xff) | 0x100), "ldseta");
    m = (uint64_t)-5;
    CHECK(a64_ldsmax(&m, 3) == (uint64_t)-5 && m == 3, "ldsmax");
    CHECK(a64_ldsmin(&m, (uint64_t)-7) == 3 && m == (uint64_t)-7, "ldsminal");
    CHECK(a64_ldumax(&m, 9) == (uint64_t)-7 && m == (uint64_t)-7, "ldumaxl");
    CHECK(a64_ldumin(&m, 9) == (uint64_t)-7 && m == 9, "ldumina");
    CHECK(a64_swp(&m, 77) == 9 && m == 77, "swpal");
    uint32_t mw = 0xfffffffe;
    CHECK(a64_ldaddw(&mw, 3) == 0xfffffffe && mw == 1, "ldadda (32-bit)");
    uint16_t mh = 0xffff;
    CHECK(a64_ldaddh(&mh, 2) == 0xffff && mh == 1, "ldaddlh");
    uint8_t mb = 250;
    CHECK(a64_ldaddb(&mb, 10) == 250 && mb == 4, "ldaddb");
    CHECK(a64_swpb(&mb, 0x80) == 4 && mb == 0x80, "swpb");
    a64_stadd(&m, 3);
    CHECK(m == 80, "staddl");
    mh = 5;
    a64_stsmaxh(&mh, 0xfff0);
    CHECK(mh == 5, "stsmaxh (a negative halfword is less)");
    a64_stsmaxh(&mh, 9);
    CHECK(mh == 9, "stsmaxh");
    CHECK(a64_cas(&m, 80, 81) == 80 && m == 81, "casal (equal)");
    CHECK(a64_cas(&m, 80, 99) == 81 && m == 81, "casal (not equal)");
    CHECK(a64_casb(&mb, 0x80, 7) == 0x80 && mb == 7, "casab");
    uint64_t pr[2] = { 1, 2 }, want[2] = { 1, 2 }, nv[2] = { 3, 4 }, old[2] = { 0, 0 };
    a64_casp(pr, want, nv, old);
    CHECK(pr[0] == 3 && pr[1] == 4 && old[0] == 1 && old[1] == 2, "caspal (equal)");
    a64_casp(pr, want, nv, old);
    CHECK(pr[0] == 3 && pr[1] == 4 && old[0] == 3 && old[1] == 4, "caspal (not equal)");

    // the exclusives, the acquire and release forms
    uint64_t e = 100;
    CHECK(a64_excl_inc(&e, 1000) == 1100 && e == 1100, "ldaxr/stlxr");
    uint8_t eb = 255;
    CHECK(a64_excl_incb(&eb) == 0 && eb == 0, "ldxrb/stxrb");
    uint64_t pair[2] = { 7, 9 };
    a64_excl_swap(pair);
    CHECK(pair[0] == 9 && pair[1] == 7, "ldaxp/stlxp");
    uint64_t r[4] = { 0, 0, 0, 0 };
    a64_stlr(r, 0x1122334455667788ull);
    CHECK(r[0] == 0x1122334455667788ull && r[1] == 0x7788, "stlr, stlurh");
    CHECK(a64_ldapr(r) == 0x1122334455667788ull, "ldapr");
    uint64_t q[4] = { 0, 5, 0, 0xfffffffffffffffeull };
    CHECK(a64_rcpc2(q) == 3 && q[2] == 5, "ldapur, stlur, ldapursw");
    uint64_t n[4] = { 10, 20, 0, 0 };
    CHECK(a64_ldnp(n) == 30, "ldnp");
    a64_stnp(n, 30, 40);
    CHECK(n[2] == 30 && n[3] == 40, "stnp");
    uint64_t t[3] = { 0, 0x123456789ull, 0 };
    CHECK(a64_ldtr(t) == 0x123456789ull && t[2] == 0x123456789ull, "ldtr, sttr");
    a64_prfm(t);

    // the structure loads and stores
    uint32_t src[8] = { 0, 1, 2, 3, 4, 5, 6, 7 }, ev[4], od[4];
    a64_ld2(src, ev, od);
    CHECK(ev[0] == 0 && ev[1] == 2 && ev[2] == 4 && ev[3] == 6 && od[0] == 1 && od[3] == 7, "ld2");
    uint8_t s0[16], s1[16], s2[16], s3[48];
    for (int i = 0; i < 16; i++) { s0[i] = (uint8_t)i; s1[i] = (uint8_t)(100 + i); s2[i] = (uint8_t)(200 + i); }
    a64_st3(s0, s1, s2, s3);
    int ok3 = 1;
    for (int i = 0; i < 16; i++) ok3 &= s3[3 * i] == i && s3[3 * i + 1] == 100 + i && s3[3 * i + 2] == 200 + i;
    CHECK(ok3, "st3");
    uint16_t rs[4] = { 11, 22, 33, 44 }, ro[32];
    a64_ld4r(rs, ro);
    int ok4 = 1;
    for (int i = 0; i < 32; i++) ok4 &= ro[i] == rs[i / 8];
    CHECK(ok4, "ld4r");
    uint32_t v[4] = { 1, 2, 3, 4 }, in = 99, out = 0;
    a64_lanes(v, &in, &out);
    CHECK(out == 2 && v[0] == 1 && v[1] == 2 && v[2] == 99 && v[3] == 4, "ld1 and st1 of a lane");

    // pointer authentication: what is signed authenticates; xpaci strips
    uint64_t ptr = (uint64_t)&m;
    CHECK(a64_pac(ptr, 0x1234) == ptr, "pacia/autia, pacdzb/autdzb");
    CHECK(a64_xpac(ptr, 0x5678) == ptr, "pacib/xpaci");
    CHECK(a64_frame(41) == 42, "bti c, paciasp, autiasp");

    // the flags
    CHECK(a64_cfinv() == 0x40000000ull, "cfinv: %llx", (unsigned long long)a64_cfinv());
    CHECK(a64_rmif(0xa) == 0xa0000000ull && a64_rmif(0x5) == 0x50000000ull, "rmif");
    CHECK(a64_setf8(0x80) == 0x90000000ull && a64_setf8(0x100) == 0x50000000ull && a64_setf8(0x1) == 0, "setf8: %llx %llx %llx",
          (unsigned long long)a64_setf8(0x80), (unsigned long long)a64_setf8(0x100), (unsigned long long)a64_setf8(0x1));

    // dc zva zeroes a block of the size dczid_el0 gives
    uint64_t dz = a64_dczid();
    if ((dz & 16) == 0) {
        int bs = 4 << (dz & 15);
        static uint8_t buf[512] __attribute__((aligned(256)));
        memset(buf, 0xff, sizeof buf);
        a64_dczva(buf + 256);
        int zero = 1, rest = 1;
        for (int i = 0; i < 512; i++) {
            if (i >= 256 && i < 256 + bs) zero &= buf[i] == 0; else rest &= buf[i] == 0xff;
        }
        CHECK(zero && rest, "dc zva of %d bytes", bs);
    }
    if (failed) return 1;
    printf("base: ok\n");
    return 0;
}
