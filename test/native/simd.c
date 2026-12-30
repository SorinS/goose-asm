// simd.s's functions against C: each instruction's result computed lane
// by lane in C, over random inputs (and edge values for the saturating
// ones) or chosen floating-point values. Prints "simd: ok", else each
// difference, and exits 1.

#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef union { uint8_t u8[32]; int8_t i8[32]; uint16_t u16[16]; int16_t i16[16]; uint32_t u32[8]; int32_t i32[8];
                uint64_t u64[4]; int64_t i64[4]; float f32[8]; double f64[4]; _Float16 f16[16]; } V;

static int failed;
static uint64_t rng = 0x9e3779b97f4a7c15ull;
static uint64_t next(void) { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; return rng; }

#define F3(n) void a64v_##n(const V *, const V *, V *);
#define FS(n) uint64_t a64s_##n(const V *, const V *, const V *);
#define FI(n) void a64i_##n(V *);
F3(sqadd_16b) F3(uqsub_8h) F3(shadd_4s) F3(urhadd_16b) F3(sabd_8h) F3(uaba_16b) F3(mla_4s) F3(mls_8h) F3(pmul_16b) F3(sqdmulh_8h)
F3(sqrdmulh_4s) F3(sqrdmlah_8h) F3(sshl_4s) F3(urshl_16b) F3(sqshl_2d) F3(cmhi_16b) F3(cmtst_8h) F3(bsl_16b) F3(bif_16b) F3(smaxp_4s)
F3(addp_2d) F3(smull_8h) F3(umlal2_4s) F3(saddw_2d) F3(addhn_8b) F3(sqdmull_4s) F3(pmull_8h) F3(uabdl2_8h) F3(sdot_4s) F3(udot_elem)
F3(mul_elem_8h) F3(smlal_elem) F3(fmla_4s) F3(fmulx_elem) F3(fabd_4s) F3(facgt_2d) F3(fadd_8h) F3(fmlal_4s) F3(fcmla_4s) F3(fcadd_4s)
F3(tbl2_16b) F3(tbx1_16b) F3(zip2_8h)
F3(rev64_16b) F3(rev32_8h) F3(cls_4s) F3(clz_8h) F3(rbit_16b) F3(saddlp_8h) F3(uadalp_4s) F3(sqabs_16b) F3(sqneg_8h) F3(cmlt0_4s)
F3(xtn2_16b) F3(sqxtun_8b) F3(uqxtn2_8h) F3(shll2_4s) F3(fcvtn_4h) F3(fcvtl2_2d) F3(frintn_4s) F3(frinta_2d) F3(fcvtzs_4s) F3(fcvtau_2d)
F3(scvtf_4s) F3(fsqrt_2d) F3(fneg_8h) F3(fcmge0_4s) F3(sshr_8h) F3(ursra_4s) F3(shl_2d) F3(sli_16b) F3(sri_8h) F3(sqshlu_4s)
F3(rshrn_8b) F3(sqrshrn2_8h) F3(ushll2_2d) F3(scvtf_fixed_4s) F3(fcvtzu_fixed_2d)
FS(addv_16b) FS(saddlv_8h) FS(umaxv_4s) FS(fmaxnmv_4s) FS(addp_d) FS(faddp_d) FS(sqadd_b) FS(sqrdmulh_s) FS(sqdmlal_s) FS(ushl_d)
FS(abs_d) FS(sqxtn_h) FS(fcvtzs_d) FS(frecpe_d) FS(sshr_d) FS(uqshrn_b) FS(dup_s) FS(fmul_elem_s)
FI(movi_msl) FI(mvni_lsl) FI(movi_2d) FI(fmov_4s) FI(fmov_8h) FI(orr_4s) FI(bic_8h)

static int64_t sat(int64_t v, int bits) {
    int64_t hi = (bits == 64) ? INT64_MAX : (((int64_t)1 << (bits - 1)) - 1), lo = -hi - 1;
    return v > hi ? hi : v < lo ? lo : v;
}
static uint64_t usat(int64_t v, int bits) {
    uint64_t hi = (bits == 64) ? UINT64_MAX : (((uint64_t)1 << bits) - 1);
    return v < 0 ? 0 : (uint64_t)v > hi ? hi : (uint64_t)v;
}
static uint16_t pmul8(uint8_t a, uint8_t b) {
    uint16_t r = 0;
    for (int i = 0; i < 8; i++) if (b & (1 << i)) r ^= (uint16_t)(a << i);
    return r;
}
// a signed shift by a register's low byte, as sshl/ushl/srshl/urshl take it
static uint64_t vshl(uint64_t x, int8_t sh, int bits, int sgn, int rnd) {
    uint64_t mask = bits == 64 ? UINT64_MAX : (((uint64_t)1 << bits) - 1);
    __int128 v = sgn ? (__int128)(((int64_t)(x << (64 - bits))) >> (64 - bits)) : (__int128)(x & mask);
    if (sh >= 0) return sh >= bits ? 0 : (uint64_t)((unsigned __int128)v << sh) & mask;
    // a right shift past the element: the sign (0 with rounding)
    int n = -sh > 100 ? 100 : -sh;
    if (rnd) v += (__int128)1 << (n - 1);
    return (uint64_t)(v >> n) & mask;
}

#define EQ(r, w, ...) do { if (memcmp(&(r), &(w), 16) != 0) { printf("  FAIL  "); printf(__VA_ARGS__); printf("\n"); failed = 1; } } while (0)

static void ints(V *a, V *b, V *c, int k) {
    for (int i = 0; i < 4; i++) { a->u64[i] = next(); b->u64[i] = next(); c->u64[i] = next(); }
    if (k % 4 == 1) { for (int i = 0; i < 16; i++) { a->i8[i] = (int8_t)(i & 1 ? 127 : -128); b->i8[i] = (int8_t)(i & 2 ? 127 : -128); } }
    if (k % 4 == 2) { for (int i = 0; i < 8; i++) { a->i16[i] = (int16_t)(i & 1 ? 32767 : -32768); b->i16[i] = (int16_t)(i & 2 ? -32768 : 32767); } }
    if (k % 4 == 3) { for (int i = 0; i < 4; i++) { a->i32[i] = i & 1 ? INT32_MIN : INT32_MAX; b->i32[i] = i & 2 ? INT32_MIN : -1; } }
}

int main(void) {
    for (int k = 0; k < 200; k++) {
        V a, b, c, r, w;
        ints(&a, &b, &c, k);
#define RUN(n) do { r = c; a64v_##n(&a, &b, &r); w = c; } while (0)
        RUN(sqadd_16b); for (int i = 0; i < 16; i++) w.i8[i] = (int8_t)sat(a.i8[i] + b.i8[i], 8); EQ(r, w, "sqadd .16b");
        RUN(uqsub_8h); for (int i = 0; i < 8; i++) w.u16[i] = (uint16_t)usat((int)a.u16[i] - b.u16[i], 16); EQ(r, w, "uqsub .8h");
        RUN(shadd_4s); for (int i = 0; i < 4; i++) w.i32[i] = (int32_t)(((int64_t)a.i32[i] + b.i32[i]) >> 1); EQ(r, w, "shadd .4s");
        RUN(urhadd_16b); for (int i = 0; i < 16; i++) w.u8[i] = (uint8_t)((a.u8[i] + b.u8[i] + 1) >> 1); EQ(r, w, "urhadd .16b");
        RUN(sabd_8h); for (int i = 0; i < 8; i++) w.u16[i] = (uint16_t)abs(a.i16[i] - b.i16[i]); EQ(r, w, "sabd .8h");
        RUN(uaba_16b); for (int i = 0; i < 16; i++) w.u8[i] = (uint8_t)(c.u8[i] + abs(a.u8[i] - b.u8[i])); EQ(r, w, "uaba .16b");
        RUN(mla_4s); for (int i = 0; i < 4; i++) w.u32[i] = c.u32[i] + a.u32[i] * b.u32[i]; EQ(r, w, "mla .4s");
        RUN(mls_8h); for (int i = 0; i < 8; i++) w.u16[i] = (uint16_t)(c.u16[i] - (uint32_t)a.u16[i] * b.u16[i]); EQ(r, w, "mls .8h");
        RUN(pmul_16b); for (int i = 0; i < 16; i++) w.u8[i] = (uint8_t)pmul8(a.u8[i], b.u8[i]); EQ(r, w, "pmul .16b");
        RUN(sqdmulh_8h); for (int i = 0; i < 8; i++) w.i16[i] = (int16_t)sat((2 * (int64_t)a.i16[i] * b.i16[i]) >> 16, 16); EQ(r, w, "sqdmulh .8h");
        RUN(sqrdmulh_4s); for (int i = 0; i < 4; i++) w.i32[i] = (int32_t)sat((2 * (__int128)a.i32[i] * b.i32[i] + ((int64_t)1 << 31)) >> 32, 32); EQ(r, w, "sqrdmulh .4s");
        RUN(sqrdmlah_8h); for (int i = 0; i < 8; i++) w.i16[i] = (int16_t)sat(((int64_t)c.i16[i] * 65536 + 2 * (int64_t)a.i16[i] * b.i16[i] + (1 << 15)) >> 16, 16); EQ(r, w, "sqrdmlah .8h");
        RUN(sshl_4s); for (int i = 0; i < 4; i++) w.u32[i] = (uint32_t)vshl(a.u32[i], (int8_t)b.u8[4 * i], 32, 1, 0); EQ(r, w, "sshl .4s");
        RUN(urshl_16b); for (int i = 0; i < 16; i++) w.u8[i] = (uint8_t)vshl(a.u8[i], b.i8[i], 8, 0, 1); EQ(r, w, "urshl .16b");
        b.u64[0] = (b.u64[0] & ~0xffull) | (uint8_t)(int8_t)((int)(next() % 140) - 70); b.u64[1] = (b.u64[1] & ~0xffull) | (uint8_t)(next() % 64);
        RUN(sqshl_2d);
        for (int i = 0; i < 2; i++) {
            int8_t sh = (int8_t)b.u8[8 * i]; int64_t x = a.i64[i];
            if (sh >= 0) { __int128 v = (__int128)x * ((__int128)1 << (sh > 63 ? 63 : sh)); if (sh > 63) v = v * 2;
                           w.i64[i] = (x == 0) ? 0 : (int64_t)(v > INT64_MAX ? INT64_MAX : v < INT64_MIN ? INT64_MIN : v); }
            else w.i64[i] = -sh >= 64 ? (x < 0 ? -1 : 0) : x >> -sh;
        }
        EQ(r, w, "sqshl .2d");
        RUN(cmhi_16b); for (int i = 0; i < 16; i++) w.u8[i] = a.u8[i] > b.u8[i] ? 0xff : 0; EQ(r, w, "cmhi .16b");
        RUN(cmtst_8h); for (int i = 0; i < 8; i++) w.u16[i] = (a.u16[i] & b.u16[i]) ? 0xffff : 0; EQ(r, w, "cmtst .8h");
        RUN(bsl_16b); for (int i = 0; i < 2; i++) w.u64[i] = (c.u64[i] & a.u64[i]) | (~c.u64[i] & b.u64[i]); EQ(r, w, "bsl");
        RUN(bif_16b); for (int i = 0; i < 2; i++) w.u64[i] = (c.u64[i] & b.u64[i]) | (a.u64[i] & ~b.u64[i]); EQ(r, w, "bif");
        RUN(smaxp_4s);
        w.i32[0] = a.i32[0] > a.i32[1] ? a.i32[0] : a.i32[1]; w.i32[1] = a.i32[2] > a.i32[3] ? a.i32[2] : a.i32[3];
        w.i32[2] = b.i32[0] > b.i32[1] ? b.i32[0] : b.i32[1]; w.i32[3] = b.i32[2] > b.i32[3] ? b.i32[2] : b.i32[3];
        EQ(r, w, "smaxp .4s");
        RUN(addp_2d); w.u64[0] = a.u64[0] + a.u64[1]; w.u64[1] = b.u64[0] + b.u64[1]; EQ(r, w, "addp .2d");
        RUN(smull_8h); for (int i = 0; i < 8; i++) w.i16[i] = (int16_t)(a.i8[i] * b.i8[i]); EQ(r, w, "smull .8h");
        RUN(umlal2_4s); for (int i = 0; i < 4; i++) w.u32[i] = c.u32[i] + (uint32_t)a.u16[4 + i] * b.u16[4 + i]; EQ(r, w, "umlal2 .4s");
        RUN(saddw_2d); for (int i = 0; i < 2; i++) w.i64[i] = a.i64[i] + b.i32[i]; EQ(r, w, "saddw .2d");
        RUN(addhn_8b); for (int i = 0; i < 8; i++) w.u8[i] = (uint8_t)((a.u16[i] + b.u16[i]) >> 8); w.u64[1] = 0; EQ(r, w, "addhn .8b");
        RUN(sqdmull_4s); for (int i = 0; i < 4; i++) w.i32[i] = (int32_t)sat(2 * (int64_t)a.i16[i] * b.i16[i], 32); EQ(r, w, "sqdmull .4s");
        RUN(pmull_8h); for (int i = 0; i < 8; i++) w.u16[i] = pmul8(a.u8[i], b.u8[i]); EQ(r, w, "pmull .8h");
        RUN(uabdl2_8h); for (int i = 0; i < 8; i++) w.u16[i] = (uint16_t)abs(a.u8[8 + i] - b.u8[8 + i]); EQ(r, w, "uabdl2 .8h");
        RUN(sdot_4s); for (int i = 0; i < 4; i++) { int32_t s = 0; for (int j = 0; j < 4; j++) s += a.i8[4 * i + j] * b.i8[4 * i + j]; w.u32[i] = c.u32[i] + (uint32_t)s; } EQ(r, w, "sdot .4s");
        RUN(udot_elem); for (int i = 0; i < 4; i++) { uint32_t s = 0; for (int j = 0; j < 4; j++) s += (uint32_t)a.u8[4 * i + j] * b.u8[8 + j]; w.u32[i] = c.u32[i] + s; } EQ(r, w, "udot .4b[2]");
        RUN(mul_elem_8h); for (int i = 0; i < 8; i++) w.u16[i] = (uint16_t)((uint32_t)a.u16[i] * b.u16[5]); EQ(r, w, "mul .h[5]");
        RUN(smlal_elem); for (int i = 0; i < 4; i++) w.u32[i] = c.u32[i] + (uint32_t)(a.i16[i] * b.i16[3]); EQ(r, w, "smlal .h[3]");
        RUN(tbl2_16b); for (int i = 0; i < 16; i++) w.u8[i] = b.u8[i] < 32 ? a.u8[b.u8[i]] : 0; EQ(r, w, "tbl of 2");
        for (int i = 0; i < 16; i++) if (i & 1) b.u8[i] &= 15;
        RUN(tbl2_16b); for (int i = 0; i < 16; i++) w.u8[i] = b.u8[i] < 32 ? a.u8[b.u8[i]] : 0; EQ(r, w, "tbl of 2 (in range)");
        RUN(tbx1_16b); for (int i = 0; i < 16; i++) w.u8[i] = b.u8[i] < 16 ? a.u8[b.u8[i]] : c.u8[i]; EQ(r, w, "tbx of 1");
        RUN(zip2_8h); for (int i = 0; i < 4; i++) { w.u16[2 * i] = a.u16[4 + i]; w.u16[2 * i + 1] = b.u16[4 + i]; } EQ(r, w, "zip2 .8h");
        RUN(rev64_16b); for (int i = 0; i < 16; i++) w.u8[i] = a.u8[(i & 8) | (7 - (i & 7))]; EQ(r, w, "rev64 .16b");
        RUN(rev32_8h); for (int i = 0; i < 8; i++) w.u16[i] = a.u16[i ^ 1]; EQ(r, w, "rev32 .8h");
        RUN(cls_4s); for (int i = 0; i < 4; i++) { int32_t x = a.i32[i]; uint32_t y = (uint32_t)(x ^ (x >> 31)); w.u32[i] = y == 0 ? 31 : (uint32_t)__builtin_clz(y) - 1; } EQ(r, w, "cls .4s");
        RUN(clz_8h); for (int i = 0; i < 8; i++) w.u16[i] = a.u16[i] == 0 ? 16 : (uint16_t)(__builtin_clz(a.u16[i]) - 16); EQ(r, w, "clz .8h");
        RUN(rbit_16b); for (int i = 0; i < 16; i++) { uint8_t x = a.u8[i], y = 0; for (int j = 0; j < 8; j++) if (x & (1 << j)) y |= (uint8_t)(0x80 >> j); w.u8[i] = y; } EQ(r, w, "rbit .16b");
        RUN(saddlp_8h); for (int i = 0; i < 8; i++) w.i16[i] = (int16_t)(a.i8[2 * i] + a.i8[2 * i + 1]); EQ(r, w, "saddlp .8h");
        RUN(uadalp_4s); for (int i = 0; i < 4; i++) w.u32[i] = c.u32[i] + a.u16[2 * i] + a.u16[2 * i + 1]; EQ(r, w, "uadalp .4s");
        RUN(sqabs_16b); for (int i = 0; i < 16; i++) w.i8[i] = (int8_t)sat(abs(a.i8[i]), 8); EQ(r, w, "sqabs .16b");
        RUN(sqneg_8h); for (int i = 0; i < 8; i++) w.i16[i] = (int16_t)sat(-(int32_t)a.i16[i], 16); EQ(r, w, "sqneg .8h");
        RUN(cmlt0_4s); for (int i = 0; i < 4; i++) w.u32[i] = a.i32[i] < 0 ? 0xffffffffu : 0; EQ(r, w, "cmlt #0");
        RUN(xtn2_16b); for (int i = 0; i < 8; i++) w.u8[8 + i] = (uint8_t)a.u16[i]; EQ(r, w, "xtn2 .16b");
        RUN(sqxtun_8b); for (int i = 0; i < 8; i++) w.u8[i] = (uint8_t)usat(a.i16[i], 8); w.u64[1] = 0; EQ(r, w, "sqxtun .8b");
        RUN(uqxtn2_8h); for (int i = 0; i < 4; i++) w.u16[4 + i] = (uint16_t)usat(a.u32[i], 16); EQ(r, w, "uqxtn2 .8h");
        RUN(shll2_4s); for (int i = 0; i < 4; i++) w.u32[i] = (uint32_t)a.u16[4 + i] << 16; EQ(r, w, "shll2 .4s");
        RUN(sshr_8h); for (int i = 0; i < 8; i++) w.i16[i] = (int16_t)(a.i16[i] >> 3); EQ(r, w, "sshr .8h #3");
        RUN(ursra_4s); for (int i = 0; i < 4; i++) w.u32[i] = c.u32[i] + (uint32_t)(((uint64_t)a.u32[i] + 64) >> 7); EQ(r, w, "ursra .4s #7");
        RUN(shl_2d); for (int i = 0; i < 2; i++) w.u64[i] = a.u64[i] << 13; EQ(r, w, "shl .2d #13");
        RUN(sli_16b); for (int i = 0; i < 16; i++) w.u8[i] = (uint8_t)((a.u8[i] << 3) | (c.u8[i] & 7)); EQ(r, w, "sli .16b #3");
        RUN(sri_8h); for (int i = 0; i < 8; i++) w.u16[i] = (uint16_t)((a.u16[i] >> 5) | (c.u16[i] & 0xf800)); EQ(r, w, "sri .8h #5");
        RUN(sqshlu_4s); for (int i = 0; i < 4; i++) w.u32[i] = (uint32_t)usat((int64_t)a.i32[i] * 16, 32); EQ(r, w, "sqshlu .4s #4");
        RUN(rshrn_8b); for (int i = 0; i < 8; i++) w.u8[i] = (uint8_t)((a.u16[i] + 8) >> 4); w.u64[1] = 0; EQ(r, w, "rshrn .8b #4");
        RUN(sqrshrn2_8h); for (int i = 0; i < 4; i++) w.i16[4 + i] = (int16_t)sat(((int64_t)a.i32[i] + 256) >> 9, 16); EQ(r, w, "sqrshrn2 .8h #9");
        RUN(ushll2_2d); for (int i = 0; i < 2; i++) w.u64[i] = (uint64_t)a.u32[2 + i] << 5; EQ(r, w, "ushll2 .2d #5");
        // scalar
        uint64_t got;
        got = a64s_addv_16b(&a, &b, &c); { uint8_t s = 0; for (int i = 0; i < 16; i++) s = (uint8_t)(s + a.u8[i]); if (got != s) { printf("  FAIL  addv\n"); failed = 1; } }
        got = a64s_saddlv_8h(&a, &b, &c); { int32_t s = 0; for (int i = 0; i < 8; i++) s += a.i16[i]; if (got != (uint32_t)s) { printf("  FAIL  saddlv\n"); failed = 1; } }
        got = a64s_umaxv_4s(&a, &b, &c); { uint32_t s = 0; for (int i = 0; i < 4; i++) if (a.u32[i] > s) s = a.u32[i]; if (got != s) { printf("  FAIL  umaxv\n"); failed = 1; } }
        got = a64s_addp_d(&a, &b, &c); if (got != a.u64[0] + a.u64[1]) { printf("  FAIL  addp d\n"); failed = 1; }
        got = a64s_sqadd_b(&a, &b, &c); if (got != (uint8_t)sat(a.i8[0] + b.i8[0], 8)) { printf("  FAIL  sqadd b\n"); failed = 1; }
        got = a64s_sqrdmulh_s(&a, &b, &c); if (got != (uint32_t)sat((2 * (__int128)a.i32[0] * b.i32[0] + ((int64_t)1 << 31)) >> 32, 32)) { printf("  FAIL  sqrdmulh s\n"); failed = 1; }
        got = a64s_sqdmlal_s(&a, &b, &c);
        { __int128 p = 2 * (__int128)a.i32[0] * b.i32[0]; int64_t ps = p > INT64_MAX ? INT64_MAX : (int64_t)p; __int128 s = (__int128)c.i64[0] + ps;
          int64_t want = s > INT64_MAX ? INT64_MAX : s < INT64_MIN ? INT64_MIN : (int64_t)s; if (got != (uint64_t)want) { printf("  FAIL  sqdmlal d\n"); failed = 1; } }
        got = a64s_ushl_d(&a, &b, &c); if (got != vshl(a.u64[0], b.i8[0], 64, 0, 0)) { printf("  FAIL  ushl d\n"); failed = 1; }
        got = a64s_abs_d(&a, &b, &c); if (got != (uint64_t)(a.i64[0] < 0 ? -(uint64_t)a.i64[0] : (uint64_t)a.i64[0])) { printf("  FAIL  abs d\n"); failed = 1; }
        got = a64s_sqxtn_h(&a, &b, &c); if (got != (uint16_t)sat(a.i32[0], 16)) { printf("  FAIL  sqxtn h\n"); failed = 1; }
        got = a64s_sshr_d(&a, &b, &c); if (got != (uint64_t)(a.i64[0] >> 17)) { printf("  FAIL  sshr d\n"); failed = 1; }
        got = a64s_uqshrn_b(&a, &b, &c); if (got != (uint8_t)usat(a.u16[0] >> 2, 8)) { printf("  FAIL  uqshrn b\n"); failed = 1; }
        got = a64s_dup_s(&a, &b, &c); if (got != a.u32[3]) { printf("  FAIL  dup s\n"); failed = 1; }
    }

    // floating point, on chosen values
    {
        V a, b, c, r, w;
        const float fa[4] = { 1.5f, -2.5f, 3.75f, 0.0f }, fb[4] = { 2.0f, 0.5f, -1.25f, 8.0f }, fc[4] = { 10.0f, -1.0f, 0.5f, 2.0f };
        memset(&a, 0, sizeof a); memset(&b, 0, sizeof b); memset(&c, 0, sizeof c);
        memcpy(a.f32, fa, 16); memcpy(b.f32, fb, 16); memcpy(c.f32, fc, 16);
        RUN(fmla_4s); for (int i = 0; i < 4; i++) w.f32[i] = fmaf(fa[i], fb[i], fc[i]); EQ(r, w, "fmla .4s");
        RUN(fabd_4s); for (int i = 0; i < 4; i++) w.f32[i] = fabsf(fa[i] - fb[i]); EQ(r, w, "fabd .4s");
        RUN(fcmla_4s);
        for (int e = 0; e < 2; e++) { w.f32[2 * e] = fmaf(fa[2 * e + 1], -fb[2 * e + 1], fc[2 * e]); w.f32[2 * e + 1] = fmaf(fa[2 * e + 1], fb[2 * e], fc[2 * e + 1]); }
        EQ(r, w, "fcmla .4s #90");
        RUN(fcadd_4s); for (int e = 0; e < 2; e++) { w.f32[2 * e] = fa[2 * e] + fb[2 * e + 1]; w.f32[2 * e + 1] = fa[2 * e + 1] - fb[2 * e]; } EQ(r, w, "fcadd .4s #270");
        RUN(fcmge0_4s); for (int i = 0; i < 4; i++) w.u32[i] = fa[i] >= 0.0f ? 0xffffffffu : 0; EQ(r, w, "fcmge #0.0");
        const float fn[4] = { 2.5f, -3.5f, 1e10f, -1e10f };
        memcpy(a.f32, fn, 16);
        RUN(frintn_4s); for (int i = 0; i < 4; i++) w.f32[i] = rintf(fn[i]); EQ(r, w, "frintn .4s");
        RUN(fcvtzs_4s); w.i32[0] = 2; w.i32[1] = -3; w.i32[2] = INT32_MAX; w.i32[3] = INT32_MIN; EQ(r, w, "fcvtzs .4s");
        RUN(fcvtn_4h); for (int i = 0; i < 4; i++) w.f16[i] = (_Float16)fn[i]; w.u64[1] = 0; EQ(r, w, "fcvtn .4h");
        RUN(fcvtl2_2d); w.f64[0] = (double)fn[2]; w.f64[1] = (double)fn[3]; EQ(r, w, "fcvtl2 .2d");
        a.i32[0] = -7; a.i32[1] = 1 << 30; a.i32[2] = 3; a.i32[3] = -256;
        RUN(scvtf_4s); for (int i = 0; i < 4; i++) w.f32[i] = (float)a.i32[i]; EQ(r, w, "scvtf .4s");
        RUN(scvtf_fixed_4s); for (int i = 0; i < 4; i++) w.f32[i] = (float)a.i32[i] / 256.0f; EQ(r, w, "scvtf .4s #8");
        const double da[2] = { 2.5, -0.75 }, db[2] = { 3.0, 4.0 };
        memcpy(a.f64, da, 16); memcpy(b.f64, db, 16);
        RUN(fmulx_elem); w.f64[0] = da[0] * db[1]; w.f64[1] = da[1] * db[1]; EQ(r, w, "fmulx .d[1]");
        RUN(facgt_2d); w.u64[0] = fabs(da[0]) > fabs(db[0]) ? ~0ull : 0; w.u64[1] = fabs(da[1]) > fabs(db[1]) ? ~0ull : 0; EQ(r, w, "facgt .2d");
        RUN(frinta_2d); w.f64[0] = 3.0; w.f64[1] = -1.0; EQ(r, w, "frinta .2d");
        RUN(fcvtau_2d); w.u64[0] = 3; w.u64[1] = 0; EQ(r, w, "fcvtau .2d");
        RUN(fsqrt_2d); w.f64[0] = sqrt(da[0]); w.f64[1] = sqrt(da[1]); EQ(r, w, "fsqrt .2d");
        a.f64[0] = 1.5; a.f64[1] = 70000.25;
        RUN(fcvtzu_fixed_2d); w.u64[0] = 98304; w.u64[1] = (uint64_t)(70000.25 * 65536.0); EQ(r, w, "fcvtzu .2d #16");
        for (int i = 0; i < 8; i++) { a.f16[i] = (_Float16)(i * 0.5f - 1.0f); b.f16[i] = (_Float16)(i * 0.25f + 0.125f); }
        RUN(fadd_8h); for (int i = 0; i < 8; i++) w.f16[i] = (_Float16)(a.f16[i] + b.f16[i]); EQ(r, w, "fadd .8h");
        RUN(fneg_8h); for (int i = 0; i < 8; i++) w.u16[i] = a.u16[i] ^ 0x8000; EQ(r, w, "fneg .8h");
        memcpy(c.f32, fc, 16);
        RUN(fmlal_4s); for (int i = 0; i < 4; i++) w.f32[i] = fmaf((float)a.f16[i], (float)b.f16[i], fc[i]); EQ(r, w, "fmlal .4s");
        uint64_t got;
        const float fm[4] = { 1.0f, 7.5f, -2.0f, 3.0f };
        memcpy(a.f32, fm, 16);
        got = a64s_fmaxnmv_4s(&a, &b, &c); { float x; uint32_t y = (uint32_t)got; memcpy(&x, &y, 4); if (x != 7.5f) { printf("  FAIL  fmaxnmv\n"); failed = 1; } }
        memcpy(b.f32, fb, 16);
        got = a64s_fmul_elem_s(&a, &b, &c); { float x; uint32_t y = (uint32_t)got; memcpy(&x, &y, 4); if (x != fm[0] * fb[2]) { printf("  FAIL  fmul s .s[2]\n"); failed = 1; } }
        memcpy(a.f64, da, 16);
        got = a64s_faddp_d(&a, &b, &c); { double x; memcpy(&x, &got, 8); if (x != da[0] + da[1]) { printf("  FAIL  faddp d\n"); failed = 1; } }
        a.f64[0] = -9.75e18;
        got = a64s_fcvtzs_d(&a, &b, &c); if ((int64_t)got != INT64_MIN) { printf("  FAIL  fcvtzs d (saturating)\n"); failed = 1; }
        a.f64[0] = -1234567.9;
        got = a64s_fcvtzs_d(&a, &b, &c); if ((int64_t)got != -1234567) { printf("  FAIL  fcvtzs d\n"); failed = 1; }
        a.f64[0] = 3.0;
        got = a64s_frecpe_d(&a, &b, &c); { double x; memcpy(&x, &got, 8); if (fabs(x * 3.0 - 1.0) > 1.0 / 256) { printf("  FAIL  frecpe d: %g\n", x); failed = 1; } }
    }

    // the modified immediates
    {
        V r, w;
        a64i_movi_msl(&r); for (int i = 0; i < 4; i++) w.u32[i] = 0x005affffu; EQ(r, w, "movi msl");
        a64i_mvni_lsl(&r); for (int i = 0; i < 8; i++) w.u16[i] = (uint16_t)~(0x12 << 8); EQ(r, w, "mvni lsl");
        a64i_movi_2d(&r); w.u64[0] = w.u64[1] = 0xff0000ff00ff00ffull; EQ(r, w, "movi .2d");
        a64i_fmov_4s(&r); for (int i = 0; i < 4; i++) w.f32[i] = -3.75f; EQ(r, w, "fmov .4s");
        a64i_fmov_8h(&r); for (int i = 0; i < 8; i++) w.u16[i] = 0x3400; EQ(r, w, "fmov .8h");
        for (int i = 0; i < 4; i++) r.u32[i] = 0x12345678u * (uint32_t)(i + 1);
        w = r; for (int i = 0; i < 4; i++) w.u32[i] |= 0x81u << 24;
        a64i_orr_4s(&r); EQ(r, w, "orr .4s, lsl #24");
        w = r; for (int i = 0; i < 8; i++) w.u16[i] &= 0xff00;
        a64i_bic_8h(&r); EQ(r, w, "bic .8h");
    }
    if (failed) return 1;
    printf("simd: ok\n");
    return 0;
}
