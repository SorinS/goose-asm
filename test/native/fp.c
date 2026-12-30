// fp.s's functions against C: the immediates' values, each rounding
// conversion on halfway and negative cases, the fixed-point scaling,
// JavaScript's ToInt32, the frint32 and frint64 roundings and their
// out-of-range results. Prints "fp: ok", else each failure, and exits 1.

#include <math.h>
#include <stdint.h>
#include <stdio.h>

double a64_fmov_imm(int);
float a64_fmov_s(void), a64_fmov_h(void);
int64_t a64_fcvtns(double), a64_fcvtas(double), a64_fcvtps(double), a64_fcvtms(double);
uint32_t a64_fcvtnu(float), a64_fcvtau(float);
uint64_t a64_fcvtpu(double), a64_fcvtmu(double);
double a64_scvtf_q16(int64_t);
float a64_ucvtf_q32(uint32_t);
int32_t a64_fcvtzs_q8(float);
uint64_t a64_fcvtzu_q64(double);
int32_t a64_fjcvtzs(double);
double a64_frint32x(double), a64_frint32z(double), a64_frint64x(double);
float a64_frint64z(float);
uint64_t a64_tophalf(uint64_t, uint64_t);

static int failed;
#define CHECK(c, ...) do { if (!(c)) { printf("  FAIL  "); printf(__VA_ARGS__); printf("\n"); failed = 1; } } while (0)

int main(void) {
    const double imm[8] = { 1.0, -2.5, 31.0, 0.125, -0.1328125, 1.9375, 0.0, -15.5 };
    for (int k = 0; k < 8; k++) CHECK(a64_fmov_imm(k) == imm[k], "fmov d0, #%g: %g", imm[k], a64_fmov_imm(k));
    CHECK(a64_fmov_s() == -0.75f, "fmov s0, #-0.75");
    CHECK(a64_fmov_h() == 0.5f, "fmov h1, #0.5");

    // to nearest (ties to even), ties away, up, down
    CHECK(a64_fcvtns(2.5) == 2 && a64_fcvtns(3.5) == 4 && a64_fcvtns(-2.5) == -2, "fcvtns");
    CHECK(a64_fcvtas(2.5) == 3 && a64_fcvtas(-2.5) == -3, "fcvtas");
    CHECK(a64_fcvtps(2.1) == 3 && a64_fcvtps(-2.9) == -2, "fcvtps");
    CHECK(a64_fcvtms(2.9) == 2 && a64_fcvtms(-2.1) == -3, "fcvtms");
    CHECK(a64_fcvtnu(2.5f) == 2 && a64_fcvtnu(-1.0f) == 0 && a64_fcvtnu(1e10f) == 0xffffffffu, "fcvtnu");
    CHECK(a64_fcvtau(2.5f) == 3, "fcvtau");
    CHECK(a64_fcvtpu(2.1) == 3 && a64_fcvtmu(2.9) == 2, "fcvtpu, fcvtmu");

    // fixed point
    CHECK(a64_scvtf_q16(3 << 16) == 3.0 && a64_scvtf_q16(-(1 << 15)) == -0.5, "scvtf #16");
    CHECK(a64_ucvtf_q32(0x80000000u) == 0.5f, "ucvtf #32");
    CHECK(a64_fcvtzs_q8(1.5f) == 384 && a64_fcvtzs_q8(-0.00390625f) == -1 && a64_fcvtzs_q8(-0.003f) == 0, "fcvtzs #8");
    CHECK(a64_fcvtzu_q64(0.5) == 0x8000000000000000ull, "fcvtzu #64");

    // ToInt32: truncation modulo 2^32
    CHECK(a64_fjcvtzs(3.9) == 3 && a64_fjcvtzs(-3.9) == -3 && a64_fjcvtzs(4294967296.0 + 5) == 5 &&
          a64_fjcvtzs(2147483648.0) == INT32_MIN && a64_fjcvtzs(NAN) == 0, "fjcvtzs");

    // rounding to an integer that fits in 32 or 64 bits, else the most negative one
    CHECK(a64_frint32x(2.5) == 2.0 && a64_frint32x(-2.5) == -2.0 && a64_frint32x(3e9) == -2147483648.0, "frint32x");
    CHECK(a64_frint32z(-2.7) == -2.0 && a64_frint32z(2147483647.5) == 2147483647.0, "frint32z");
    CHECK(a64_frint64x(1e19) == -9223372036854775808.0 && a64_frint64x(4.5) == 4.0, "frint64x");
    CHECK(a64_frint64z(-7.9f) == -7.0f, "frint64z");

    CHECK(a64_tophalf(1, 0x123456789abcdef0ull) == 0x123456789abcdef0ull, "fmov v0.d[1], x1 and back");
    if (failed) return 1;
    printf("fp: ok\n");
    return 0;
}
