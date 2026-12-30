// C++ exceptions thrown through goose-asm's AArch64 frames: the unwinder
// must step through each, and give work() back the values it keeps in
// callee-saved registers (x19-x28, d8-d15), which the asm functions change
// after saving them.
#include <cstdio>
#include <stdexcept>

extern "C" {
long gg_framed(long, long);
long gg_epi_mid(long);
long gg_fp_locals(long, double);
long gg_tail(long);
long gg_nofp(long);
long gg_clang(long);
long gg_sub_frame(long);
long cb(long a) {
    if (a > 100) throw std::runtime_error("deep");
    return a;
}
long cb2(long a) { return a + 1; }
}

__attribute__((noinline)) long work(long seed) {
    long a = seed * 3, b = seed * 5, c = seed * 7, d = seed * 11, e = seed * 13;
    double f = seed * 0.5, g = seed * 0.25;
    int caught = 0;
    for (int k = 0; k < 7; k++) {
        try {
            switch (k) {
            case 0: gg_framed(500 + seed, 1); break;
            case 1: gg_epi_mid(500 + seed); break;
            case 2: gg_fp_locals(500 + seed, 1.5); break;
            case 3: gg_tail(500 + seed); break;
            case 4: gg_nofp(500 + seed); break;
            case 5: gg_clang(500 + seed); break;
            case 6: gg_sub_frame(500 + seed); break;
            }
        } catch (const std::exception &) {
            caught++;
        }
        a += 1; b += 2; c += 3; d += 4; e += 5; f += 1.0; g += 2.0;
    }
    if (caught != 7) return -caught;
    return a + b + c + d + e + (long)(f * 2) + (long)(g * 4);
}

int main() {
    long plain = gg_framed(5, 1) + gg_epi_mid(5) + gg_epi_mid(2000) + gg_fp_locals(5, 2.0) + gg_tail(5) +
                 gg_nofp(5) + gg_clang(5) + gg_sub_frame(5);
    long plain_want = 6 + 6 + 2000 + 7 + 6 + 10 + 7 + 8;
    long got = work(10);
    long want = (30 + 7) + (50 + 14) + (70 + 21) + (110 + 28) + (130 + 35) + (long)((5.0 + 7) * 2) + (long)((2.5 + 14) * 4);
    bool ok = got == want && plain == plain_want;
    std::printf("%s: 7 exceptions through the asm frames, callee-saved values kept: %ld, want %ld (calls %ld, want %ld)\n",
                ok ? "ok" : "FAIL", got, want, plain, plain_want);
    return !ok;
}
