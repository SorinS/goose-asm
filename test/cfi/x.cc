// A C++ exception thrown through goose-asm --cfi's frames: the unwinder must
// find each frame (CFA) and give main back its callee-saved registers, which
// hold values across the throw.
#include <cstdio>
#include <stdexcept>
extern "C" long gg_framed(long, long);
extern "C" long gg_epi_mid(long);
extern "C" long cb(long a) { if (a > 100) throw std::runtime_error("deep"); return a; }
extern "C" long cb_tail(long a) { return a; }
extern "C" void cb_noreturn(void) { throw std::runtime_error("panic"); }
extern "C" void cb_noreturn2(void) { throw std::runtime_error("panic2"); }
extern "C" long gg_leaf_tail(long);
extern "C" long gg_framed_tail(long);
extern "C" long gg_two_tails(long, long);
__attribute__((noinline)) long work(long seed) {
    // Values the compiler keeps in callee-saved registers across the calls.
    long a = seed * 3, b = seed * 5, c = seed * 7, d = seed * 11, e = seed * 13;
    int caught = 0;
    for (int k = 0; k < 5; k++) {
        try {
            if (k == 0) gg_framed(500 + seed, 1);
            if (k == 1) gg_epi_mid(500 + seed);
            if (k == 2) gg_leaf_tail(99);
            if (k == 3) gg_framed_tail(99);
            if (k == 4) gg_two_tails(9, 3);
        } catch (const std::exception &) { caught++; }
        a += 1; b += 2; c += 3; d += 4; e += 5;
    }
    return caught == 5 ? a + b + c + d + e : -1;
}
int main() {
    long got = work(10), want = (30 + 5) + (50 + 10) + (70 + 15) + (110 + 20) + (130 + 25);
    std::printf("%s: exceptions through the asm frames: %ld, want %ld\n", got == want ? "ok" : "FAIL", got, want);
    return got != want;
}
