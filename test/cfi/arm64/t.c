// _Unwind_Backtrace from cb, through goose-asm's AArch64 frames: the asm
// function that called cb and main must be on the stack.
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unwind.h>

long gg_framed(long, long);
long gg_epi_mid(long);
long gg_fp_locals(long, double);
long gg_tail(long);
long gg_nofp(long);
long gg_clang(long);
long gg_sub_frame(long);

static const char *want;
static int seen_fn, seen_main, depth, walks;

static _Unwind_Reason_Code step(struct _Unwind_Context *c, void *arg) {
    (void)arg;
    Dl_info info;
    uintptr_t ip = _Unwind_GetIP(c);
    if (ip && dladdr((void *)(ip - 1), &info) && info.dli_sname) {
        const char *n = info.dli_sname;
        if (n[0] == '_') n++;
        if (strcmp(n, want) == 0) seen_fn = 1;
        if (strcmp(n, "main") == 0) seen_main = 1;
    }
    return ++depth > 64 ? _URC_END_OF_STACK : _URC_NO_REASON;
}

long cb(long a) {
    seen_fn = seen_main = depth = 0;
    _Unwind_Backtrace(step, 0);
    if (seen_fn && seen_main) walks++;
    else printf("FAIL: from %s: %s%s\n", want, seen_fn ? "" : "no asm frame ", seen_main ? "" : "no main");
    return a;
}

long cb2(long a) { return a + 1; }

int main(void) {
    long got = 0;
    want = "gg_framed";    got += gg_framed(5, 1);
    want = "gg_epi_mid";   got += gg_epi_mid(5);
    want = "gg_fp_locals"; got += gg_fp_locals(5, 2.0);
    want = "gg_tail";      got += gg_tail(5);
    want = "gg_nofp";      got += gg_nofp(5);
    want = "gg_clang";     got += gg_clang(5);
    want = "gg_sub_frame"; got += gg_sub_frame(5);
    long expect = 6 + 6 + 7 + 6 + 10 + 7 + 8;
    int ok = walks == 7 && got == expect;
    printf("%s: %d of 7 walks found the asm function and main; results %ld, want %ld\n", ok ? "ok" : "FAIL", walks, got, expect);
    return !ok;
}
