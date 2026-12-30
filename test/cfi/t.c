/* Unwinding through goose-asm --cfi's .eh_frame: each callback walks the
   stack with glibc's backtrace() (libgcc's unwinder), or on macOS with
   _Unwind_Backtrace (LLVM's libunwind: macOS's backtrace() follows frame
   pointers, which the asm functions do not keep), and checks that the asm
   function that called it, if it should be there, and main are on it. */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <execinfo.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef __APPLE__
#include <unwind.h>
static void **trace_ra;
static int trace_n, trace_max;
static _Unwind_Reason_Code trace_one(struct _Unwind_Context *ctx, void *arg) {
    (void)arg;
    if (trace_n < trace_max) trace_ra[trace_n++] = (void *)_Unwind_GetIP(ctx);
    return _URC_NO_REASON;
}
static int backtrace_unwind(void **ra, int max) {
    trace_ra = ra;
    trace_n = 0;
    trace_max = max;
    _Unwind_Backtrace(trace_one, NULL);
    return trace_n;
}
#define backtrace backtrace_unwind
#endif

long gg_framed(long, long);
long gg_leaf_tail(long);
long gg_framed_tail(long);
long gg_two_tails(long, long);
long gg_tailcall(long);
long gg_epi_mid(long);

static long (*expect)();        /* the asm function on the stack, or NULL */
static void *fn_lo[7];          /* the asm functions' starts, in u.asm's order, and their end */
static int fails, checks;
static jmp_buf back;
long gg_end(void);

/* The range of the asm function f: from its start to the next one's. */
static int in_fn(void *ra, long (*f)()) {
    for (int i = 0; i < 6; i++)
        if (fn_lo[i] == (void *)f) return (char *)ra > (char *)fn_lo[i] && (char *)ra <= (char *)fn_lo[i + 1];
    return 0;
}

static void walk(const char *who) {
    void *ra[64];
    int n = backtrace(ra, 64), seen = 0, seen_main = 0;
    for (int i = 0; i < n; i++) {
        Dl_info d;
        /* (ra - 1: the call's own instruction, for a call that does not return) */
        if (expect && in_fn(ra[i], expect)) seen = 1;
        if (dladdr((char *)ra[i] - 1, &d) && d.dli_sname && !strcmp(d.dli_sname, "main")) seen_main = 1;
    }
    checks++;
    if (!seen_main || (expect && !seen)) {
        fails++;
        printf("FAIL %s: %d frames, the asm function %s, main %s\n", who, n, expect ? (seen ? "seen" : "missing") : "-",
               seen_main ? "seen" : "missing");
    }
}

long cb(long a) { walk("cb"); return a * 2; }
long cb_tail(long a) { walk("cb_tail"); return a + 100; }
void cb_noreturn(void) { walk("cb_noreturn"); longjmp(back, 1); }
void cb_noreturn2(void) { walk("cb_noreturn2"); longjmp(back, 2); }

int main(void) {
    void *order[7] = {(void *)gg_framed, (void *)gg_leaf_tail, (void *)gg_framed_tail, (void *)gg_two_tails,
                      (void *)gg_tailcall, (void *)gg_epi_mid, (void *)gg_end};
    memcpy(fn_lo, order, sizeof order);
    expect = (long (*)())gg_framed;
    if (gg_framed(5, 7) != 5 * 2 + 7 + 5 + 7 - 5 - 5) { printf("FAIL gg_framed value\n"); fails++; }
    expect = (long (*)())gg_leaf_tail;
    if (gg_leaf_tail(2) != 3) { printf("FAIL gg_leaf_tail value\n"); fails++; }
    if (setjmp(back) == 0) { gg_leaf_tail(9); printf("FAIL no panic\n"); fails++; }
    expect = (long (*)())gg_framed_tail;
    if (gg_framed_tail(3) != 9) { printf("FAIL gg_framed_tail value\n"); fails++; }
    if (setjmp(back) == 0) { gg_framed_tail(4); printf("FAIL no panic\n"); fails++; }
    expect = (long (*)())gg_two_tails;
    int r = setjmp(back);
    if (r == 0) { gg_two_tails(3, 3); printf("FAIL no panic\n"); fails++; }
    r = setjmp(back);
    if (r == 0) { gg_two_tails(4, 3); printf("FAIL no panic\n"); fails++; }
    else if (r != 2) { printf("FAIL the wrong panic\n"); fails++; }
    expect = NULL;  /* a tail call: gg_tailcall's frame is gone */
    if (gg_tailcall(70) != 6 + 100) { printf("FAIL gg_tailcall value\n"); fails++; }
    expect = (long (*)())gg_epi_mid;
    if (gg_epi_mid(4) != 9) { printf("FAIL gg_epi_mid value\n"); fails++; }
    printf("%s: %d walks, %d failed\n", fails ? "FAIL" : "ok", checks, fails);
    return fails != 0;
}
