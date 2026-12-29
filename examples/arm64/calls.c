/* calls.c: calls calls.s's functions and checks what they give. */
#include <stdio.h>
#include <string.h>

extern long add3(long, long, long);
extern long sum_table(void);
extern long bump(void);
extern long counter;
extern int call_back(int);
extern void fill_scratch(void);
extern char scratch[64];
extern long pick(long);
extern int prel_ok(void);
extern double fma3(double, double, double);
extern void vadd4(int *, const int *, const int *);
extern unsigned long bits(unsigned long);

int c_value = 7;
int c_square(int x) { return x * x; }

int main(void) {
    int bad = 0;
    int a[4] = {1, 2, 3, 4}, b[4] = {10, 20, 30, 40}, d[4] = {0};
    if (add3(1, 2, 3) != 6) { puts("add3"); bad++; }
    if (sum_table() != 10) { puts("sum_table"); bad++; }
    if (bump() != 42 || counter != 42) { puts("bump"); bad++; }
    if (call_back(5) != 32) { puts("call_back"); bad++; }
    fill_scratch();
    if (strcmp(scratch, "goose") != 0) { puts("fill_scratch"); bad++; }
    if (pick(0) != 7 || pick(1) != 11) { puts("pick"); bad++; }
    if (prel_ok() != 1) { puts("prel_ok"); bad++; }
    if (fma3(2.0, 3.0, 4.0) != 10.0) { puts("fma3"); bad++; }
    vadd4(d, a, b);
    if (d[0] != 11 || d[1] != 22 || d[2] != 33 || d[3] != 44) { puts("vadd4"); bad++; }
    if (bits(1) != 64 || bits(0x8000000000000000UL) != 0) { puts("bits"); bad++; }
    puts(bad ? "calls: FAIL" : "calls: ok");
    return bad;
}
