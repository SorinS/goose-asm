/* calls.c: calls calls.asm's functions and checks what they give. */
#include <stdio.h>
#include <string.h>

extern long add3(long, long, long);
extern long sum_table(void);
extern long bump(void);
extern long counter;
extern int call_back(int);
extern void fill_scratch(void);
extern char scratch[64];
extern int tls_add(int);
extern long twice(long);
extern long helper(long);

int c_value = 7;
int c_square(int x) { return x * x; }
_Thread_local int c_tls = 5;

int main(void) {
    int bad = 0;
    if (add3(1, 2, 3) != 6) { puts("add3"); bad++; }
    if (sum_table() != 10) { puts("sum_table"); bad++; }
    if (bump() != 42 || counter != 42) { puts("bump"); bad++; }
    if (call_back(5) != 32) { puts("call_back"); bad++; }
    fill_scratch();
    if (strcmp(scratch, "goose") != 0) { puts("fill_scratch"); bad++; }
    if (tls_add(3) != 8 || tls_add(4) != 12 || c_tls != 12) { puts("tls_add"); bad++; }
    if (twice(5) != 20 || helper(3) != 6) { puts("twice"); bad++; }
    puts(bad ? "calls: FAIL" : "calls: ok");
    return bad;
}
