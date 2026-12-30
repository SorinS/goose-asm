/* macho.c: calls macho.s's functions and checks what they give. */
#include <stdio.h>
#include <string.h>

extern long second(void);
extern const char *greeting(void);
extern long c_second(void);
extern int rel_ok(void);
extern int weak_missing(void);
extern long twice(long);

long c_arr[3] = {1, 2, 3};

int main(void) {
    int bad = 0;
    if (second() != 20) { puts("second"); bad++; }
    if (strcmp(greeting(), "hello, Mach-O") != 0) { puts("greeting"); bad++; }
    if (c_second() != 2) { puts("c_second"); bad++; }
    if (rel_ok() != 1) { puts("rel_ok"); bad++; }
    if (weak_missing() != 1) { puts("weak_missing"); bad++; }
    if (twice(21) != 42) { puts("twice"); bad++; }
    puts(bad ? "macho: FAIL" : "macho: ok");
    return bad;
}
