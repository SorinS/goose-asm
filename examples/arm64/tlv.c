/* tlv.c: calls tlv.s's tlv_bump, which counts per thread in a
   thread-local variable, and checks that each thread has its own. */
#include <pthread.h>
#include <stdio.h>

extern int tlv_bump(void);
extern _Thread_local int tlv_counter;

static void *thread(void *arg) {
    (void)arg;
    long first = tlv_bump();
    return (void *)(first * 100 + tlv_bump());
}

int main(void) {
    int bad = 0;
    pthread_t t;
    void *r;
    if (tlv_bump() != 42 || tlv_counter != 42) { puts("tlv_bump"); bad++; }
    if (pthread_create(&t, 0, thread, 0) != 0 || pthread_join(t, &r) != 0) { puts("pthread"); bad++; }
    else if ((long)r != 42 * 100 + 43) { puts("another thread's copy"); bad++; }
    if (tlv_bump() != 43) { puts("this thread's copy"); bad++; }
    puts(bad ? "tlv: FAIL" : "tlv: ok");
    return bad;
}
