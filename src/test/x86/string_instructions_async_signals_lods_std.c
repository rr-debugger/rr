/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

/* Asynchronous signals (SIGPROF from ITIMER_PROF) interrupting string
   instructions between iterations, where each instruction executes twice in a
   row on different buffers with no conditional branch in between. Both
   executions have the same tick count, so replay has to find the execution
   (and iteration) whose registers match the recorded ones, after running the
   first execution to completion when it's not that one. The instructions:
   -- rep lodsb, whose RAX changes during the iterations
   -- std; rep movsb; cld, so the interrupted state has DF set (and so does
   the state replay resumes from after the signal handler returns)
   -- repe cmpsb, first ending early because of a difference, then running
   until RCX is 0
   -- repne scasb, first finding its byte in the middle, then at the end
   We keep going until signals have interrupted the rep lodsb and the
   backwards rep movsb several times, or for MAX_ROUNDS rounds. Where the
   signals land depends on timing, so the cases it tests only happen in some
   recordings. */

#define SIZE (256 * 1024)
#define MID (SIZE / 2)
#define MIN_HITS 10
#define MAX_ROUNDS 2000

static volatile int lods_hits;
static volatile int movs_backwards_hits;

static void handler(__attribute__((unused)) int sig,
                    __attribute__((unused)) siginfo_t* si, void* user) {
  ucontext_t* ctx = (ucontext_t*)user;
#if defined(__i386__)
  uint8_t* ip = (uint8_t*)ctx->uc_mcontext.gregs[REG_EIP];
#elif defined(__x86_64__)
  uint8_t* ip = (uint8_t*)ctx->uc_mcontext.gregs[REG_RIP];
#else
#error unknown architecture
#endif
  int df = (ctx->uc_mcontext.gregs[REG_EFL] & 0x400) != 0;
  /* f3 ac is rep lodsb, f3 a4 is rep movsb */
  if (ip[0] == 0xf3 && ip[1] == 0xac) {
    ++lods_hits;
  } else if (ip[0] == 0xf3 && ip[1] == 0xa4 && df) {
    ++movs_backwards_hits;
  }
}

/* Returns the last byte loaded */
static __attribute__((noinline)) uintptr_t load(const char* s, size_t n) {
  uintptr_t a = 0;
  __asm__ __volatile__("rep lodsb\n\t" : "+S"(s), "+c"(n), "+a"(a) : : "memory");
  return a;
}

static __attribute__((noinline)) void copy_backwards(char* d, const char* s,
                                                     size_t n) {
  d += n - 1;
  s += n - 1;
  __asm__ __volatile__("std\n\t"
                       "rep movsb\n\t"
                       "cld\n\t"
                       : "+D"(d), "+S"(s), "+c"(n)
                       :
                       : "memory");
}

/* Returns the count left in RCX */
static __attribute__((noinline)) size_t compare(const char* d, const char* s,
                                                size_t n) {
  __asm__ __volatile__("repe cmpsb\n\t"
                       : "+D"(d), "+S"(s), "+c"(n)
                       :
                       : "memory", "cc");
  return n;
}

/* Returns the count left in RCX */
static __attribute__((noinline)) size_t scan(const char* d, int c, size_t n) {
  __asm__ __volatile__("repne scasb\n\t"
                       : "+D"(d), "+c"(n)
                       : "a"(c)
                       : "memory", "cc");
  return n;
}

int main(void) {
  char* a = xmalloc(SIZE);
  char* b = xmalloc(SIZE);
  char* c = xmalloc(SIZE);
  char* d = xmalloc(SIZE);
  char* e = xmalloc(SIZE);
  struct sigaction sa;
  struct itimerval timer = { { 0, 1000 }, { 0, 1000 } };
  struct itimerval off = { { 0, 0 }, { 0, 0 } };
  int rounds;

  memset(a, 0x11, SIZE);
  a[SIZE - 1] = 0x7f;
  memset(b, 0x22, SIZE);
  memset(e, 0x22, SIZE);
  e[MID] = 0x33;

  sa.sa_sigaction = handler;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = SA_SIGINFO | SA_RESTART;
  test_assert(0 == sigaction(SIGPROF, &sa, NULL));
  test_assert(0 == setitimer(ITIMER_PROF, &timer, NULL));

  for (rounds = 0; rounds < MAX_ROUNDS &&
                   (lods_hits < MIN_HITS || movs_backwards_hits < MIN_HITS);
       ++rounds) {
    uintptr_t loaded_a, loaded_b;
    size_t compare_early, compare_full, scan_mid, scan_end;

    memset(c, 0, SIZE);
    memset(d, 0, SIZE);
    /* No conditional branches from here until the checks below */
    loaded_a = load(a, SIZE);
    loaded_b = load(b, SIZE);
    copy_backwards(c, a, SIZE);
    copy_backwards(d, b, SIZE);
    compare_early = compare(e, d, SIZE);
    compare_full = compare(c, a, SIZE);
    scan_mid = scan(e, 0x33, SIZE);
    scan_end = scan(a, 0x7f, SIZE);

    test_assert(loaded_a == 0x7f);
    test_assert(loaded_b == 0x22);
    test_assert(compare_early == SIZE - MID - 1);
    test_assert(compare_full == 0);
    test_assert(scan_mid == SIZE - MID - 1);
    test_assert(scan_end == 0);
    test_assert(d[0] == 0x22 && d[SIZE - 1] == 0x22);
  }

  test_assert(0 == setitimer(ITIMER_PROF, &off, NULL));
  atomic_printf("%d rounds, %d signals in rep lodsb, %d in backwards rep movsb\n",
                rounds, lods_hits, movs_backwards_hits);
  atomic_puts("EXIT-SUCCESS");
  return 0;
}
