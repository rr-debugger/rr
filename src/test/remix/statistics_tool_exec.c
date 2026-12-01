/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

/* Execute a known number of instructions, then exec. */

#define ITERATIONS 10000000

int main(int argc, char** argv) {
  long n = ITERATIONS;

  if (argc > 1) {
    atomic_puts("EXIT-SUCCESS");
    return 0;
  }

  /* 2 * ITERATIONS instructions */
  __asm__ __volatile__("1: dec %0\n\t"
                       "jnz 1b"
                       : "+r"(n)
                       :
                       : "cc");
  test_assert(n == 0);

  execl(argv[0], argv[0], "after-exec", NULL);
  test_assert(0 && "exec failed");
  return 1;
}
