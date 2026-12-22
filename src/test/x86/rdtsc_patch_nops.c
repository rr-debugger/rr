/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "../util_internal.h"

/* rr patches RDTSC instructions followed by instructions that match a
   syscall patch hook, as for syscalls. 'nop; nop; nop' matches a hook on
   both i386 and x86-64. The patched RDTSC must still return the TSC. */

extern const uint8_t rdtsc_nops_site[];

static __attribute__((noinline)) uint64_t rdtsc_nops(void) {
  uint32_t lo, hi;
  __asm__ __volatile__(".global rdtsc_nops_site\n"
                       "rdtsc_nops_site:\n\t"
                       "rdtsc\n\t"
                       ".byte 0x90, 0x90, 0x90\n\t"
                       : "=a"(lo), "=d"(hi));
  return ((uint64_t)hi << 32) | lo;
}

static int syscallbuf_enabled(void) {
  /* rr sets this for the tracee when the syscallbuf is enabled. */
  return getenv("_RR_USE_SYSCALLBUF") != NULL;
}

int main(void) {
  uint64_t prev = 0;
  int i;
  for (i = 0; i < 1000; ++i) {
    uint64_t tsc = rdtsc_nops();
    test_assert(prev < tsc);
    prev = tsc;
  }
  if (running_under_rr() && syscallbuf_enabled()) {
    /* The site was patched with a jump to an extended jump patch. */
    test_assert(rdtsc_nops_site[0] == 0xe9);
  }
  atomic_puts("EXIT-SUCCESS");
  return 0;
}
