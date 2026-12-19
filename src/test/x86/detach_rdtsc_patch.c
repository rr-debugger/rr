/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "../util_internal.h"

/* rr_detach_teleport() makes rr unpatch the extended jump patches of the
   detached process. Patched RDTSC sites must keep working after that. */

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

#ifdef __x86_64__
static uint64_t pc_rel_value __attribute__((used)) = 0x1122334455667788ULL;

/* RDTSC followed by a RIP-relative load matches the 4c_8b_0d hook. */
static __attribute__((noinline)) uint64_t rdtsc_pc_rel(void) {
  uint64_t r9_out;
  __asm__ __volatile__("rdtsc\n\t"
                       "mov pc_rel_value(%%rip), %%r9\n\t"
                       "mov %%r9, %[r9_out]\n\t"
                       : [r9_out] "=&r"(r9_out)
                       :
                       : "rax", "rdx", "r9", "cc");
  return r9_out;
}
#endif

static int syscallbuf_enabled(void) {
  /* rr sets this for the tracee when the syscallbuf is enabled. */
  return getenv("_RR_USE_SYSCALLBUF") != NULL;
}

int main(void) {
  pid_t pid = fork();
  if (pid == 0) {
    uint64_t prev = 0;
    int i;
    /* Run the sites so that rr patches them. Don't check their results here;
       rdtsc_patch_nops does that. */
    for (i = 0; i < 10; ++i) {
      rdtsc_nops();
#ifdef __x86_64__
      rdtsc_pc_rel();
#endif
    }
    if (running_under_rr()) {
      if (syscallbuf_enabled()) {
        test_assert(rdtsc_nops_site[0] == 0xe9);
      }
      rr_detach_teleport();
    }
    /* Detached: the sites still jump to the unpatched extended jump patches. */
    for (i = 0; i < 100; ++i) {
      uint64_t tsc = rdtsc_nops();
      test_assert(prev < tsc && "rdtsc_nops after detach");
      prev = tsc;
#ifdef __x86_64__
      test_assert(rdtsc_pc_rel() == pc_rel_value && "rdtsc_pc_rel after detach");
#endif
    }
    return 0;
  }

  int status;
  test_assert(pid == waitpid(pid, &status, 0));
  test_assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
  atomic_puts("EXIT-SUCCESS");
  return 0;
}
