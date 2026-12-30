/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

#ifdef __x86_64__
#include <cpuid.h>
#endif

/* An AVX-512 gather/scatter interrupted by a signal saves its progress in
   the opmask register and resumes from there. For a scatter, nothing else in
   the register state changes. Replay must stop at the point in the scatter
   where the signal was recorded, or the stores done before the signal are
   lost. Every element of every gather/scatter here is on a page that isn't
   mapped in yet, so each one page faults, giving the timer signal plenty of
   chances to arrive in the middle of the instruction. */

#ifdef __x86_64__

#define NPAGES 4096
#define MIN_INTERRUPTED 20
#define MAX_ROUNDS 200

extern char scatter_insn[], gather_insn[];
static size_t opmask_offset;
static volatile int interrupted_scatter;
static volatile int interrupted_gather;

static int has_avx512(void) {
  unsigned int eax, ebx, ecx, edx;
  __cpuid_count(1, 0, eax, ebx, ecx, edx);
  if (!(ecx & (1 << 27))) { /* OSXSAVE */
    return 0;
  }
  __cpuid_count(7, 0, eax, ebx, ecx, edx);
  if (!(ebx & (1 << 16))) { /* AVX512F */
    return 0;
  }
  uint32_t xcr0_lo, xcr0_hi;
  __asm__ volatile("xgetbv" : "=a"(xcr0_lo), "=d"(xcr0_hi) : "c"(0));
  /* opmask, ZMM_Hi256, Hi16_ZMM */
  return (xcr0_lo & 0xe0) == 0xe0;
}

static uint64_t saved_k1(ucontext_t* uc) {
  uint8_t* xsave = (uint8_t*)uc->uc_mcontext.fpregs;
  uint64_t xstate_bv = *(uint64_t*)(xsave + 512);
  if (!(xstate_bv & (1 << 5))) {
    return 0;
  }
  return *(uint64_t*)(xsave + opmask_offset + 8);
}

static void handler(__attribute__((unused)) int sig,
                    __attribute__((unused)) siginfo_t* si, void* p) {
  ucontext_t* uc = p;
  char* ip = (char*)uc->uc_mcontext.gregs[REG_RIP];
  if (ip != scatter_insn && ip != gather_insn) {
    return;
  }
  uint64_t k1 = saved_k1(uc);
  if (k1 == 0 || k1 == 0xffff) {
    /* Not started, or already done */
    return;
  }
  if (ip == scatter_insn) {
    ++interrupted_scatter;
  } else {
    ++interrupted_gather;
  }
}

__attribute__((target("avx512f")))
static void scatter(int* base, const int* idx, const int* vals) {
  __asm__ volatile("vmovdqu32 (%1), %%zmm0\n\t"
                   "vmovdqu32 (%2), %%zmm1\n\t"
                   "movw $0xffff, %%ax\n\t"
                   "kmovw %%eax, %%k1\n\t"
                   ".globl scatter_insn\n\t"
                   "scatter_insn:\n\t"
                   "vpscatterdd %%zmm1, (%0,%%zmm0,4)%{%%k1%}\n\t"
                   :
                   : "r"(base), "r"(idx), "r"(vals)
                   : "rax", "xmm0", "xmm1", "k1", "memory");
}

__attribute__((target("avx512f")))
static void gather(const int* base, const int* idx, int* out) {
  __asm__ volatile("vmovdqu32 (%1), %%zmm0\n\t"
                   "vpternlogd $0xff, %%zmm1, %%zmm1, %%zmm1\n\t"
                   "movw $0xffff, %%ax\n\t"
                   "kmovw %%eax, %%k1\n\t"
                   ".globl gather_insn\n\t"
                   "gather_insn:\n\t"
                   "vpgatherdd (%0,%%zmm0,4), %%zmm1%{%%k1%}\n\t"
                   "vmovdqu32 %%zmm1, (%2)\n\t"
                   :
                   : "r"(base), "r"(idx), "r"(out)
                   : "rax", "xmm0", "xmm1", "k1", "memory");
}

int main(void) {
  if (!has_avx512()) {
    atomic_puts("AVX-512 not supported, skipping test");
    atomic_puts("EXIT-SUCCESS");
    return 0;
  }

  unsigned int eax, ebx, ecx, edx;
  __cpuid_count(0xd, 5, eax, ebx, ecx, edx);
  opmask_offset = ebx;

  size_t page_size = sysconf(_SC_PAGESIZE);
  size_t len = NPAGES * page_size;
  char* region = mmap(NULL, len, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  test_assert(region != MAP_FAILED);
  madvise(region, len, MADV_NOHUGEPAGE);

  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_sigaction = handler;
  sa.sa_flags = SA_SIGINFO | SA_RESTART;
  test_assert(0 == sigaction(SIGALRM, &sa, NULL));
  struct itimerval timer = { { 0, 200 }, { 0, 200 } };
  test_assert(0 == setitimer(ITIMER_REAL, &timer, NULL));

  int idx[16];
  for (int i = 0; i < 16; ++i) {
    idx[i] = i * (page_size / sizeof(int));
  }
  int rounds;
  for (rounds = 0; rounds < MAX_ROUNDS &&
       (interrupted_scatter < MIN_INTERRUPTED ||
        interrupted_gather < MIN_INTERRUPTED); ++rounds) {
    /* Drop all the pages so that every element faults again */
    test_assert(0 == madvise(region, len, MADV_DONTNEED));
    for (size_t pos = 0; pos + 16 <= NPAGES; pos += 16) {
      int* base = (int*)(region + pos * page_size);
      int vals[16] __attribute__((aligned(64)));
      int out[16] __attribute__((aligned(64)));
      if (rounds % 2) {
        gather(base, idx, out);
        for (int i = 0; i < 16; ++i) {
          test_assert(out[i] == 0);
        }
      } else {
        for (int i = 0; i < 16; ++i) {
          vals[i] = rounds * NPAGES + pos + i + 1;
        }
        scatter(base, idx, vals);
        for (int i = 0; i < 16; ++i) {
          test_assert(base[idx[i]] == vals[i]);
        }
      }
    }
  }

  struct itimerval stop = { { 0, 0 }, { 0, 0 } };
  test_assert(0 == setitimer(ITIMER_REAL, &stop, NULL));
  atomic_printf("%d rounds, interrupted %d scatters and %d gathers\n",
                rounds, interrupted_scatter, interrupted_gather);
  atomic_puts("EXIT-SUCCESS");
  return 0;
}

#else

int main(void) {
  atomic_puts("EXIT-SUCCESS");
  return 0;
}

#endif
