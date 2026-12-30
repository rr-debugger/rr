/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

#ifdef __x86_64__
#include <cpuid.h>
#endif

/* Gathers from file pages dropped with MADV_PAGEOUT (which replay doesn't
   redo) until a timer signal interrupts one partway through. The address
   of one of the elements it had done by then is saved for the debugger
   script, which watches that element for the gather. */

#ifdef __x86_64__

#define NPAGES 4096
/* Elements are a fault-around window (16 pages) apart, so each one faults */
#define STRIDE_PAGES 16
#define MAX_ROUNDS 1000

extern char gather_insn[];
static size_t opmask_offset;
static const char* file_region;
static size_t page_size;
volatile int cur_round;
static const int* volatile cur_base;
volatile int hit_round = -1;
volatile uintptr_t hit_addr;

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
  return (xcr0_lo & 0xe6) == 0xe6;
}

static void handler(__attribute__((unused)) int sig,
                    __attribute__((unused)) siginfo_t* si, void* p) {
  ucontext_t* uc = p;
  if ((char*)uc->uc_mcontext.gregs[REG_RIP] != gather_insn || hit_round >= 0) {
    return;
  }
  uint8_t* xsave = (uint8_t*)uc->uc_mcontext.fpregs;
  uint64_t xstate_bv = *(uint64_t*)(xsave + 512);
  uint64_t k1 = (xstate_bv & (1 << 5)) ?
      *(uint64_t*)(xsave + opmask_offset + 8) : 0;
  if (k1 == 0 || k1 == 0xffff) {
    /* Not started, or already done */
    return;
  }
  /* The lowest element done */
  int done = __builtin_ctzll(~k1 & 0xffff);
  hit_round = cur_round;
  hit_addr = (uintptr_t)cur_base + done * STRIDE_PAGES * page_size;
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

static int file_value(size_t page) { return page * 7 + 1; }

static void __attribute__((noinline)) done(void) {
  atomic_printf("hit round %d\n", hit_round);
}

int main(void) {
  if (!has_avx512()) {
    atomic_puts("AVX-512 not supported, skipping test");
    done();
    atomic_puts("EXIT-SUCCESS");
    return 0;
  }

  unsigned int eax, ebx, ecx, edx;
  __cpuid_count(0xd, 5, eax, ebx, ecx, edx);
  opmask_offset = ebx;

  page_size = sysconf(_SC_PAGESIZE);
  size_t len = NPAGES * page_size;
  const char* file_name = "gather_watch.tmp";
  int fd = open(file_name, O_RDWR | O_CREAT | O_TRUNC, 0600);
  test_assert(fd >= 0);
  for (size_t p = 0; p < NPAGES; ++p) {
    int v = file_value(p);
    test_assert(sizeof(v) == pwrite(fd, &v, sizeof(v), p * page_size));
  }
  test_assert(0 == ftruncate(fd, len));
  test_assert(0 == fsync(fd));
  file_region = mmap(NULL, len, PROT_READ, MAP_PRIVATE, fd, 0);
  test_assert(file_region != MAP_FAILED);
  test_assert(0 == close(fd));
  test_assert(0 == unlink(file_name));
  if (madvise((void*)file_region, len, MADV_PAGEOUT)) {
    atomic_puts("MADV_PAGEOUT not supported, skipping test");
    done();
    atomic_puts("EXIT-SUCCESS");
    return 0;
  }

  struct sigaction sa;
  memset(&sa, 0, sizeof(sa));
  sa.sa_sigaction = handler;
  sa.sa_flags = SA_SIGINFO | SA_RESTART;
  test_assert(0 == sigaction(SIGALRM, &sa, NULL));
  struct itimerval timer = { { 0, 200 }, { 0, 200 } };
  test_assert(0 == setitimer(ITIMER_REAL, &timer, NULL));

  int idx[16];
  for (int i = 0; i < 16; ++i) {
    idx[i] = i * STRIDE_PAGES * (page_size / sizeof(int));
  }
  size_t span = 16 * STRIDE_PAGES;
  /* Rounds start from 1 so the debugger's condition doesn't match before
     the loop, e.g. when the file is mapped */
  for (cur_round = 1; cur_round <= MAX_ROUNDS && hit_round < 0; ++cur_round) {
    test_assert(0 == madvise((void*)file_region, len, MADV_PAGEOUT));
    for (size_t pos = 0; pos + span <= NPAGES && hit_round < 0; pos += span) {
      cur_base = (const int*)(file_region + pos * page_size);
      int out[16] __attribute__((aligned(64)));
      gather(cur_base, idx, out);
      for (int i = 0; i < 16; ++i) {
        test_assert(out[i] == file_value(pos + i * STRIDE_PAGES));
      }
    }
  }

  struct itimerval stop = { { 0, 0 }, { 0, 0 } };
  test_assert(0 == setitimer(ITIMER_REAL, &stop, NULL));
  done();
  atomic_puts("EXIT-SUCCESS");
  return 0;
}

#else

static void __attribute__((noinline)) done(void) {
  atomic_puts("hit round -1");
}

int main(void) {
  done();
  atomic_puts("EXIT-SUCCESS");
  return 0;
}

#endif
