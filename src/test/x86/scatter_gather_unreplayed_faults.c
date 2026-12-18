/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

#ifdef __x86_64__
#include <cpuid.h>
#endif

/* A gather/scatter can only be interrupted partway through when one of its
   elements faults. Here the faults happen during recording but not during
   replay: before the scatters we write-protect every page with
   /proc/self/clear_refs, and before the gathers we drop the file pages they
   read with MADV_PAGEOUT. Neither of those is redone during replay, so
   replay can't reach the recorded point in the instruction by
   single-stepping it and has to do the recorded elements itself. */

#ifdef __x86_64__

#define NPAGES 4096
/* Elements are a fault-around window (16 pages) apart, so each one faults */
#define STRIDE_PAGES 16
#define MIN_INTERRUPTED 20
#define MAX_ROUNDS 300

extern char scatter_insn[], gather_insn[], gather_avx2_insn[];
static size_t opmask_offset;
static size_t ymm_hi_offset;
static volatile int interrupted_scatter;
static volatile int interrupted_gather;
static volatile int interrupted_gather_avx2;

static int xcr0_has(uint32_t bits) {
  unsigned int eax, ebx, ecx, edx;
  __cpuid_count(1, 0, eax, ebx, ecx, edx);
  if (!(ecx & (1 << 27))) { /* OSXSAVE */
    return 0;
  }
  uint32_t xcr0_lo, xcr0_hi;
  __asm__ volatile("xgetbv" : "=a"(xcr0_lo), "=d"(xcr0_hi) : "c"(0));
  return (xcr0_lo & bits) == bits;
}

static int has_avx2(void) {
  unsigned int eax, ebx, ecx, edx;
  __cpuid_count(7, 0, eax, ebx, ecx, edx);
  /* SSE, AVX */
  return (ebx & (1 << 5)) && xcr0_has(0x6);
}

static int has_avx512(void) {
  unsigned int eax, ebx, ecx, edx;
  __cpuid_count(7, 0, eax, ebx, ecx, edx);
  /* opmask, ZMM_Hi256, Hi16_ZMM */
  return (ebx & (1 << 16)) && xcr0_has(0xe6);
}

static void handler(__attribute__((unused)) int sig,
                    __attribute__((unused)) siginfo_t* si, void* p) {
  ucontext_t* uc = p;
  char* ip = (char*)uc->uc_mcontext.gregs[REG_RIP];
  uint8_t* xsave = (uint8_t*)uc->uc_mcontext.fpregs;
  uint64_t xstate_bv = *(uint64_t*)(xsave + 512);
  if (ip == scatter_insn || ip == gather_insn) {
    uint64_t k1 = (xstate_bv & (1 << 5)) ?
        *(uint64_t*)(xsave + opmask_offset + 8) : 0;
    if (k1 == 0 || k1 == 0xffff) {
      /* Not started, or already done */
      return;
    }
    if (ip == scatter_insn) {
      ++interrupted_scatter;
    } else {
      ++interrupted_gather;
    }
  } else if (ip == gather_avx2_insn) {
    /* The mask is ymm2. Count the elements not done yet. */
    int left = 0;
    for (int i = 0; i < 8; ++i) {
      uint32_t v;
      if (i < 4) {
        v = uc->uc_mcontext.fpregs->_xmm[2].element[i];
      } else if (xstate_bv & (1 << 2)) {
        v = *(uint32_t*)(xsave + ymm_hi_offset + 2 * 16 + (i - 4) * 4);
      } else {
        v = 0;
      }
      left += v >> 31;
    }
    if (left > 0 && left < 8) {
      ++interrupted_gather_avx2;
    }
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

__attribute__((target("avx2")))
static void gather_avx2(const int* base, const int* idx, int* out) {
  __asm__ volatile("vmovdqu (%1), %%ymm0\n\t"
                   "vpcmpeqd %%ymm1, %%ymm1, %%ymm1\n\t"
                   "vpcmpeqd %%ymm2, %%ymm2, %%ymm2\n\t"
                   ".globl gather_avx2_insn\n\t"
                   "gather_avx2_insn:\n\t"
                   "vpgatherdd %%ymm2, (%0,%%ymm0,4), %%ymm1\n\t"
                   "vmovdqu %%ymm1, (%2)\n\t"
                   :
                   : "r"(base), "r"(idx), "r"(out)
                   : "xmm0", "xmm1", "xmm2", "memory");
}

static int file_value(size_t page) { return page * 7 + 1; }

int main(void) {
  int avx2 = has_avx2();
  int avx512 = has_avx512();
  if (!avx2 && !avx512) {
    atomic_puts("AVX2 not supported, skipping test");
    atomic_puts("EXIT-SUCCESS");
    return 0;
  }

  unsigned int eax, ebx, ecx, edx;
  __cpuid_count(0xd, 5, eax, ebx, ecx, edx);
  opmask_offset = ebx;
  __cpuid_count(0xd, 2, eax, ebx, ecx, edx);
  ymm_hi_offset = ebx;

  size_t page_size = sysconf(_SC_PAGESIZE);
  size_t len = NPAGES * page_size;
  size_t page_ints = page_size / sizeof(int);

  /* Pages for the scatters, all present */
  char* region = mmap(NULL, len, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  test_assert(region != MAP_FAILED);
  madvise(region, len, MADV_NOHUGEPAGE);
  memset(region, 0, len);
  int clear_refs_fd = -1;
  if (avx512) {
    clear_refs_fd = open("/proc/self/clear_refs", O_WRONLY);
    if (clear_refs_fd >= 0 && write(clear_refs_fd, "4", 1) != 1) {
      /* No soft-dirty tracking */
      close(clear_refs_fd);
      clear_refs_fd = -1;
    }
  }

  /* Pages for the gathers, from a clean file so MADV_PAGEOUT drops them */
  const char* file_name = "scatter_gather_unreplayed_faults.tmp";
  int fd = open(file_name, O_RDWR | O_CREAT | O_TRUNC, 0600);
  test_assert(fd >= 0);
  for (size_t p = 0; p < NPAGES; ++p) {
    int v = file_value(p);
    test_assert(sizeof(v) == pwrite(fd, &v, sizeof(v), p * page_size));
  }
  test_assert(0 == ftruncate(fd, len));
  test_assert(0 == fsync(fd));
  const char* file_region = mmap(NULL, len, PROT_READ, MAP_PRIVATE, fd, 0);
  test_assert(file_region != MAP_FAILED);
  test_assert(0 == close(fd));
  test_assert(0 == unlink(file_name));
  int pageout = madvise((void*)file_region, len, MADV_PAGEOUT) == 0;

  int do_scatter = clear_refs_fd >= 0;
  int do_gather = avx512 && pageout;
  int do_gather_avx2 = avx2 && pageout;
  if (!do_scatter && !do_gather && !do_gather_avx2) {
    atomic_puts("No clear_refs or MADV_PAGEOUT, skipping test");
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

  int scatter_idx[16];
  int gather_idx[16];
  for (int i = 0; i < 16; ++i) {
    scatter_idx[i] = i * page_ints;
    gather_idx[i] = i * STRIDE_PAGES * page_ints;
  }
  size_t gather_span = 16 * STRIDE_PAGES;
  int rounds;
  for (rounds = 0; rounds < MAX_ROUNDS &&
       ((do_scatter && interrupted_scatter < MIN_INTERRUPTED) ||
        (do_gather && interrupted_gather < MIN_INTERRUPTED) ||
        (do_gather_avx2 && interrupted_gather_avx2 < MIN_INTERRUPTED));
       ++rounds) {
    int kind = rounds % 3;
    if (kind == 0 && do_scatter) {
      /* Write-protect every page so each element faults */
      test_assert(1 == pwrite(clear_refs_fd, "4", 1, 0));
      for (size_t pos = 0; pos + 16 <= NPAGES; pos += 16) {
        int* base = (int*)(region + pos * page_size);
        int vals[16] __attribute__((aligned(64)));
        for (int i = 0; i < 16; ++i) {
          vals[i] = rounds * NPAGES + pos + i + 1;
        }
        scatter(base, scatter_idx, vals);
        for (int i = 0; i < 16; ++i) {
          test_assert(base[scatter_idx[i]] == vals[i]);
        }
      }
    } else if ((kind == 1 && do_gather) || (kind == 2 && do_gather_avx2)) {
      /* Drop the file pages so each element faults */
      test_assert(0 == madvise((void*)file_region, len, MADV_PAGEOUT));
      for (size_t pos = 0; pos + gather_span <= NPAGES; pos += gather_span) {
        const int* base = (const int*)(file_region + pos * page_size);
        int out[16] __attribute__((aligned(64)));
        int n = kind == 1 ? 16 : 8;
        if (kind == 1) {
          gather(base, gather_idx, out);
        } else {
          gather_avx2(base, gather_idx, out);
        }
        for (int i = 0; i < n; ++i) {
          test_assert(out[i] == file_value(pos + i * STRIDE_PAGES));
        }
      }
    }
  }

  struct itimerval stop = { { 0, 0 }, { 0, 0 } };
  test_assert(0 == setitimer(ITIMER_REAL, &stop, NULL));
  atomic_printf("%d rounds, interrupted %d scatters, %d AVX-512 gathers "
                "and %d AVX2 gathers\n", rounds, interrupted_scatter,
                interrupted_gather, interrupted_gather_avx2);
  atomic_puts("EXIT-SUCCESS");
  return 0;
}

#else

int main(void) {
  atomic_puts("EXIT-SUCCESS");
  return 0;
}

#endif
