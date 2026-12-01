/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

/* RCPPS, RSQRTPS, RCPSS, RSQRTSS and their VEX forms with memory source
   operands addressed through R8-R11 or RIP-relative, each compared with the
   same instruction on a register source operand holding the same value. The
   results are approximations that differ between CPU vendors, so only
   whether they are equal reaches the general-purpose registers. */

#if defined(__x86_64__)

static const float input[8] __attribute__((aligned(32))) = {
  1.5f, 3.0f, 0.1f, 1234.5f, 7.25f, 0.003f, 42.0f, 65536.5f
};
static const float init[8] __attribute__((aligned(32))) = {
  -1.0f, -2.0f, -3.0f, -4.0f, -5.0f, -6.0f, -7.0f, -8.0f
};
static float rip_input[8] __attribute__((aligned(32), used)) = {
  1.5f, 3.0f, 0.1f, 1234.5f, 7.25f, 0.003f, 42.0f, 65536.5f
};

/* Each SETUP makes the corresponding MEM address %[in]. */
#define SETUP_R8 "mov %[in], %%r8\n\t"
#define MEM_R8 "(%%r8)"
#define SETUP_R9 "mov %[in], %%r9\n\t"
#define MEM_R9 "(%%r9)"
#define SETUP_R10 "lea -64(%[in]), %%r10\n\t"
#define MEM_R10 "64(%%r10)"
#define SETUP_R11 "lea 16(%[in]), %%r11\n\t"
#define MEM_R11 "-16(%%r11)"
#define SETUP_INDEX_R8 "mov %[in], %%r8\n\t"
#define MEM_INDEX_R8 "0(,%%r8,1)"
#define SETUP_INDEX_R9 "lea -8(%[in]), %%rax\n\tmov $4, %%r9\n\t"
#define MEM_INDEX_R9 "(%%rax,%%r9,2)"
#define SETUP_R8_INDEX_R9 "lea -32(%[in]), %%r8\n\tmov $8, %%r9\n\t"
#define MEM_R8_INDEX_R9 "(%%r8,%%r9,4)"
#define SETUP_R10_INDEX_R11 "lea -48(%[in]), %%r10\n\tmov $16, %%r11\n\t"
#define MEM_R10_INDEX_R11 "16(%%r10,%%r11,2)"
#define SETUP_R11_INDEX_R10 "lea -64(%[in]), %%r11\n\tmov $8, %%r10\n\t"
#define MEM_R11_INDEX_R10 "(%%r11,%%r10,8)"
#define SETUP_RIP ""
#define MEM_RIP "rip_input(%%rip)"

#define CLOBBERS "rax", "r8", "r9", "r10", "r11", "xmm1", "xmm2", "xmm3",    \
    "xmm4", "memory"

/* Returns 0xf if INSN gives the same result with a register and with a
   memory source operand. */
#define CHECK_SSE(insn, merge, setup, mem, src)                              \
  ({                                                                         \
    int mask;                                                                \
    __asm__ __volatile__(setup                                               \
                         "movups (%[init]), %%xmm1\n\t"                      \
                         "movups (%[in]), %%xmm2\n\t"                        \
                         insn " %%xmm2, %%xmm1\n\t"                          \
                         "movups (%[init]), %%xmm3\n\t"                      \
                         insn " " mem ", %%xmm3\n\t"                         \
                         "pcmpeqd %%xmm1, %%xmm3\n\t"                        \
                         "movmskps %%xmm3, %[mask]\n\t"                      \
                         "pxor %%xmm1, %%xmm1\n\t"                           \
                         "pxor %%xmm3, %%xmm3\n\t"                           \
                         : [mask] "=&r"(mask)                                \
                         : [in] "r"(src), [init] "r"(init)                   \
                         : CLOBBERS);                                        \
    mask;                                                                    \
  })

/* The same for a VEX instruction with an XMM destination. MERGE is empty,
   or for the scalar forms, the operand that the upper bits come from. */
#define CHECK_VEX(insn, merge, setup, mem, src)                              \
  ({                                                                         \
    int mask;                                                                \
    __asm__ __volatile__(setup                                               \
                         "vmovups (%[init]), %%xmm4\n\t"                     \
                         "vmovups 16(%[init]), %%xmm1\n\t"                   \
                         "vmovups (%[in]), %%xmm2\n\t"                       \
                         insn " %%xmm2, " merge "%%xmm1\n\t"                 \
                         "vmovups 16(%[init]), %%xmm3\n\t"                   \
                         insn " " mem ", " merge "%%xmm3\n\t"                \
                         "vpcmpeqd %%xmm1, %%xmm3, %%xmm3\n\t"               \
                         "vmovmskps %%xmm3, %[mask]\n\t"                     \
                         "vpxor %%xmm1, %%xmm1, %%xmm1\n\t"                  \
                         "vpxor %%xmm3, %%xmm3, %%xmm3\n\t"                  \
                         : [mask] "=&r"(mask)                                \
                         : [in] "r"(src), [init] "r"(init)                   \
                         : CLOBBERS);                                        \
    mask;                                                                    \
  })

/* The same for a VEX instruction with a YMM destination. Returns 1 if the
   results are equal. */
#define CHECK_YMM(insn, merge, setup, mem, src)                              \
  ({                                                                         \
    int equal;                                                               \
    __asm__ __volatile__(setup                                               \
                         "vmovups (%[init]), %%ymm1\n\t"                     \
                         "vmovups (%[in]), %%ymm2\n\t"                       \
                         insn " %%ymm2, %%ymm1\n\t"                          \
                         "vmovups (%[init]), %%ymm3\n\t"                     \
                         insn " " mem ", %%ymm3\n\t"                         \
                         "vxorps %%ymm1, %%ymm3, %%ymm3\n\t"                 \
                         "xor %[equal], %[equal]\n\t"                        \
                         "vptest %%ymm3, %%ymm3\n\t"                         \
                         "setz %b[equal]\n\t"                                \
                         "vzeroupper\n\t"                                    \
                         : [equal] "=&r"(equal)                              \
                         : [in] "r"(src), [init] "r"(init)                   \
                         : CLOBBERS);                                        \
    equal;                                                                   \
  })

#define CHECK_ALL_OPERANDS(check, insn, merge, ok)                           \
  do {                                                                       \
    test_assert(check(insn, merge, SETUP_R8, MEM_R8, input) == ok);          \
    test_assert(check(insn, merge, SETUP_R9, MEM_R9, input) == ok);          \
    test_assert(check(insn, merge, SETUP_R10, MEM_R10, input) == ok);        \
    test_assert(check(insn, merge, SETUP_R11, MEM_R11, input) == ok);        \
    test_assert(check(insn, merge, SETUP_INDEX_R8, MEM_INDEX_R8, input) ==   \
                ok);                                                         \
    test_assert(check(insn, merge, SETUP_INDEX_R9, MEM_INDEX_R9, input) ==   \
                ok);                                                         \
    test_assert(check(insn, merge, SETUP_R8_INDEX_R9, MEM_R8_INDEX_R9,       \
                      input) == ok);                                         \
    test_assert(check(insn, merge, SETUP_R10_INDEX_R11, MEM_R10_INDEX_R11,   \
                      input) == ok);                                         \
    test_assert(check(insn, merge, SETUP_R11_INDEX_R10, MEM_R11_INDEX_R10,   \
                      input) == ok);                                         \
    test_assert(check(insn, merge, SETUP_RIP, MEM_RIP, rip_input) == ok);    \
  } while (0)

int main(void) {
  int i;

  /* Run each translation more than once. */
  for (i = 0; i < 3; ++i) {
    CHECK_ALL_OPERANDS(CHECK_SSE, "rcpps", "", 0xf);
    CHECK_ALL_OPERANDS(CHECK_SSE, "rsqrtps", "", 0xf);
    CHECK_ALL_OPERANDS(CHECK_SSE, "rcpss", "", 0xf);
    CHECK_ALL_OPERANDS(CHECK_SSE, "rsqrtss", "", 0xf);
  }

  if (__builtin_cpu_supports("avx")) {
    for (i = 0; i < 3; ++i) {
      CHECK_ALL_OPERANDS(CHECK_VEX, "vrcpps", "", 0xf);
      CHECK_ALL_OPERANDS(CHECK_VEX, "vrsqrtps", "", 0xf);
      CHECK_ALL_OPERANDS(CHECK_VEX, "vrcpss", "%%xmm4, ", 0xf);
      CHECK_ALL_OPERANDS(CHECK_VEX, "vrsqrtss", "%%xmm4, ", 0xf);
      CHECK_ALL_OPERANDS(CHECK_YMM, "vrcpps", "", 1);
      CHECK_ALL_OPERANDS(CHECK_YMM, "vrsqrtps", "", 1);
    }
  }

  atomic_puts("EXIT-SUCCESS");
  return 0;
}

#else

int main(void) {
  atomic_puts("EXIT-SUCCESS");
  return 0;
}

#endif
