/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

#include <sys/auxv.h>
#include <sys/prctl.h>

#ifndef PR_SVE_GET_VL
#define PR_SVE_GET_VL 51
#endif
#ifndef PR_SME_GET_VL
#define PR_SME_GET_VL 64
#endif

#define RR_HWCAP_CPUID (1UL << 11)
#define RR_HWCAP_SVE (1UL << 22)
#define RR_HWCAP2_SVE2 (1UL << 1)
#define RR_HWCAP2_SME (1UL << 23)

/* rr hides SVE and SME from the tracee, and HWCAP_CPUID along with them
   since the ID registers would still show these extensions. */
int main(void) {
  unsigned long hwcap = getauxval(AT_HWCAP);
  unsigned long hwcap2 = getauxval(AT_HWCAP2);
  int ret;

  test_assert(!(hwcap & (RR_HWCAP_CPUID | RR_HWCAP_SVE)));
  test_assert(!(hwcap2 & (RR_HWCAP2_SVE2 | RR_HWCAP2_SME)));

  ret = prctl(PR_SVE_GET_VL);
  test_assert(ret == -1 && errno == EINVAL);
  ret = prctl(PR_SME_GET_VL);
  test_assert(ret == -1 && errno == EINVAL);

  atomic_puts("EXIT-SUCCESS");
  return 0;
}
