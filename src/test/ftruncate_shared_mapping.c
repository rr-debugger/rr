/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

/* Use ftruncate64 in the 32-bit build, so both variants are tested. */
#define _FILE_OFFSET_BITS 64

#include "util.h"
#include <setjmp.h>

/* Check that replay reproduces ftruncate()'s effect on shared mappings. */

static sigjmp_buf jmpbuf;

static void sigbus_handler(__attribute__((unused)) int sig) {
  siglongjmp(jmpbuf, 1);
}

static int sum(const volatile unsigned char* p, size_t len) {
  int total = 0;
  size_t i;
  for (i = 0; i < len; ++i) {
    total += p[i];
  }
  return total;
}

static void test_fd(int fd, const char* what) {
  size_t page_size = sysconf(_SC_PAGESIZE);
  volatile unsigned char* p;
  int faulted;

  test_assert(0 == ftruncate(fd, page_size));
  p = mmap(NULL, 2 * page_size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
  test_assert(p != MAP_FAILED);

  /* Shrink to zero and grow back: the old data is gone. */
  memset((void*)p, 0x5a, page_size);
  test_assert(0 == ftruncate(fd, 0));
  test_assert(0 == ftruncate(fd, page_size));
  atomic_printf("%s: after shrink+grow first=%02x sum=%d\n", what, p[0],
                sum(p, page_size));
  test_assert(p[0] == 0 && sum(p, page_size) == 0);

  /* Shrink into the middle of the page: only the tail is cleared. */
  memset((void*)p, 0x5a, page_size);
  test_assert(0 == ftruncate(fd, 100));
  test_assert(0 == ftruncate(fd, page_size));
  atomic_printf("%s: after partial shrink sum=%d\n", what, sum(p, page_size));
  test_assert(sum(p, page_size) == 100 * 0x5a);

  /* Grow the file after mapping it: the second page becomes accessible. */
  test_assert(0 == ftruncate(fd, 2 * page_size));
  p[page_size] = 0x42;
  atomic_printf("%s: after grow second=%02x\n", what, p[page_size]);
  test_assert(p[page_size] == 0x42);

  /* Shrink: the second page is beyond the end of the file and faults. */
  test_assert(0 == ftruncate(fd, page_size));
  faulted = 0;
  if (sigsetjmp(jmpbuf, 1) == 0) {
    p[page_size] = 0x43;
  } else {
    faulted = 1;
  }
  atomic_printf("%s: access beyond end faulted=%d\n", what, faulted);
  test_assert(faulted);

  test_assert(0 == munmap((void*)p, 2 * page_size));
  test_assert(0 == close(fd));
}

int main(void) {
  int fd;
  struct sigaction sa;

  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = sigbus_handler;
  test_assert(0 == sigaction(SIGBUS, &sa, NULL));

  fd = syscall(RR_memfd_create, "ftruncate_shared_mapping", 0);
  if (fd < 0 && errno == ENOSYS) {
    atomic_puts("SYS_memfd_create not supported on this kernel");
  } else {
    test_assert(fd >= 0);
    test_fd(fd, "memfd");
  }

  fd = open("ftruncate_shared_mapping.tmp", O_RDWR | O_CREAT | O_EXCL, 0600);
  test_assert(fd >= 0);
  test_assert(0 == unlink("ftruncate_shared_mapping.tmp"));
  test_fd(fd, "file");

  atomic_puts("EXIT-SUCCESS");
  return 0;
}
