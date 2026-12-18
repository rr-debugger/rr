/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

/* copy_file_range() into a file changes what its MAP_SHARED mapping reads,
   and rr monitors the file because of that mapping. We print what we read
   through the mapping, so a replay that reads other bytes produces other
   output. */

#define EXPECTED "copied by copy_file_range"

static ssize_t copy_file_range_syscall(int fd_in, loff_t* off_in, int fd_out,
                                       loff_t* off_out, size_t len) {
  return syscall(RR_copy_file_range, fd_in, off_in, fd_out, off_out, len, 0);
}

int main(void) {
  size_t page_size = sysconf(_SC_PAGESIZE);
  size_t len = sizeof(EXPECTED) - 1;
  loff_t in_off = 0;
  loff_t out_off = page_size / 2;
  char* p;
  ssize_t ret;

  int src_fd = open("temp_src", O_CREAT | O_EXCL | O_RDWR, 0600);
  test_assert(src_fd >= 0);
  test_assert(0 == unlink("temp_src"));
  test_assert((ssize_t)len == write(src_fd, EXPECTED, len));
  test_assert(0 == lseek(src_fd, 0, SEEK_SET));

  int fd = open("temp", O_CREAT | O_EXCL | O_RDWR, 0600);
  test_assert(fd >= 0);
  test_assert(0 == unlink("temp"));
  test_assert(0 == ftruncate(fd, page_size));
  p = mmap(NULL, page_size, PROT_READ, MAP_SHARED, fd, 0);
  test_assert(p != MAP_FAILED);

  /* Copy at both files' positions. */
  ret = copy_file_range_syscall(src_fd, NULL, fd, NULL, len);
  if (ret < 0) {
    test_assert(errno == ENOSYS);
    atomic_puts("copy_file_range not supported, skipping test");
    atomic_puts("EXIT-SUCCESS");
    return 0;
  }
  test_assert((size_t)ret == len);
  test_assert((off_t)len == lseek(fd, 0, SEEK_CUR));

  /* Copy at explicit offsets. */
  ret = copy_file_range_syscall(src_fd, &in_off, fd, &out_off, len);
  test_assert((size_t)ret == len);
  test_assert(in_off == (loff_t)len);
  test_assert(out_off == (loff_t)(page_size / 2 + len));

  atomic_printf("at position: %.*s\n", (int)len, p);
  atomic_printf("at offset: %.*s\n", (int)len, p + page_size / 2);
  test_assert(0 == memcmp(p, EXPECTED, len));
  test_assert(0 == memcmp(p + page_size / 2, EXPECTED, len));

  atomic_puts("EXIT-SUCCESS");
  return 0;
}
