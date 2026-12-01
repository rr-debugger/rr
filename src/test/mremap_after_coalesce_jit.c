/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

/* Like mremap_after_coalesce, but with code in the first page of the
   mapping, which mremap doesn't cover: run it, mremap the rest of the mapping,
   then change the code and run it again. */

typedef int (*Func)(void);

static void write_function(uint8_t* p, uint32_t value) {
#if defined(__i386__) || defined(__x86_64__)
  p[0] = 0xb8; /* mov $value,%eax */
  memcpy(p + 1, &value, 4);
  p[5] = 0xc3; /* ret */
#else
  uint32_t insns[] = { 0x52800000 | (value << 5), /* mov w0, #value */
                       0xd65f03c0 };              /* ret */
  memcpy(p, insns, sizeof(insns));
#endif
  __builtin___clear_cache((char*)p, (char*)p + 8);
}

int main(void) {
  size_t page_size = sysconf(_SC_PAGESIZE);
  int fd;
  uint8_t* map_addr;
  size_t size;
  long end;
  int i;

  /* Map a file that's (probably) not in a tmpfs, privately and beyond its
     end. During replay, the part beyond the end is an anonymous mapping. */
  fd = open("/bin/ls", O_RDONLY);
  test_assert(fd >= 0);
  end = lseek(fd, 0, SEEK_END);
  test_assert(end > 0);
  size = ceil_page_size(end) + page_size * 2;
  map_addr = (uint8_t*)mmap(NULL, size, PROT_READ | PROT_WRITE | PROT_EXEC,
                            MAP_PRIVATE, fd, 0);
  test_assert(MAP_FAILED != map_addr);

  write_function(map_addr, 1);
  test_assert(((Func)map_addr)() == 1);

  /* Shrink the mapping, starting in its second page. During replay, the
     file-backed part has to become anonymous first, including the first
     page. */
  test_assert(map_addr + page_size ==
              mremap(map_addr + page_size, size - page_size,
                     size - 2 * page_size, 0));

  for (i = 2; i < 5; ++i) {
    test_assert(((Func)map_addr)() == i - 1);
    write_function(map_addr, i);
    test_assert(((Func)map_addr)() == i);
    event_syscall();
  }

  atomic_puts("EXIT-SUCCESS");
  return 0;
}
