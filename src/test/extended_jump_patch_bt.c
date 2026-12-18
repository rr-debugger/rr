/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

static int fds[2];

static void* reader(__attribute__((unused)) void* p) {
  char c;
  /* With the syscallbuf, this blocks in an extended jump patch. */
  test_assert(1 == read(fds[0], &c, 1));
  return NULL;
}

static void breakpoint(void) {}

int main(void) {
  pthread_t thread;
  test_assert(0 == pipe(fds));
  pthread_create(&thread, NULL, reader, NULL);
  /* Let the reader block in read(). */
  usleep(500000);
  breakpoint();
  test_assert(1 == write(fds[1], "x", 1));
  pthread_join(thread, NULL);
  atomic_puts("EXIT-SUCCESS");
  return 0;
}
