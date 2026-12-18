/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

static void breakpoint(void) {}

int main(void) {
  /* rr patches the syscall instruction in syscall() at its first use. */
  syscall(SYS_getpid);
  breakpoint();
  /* The debugger steps from here into the extended jump patch. */
  syscall(SYS_getpid);
  atomic_puts("EXIT-SUCCESS");
  return 0;
}
