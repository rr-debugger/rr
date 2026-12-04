/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

#define NUM_SYSCALLS 50

static void breakpoint(void) {
  int break_here = 1;
  (void)break_here;
}

int main(void) {
  int i;

  for (i = 0; i < NUM_SYSCALLS; ++i) {
    event_syscall();
  }
  breakpoint();
  for (i = 0; i < NUM_SYSCALLS; ++i) {
    event_syscall();
  }
  breakpoint();

  atomic_puts("EXIT-SUCCESS");
  return 0;
}
