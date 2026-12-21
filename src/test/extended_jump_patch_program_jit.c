/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

/* The program has a GDB JIT interface of its own. Because of a gdb bug, gdb
   uses the program's __jit_debug_descriptor for librrpreload's symbol too, and
   rr has to work around that. */
struct jit_code_entry;

struct jit_descriptor {
  uint32_t version;
  uint32_t action_flag;
  struct jit_code_entry* relevant_entry;
  struct jit_code_entry* first_entry;
};

struct jit_descriptor __jit_debug_descriptor = { 1, 0, NULL, NULL };

void __attribute__((noinline)) __jit_debug_register_code(void) {
  __asm__ __volatile__("" ::: "memory");
}

static void breakpoint(void) {}

int main(void) {
  __jit_debug_register_code();
  /* rr patches the syscall instruction in syscall() at its first use. */
  syscall(SYS_getpid);
  breakpoint();
  /* The debugger steps from here into the extended jump patch. */
  syscall(SYS_getpid);
  atomic_puts("EXIT-SUCCESS");
  return 0;
}
