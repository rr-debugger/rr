/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

#ifdef __x86_64__
/* Exercise the two hooks that consume a ret. Keep unrelated branches out
 * of find_syscall_hook's scan window. */
extern long plain_ret(void);
extern long pop_ret(void);
__asm__(".pushsection .text\n"
        ".fill 160,1,0x90\n"
        ".globl plain_ret, plain_site\n"
        ".type plain_ret,@function\n"
        "plain_ret:\n"
        ".cfi_startproc\n"
        "mov $39,%eax\n" /* getpid */
        "plain_site: syscall\n"
        "ret\n"
        ".cfi_endproc\n"
        ".size plain_ret, .-plain_ret\n"
        ".byte 0x66,0x90\n"
        ".fill 16,1,0x90\n"
        ".globl pop_ret, pop_site\n"
        ".type pop_ret,@function\n"
        "pop_ret:\n"
        ".cfi_startproc\n"
        "push %rsi\n"
        ".cfi_adjust_cfa_offset 8\n"
        "push %rdx\n"
        ".cfi_adjust_cfa_offset 8\n"
        "mov $39,%eax\n"
        "pop_site: syscall\n"
        "pop %rdx\n"
        ".cfi_adjust_cfa_offset -8\n"
        "pop %rsi\n"
        ".cfi_adjust_cfa_offset -8\n"
        "ret\n"
        ".cfi_endproc\n"
        ".size pop_ret, .-pop_ret\n"
        ".fill 160,1,0x90\n"
        ".popsection\n");

static void ready(void) {}
#endif

int main(void) {
#ifdef __x86_64__
  /* Patch both sites before setting any breakpoints on them. */
  long pid = plain_ret();
  test_assert(pid > 0 && pop_ret() == pid);
  ready();
  test_assert(plain_ret() == pid);
  test_assert(pop_ret() == pid);
#endif
  atomic_puts("EXIT-SUCCESS");
  return 0;
}
