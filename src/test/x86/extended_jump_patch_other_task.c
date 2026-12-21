/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

/* Tasks that the debugger isn't continuing create extended jump patches while
   the debugger steps over a blocking syscall instruction. */

#ifdef __x86_64__

/* A syscall instruction that rr can patch. Every use is a new patch. */
#define PATCHABLE_SYSCALL()                                                 \
  do {                                                                      \
    long r;                                                                 \
    __asm__ __volatile__("syscall\n\t"                                      \
                         "cmp $-4095,%%rax\n\t"                             \
                         : "=a"(r)                                          \
                         : "a"(SYS_getppid)                                 \
                         : "rcx", "r11", "cc", "memory");                   \
  } while (0)

static int to_thread[2];
static int from_thread[2];

__attribute__((noinline, used)) static void vfork_child(void) {
  PATCHABLE_SYSCALL();
  PATCHABLE_SYSCALL();
}

/* The child gets its own part of the stack. */
static void do_vfork(void) {
  __asm__ __volatile__("mov %0,%%eax\n\t"
                       ".globl vfork_syscall\n"
                       "vfork_syscall:\n\t"
                       "syscall\n\t"
                       ".globl after_vfork_syscall\n"
                       "after_vfork_syscall:\n\t"
                       "test %%eax,%%eax\n\t"
                       "jnz 1f\n\t"
                       "and $-16,%%rsp\n\t"
                       "sub $4096,%%rsp\n\t"
                       "call vfork_child\n\t"
                       "mov %1,%%eax\n\t"
                       "xor %%edi,%%edi\n\t"
                       "syscall\n"
                       "1:\n\t"
                       :
                       : "i"(SYS_vfork), "i"(SYS_exit)
                       : "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "r8", "r9",
                         "r10", "r11", "cc", "memory");
}

/* rr can't patch this syscall instruction because of what follows it. */
static long blocking_read(int fd, void* buf, size_t size) {
  long r;
  __asm__ __volatile__(".globl read_syscall\n"
                       "read_syscall:\n\t"
                       "syscall\n\t"
                       "lea 0x12345(%%rax),%%rcx\n\t"
                       : "=a"(r)
                       : "a"(SYS_read), "D"(fd), "S"(buf), "d"(size)
                       : "rcx", "r11", "cc", "memory");
  return r;
}

static void* thread_func(__attribute__((unused)) void* p) {
  char c;
  test_assert(1 == read(to_thread[0], &c, 1));
  PATCHABLE_SYSCALL();
  PATCHABLE_SYSCALL();
  test_assert(1 == write(from_thread[1], &c, 1));
  return NULL;
}

int main(void) {
  pthread_t thread;
  char c = 'x';

  do_vfork();

  test_assert(0 == pipe(to_thread));
  test_assert(0 == pipe(from_thread));
  pthread_create(&thread, NULL, thread_func, NULL);
  test_assert(1 == write(to_thread[1], &c, 1));
  test_assert(1 == blocking_read(from_thread[0], &c, 1));
  pthread_join(thread, NULL);

  atomic_puts("EXIT-SUCCESS");
  return 0;
}

#else

int main(void) {
  atomic_puts("EXIT-SUCCESS");
  return 0;
}

#endif
