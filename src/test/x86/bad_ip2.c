/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

static void sighandler(int sig, siginfo_t* si,
                       __attribute__((unused)) void* utp) {
  test_assert(SIGSEGV == sig);
  test_assert(si->si_addr == (void*)0x0);

  atomic_puts("EXIT-SUCCESS");
  _exit(0);
}

int main(void) {
  struct sigaction act;

  act.sa_sigaction = sighandler;
  sigemptyset(&act.sa_mask);
  act.sa_flags = SA_SIGINFO;
  sigaction(SIGSEGV, &act, NULL);

#ifdef __x86_64__
  __asm__ __volatile__("call *%%rax" ::"a"(0));
#else
  __asm__ __volatile__("call *%%eax" ::"a"(0));
#endif
  return 0;
}
