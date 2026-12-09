/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"
#include "ptrace_util.h"

/* A ptracer arms hardware breakpoints and watchpoints in its tracee. rr
   records their SIGTRAPs as deterministic signals, which replay must find
   again at the same points. The tracee runs one phase of code per
   configuration and raises SIGUSR1 at the end of each phase. */

#if defined(__i386__) || defined(__x86_64__)
static const char phases[] = "abcdh";
/* The number of SIGTRAPs the parent expects in each phase */
static const int expected_traps[] = { 3, 3, 1, 2, 2 };
#else
static const char phases[] = "abcd";
static const int expected_traps[] = { 3, 3, 1, 2 };
#endif

static volatile unsigned char watch_b;
static volatile uint32_t watch_c = 1234;
static volatile unsigned char watch_d;

static int __attribute__((noinline)) exec_target(int x) { return x * 3 + 1; }

static int __attribute__((noinline)) exec_target2(int x) { return x + 7; }

#if defined(__i386__) || defined(__x86_64__)
#define DR_STEP 0x4000

static unsigned char watch_h;
extern char h_store[];
extern char h_after[];
#endif

static int __attribute__((noinline)) run_phase(char phase, int acc) {
  int i;
  switch (phase) {
    case 'a':
      /* An execute breakpoint on a function called three times */
      for (i = 0; i < 3; ++i) {
        acc = exec_target(acc);
      }
      break;
    case 'b':
      /* A write watchpoint written three times */
      for (i = 0; i < 3; ++i) {
        watch_b = (unsigned char)(acc + i);
        acc += watch_b;
      }
      break;
    case 'c':
      /* A read/write watchpoint, read */
      acc += watch_c;
      break;
    case 'd':
      /* A write watchpoint and an execute breakpoint at once */
      watch_d = 9;
      acc = exec_target2(acc) + watch_d;
      break;
#if defined(__i386__) || defined(__x86_64__)
    case 'h':
      /* An execute breakpoint, then a singlestep onto a store to a watched
         byte */
      __asm__ __volatile__(".globl h_store\n\t"
                           "h_store:\n\t"
                           "movb $5,%0\n\t"
                           ".globl h_after\n\t"
                           "h_after:\n\t"
                           "nop\n\t"
                           : "=m"(watch_h)
                           :
                           : "memory");
      acc += watch_h;
      break;
#endif
  }
  return acc;
}

static pid_t child;

static void arm(char phase) {
  ptrace_clear_hw_slots(child);
  switch (phase) {
    case 'a':
      ptrace_set_hw_slot(child, 0, HW_EXEC, (uintptr_t)exec_target, 1);
      break;
    case 'b':
      ptrace_set_hw_slot(child, 0, HW_WRITE, (uintptr_t)&watch_b, 1);
      break;
    case 'c':
      ptrace_set_hw_slot(child, 0, HW_RW, (uintptr_t)&watch_c, 4);
      break;
    case 'd':
      ptrace_set_hw_slot(child, 1, HW_EXEC, (uintptr_t)exec_target2, 1);
      ptrace_set_hw_slot(child, 2, HW_WRITE, (uintptr_t)&watch_d, 1);
      break;
#if defined(__i386__) || defined(__x86_64__)
    case 'h':
      ptrace_set_hw_slot(child, 0, HW_EXEC, (uintptr_t)h_store, 1);
      break;
#endif
  }
}

static void check_trap(char phase, int trap, uintptr_t ip, int code,
                       unsigned slots) {
  test_assert(code == (phase == 'h' && trap == 1 ? TRAP_TRACE : TRAP_HWBKPT));
  switch (phase) {
    case 'a':
      test_assert(slots == 0x1 && ip == (uintptr_t)exec_target);
      break;
    case 'd':
      if (trap == 0) {
        test_assert(slots == 0x4);
      } else {
        test_assert(slots == 0x2 && ip == (uintptr_t)exec_target2);
      }
      break;
#if defined(__i386__) || defined(__x86_64__)
    case 'h':
      test_assert(slots == 0x1);
      test_assert(ip == (uintptr_t)(trap == 0 ? h_store : h_after));
      break;
#endif
    default:
      test_assert(slots == 0x1);
      break;
  }
}

int main(void) {
  int status;
  int pipe_fds[2];
  const char* phase = phases;
  int traps = 0;

  test_assert(0 == pipe(pipe_fds));

  if (0 == (child = fork())) {
    char ch;
    const char* p;
    int acc = 1;
    test_assert(1 == read(pipe_fds[0], &ch, 1));
    for (p = phases; *p; ++p) {
      acc = run_phase(*p, acc);
      test_assert(0 == raise(SIGUSR1));
    }
    return 77;
  }
  test_assert(child > 1);

  test_assert(0 == ptrace(PTRACE_ATTACH, child, NULL, NULL));
  test_assert(child == waitpid(child, &status, 0));
  test_assert(status == ((SIGSTOP << 8) | 0x7f));
  if (ptrace_hw_slots(child, HW_EXEC) < 2 ||
      ptrace_hw_slots(child, HW_WRITE) < 3) {
    atomic_puts("Not enough hardware breakpoint slots, skipping test");
    test_assert(0 == kill(child, SIGKILL));
    atomic_puts("EXIT-SUCCESS");
    return 0;
  }
  test_assert(1 == write(pipe_fds[1], "x", 1));

  arm(*phase);
  test_assert(0 == ptrace(PTRACE_CONT, child, NULL, NULL));
  while (1) {
    struct user_regs_struct regs;
    siginfo_t si;
    unsigned slots;

    test_assert(child == waitpid(child, &status, 0));
    if (WIFEXITED(status)) {
      test_assert(WEXITSTATUS(status) == 77);
      break;
    }
    test_assert(WIFSTOPPED(status));
    if (WSTOPSIG(status) == SIGUSR1) {
      test_assert(traps == expected_traps[phase - phases]);
      atomic_printf("phase %c: %d traps\n", *phase, traps);
      ptrace_clear_hw_slots(child);
      traps = 0;
      ++phase;
      if (*phase) {
        arm(*phase);
      }
      test_assert(0 == ptrace(PTRACE_CONT, child, NULL, NULL));
      continue;
    }

    test_assert(WSTOPSIG(status) == SIGTRAP);
    test_assert(*phase);
    ptrace_getregs(child, &regs);
    test_assert(0 == ptrace(PTRACE_GETSIGINFO, child, NULL, &si));
    test_assert(si.si_signo == SIGTRAP);
#if defined(__i386__) || defined(__x86_64__)
    if (*phase == 'h' && traps == 1) {
      test_assert(ptrace_peek_x86_debug_reg(child, 6) & DR_STEP);
    }
#endif
    slots = ptrace_hw_trap_slots(child, &si);
    check_trap(*phase, traps, regs.IP, si.si_code, slots);
    ++traps;

#if defined(__i386__) || defined(__x86_64__)
    if (*phase == 'h' && traps == 1) {
      /* Watch the byte the instruction at the breakpoint stores to and
         singlestep over it */
      ptrace_set_hw_slot(child, 0, HW_WRITE, (uintptr_t)&watch_h, 1);
      test_assert(0 == ptrace(PTRACE_SINGLESTEP, child, NULL, NULL));
      continue;
    }
#endif
    ptrace_cont_past_hw_trap(child);
  }
  test_assert(!*phase);

  atomic_puts("EXIT-SUCCESS");
  return 0;
}
