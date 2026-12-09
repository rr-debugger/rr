/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"
#include "ptrace_util.h"

/* A ptracer arms an execute breakpoint and a write watchpoint in its tracee
   (moving the watchpoint once before the tracee runs).
   ptrace_hw_traps_gdb.py debugs the tracee's replay with gdb breakpoints and
   watchpoints, a checkpoint and reverse execution while they are armed. */

#define ITERATIONS 3

static volatile int ptracer_watched;
static volatile int gdb_watched;

static void __attribute__((noinline)) exec_target(void) {
  __asm__ __volatile__("" ::: "memory");
}

static void __attribute__((noinline)) traps_armed(void) {
  __asm__ __volatile__("" ::: "memory");
}

static void __attribute__((noinline)) between_traps(void) {
  __asm__ __volatile__("" ::: "memory");
}

static void __attribute__((noinline)) traps_done(void) {
  __asm__ __volatile__("" ::: "memory");
}

static void __attribute__((noinline)) slots_armed(void) {
  __asm__ __volatile__("" ::: "memory");
}

int main(void) {
  pid_t child;
  int status;
  int pipe_fds[2];
  int exec_traps = 0;
  int write_traps = 0;

  test_assert(0 == pipe(pipe_fds));

  if (0 == (child = fork())) {
    char ch;
    int i;
    test_assert(1 == read(pipe_fds[0], &ch, 1));
    traps_armed();
    for (i = 0; i < ITERATIONS; ++i) {
      exec_target();
      between_traps();
      ptracer_watched = i;
      gdb_watched = i + 1;
    }
    traps_done();
    return 77;
  }
  test_assert(child > 1);
  atomic_printf("child %d\n", child);

  test_assert(0 == ptrace(PTRACE_ATTACH, child, NULL, NULL));
  test_assert(child == waitpid(child, &status, 0));
  test_assert(status == ((SIGSTOP << 8) | 0x7f));
  if (ptrace_hw_slots(child, HW_EXEC) < 1 ||
      ptrace_hw_slots(child, HW_WRITE) < 2) {
    atomic_puts("Not enough hardware breakpoint slots, skipping test");
    test_assert(0 == kill(child, SIGKILL));
    atomic_puts("EXIT-SUCCESS");
    return 0;
  }

  ptrace_set_hw_slot(child, 0, HW_EXEC, (uintptr_t)exec_target, 1);
  ptrace_set_hw_slot(child, 1, HW_WRITE, (uintptr_t)&gdb_watched, 4);
  slots_armed();
  ptrace_set_hw_slot(child, 1, HW_WRITE, (uintptr_t)&ptracer_watched, 4);
  test_assert(0 == ptrace(PTRACE_CONT, child, NULL, NULL));
  test_assert(1 == write(pipe_fds[1], "x", 1));

  while (1) {
    siginfo_t si;
    unsigned slots;

    test_assert(child == waitpid(child, &status, 0));
    if (WIFEXITED(status)) {
      test_assert(WEXITSTATUS(status) == 77);
      break;
    }
    test_assert(status == ((SIGTRAP << 8) | 0x7f));
    test_assert(0 == ptrace(PTRACE_GETSIGINFO, child, NULL, &si));
    test_assert(si.si_code == TRAP_HWBKPT);
    slots = ptrace_hw_trap_slots(child, &si);
    if (slots == 0x1) {
      ++exec_traps;
    } else {
      test_assert(slots == 0x2);
      ++write_traps;
    }
    ptrace_cont_past_hw_trap(child);
  }
  test_assert(exec_traps == ITERATIONS);
  test_assert(write_traps == ITERATIONS);

  atomic_puts("EXIT-SUCCESS");
  return 0;
}
