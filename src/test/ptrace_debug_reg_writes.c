/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"
#include "ptrace_util.h"

/* A ptracer's writes to its tracee's debug registers must get the kernel's
   results, and the watchpoint the ptracer arms before them must still trap,
   also in replay. */

static volatile unsigned char watched;

static pid_t child;

#if defined(__i386__) || defined(__x86_64__)
static long poke_debug_reg(int i, uintptr_t value) {
  return ptrace(PTRACE_POKEUSER, child, (void*)x86_debug_reg_offset(i),
                (void*)value);
}

static void write_debug_regs(void) {
  uintptr_t dr7 = ptrace_peek_x86_debug_reg(child, 7);
  /* DR4 and DR5 don't exist */
  test_assert(-1 == poke_debug_reg(4, 0) && errno == EIO);
  test_assert(-1 == poke_debug_reg(5, 0) && errno == EIO);
  /* An I/O breakpoint in slot 0 */
  test_assert(-1 == poke_debug_reg(7, dr7 | 1 | 0x2UL << 16) &&
              errno == EINVAL);
  /* A 4-byte write watchpoint at an unaligned address in slot 0 */
  test_assert(0 == poke_debug_reg(0, (uintptr_t)&watched | 1));
  test_assert(-1 == poke_debug_reg(7, dr7 | 1 | 0xdUL << 16) &&
              errno == EINVAL);
}
#elif defined(__aarch64__)
static void write_debug_regs(void) {
  struct hw_debug_state state;
  int n = ptrace_hw_slots(child, HW_WRITE);
  ptrace_get_hw_state(child, NT_ARM_HW_WATCH, &state);
  /* Slot 0 only. Slot 1 keeps its watchpoint. */
  test_assert(0 == ptrace_set_hw_state(child, NT_ARM_HW_WATCH, &state,
                                       HW_STATE_LEN(1)));
  /* No slot */
  test_assert(0 == ptrace_set_hw_state(child, NT_ARM_HW_WATCH, &state, 4));
  /* A length that isn't a multiple of 4 */
  test_assert(-1 == ptrace_set_hw_state(child, NT_ARM_HW_WATCH, &state,
                                        HW_STATE_LEN(1) + 2) &&
              errno == EINVAL);
  /* One slot more than the hardware has */
  if (n < 16) {
    test_assert(-1 == ptrace_set_hw_state(child, NT_ARM_HW_WATCH, &state,
                                          HW_STATE_LEN(n + 1)) &&
                errno == ENOSPC);
  }
  /* A byte mask with a gap in slot 0 */
  state.regs[0].ctrl = HW_CTRL(2, 0x5);
  test_assert(-1 == ptrace_set_hw_state(child, NT_ARM_HW_WATCH, &state,
                                        HW_STATE_LEN(1)) &&
              errno == EINVAL);
  /* A store type in execute breakpoint slot 0 */
  ptrace_get_hw_state(child, NT_ARM_HW_BREAK, &state);
  state.regs[0].ctrl = HW_CTRL(2, 0xf);
  test_assert(-1 == ptrace_set_hw_state(child, NT_ARM_HW_BREAK, &state,
                                        HW_STATE_LEN(1)) &&
              errno == EINVAL);
}
#endif

int main(void) {
  int status;
  int pipe_fds[2];

  test_assert(0 == pipe(pipe_fds));
  child = fork();
  test_assert(child >= 0);
  if (!child) {
    char ch;
    test_assert(1 == read(pipe_fds[0], &ch, 1));
    watched = 1;
    return 77;
  }
  test_assert(child > 1);

  test_assert(0 == ptrace(PTRACE_ATTACH, child, NULL, NULL));
  test_assert(child == waitpid(child, &status, 0));
  test_assert(status == ((SIGSTOP << 8) | 0x7f));
  if (ptrace_hw_slots(child, HW_WRITE) < 2) {
    atomic_puts("Not enough hardware watchpoint slots, skipping test");
    test_assert(0 == kill(child, SIGKILL));
    atomic_puts("EXIT-SUCCESS");
    return 0;
  }
  test_assert(1 == write(pipe_fds[1], "x", 1));

  ptrace_set_hw_slot(child, 1, HW_WRITE, (uintptr_t)&watched, 1);
  write_debug_regs();

  test_assert(0 == ptrace(PTRACE_CONT, child, NULL, NULL));
  test_assert(child == waitpid(child, &status, 0));
  test_assert(status == ((SIGTRAP << 8) | 0x7f));
  ptrace_clear_hw_slots(child);
  test_assert(0 == ptrace(PTRACE_CONT, child, NULL, NULL));
  test_assert(child == waitpid(child, &status, 0));
  test_assert(WIFEXITED(status) && WEXITSTATUS(status) == 77);

  atomic_puts("EXIT-SUCCESS");
  return 0;
}
