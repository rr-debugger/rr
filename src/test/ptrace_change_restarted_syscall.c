/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"
#include "util_syscall.h"
#include "ptrace_util.h"

/* A tracer interrupts its child's read() of a pipe with a signal and
   suppresses the signal at the signal-delivery stop, so that the kernel
   restarts the read(). The tracer changes what the restart does:
   - FORK: it makes it fork() (clone(SIGCHLD, 0, ...) on aarch64), which must
     create a process;
   - EXECVE: it makes it execve(NULL, ...), which the child's seccomp filter
     refuses with SECCOMP_RET_TRAP;
   - EXIT_GROUP: it makes it exit_group(VETOED_STATUS), which the child's
     seccomp filter makes fail with E2BIG;
   - SYSEMU: it resumes the child with PTRACE_SYSEMU and sets the result at
     the read()'s syscall-entry stop;
   - SKIP: it resumes the child with PTRACE_SYSCALL, sets the syscall number
     to -1 at the read()'s syscall-entry stop and sets the result at the
     syscall-exit stop.
   With SYSEMU and SKIP the read() must not run: the byte the tracer writes
   to the pipe stays there.

   rr resumes the child with PTRACE_SYSCALL, since the interrupted read() may
   restart, so on kernels that report the syscall-entry stop before the
   PTRACE_EVENT_SECCOMP stop, the restarted syscall's syscall-entry stop
   comes before the filter's result. rr must record what the syscall does. */

#define VETOED_STATUS 66
#define CHILD_STATUS 77
#define GRANDCHILD_STATUS 78
#define EMULATED_RESULT 42

enum Restart { FORK, EXECVE, EXIT_GROUP, SYSEMU, SKIP };

static int pipe_fds[2];
static int sigsys_syscall = -1;

static void handle_sigsys(__attribute__((unused)) int sig, siginfo_t* si,
                          __attribute__((unused)) void* context) {
  __atomic_store_n(&sigsys_syscall, si->si_syscall, __ATOMIC_SEQ_CST);
}

/* Refuse execve() with SECCOMP_RET_TRAP and make exit_group(VETOED_STATUS)
   fail with E2BIG. */
static void install_filter(void) {
  struct sock_filter filter[] = {
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_execve, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_TRAP),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_exit_group, 0, 3),
    BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
             offsetof(struct seccomp_data, args[0])),
    BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, VETOED_STATUS, 0, 1),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | E2BIG),
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
  };
  struct sock_fprog prog = {
    .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
    .filter = filter,
  };
  int ret;

  test_assert(0 == prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0));
  ret = syscall(RR_seccomp, SECCOMP_SET_MODE_FILTER, 0, &prog);
  if (ret == -1 && errno == ENOSYS) {
    ret = prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog);
  }
  test_assert(ret == 0);
}

static int run_child(enum Restart restart) {
  struct sigaction sa;
  char ch = 0;
  intptr_t ret;
  int status;

  sa.sa_sigaction = handle_sigsys;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = SA_SIGINFO;
  test_assert(0 == sigaction(SIGSYS, &sa, NULL));
  install_filter();

  /* The syscall buffer doesn't handle this read(). */
  ret = unbufferable_syscall(SYS_read, pipe_fds[0], (uintptr_t)&ch, 1);
  switch (restart) {
    case FORK:
      if (ret == 0) {
        return GRANDCHILD_STATUS;
      }
      test_assert(ret > 0);
      test_assert(ret == waitpid(ret, &status, 0));
      test_assert(WIFEXITED(status) &&
                  WEXITSTATUS(status) == GRANDCHILD_STATUS);
      break;
    case EXECVE:
      test_assert(__atomic_load_n(&sigsys_syscall, __ATOMIC_SEQ_CST) ==
                  SYS_execve);
      break;
    case EXIT_GROUP:
      test_assert(ret == -E2BIG);
      break;
    case SYSEMU:
    case SKIP:
      test_assert(ret == EMULATED_RESULT);
      test_assert(ch == 0);
      test_assert(1 == read(pipe_fds[0], &ch, 1));
      test_assert(ch == 'x');
      break;
  }
  return CHILD_STATUS;
}

static void wait_for_syscall_stop(pid_t child, struct user_regs_struct* regs) {
  int status;

  test_assert(child == waitpid(child, &status, 0));
  test_assert(status == (((SIGTRAP | 0x80) << 8) | 0x7f));
  ptrace_getregs(child, regs);
}

static void run_test(enum Restart restart) {
  struct user_regs_struct regs;
  pid_t child;
  int status;

  if (0 == (child = fork())) {
    exit(run_child(restart));
  }
  test_assert(child > 1);

  test_assert(0 == ptrace(PTRACE_SEIZE, child, NULL,
                          (void*)PTRACE_O_TRACESYSGOOD));
  wait_for_task_asleep_in_syscall(child, SYS_read, pipe_fds[0]);
  test_assert(0 == kill(child, SIGUSR1));
  test_assert(child == waitpid(child, &status, 0));
  test_assert(status == ((SIGUSR1 << 8) | 0x7f));

  ptrace_getregs(child, &regs);
  switch (restart) {
    case FORK:
#if defined(__aarch64__)
      regs.ORIG_SYSCALLNO = SYS_clone;
      regs.regs[0] = SIGCHLD;
      regs.regs[1] = 0;
      regs.regs[2] = 0;
      regs.regs[3] = 0;
      regs.regs[4] = 0;
#else
      regs.ORIG_SYSCALLNO = SYS_fork;
#endif
      break;
    case EXECVE:
      regs.ORIG_SYSCALLNO = SYS_execve;
      regs.SYSCALL_ARG1 = 0;
      break;
    case EXIT_GROUP:
      regs.ORIG_SYSCALLNO = SYS_exit_group;
      regs.SYSCALL_ARG1 = VETOED_STATUS;
      break;
    case SYSEMU:
      test_assert(1 == write(pipe_fds[1], "x", 1));
      test_assert(0 == ptrace(PTRACE_SYSEMU, child, NULL, NULL));
      wait_for_syscall_stop(child, &regs);
      test_assert(regs.ORIG_SYSCALLNO == SYS_read);
      regs.SYSCALL_RESULT = EMULATED_RESULT;
      break;
    case SKIP:
      test_assert(1 == write(pipe_fds[1], "x", 1));
      test_assert(0 == ptrace(PTRACE_SYSCALL, child, NULL, NULL));
      wait_for_syscall_stop(child, &regs);
      test_assert(regs.ORIG_SYSCALLNO == SYS_read);
      ptrace_change_syscall(child, &regs, -1);
      test_assert(0 == ptrace(PTRACE_SYSCALL, child, NULL, NULL));
      wait_for_syscall_stop(child, &regs);
      regs.SYSCALL_RESULT = EMULATED_RESULT;
      break;
  }
  ptrace_setregs(child, &regs);
  test_assert(0 == ptrace(PTRACE_CONT, child, NULL, NULL));

  while (1) {
    test_assert(child == waitpid(child, &status, 0));
    if (!WIFSTOPPED(status)) {
      break;
    }
    test_assert(0 == ptrace(PTRACE_CONT, child, NULL,
                            (void*)(uintptr_t)WSTOPSIG(status)));
  }
  test_assert(WIFEXITED(status) && WEXITSTATUS(status) == CHILD_STATUS);
}

int main(void) {
  test_assert(0 == pipe(pipe_fds));
  run_test(FORK);
  run_test(EXECVE);
  run_test(EXIT_GROUP);
  run_test(SYSEMU);
  run_test(SKIP);

  atomic_puts("EXIT-SUCCESS");
  return 0;
}
