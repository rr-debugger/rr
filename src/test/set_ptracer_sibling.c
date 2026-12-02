/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

/* A process grants a non-ancestor (its sibling) access via PR_SET_PTRACER,
 * then the sibling reads its memory with process_vm_readv(). With Yama
 * ptrace_scope=1 this only works if the PR_SET_PTRACER reached the kernel. */

static volatile uint32_t secret = 0x11111111;

static int read_ptrace_scope(void) {
  int scope = -1;
  FILE* f = fopen("/proc/sys/kernel/yama/ptrace_scope", "r");
  if (!f) {
    return -1;
  }
  if (fscanf(f, "%d", &scope) != 1) {
    scope = -1;
  }
  fclose(f);
  return scope;
}

int main(void) {
  int to_target[2];
  int to_reader[2];
  int done[2];
  pid_t target;
  pid_t reader;
  int status;
  char c = 'x';
  int scope = read_ptrace_scope();

  if (scope != 0 && scope != 1) {
    /* No Yama, or a scope where PR_SET_PTRACER doesn't grant access. */
    atomic_puts("EXIT-SUCCESS");
    return 0;
  }

  test_assert(0 == pipe(to_target));
  test_assert(0 == pipe(to_reader));
  test_assert(0 == pipe(done));

  target = fork();
  if (!target) {
    pid_t ptracer;
    secret = 0x22222222;
    test_assert(sizeof(ptracer) ==
                read(to_target[0], &ptracer, sizeof(ptracer)));
    test_assert(0 == prctl(PR_SET_PTRACER, ptracer));
    test_assert(1 == write(to_reader[1], &c, 1));
    test_assert(1 == read(done[0], &c, 1));
    return 0;
  }

  reader = fork();
  if (!reader) {
    uint32_t value = 0;
    struct iovec local = { (void*)&value, sizeof(value) };
    struct iovec remote = { (void*)&secret, sizeof(secret) };
    ssize_t ret;
    test_assert(1 == read(to_reader[0], &c, 1));
    ret = process_vm_readv(target, &local, 1, &remote, 1, 0);
    if (ret != sizeof(value)) {
      atomic_printf("process_vm_readv returned %zd errno %d\n", ret, errno);
      return 1;
    }
    test_assert(value == 0x22222222);
    return 0;
  }

  test_assert(sizeof(reader) == write(to_target[1], &reader, sizeof(reader)));
  test_assert(reader == waitpid(reader, &status, 0));
  test_assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);
  test_assert(1 == write(done[1], &c, 1));
  test_assert(target == waitpid(target, &status, 0));
  test_assert(WIFEXITED(status) && WEXITSTATUS(status) == 0);

  atomic_puts("EXIT-SUCCESS");
  return 0;
}
