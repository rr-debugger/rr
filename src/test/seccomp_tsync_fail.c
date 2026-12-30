/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

static int child_ready_pipe[2];
static int parent_done_pipe[2];
static pid_t sibling_tid;

static void install_allow_filter(unsigned int flags, int expect_success) {
  struct sock_filter filter[] = {
    BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
  };
  struct sock_fprog prog = {
    .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
    .filter = filter,
  };
  int ret = syscall(RR_seccomp, SECCOMP_SET_MODE_FILTER, flags, &prog);
  if (ret == -1 && errno == ENOSYS) {
    atomic_puts("seccomp syscall not supported");
    atomic_puts("EXIT-SUCCESS");
    exit(0);
  }
  if (expect_success) {
    test_assert(ret == 0);
  } else {
    /* Without TSYNC_ESRCH, a conflicting sibling filter causes TSYNC to
       return that sibling's TID (> 0) without attaching any filter. */
    test_assert(ret == sibling_tid && ret > 0);
  }
}

static void* conflicting_thread(__attribute__((unused)) void* p) {
  char buf;
  sibling_tid = sys_gettid();
  test_assert(0 == prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0));
  install_allow_filter(0, 1);
  test_assert(2 == prctl(PR_GET_SECCOMP));

  test_assert(1 == write(child_ready_pipe[1], "r", 1));
  test_assert(1 == read(parent_done_pipe[0], &buf, 1));
  return NULL;
}

int main(void) {
  pthread_t thread;
  char buf;

  test_assert(0 == pipe(child_ready_pipe));
  test_assert(0 == pipe(parent_done_pipe));

  pthread_create(&thread, NULL, conflicting_thread, NULL);
  test_assert(1 == read(child_ready_pipe[0], &buf, 1));

  test_assert(0 == prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0));
  install_allow_filter(SECCOMP_FILTER_FLAG_TSYNC, 0);
  /* TSYNC failed, so this thread must still report PR_GET_SECCOMP == 0. */
  test_assert(0 == prctl(PR_GET_SECCOMP));

  test_assert(1 == write(parent_done_pipe[1], "d", 1));
  pthread_join(thread, NULL);

  atomic_puts("EXIT-SUCCESS");

  return 0;
}
