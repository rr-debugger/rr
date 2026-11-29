/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util_internal.h"

/* Recorded with --disable-rrcalls (see the .run file). */

static void check_enosys(const char* name, long syscallno, long arg1,
                         long arg2) {
  long ret = syscall(syscallno, arg1, arg2, (long)0, (long)0, (long)0, (long)0);
  atomic_printf("%s: ret=%ld errno=%d\n", name, ret, errno);
  test_assert(ret == -1 && errno == ENOSYS);
}

int main(void) {
  check_enosys("check_presence", SYS_rrcall_check_presence, 0, 0);
  test_assert(!running_under_rr());

  check_enosys("detach_teleport", SYS_rrcall_detach_teleport, 0, 0);
  check_enosys("arm_time_slice", SYS_rrcall_arm_time_slice, 1000, 0);
  check_enosys("freeze_tid", SYS_rrcall_freeze_tid, sys_gettid(), 0);
  check_enosys("arm_kill", SYS_rrcall_arm_kill, RRCALL_KILL_NONE, 0);

  /* Missing from the replay if detach_teleport had worked. */
  atomic_puts("EXIT-SUCCESS");
  return 0;
}
