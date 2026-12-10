
#if defined(__i386__)
#define ORIG_SYSCALLNO orig_eax
#elif defined(__x86_64__)
#define ORIG_SYSCALLNO orig_rax
#elif defined(__aarch64__)
#define ORIG_SYSCALLNO regs[8]
#else
#error unknown architecture
#endif

#if defined(__i386__)
#define SYSCALL_RESULT eax
#elif defined(__x86_64__)
#define SYSCALL_RESULT rax
#elif defined(__aarch64__)
#define SYSCALL_RESULT regs[0]
#else
#error unknown architecture
#endif

#if defined(__i386__)
#define SYSCALL_ARG1 ebx
#elif defined(__x86_64__)
#define SYSCALL_ARG1 rdi
#elif defined(__aarch64__)
#define SYSCALL_ARG1 regs[0]
#else
#error unknown architecture
#endif

#if defined(__i386__)
#define IP eip
#elif defined(__x86_64__)
#define IP rip
#elif defined(__aarch64__)
#define IP pc
#else
#error unknown architecture
#endif

#if defined(__i386__)
#define SP esp
#elif defined(__x86_64__)
#define SP rsp
#elif defined(__aarch64__)
#define SP sp
#else
#error unknown architecture
#endif

#if defined(__i386__) || defined(__x86_64__)
#define SYSCALL_SIZE 2
#elif defined(__aarch64__)
#define SYSCALL_SIZE 4
#else
#error unknown architecture
#endif

#ifndef PTRACE_SYSEMU
#define PTRACE_SYSEMU 31
#endif
#ifndef PTRACE_SYSEMU_SINGLESTEP
#define PTRACE_SYSEMU_SINGLESTEP 32
#endif

#ifndef TRAP_TRACE
#define TRAP_TRACE 2
#endif
#ifndef TRAP_HWBKPT
#define TRAP_HWBKPT 4
#endif

void ptrace_getregs(pid_t child, struct user_regs_struct *regs) {
#ifdef PTRACE_GETREGS
  test_assert(0 == ptrace(PTRACE_GETREGS, child, NULL, regs));
#else
  struct iovec iov = { .iov_base=regs, .iov_len=sizeof(*regs) };
  test_assert(0 == ptrace(PTRACE_GETREGSET, child, NT_PRSTATUS, &iov));
#endif
}

void ptrace_setregs(pid_t child, struct user_regs_struct *regs) {
#ifdef PTRACE_SETREGS
  test_assert(0 == ptrace(PTRACE_SETREGS, child, NULL, regs));
#else
  struct iovec iov = { .iov_base=regs, .iov_len=sizeof(*regs) };
  test_assert(0 == ptrace(PTRACE_SETREGSET, child, NT_PRSTATUS, &iov));
#endif
}

/* Hardware breakpoint and watchpoint slots. On x86 the debug registers
   DR0-DR3 hold both kinds. aarch64 has separate slots for execute
   breakpoints (NT_ARM_HW_BREAK) and watchpoints (NT_ARM_HW_WATCH). */
enum HwType { HW_EXEC, HW_WRITE, HW_RW };

#if defined(__i386__) || defined(__x86_64__)
static size_t x86_debug_reg_offset(int i) {
  return offsetof(struct user, u_debugreg) +
         i * sizeof(((struct user*)0)->u_debugreg[0]);
}

void ptrace_poke_x86_debug_reg(pid_t child, int i, uintptr_t value) {
  test_assert(0 == ptrace(PTRACE_POKEUSER, child,
                          (void*)x86_debug_reg_offset(i), (void*)value));
}

uintptr_t ptrace_peek_x86_debug_reg(pid_t child, int i) {
  long value;
  errno = 0;
  value = ptrace(PTRACE_PEEKUSER, child, (void*)x86_debug_reg_offset(i), NULL);
  test_assert(errno == 0);
  return value;
}

int ptrace_hw_slots(pid_t child, enum HwType type) {
  (void)child;
  (void)type;
  return 4;
}

void ptrace_set_hw_slot(pid_t child, int i, enum HwType type, uintptr_t addr,
                        int len) {
  static const int dr7_type[] = { 0, 1, 3 };
  int dr7_len = type == HW_EXEC ? 0 : len == 8 ? 2 : len - 1;
  uintptr_t dr7 = ptrace_peek_x86_debug_reg(child, 7) &
                  ~((3UL << (2 * i)) | (0xfUL << (16 + 4 * i)));
  ptrace_poke_x86_debug_reg(child, 7, dr7);
  ptrace_poke_x86_debug_reg(child, i, addr);
  ptrace_poke_x86_debug_reg(
      child, 7,
      dr7 | (1UL << (2 * i)) |
          ((uintptr_t)(dr7_type[type] | dr7_len << 2) << (16 + 4 * i)));
}

void ptrace_clear_hw_slots(pid_t child) {
  ptrace_poke_x86_debug_reg(child, 7, 0);
}

/* Returns the mask of the slots whose trap |child| stopped for */
unsigned ptrace_hw_trap_slots(pid_t child, const siginfo_t* si) {
  unsigned slots = ptrace_peek_x86_debug_reg(child, 6) & 0xf;
  (void)si;
  ptrace_poke_x86_debug_reg(child, 6, 0);
  return slots;
}

/* Resumes |child| with PTRACE_CONT after a hardware trap */
void ptrace_cont_past_hw_trap(pid_t child) {
  test_assert(0 == ptrace(PTRACE_CONT, child, NULL, NULL));
}
#elif defined(__aarch64__)
struct hw_debug_state {
  uint32_t dbg_info;
  uint32_t pad;
  struct {
    uint64_t addr;
    uint32_t ctrl;
    uint32_t pad;
  } regs[16];
};

/* The regset length that covers the first |n| slots */
#define HW_STATE_LEN(n) offsetof(struct hw_debug_state, regs[n])

/* The ctrl value of an enabled EL0 slot */
#define HW_CTRL(type, byte_mask) (1 | 2 << 1 | (type) << 3 | (byte_mask) << 5)
#define HW_CTRL_ENABLED 1

static int hw_regset(enum HwType type) {
  return type == HW_EXEC ? NT_ARM_HW_BREAK : NT_ARM_HW_WATCH;
}

void ptrace_get_hw_state(pid_t child, int regset,
                         struct hw_debug_state* state) {
  struct iovec iov = { state, sizeof(*state) };
  test_assert(0 == ptrace(PTRACE_GETREGSET, child, (void*)(long)regset, &iov));
}

/* Writes the first |len| bytes of |state|. Returns 0 or -1 with errno set. */
long ptrace_set_hw_state(pid_t child, int regset, struct hw_debug_state* state,
                         size_t len) {
  struct iovec iov = { state, len };
  return ptrace(PTRACE_SETREGSET, child, (void*)(long)regset, &iov);
}

int ptrace_hw_slots(pid_t child, enum HwType type) {
  struct hw_debug_state state;
  ptrace_get_hw_state(child, hw_regset(type), &state);
  return state.dbg_info & 0xff;
}

void ptrace_set_hw_slot(pid_t child, int i, enum HwType type, uintptr_t addr,
                        int len) {
  struct hw_debug_state state;
  int offset = type == HW_EXEC ? 0 : addr & 7;
  ptrace_get_hw_state(child, hw_regset(type), &state);
  state.regs[i].addr = addr - offset;
  state.regs[i].ctrl = type == HW_EXEC ? HW_CTRL(0, 0xf)
                                       : HW_CTRL(type == HW_WRITE ? 2 : 3,
                                                 ((1 << len) - 1) << offset);
  test_assert(0 == ptrace_set_hw_state(child, hw_regset(type), &state,
                                       HW_STATE_LEN(i + 1)));
}

static void clear_hw_state(pid_t child, int regset,
                           struct hw_debug_state* saved, int* n) {
  struct hw_debug_state state;
  int i;
  ptrace_get_hw_state(child, regset, &state);
  *saved = state;
  *n = 0;
  for (i = 0; i < 16; ++i) {
    if (state.regs[i].ctrl & HW_CTRL_ENABLED) {
      state.regs[i].ctrl &= ~HW_CTRL_ENABLED;
      *n = i + 1;
    }
  }
  if (*n) {
    test_assert(0 ==
                ptrace_set_hw_state(child, regset, &state, HW_STATE_LEN(*n)));
  }
}

void ptrace_clear_hw_slots(pid_t child) {
  struct hw_debug_state saved;
  int n;
  clear_hw_state(child, NT_ARM_HW_BREAK, &saved, &n);
  clear_hw_state(child, NT_ARM_HW_WATCH, &saved, &n);
}

/* Returns the mask of the slots whose trap |child| stopped for */
unsigned ptrace_hw_trap_slots(pid_t child, const siginfo_t* si) {
  struct hw_debug_state state;
  uintptr_t hit = (uintptr_t)si->si_addr;
  unsigned slots = 0;
  int i;
  if (si->si_code != TRAP_HWBKPT) {
    return 0;
  }
  ptrace_get_hw_state(child, NT_ARM_HW_BREAK, &state);
  for (i = 0; i < 16; ++i) {
    if ((state.regs[i].ctrl & HW_CTRL_ENABLED) && state.regs[i].addr == hit) {
      slots |= 1 << i;
    }
  }
  ptrace_get_hw_state(child, NT_ARM_HW_WATCH, &state);
  for (i = 0; i < 16; ++i) {
    uint32_t mask = (state.regs[i].ctrl >> 5) & 0xff;
    if ((state.regs[i].ctrl & HW_CTRL_ENABLED) &&
        hit >= state.regs[i].addr + __builtin_ctz(mask) &&
        hit < state.regs[i].addr + 32 - __builtin_clz(mask)) {
      slots |= 1 << i;
    }
  }
  return slots;
}

/* Resumes |child| with PTRACE_CONT after a hardware trap. aarch64 traps
   before the instruction runs, so this singlesteps it with the slots
   disabled first. */
void ptrace_cont_past_hw_trap(pid_t child) {
  struct hw_debug_state breaks, watches;
  int n_breaks, n_watches, status;
  clear_hw_state(child, NT_ARM_HW_BREAK, &breaks, &n_breaks);
  clear_hw_state(child, NT_ARM_HW_WATCH, &watches, &n_watches);
  test_assert(0 == ptrace(PTRACE_SINGLESTEP, child, NULL, NULL));
  test_assert(child == waitpid(child, &status, 0));
  test_assert(status == ((SIGTRAP << 8) | 0x7f));
  if (n_breaks) {
    test_assert(0 == ptrace_set_hw_state(child, NT_ARM_HW_BREAK, &breaks,
                                         HW_STATE_LEN(n_breaks)));
  }
  if (n_watches) {
    test_assert(0 == ptrace_set_hw_state(child, NT_ARM_HW_WATCH, &watches,
                                         HW_STATE_LEN(n_watches)));
  }
  test_assert(0 == ptrace(PTRACE_CONT, child, NULL, NULL));
}
#endif

void ptrace_change_syscall(pid_t child, struct user_regs_struct *regs, int new_syscall)
{
#if defined(__i386__) || defined(__x86_64__)
  regs->ORIG_SYSCALLNO = new_syscall;
  test_assert(0 == ptrace(PTRACE_SETREGS, child, NULL, regs));
#elif defined(__aarch64__)
  (void)regs;
  struct iovec iov = { .iov_base=&new_syscall, .iov_len=sizeof(new_syscall) };
  test_assert(0 == ptrace(PTRACE_SETREGSET, child, NT_ARM_SYSTEM_CALL, &iov));
#else
#error "Unknown architecture"
#endif
}

/* Make a syscallbuf-patchable syscall to check that syscallbuf patching
   doesn't happen when we are emulating a ptracer --- which can be
   potentially confused by it. */
static uid_t __attribute__((noinline,unused)) my_geteuid(void) {
  int r;
#ifdef __i386__
  __asm__ __volatile__("syscall_addr: int $0x80\n\t"
                       "nop\n\t"
                       "nop\n\t"
                       "nop\n\t"
                       : "=a"(r)
                       : "a"(SYS_geteuid32));
#elif defined(__x86_64__)
  __asm__ __volatile__("syscall_addr: syscall\n\t"
                       "nop\n\t"
                       "nop\n\t"
                       "nop\n\t"
                       : "=a"(r)
                       : "a"(SYS_geteuid));
#elif defined(__aarch64__)
  register long x8 __asm__("x8") = SYS_geteuid;
  register long x0 __asm__("x0");
  __asm__ __volatile__("syscall_addr: svc #0\n\t"
                       "nop\n\t"
                       "nop\n\t"
                       "nop\n\t"
                       : "=r"(x0)
                       : "r"(x8));
  r = x0;
#else
#error Unknown architecture
#endif
  return r;
}

void skip_breakpoint(pid_t child) {
#if defined(__i386__) || defined(__x86_64__)
  (void)child;
  return;
#elif defined(__aarch64__)
  struct user_regs_struct regs;
  ptrace_getregs(child, &regs);
  regs.IP += 4;
  ptrace_setregs(child, &regs);
#else
#error Unknown architecture
#endif
}
