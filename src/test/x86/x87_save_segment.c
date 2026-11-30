/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

/* Save the x87 state, right after an x87 instruction in an earlier basic
   block, to memory addressed through %fs or %gs; restore it through the same
   address; save it again to a plain buffer. The image saved through the
   segment must match the plain one and hold the FIP of the x87 instruction.
   The %gs cases use a base we set, and address the buffer with a 64-bit base
   register, with a 32-bit address (the offset wraps at 4GB before the base
   is added) and with a RIP-relative displacement. */

#ifdef __x86_64__

#define BUF_SIZE 16384

static __thread uint8_t fs_buf[BUF_SIZE] __attribute__((aligned(64)));
/* The %gs:...(%rip) cases address the buffer as the GS base + &rip_anchor.
   Nothing may be stored here. */
static uint8_t rip_anchor[BUF_SIZE] __attribute__((aligned(64)));

enum mode { FS, GS, GS_ADDR32, GS_RIP, NUM_MODES };
static const char* const mode_names[NUM_MODES] = { "fs", "gs", "gs-addr32",
                                                   "gs-rip" };

/* fninit; fld1 (whose address is returned); end the basic block; save through
   the segment; restore through the segment; save to |plain|. */
#define CASE(fn, save, restore, mem)                                           \
  static uintptr_t fn(uintptr_t seg_off, uint8_t* plain) {                     \
    uintptr_t fip;                                                             \
    __asm__ __volatile__("fninit\n\t"                                          \
                         "lea 1f(%%rip),%0\n\t"                                \
                         "1: fld1\n\t"                                         \
                         "cmp $1,%%ecx\n\t"                                    \
                         "jne 2f\n\t"                                          \
                         "2: " save " " mem "\n\t"                             \
                         restore " " mem "\n\t"                                \
                         save " (%%rdi)\n\t"                                   \
                         "fninit\n\t"                                          \
                         : "=&r"(fip)                                          \
                         : "S"(seg_off), "D"(plain), "a"(-1), "d"(-1), "c"(1), \
                           [anchor] "m"(rip_anchor)                            \
                         : "memory", "cc");                                    \
    return fip;                                                                \
  }

#define CASES(name, save, restore)                                             \
  CASE(name##_fs, save, restore, "%%fs:(%%rsi)")                               \
  CASE(name##_gs, save, restore, "%%gs:(%%rsi)")                               \
  CASE(name##_gs_addr32, save, restore, "%%gs:0x40(%%esi)")                    \
  CASE(name##_gs_rip, save, restore, "%%gs:%[anchor]")

CASES(fnstenv, "fnstenv", "fldenv")
CASES(fnsave, "fnsave", "frstor")
CASES(fxsave, "fxsave", "fxrstor")
CASES(fxsave64, "fxsave64", "fxrstor64")
CASES(xsave, "xsave", "xrstor")
CASES(xsave64, "xsave64", "xrstor64")
CASES(xsaveopt, "xsaveopt", "xrstor")
CASES(xsaveopt64, "xsaveopt64", "xrstor64")
CASES(xsavec, "xsavec", "xrstor")
CASES(xsavec64, "xsavec64", "xrstor64")

enum feature { ALWAYS, XSAVE, XSAVEOPT, XSAVEC };
/* Where the FIP is stored: 32 bits at offset 12 (fnstenv/fnsave),
   32 bits at offset 8 (fxsave/xsave*) or 64 bits at offset 8 (the
   64-bit forms). */
enum fip_format { FIP_ENV32, FIP_FX32, FIP_FX64 };

typedef uintptr_t (*case_fn)(uintptr_t seg_off, uint8_t* plain);

struct insn {
  const char* name;
  enum feature feature;
  enum fip_format fip_format;
  case_fn fns[NUM_MODES];
};

#define INSN(name, feature, fip_format)                                        \
  { #name, feature, fip_format,                                                \
    { name##_fs, name##_gs, name##_gs_addr32, name##_gs_rip } }

static const struct insn insns[] = {
  INSN(fnstenv, ALWAYS, FIP_ENV32),
  INSN(fnsave, ALWAYS, FIP_ENV32),
  INSN(fxsave, ALWAYS, FIP_FX32),
  INSN(fxsave64, ALWAYS, FIP_FX64),
  INSN(xsave, XSAVE, FIP_FX32),
  INSN(xsave64, XSAVE, FIP_FX64),
  INSN(xsaveopt, XSAVEOPT, FIP_FX32),
  INSN(xsaveopt64, XSAVEOPT, FIP_FX64),
  INSN(xsavec, XSAVEC, FIP_FX32),
  INSN(xsavec64, XSAVEC, FIP_FX64),
};

static void cpuid(uint32_t leaf, uint32_t subleaf, uint32_t* a, uint32_t* b,
                  uint32_t* c, uint32_t* d) {
  asm volatile("cpuid"
               : "=a"(*a), "=b"(*b), "=c"(*c), "=d"(*d)
               : "a"(leaf), "c"(subleaf));
}

/* Some CPUs store the FIP with fxsave/xsave only when an x87 exception is
   pending. */
static int cpu_saves_fip_only_on_exception(void) {
  uint64_t buf[512 / sizeof(uint64_t)] __attribute__((aligned(16)));
  buf[1] = 0;
  asm volatile("fninit\n\t"
               "fld1\n\t"
               "fxsave64 %0\n\t"
               "fninit\n\t"
               : "=m"(buf)
               :
               : "memory");
  return !buf[1];
}

static void set_gs_base(uintptr_t base) {
  test_assert(0 == syscall(SYS_arch_prctl, ARCH_SET_GS, base));
}

static uint64_t saved_fip(enum fip_format fip_format, const uint8_t* buf) {
  uint32_t fip32;
  uint64_t fip64;
  switch (fip_format) {
    case FIP_ENV32:
      memcpy(&fip32, buf + 12, sizeof(fip32));
      return fip32;
    case FIP_FX32:
      memcpy(&fip32, buf + 8, sizeof(fip32));
      return fip32;
    case FIP_FX64:
      memcpy(&fip64, buf + 8, sizeof(fip64));
      return fip64;
  }
  test_assert(0);
  return 0;
}

static void check_untouched(const uint8_t* buf) {
  size_t i;
  for (i = 0; i < BUF_SIZE; ++i) {
    test_assert(buf[i] == 0);
  }
}
#endif

int main(void) {
#ifdef __x86_64__
  uint32_t a, b, c, d;
  int has_feature[XSAVEC + 1] = { 1, 0, 0, 0 };
  int fip_only_on_exception = cpu_saves_fip_only_on_exception();
  uintptr_t fs_base;
  uint8_t* gs_buf;
  uint8_t* plain;
  size_t i;
  int mode;

  cpuid(1, 0, &a, &b, &c, &d);
  /* OSXSAVE */
  if (c & (1 << 27)) {
    has_feature[XSAVE] = 1;
    cpuid(0xd, 0, &a, &b, &c, &d);
    /* Size of the XSAVE area for the features enabled in XCR0 */
    test_assert(b <= BUF_SIZE);
    cpuid(0xd, 1, &a, &b, &c, &d);
    has_feature[XSAVEOPT] = (a & (1 << 0)) != 0;
    has_feature[XSAVEC] = (a & (1 << 1)) != 0;
  }

  test_assert(0 == syscall(SYS_arch_prctl, ARCH_GET_FS, &fs_base));
  gs_buf = (uint8_t*)mmap(NULL, BUF_SIZE, PROT_READ | PROT_WRITE,
                          MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
  test_assert(gs_buf != MAP_FAILED);
  plain = (uint8_t*)mmap(NULL, BUF_SIZE, PROT_READ | PROT_WRITE,
                         MAP_ANONYMOUS | MAP_PRIVATE, -1, 0);
  test_assert(plain != MAP_FAILED);

  for (i = 0; i < sizeof(insns) / sizeof(insns[0]); ++i) {
    const struct insn* insn = &insns[i];
    if (!has_feature[insn->feature]) {
      atomic_printf("%s not supported, skipping\n", insn->name);
      continue;
    }
    for (mode = 0; mode < NUM_MODES; ++mode) {
      uint8_t* seg_buf = gs_buf;
      uintptr_t seg_off = 0;
      uintptr_t fip;
      uint64_t got;
      size_t j;

      switch (mode) {
        case FS:
          seg_buf = fs_buf;
          seg_off = (uintptr_t)fs_buf - fs_base;
          break;
        case GS:
          set_gs_base((uintptr_t)gs_buf + BUF_SIZE);
          seg_off = -(uintptr_t)BUF_SIZE;
          break;
        case GS_ADDR32:
          /* 0xffffffe0 + 0x40 wraps to 0x20. The high half of %rsi is
             ignored. */
          set_gs_base((uintptr_t)gs_buf - 0x20);
          seg_off = 0xdeadbeefffffffe0ULL;
          break;
        case GS_RIP:
          set_gs_base((uintptr_t)gs_buf - (uintptr_t)rip_anchor);
          break;
      }
      memset(seg_buf, 0, BUF_SIZE);
      memset(plain, 0, BUF_SIZE);

      fip = insn->fns[mode](seg_off, plain);

      for (j = 0; j < BUF_SIZE; ++j) {
        if (seg_buf[j] != plain[j]) {
          atomic_printf("%s %s: images differ at offset %d: 0x%x != 0x%x\n",
                        insn->name, mode_names[mode], (int)j, seg_buf[j],
                        plain[j]);
          test_assert(0);
        }
      }
      got = saved_fip(insn->fip_format, seg_buf);
      atomic_printf("%s %s: FIP=0x%llx\n", insn->name, mode_names[mode],
                    (long long)got);
      if (insn->fip_format == FIP_ENV32 || !fip_only_on_exception) {
        test_assert(got == (insn->fip_format == FIP_FX64 ? (uint64_t)fip
                                                         : (uint32_t)fip));
      }
    }
  }
  set_gs_base(0);
  check_untouched(rip_anchor);
#endif

  atomic_puts("EXIT-SUCCESS");
  return 0;
}
