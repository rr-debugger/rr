/* -*- Mode: C; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "util.h"

/* Remix emulates AMD's SSE4a instructions (EXTRQ, INSERTQ, MOVNTSS and
 * MOVNTSD) when it replays a trace recorded on a CPU with SSE4a on a CPU
 * without it. This test's code is in libsse4a_emulation_code.so, built twice
 * (see sse4a_emulation_code.S): with the SSE4a instructions, and with
 * instructions that have the same effects in their place, which any CPU can
 * run. On a CPU with SSE4a, sse4a_emulation.run records the first. Otherwise
 * it records the second and then replaces the trace's copy of it with the
 * first, which has the SSE4a instructions at the same addresses. Either way it
 * replays with `rr remix --force-emulate-sse4a`, so the emulation must
 * reproduce the recorded results.
 */

#if defined(__x86_64__)

/* What the EXTRQ and INSERTQ cases read and write */
struct regs_io {
  uint64_t dst[2];
  uint64_t src[2];
  uint64_t dst_out[2];
  uint64_t src_out[2];
};

typedef void (*case_fn)(const uint64_t* expected, struct regs_io* io);

extern void extrq_reg_0_1(const uint64_t* expected, struct regs_io* io);
extern void extrq_reg_8_15(const uint64_t* expected, struct regs_io* io);
extern void extrq_reg_15_8(const uint64_t* expected, struct regs_io* io);
extern void insertq_reg_0_1(const uint64_t* expected, struct regs_io* io);
extern void insertq_reg_8_15(const uint64_t* expected, struct regs_io* io);
extern void insertq_reg_1_0(const uint64_t* expected, struct regs_io* io);
extern void extrq_imm_0(const uint64_t* expected, struct regs_io* io);
extern void extrq_imm_8(const uint64_t* expected, struct regs_io* io);
extern void insertq_imm_0_1(const uint64_t* expected, struct regs_io* io);
extern void insertq_imm_15_8(const uint64_t* expected, struct regs_io* io);
extern void store_ss(uint64_t* p, const uint64_t* value);
extern void store_sd(uint64_t* p, const uint64_t* value);
extern void store_scratch(uint64_t* p, const uint64_t* value);
extern void store_rip(uint64_t* p, const uint64_t* value);
extern uint64_t* rip_target_address(void);
extern long sse4a_loop(uint64_t out[4], long iterations);

enum { EXTRQ_IMM, EXTRQ_REG, INSERTQ_IMM, INSERTQ_REG };

/* The inputs of the results below, which were measured on an AMD Zen 4 CPU */
#define DST 0xFEDCBA9876543210ULL
#define SRC 0x8765432101234567ULL
#define DST_HIGH 0x9988776655443322ULL
#define SRC_HIGH 0xAABBCCDDEEFF0011ULL

/* A register form's control: the field's length (0 means 64) in bits 5:0 and
 * its index in bits 13:8, with bits the instructions ignore set */
#define CONTROL(length, index)                                                 \
  ((uint64_t)((length) | 0xc0) | ((uint64_t)((index) | 0xc0) << 8))

static const struct test_case {
  case_fn fn;
  int kind;
  uint64_t control;
  /* Destination bits 63:0 out */
  uint64_t expected;
} cases[] = {
  { extrq_reg_0_1, EXTRQ_REG, CONTROL(16, 8), 0x5432 },
  /* Length 0 means 64 */
  { extrq_reg_0_1, EXTRQ_REG, CONTROL(0, 0), DST },
  { extrq_reg_0_1, EXTRQ_REG, 0xDEADBEEF12340000ULL | CONTROL(16, 8), 0x5432 },
  /* A field extending past bit 63 ends there */
  { extrq_reg_8_15, EXTRQ_REG, CONTROL(63, 1), 0x7F6E5D4C3B2A1908ULL },
  { extrq_reg_15_8, EXTRQ_REG, CONTROL(1, 63), 0x1 },
  { insertq_reg_0_1, INSERTQ_REG, CONTROL(16, 8), 0xFEDCBA9876456710ULL },
  { insertq_reg_8_15, INSERTQ_REG, CONTROL(0, 0), SRC },
  /* The field's bits past bit 63 are dropped */
  { insertq_reg_1_0, INSERTQ_REG, CONTROL(63, 1), 0x0ECA864202468ACEULL },
  /* The immediate forms have length 16 and index 8 */
  { extrq_imm_0, EXTRQ_IMM, 0, 0x5432 },
  { extrq_imm_8, EXTRQ_IMM, 0, 0x5432 },
  { insertq_imm_0_1, INSERTQ_IMM, 0, 0xFEDCBA9876456710ULL },
  { insertq_imm_15_8, INSERTQ_IMM, 0, 0xFEDCBA9876456710ULL },
};

static void run_cases(void) {
  size_t i;
  for (i = 0; i < ALEN(cases); ++i) {
    const struct test_case* c = &cases[i];
    struct regs_io io;
    memset(&io, 0, sizeof(io));
    io.dst[0] = DST;
    io.dst[1] = DST_HIGH;
    io.src[0] = c->kind == EXTRQ_REG ? c->control : SRC;
    io.src[1] = c->kind == INSERTQ_REG ? c->control : SRC_HIGH;
    c->fn(&c->expected, &io);
    /* Bits 127:64 of the destination become 0 */
    test_assert(io.dst_out[0] == c->expected);
    test_assert(io.dst_out[1] == 0);
    if (c->kind != EXTRQ_IMM) {
      test_assert(io.src_out[0] == io.src[0]);
      test_assert(io.src_out[1] == io.src[1]);
    }
  }
  atomic_puts("EXTRQ/INSERTQ OK");
}

static uint64_t read_u64(const uint8_t* p) {
  uint64_t v;
  memcpy(&v, p, sizeof(v));
  return v;
}

static void run_stores(uint8_t* data) {
  uint64_t v = 0x1122334455667788ULL;

  store_ss((uint64_t*)(data + 0x10), &v);
  store_sd((uint64_t*)(data + 0x20), &v);
  store_scratch((uint64_t*)(data + 0x300), &v);
  store_rip(NULL, &v);
  test_assert(read_u64(data + 0x10) == 0x55667788);
  test_assert(read_u64(data + 0x20) == v);
  test_assert(read_u64(data + 0x310) == v);
  test_assert(*rip_target_address() == v);

  atomic_puts("MOVNTSS/MOVNTSD OK");
}

/* Two threads run the loop, interrupted by signals and context switches, also
 * at and right after SSE4a instructions. */
struct loop {
  long iterations;
  long count;
  uint64_t out[4];
};

static void* loop_thread(void* arg) {
  struct loop* l = arg;
  l->count = sse4a_loop(l->out, l->iterations);
  return NULL;
}

static void handle_sigprof(__attribute__((unused)) int sig) {}

static void run_loops(void) {
  struct sigaction sa;
  struct itimerval timer = { { 0, 200 }, { 0, 200 } };
  struct itimerval no_timer = { { 0, 0 }, { 0, 0 } };
  static struct loop loops[2];
  pthread_t thread;
  int i;

  memset(&sa, 0, sizeof(sa));
  sa.sa_handler = handle_sigprof;
  sa.sa_flags = SA_RESTART;
  test_assert(0 == sigaction(SIGPROF, &sa, NULL));
  test_assert(0 == setitimer(ITIMER_PROF, &timer, NULL));
  loops[0].iterations = 1000000;
  loops[1].iterations = 500000;
  test_assert(0 == pthread_create(&thread, NULL, loop_thread, &loops[1]));
  loop_thread(&loops[0]);
  test_assert(0 == pthread_join(thread, NULL));
  test_assert(0 == setitimer(ITIMER_PROF, &no_timer, NULL));
  for (i = 0; i < 2; ++i) {
    struct loop* l = &loops[i];
    uint64_t last =
        0x0123456789abcdefULL + 0x1111 * (uint64_t)(l->iterations - 1);
    test_assert(l->count == l->iterations);
    test_assert(l->out[0] == last);
    test_assert(l->out[1] == (last & 0xffffffff));
    test_assert(l->out[2] == 0x3 + 0x1111 * (uint64_t)(l->iterations - 1));
    test_assert(l->out[3] == 0);
  }
  atomic_puts("Loops OK");
}

int main(void) {
  uint8_t* data = mmap(NULL, sysconf(_SC_PAGESIZE), PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  test_assert(data != MAP_FAILED);

  run_cases();
  run_stores(data);
  run_loops();

  atomic_puts("EXIT-SUCCESS");
  return 0;
}

#else

int main(void) {
  atomic_puts("EXIT-SUCCESS");
  return 0;
}

#endif
