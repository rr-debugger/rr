/* The code of x86/sse4a_emulation, built twice with the same layout:
 * libsse4a_emulation_code_sse4a.so (SSE4A defined) has the SSE4a
 * instructions, and libsse4a_emulation_code.so has instructions with the same
 * effects here in their place, which any CPU can run. Both have the SONAME
 * libsse4a_emulation_code.so. On a CPU without SSE4a, sse4a_emulation.run
 * records the test with the second and then replaces the trace's copy of it
 * with the first. */

#if defined(__x86_64__)

#ifdef SSE4A
#define USE_SSE4A 1
#else
#define USE_SSE4A 0
#endif

/* Emits |sse4a| or |other|, which must have the same effects here. Both must
 * be |len| bytes long, so that the code after them has the same addresses. */
        .macro ALT len:req, sse4a:req, other:req
0:
        .if USE_SSE4A
        \sse4a
        .else
        \other
        .endif
        .if (. - 0b) - \len
        .error "An instruction sequence has the wrong length"
        .endif
        .endm

        .macro FUNC name:req
        .globl \name
        .type \name, @function
\name:
        .endm

        .text

/* The EXTRQ and INSERTQ cases, functions
 *   void f(const uint64_t* expected, struct regs_io* io)
 * that load the destination XMM register from io->dst and the source from
 * io->src, run the instruction and store the registers to io->dst_out and
 * io->src_out. In place of the instruction, the other library loads the
 * expected result: [cs cs] movq (%rdi), %xmmDST. */
        .macro CASE name:req, len:req, imm:req, insn:req, dst:req, src
        FUNC \name
        movdqu (%rsi), %xmm\dst
        .ifnb \src
        movdqu 16(%rsi), %xmm\src
        .endif
        .if \imm
        ALT \len, "\insn", ".byte 0x2e, 0x2e; movq (%rdi), %xmm\dst"
        .else
        ALT \len, "\insn", "movq (%rdi), %xmm\dst"
        .endif
        movdqu %xmm\dst, 32(%rsi)
        .ifnb \src
        movdqu %xmm\src, 48(%rsi)
        .endif
        ret
        .endm

        CASE extrq_reg_0_1, 4, 0, "extrq %xmm1, %xmm0", 0, 1
        CASE extrq_reg_8_15, 5, 0, "extrq %xmm15, %xmm8", 8, 15
        CASE extrq_reg_15_8, 5, 0, "extrq %xmm8, %xmm15", 15, 8
        CASE insertq_reg_0_1, 4, 0, "insertq %xmm1, %xmm0", 0, 1
        CASE insertq_reg_8_15, 5, 0, "insertq %xmm15, %xmm8", 8, 15
        CASE insertq_reg_1_0, 4, 0, "insertq %xmm0, %xmm1", 1, 0
        /* Length 16, index 8 */
        CASE extrq_imm_0, 6, 1, "extrq $8, $16, %xmm0", 0
        CASE extrq_imm_8, 7, 1, "extrq $8, $16, %xmm8", 8
        CASE insertq_imm_0_1, 6, 1, "insertq $8, $16, %xmm1, %xmm0", 0, 1
        CASE insertq_imm_15_8, 7, 1, "insertq $8, $16, %xmm8, %xmm15", 15, 8

/* void f(uint64_t* p, const uint64_t* value): stores |*value| to |p| with
 * MOVNTSS or MOVNTSD, or in the other library MOVSS or MOVSD */
        FUNC store_ss
        movq (%rsi), %xmm0
        ALT 4, "movntss %xmm0, (%rdi)", "movss %xmm0, (%rdi)"
        ret

        FUNC store_sd
        movq (%rsi), %xmm0
        ALT 4, "movntsd %xmm0, (%rdi)", "movsd %xmm0, (%rdi)"
        ret

/* Stores to |p| + 0x10 with an address in R8 and R11, which remix's own code
 * uses */
        FUNC store_scratch
        movq (%rsi), %xmm9
        mov %rdi, %r8
        mov $8, %r11
        ALT 6, "movntsd %xmm9, (%r8,%r11,2)", "movsd %xmm9, (%r8,%r11,2)"
        ret

/* Stores to rip_target, RIP-relative; ignores |p| */
        FUNC store_rip
        movq (%rsi), %xmm0
        ALT 8, "movntsd %xmm0, rip_target(%rip)", "movsd %xmm0, rip_target(%rip)"
        ret

/* long sse4a_loop(uint64_t out[4], long iterations): out[0] and out[1] get
 * the last iteration's stores, out[2] and out[3] XMM0, and it returns the
 * number of iterations. EXTRQ and INSERTQ move whole quadwords here, like
 * MOVQ. */
        FUNC sse4a_loop
        movq loop_init(%rip), %xmm1
        movq loop_init+8(%rip), %xmm3
        movq loop_init+16(%rip), %xmm4
        pxor %xmm2, %xmm2
        xor %eax, %eax
1:
        ALT 6, "insertq $0, $0, %xmm1, %xmm0", \
               ".byte 0x2e, 0x2e; movq %xmm1, %xmm0"
        ALT 4, "movntsd %xmm0, (%rdi)", "movsd %xmm0, (%rdi)"
        ALT 6, "extrq $0, $0, %xmm0", ".byte 0x2e, 0x2e; movq %xmm0, %xmm0"
        ALT 5, "movntss %xmm0, 8(%rdi)", "movss %xmm0, 8(%rdi)"
        ALT 4, "extrq %xmm2, %xmm0", "movq %xmm0, %xmm0"
        ALT 4, "insertq %xmm3, %xmm0", "movq %xmm3, %xmm0"
        paddq %xmm4, %xmm1
        paddq %xmm4, %xmm3
        inc %rax
        dec %rsi
        jnz 1b
        movdqu %xmm0, 16(%rdi)
        ret

/* uint64_t* rip_target_address(void) */
        FUNC rip_target_address
        lea rip_target(%rip), %rax
        ret

        .section .rodata
        .p2align 3
/* XMM1, XMM3 and XMM4 of the loop */
loop_init:
        .quad 0x0123456789abcdef, 0x3, 0x1111

        .bss
        .p2align 3
rip_target:
        .zero 8

#endif

        .section .note.GNU-stack, "", @progbits
