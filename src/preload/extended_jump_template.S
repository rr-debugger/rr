/* The code of the extended jump patches that Monkeypatcher.cc creates, with
 * CFI. This is never executed, and isn't linked into the preload library.
 * Instead, the build links it into ELF objects of its own, which
 * syscall_hook.S includes as data. For each extended jump patch, rr gives
 * debuggers a copy of one of them that's relocated to the patch's address (see
 * JitPatchStubs.h). rr checks that the code here matches the code that it
 * generates.
 *
 * The CFI describes the patched code as the caller of the patch. Its address
 * is different for each patch: rr puts it in the place of
 * RETURN_ADDRESS_PLACEHOLDER. But some hooks also execute the patched
 * function's 'ret', and never go back to the patched code. For those, the CFI
 * describes the patched function's caller.
 *
 * The CFI also says which registers have the same values in the caller,
 * because LLDB assumes otherwise for caller-saved registers.
 *
 * Debuggers take the CFA as the caller's stack pointer unless the CFI has a
 * rule for it. Don't add one with DW_CFA_val_offset: LLDB 18 doesn't support
 * that, and misreads the rest of the CFI.
 *
 * Macros that select the object to build:
 * TRAPPING_INSTRUCTION: The patch is for a trapping instruction like RDTSC,
 *   and not for a syscall (x86 only).
 * POPPED_STACK: The hook executes the patched function's 'ret'. This is how
 *   many bytes it pops from that function's stack: 8 for a 'ret', 24 for
 *   'pop %rdx; pop %rsi; ret' (x86-64 only).
 * SIGNAL_FRAME: Mark the patch as a signal frame.
 */

#ifdef POPPED_STACK
#define RETURNS_TO_CALLER
#else
#define POPPED_STACK 0
#endif

#define BYTES4(val)                             \
        (val) & 0xFF,                           \
        ((val) >> 8) & 0xFF,                    \
        ((val) >> 16) & 0xFF,                   \
        ((val) >> 24) & 0xFF

/* RETURN_ADDRESS_PLACEHOLDER in JitPatchStubs.cc. */
#define RETURN_ADDRESS_PLACEHOLDER_LO BYTES4(0x4a52494d)
#define RETURN_ADDRESS_PLACEHOLDER_HI BYTES4(0x72725f5f)

/* The caller has a different value of the register |reg|: the address that
 * rr puts here. */
#define REG_IS_RETURN_ADDRESS32(reg)                                    \
        .cfi_escape 0x16, /* DW_CFA_val_expression */                   \
                    reg,                                                \
                    0x05, /* 5 byte expression follows */               \
                    0x0c, /* DW_OP_const4u */                           \
                    RETURN_ADDRESS_PLACEHOLDER_LO
#define REG_IS_RETURN_ADDRESS64(reg)                                    \
        .cfi_escape 0x16, /* DW_CFA_val_expression */                   \
                    reg,                                                \
                    0x09, /* 9 byte expression follows */               \
                    0x0e, /* DW_OP_const8u */                           \
                    RETURN_ADDRESS_PLACEHOLDER_LO,                      \
                    RETURN_ADDRESS_PLACEHOLDER_HI

/* The CFA is the value saved at |addr|, plus POPPED_STACK. On x86,
 * stub_scratch_1 holds the original stack pointer until it's pushed onto the
 * new stack, so this is the rule for all the code before that. */
#define CFA_AT_ADDR32(addr)                                             \
        .cfi_escape 0x0f, /* DW_CFA_def_cfa_expression */               \
                    0x08, /* 8 byte expression follows */               \
                    0x0c, BYTES4(addr), /* DW_OP_const4u */             \
                    0x06, /* DW_OP_deref */                             \
                    0x23, POPPED_STACK /* DW_OP_plus_uconst */

/* The CFA is the value saved at |base| + |offset|, plus POPPED_STACK. */
#define CFA_AT_REG_OFFSET(base, offset)                                 \
        .cfi_escape 0x0f, /* DW_CFA_def_cfa_expression */               \
                    0x05, /* 5 byte expression follows */               \
                    (0x70 + base), offset, /* DW_OP_breg0 + base */     \
                    0x06, /* DW_OP_deref */                             \
                    0x23, POPPED_STACK /* DW_OP_plus_uconst */

        .text
        .type rr_extended_jump_patch, @function
rr_extended_jump_patch:
        .cfi_startproc

#if defined(__i386__)

#define preload_thread_locals 0x70001000
#define syscallbuf_stub_alt_stack preload_thread_locals
#define stub_scratch_1 (preload_thread_locals + 8)
#define alt_stack_nesting_level (preload_thread_locals + 12)
#define saved_flags (preload_thread_locals + 16)

        REG_IS_RETURN_ADDRESS32(8 /* %eip */)
        /* %eax, %ecx, %edx, %ebx, %ebp, %esi, %edi, %eflags */
        .irp reg, 0, 1, 2, 3, 5, 6, 7, 9
        .cfi_same_value \reg
        .endr
        /* %xmm0-%xmm7 */
        .irp reg, 21, 22, 23, 24, 25, 26, 27, 28
        .cfi_same_value \reg
        .endr
        .cfi_def_cfa %esp, 0

        movl %esp, (stub_scratch_1)
        movl $(saved_flags + 2), %esp
        CFA_AT_ADDR32(stub_scratch_1)
        pushfw
        movl (stub_scratch_1), %esp
        incl (alt_stack_nesting_level)
        .cfi_undefined 9 /* %eflags */
        /* cmpl $1, (alt_stack_nesting_level), encoded with a SIB byte */
        .byte 0x83, 0x3c, 0x25
        .long alt_stack_nesting_level
        .byte 1
        jne 1f
        movl (syscallbuf_stub_alt_stack), %esp
1:
        pushl (stub_scratch_1)
        CFA_AT_REG_OFFSET(4 /* %esp */, 0)
        .byte 0x68 /* pushl $return_addr */
        .long 0
        CFA_AT_REG_OFFSET(4 /* %esp */, 4)
#ifdef TRAPPING_INSTRUCTION
        movl $0, %eax /* fake syscall number */
        .cfi_undefined %eax
#endif
        .byte 0xe9 /* jmp trampoline */
        .long 0

#elif defined(__x86_64__)

#define preload_thread_locals 0x70001000
#define syscallbuf_stub_alt_stack preload_thread_locals
#define stub_scratch_1 (preload_thread_locals + 16)
#define alt_stack_nesting_level (preload_thread_locals + 24)
#define saved_flags (preload_thread_locals + 28)

#ifndef RETURNS_TO_CALLER
        REG_IS_RETURN_ADDRESS64(16 /* %rip */)
#endif
        /* The other general purpose registers, and %rflags */
        .irp reg, 0, 1, 2, 3, 4, 5, 6, 8, 9, 10, 11, 12, 13, 14, 15, 49
        .cfi_same_value \reg
        .endr
        /* %xmm0-%xmm15 */
        .irp reg, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32
        .cfi_same_value \reg
        .endr
        .cfi_def_cfa %rsp, POPPED_STACK
#ifdef RETURNS_TO_CALLER
        .cfi_offset %rip, -8
#if POPPED_STACK == 24
        .cfi_offset %rsi, -16
        .cfi_offset %rdx, -24
#endif
#endif

        movq %rsp, (stub_scratch_1)
        movl $(saved_flags + 2), %esp
        CFA_AT_ADDR32(stub_scratch_1)
        pushfw
        movq (stub_scratch_1), %rsp
        incl (alt_stack_nesting_level)
        .cfi_undefined 49 /* %rflags */
        cmpl $1, (alt_stack_nesting_level)
        jne 1f
        movq (syscallbuf_stub_alt_stack), %rsp
        jmp 2f
1:
        subq $256, %rsp
2:
        pushq (stub_scratch_1)
        CFA_AT_REG_OFFSET(7 /* %rsp */, 0)
        pushq %rax
        CFA_AT_REG_OFFSET(7 /* %rsp */, 8)
        movl $0, (%rsp)  /* low half of the return address */
        movl $0, 4(%rsp) /* high half of the return address */
#ifdef TRAPPING_INSTRUCTION
        movl $0, %eax    /* fake syscall number */
        .cfi_undefined %rax
#endif
        jmp *0(%rip)
        .quad 0          /* trampoline */

#elif defined(__aarch64__)

#define preload_thread_locals 0x70010000
#define stub_scratch_2 (preload_thread_locals + 8 * 13)

/* |reg| is saved at |base| + |offset|, which is less than 0x2000. */
#define REG_AT_REG_OFFSET(reg, base, offset)                            \
        .cfi_escape 0x10, /* DW_CFA_expression */                       \
                    reg,                                                \
                    0x03, /* 3 byte expression follows */               \
                    (0x70 + base), /* DW_OP_breg0 + base */             \
                    ((offset) & 0x7F) | 0x80, (offset) >> 7

#ifdef SIGNAL_FRAME
        .cfi_signal_frame
#endif
        /* The caller's address isn't in x30: x30 has its own rules below. */
        .cfi_return_column 32 /* pc */
        REG_IS_RETURN_ADDRESS64(32 /* pc */)
        /* x0-x30 */
        .irp reg, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15
        .cfi_same_value \reg
        .endr
        .irp reg, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30
        .cfi_same_value \reg
        .endr
        /* v0-v31 */
        .irp reg, 64, 65, 66, 67, 68, 69, 70, 71, 72, 73, 74, 75, 76, 77, 78, 79
        .cfi_same_value \reg
        .endr
        .irp reg, 80, 81, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92, 93, 94, 95
        .cfi_same_value \reg
        .endr
        .cfi_def_cfa sp, 0

        cmp     x8, 1024
        b.hi    .Lnosys
        movk    x8, preload_thread_locals >> 16, lsl 16
        /* The caller's x8 is x8 - preload_thread_locals */
        .cfi_escape 0x16, /* DW_CFA_val_expression */                   \
                    0x08, /* x8 */                                      \
                    0x08, /* 8 byte expression follows */               \
                    0x78, 0x00, /* DW_OP_breg8, 0 */                    \
                    0x0c, BYTES4(preload_thread_locals), /* const4u */  \
                    0x1c /* DW_OP_minus */
        stp     x15, x30, [x8, stub_scratch_2 - preload_thread_locals]
        REG_AT_REG_OFFSET(0x1e /* x30 */, 8,
                          stub_scratch_2 - preload_thread_locals + 8)
        movz    x30, 0, lsl 32 /* trampoline */
        movk    x30, 0, lsl 16
        movk    x30, 0
        blr     x30
        /* The trampoline has restored x8, and x15 points to the saved x15 and
         * x30. */
        .cfi_same_value x8
        REG_AT_REG_OFFSET(0x0f /* x15 */, 15, 0)
        REG_AT_REG_OFFSET(0x1e /* x30 */, 15, 8)
        ldp     x15, x30, [x15]
        .cfi_same_value x15
        .cfi_same_value x30
.Lreturn:
        b       . /* return address */
.Lnosys:
        svc     0
        b       .Lreturn
        .quad   0 /* return address */

#endif

        .cfi_endproc
        .size rr_extended_jump_patch, .-rr_extended_jump_patch
        .section .note.GNU-stack,"",@progbits
