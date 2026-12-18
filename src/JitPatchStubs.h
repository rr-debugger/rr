/* -*- Mode: C++; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#ifndef RR_JIT_PATCH_STUBS_H_
#define RR_JIT_PATCH_STUBS_H_

#include <vector>

#include "Event.h"
#include "kernel_abi.h"

namespace rr {

/**
 * Build an ELF object that describes |stubs| (extended jump patches) to
 * debuggers, for the GDB JIT interface. It has a function symbol per stub,
 * and .eh_frame CFI that unwinds each stub to the patched code: the caller's
 * pc is the stub's return address, its stack pointer is the CFA that the
 * stub's CFA rules give, the registers that the stub's register rules name
 * are what they give, and its other registers are the stub's. Addresses are
 * absolute. Returns an empty vector for architectures it doesn't support.
 *
 * If |signal_frames|, the CIE marks the stubs as signal frames (augmentation
 * 'S'). Debuggers then take the caller to have been interrupted rather than
 * to have made a call: all its registers are known (LLDB reads a return
 * address register like x30 in a frame above frame 0 only then), and its pc
 * isn't backed up into the previous instruction. gdb shows signal frames as
 * "<signal handler called>".
 */
std::vector<uint8_t> jit_image_for_patch_stubs(
    SupportedArch arch, const std::vector<const PatchStub*>& stubs,
    bool signal_frames);

} // namespace rr

#endif /* RR_JIT_PATCH_STUBS_H_ */
