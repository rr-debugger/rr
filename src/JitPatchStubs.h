/* -*- Mode: C++; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#ifndef RR_JIT_PATCH_STUBS_H_
#define RR_JIT_PATCH_STUBS_H_

#include <vector>

#include "Event.h"
#include "remote_ptr.h"

namespace rr {

class Task;

/**
 * The preload library contains ELF objects made from extended_jump_template.S,
 * one for each kind of extended jump patch (see rr_jit_debug_info). They have
 * the code of the patch at address 0, a function symbol for it, and CFI.
 *
 * Returns the object that's at |addr| in |t|'s memory, or an empty vector if
 * there is none.
 */
std::vector<uint8_t> read_extended_jump_object(Task* t, remote_ptr<void> addr);

/** Returns the code in |object|. */
std::vector<uint8_t> extended_jump_object_code(
    const std::vector<uint8_t>& object);

/**
 * Turn |object| into a description of |stub| for the GDB JIT interface: move
 * it to the patch's address and set the return address in its CFI. Debuggers
 * read the patch's code from memory, not from the object.
 */
void relocate_extended_jump_object(std::vector<uint8_t>& object,
                                   const PatchStub& stub);

} // namespace rr

#endif /* RR_JIT_PATCH_STUBS_H_ */
