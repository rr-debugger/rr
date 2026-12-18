/* -*- Mode: C++; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#ifndef RR_GATHER_SCATTER_H_
#define RR_GATHER_SCATTER_H_

namespace rr {

class ExtraRegisters;
class ReplayTask;

/**
 * An AVX2/AVX-512 gather or scatter can be interrupted after some of its
 * elements are done. It then records its progress only in its mask
 * register (and, for a gather, the destination register, or for a scatter,
 * memory). How far the instruction gets before it can be interrupted
 * depends on things outside the recording, like which pages are resident,
 * so replay can't rely on single-stepping to reach the same point.
 *
 * |t| must be at the instruction recorded as interrupted, with the
 * general-purpose registers and ticks matching. If the instruction at |t|'s
 * ip is a gather or scatter and |rec_extra_regs| is the state of that
 * instruction partly done, do the elements that were done during recording
 * (and haven't been done in replay yet), update |t|'s registers and memory
 * to match and return true. Otherwise change nothing and return false.
 */
bool emulate_partial_gather_scatter(ReplayTask* t,
                                    const ExtraRegisters& rec_extra_regs);

} // namespace rr

#endif /* RR_GATHER_SCATTER_H_ */
