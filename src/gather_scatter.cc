/* -*- Mode: C++; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "gather_scatter.h"

#include <string.h>

#include <vector>

#include "AddressSpace.h"
#include "ExtraRegisters.h"
#include "ReplayTask.h"
#include "log.h"

using namespace std;

namespace rr {

/* A gather or scatter with a VSIB memory operand. */
struct VsibInstruction {
  bool is_scatter;
  /* EVEX (AVX-512): the mask is an opmask register and elements done get
     their mask bit cleared. VEX (AVX2, gathers only): the mask is a vector
     register and elements done get their mask element zeroed. */
  bool evex;
  int elem_size;
  int index_size;
  int num_elems;
  /* Gather destination or scatter source. */
  int vec_reg;
  int mask_reg;
  int index_reg;
  /* -1 if there's no base register. */
  int base_reg;
  int scale;
  int64_t disp;
  int seg_prefix;
  bool addr32;
};

static bool decode_vsib_instruction(Task* t, VsibInstruction* d) {
  bool is64 = t->arch() == x86_64;
  uint8_t code[15];
  remote_ptr<uint8_t> ip = t->ip().to_data_ptr<uint8_t>();
  ssize_t len = t->read_bytes_fallible(ip, sizeof(code), code);
  if (len <= 0) {
    return false;
  }
  t->vm()->replace_breakpoints_with_original_values(code, len, ip);

  ssize_t i = 0;
  d->seg_prefix = 0;
  bool addr_prefix = false;
  for (; i < len; ++i) {
    uint8_t b = code[i];
    if (b == 0x26 || b == 0x2e || b == 0x36 || b == 0x3e || b == 0x64 ||
        b == 0x65) {
      d->seg_prefix = b;
    } else if (b == 0x67) {
      addr_prefix = true;
    } else {
      break;
    }
  }
  auto at = [&](ssize_t k) -> int { return i + k < len ? code[i + k] : -1; };

  int opcode;
  int w;
  int vl;
  int reg_ext = 0, index_ext = 0, base_ext = 0;
  ssize_t modrm_pos;
  if (at(0) == 0x62) {
    int p0 = at(1), p1 = at(2), p2 = at(3);
    opcode = at(4);
    if (opcode < 0) {
      return false;
    }
    // Outside 64-bit mode, 0x62 is BOUND unless the top bits are set.
    if (!is64 && (p0 & 0xc0) != 0xc0) {
      return false;
    }
    // Map 0F38, nothing from APX.
    if ((p0 & 0x0f) != 0x02) {
      return false;
    }
    // pp = 66, and the bit that must be 1 without APX.
    if ((p1 & 0x07) != 0x05) {
      return false;
    }
    // No zeroing, no broadcast, a mask register other than k0.
    if ((p2 & 0x80) || (p2 & 0x10) || !(p2 & 0x07)) {
      return false;
    }
    int ll = (p2 >> 5) & 3;
    if (ll == 3) {
      return false;
    }
    vl = 16 << ll;
    w = p1 >> 7;
    if (is64) {
      reg_ext = (!(p0 & 0x80) << 3) | (!(p0 & 0x10) << 4);
      index_ext = (!(p0 & 0x40) << 3) | (!(p2 & 0x08) << 4);
      base_ext = !(p0 & 0x20) << 3;
    }
    d->evex = true;
    d->mask_reg = p2 & 0x07;
    if (opcode >= 0x90 && opcode <= 0x93) {
      d->is_scatter = false;
    } else if (opcode >= 0xa0 && opcode <= 0xa3) {
      d->is_scatter = true;
    } else {
      return false;
    }
    modrm_pos = 5;
  } else if (at(0) == 0xc4) {
    int p1 = at(1), p2 = at(2);
    opcode = at(3);
    if (opcode < 0) {
      return false;
    }
    // Outside 64-bit mode, 0xc4 is LES unless the top bits are set.
    if (!is64 && (p1 & 0xc0) != 0xc0) {
      return false;
    }
    // Map 0F38, pp = 66.
    if ((p1 & 0x1f) != 0x02 || (p2 & 0x03) != 0x01) {
      return false;
    }
    if (opcode < 0x90 || opcode > 0x93) {
      return false;
    }
    vl = (p2 & 0x04) ? 32 : 16;
    w = p2 >> 7;
    if (is64) {
      reg_ext = !(p1 & 0x80) << 3;
      index_ext = !(p1 & 0x40) << 3;
      base_ext = !(p1 & 0x20) << 3;
    }
    d->evex = false;
    d->is_scatter = false;
    d->mask_reg = (~p2 >> 3) & (is64 ? 15 : 7);
    modrm_pos = 4;
  } else {
    return false;
  }

  int modrm = at(modrm_pos);
  int sib = at(modrm_pos + 1);
  if (sib < 0) {
    return false;
  }
  int mod = modrm >> 6;
  // VSIB needs a SIB byte.
  if (mod == 3 || (modrm & 7) != 4) {
    return false;
  }
  d->elem_size = w ? 8 : 4;
  d->index_size = (opcode & 1) ? 8 : 4;
  d->num_elems = vl / max(d->elem_size, d->index_size);
  d->vec_reg = ((modrm >> 3) & 7) | reg_ext;
  d->index_reg = ((sib >> 3) & 7) | index_ext;
  d->scale = 1 << (sib >> 6);
  d->base_reg = (sib & 7) | base_ext;

  ssize_t disp_pos = modrm_pos + 2;
  int disp_size = 0;
  if (mod == 0 && (sib & 7) == 5) {
    d->base_reg = -1;
    disp_size = 4;
  } else if (mod == 1) {
    disp_size = 1;
  } else if (mod == 2) {
    disp_size = 4;
  }
  if (at(disp_pos + disp_size - 1) < 0) {
    return false;
  }
  if (disp_size == 1) {
    // EVEX compresses disp8 by the element size.
    d->disp = (int8_t)at(disp_pos) * (d->evex ? d->elem_size : 1);
  } else if (disp_size == 4) {
    int32_t v;
    memcpy(&v, code + i + disp_pos, 4);
    d->disp = v;
  } else {
    d->disp = 0;
  }

  if (is64) {
    d->addr32 = addr_prefix;
  } else {
    // 16-bit addressing can't encode VSIB.
    if (addr_prefix) {
      return false;
    }
    // We don't know the 32-bit FS/GS segment bases.
    if (d->seg_prefix == 0x64 || d->seg_prefix == 0x65) {
      return false;
    }
    d->addr32 = true;
  }
  return true;
}

/* Vector register |reg| is made of these parts, in order. */
static void vector_register_parts(SupportedArch arch, int reg,
                                  GdbServerRegister parts[3]) {
  if (arch == x86) {
    parts[0] = (GdbServerRegister)(DREG_XMM0 + reg);
    parts[1] = (GdbServerRegister)(DREG_YMM0H + reg);
    parts[2] = (GdbServerRegister)(DREG_ZMM0H + reg);
  } else if (reg < 16) {
    parts[0] = (GdbServerRegister)(DREG_64_XMM0 + reg);
    parts[1] = (GdbServerRegister)(DREG_64_YMM0H + reg);
    parts[2] = (GdbServerRegister)(DREG_64_ZMM0H + reg);
  } else {
    parts[0] = (GdbServerRegister)(DREG_64_XMM16 + reg - 16);
    parts[1] = (GdbServerRegister)(DREG_64_YMM16H + reg - 16);
    parts[2] = (GdbServerRegister)(DREG_64_ZMM0H + reg);
  }
}

static const int vector_part_offsets[3] = { 0, 16, 32 };

/* Missing parts (e.g. no AVX-512) read as zero. */
static void read_vector_register(const ExtraRegisters& r, SupportedArch arch,
                                 int reg, uint8_t out[64]) {
  memset(out, 0, 64);
  GdbServerRegister parts[3];
  vector_register_parts(arch, reg, parts);
  for (int p = 0; p < 3; ++p) {
    uint8_t buf[64];
    bool defined = false;
    size_t size = r.read_register(buf, parts[p], &defined);
    if (defined && size <= 64 - (size_t)vector_part_offsets[p]) {
      memcpy(out + vector_part_offsets[p], buf, size);
    }
  }
}

/* Writes only the parts that changed. Fails if a changed part can't be
   written. */
static bool write_vector_register(ExtraRegisters& r, SupportedArch arch,
                                  int reg, const uint8_t value[64]) {
  uint8_t old_value[64];
  read_vector_register(r, arch, reg, old_value);
  GdbServerRegister parts[3];
  vector_register_parts(arch, reg, parts);
  for (int p = 0; p < 3; ++p) {
    int offset = vector_part_offsets[p];
    int size = p == 2 ? 32 : 16;
    if (!memcmp(old_value + offset, value + offset, size)) {
      continue;
    }
    if (!r.write_register(parts[p], value + offset, size)) {
      return false;
    }
  }
  return true;
}

static GdbServerRegister opmask_register(SupportedArch arch, int reg) {
  return (GdbServerRegister)((arch == x86 ? DREG_K0 : DREG_64_K0) + reg);
}

static uint64_t read_opmask_register(const ExtraRegisters& r,
                                     SupportedArch arch, int reg) {
  uint64_t v = 0;
  bool defined = false;
  r.read_register((uint8_t*)&v, opmask_register(arch, reg), &defined);
  return defined ? v : 0;
}

static uint64_t read_gpr(Task* t, int reg) {
  static const GdbServerRegister gprs64[16] = {
    DREG_RAX, DREG_RCX, DREG_RDX, DREG_RBX, DREG_RSP, DREG_RBP,
    DREG_RSI, DREG_RDI, DREG_R8,  DREG_R9,  DREG_R10, DREG_R11,
    DREG_R12, DREG_R13, DREG_R14, DREG_R15
  };
  GdbServerRegister regno = t->arch() == x86
                                ? (GdbServerRegister)(DREG_EAX + reg)
                                : gprs64[reg];
  uint64_t v = 0;
  bool defined = false;
  t->regs().read_register((uint8_t*)&v, regno, &defined);
  DEBUG_ASSERT(defined);
  return v;
}

/* Bits |num_bytes| and up of |cur| are zeroed if they're zero in |rec|.
   Whether these bits get zeroed before the instruction is done isn't
   specified, so follow the recording. */
static void match_zeroed_upper_bytes(uint8_t cur[64], const uint8_t rec[64],
                                     int num_bytes) {
  for (int i = num_bytes; i < 64; ++i) {
    if (rec[i]) {
      return;
    }
  }
  memset(cur + num_bytes, 0, 64 - num_bytes);
}

bool emulate_partial_gather_scatter(ReplayTask* t,
                                    const ExtraRegisters& rec_extra_regs) {
  if (!is_x86ish(t->arch())) {
    return false;
  }
  VsibInstruction d;
  if (!decode_vsib_instruction(t, &d)) {
    return false;
  }
  SupportedArch arch = t->arch();
  ExtraRegisters extra_regs = t->extra_regs();
  if (extra_regs.format() != ExtraRegisters::XSAVE ||
      rec_extra_regs.format() != ExtraRegisters::XSAVE) {
    return false;
  }

  // Bit i set means element i is still to be done.
  uint64_t elems = (uint64_t(1) << d.num_elems) - 1;
  uint64_t kmask = 0, rec_kmask = 0;
  uint8_t vmask[64], rec_vmask[64];
  uint64_t todo = 0, rec_todo = 0;
  if (d.evex) {
    kmask = read_opmask_register(extra_regs, arch, d.mask_reg);
    rec_kmask = read_opmask_register(rec_extra_regs, arch, d.mask_reg);
    todo = kmask & elems;
    rec_todo = rec_kmask & elems;
  } else {
    read_vector_register(extra_regs, arch, d.mask_reg, vmask);
    read_vector_register(rec_extra_regs, arch, d.mask_reg, rec_vmask);
    for (int i = 0; i < d.num_elems; ++i) {
      int msb = (i + 1) * d.elem_size - 1;
      todo |= uint64_t(vmask[msb] >> 7) << i;
      rec_todo |= uint64_t(rec_vmask[msb] >> 7) << i;
    }
  }
  if (rec_todo & ~todo) {
    // Replay has already done elements that recording hadn't.
    return false;
  }
  uint64_t to_do_now = todo & ~rec_todo;
  if (!to_do_now) {
    return false;
  }

  uint8_t vec[64], rec_vec[64], index[64];
  read_vector_register(extra_regs, arch, d.vec_reg, vec);
  read_vector_register(rec_extra_regs, arch, d.vec_reg, rec_vec);
  read_vector_register(extra_regs, arch, d.index_reg, index);
  uint64_t base = d.base_reg >= 0 ? read_gpr(t, d.base_reg) : 0;
  uint64_t seg_base = 0;
  if (d.seg_prefix == 0x64) {
    seg_base = t->regs().fs_base();
  } else if (d.seg_prefix == 0x65) {
    seg_base = t->regs().gs_base();
  }

  struct Store {
    remote_ptr<void> addr;
    uint8_t bytes[8];
  };
  vector<Store> stores;
  vector<remote_ptr<void>> accessed;
  for (int i = 0; i < d.num_elems; ++i) {
    if (!(to_do_now & (uint64_t(1) << i))) {
      continue;
    }
    int64_t idx;
    if (d.index_size == 4) {
      int32_t v;
      memcpy(&v, index + i * 4, 4);
      idx = v;
    } else {
      memcpy(&idx, index + i * 8, 8);
    }
    uint64_t addr = base + (uint64_t)idx * d.scale + (uint64_t)d.disp;
    if (d.addr32) {
      addr = (uint32_t)addr;
    }
    addr += seg_base;
    accessed.push_back(remote_ptr<void>(addr));
    uint8_t* lane = vec + i * d.elem_size;
    if (d.is_scatter) {
      Store s;
      s.addr = remote_ptr<void>(addr);
      memcpy(s.bytes, lane, d.elem_size);
      stores.push_back(s);
    } else if (t->read_bytes_fallible(remote_ptr<void>(addr), d.elem_size,
                                      lane) != d.elem_size) {
      LOG(debug) << "  gather element " << i << " at "
                 << remote_ptr<void>(addr) << " isn't readable";
      return false;
    }
    if (!d.evex) {
      memset(vmask + i * d.elem_size, 0, d.elem_size);
    }
  }

  ExtraRegisters new_extra_regs = extra_regs;
  bool ok = true;
  if (d.evex) {
    uint64_t new_kmask = kmask & ~to_do_now;
    if (!(rec_kmask & ~elems)) {
      new_kmask &= elems;
    }
    ok = new_extra_regs.write_register(opmask_register(arch, d.mask_reg),
                                       &new_kmask, sizeof(new_kmask));
  } else {
    match_zeroed_upper_bytes(vmask, rec_vmask, d.num_elems * d.elem_size);
    ok = write_vector_register(new_extra_regs, arch, d.mask_reg, vmask);
  }
  if (ok && !d.is_scatter) {
    match_zeroed_upper_bytes(vec, rec_vec, d.num_elems * d.elem_size);
    ok = write_vector_register(new_extra_regs, arch, d.vec_reg, vec);
  }
  if (!ok) {
    return false;
  }
  if (!new_extra_regs.matches(rec_extra_regs)) {
    LOG(debug) << "  emulating gather/scatter elements 0x" << hex
               << to_do_now << dec << " doesn't reach the recorded state: "
               << new_extra_regs.compare_with(rec_extra_regs);
    return false;
  }

  LOG(debug) << "  emulated " << (d.is_scatter ? "scatter" : "gather")
             << " elements 0x" << hex << to_do_now << dec
             << " done during recording";
  // Elements are done from the lowest, which is the order the
  // instruction guarantees for overlapping stores.
  for (auto& s : stores) {
    bool write_ok = true;
    t->write_bytes_helper(s.addr, d.elem_size, s.bytes, &write_ok);
    ASSERT(t, write_ok) << "Can't write scatter element at " << s.addr;
  }
  t->set_extra_regs(new_extra_regs);
  // Debug status doesn't report these accesses, so tell watchpoints about
  // them (writes that change a watched value were reported above).
  for (auto addr : accessed) {
    t->vm()->notify_emulated_access(MemoryRange(addr, d.elem_size));
  }
  return true;
}

} // namespace rr
