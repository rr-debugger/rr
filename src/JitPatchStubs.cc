/* -*- Mode: C++; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "JitPatchStubs.h"

#include <elf.h>
#include <stdint.h>
#include <string.h>

#include <algorithm>

#include "log.h"

using namespace std;

namespace rr {

namespace {

// DWARF call frame instructions and expression operations.
enum {
  DW_CFA_nop = 0x00,
  DW_CFA_advance_loc1 = 0x02,
  DW_CFA_advance_loc2 = 0x03,
  DW_CFA_same_value = 0x08,
  DW_CFA_def_cfa = 0x0c,
  DW_CFA_def_cfa_expression = 0x0f,
  DW_CFA_expression = 0x10,
  DW_CFA_val_offset = 0x14,
  DW_CFA_val_expression = 0x16,
  DW_CFA_advance_loc = 0x40,
  DW_OP_deref = 0x06,
  DW_OP_constu = 0x10,
  DW_OP_breg0 = 0x70,
  DW_OP_bregx = 0x92,
  DW_EH_PE_absptr = 0x00,
};

struct ArchInfo {
  bool is_64;
  uint16_t machine;
  // DWARF register numbers. The return address column is the caller's pc.
  int sp_reg;
  int ra_reg;
  int data_align;
  // The registers that have the stub's values in the caller, unless the
  // stub's register rules say otherwise. sp and pc have their own rules, and
  // other registers are left unspecified.
  vector<int> same_value_regs;
};

bool get_arch_info(SupportedArch arch, ArchInfo* info) {
  switch (arch) {
    case x86_64:
      // rax, rdx, rcx, rbx, rsi, rdi, rbp, rsp, r8-r15 are 0-15, rip is 16,
      // xmm0-15 are 17-32, rflags is 49.
      *info = { true, EM_X86_64, 7, 16, -8, {} };
      for (int r = 0; r <= 32; ++r) {
        if (r != 7 && r != 16) {
          info->same_value_regs.push_back(r);
        }
      }
      info->same_value_regs.push_back(49);
      return true;
    case x86:
      // eax, ecx, edx, ebx, esp, ebp, esi, edi are 0-7, eip is 8, eflags is
      // 9, xmm0-7 are 21-28.
      *info = { false, EM_386, 4, 8, -4, { 0, 1, 2, 3, 5, 6, 7, 9 } };
      for (int r = 21; r <= 28; ++r) {
        info->same_value_regs.push_back(r);
      }
      return true;
    case aarch64:
      // x0-x30 are 0-30, sp is 31, pc is 32, v0-v31 are 64-95. The return
      // address column is pc, not x30: the caller's x30 is its own (e.g. a
      // leaf function's return address), so it needs its own rule.
      *info = { true, EM_AARCH64, 31, 32, -8, {} };
      for (int r = 0; r <= 30; ++r) {
        info->same_value_regs.push_back(r);
      }
      for (int r = 64; r <= 95; ++r) {
        info->same_value_regs.push_back(r);
      }
      return true;
    default:
      return false;
  }
}

struct Buf {
  vector<uint8_t> data;

  size_t size() const { return data.size(); }
  void u8(uint8_t v) { data.push_back(v); }
  void bytes(const void* p, size_t n) {
    data.insert(data.end(), (const uint8_t*)p, (const uint8_t*)p + n);
  }
  void u32(uint32_t v) { bytes(&v, sizeof(v)); }
  void addr(uint64_t v, bool is_64) {
    if (is_64) {
      bytes(&v, 8);
    } else {
      u32((uint32_t)v);
    }
  }
  void uleb(uint64_t v) {
    do {
      uint8_t b = v & 0x7f;
      v >>= 7;
      u8(v ? (b | 0x80) : b);
    } while (v);
  }
  void sleb(int64_t v) {
    while (true) {
      uint8_t b = v & 0x7f;
      v >>= 7;
      if ((v == 0 && !(b & 0x40)) || (v == -1 && (b & 0x40))) {
        u8(b);
        return;
      }
      u8(b | 0x80);
    }
  }
  void put_u32(size_t at, uint32_t v) { memcpy(data.data() + at, &v, 4); }
  void align(size_t n) {
    while (data.size() % n) {
      u8(0);
    }
  }
};

void cfa_expression(Buf& b, const Buf& expr) {
  b.u8(DW_CFA_def_cfa_expression);
  b.uleb(expr.size());
  b.bytes(expr.data.data(), expr.size());
}

// DW_CFA_expression or DW_CFA_val_expression |op| for |reg|.
void reg_expression(Buf& b, uint8_t op, uint32_t reg, const Buf& expr) {
  b.u8(op);
  b.uleb(reg);
  b.uleb(expr.size());
  b.bytes(expr.data.data(), expr.size());
}

// Push |reg| + |offset|.
void breg(Buf& expr, uint32_t reg, int64_t offset) {
  if (reg < 32) {
    expr.u8(DW_OP_breg0 + reg);
  } else {
    expr.u8(DW_OP_bregx);
    expr.uleb(reg);
  }
  expr.sleb(offset);
}

void cfa_rule(Buf& b, const ArchInfo& a, const PatchStubCfaRule& rule) {
  Buf expr;
  switch (rule.kind) {
    case PatchStubCfaRule::SP_PLUS:
      if (rule.value >= 0) {
        b.u8(DW_CFA_def_cfa);
        b.uleb(a.sp_reg);
        b.uleb(rule.value);
        return;
      }
      breg(expr, a.sp_reg, rule.value);
      break;
    case PatchStubCfaRule::DEREF_SP_PLUS:
      breg(expr, a.sp_reg, rule.value);
      expr.u8(DW_OP_deref);
      break;
    case PatchStubCfaRule::DEREF_ADDR:
      expr.u8(DW_OP_constu);
      expr.uleb((uint64_t)rule.value);
      expr.u8(DW_OP_deref);
      break;
  }
  cfa_expression(b, expr);
}

void reg_rule(Buf& b, const PatchStubRegRule& rule) {
  Buf expr;
  switch (rule.kind) {
    case PatchStubRegRule::SAME_VALUE:
      b.u8(DW_CFA_same_value);
      b.uleb(rule.reg);
      return;
    case PatchStubRegRule::REG_PLUS:
      breg(expr, rule.base, rule.value);
      reg_expression(b, DW_CFA_val_expression, rule.reg, expr);
      return;
    case PatchStubRegRule::DEREF_REG_PLUS:
      // The register is saved at base + value.
      breg(expr, rule.base, rule.value);
      reg_expression(b, DW_CFA_expression, rule.reg, expr);
      return;
    case PatchStubRegRule::DEREF_ADDR:
      expr.u8(DW_OP_constu);
      expr.uleb((uint64_t)rule.value);
      reg_expression(b, DW_CFA_expression, rule.reg, expr);
      return;
  }
}

void advance(Buf& b, uint32_t delta) {
  if (delta == 0) {
    return;
  }
  if (delta < 0x40) {
    b.u8(DW_CFA_advance_loc | delta);
  } else if (delta < 0x100) {
    b.u8(DW_CFA_advance_loc1);
    b.u8(delta);
  } else {
    DEBUG_ASSERT(delta < 0x10000);
    b.u8(DW_CFA_advance_loc2);
    uint16_t d = delta;
    b.bytes(&d, 2);
  }
}

// Pad the CIE or FDE starting at |start| with nops to a multiple of the
// address size and fill in its length.
void finish_entry(Buf& b, size_t start, size_t addr_size) {
  while ((b.size() - start) % addr_size) {
    b.u8(DW_CFA_nop);
  }
  b.put_u32(start, b.size() - start - 4);
}

vector<uint8_t> build_eh_frame(const ArchInfo& a,
                               const vector<const PatchStub*>& stubs,
                               bool signal_frames) {
  size_t addr_size = a.is_64 ? 8 : 4;
  Buf b;
  size_t cie = b.size();
  b.u32(0); // length
  b.u32(0); // CIE id
  b.u8(1);  // version
  if (signal_frames) {
    b.bytes("zRS", 4);
  } else {
    b.bytes("zR", 3);
  }
  b.uleb(1); // code alignment factor
  b.sleb(a.data_align);
  b.u8(a.ra_reg);
  b.uleb(1); // augmentation data: the FDE address encoding
  b.u8(DW_EH_PE_absptr);
  for (int r : a.same_value_regs) {
    b.u8(DW_CFA_same_value);
    b.uleb(r);
  }
  // The caller's stack pointer is the CFA.
  b.u8(DW_CFA_val_offset);
  b.uleb(a.sp_reg);
  b.uleb(0);
  finish_entry(b, cie, addr_size);

  for (const PatchStub* stub : stubs) {
    size_t fde = b.size();
    b.u32(0); // length
    b.u32(fde + 4 - cie); // CIE pointer: back to the CIE from this field
    b.addr(stub->start.as_int(), a.is_64);
    b.addr(stub->size, a.is_64);
    b.uleb(0); // augmentation data length
    // The caller is the patched code at the stub's return address.
    Buf ra;
    ra.u8(DW_OP_constu);
    ra.uleb(stub->return_addr.as_int());
    b.u8(DW_CFA_val_expression);
    b.uleb(a.ra_reg);
    b.uleb(ra.size());
    b.bytes(ra.data.data(), ra.size());

    // The CFA rules and the register rules, in offset order.
    const vector<PatchStubCfaRule>& cfa_rules = stub->cfa_rules;
    const vector<PatchStubRegRule>& reg_rules = stub->reg_rules;
    size_t c = 0;
    size_t r = 0;
    uint32_t loc = 0;
    while (c < cfa_rules.size() || r < reg_rules.size()) {
      uint32_t offset = UINT32_MAX;
      if (c < cfa_rules.size()) {
        offset = cfa_rules[c].offset;
      }
      if (r < reg_rules.size()) {
        offset = min(offset, reg_rules[r].offset);
      }
      if (offset < loc || offset >= stub->size) {
        break;
      }
      advance(b, offset - loc);
      loc = offset;
      for (; c < cfa_rules.size() && cfa_rules[c].offset == loc; ++c) {
        cfa_rule(b, a, cfa_rules[c]);
      }
      for (; r < reg_rules.size() && reg_rules[r].offset == loc; ++r) {
        reg_rule(b, reg_rules[r]);
      }
    }
    finish_entry(b, fde, addr_size);
  }
  b.u32(0); // terminator
  return b.data;
}

const char stub_symbol_name[] = "rr_extended_jump_patch";

template <typename Ehdr, typename Shdr, typename Sym>
vector<uint8_t> build_elf(const ArchInfo& a,
                          const vector<const PatchStub*>& stubs,
                          bool signal_frames) {
  vector<uint8_t> eh_frame = build_eh_frame(a, stubs, signal_frames);

  // A NOBITS .text section for each group of nearby stubs (in practice, each
  // stub page), so that debuggers attribute the stubs' addresses to us.
  struct Group {
    uint64_t start;
    uint64_t end;
  };
  vector<Group> groups;
  vector<size_t> stub_group;
  for (const PatchStub* stub : stubs) {
    uint64_t start = stub->start.as_int();
    uint64_t end = start + stub->size;
    if (groups.empty() || start < groups.back().end ||
        start - groups.back().end >= 4096) {
      groups.push_back({ start, end });
    } else {
      groups.back().end = end;
    }
    stub_group.push_back(groups.size() - 1);
  }

  string shstrtab("\0", 1);
  auto add_name = [&](const char* name) {
    size_t ret = shstrtab.size();
    shstrtab += name;
    shstrtab += '\0';
    return ret;
  };
  size_t text_name = add_name(".text");
  size_t eh_frame_name = add_name(".eh_frame");
  size_t symtab_name = add_name(".symtab");
  size_t strtab_name = add_name(".strtab");
  size_t shstrtab_name = add_name(".shstrtab");
  string strtab("\0", 1);
  strtab += stub_symbol_name;
  strtab += '\0';

  // Section indices.
  size_t first_text = 1;
  size_t eh_frame_index = first_text + groups.size();
  size_t symtab_index = eh_frame_index + 1;
  size_t strtab_index = symtab_index + 1;
  size_t shstrtab_index = strtab_index + 1;
  size_t num_sections = shstrtab_index + 1;

  vector<Sym> syms(1 + stubs.size());
  memset(syms.data(), 0, syms.size() * sizeof(Sym));
  for (size_t i = 0; i < stubs.size(); ++i) {
    Sym& s = syms[i + 1];
    s.st_name = 1;
    s.st_info = (STB_LOCAL << 4) | STT_FUNC;
    s.st_shndx = first_text + stub_group[i];
    s.st_value = stubs[i]->start.as_int();
    s.st_size = stubs[i]->size;
  }

  Buf f;
  f.data.resize(sizeof(Ehdr));
  f.align(8);
  size_t eh_frame_offset = f.size();
  f.bytes(eh_frame.data(), eh_frame.size());
  f.align(8);
  size_t symtab_offset = f.size();
  f.bytes(syms.data(), syms.size() * sizeof(Sym));
  size_t strtab_offset = f.size();
  f.bytes(strtab.data(), strtab.size());
  size_t shstrtab_offset = f.size();
  f.bytes(shstrtab.data(), shstrtab.size());
  f.align(8);
  size_t shdrs_offset = f.size();

  vector<Shdr> shdrs(num_sections);
  memset(shdrs.data(), 0, shdrs.size() * sizeof(Shdr));
  for (size_t i = 0; i < groups.size(); ++i) {
    Shdr& s = shdrs[first_text + i];
    s.sh_name = text_name;
    s.sh_type = SHT_NOBITS;
    s.sh_flags = SHF_ALLOC | SHF_EXECINSTR;
    s.sh_addr = groups[i].start;
    s.sh_offset = eh_frame_offset;
    s.sh_size = groups[i].end - groups[i].start;
    s.sh_addralign = 1;
  }
  Shdr& e = shdrs[eh_frame_index];
  e.sh_name = eh_frame_name;
  e.sh_type = SHT_PROGBITS;
  e.sh_offset = eh_frame_offset;
  e.sh_size = eh_frame.size();
  e.sh_addralign = a.is_64 ? 8 : 4;
  Shdr& st = shdrs[symtab_index];
  st.sh_name = symtab_name;
  st.sh_type = SHT_SYMTAB;
  st.sh_offset = symtab_offset;
  st.sh_size = syms.size() * sizeof(Sym);
  st.sh_link = strtab_index;
  st.sh_info = syms.size(); // all symbols are local
  st.sh_addralign = a.is_64 ? 8 : 4;
  st.sh_entsize = sizeof(Sym);
  Shdr& str = shdrs[strtab_index];
  str.sh_name = strtab_name;
  str.sh_type = SHT_STRTAB;
  str.sh_offset = strtab_offset;
  str.sh_size = strtab.size();
  str.sh_addralign = 1;
  Shdr& shstr = shdrs[shstrtab_index];
  shstr.sh_name = shstrtab_name;
  shstr.sh_type = SHT_STRTAB;
  shstr.sh_offset = shstrtab_offset;
  shstr.sh_size = shstrtab.size();
  shstr.sh_addralign = 1;
  f.bytes(shdrs.data(), shdrs.size() * sizeof(Shdr));

  Ehdr h;
  memset(&h, 0, sizeof(h));
  memcpy(h.e_ident, ELFMAG, SELFMAG);
  h.e_ident[EI_CLASS] = a.is_64 ? ELFCLASS64 : ELFCLASS32;
  h.e_ident[EI_DATA] = ELFDATA2LSB;
  h.e_ident[EI_VERSION] = EV_CURRENT;
  h.e_ident[EI_OSABI] = ELFOSABI_SYSV;
  h.e_type = ET_DYN;
  h.e_machine = a.machine;
  h.e_version = EV_CURRENT;
  h.e_shoff = shdrs_offset;
  h.e_ehsize = sizeof(Ehdr);
  h.e_shentsize = sizeof(Shdr);
  h.e_shnum = num_sections;
  h.e_shstrndx = shstrtab_index;
  memcpy(f.data.data(), &h, sizeof(h));
  return f.data;
}

} // namespace

vector<uint8_t> jit_image_for_patch_stubs(
    SupportedArch arch, const vector<const PatchStub*>& stubs,
    bool signal_frames) {
  ArchInfo a;
  if (stubs.empty() || !get_arch_info(arch, &a)) {
    return vector<uint8_t>();
  }
  if (a.is_64) {
    return build_elf<Elf64_Ehdr, Elf64_Shdr, Elf64_Sym>(a, stubs,
                                                        signal_frames);
  }
  return build_elf<Elf32_Ehdr, Elf32_Shdr, Elf32_Sym>(a, stubs, signal_frames);
}

} // namespace rr
