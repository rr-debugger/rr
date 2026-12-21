/* -*- Mode: C++; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "JitPatchStubs.h"

#include <elf.h>
#include <string.h>

#include <algorithm>

#include "Task.h"
#include "log.h"

using namespace std;

namespace rr {

// The same as in extended_jump_template.S. The CFI of 32-bit objects has only
// the low half.
static const uint64_t RETURN_ADDRESS_PLACEHOLDER = 0x72725f5f4a52494dULL;

struct Elf32 {
  typedef Elf32_Ehdr Ehdr;
  typedef Elf32_Shdr Shdr;
  typedef Elf32_Sym Sym;
  typedef uint32_t Addr;
};
struct Elf64 {
  typedef Elf64_Ehdr Ehdr;
  typedef Elf64_Shdr Shdr;
  typedef Elf64_Sym Sym;
  typedef uint64_t Addr;
};

template <typename Elf>
static vector<uint8_t> read_object(Task* t, remote_ptr<uint8_t> addr) {
  bool ok = true;
  auto header = t->read_mem(addr.cast<typename Elf::Ehdr>(), &ok);
  if (!ok) {
    return vector<uint8_t>();
  }
  // Linkers put the section headers at the end.
  size_t size = header.e_shoff + header.e_shnum * header.e_shentsize;
  auto object = t->read_mem(addr, size, &ok);
  return ok ? object : vector<uint8_t>();
}

vector<uint8_t> read_extended_jump_object(Task* t, remote_ptr<void> addr) {
  bool ok = true;
  auto ident = t->read_mem(addr.cast<uint8_t>(), EI_NIDENT, &ok);
  if (!ok || memcmp(ident.data(), ELFMAG, SELFMAG)) {
    return vector<uint8_t>();
  }
  return ident[EI_CLASS] == ELFCLASS64
             ? read_object<Elf64>(t, addr.cast<uint8_t>())
             : read_object<Elf32>(t, addr.cast<uint8_t>());
}

template <typename Elf>
static typename Elf::Shdr* section_headers(vector<uint8_t>& object) {
  auto header = reinterpret_cast<typename Elf::Ehdr*>(object.data());
  return reinterpret_cast<typename Elf::Shdr*>(object.data() +
                                               header->e_shoff);
}

template <typename Elf> static vector<uint8_t> code(vector<uint8_t> object) {
  auto header = reinterpret_cast<typename Elf::Ehdr*>(object.data());
  auto sections = section_headers<Elf>(object);
  for (int i = 0; i < header->e_shnum; ++i) {
    if (sections[i].sh_flags & SHF_EXECINSTR) {
      auto start = object.begin() + sections[i].sh_offset;
      return vector<uint8_t>(start, start + sections[i].sh_size);
    }
  }
  return vector<uint8_t>();
}

vector<uint8_t> extended_jump_object_code(const vector<uint8_t>& object) {
  if (object.empty()) {
    return vector<uint8_t>();
  }
  return object[EI_CLASS] == ELFCLASS64 ? code<Elf64>(object)
                                        : code<Elf32>(object);
}

template <typename Elf>
static void relocate(vector<uint8_t>& object, const PatchStub& stub) {
  typedef typename Elf::Addr Addr;
  typedef typename Elf::Sym Sym;
  auto header = reinterpret_cast<typename Elf::Ehdr*>(object.data());
  auto sections = section_headers<Elf>(object);
  Addr start = stub.start.as_int();

  // There is nothing to load.
  header->e_type = ET_DYN;
  header->e_phoff = 0;
  header->e_phnum = 0;
  for (int i = 0; i < header->e_shnum; ++i) {
    auto& section = sections[i];
    uint8_t* contents = object.data() + section.sh_offset;
    if (section.sh_flags & SHF_EXECINSTR) {
      section.sh_addr += start;
      section.sh_type = SHT_NOBITS;
    } else if (section.sh_flags & SHF_ALLOC) {
      // .eh_frame. The CFI contains the distance between this section and the
      // code, so this has to move too, but it isn't in the tracee's memory.
      section.sh_addr += start;
      section.sh_flags = 0;
      Addr placeholder = (Addr)RETURN_ADDRESS_PLACEHOLDER;
      Addr return_addr = stub.return_addr.as_int();
      auto bytes = reinterpret_cast<uint8_t*>(&placeholder);
      auto end = contents + section.sh_size;
      auto pos = search(contents, end, bytes, bytes + sizeof(placeholder));
      // The CFI doesn't use the address if the hook executes a 'ret'.
      DEBUG_ASSERT((pos == end) == (stub.popped_stack != 0));
      if (pos != end) {
        memcpy(pos, &return_addr, sizeof(return_addr));
      }
    } else if (section.sh_type == SHT_SYMTAB) {
      auto symbols = reinterpret_cast<Sym*>(contents);
      for (size_t j = 0; j < section.sh_size / sizeof(Sym); ++j) {
        // The st_info macros are the same for 32-bit and 64-bit ELF.
        if (ELF64_ST_TYPE(symbols[j].st_info) == STT_SECTION) {
          // Some linkers create these. LLDB would find the one for .text
          // instead of the function symbol, which has the same address.
          memset(&symbols[j], 0, sizeof(Sym));
        } else if (symbols[j].st_shndx != SHN_UNDEF &&
                   symbols[j].st_shndx != SHN_ABS) {
          symbols[j].st_value += start;
        }
      }
    }
  }
}

void relocate_extended_jump_object(vector<uint8_t>& object,
                                   const PatchStub& stub) {
  if (object[EI_CLASS] == ELFCLASS64) {
    relocate<Elf64>(object, stub);
  } else {
    relocate<Elf32>(object, stub);
  }
}

} // namespace rr
