/* -*- Mode: C++; tab-width: 8; c-basic-offset: 2; indent-tabs-mode: nil; -*- */

#include "DebuggerExtensionCommandHandler.h"
#include "DebuggerExtensionCommand.h"
#include "log.h"

#include <sstream>
#include <vector>

using namespace std;

namespace rr {

// HashMap would be better here but the unordered_map API is annoying
// and linear search is fine.
static vector<DebuggerExtensionCommand*>* debugger_command_list;

static void print_python_string_array(ostream& out, const std::vector<std::string>& strs) {
  out << "[";
  for (size_t i = 0; i < strs.size(); i++) {
    if (i > 0) {
      out << ", ";
    }
    out << "'" << strs[i] << "'";
  }
  out << "]";
}

static void gdb_macro_binding(ostream& out, const DebuggerExtensionCommand& cmd) {
  out << "python " << cmd.macro_name() << "('" << cmd.name() << "', ";
  print_python_string_array(out, cmd.auto_args());
  out << ")\n";
  if (!cmd.docs().empty()) {
    out << "document " << cmd.name() << "\n" << cmd.docs() << "\nend\n";
  }
}

static const char shared_python[] = R"Delimiter(
def hex_unescape(string):
    str_len = len(string)
    if str_len % 2: # check for unexpected string length
        return ""
    result = bytearray()
    try:
        pos = 0
        while pos < str_len:
            hex_char = string[pos:pos+2]
            result.append(int(hex_char, 16))
            pos += 2
    except: # check for unexpected string value
        return ""
    return result.decode('utf-8')

def hex_escape(string):
    result = ""
    for curr_char in string.encode('utf-8'):
        if isinstance(curr_char, str):
            curr_char = ord(curr_char)
        result += format(curr_char, '02x')
    return result
)Delimiter";

string DebuggerExtensionCommandHandler::gdb_macros() {
  DebuggerExtensionCommand::init_auto_args();
  stringstream ss;
  ss << R"Delimiter(set python print-stack full
python
import re
)Delimiter"
    << shared_python
    << R"Delimiter(
class RRWhere(gdb.Command):
    """Helper to get the location for checkpoints/history. Used by auto-args"""
    def __init__(self):
        gdb.Command.__init__(self, 'rr-where',
                             gdb.COMMAND_USER, gdb.COMPLETE_NONE, False)

    def invoke(self, arg, from_tty):
#Get the symbol name from 'frame 0' in the format:
# '#0  0x00007f9d81a04c46 in _dl_start (arg=0x7ffee1f1c740) at rtld.c:356
# 356 in rtld.c'
        try:
            rv = gdb.execute('frame 0', to_string=True)
        except:
            rv = "???" # This may occurs if we're not running
        m = re.match(r"#0\w*(.*)", rv);
        if m:
            rv = m.group(1)
        else:
            rv = rv + "???"
        gdb.write(rv)

RRWhere()

class RRDenied(gdb.Command):
    """Helper to prevent use of breaking commands. Used by auto-args"""
    def __init__(self):
        gdb.Command.__init__(self, 'rr-denied',
                             gdb.COMMAND_USER, gdb.COMPLETE_NONE, False)

    def invoke(self, arg, from_tty):
        raise gdb.GdbError("Execution of '" + arg + "' is not possible in recorded executions.")

RRDenied()

class RRCmd(gdb.Command):
    def __init__(self, name, auto_args):
        gdb.Command.__init__(self, name,
                             gdb.COMMAND_USER, gdb.COMPLETE_NONE, False)
        self.cmd_name = name
        self.auto_args = auto_args

    def invoke(self, arg, from_tty):
        args = gdb.string_to_argv(arg)
        self.rr_cmd(args)

    def rr_cmd(self, args):
        # Ensure gdb tells rr its current thread
        curr_thread = gdb.selected_thread()
        cmd_prefix = ("maint packet qRRCmd:%s:%d"%
            (self.cmd_name, -1 if curr_thread is None else curr_thread.ptid[1]))
        arg_strs = []
        for auto_arg in self.auto_args:
            arg_strs.append(":" + hex_escape(gdb.execute(auto_arg, to_string=True)))
        for arg in args:
            arg_strs.append(":" + hex_escape(arg))
        rv = gdb.execute(cmd_prefix + ''.join(arg_strs), to_string=True);
        # Under gdb's MI interpreter the captured output is MI-escaped
        # (received: \"...\"), so allow backslashes around the quotes.
        rv_match = re.search(r'received: \\*"([^"\\]*)\\*"', rv, re.MULTILINE);
        if not rv_match:
            gdb.write("Response error: " + rv)
            return
        response = hex_unescape(rv_match.group(1))
        if response != '\n':
            gdb.write(response)

class RRRefreshCmd(RRCmd):
    def __init__(self, name, auto_args):
        RRCmd.__init__(self, name, auto_args)

    def invoke(self, arg, from_tty):
        args = gdb.string_to_argv(arg)
        self.rr_cmd(args)
        gdb.execute("continue", to_string=True)

def history_push(p):
    # ensure any output (e.g. produced by breakpoint commands running during our
    # processing, that were triggered by the stop we've been notified for)
    # is echoed as normal.
    gdb.execute("rr-history-push")

rr_suppress_run_hook = False

class RRHookRun(gdb.Command):
    def __init__(self):
        gdb.Command.__init__(self, 'rr-hook-run',
                             gdb.COMMAND_USER, gdb.COMPLETE_NONE, False)
        
    def invoke(self, arg, from_tty):  
      thread = int(gdb.parse_and_eval("$_thread"))
      if thread != 0 and not rr_suppress_run_hook:
        gdb.execute("stepi")
     
class RRSetSuppressRunHook(gdb.Command):
    def __init__(self):
        gdb.Command.__init__(self, 'rr-set-suppress-run-hook',
                             gdb.COMMAND_USER, gdb.COMPLETE_NONE, False)
        
    def invoke(self, arg, from_tty):
      rr_suppress_run_hook = arg == '1'

RRHookRun()
RRSetSuppressRunHook()

def rr_query(cmd_name, args):
    """Send rr the command cmd_name with args for the selected thread, and
    return rr's response. This uses 'maint packet' like RRCmd does, because
    gdb.RemoteTargetConnection.send_packet switches threads, which unwinders
    must not do."""
    thread = gdb.selected_thread()
    packet = ("maint packet qRRCmd:%s:%d" %
        (cmd_name, -1 if thread is None else thread.ptid[1]))
    for arg in args:
        packet += ":" + hex_escape(arg)
    rv = gdb.execute(packet, to_string=True)
    rv_match = re.search(r'received: \\*"([^"\\]*)\\*"', rv, re.MULTILINE)
    if not rv_match:
        return ''
    return hex_unescape(rv_match.group(1)).strip()

# gdb's names of the registers with DWARF numbers 0, 1, ... up to the pc.
rr_dwarf_registers = {
    'i386:x86-64': ['rax', 'rdx', 'rcx', 'rbx', 'rsi', 'rdi', 'rbp', 'rsp'] +
        ['r%d' % i for i in range(8, 16)] + ['rip'],
    'i386': ['eax', 'ecx', 'edx', 'ebx', 'esp', 'ebp', 'esi', 'edi', 'eip'],
    'aarch64': ['x%d' % i for i in range(31)] + ['sp', 'pc'],
}
# The DWARF numbers of the pc and the stack pointer.
rr_dwarf_pc_sp = {'i386:x86-64': (16, 7), 'i386': (8, 4), 'aarch64': (32, 31)}
# The registers to save in gdb versions without gdb.Architecture.registers.
rr_frame_registers = {
    'i386:x86-64': rr_dwarf_registers['i386:x86-64'] + ['eflags'],
    'i386': rr_dwarf_registers['i386'] + ['eflags'],
    'aarch64': rr_dwarf_registers['aarch64'] + ['cpsr'],
}

# Before version 15, gdb ignores an unwinder's result if one of the saved
# registers isn't entirely available. Later versions only ignore that register.
try:
    rr_check_saved_registers = int(gdb.VERSION.split('.')[0]) < 15
except ValueError:
    rr_check_saved_registers = True

def rr_value_available(value):
    """Whether a register's value is entirely available."""
    try:
        if value.is_optimized_out:
            return False
        if value.type.strip_typedefs().code in (gdb.TYPE_CODE_INT,
                                                gdb.TYPE_CODE_PTR,
                                                gdb.TYPE_CODE_FLAGS):
            int(value)
            return True
        return '<unavailable>' not in str(value)
    except gdb.error:
        return False

class RRCfiError(Exception):
    pass

def rr_read_memory(addr, size):
    return bytearray(bytes(gdb.selected_inferior().read_memory(addr, size)))

class RRDwarfReader(object):
    """Reads DWARF data that is at the address addr of the inferior."""
    def __init__(self, data, addr=0):
        self.data = data
        self.addr = addr
        self.pos = 0

    def at_end(self):
        return self.pos >= len(self.data)

    def take(self, size):
        if self.pos + size > len(self.data):
            raise RRCfiError('unexpected end of data')
        self.pos += size
        return self.data[self.pos - size:self.pos]

    def uint(self, size):
        return sum(b << (8 * i) for i, b in enumerate(self.take(size)))

    def sint(self, size):
        value = self.uint(size)
        return value - ((value >> (8 * size - 1)) << (8 * size))

    def uleb(self):
        value = shift = 0
        while True:
            byte = self.uint(1)
            value |= (byte & 0x7f) << shift
            shift += 7
            if not byte & 0x80:
                self.leb_sign = (byte >> 6) << shift
                return value

    def sleb(self):
        value = self.uleb()
        return value - self.leb_sign

    def block(self):
        return self.take(self.uleb())

    def sdata4_pointer(self, encoding, datarel=0):
        """Read a pointer. The linkers use only these two encodings here."""
        here = self.addr + self.pos
        if encoding == 0x1b: # DW_EH_PE_pcrel | DW_EH_PE_sdata4
            return here + self.sint(4)
        if encoding == 0x3b: # DW_EH_PE_datarel | DW_EH_PE_sdata4
            return datarel + self.sint(4)
        raise RRCfiError('unsupported pointer encoding 0x%x' % encoding)

def rr_find_eh_frame_hdr(addr):
    """The address and size of .eh_frame_hdr in the ELF file mapped around
    addr."""
    # The ELF header is at the start of the page where the library starts.
    base = addr & ~0xfff
    for i in range(256):
        try:
            if rr_read_memory(base, 4) == bytearray(b'\x7fELF'):
                break
        except gdb.error:
            # There can be gaps between the segments.
            pass
        base -= 0x1000
    else:
        raise RRCfiError('no ELF header')
    header = rr_read_memory(base, 64)
    is_64 = header[4] == 2
    phoff = RRDwarfReader(header[32:40] if is_64
                          else header[28:32]).uint(8 if is_64 else 4)
    entry = RRDwarfReader(header[54:58] if is_64 else header[42:46])
    phentsize = entry.uint(2)
    phnum = entry.uint(2)
    for i in range(phnum):
        ph = RRDwarfReader(rr_read_memory(base + phoff + i * phentsize,
                                          phentsize))
        if ph.uint(4) == 0x6474e550: # PT_GNU_EH_FRAME
            ph.pos = 16 if is_64 else 8
            vaddr = ph.uint(8 if is_64 else 4)
            ph.pos = 40 if is_64 else 20
            return base + vaddr, ph.uint(8 if is_64 else 4)
    raise RRCfiError('no .eh_frame_hdr')

class RRCfi(object):
    """The CFI of the function at addr, from its library's .eh_frame section.
    This supports only what the extended jump templates in rr's syscall_hook.S
    use."""
    def __init__(self, addr):
        hdr_addr, hdr_size = rr_find_eh_frame_hdr(addr)
        hdr = RRDwarfReader(rr_read_memory(hdr_addr, hdr_size), hdr_addr)
        version, frame_enc, count_enc, table_enc = hdr.take(4)
        if version != 1 or count_enc != 3: # DW_EH_PE_udata4
            raise RRCfiError('unsupported .eh_frame_hdr')
        hdr.sdata4_pointer(frame_enc)
        for i in range(hdr.uint(4)):
            start = hdr.sdata4_pointer(table_enc, hdr_addr)
            fde_addr = hdr.sdata4_pointer(table_enc, hdr_addr)
            if start == addr:
                break
        else:
            raise RRCfiError('no CFI at 0x%x' % addr)

        self.start = addr
        fde = self.read_entry(fde_addr)
        cie = self.read_entry(fde.addr - fde.uint(4))
        cie.uint(4)
        if cie.uint(1) != 1 or cie.take(3) != bytearray(b'zR\0'):
            raise RRCfiError('unsupported CIE')
        self.code_align = cie.uleb()
        self.data_align = cie.sleb()
        cie.uleb() # return address register
        pointer_enc = cie.block()[0]
        self.initial_instructions = cie.data[cie.pos:]
        fde.sdata4_pointer(pointer_enc)
        self.size = fde.uint(4)
        fde.block() # augmentation data
        self.instructions = fde.data[fde.pos:]

    def read_entry(self, addr):
        """A reader for the CIE or FDE at addr, after its length."""
        length = RRDwarfReader(rr_read_memory(addr, 4)).uint(4)
        return RRDwarfReader(rr_read_memory(addr + 4, length), addr + 4)

    def rules_at(self, offset):
        """The CFA rule and a dict of register rules at offset. Each rule is a
        function that takes an RRCfiContext."""
        rules = {}
        cfa = self.run(self.initial_instructions, None, None, rules)
        return self.run(self.instructions, offset, cfa, rules), rules

    def run(self, instructions, offset, cfa, rules):
        """Run CFA instructions up to offset, or all of them if it's None.
        Updates rules, and returns the CFA rule."""
        def register_offset(reg, offset):
            return lambda context: context.register(reg) + offset
        def saved_at_cfa(offset):
            return lambda context: context.memory(context.cfa + offset,
                                                  context.word_size)
        def value_of(expression):
            return lambda context: context.evaluate(expression)
        def saved_at(expression):
            return lambda context: context.memory(context.evaluate(expression),
                                                  context.word_size)
        location = 0
        reader = RRDwarfReader(instructions)
        while not reader.at_end():
            op = reader.uint(1)
            operand = op & 0x3f
            if op >> 6 == 1: # DW_CFA_advance_loc
                location += operand * self.code_align
            elif op >> 6 == 2: # DW_CFA_offset
                rules[operand] = saved_at_cfa(reader.uleb() * self.data_align)
            elif op == 0x00: # DW_CFA_nop
                pass
            elif op == 0x02: # DW_CFA_advance_loc1
                location += reader.uint(1) * self.code_align
            elif op in (0x07, 0x08): # DW_CFA_undefined, DW_CFA_same_value
                rules.pop(reader.uleb(), None)
            elif op == 0x0c: # DW_CFA_def_cfa
                reg = reader.uleb()
                cfa = register_offset(reg, reader.uleb())
            elif op == 0x0f: # DW_CFA_def_cfa_expression
                cfa = value_of(reader.block())
            elif op == 0x10: # DW_CFA_expression
                reg = reader.uleb()
                rules[reg] = saved_at(reader.block())
            elif op == 0x16: # DW_CFA_val_expression
                reg = reader.uleb()
                rules[reg] = value_of(reader.block())
            else:
                raise RRCfiError('unsupported CFA instruction 0x%x' % op)
            if offset is not None and location > offset:
                break
        return cfa

class RRCfiContext(object):
    """The registers and memory of the frame that CFI is evaluated for."""
    def __init__(self, register, word_size):
        self.register = register
        self.word_size = word_size
        self.cfa = 0

    def memory(self, addr, size):
        return RRDwarfReader(rr_read_memory(addr, size)).uint(size)

    def evaluate(self, expression):
        stack = [self.cfa]
        reader = RRDwarfReader(expression)
        while not reader.at_end():
            op = reader.uint(1)
            if op == 0x06: # DW_OP_deref
                stack.append(self.memory(stack.pop(), self.word_size))
            elif op == 0x0c: # DW_OP_const4u
                stack.append(reader.uint(4))
            elif 0x70 <= op <= 0x8f: # DW_OP_breg0 and later
                stack.append(self.register(op - 0x70) + reader.sleb())
            else:
                raise RRCfiError('unsupported DWARF operation 0x%x' % op)
        return stack.pop() & ((1 << (8 * self.word_size)) - 1)

class RRPatchStub(object):
    """An extended jump patch, parsed from the response of rr-patch-stub."""
    def __init__(self, response):
        fields = dict(field.split('=') for field in response.split())
        self.start = int(fields['start'], 16)
        self.template = int(fields['template'], 16)
        self.return_address = int(fields['return'], 16)
        self.cfi = None

    def caller_registers(self, pc, register, pc_reg, sp_reg, word_size):
        """The caller's values of the registers that it has different values of
        than the frame at pc in this extended jump patch, by DWARF number."""
        if self.cfi is None:
            self.cfi = RRCfi(self.template)
        cfa, rules = self.cfi.rules_at(pc - self.start)
        context = RRCfiContext(register, word_size)
        context.cfa = cfa(context)
        registers = dict((reg, rule(context)) for reg, rule in rules.items())
        registers[sp_reg] = context.cfa
        registers[pc_reg] = self.return_address
        return registers

class RRFrameId(object):
    def __init__(self, sp, pc):
        self.sp = sp
        self.pc = pc

try:
    from gdb.unwinder import Unwinder as RRUnwinder
    from gdb.unwinder import register_unwinder as rr_register_unwinder
except ImportError:
    RRUnwinder = None

if RRUnwinder is not None:
    class RRPatchStubUnwinder(RRUnwinder):
        """Unwinds frames in rr's extended jump patches, the code that patched
        syscalls jump to. That code has no unwind info, but librrpreload has a
        template of it that does. The caller is the patched code."""

        def __init__(self):
            RRUnwinder.__init__(self, 'rr-patch-stubs')
            # Maps (inferior, pc) to an RRPatchStub, or to None if that's not in
            # an extended jump patch. Cleared by invalidate().
            self.stubs = {}
            # Maps architecture names to the results of frame_registers().
            self.saved_registers = {}

        def invalidate(self, *args):
            self.stubs.clear()

        def frame_registers(self, pending_frame):
            """The names of the registers that the caller of pending_frame has.
            This is the same for all frames, so it's only computed once."""
            arch = pending_frame.architecture()
            names = self.saved_registers.get(arch.name())
            if names is None:
                if hasattr(arch, 'registers'):
                    names = [r.name for r in arch.registers('save')]
                else:
                    names = rr_frame_registers[arch.name()]
                if rr_check_saved_registers:
                    names = [name for name in names if rr_value_available(
                        pending_frame.read_register(name))]
                self.saved_registers[arch.name()] = names
            return names

        def stub(self, pc):
            """The RRPatchStub that contains pc, or None."""
            key = (gdb.selected_inferior().num, pc)
            if key not in self.stubs:
                try:
                    response = rr_query('rr-patch-stub', ['0x%x' % pc])
                    self.stubs[key] = (RRPatchStub(response)
                                       if response.startswith('start=')
                                       else None)
                except (gdb.error, ValueError, KeyError):
                    self.stubs[key] = None
            return self.stubs[key]

        def frame_stub(self, frame):
            """The RRPatchStub for a gdb.Frame or gdb.PendingFrame, or None if
            it's not in an extended jump patch."""
            arch = frame.architecture()
            names = rr_dwarf_registers.get(arch.name())
            if names is None:
                return None
            pc = int(frame.read_register(names[rr_dwarf_pc_sp[arch.name()][0]]))
            # Extended jump patches are in anonymous memory, so there's no need
            # to ask rr about code that belongs to an objfile.
            progspace = gdb.current_progspace()
            if hasattr(progspace, 'objfile_for_address'):
                if progspace.objfile_for_address(pc) is not None:
                    return None
            elif (progspace.solib_name(pc) is not None or
                  progspace.block_for_pc(pc) is not None):
                return None
            return self.stub(pc)

        def __call__(self, pending_frame):
            try:
                stub = self.frame_stub(pending_frame)
                if stub is None:
                    return None
                arch = pending_frame.architecture()
                names = rr_dwarf_registers[arch.name()]
                pc_reg, sp_reg = rr_dwarf_pc_sp[arch.name()]
                caller_registers = stub.caller_registers(
                    int(pending_frame.read_register(names[pc_reg])),
                    lambda reg: int(pending_frame.read_register(names[reg])),
                    pc_reg, sp_reg, 4 if arch.name() == 'i386' else 8)
            except (gdb.error, RRCfiError):
                # A register or memory isn't available, or the template has CFI
                # that RRCfi doesn't support.
                return None
            # The caller's stack pointer is also the CFA of this frame.
            info = pending_frame.create_unwind_info(RRFrameId(
                gdb.Value(caller_registers[sp_reg]), gdb.Value(stub.start)))
            caller = dict((names[reg], value) for reg, value in
                          caller_registers.items())
            # The other registers are the same in the caller.
            for name in self.frame_registers(pending_frame):
                if name not in caller:
                    info.add_saved_register(name,
                                            pending_frame.read_register(name))
            for name, value in caller.items():
                reg_type = pending_frame.read_register(name).type
                info.add_saved_register(name, gdb.Value(value).cast(reg_type))
            return info

    rr_patch_stub_unwinder = RRPatchStubUnwinder()
    rr_register_unwinder(None, rr_patch_stub_unwinder, replace=True)
    for rr_event in ['cont', 'memory_changed', 'register_changed',
                     'new_inferior', 'exited', 'before_prompt']:
        if hasattr(gdb.events, rr_event):
            getattr(gdb.events, rr_event).connect(
                rr_patch_stub_unwinder.invalidate)
else:
    rr_patch_stub_unwinder = None

def rr_invalidate_unwinders():
    if rr_patch_stub_unwinder is not None:
        rr_patch_stub_unwinder.invalidate()

try:
    from gdb.FrameDecorator import FrameDecorator as RRFrameDecorator
except ImportError:
    RRFrameDecorator = None

if rr_patch_stub_unwinder is not None and RRFrameDecorator is not None:
    class RRPatchStubFrameDecorator(RRFrameDecorator):
        """Names a frame in an extended jump patch in backtraces."""
        def __init__(self, base, name):
            RRFrameDecorator.__init__(self, base)
            self.rr_name = name

        def function(self):
            return self.rr_name

    class RRPatchStubFrameFilter(object):
        """Names frames in extended jump patches in backtraces. Elsewhere gdb
        shows them as ??, because they have no symbol."""
        def __init__(self):
            self.name = 'rr-patch-stubs'
            self.priority = 100
            self.user_enabled = True
            gdb.frame_filters[self.name] = self

        # gdb prints all frames a little differently when a frame filter is
        # enabled, for example "at LIBRARY" instead of "from LIBRARY". So only
        # enable this one if the backtrace has a frame in an extended jump
        # patch. Only the innermost frame can be in one.
        @property
        def enabled(self):
            if not self.user_enabled or not rr_patch_stub_unwinder.enabled:
                return False
            try:
                return (rr_patch_stub_unwinder.frame_stub(gdb.newest_frame())
                        is not None)
            except gdb.error:
                return False

        @enabled.setter
        def enabled(self, value):
            self.user_enabled = value

        def decorate(self, decorator):
            try:
                stub = rr_patch_stub_unwinder.frame_stub(
                    decorator.inferior_frame())
            except gdb.error:
                stub = None
            if stub is None:
                return decorator
            return RRPatchStubFrameDecorator(decorator,
                                             'rr_extended_jump_patch')

        def filter(self, frame_iter):
            return map(self.decorate, frame_iter)

    RRPatchStubFrameFilter()

#Automatically push an history entry when the program execution stops
#(signal, breakpoint).This is fired before an interactive prompt is shown.
#Disabled for now since it's not fully working.
gdb.events.stop.connect(history_push)

end
)Delimiter";

  if (debugger_command_list) {
    for (auto& it : *debugger_command_list) {
      gdb_macro_binding(ss, *it);
    }
  }

  ss << string(R"Delimiter(
define hookpost-back
python rr_invalidate_unwinders()
maintenance flush register-cache
frame
end

define hookpost-forward
python rr_invalidate_unwinders()
maintenance flush register-cache
frame
end
)Delimiter");

  return ss.str();
}

static void lldb_macro_binding(ostream& def_stream, ostream& call_stream,
                               const string* module_name,
                               const DebuggerExtensionCommand& cmd) {
  string func_name = "rr_command_";
  for (char ch : cmd.name()) {
    if (ch == ' ') {
      // We don't support commands with spaces in LLDB yet
      return;
    }
    if (ch == '-') {
      ch = '_';
    }
    func_name.push_back(ch);
  }
  def_stream << "def " << func_name << "(debugger, command, exe_ctx, result, internal_dict):\n";
  if (!cmd.docs().empty()) {
    def_stream << "    \"\"\"" << cmd.docs() << "\"\"\"\n";
  }
  def_stream << "    cmd_name = '" << cmd.name() << "'\n"
             << "    auto_args = ";
  print_python_string_array(def_stream, cmd.auto_args());
  def_stream << "\n"
             << "    command_impl(debugger, command, exe_ctx, result, cmd_name, auto_args)\n"
             << "\n";
  call_stream << "    debugger.HandleCommand('command script add -f ";
  if (module_name) {
    call_stream << *module_name << ".";
  }
  call_stream << func_name << " " << cmd.name() << "')\n";
}

DebuggerExtensionCommandHandler::LldbCommands
DebuggerExtensionCommandHandler::lldb_python_macros(const string* module_name) {
  DebuggerExtensionCommand::init_auto_args();
  stringstream ss;
  ss << R"Delimiter(import lldb
import re
import shlex
)Delimiter"
     << shared_python
     << R"Delimiter(
def run_command_and_get_output(debugger, command):
    result = lldb.SBCommandReturnObject()
    debugger.GetCommandInterpreter().HandleCommand(command, result)
    assert result.Succeeded()
    return result.GetOutput()

def command_impl(debugger, command, exe_ctx, result, cmd_name, auto_args):
    interpreter = debugger.GetCommandInterpreter()
    args = shlex.split(command)
    # Ensure lldb tells rr its current thread
    curr_thread = exe_ctx.thread
    cmd_prefix = ("process plugin packet send qRRCmd:%s:%d"%
        (cmd_name, -1 if curr_thread is None else curr_thread.GetThreadID()))
    arg_strs = []
    for auto_arg in auto_args:
        arg_strs.append(":" + hex_escape(run_command_and_get_output(debugger, auto_arg)))
    for arg in args:
        arg_strs.append(":" + hex_escape(arg))
    rv = run_command_and_get_output(debugger, cmd_prefix + ''.join(arg_strs));
    rv_match = re.search('response: (.*)$', rv, re.MULTILINE);
    if not rv_match:
        result.SetError(None, "Invalid response: %s" % rv)
        return
    response = hex_unescape(rv_match.group(1))
    result.Print(response.strip())

)Delimiter";

  stringstream call_stream;
  if (debugger_command_list) {
    for (auto& it : *debugger_command_list) {
      lldb_macro_binding(ss, call_stream, module_name, *it);
    }
  }
  LldbCommands cmds;
  cmds.toplevel_definitions = ss.str();
  cmds.run_on_startup = call_stream.str();
  return cmds;
}

/*static*/ DebuggerExtensionCommand* DebuggerExtensionCommandHandler::command_for_name(const string& name) {
  if (!debugger_command_list) {
    return nullptr;
  }
  for (auto& it : *debugger_command_list) {
    if (it->name() == name) {
      return it;
    }
  }
  return nullptr;
}

void DebuggerExtensionCommandHandler::register_command(DebuggerExtensionCommand& cmd) {
  LOG(debug) << "registering command: " << cmd.name();
  if (!debugger_command_list) {
    debugger_command_list = new vector<DebuggerExtensionCommand*>();
  }
  debugger_command_list->push_back(&cmd);
}

// applies the simplest two hex character by byte encoding
static string hex_escape(const string& str) {
  stringstream ss;
  ss << hex;
  const size_t len = str.size();
  const char *data = str.data();
  for (size_t i = 0; i < len; i++) {
    int chr = (uint8_t)data[i];
    if (chr < 16) {
      ss << "0";
    }
    ss << chr;
  }
  return ss.str();
}
// undo the two hex character byte encoding,
// in case of error returns an empty string
static string hex_unescape(const string& str) {
  const size_t len = str.size();
  // check for unexpected string length
  if (len % 2) {
    return "";
  }
  stringstream ss;
  for (size_t i = 0; i < len; i += 2) {
    string substr = str.substr(i, 2);
    const char *hex_str = substr.c_str();
    char *ptr = nullptr;
    ss << (char)strtoul(hex_str, &ptr, 16);
    // check for unexpected character
    if (*ptr) {
      return "";
    }
  }
  return ss.str();
}

/* static */ string DebuggerExtensionCommandHandler::process_command(GdbServer& gdb_server,
                                                       Task* t,
                                                       const GdbRequest::RRCmd& rr_cmd) {
  vector<string> args;
  for (const auto& arg : rr_cmd.args) {
    args.push_back(hex_unescape(arg));
  }

  DebuggerExtensionCommand* cmd = command_for_name(rr_cmd.name);
  if (!cmd) {
    return hex_escape(string() + "Command '" + rr_cmd.name + "' not found.\n");
  }
  LOG(debug) << "invoking command: " << cmd->name();
  Task* target = t->session().find_task(rr_cmd.target_tid);
  
  // perhaps not the best option, but better than a nullptr
  if (target == nullptr) target = t;
  
  string resp = cmd->invoke(gdb_server, target, args);

  if (resp == DebuggerExtensionCommandHandler::cmd_end_diversion()) {
    LOG(debug) << "cmd must run outside of diversion (" << resp << ")";
    return resp;
  }

  LOG(debug) << "cmd response: " << resp;
  return hex_escape(resp + "\n");
}

} // namespace rr
