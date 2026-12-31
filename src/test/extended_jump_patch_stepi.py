from util import *
import platform, re

breakpoint = breakpoint_at_function('breakpoint')
cont()
expect_breakpoint_stop(breakpoint)
breakpoint = breakpoint_at_function('syscall')
cont()
expect_breakpoint_stop(breakpoint)
expect_debugger(r'\(rr\)')

# Step into the extended jump patch that the patched syscall instruction in
# syscall() jumps to. rr describes it to the debugger through the JIT
# interface, so it's in rr_extended_jump_patch.
for i in range(40):
    stepi()
    if debugger_type == 'LLDB':
        expect_debugger('stop reason = instruction step')
    expect_debugger(r'\(rr\)')
    send_debugger('info symbol $pc', 'image lookup -a $pc')
    if expect_list([re.compile('rr_extended_jump_patch'),
                    re.compile(r'\(rr\)')]) == 0:
        expect_debugger(r'\(rr\)')
        break
else:
    failed('never stepped into an extended jump patch')

# Before LLDB 21, LLDB can't find the return address of a leaf function, like
# syscall() on aarch64, in a frame other than the innermost one.
leaf_caller_unwinds = (debugger_type != 'LLDB' or
                       platform.machine() != 'aarch64' or
                       get_lldb_version() >= 21)
backtrace()
expect_debugger('[ `]main' if leaf_caller_unwinds else '[ `]syscall')
expect_debugger(r'\(rr\)')

# Leave the patch.
send_debugger('finish', 'thread step-out')
if debugger_type == 'GDB':
    expect_debugger('Run till exit')
else:
    expect_debugger('stop reason = step out')
expect_debugger(r'\(rr\)')
backtrace()
expect_debugger('[ `]main')

ok()
