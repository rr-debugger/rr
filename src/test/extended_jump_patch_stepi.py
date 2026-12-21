from util import *
import re

breakpoint = breakpoint_at_function('breakpoint')
cont()
expect_gdb('Breakpoint %d' % breakpoint)
breakpoint = breakpoint_at_function('syscall')
cont()
expect_gdb('Breakpoint %d' % breakpoint)
expect_gdb(r'\(rr\)')

def in_patch():
    '''Whether the pc is in an extended jump patch, i.e. has no symbol. (This
    program has no other code without symbols.)'''
    send_gdb('info symbol $pc')
    if expect_list([re.compile('No symbol matches'),
                    re.compile(r'\(rr\)')]) == 0:
        expect_gdb(r'\(rr\)')
        return True
    return False

def expect_unwinds_to_main():
    backtrace()
    expect_gdb(r'#0 .* in rr_extended_jump_patch \(')
    expect_gdb(' syscall')
    expect_gdb(' main')
    expect_gdb(r'\(rr\)')

# Step into the extended jump patch that the patched syscall instruction in
# syscall() jumps to.
for i in range(40):
    send_gdb('stepi')
    expect_gdb(r'\(rr\)')
    if in_patch():
        break
else:
    failed('never stepped into an extended jump patch')
expect_unwinds_to_main()

# Step out of it into the syscall hook, and back.
for i in range(40):
    send_gdb('stepi')
    expect_gdb(r'\(rr\)')
    if not in_patch():
        break
else:
    failed('never stepped out of the extended jump patch')
send_gdb('reverse-stepi')
expect_gdb(r'\(rr\)')
if not in_patch():
    failed('reverse-stepi didn\'t go back into the extended jump patch')
expect_unwinds_to_main()

# Leave the patch.
send_gdb('finish')
expect_gdb('Run till exit')
expect_gdb(r'\(rr\)')
backtrace()
expect_gdb(' main')

ok()
