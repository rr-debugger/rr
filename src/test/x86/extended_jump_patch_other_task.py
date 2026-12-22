from util import *

# rr describes new extended jump patches to the debugger by reporting stops.
# It must only do that for tasks that the debugger continues.

send_gdb('break *(long)&vfork_syscall')
expect_gdb('Breakpoint 1')
cont()
expect_breakpoint_stop(1)

# The vfork child creates patches during this step.
stepi()
expect_gdb(r'\(rr\)')
send_gdb('print $pc == (long)&after_vfork_syscall')
expect_gdb(' = 1')

send_gdb('break *(long)&read_syscall')
expect_gdb('Breakpoint 2')
cont()
expect_breakpoint_stop(2)

# To continue from the breakpoint, gdb first steps only this thread. The other
# thread creates patches during this step.
cont()
expect_rr('EXIT-SUCCESS')

ok()
