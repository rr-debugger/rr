from util import *

# rr removes hardware breakpoints and re-adds them as it reverse-executes.
# Here two software breakpoints are set, and a watchpoint covers the byte a
# hardware breakpoint is on. After each reverse-continue and continue, gdb
# must stop at the hardware breakpoint again.
if not get_exe_arch().startswith('i386'):
    skipped('this test needs 1-byte hardware breakpoints')

send_gdb('hbreak *breakpointA')
expect_gdb('Hardware assisted breakpoint 1')
send_gdb('watch -l *(char*)breakpointA')
expect_gdb('atchpoint 2')
send_gdb('break main')
expect_gdb('Breakpoint 3')
send_gdb('break breakpointB')
expect_gdb('Breakpoint 4')

send_gdb('c')
expect_gdb('Breakpoint 3, main')
send_gdb('c')
expect_gdb('Breakpoint 1, .*breakpointA')
for i in range(2):
    send_gdb('reverse-continue')
    expect_gdb('Breakpoint 3, main')
    send_gdb('c')
    expect_gdb('Breakpoint 1, .*breakpointA')
send_gdb('c')
expect_gdb('Breakpoint 4, breakpointB')

ok()
