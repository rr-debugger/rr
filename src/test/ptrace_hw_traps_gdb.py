import re
from util import *

# Replay starts in the child when it's forked. Its ptracer arms an execute
# breakpoint on exec_target and a write watchpoint on ptracer_watched before
# the child calls traps_armed; then the child calls exec_target and
# between_traps, stores to ptracer_watched and stores to gdb_watched, 3 times.

ITERATIONS = 3

def expect_stop(expected, unexpected, why):
    i = expect_list([re.compile(expected), re.compile(unexpected)])
    if i != 0:
        failed(why)

def expect_ptracer_traps():
    expect_stop('received signal SIGTRAP', r'atchpoint \d+|Breakpoint \d+',
                'missing the ptracer\'s execute breakpoint trap')
    expect_gdb('exec_target')
    send_gdb('c')
    expect_stop('received signal SIGTRAP', r'atchpoint \d+|Breakpoint \d+',
                'missing the ptracer\'s write watchpoint trap')

# A gdb hardware breakpoint set before the ptracer arms its traps
send_gdb('hbreak traps_armed')
expect_gdb('Hardware assisted breakpoint 1')
send_gdb('c')
expect_stop('Breakpoint 1, traps_armed', 'received signal',
            'the ptracer\'s debug registers replaced the gdb hardware breakpoint')
send_gdb('delete 1')
send_gdb('checkpoint')
expect_gdb('Checkpoint 1 at')

# A gdb watchpoint set while the ptracer's traps are armed. Neither may
# replace the other, and the ptracer's traps aren't hits of the watchpoint.
send_gdb('awatch -l gdb_watched')
expect_gdb(r'Hardware access \(read/write\) watchpoint 2')
for i in range(ITERATIONS):
    send_gdb('c')
    expect_ptracer_traps()
    send_gdb('c')
    expect_stop('watchpoint 2: -location gdb_watched', 'received signal',
                'missing the gdb watchpoint')
    expect_gdb('Old value = %d' % i)
    expect_gdb('New value = %d' % (i + 1))
send_gdb('delete 2')

send_gdb('break traps_done')
expect_gdb('Breakpoint 3')
send_gdb('c')
expect_stop('Breakpoint 3, traps_done', 'received signal', 'extra signal')

# The traps replay after restarting from a checkpoint taken while armed,
# also with a breakpoint between them, and when reverse-continuing from a
# trap to that breakpoint
send_gdb('restart 1')
expect_gdb('stopped')
expect_gdb('traps_armed')
send_gdb('break between_traps')
expect_gdb('Breakpoint 4')
for i in range(ITERATIONS):
    send_gdb('c')
    expect_stop('received signal SIGTRAP', r'atchpoint \d+|Breakpoint \d+',
                'missing the ptracer\'s execute breakpoint trap')
    expect_gdb('exec_target')
    send_gdb('c')
    expect_stop('Breakpoint 4, between_traps', 'received signal',
                'missing the breakpoint between the ptracer\'s traps')
    send_gdb('c')
    expect_stop('received signal SIGTRAP', r'atchpoint \d+|Breakpoint \d+',
                'missing the ptracer\'s write watchpoint trap')
    if i == 0:
        # Reverse execution first reports the signal the tracee stopped for
        send_gdb('reverse-continue')
        expect_stop('received signal SIGTRAP', r'Breakpoint \d+',
                    'missing the ptracer\'s trap in reverse execution')
        send_gdb('reverse-continue')
        expect_stop('Breakpoint 4, between_traps', 'received signal',
                    'reverse-continue missed the breakpoint')
        send_gdb('c')
        expect_stop('received signal SIGTRAP', r'atchpoint \d+|Breakpoint \d+',
                    'missing the ptracer\'s write watchpoint trap')
send_gdb('delete 4')
send_gdb('c')
expect_stop('Breakpoint 3, traps_done', 'received signal', 'extra signal')

# ... and in reverse execution
send_gdb('break traps_armed')
expect_gdb('Breakpoint 5')
for i in range(2 * ITERATIONS):
    send_gdb('reverse-continue')
    expect_stop('received signal SIGTRAP', r'Breakpoint \d+',
                'missing a ptracer trap in reverse execution')
send_gdb('reverse-continue')
expect_stop('Breakpoint 5, traps_armed', 'received signal', 'extra signal')
for i in range(ITERATIONS):
    send_gdb('c')
    expect_ptracer_traps()
send_gdb('c')
expect_stop('Breakpoint 3, traps_done', 'received signal', 'extra signal')

# A gdb watchpoint on the bytes of the ptracer's write watchpoint. gdb
# reports both, in either order: x86 traps after the access, aarch64
# before it.
send_gdb('restart 1')
expect_gdb('stopped')
send_gdb('awatch -l ptracer_watched')
expect_gdb(r'Hardware access \(read/write\) watchpoint 6')
send_gdb('c')
expect_stop('received signal SIGTRAP', r'atchpoint \d+|Breakpoint \d+',
            'missing the ptracer\'s execute breakpoint trap')
stops = set()
for i in range(2):
    send_gdb('c')
    stops.add(expect_list([re.compile('received signal SIGTRAP'),
                           re.compile('watchpoint 6: -location ptracer_watched')]))
if stops != {0, 1}:
    failed('missing the ptracer\'s write watchpoint trap or the gdb watchpoint')

ok()
