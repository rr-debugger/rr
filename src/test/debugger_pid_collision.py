from util import *
import re

# C only exists in the recorded program. If the debugger picked up the
# executable of the process that now has the recorded pid, it won't find it.
send_debugger('break C', 'breakpoint set --name C')
if expect_list([re.compile(r'Breakpoint 1 at 0x|Breakpoint 1: where ='),
                re.compile(r'not defined|no locations')]) != 0:
    failed('C not found in the executable')
cont()
expect_rr('calling C')
expect_breakpoint_stop(1)

ok()
