from util import *
import re

def when():
    send_gdb('when')
    expect_gdb(re.compile(r'Completed event: (\d+)'))
    return int(last_match().group(1))

def cont_to_breakpoint():
    send_gdb('c')
    # If the phantom continue after a 'seek' isn't consumed, a later real
    # continue is taken as the phantom continue and stops right away.
    i = expect_list([re.compile(r'Breakpoint 1, breakpoint'),
                     re.compile(r'Program stopped')])
    if i != 0:
        failed('ERROR: continue stopped without reaching the breakpoint')

def seek(event):
    send_gdb('seek %d'%event)
    expect_gdb(re.compile(r'Seeked to event (\d+)'))
    if int(last_match().group(1)) != event:
        failed('ERROR: seek %d reported event %s'%(event, last_match().group(1)))
    # The current event has not been replayed yet.
    if when() != event - 1:
        failed('ERROR: "when" after seek %d is wrong'%event)

send_gdb('b breakpoint')
expect_gdb('Breakpoint 1')

cont_to_breakpoint()
first = when()

cont_to_breakpoint()
second = when()
if second < first + 50:
    failed('ERROR: expected at least 50 events between breakpoint hits')

# Seek backwards into the first batch of syscalls. Continuing must stop at
# the first breakpoint hit again (and must not be swallowed by the
# phantom continue that refreshes gdb's state after 'seek').
seek(first - 10)
cont_to_breakpoint()
if when() != first:
    failed('ERROR: did not stop at the first breakpoint hit after seeking backwards')

# Seek forwards into the second batch of syscalls.
seek(first + 10)
cont_to_breakpoint()
if when() != second:
    failed('ERROR: did not stop at the second breakpoint hit after seeking forwards')

ok()
