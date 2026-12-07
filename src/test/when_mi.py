from util import *
import re

# gdb is running with the MI interpreter (rr replay -i=mi), so console
# output arrives as MI stream records like ~"Completed event: 14\n".

def expect_stopped():
    expect_gdb(re.compile(r'\*stopped'))
    expect_gdb(re.compile(r'\(gdb\)'))

def when(cmd):
    send_gdb(cmd)
    i = expect_list([re.compile(r'~"Completed event: (\d+)\\n"'),
                     re.compile(r'Response error'),
                     re.compile(r'\^error')])
    if i != 0:
        failed('ERROR: "%s" failed under MI'%cmd)
    t = int(last_match().group(1))
    expect_gdb(re.compile(r'\^done'))
    expect_gdb(re.compile(r'\(gdb\)'))
    return t

expect_stopped()

# A CLI command typed directly at the MI prompt.
t = when('when')
if t < 1 or t > 10000:
    failed('ERROR in first "when"')
# The same command via -interpreter-exec, as IDEs send it.
if when('-interpreter-exec console "when"') != t:
    failed('ERROR: -interpreter-exec "when" result differs')

send_gdb('-break-insert main')
expect_gdb(re.compile(r'\^done,bkpt=\{number="1"'))
send_gdb('-exec-continue')
expect_gdb(re.compile(r'\*stopped,reason="breakpoint-hit"'))
expect_gdb(re.compile(r'\(gdb\)'))

t2 = when('-interpreter-exec console "when"')
if t2 <= t:
    failed('ERROR ... "when" failed to advance')

ok()
