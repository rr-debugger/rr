from util import *
import re

send_gdb('break done')
expect_gdb('Breakpoint 1')
send_gdb('c')
expect_gdb('Breakpoint 1')

send_gdb('p hit_round')
expect_gdb(re.compile(r'= (-?\d+)'))
hit_round = int(last_match().group(1))
if hit_round >= 0:
    send_gdb('p/x hit_addr')
    expect_gdb(re.compile(r'= (0x[0-9a-f]+)'))
    hit_addr = last_match().group(1)

    # Watch the element only for the gather that was interrupted. Replay has
    # to report the access even if it does that element itself rather than
    # executing it.
    send_gdb('delete 1')
    send_gdb('awatch *(int*)%s if cur_round == %d'%(hit_addr, hit_round))
    expect_gdb('atchpoint 2')
    restart_replay()
    expect_gdb('atchpoint 2')
    expect_gdb('Value = ')
    send_gdb('p cur_round')
    expect_gdb('= %d'%hit_round)
    send_gdb('p $pc == &gather_insn')
    expect_gdb('= 1')
    send_gdb('delete 2')

send_gdb('c')
expect_rr('EXIT-SUCCESS')
expect_gdb('exited normally')

ok()
