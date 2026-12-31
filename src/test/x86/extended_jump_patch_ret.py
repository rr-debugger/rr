from util import *
import re

bp = breakpoint_at_function('ready')
cont()
expect_breakpoint_stop(bp)

for site, offset in [('plain_site', 0), ('pop_site', 16)]:
    send_gdb('break *(long)&' + site)
    expect_gdb(r'Breakpoint (\d+)')
    bp = int(last_match().group(1))
    cont()
    expect_breakpoint_stop(bp)
    expect_gdb(r'\(rr\)')
    # Capture the actual caller PC before stepping into the stub.
    send_gdb(f'set $caller_pc = *(long *)($rsp + {offset})')
    expect_gdb(r'\(rr\)')
    stepi()
    expect_gdb(r'\(rr\)')
    send_gdb('info symbol $pc')
    if expect_list([re.compile('rr_extended_jump_patch'),
                    re.compile(r'\(rr\)')]):
        failed('did not enter the extended jump patch at ' + site)
    expect_gdb(r'\(rr\)')
    send_gdb('finish')
    expect_gdb(r'\(rr\)')
    send_gdb('print (long)$pc == $caller_pc')
    if expect_list([re.compile(r' = 1\b'), re.compile(r'\(rr\)')]):
        failed('finish missed the caller of ' + site)

ok()
