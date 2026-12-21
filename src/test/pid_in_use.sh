#!/bin/bash
# Usage: pid_in_use.sh PID COMMAND [ARGS...]
#
# Runs COMMAND in a new PID namespace where PID is already taken by an
# unrelated process (a sleep). Fails if it can't set that up.

pid=$1
shift
# rr has a test program called unshare, which comes first in the tests' PATH.
# Look for the real one in the system directories.
unshare=$(PATH=/usr/bin:/bin:/usr/sbin:/sbin type -P unshare)
sleep=$(PATH=/usr/bin:/bin type -P sleep)
for userns in "" "--user --map-root-user"; do
  if $unshare $userns --pid --fork --mount-proc true 2>/dev/null; then
    exec $unshare $userns --pid --fork --mount-proc --kill-child -- bash -c '
      pid=$1
      sleep=$2
      shift 2
      echo $((pid - 1)) > /proc/sys/kernel/ns_last_pid || exit 1
      $sleep 1000 &
      if [[ $! != $pid ]]; then
        echo "The sleep has pid $!, not $pid" >&2
        exit 1
      fi
      "$@"
      exit $?' bash "$pid" "$sleep" "$@"
  fi
done
echo "Can't create a PID namespace" >&2
exit 1
