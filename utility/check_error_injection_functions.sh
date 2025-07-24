#!/bin/bash

# This script tryes all error injection functions to ensure we can attach kprobes
# to them without issues

# Usage: ./check_error_injection_functions.sh

TIMEOUT=1

echo "Failed to attach kprobe to error injection functions:"

while read -r line
do
    func=$(echo "$line" | awk '{print $1}')

    # Start bpftrace in the background to attach a kprobe to the function
    bpftrace -e "kprobe:$func { @x = count(); }" >/dev/null 2>&1 &
    bpftrace_pid=$!

    # Wait for bpftrace to exit otherwise kill it after a timeout
    # This ensures we don't leave orphaned bpftrace processes when the
    # attachment is successful
    ( sleep $TIMEOUT && sudo kill $bpftrace_pid 2>/dev/null ) &
    killer_pid=$!

    # Get bpftrace exit status
    wait $bpftrace_pid
    status=$?

    # Clean up killer if bpftrace exited early
    kill $killer_pid 2>/dev/null
    wait $killer_pid 2>/dev/null

    if [ $status -ne 0 ]; then
        echo "$func (exit status $status)"
    fi

done < /sys/kernel/debug/error_injection/list
