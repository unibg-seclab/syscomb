#!/bin/bash

# This script parses the contents of /sys/kernel/debug/error_injection/list and
# /sys/kernel/tracing/available_filter_functions to ensure that we can attach
# kprobes to all error injection functions without issues

# Usage: ./check_error_injection_functions_fast.sh

# NOTE: We are not using associative arrays because these are incredibly slow in
# bash

echo "Failed to attach kprobe to error injection functions:"
while read -r line; do
    func=$(echo "$line" | awk '{print $1}')
    if ! grep -q "^$func\$" /sys/kernel/tracing/available_filter_functions; then
        echo "$func"
    fi
done < /sys/kernel/debug/error_injection/list
