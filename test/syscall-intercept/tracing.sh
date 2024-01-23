#!/bin/bash

set -e

echo -e '[*] Build LD_PRELOAD libraries'
make bitmap.so
make print.so

echo -e '\n[*] Run benchmark binary with LD_PRELOAD tracing (empty)'
LD_PRELOAD=libsyscall_intercept.so ../../benchmark/benchmark 1000000

echo -e '\n[*] Run benchmark binary with LD_PRELOAD tracing (syscall bitmap)'
LD_PRELOAD=./bitmap.so ../../benchmark/benchmark 1000000

# echo -e '\n[*] Run benchmark binary with LD_PRELOAD tracing (print)'
# LD_PRELOAD=./print.so ../../benchmark/benchmark 1000000
# 
# echo -e '\n[*] Run benchmark binary with LD_PRELOAD tracing (output redirection)'
# LD_PRELOAD=./print.so ../../benchmark/benchmark 1000000 > LD_PRELOAD-with-redirection.log
# 
# echo -e '\n\n[*] Run benchmark binary with LD_PRELOAD tracing (logging)'
# INTERCEPT_LOG=LD_PRELOAD.log LD_PRELOAD=libsyscall_intercept.so ../../benchmark/benchmark 1000000
