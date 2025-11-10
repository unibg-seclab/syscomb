#!/bin/bash

echo '[*] Build tracing and enforcement code'
make all

echo -e '\n[*] Build benchmark application'
make -C ../../benchmark benchmark

echo -e '\n[*] Run benchmark binary w/ ptrace tracing'
./trace ../../benchmark/benchmark 1000000 > micro_ptrace_tracing.txt

echo -e '\n[*] Run benchmark binary w/ ptrace enforcement'
./enforce ../../benchmark/benchmark 1000000 > micro_ptrace_enforcing.txt
