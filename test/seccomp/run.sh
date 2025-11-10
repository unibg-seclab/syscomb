#!/bin/bash

echo -e '[*] Build tracing and enforcement code'
make all

echo -e '[*] Build benchmark application'
make -C ../../benchmark benchmark

echo -e '\n[*] Run benchmark binary w/ seccomp tracing'
./trace_unotify ../../benchmark/benchmark 1000000 > micro_seccomp_tracing.txt

echo -e '\n[*] Run benchmark binary w/ seccomp enforcement'
./enforce ../../benchmark/benchmark 1000000 > micro_seccomp_enforcing.txt
