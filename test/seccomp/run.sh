#!/bin/bash

echo -e '[*] Build code'
make all

echo -e '\n[*] Run benchmark binary w/ seccomp tracing'
./trace_unotify ../../benchmark/benchmark 1000000

echo -e '\n[*] Run benchmark binary w/ seccomp enforcement'
./enforce ../../benchmark/benchmark 1000000
