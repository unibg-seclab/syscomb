#!/bin/bash

echo -e '[*] Build code'
make all

echo -e '\n[*] Run benchmark binary w/ ptrace tracing'
./trace ../../benchmark/benchmark 1000000

echo -e '\n[*] Run benchmark binary w/ ptrace enforcement'
./enforce ../../benchmark/benchmark 1000000
