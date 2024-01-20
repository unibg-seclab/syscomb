#!/bin/bash

echo -e '[*] Run benchmark binary w/ strace tracing'
strace -f -e raw=all -o traces/benchmark.strace -- ../../benchmark/benchmark 1000000
