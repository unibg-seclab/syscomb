#!/bin/bash

strace -f -e raw=all -o benchmark_1M.strace -- $(git rev-parse --show-toplevel)/benchmark/benchmark 1000000
