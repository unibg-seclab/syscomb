#!/bin/bash

strace -f -e raw=all -o benchmark_1M.strace -- ../../benchmark/benchmark 1000000
