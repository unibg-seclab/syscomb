#!/bin/bash

LD_LIBRARY_PATH=. LD_PRELOAD=./bitmap.so ../../benchmark/benchmark 1000000 > benchmark_1M_tracing_time.txt

LD_LIBRARY_PATH=. LD_PRELOAD=./bitmap_enforce_allow.so ../../benchmark/benchmark 1000000 > benchmark_1M_enforcing_allow_time.txt

LD_LIBRARY_PATH=. LD_PRELOAD=./bitmap_enforce_deny.so ../../benchmark/benchmark 1000000 > benchmark_1M_enforcing_deny_time.txt
