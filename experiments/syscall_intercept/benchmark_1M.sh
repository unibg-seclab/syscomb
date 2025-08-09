#!/bin/bash

LD_LIBRARY_PATH=. LD_PRELOAD=./bitmap.so ../../benchmark/benchmark 1000000 > benchmark_1M_tracing_time.txt

LD_LIBRARY_PATH=. LD_PRELOAD=./bitmap_enforce.so ../../benchmark/benchmark 1000000 > benchmark_1M_enforcing_duration.txt
