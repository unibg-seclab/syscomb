#!/bin/bash

strace -f -e raw=all -o traces/benchmark.strace -- ../../benchmark/benchmark 1000000
