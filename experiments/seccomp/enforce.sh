#!/bin/bash

sudo ../../third_party/minijail/minijail0.sh --seccomp-bpf-binary=benchmark_1M.bpf -- ../../benchmark/benchmark 1000000 > seccomp_enforcing_duration.txt
