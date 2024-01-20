#!/bin/bash

echo -e '[*] Run benchmark binary w/ seccomp profile'
minijail0 -n --seccomp-bpf-binary=../../../benchmark/benchmark.bpf ../../../benchmark/benchmark 1000000
