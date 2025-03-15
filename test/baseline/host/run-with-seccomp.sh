#!/bin/bash

echo -e '[*] Run benchmark binary w/ seccomp profile'
d="$(git rev-parse --show-toplevel)"
minijail0 -n --seccomp-bpf-binary="$d/benchmark/benchmark.bpf" "$d/benchmark/benchmark" 1000000
