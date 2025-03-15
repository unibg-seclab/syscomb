#!/bin/bash

echo -e '[*] Run benchmark binary baseline'

d="$(git rev-parse --show-toplevel)"
sudo $d/enforcement/kernelspace/syscalls -- $d/benchmark/benchmark 1000000
