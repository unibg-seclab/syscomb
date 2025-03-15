#!/bin/bash

set -e

KERNELSPACE_PATH=../../enforcement/kernelspace

echo -e '[*] Build our kernelspace solution'
make -C ${KERNELSPACE_PATH}

echo -e '[*] Run benchmark binary with our kernelspace enforcement'
echo -e 'WARNING: The following command needs root privileged to load kernelspace eBPF programs'
sudo ${KERNELSPACE_PATH}/syscalls ../../benchmark/benchmark 1000000
