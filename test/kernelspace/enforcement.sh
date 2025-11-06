#!/bin/bash

set -e

KERNELSPACE_PATH=../../enforcement/kernelspace

echo -e '[*] Build our kernelspace solution'
make -C ${KERNELSPACE_PATH}

echo -e '[*] Run benchmark binary with our kernelspace enforcement'
echo -e 'WARNING: The following command needs root privileged to load kernelspace eBPF programs'
echo -e '\n[+] Raw tracepoint'
sudo ${KERNELSPACE_PATH}/enforce -a log benchmark.json --  ../../benchmark/benchmark 1000000
echo -e '\n[+] Kprobes'
sudo ${KERNELSPACE_PATH}/enforce -a errno benchmark.json --  ../../benchmark/benchmark 1000000
