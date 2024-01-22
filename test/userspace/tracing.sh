#!/bin/bash

USERSPACE_PATH=../../tracing/userspace

echo -e '[*] Build our kernelspace solution'
make -C ${USERSPACE_PATH}

echo -e '[*] Run benchmark binary with our kernelspace tracing'
echo -e 'WARNING: The following commands needs root privileged because of the current limitations with bpftime'
sudo ~/.bpftime/bpftime -i ~/.bpftime load ${USERSPACE_PATH}/syscalls > bpftime.log &
echo -e 'Waiting for the bpftime daemon...'
sleep 1
sudo ~/.bpftime/bpftime -i ~/.bpftime start -s ../../benchmark/benchmark 1000000 > benchmark.log
sudo kill -2 $!

echo -e '\n[*] Log of the bpftime daemon'
cat bpftime.log

echo -e '\n[*] Log of the benchmark binary'
cat benchmark.log
