#!/bin/bash

echo -e '[*] Run benchmark binary w/ tetragon tracing'
BENCHMARK_PATH=$(realpath ../../../benchmark/benchmark | sed 's_/_\\/_g')
sed "s/BENCHMARK_PATH/$BENCHMARK_PATH/g" bin-syscalls-tracing-tracepoint-template.yaml > bin-syscalls-tracing-tracepoint.yaml
docker run --name tetragon --rm --detach    \
    --pid=host --cgroupns=host --privileged \
    -v ${PWD}/bin-syscalls-tracing-tracepoint.yaml:/etc/tetragon/tetragon.tp.d/bin-syscalls-tracing-tracepoint.yaml \
    -v /sys/kernel/btf/vmlinux:/var/lib/tetragon/btf    \
    quay.io/cilium/tetragon:v1.6.0
echo -e 'Waiting for the tetragon daemon...'
sleep 5
../../../benchmark/benchmark 1000000
docker stop tetragon
