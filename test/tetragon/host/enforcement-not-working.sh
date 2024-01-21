#!/bin/bash

echo -e '[*] Run benchmark binary w/ tetragon tracing'
BENCHMARK_PATH=$(realpath ../../../benchmark/benchmark | sed 's_/_\\/_g')
# NOTE: Using bin-syscalls-tracepoint-enforcement-template.yaml for some
# unknown reasons would crash the entire system
sed "s/BENCHMARK_PATH/$BENCHMARK_PATH/g" bin-syscalls-tracepoint-killer-template.yaml > bin-syscalls-tracepoint-killer.yaml
docker run --name tetragon-container --rm --pull always \
    --pid=host --cgroupns=host --privileged             \
    -v ${PWD}/bin-syscalls-tracepoint-killer.yaml:/etc/tetragon/tetragon.tp.d/bin-syscalls-tracepoint-killer.yaml \
    -v /sys/kernel/btf/vmlinux:/var/lib/tetragon/btf    \
    quay.io/cilium/tetragon-ci:latest
# echo -e 'Waiting for the tetragon daemon...'
# sleep 5
# ../../../benchmark/benchmark 1000000
# docker stop tetragon-container
