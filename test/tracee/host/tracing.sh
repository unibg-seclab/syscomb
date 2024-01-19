#!/bin/bash

echo -e '[*] Run benchmark w/o tracee tracing'
../../../benchmark/benchmark 1000000

echo -e '\n[*] Run benchmark w/ tracee tracing'
BENCHMARK_PATH=$(realpath ../../../benchmark/benchmark | sed 's_/_\\/_g')
sed "s/BENCHMARK_PATH/$BENCHMARK_PATH/g" bin-list-syscalls-template.yaml > bin-list-syscalls.yaml
docker run --name tracee -it --rm \
  --pid=host --cgroupns=host --privileged --detach \
  -v /etc/os-release:/etc/os-release-host:ro \
  -v /var/run:/var/run:ro \
  -v ${PWD}/syscalls.tmpl:/tracee/syscalls.tmpl \
  -v ${PWD}/global-config.yaml:/tracee/global-config.yaml \
  -v ${PWD}/bin-list-syscalls.yaml:/tracee/bin-list-syscalls.yaml \
  aquasec/tracee:latest --config global-config.yaml --policy bin-list-syscalls.yaml
echo -e 'Waiting for the tracee daemon...'
sleep 5
../../../benchmark/benchmark 1000000
echo -e 'Exporting tracee logs...'
docker logs tracee > tracee.log
docker stop tracee
