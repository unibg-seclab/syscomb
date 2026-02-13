#!/bin/bash

echo -e '[*] Run benchmark binary w/ tracee tracing'
BENCHMARK_PATH=$(realpath ../../../benchmark/benchmark | sed 's_/_\\/_g')
sed "s/BENCHMARK_PATH/$BENCHMARK_PATH/g" bin-syscalls-template.yaml > bin-syscalls.yaml
docker run --name tracee -it --rm \
  --pid=host --cgroupns=host --privileged --detach \
  -v /etc/os-release:/etc/os-release-host:ro \
  -v /var/run:/var/run:ro \
  -v ${PWD}/syscalls.tmpl:/tracee/syscalls.tmpl \
  -v ${PWD}/global-config.yaml:/tracee/global-config.yaml \
  -v ${PWD}/bin-syscalls.yaml:/tracee/bin-syscalls.yaml \
  aquasec/tracee:latest --config global-config.yaml --policy bin-syscalls.yaml
echo -e 'Waiting for the tracee daemon...'
sleep 5
../../../benchmark/benchmark 1000000
echo -e 'Exporting tracee logs...'
docker logs tracee > tracee.log
docker stop tracee
