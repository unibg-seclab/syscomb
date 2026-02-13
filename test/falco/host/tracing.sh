#!/bin/bash

echo -e '[*] Run benchmark binary w/ falco tracing'
BENCHMARK_PATH=$(realpath ../../../benchmark/benchmark | sed 's_/_\\/_g')
sed "s/BENCHMARK_PATH/$BENCHMARK_PATH/g" bin-syscalls-template.yaml > bin-syscalls.yaml
docker run --name falco --rm --detach \
           --cap-drop all \
           --cap-add sys_admin \
           --cap-add sys_resource \
           --cap-add sys_ptrace \
           -v /sys/kernel/tracing:/sys/kernel/tracing:ro \
           -v /var/run/docker.sock:/host/var/run/docker.sock \
           -v /proc:/host/proc:ro \
           -v /etc:/host/etc:ro \
           -v ${PWD}/falco.yaml:/etc/falco/falco.yaml \
           -v ${PWD}/bin-syscalls.yaml:/etc/falco/rules.d/bin-syscalls.yaml \
           falcosecurity/falco:latest
echo -e 'Waiting for the falco daemon...'
sleep 5
../../../benchmark/benchmark 1000000
docker stop falco
