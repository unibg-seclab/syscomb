#!/bin/bash

echo -e '[*] Build benchmark image'
docker build -f ../../benchmark/Dockerfile -t benchmark:0.1.0 ../../benchmark

echo -e '\n[*] Run benchmark pod w/o profiling and w/o default seccomp filter'
docker run -it --rm --security-opt=seccomp:unconfined benchmark:0.1.0

echo -e '\n[*] Run benchmark pod w/ Slim Toolkit profiling'
slim profile --continue-after=30 --copy-meta-artifacts=profile-artifacts --http-probe=false benchmark:0.1.0 &
# slim build --continue-after=30 --copy-meta-artifacts=build-artifacts --http-probe=false benchmark:0.1.0 &

# Wait for Slim Toolkit to start the container
sleep 5

# Remove previous benchmark.log results
truncate --size=0 benchmark.log

# Capture container logs during profiling
CONTAINER_NAME=$(docker ps --filter 'ancestor=benchmark:0.1.0' --format '{{.Names}}')
docker logs --follow $CONTAINER_NAME >> benchmark.log 2> /dev/null

# Wait for Slim Toolkit to terminate
wait $!

echo -e '\n[*] Log of the benchmark container'
cat benchmark.log
