#!/bin/bash

echo -e '[*] Build benchmark image'
docker build -f ../../../benchmark/Dockerfile -t benchmark:0.1.0 ../../../benchmark

echo -e '\n[*] Run benchmark container baseline'
docker run -it --rm --security-opt=seccomp:unconfined benchmark:0.1.0
