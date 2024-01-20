#!/bin/bash

echo -e '[*] Build benchmark image'
docker build -f ../../../benchmark/Dockerfile -t benchmark:0.1.0 ../../../benchmark

echo -e '\n[*] Run benchmark container w/ seccomp profile'
docker run -it --rm --security-opt=seccomp:../../../benchmark/benchmark-seccomp.json benchmark:0.1.0
