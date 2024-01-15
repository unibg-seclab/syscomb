#!/bin/bash

if [ $# -eq 0 ]; then
    echo "ERROR: Missing seccomp path argument"
    exit 1
fi

echo -e '[*] Build benchmark image'
docker build -f ../../benchmark/Dockerfile -t benchmark:0.1.0 ../../benchmark

echo -e '[*] Run benchmark pod w/o seccomp profile'
docker run -it --rm --security-opt=seccomp:unconfined benchmark:0.1.0

echo -e '\n[*] Run benchmark pod w/ seccomp profile'
docker run -it --rm --security-opt=seccomp:$1 benchmark:0.1.0
