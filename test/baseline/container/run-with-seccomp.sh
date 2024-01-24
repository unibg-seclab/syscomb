#!/bin/bash

echo -e '\n[*] Run benchmark container w/ seccomp profile'
docker run -it --rm --security-opt=seccomp:../../../benchmark/benchmark-seccomp.json benchmark:0.1.0
