#!/bin/bash

echo -e '\n[*] Run benchmark container baseline'
docker run -it --rm --security-opt=seccomp:unconfined benchmark:0.1.0
