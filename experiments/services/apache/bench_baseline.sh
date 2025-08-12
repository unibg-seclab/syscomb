#!/bin/bash

projroot="$(git rev-parse --show-toplevel)"
trace="$projroot/tracing/kernelspace/trace"
nginx="$(which nginx)"

sudo systemctl stop nginx

echo -e "=== Nginx vanilla ===\n\n"

sudo $nginx
wrk -t12 -c400 -d30s "http://localhost:80/index.html" > bench_baseline.txt
sudo killall -q nginx

