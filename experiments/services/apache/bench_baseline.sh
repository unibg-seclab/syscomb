#!/bin/bash

#projroot="$(git rev-parse --show-toplevel)"
#trace="$projroot/tracing/kernelspace/trace"
#apachectl="$(which apachectl)"

#sudo systemctl stop apache2

#echo -e "=== Apache2 vanilla ===\n\n"

#sudo $apachectl -D FOREGROUND
wrk -t12 -c400 -d30s "http://localhost:80/index.html" > bench_baseline.txt
#sudo killall -q apache2

