#!/bin/sh

CMD="wrk -t12 -c100 -d30s --latency"

echo "Measuring nginx"
$(CMD) http://localhost:3333/ > nginx/out

echo "Measuring lighttpd"
$(CMD) http://localhost:3334/ > lighttpd/out

echo "Measuring apache"
$(CMD) http://localhost:3335/ > apache/out
