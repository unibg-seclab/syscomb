#!/bin/bash

projroot="$(git rev-parse --show-toplevel)"
trace="$projroot/tracing/kernelspace/trace"
nginx="$(which nginx)"

sudo $trace -m stacking -o profile_s.json -k -- $nginx -g 'daemon off;'
