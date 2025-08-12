#!/bin/bash

projroot="$(git rev-parse --show-toplevel)"
trace="$projroot/tracing/kernelspace/trace"
nginx="$(which nginx)"

sudo $trace -o profile.json -k -- $nginx -g 'daemon off;'
