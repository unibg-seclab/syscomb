#!/bin/bash

projroot="$(git rev-parse --show-toplevel)"
trace="$projroot/tracing/kernelspace/trace"
redis="$(which redis-server)"

sudo $trace -m stacking -o profile_s.json -- $redis
