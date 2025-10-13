#!/bin/bash

projroot="$(git rev-parse --show-toplevel)"
trace="$projroot/tracing/kernelspace/trace"
redis="$(which redis-server)"

sudo $trace -o profile.json -- $redis
