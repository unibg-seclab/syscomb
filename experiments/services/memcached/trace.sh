#!/bin/bash

projroot="$(git rev-parse --show-toplevel)"
trace="$projroot/tracing/kernelspace/trace"
memcached="$(which memcached)"

sudo $trace -o profile.json -- $memcached
