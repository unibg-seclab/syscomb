#!/bin/bash

projroot="$(git rev-parse --show-toplevel)"
trace="$projroot/tracing/kernelspace/trace"
mysqld="$(which mysqld)"

sudo $trace -o profile.json -k -- $mysqld
#sudo $trace -m stacking -o profile_s.json -k -- $mysqld
