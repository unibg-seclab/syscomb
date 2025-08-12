#!/bin/bash

projroot="$(git rev-parse --show-toplevel)"
trace="$projroot/tracing/kernelspace/trace"
apachectl="$(which apachectl)"

sudo $trace -o profile.json -k -- $apachectl -D FOREGROUND
