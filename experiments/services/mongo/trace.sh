#!/bin/bash

projroot="$(git rev-parse --show-toplevel)"
trace="$projroot/tracing/kernelspace/trace"
mongod="$(which mongod)"

sudo $trace -o profile.json -k -- $mongod
