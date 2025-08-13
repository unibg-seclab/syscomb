#!/bin/bash

projroot="$(git rev-parse --show-toplevel)"
trace="$projroot/tracing/kernelspace/trace"
nginx="$(which nginx)"

sudo systemctl stop nginx

sudo $nginx -g 'daemon off;'

