#!/bin/bash

projroot="$(git rev-parse --show-toplevel)"
trace="$projroot/tracing/kernelspace/trace"
lighttpd="$(which lighttpd)"

sudo $trace -o profile.json -k -- $lighttpd -D -f /etc/lighttpd/lighttpd.conf
