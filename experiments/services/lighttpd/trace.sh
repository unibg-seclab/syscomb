#!/bin/bash

projroot="$(git rev-parse --show-toplevel)"
trace="$projroot/tracing/kernelspace/trace"
lighttpd="$(which lighttpd)"

sudo $trace -m stacking -o profile_s.json -k -- $lighttpd -D -f /etc/lighttpd/lighttpd.conf
