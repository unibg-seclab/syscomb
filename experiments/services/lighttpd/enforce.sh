#!/bin/bash

gitroot="$(git rev-parse --show-toplevel)"
enforce="$gitroot/enforcement/kernelspace/enforce"
lighttpd="$(which lighttpd)"

sudo $enforce -k profile_s.json -- $lighttpd -D -f /etc/lighttpd/lighttpd.conf

