#!/bin/bash

gitroot="$(git rev-parse --show-toplevel)"
enforce="$gitroot/enforcement/kernelspace/enforce"
lighttpd="$(which lighttpd)"

sudo $enforce -k profile.json -- $lighttpd -D -f /etc/lighttpd/lighttpd.conf

