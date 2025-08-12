#!/bin/bash

gitroot="$(git rev-parse --show-toplevel)"
enforce="$gitroot/enforcement/kernelspace/enforce"
nginx="$(which nginx)"

sudo $enforce -k profile_s.json -- $nginx -g 'daemon off;'

