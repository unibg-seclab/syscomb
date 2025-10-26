#!/bin/bash

gitroot="$(git rev-parse --show-toplevel)"
enforce="$gitroot/enforcement/kernelspace/enforce"
nginx="$(which nginx)"

sudo $enforce -k profile.json -- $nginx -g 'daemon off;'
#sudo $enforce -a log -k profile.json -- $nginx -g 'daemon off;'

