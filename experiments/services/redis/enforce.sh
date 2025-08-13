#!/bin/bash

gitroot="$(git rev-parse --show-toplevel)"
enforce="$gitroot/enforcement/kernelspace/enforce"
redis="$(which redis-server)"

sudo $enforce -k profile.json -- $redis

