#!/bin/bash

gitroot="$(git rev-parse --show-toplevel)"
enforce="$gitroot/enforcement/kernelspace/enforce"
memcached="$(which memcached)"

#sudo $enforce -a log profile.json -- $memcached
sudo $enforce profile.json -- $memcached

