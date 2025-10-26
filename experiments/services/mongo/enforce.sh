#!/bin/bash

gitroot="$(git rev-parse --show-toplevel)"
enforce="$gitroot/enforcement/kernelspace/enforce"
mongo="$(which mongod)"

sudo $enforce -a log -k profile.json -- $mongo
#sudo $enforce -k profile.json -- $mongo

