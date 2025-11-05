#!/bin/bash

gitroot="$(git rev-parse --show-toplevel)"
enforce="$gitroot/enforcement/kernelspace/enforce"
bind="$(which named)"

sudo $enforce -a log -k profile.json -- $bind -g
#sudo $enforce -k profile.json -- $bind -g

