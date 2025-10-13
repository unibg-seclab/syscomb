#!/bin/bash

gitroot="$(git rev-parse --show-toplevel)"
enforce="$gitroot/enforcement/kernelspace/enforce"
bind="$(which named)"

sudo $enforce -k profile.json -- $bind -g
#sudo $enforce -a errno -k profile.json -- $bind -g

