#!/bin/bash

projroot="$(git rev-parse --show-toplevel)"
trace="$projroot/tracing/kernelspace/trace"
bind="$(which named)"

sudo $trace -o profile.json -k -- $bind -g
#sudo $trace -m stacking -o profile_s.json -k -- $bind -g
