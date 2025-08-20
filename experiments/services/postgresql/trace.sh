#!/bin/bash

projroot="$(git rev-parse --show-toplevel)"
trace="$projroot/tracing/kernelspace/trace"
postgres="/usr/lib/postgresql/17/bin/postgres"

#sudo $trace -o profile.json -k -- sudo -u postgres $postgres -D /etc/postgresql/17/main
sudo $trace -m stacking -o profile_s.json -k -- sudo -u postgres $postgres -D /etc/postgresql/17/main
