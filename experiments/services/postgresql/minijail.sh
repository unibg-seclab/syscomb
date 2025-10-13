#!/bin/bash

sudo ../../../third_party/minijail/minijail0.sh  --seccomp-bpf-binary=postgres.bpf  $(which sudo) -u postgres /usr/lib/postgresql/17/bin/postgres -D /etc/postgresql/17/main
