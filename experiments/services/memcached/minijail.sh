#!/bin/bash

sudo ../../../third_party/minijail/minijail0.sh  --seccomp-bpf-binary=memcached.bpf -- $(which memcached) -u root
