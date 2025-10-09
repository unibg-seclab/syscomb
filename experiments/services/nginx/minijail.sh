#!/bin/bash

sudo ../../../third_party/minijail/minijail0.sh --seccomp-bpf-binary=nginx.bpf -- $(which nginx) -g 'daemon off;'
