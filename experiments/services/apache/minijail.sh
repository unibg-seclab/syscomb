#!/bin/bash

sudo -E ../../../third_party/minijail/minijail0.sh --seccomp-bpf-binary=apache.bpf /usr/sbin/apache2 -D FOREGROUND
