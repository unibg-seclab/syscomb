#!/bin/bash

sudo ../../../third_party/minijail/minijail0.sh  --seccomp-bpf-binary=bind.bpf -- $(which named) -g
