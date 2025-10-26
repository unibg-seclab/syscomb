#!/bin/bash

sudo ../../../third_party/minijail/minijail0.sh  --seccomp-bpf-binary=mongo.bpf --  $(which mongod)
