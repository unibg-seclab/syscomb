#!/bin/bash

gitroot="$(git rev-parse --show-toplevel)"

sudo $gitroot/third_party/minijail/minijail0 --preload-library=$gitroot/third_party/minijail/libminijailpreload.so --seccomp-bpf-binary=$gitroot/experiments/services/mysql/mysql.bpf $(which mysqld)
