#!/bin/bash

sudo ../../../../third_party/minijail/minijail0.sh -v --seccomp-bpf-binary=mysql.bpf $(which mysqld)
