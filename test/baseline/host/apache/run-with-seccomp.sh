#!/bin/sh

dir="$(git rev-parse --show-toplevel)/test/baseline/host/apache"
sudo minijail0 --seccomp-bpf-binary="$dir/apache.bpf" -- /usr/sbin/apachectl -D apachectl -D FOREGROUND -f "$dir/config"
