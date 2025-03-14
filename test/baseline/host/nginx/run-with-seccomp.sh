#!/bin/sh

dir="$(git rev-parse --show-toplevel)/test/baseline/host/nginx"
sudo minijail0 --seccomp-bpf-binary="$dir/nginx.bpf" -- /usr/sbin/nginx -c "$dir/config"

