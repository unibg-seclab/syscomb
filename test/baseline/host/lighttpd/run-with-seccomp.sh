#!/bin/sh

dir="$(git rev-parse --show-toplevel)/test/baseline/host/lighttpd"
sudo minijail0 -n --seccomp-bpf-binary="$dir/lighttpd.bpf" -- /usr/sbin/lighttpd -D -f "$dir/config"

