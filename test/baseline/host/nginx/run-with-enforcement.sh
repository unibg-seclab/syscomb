#!/bin/sh

root="$(git rev-parse --show-toplevel)"
sudo $root/enforcement/kernelspace/syscalls -- /usr/sbin/nginx -c "$root/test/baseline/host/nginx/config"

