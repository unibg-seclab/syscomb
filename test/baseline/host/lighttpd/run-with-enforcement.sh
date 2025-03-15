#!/bin/sh

root="$(git rev-parse --show-toplevel)"
sudo $root/enforcement/kernelspace/syscalls -- /usr/sbin/lighttpd -D -f "$root/test/baseline/host/lighttpd/config"

