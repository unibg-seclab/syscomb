#!/bin/sh

root="$(git rev-parse --show-toplevel)"
sudo $root/enforcement/kernelspace/syscalls -- /usr/sbin/apachectl -D FOREGROUND -f "$root/test/baseline/host/apache/config"

