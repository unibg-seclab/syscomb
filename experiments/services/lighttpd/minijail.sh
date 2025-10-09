#!/bin/bash

sudo ../../../third_party/minijail/minijail0.sh --seccomp-bpf-binary=lighttpd.bpf -- $(which lighttpd) -D -f /etc/lighttpd/lighttpd.conf
