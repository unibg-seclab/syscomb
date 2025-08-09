#!/bin/bash

sudo systemctl stop auditd
sudo sh -c 'rm /var/log/audit/*'
sudo systemctl start auditd

sudo ../../third_party/minijail/minijail0.sh --seccomp-bpf-binary=block-all.bpf -- ../../benchmark/benchmark 1000000 > seccomp_tracing_duration.txt

time sudo python3 extract_syscalls.py
cat traced_syscalls.json
