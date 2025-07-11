#!/bin/bash

sudo podman build -t node-podman-server .

sudo podman run --annotation io.containers.trace-syscall=of:$(pwd)/oci-seccomp-bpf-hook-node-trace.json --name node-syscalls -p 3000:3000 node-podman-server

