#!/bin/bash

sudo podman run --annotation io.containers.trace-syscall=of:$(pwd)/oci-seccomp-bpf-hook-nginx-trace.json --name nginx-syscalls -v ./content:/usr/share/nginx/html:ro -d -p 8000:80 docker.io/library/nginx

