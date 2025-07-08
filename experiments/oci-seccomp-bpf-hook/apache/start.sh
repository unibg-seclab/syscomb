#!/bin/bash

sudo podman run --annotation io.containers.trace-syscall=of:$(pwd)/oci-seccomp-bpf-hook-apache2-trace.json --name apache2-syscalls -v ./content:/usr/local/apache2/htdocs:ro -d -p 8000:80 docker.io/library/httpd
