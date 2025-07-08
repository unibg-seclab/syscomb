#!/bin/bash

sudo podman run --annotation io.containers.trace-syscall=of:$(pwd)/oci-seccomp-bpf-hook-mongo-trace.json --name mongo-syscalls -e MONGO_INITDB_ROOT_USERNAME=root -e MONGO_INITDB_ROOT_PASSWORD=example -d -p 27017:27017 -v ./init-mongo.js:/docker-entrypoint-initdb.d/init-mongo.js:ro  docker.io/library/mongo
