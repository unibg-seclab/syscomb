#!/bin/bash

sudo podman container stop mongo-syscalls
sudo podman container prune -f
sudo podman image rm -a
