#!/bin/bash

sudo podman container stop nginx-syscalls
sudo podman container prune -f
sudo podman image rm -a
