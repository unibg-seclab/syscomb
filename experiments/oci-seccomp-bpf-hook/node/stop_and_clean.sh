#!/bin/bash

sudo podman container stop node-syscalls
sudo podman container prune -f
sudo podman image rm -a
