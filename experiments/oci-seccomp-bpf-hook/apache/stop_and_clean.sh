#!/bin/bash

sudo podman container stop apache2-syscalls
sudo podman container prune -f
sudo podman image rm -a
