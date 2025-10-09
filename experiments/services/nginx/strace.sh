#!/bin/bash
sudo strace -f -e raw=all -o nginx.strace -- nginx -g 'daemon off;'
