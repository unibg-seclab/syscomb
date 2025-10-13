#!/bin/bash
sudo strace -f -e raw=all -o memcached.strace -- memcached -u root
