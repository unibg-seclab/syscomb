#!/bin/bash
strace -f -e raw=all -o redis.strace -- redis-server
