#!/bin/bash
sudo strace -f -e raw=all -o mongo.strace -- $(which mongod)
