#!/bin/bash
sudo strace -f -e raw=all -o mysql.strace -- $(which mysqld)
