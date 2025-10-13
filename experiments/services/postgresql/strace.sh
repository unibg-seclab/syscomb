#!/bin/bash
sudo strace -f -e raw=all -o postgres.strace -- sudo -u postgres /usr/lib/postgresql/17/bin/postgres -D /etc/postgresql/17/main
