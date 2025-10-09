#!/bin/bash
sudo strace -f -e raw=all -o lighttpd.strace -- sudo lighttpd -D -f /etc/lighttpd/lighttpd.conf
