#!/bin/bash
sudo -E strace -f -e raw=all -o apache.strace apache2 -D FOREGROUND
