#!/bin/bash
sudo strace -f -e raw=all -o bind.strace -- named
