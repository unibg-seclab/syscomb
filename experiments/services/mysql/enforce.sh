#!/bin/bash

gitroot="$(git rev-parse --show-toplevel)"
enforce="$gitroot/enforcement/kernelspace/enforce"
mysqld="$(which mysqld)"

#sudo $enforce -k profile.json -- $mysqld
sudo $enforce -k profile.json -a errno  -- $mysqld

