#!/bin/bash

gitroot="$(git rev-parse --show-toplevel)"
enforce="$gitroot/enforcement/kernelspace/enforce"
postgres="/usr/lib/postgresql/17/bin/postgres"

#sudo $enforce -k profile.json -- sudo -u postgres $postgres -D /etc/postgresql/17/main
sudo $enforce -a errno -k profile.json -- sudo -u postgres $postgres -D /etc/postgresql/17/main

