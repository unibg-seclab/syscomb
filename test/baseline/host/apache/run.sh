#!/bin/sh

sudo apachectl -D FOREGROUND -f "$(git rev-parse --show-toplevel)/test/baseline/host/apache/config"
