#!/bin/sh

sudo lighttpd -D -f "$(git rev-parse --show-toplevel)/test/baseline/host/lighttpd/config"

