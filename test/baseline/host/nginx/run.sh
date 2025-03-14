#!/bin/sh

sudo nginx -c "$(git rev-parse --show-toplevel)/test/baseline/host/nginx/config"
