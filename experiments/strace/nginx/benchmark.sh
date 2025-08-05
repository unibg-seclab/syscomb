#!/usr/bin/env bash

nginx_tests="$(git rev-parse --show-toplevel)/test/kernelspace/tracing/nginx/nginx-tests"

pushd $nginx_tests
strace -E TEST_NGINX_BINARY=$(which nginx) -E TEST_NGINX_MODULES=/usr/lib/nginx/modules -o nginx.strace prove -j24 .
popd
