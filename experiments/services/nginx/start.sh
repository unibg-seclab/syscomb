#!/bin/bash

nginx="$(which nginx)"

sudo systemctl stop nginx

sudo $nginx -g 'daemon off;'

