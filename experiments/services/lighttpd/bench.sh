#!/bin/bash

wrk -t12 -c400 -d30s "http://localhost:80/index.html"
