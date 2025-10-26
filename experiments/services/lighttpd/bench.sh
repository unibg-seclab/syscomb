#!/bin/bash

wrk -t12 -c400 -d60s --latency "http://localhost:80/index.html"
