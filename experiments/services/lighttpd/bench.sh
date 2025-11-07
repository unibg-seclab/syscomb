#!/bin/bash

~/wrk/wrk -t3 -c15 -d60s --latency "http://localhost:80/index.html"
