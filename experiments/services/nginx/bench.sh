#!/bin/bash

wrk -t6 -c30 -d60s --latency "http://localhost:80/index.html"
