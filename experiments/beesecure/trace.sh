#!/bin/bash

gitroot=$(git rev-parse --show-toplevel)

sudo $gitroot/tracing/kernelspace/trace -o beesecure_output.json -- $gitroot/benchmark/benchmark 1000000 > beesecure_tracing_duration.txt


