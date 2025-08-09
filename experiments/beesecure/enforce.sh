#!/bin/bash

gitroot=$(git rev-parse --show-toplevel)

sudo $gitroot/enforcement/kernelspace/enforce beesecure_output.json -- $gitroot/benchmark/benchmark 1000000 > beesecure_enforcing_duration.txt


