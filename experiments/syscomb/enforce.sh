#!/bin/bash

gitroot=$(git rev-parse --show-toplevel)

#sudo $gitroot/enforcement/kernelspace/enforce beesecure_output.json -- $gitroot/benchmark/benchmark 1000000 > beesecure_enforcing_duration.txt
sudo $gitroot/enforcement/kernelspace/enforce -a errno beesecure_output.json -- $gitroot/benchmark/benchmark 1000000 > beesecure_enforcing_e_duration.txt


