#!/bin/bash

echo -e '[*] Run benchmark binary baseline'
d="$(git rev-parse --show-toplevel)"
$d/benchmark/benchmark 1000000
