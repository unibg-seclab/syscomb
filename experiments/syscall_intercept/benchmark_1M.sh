#!/bin/bash

LD_PRELOAD=./bitmap.so ../../benchmark/benchmark 1000000
