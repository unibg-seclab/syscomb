#!/usr/bin/env python

import sys

endings = set()
for row in map(str.rstrip, sys.stdin):
    tokens = row.split()
    if tokens:
        endings.add(tokens[-1])
print(endings)
