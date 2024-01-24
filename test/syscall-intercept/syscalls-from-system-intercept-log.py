#!/usr/bin/env python

import sys

if len(sys.argv) != 2:
    print("ERROR: Missing argument", file=sys.stderr)
    print(f"Usage: {sys.argv[0]} LOG", file=sys.stderr)
    sys.exit(1)
    
syscalls = set()
with open(sys.argv[1]) as text:
    for row in text:
        pos = row.find(" -- ")
        if pos == -1:
            continue

        start = pos + len(" -- ")
        end = row.find("(", start)
        syscalls.add(row[start:end])

print("SYSCALLS:", ", ".join(sorted(syscalls)))
