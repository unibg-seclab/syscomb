#!/usr/bin/env python

import sys

if len(sys.argv) != 2:
    print("ERROR: Missing argument", file=sys.stderr)
    print(f"Usage: {sys.argv[0]} LOG", file=sys.stderr)
    sys.exit(1)

syscalls = set()
with open(sys.argv[1]) as text:
    for row in text:
        tokens = row.split()
        is_syscall = len(tokens) == 1 and tokens[-1].isdigit()
        if is_syscall:
            syscalls.add(tokens[-1])

print("SYSCALLS:", ", ".join(sorted(syscalls, key=int)))
