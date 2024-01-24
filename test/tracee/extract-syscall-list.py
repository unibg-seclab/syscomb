#!/usr/bin/env python
"""
Extract the list of syscalls to be added to the Tracee policy.

The script expects one parameter:
- SYSCALLS: in the form of Minijail constants.json

And prints as a result the YAML formatted list of syscalls to be added to the
Tracee policy.
"""

import json
import sys

if len(sys.argv) != 2:
    print("ERROR: Missing arguments", file=sys.stderr)
    print(f"Usage: {sys.argv[0]} SYSCALLS", file=sys.stderr)
    sys.exit(1)

# syscalls = set()
# with open(sys.argv[1]) as text:
#     for row in text:
#         start = row.find("sys_")
#         if start == -1:
#             continue

#         end = row.find("\"", start)
#         syscalls.add(row[start:end])

with open(sys.argv[1]) as text:
    constants = json.load(text)
syscalls = constants["syscalls"].keys()

for syscall in sorted(syscalls):
    print(f"- event: {syscall}")
