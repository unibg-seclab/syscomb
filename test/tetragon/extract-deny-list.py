#!/usr/bin/env python
"""
Extract the list of syscalls to be added to the Tetragon enforcement policy.

The script expects two parameters:
- SYSCALLS: in the form of Minijail constants.json
- SECCOMPPROFILE: in YAML format expected by Kubernetes (e.g., generated with
  Inspektor Gadget)

And prints as a result the YAML formatted list of syscalls to be added to the
Tetragon enforcement policy.
"""

import json
import sys
import yaml

if len(sys.argv) != 3:
    print("ERROR: Missing arguments", file=sys.stderr)
    print(f"Usage: {sys.argv[0]} SYSCALLS SECCOMPPROFILE", file=sys.stderr)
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

with open(sys.argv[2]) as text:
    seccomp = yaml.safe_load(text)
allow_list = set(seccomp["spec"]["syscalls"][0]["names"])

missing = allow_list.difference(syscalls)
if missing:
    print("The following systems belong to the allow-list, but are not "
          "supported in your system:")
    print(*allow_list.difference(syscalls), sep=', ', end='\n\n')

nof_denies = 0
for syscall in sorted(syscalls):
    if syscall not in allow_list:
        print(f"- sys_{syscall}")
        nof_denies += 1

assert len(syscalls) == len(allow_list) + nof_denies - len(missing)
