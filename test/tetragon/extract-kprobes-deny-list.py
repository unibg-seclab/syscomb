#!/usr/bin/env python
"""
Extract the list of syscalls to be added to the Tetragon enforcement policy.

The script expects two parameters:
- SYSCALLS: in the form of Tetragon tracing policy (e.g., generated with the
  tetra CLI `tetra tracingpolicy generate all-syscalls-list`)
- SECCOMPPROFILE: in YAML format expected by Kubernetes (e.g., generated with
  Inspektor Gadget)

And prints as a result the YAML formatted list of syscalls to be added to the
Tetragon enforcement policy.
"""

import sys
import yaml

if len(sys.argv) != 3:
    print("ERROR: Missing arguments", file=sys.stderr)
    print(f"Usage: {sys.argv[0]} SYSCALLS SECCOMPPROFILE", file=sys.stderr)
    sys.exit(1)

with open(sys.argv[1]) as text:
    tracingpolicy = yaml.safe_load(text)
kprobes = tracingpolicy["spec"]["lists"][0]["values"]

with open(sys.argv[2]) as text:
    seccomp = yaml.safe_load(text)
allow_list = seccomp["spec"]["syscalls"][0]["names"]
allow_list = {f"sys_{syscall}" for syscall in allow_list}

missing = allow_list.difference(kprobes)
if missing:
    print("The following systems belong to the allow-list, but are not "
          "supported by tetragon:")
    print(*allow_list.difference(kprobes), sep=', ', end='\n\n')

nof_denies = 0
for syscall in sorted(kprobes):
    # if syscall not in allow_list:
        print(f"- {syscall}")
        nof_denies += 1

assert len(kprobes) == nof_denies # len(allow_list) + nof_denies - len(missing)
