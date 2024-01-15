#!/usr/bin/env python

import json
import os
import sys
import yaml

def read_syscalls(path):
    _, extension = os.path.splitext(path)
    with open(path) as text:
        if extension == ".json":
            seccomp = json.load(text)
        elif extension == ".yaml":
            seccomp_profile = yaml.safe_load(text)
            seccomp = seccomp_profile["spec"]
        else:
            print("ERROR: Format not supported. This program only supports "
                  "JSON and YAML formats (depending on their extension).",
                  file=sys.stderr)
            sys.exit(1)
    allow_list = set(seccomp["syscalls"][0]["names"])
    return allow_list

def print_diff(syscalls, sign):
    for syscall in sorted(syscalls):
        print(sign, syscall)

if len(sys.argv) != 3:
    print("ERROR: Missing arguments", file=sys.stderr)
    print(f"Usage: {sys.argv[0]} FIRST_SECCOMP SECOND_SECCOMP", file=sys.stderr)
    sys.exit(1)

first_syscalls = read_syscalls(sys.argv[1])
second_syscalls = read_syscalls(sys.argv[2])
only_in_first = first_syscalls.difference(second_syscalls)
only_in_second = second_syscalls.difference(first_syscalls)
print_diff(only_in_first, '-')
print_diff(only_in_second, '+')
