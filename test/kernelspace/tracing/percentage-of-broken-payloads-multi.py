#!/usr/bin/env python

# With multi-phasing, i.e., JSONs with "multi-" prefix, the structure is more
# standard. Essentially, we always have these indeces
# 0: all the system
# 1: main
# 2: start listening
# 3: serving
# 4: cleanup
#
# The only exception is memcached, where we have
# 1: _start (== main)
# 2: start listening
# 3: another symbol (skipped)
# 4: serving
# 5: cleanup

import json

SOFTWARES = ['apache', 'lighttpd', 'nginx', 'memcached', 'mongodb', 'redis', 'mysql', 'postgres', 'bind']
TOT_SHELLCODES = 535  # Taken by faith from previous paper

def is_payload_stopped(allowed_syscalls, malicious_syscalls):
    return len(set(allowed_syscalls) & set(malicious_syscalls)) != len(set(malicious_syscalls))


def reset_stopped(stopped):
    for s in SOFTWARES:
        stopped[s] = 0


def print_output(stopped):
    for k, v in stopped.items():
        percentage = v / TOT_SHELLCODES
        print(f'{k}: {percentage * 100} (total {v})')
    print('')


with open('./syscalls-per-payload') as f:
    payload_data = f.readlines()

payload_data = [l.strip().split(sep=' ') for l in payload_data if not l.startswith('#')]
stopped = {}

# Handling strace

reset_stopped(stopped)
for payload, *malicious_syscalls in payload_data:
    for s in SOFTWARES:
        with open(f'./{s}/strace-full.txt') as f:
            strace_output = f.readlines()

        strace_output = [syscall.strip() for syscall in strace_output]
        if is_payload_stopped(strace_output, malicious_syscalls):
            stopped[s] += 1

print('Doing strace')
print_output(stopped)

# Handling our solution

is_mono = True

for file in ['multi-phase-seccomp.json', 'multi-phase-seccomp.json', 'multi-phase-phasing.json']:
    if is_mono:
        print(f'Doing mono')
    else:
        print(f'Doing {file}')

    reset_stopped(stopped)

    for payload, *malicious_syscalls in payload_data:
        for s in SOFTWARES:
            with open(f'./{s}/{file}') as f:
                beesecure_output = json.load(f)

            if is_mono:
                i = 1
            elif s in ['memcached']:
                i = 4
            else:
                i = 3
            allowed_syscalls = beesecure_output['states'][i]['syscalls']

            if is_payload_stopped(allowed_syscalls, malicious_syscalls):
                stopped[s] += 1
            
    is_mono = False
    print_output(stopped)
