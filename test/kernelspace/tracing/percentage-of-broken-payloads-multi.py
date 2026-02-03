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

SOFTWARES = ['apache', 'bind', 'lighttpd', 'memcached', 'nginx', 'redis']
TOT_SHELLCODES = 535  # Taken by faith from previous paper

with open('./syscalls-per-payload') as f:
    payload_data = f.readlines()

payload_data = [l.strip().split(sep=' ') for l in payload_data if not l.startswith('#')]

for file in ['multi-phase-seccomp.json', 'multi-phase-phasing.json']:
    print(f'Doing {file}')

    stopped = {}
    for s in SOFTWARES:
        stopped[s] = 0

    for payload, *malicious_syscalls in payload_data:
        for s in SOFTWARES:
            with open(f'./{s}/{file}') as f:
                beesecure_output = json.load(f)

            if s in ['memcached']:
                i = 4
            else:
                i = 3
            allowed_syscalls = beesecure_output['states'][i]['syscalls']

            is_stopped = len(set(allowed_syscalls) & set(malicious_syscalls)) != len(set(malicious_syscalls))
            if is_stopped:
                stopped[s] += 1
            

    for k, v in stopped.items():
        percentage = v / TOT_SHELLCODES
        print(f'{k}: {percentage * 100} (total {v})')

    print('')
