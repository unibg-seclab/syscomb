#!/usr/bin/env python

import json

SOFTWARES = ['apache', 'bind', 'lighttpd', 'memcached', 'nginx', 'redis']
TOT_SHELLCODES = 535  # Taken by faith from previous paper

with open('./syscalls-per-payload') as f:
    payload_data = f.readlines()

payload_data = [l.strip().split(sep=' ') for l in payload_data if not l.startswith('#')]

stopped = {}
for s in SOFTWARES:
    stopped[s] = 0

for payload, *malicious_syscalls in payload_data:
    for s in SOFTWARES:
        with open(f'./{s}/output.json') as f:
            beesecure_output = json.load(f)

        # state 0 is the entire system
        # state 1 is the entrypoint
        # state 2 is main-loop wrapping function (loop for apache/bind/lighttpd/redis)
        # state 3 is the actual loop (for memcached/nginx)
        if s in ['memcached', 'nginx']:
            i = 3
        else:
            i = 2
        allowed_syscalls = beesecure_output['states'][i]['syscalls']

        # By looking at the SysPart evaluation code, it seems that the
        # payload is considered stopped if ALL its syscalls are blocked
        # i.e., if even one single malicious syscalls is missing in the allowed syscalls
        is_stopped = len(set(allowed_syscalls) & set(malicious_syscalls)) != len(set(malicious_syscalls))
        if is_stopped:
            stopped[s] += 1
            

for k, v in stopped.items():
    percentage = v / TOT_SHELLCODES
    print(f'{k}: {percentage * 100}')
            
