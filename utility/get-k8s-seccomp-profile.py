#!/usr/bin/env python

import json
import sys
import yaml

if len(sys.argv) != 2:
    print("ERROR: Missing arguments", file=sys.stderr)
    print(f"Usage: {sys.argv[0]} LOG", file=sys.stderr)
    sys.exit(1)

syscalls = set()
with open(sys.argv[1]) as log:
    for entry in log:
        event = json.loads(entry)
        syscalls.add(event["syscall"])

profile = {
    "apiVersion": "security-profiles-operator.x-k8s.io/v1beta1",
    "kind": "SeccompProfile",
    "metadata": { "name": "benchmark-loop" },
    "spec": {
        "architectures": ["SCMP_ARCH_X86_64", "SCMP_ARCH_X86", "SCMP_ARCH_X32"],
        "defaultAction": "SCMP_ACT_ERRNO",
        "syscalls": [
            {
                "action": "SCMP_ACT_ALLOW",
                "names": sorted(syscalls)
            }
        ]
    }
}

print(yaml.dump(profile))