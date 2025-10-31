#!/usr/bin/env python

def filter_comments(list):
    return [s.strip() for s in list if not (s.startswith('#') or s == '\n')]

# Format:
#     syscall1 syscall2 syscall3
#     syscall4 syscall5 syscall6
with open('./syscall-equivalence') as f:
    equivalence_list = filter_comments(f.readlines())

# Format:
#     payloadId syscall1 syscall2
#     payloadId syscall3 syscall4
with open('./syscalls-per-payload') as f:
    payloads = filter_comments(f.readlines())

used_syscalls = set()
for payload in payloads:
    syscalls = payload.split(' ')[1:]
    used_syscalls.update(syscalls)

filtered_list = []
for eq in equivalence_list:
    syscalls = eq.split(' ')

    if len(set(syscalls) & used_syscalls) > 0:
        filtered_list.append(syscalls)

with open('./syscall-equivalence-filtered', 'w') as f:
    f.writelines([' '.join(eq) + '\n' for eq in filtered_list])
   
