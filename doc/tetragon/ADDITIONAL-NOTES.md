# Tetragon

- Events are sent to user-space through ring buffers (unless specified otherwise
  with the use of the `NoPost` action)

## Tracing

### Kprobes

- No benefit in using them here
- Even if the documentation claims that `generated_syscalls` lists all possible
  syscalls on the system, this is NOT the case. For instance, the `sys_getpid`
  syscall is not there
- Even the Tetra CLI tracing policy generation seems affected by a similar
  problem

### Tracepoint

- Use `tracepoint/raw_syscalls/sys_enter` to trace all syscalls of a binary
  (including the ones before the ELF entry point)

## Enforcement

### Kprobes

- Only block-list are supported
- Assume all syscalls are associated with a kernel symbol with the `__x64_`
  prefix, but some syscalls do not have it (e.g., `sys_getpid`)
- The solution is to either list the actual kernel symbols or have two tracing
  policies: one with the syscalls having a kernel symbol with the `__x64_`
  prefix, and another one with explicit kernel symbols
- By default log events, but also allow for error injection and sending signals
  (i.e., errno and kill-process)
- Both error injection and sending signals should be used to ensure the system
  call operation is not done

### Tracepoint

- Allow-list and block-list are supported with the creation of a list of
  syscalls and the use of `NotInMap` and `InMap` operators, respectively
- Use `tracepoint/raw_syscalls/sys_enter` to trace all syscalls of a binary
  (including the ones before the ELF entry point) and filter the events by their
  syscall identifier
- By default log events, but also:
  - allow sending signals (i.e., kill-process)
  - allow performing error injection and sending signals (i.e., errno and
    kill-process) with the use of secondary enforcers
- Both error injection and sending signals should be used to ensure the system
  call operation is not done
- Secondary enforcers are subject to similar limitations of kprobes, namely
  `generated_syscalls` provides partial coverage, so the `sys_getpid` syscall
  would trigger enforcement actions only at the first occurrence of a different
  syscall. A complete list of all syscalls would not be subject to this
  limitation
