# ptrace

To test the performance of ptrace-based tracing solutions, we rely on the use
of `strace` a diagnostic, debugging and instructional userspace utility for
Linux.


## Tracing

Trace the syscalls invoked by the command:

```shell
strace -f -e raw=all -o <OUTPUT> -- <COMMAND>
```

## Seccomp policy generation

To generate the human-readable seccomp policy starting from the activity trace
we use a tool of the Minijail project.

```shell
./tools/generate_seccomp_policy.py "${output}.strace" > "${output}.policy"
```
