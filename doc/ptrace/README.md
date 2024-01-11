# ptrace

To test the performance of ptrace-based tracing solutions, we rely on the use
of `strace` a diagnostic, debugging and instructional userspace utility for
Linux.

>NOTE: To generate the seccomp policy starting from the activity trace we use
> some of the tools of the Minijail project

## Tracing and seccomp policy generation

Trace the syscalls invoked by the command:

```shell
strace -f -e raw=all -o <OUTPUT> -- <COMMAND>
```

Generate the human-readable seccomp policy from the activity trace produced by
`strace`:

```shell
./tools/generate_seccomp_policy.py "${output}.strace" > "${output}.policy"
```
