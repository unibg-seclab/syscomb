# syscalls

Powerful real-time, syscall observability and runtime enforcement.

## Kernel space

Use eBPF programs to obtain visibility about the syscall used by a program, and
then enforce them.

## User space

Use a full-featured, high-performance eBPF runtime designed to operate in
userspace. It offers fast Uprobe and Syscall hook capabilities based on binary
rewriting without any manual instrumentation required.

Moreover, since the program is not attached system-wide, it is not necessary to
filter the events for pid in the program, thus potentially speeding up the
program and reducing the overhead.
