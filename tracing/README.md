# Tracing

Trace syscall invocations of a process.

## Kernel space

### Build

Enter the `kernelspace` directory and run:

```shell
git submodule update --init --recursive
make
```

### Usage

#### Trace command from the beginning

Start the tracer and the tracee with:

```shell
sudo ./kernelspace/syscalls ls
```

Then stop the daemon to gather the syscalls invoked.

#### Attach to an existing process

In a terminal, run the program to trace:

```shell
bash
echo $$
```

Then attach the tracer to the tracee based on the PID returned above:

```shell
sudo ./kernelspace/syscalls -p <PID>
```

Then stop the daemon to gather the syscalls invoked during this time.

## User space

### Build

Enter the `userspace` directory and run:

```shell
git submodule update --init --recursive
make
```

### Usage

#### Trace command from the beginning

Start the daemon keeping track of the syscalls with:

```shell
sudo ~/.bpftime/bpftime load ./userspace/syscalls
```

In another terminal, run the program to trace:

```shell
sudo ~/.bpftime/bpftime start -s ls
```

Then stop the daemon to gather the syscalls invoked.

#### Attach to an existing process

Start the daemon keeping track of the syscalls with:

```shell
sudo ~/.bpftime/bpftime load ./userspace/syscalls
```

In another terminal, run the program to trace:

```shell
bash
echo $$
```

Then, in yet another terminal, attach the tracer to the tracee based on the PID
returned above:

```shell
sudo ~/.bpftime/bpftime attach -s <PID>
```

Then stop the daemon to gather the syscalls invoked during this time.
