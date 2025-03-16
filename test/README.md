# Tests

## Standalone

Baselines:

- running `benchmark` without seccomp filters takes ~119ns
- running `benchmark` without seccomp filters takes ~157ns

### int3

To reproduce the test (with the syscall bitmap) go into the zpoline directory
and run:

```shell
./tracing.sh int3-syscalls-bitmap
```

#### Tracing

Running `benchmark` with tracing showcases very significant slowdown (i.e.,
~2170ns with empty hook, ~2172ns with syscall 'bitmap', ~2300ns with output
redirection to file, ~4253ns with print at every hook).

> NOTE: The solution with output redirecting to a file seems to lose some
> syscall events.

### LD_PRELOAD

#### Tracing

- running `benchmark` with tracing using the default implementation of syscall
  intercept showcases small slowdown (i.e., ~207ns with empty hook, ~213ns with
  syscall 'bitmap', ~1894ns with print at every hook, ~2651ns with output
  redirection to file, ~5029ns with logging).
- running `benchmark` with tracing using a simplified implementation of syscall
  intercept showcases very small slowdown (i.e., ~147ns with empty hook, ~150ns
  with syscall 'bitmap', ~1861ns with print at every hook, ~2630ns with output
  redirection to file).

> NOTE: Solutions with output redirecting to a file seem to lose some syscall
> events.

### Our kernelspace solution

#### Tracing

Running `benchmark` with tracing showcases small slowdown (i.e., ~216ns).

#### Enforcement (dummy)

Running `benchmark` with enforcement showcases small slowdown (i.e., ~218ns).

### Our userspace solution

#### Tracing

Running `benchmark` with tracing showcases small slowdown (i.e., ~263ns).

### strace

Running `benchmark` with tracing showcases a huge slowdown (i.e., ~5482ns).

### Syscall User Dispatch (SUD)

To reproduce the test (with the syscall bitmap) go into the zpoline directory
and run:

```shell
./tracing.sh sud-syscalls-bitmap
```

#### Tracing

Running `benchmark` with tracing showcases very significant slowdown (i.e.,
~1966ns with empty hook, ~1978ns with syscall 'bitmap', ~2120ns with output
redirection to file, ~4048ns with print at every hook).

> NOTE: The solution with output redirecting to a file seems to lose some
> syscall events.

### zpoline

To reproduce the test (with the syscall bitmap) go into the zpoline directory
and run:

```shell
./tracing.sh zpoline-syscalls-bitmap
```

#### Tracing

Running `benchmark` with tracing showcases very small slowdown (i.e., ~162ns
with empty hook, ~174ns with syscall 'bitmap', ~254ns with output redirection
to file, ~1992ns with print at every hook).

> NOTE: The solution with output redirecting to a file seems to lose some
> syscall events.

## Containers

For our tests on containers we used `docker`, a tool to build, share, and run
applications anywhere — without tedious environment configuration or
management.

Baselines:
- running `benchmark` without seccomp profiles exhibits no slowdown (i.e.,
  ~119ns)
- running `benchmark` with the enforcement of a seccomp profile exhibits a
  very small slowdown (i.e., ~157ns)

### Slim Toolkit

#### Tracing

Running `benchmark` with tracing showcases a huge slowdown (i.e., ~6373ns).

## Kubernetes (KinD)

For our tests in Kubernetes we used `kind`, a tool for running local Kubernetes
clusters which emulates nodes as Docker containers.

Baselines:

- running `benchmark` without seccomp profiles exhibits no slowdown (i.e.,
  ~119ns)
- running `benchmark` with the enforcement of a seccomp profile exhibits a
  very small slowdown (i.e., ~157ns)

### Falco

#### Tracing

Running `benchmark` with tracing showcases small slowdown (i.e., ~351ns).

> NOTE: Due to the default size of the buffers it looses the majority of the
> syscall events. However, with some tweaking, it could meet the required
> bandwidth.

### Inspektor Gadget

#### Tracing

Running `benchmark` with tracing showcases significant slowdown (i.e., ~810ns).

### Tetragon

#### Tracing

Running `benchmark` with tracing showcases very significant slowdown (i.e.,
~2489ns).

> NOTE: This number refer to the use of the tracepoint to hook sys_enter,
> further study is necessary to see if we could use also the kprobes one.

#### Enforcement

Running `benchmark` with tracing showcases significant slowdown (i.e.,
~1188ns).

> NOTE: This number refer to the use of the tracepoint to hook sys_enter,
> further study is necessary to see if we could use also the kprobes one.

> ADDITIONAL NOTE: Not posting security events does not seem to affect
> performance.

### Tracee

#### Tracing

Running `benchmark` with tracing showcases very significant slowdown (i.e.,
~3846ns).
