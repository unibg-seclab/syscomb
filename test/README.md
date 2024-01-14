# Tests

## Standalone

Baselines:

- running `benchmark` without seccomp filters takes ~119ns
- running `benchmark` without seccomp filters takes ~???ns

### Ptrace

Running `benchmark` with tracing showcases a huge slowdown (i.e., ~5482ns).

## Kubernetes (KinD)

For our tests in Kubernetes we used `kind`, a tool for running local Kubernetes
clusters which emulates nodes as Docker containers.

Baselines:

- running `benchmark` without seccomp profiles exhibits no slowdown (i.e.,
  ~119ns)
- running `benchmark` with the enforcement of a seccomp profile exhibits a
  small slowdown (i.e., ~197ns)

### Inspektor Gadjet

#### Tracing

Running `benchmark` with tracing showcases significant slowdown (i.e., ~819ns).

### Tetragon

#### Tracing

Running `benchmark` with tracing showcases very significant slowdown (i.e.,
~2489ns).

> NOTE: This number refer to the use of the tracepoint to hook sys_enter,
> further study is necessary to see if we could use also the kprobes one.

#### Enforcement

Running `benchmark` with tracing showcases no slowdown (i.e., ~1188ns).

> NOTE: This number refer to the use of the tracepoint to hook sys_enter,
> further study is necessary to see if we could use also the kprobes one.
