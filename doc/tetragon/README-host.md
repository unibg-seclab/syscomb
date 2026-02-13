# Tetragon on local Linux host

> NOTE: This document provides information about the differences between the
> Kubernetes installation and the local Linux host installation.

## Installation

Follow instructions in the [quick local Docker install](https://tetragon.io/docs/getting-started/install-docker/)
guide.

## Tracing

To trace system call events run:

```shell
docker exec tetragon tetra getevents -o compact
```

### Tracing policy

Since we are not running Tetragon in Kubernetes we cannot filter based on pod
labels, instead we have to use the binary name.

## Enforcement

Kprobes requires to manually list all kernel symbols belonging to blocked system
calls. On the other hand, tracepoints allow to specify both allow-list and
block-list, but require to use the notify enforcer action for error injection.

To perform the enforcement action synchronously the enforcer should have
complete coverage of the blocked system calls.
