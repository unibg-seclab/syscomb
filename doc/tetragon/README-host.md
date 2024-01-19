# Tetragon on local Linux host

> NOTE: This document provides information about the differences between the
> Kubernetes installation and the local Linux host installation.

## Installation

Follow instructions in the [quick local Docker install](https://tetragon.io/docs/getting-started/install-docker/)
guide.

## Tracing

```shell
docker exec tetragon-container tetra getevents -o compact
```

### Tracing policy

Since we are not running Tetragon in Kubernetes we cannot filter based on pod
labels, instead we have to use the binary name.

## Enforcement

This installation uses the latest version of Tetragon, and this requires to
specify the syscall64 type instead of the uint64 type.
After the change applying the enforcement policy breaks the system forcing a
system restart.

An alternative tracingpolicy using the notify killer action (meant to be used
on systems where the kernel lacks multi kprobe feature) fails, due to missing
symbols. I bet this is due to Linux kernel v6.5 having support for the multi
kprobe feature, thus not needing that kind of program.
