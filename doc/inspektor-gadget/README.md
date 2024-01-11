# Inspektor Gadget

Inspektor Gadget is a collection of tools (or gadgets) to debug and inspect
Kubernetes resources and applications. It manages the packaging, deployment and
execution of eBPF programs in a Kubernetes cluster, including many based on BCC
tools, as well as some developed specifically for use in Inspektor Gadget. It
automatically maps low-level kernel primitives to high-level Kubernetes
resources, making it easier and quicker to find the relevant information.

## Installation

Follow instruction in the [installing on Kubernetes](https://github.com/inspektor-gadget/inspektor-gadget/blob/main/docs/getting-started/install-kubernetes.md) documentation.

> NOTE: It does also provide a standalone command line interface for Linux, but
> the set of features available are limited and it does not provide the
> functionality of tracing syscalls.

## Using the seccomp profile advisor gadget

The seccomp profile advisor gadget records syscalls that are issued in a
specified pod, and then uses this information to generate the corresponding
seccomp profile. It can integrate with the Kubernetes Security Profile
Operator, directly generating the necessary seccompprofile resource.

See usage information at the [using advise seccomp-profile](https://github.com/inspektor-gadget/inspektor-gadget/blob/main/docs/builtin-gadgets/advise/seccomp-profile.md) documentation.
