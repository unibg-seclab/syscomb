# Inspektor Gadget

Inspektor Gadget is a collection of tools (or gadgets) to debug and inspect
Kubernetes resources and applications. It automatically maps low-level kernel
primitives to high-level Kubernetes resources, making it easier and quicker to
find the relevant information.

## Installation

Follow instruction in the [installing on Kubernetes](https://github.com/inspektor-gadget/inspektor-gadget/blob/main/docs/getting-started/install-kubernetes.md)
documentation.

> NOTE: It does also provide a standalone command line interface for Linux, but
> the set of features available are limited and it does not provide the
> functionality of tracing syscalls.

## Using the seccomp profile advisor gadget

The seccomp profile advisor gadget records syscalls that are issued in a
specified pod, and then uses this information to generate the corresponding
seccomp profile. It can integrate with the Kubernetes Security Profile
Operator, directly generating the necessary seccompprofile resource.

See usage information at the [using advise seccomp-profile](https://github.com/inspektor-gadget/inspektor-gadget/blob/main/docs/builtin-gadgets/advise/seccomp-profile.md)
documentation.

> NOTE: Do NOT use Pods that run to completion because, despite beeing
> traced correctly, their trace is not available after termination.

## Seccomp profile enforcement

The Security Profile Operator provides a series of CustomResourceDefinitions
including the possibilty to specify seccomp profiles.
These seccomp profiles can then be used in the definition of Pods to rescrict
their syscalls with seccomp.

Follow instruction in the [installation guide](https://github.com/kubernetes-sigs/security-profiles-operator/blob/main/installation-usage.md#install-operator)
of the Security Profile Operator and usage instructions in the [official
Kubernetes documentation](https://kubernetes.io/docs/tutorials/security/seccomp/).
