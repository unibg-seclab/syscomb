# Falco

Falco is a cloud native runtime security tool for Linux operating systems. It
is designed to detect and alert on abnormal behavior and potential security
threats in real-time.

At its core, Falco is a kernel monitoring and detection agent that observes
events, such as syscalls, based on custom rules. Falco can enhance these events
by integrating metadata from the container runtime and Kubernetes.

## Installation

Setup the environment following the instructions in the [official documentation](https://falco.org/docs/install-operate/third-party/learning/) and looking at the [Helm Chart configuration values](https://github.com/falcosecurity/charts/tree/master/charts/falco).

## Tracing

By default Falco comes with its own set of rules, so first of all we remove
them to avoid extra overhead. Then, we add a custom rule to trace the syscalls
produced by the target pod (following the instructions in the [custom ruleset
documentation](https://falco.org/docs/rules/custom-ruleset/)). 

### Rules

An overview of the basic elements of the Falco rules are available [here](https://falco.org/docs/rules/basic-elements/).
While deep dives into the supported fields and conditions are available
in [here](https://falco.org/docs/reference/rules/supported-fields/) and
[here](https://falco.org/docs/rules/conditions/).

> NOTE: To lower the performacne footprint Falco aggregates events in kernel
> space, and sends notification to user space in asyncrounos manner.
