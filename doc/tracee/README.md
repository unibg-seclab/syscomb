# Tracee

Tracee is a runtime security and observability tool that helps you understand
how your system and applications behave. It is using eBPF technology to tap
into your system and expose that information as events that you can consume.
Events range from factual system activity events to sophisticated security
events that detect suspicious behavioral patterns.

## Installation

Follow instruction in the [installing Tracee](https://aquasecurity.github.io/tracee/latest/docs/install/)
documentation.

## Tracing

By default the Docker image runs the Tracee command. To configure the tracing
and its output we need to specify a tracing policy and a Tracee configuration.

> NOTE: Any additional file must be mounted inside the container

### Policy

Despite the [official documentation](https://aquasecurity.github.io/tracee/latest/docs/events/)
says otherwise, Tracee does not support passing a generic event of type `syscalls`.
On the other hand, we had to produce a list of events containing all syscalls.

In Kubernetes the executable filter does not work, so we use the command name
instead.

### Output format

It is possible to define how the events that Tracee collects should be
displayed. More information in the [official documentation](https://aquasecurity.github.io/tracee/latest/docs/outputs/output-formats/).

> NOTE: We use a gotemplate to extract the syscall number and its name
> (differently from the examples `.` reference the tracee.Event class)

In Kubernetes reporoducing the same setup would require to change the Tracee
image, so we are ok getting all the contents of the tracee.Event.

## Seccomp policy generation

To generate the human-readable seccomp policy starting from the activity trace
we use one of our utility tools.

```shell
./tools/generate_seccomp_policy.py "${output}.strace" > "${output}.policy"
```
