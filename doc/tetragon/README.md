# Tetragon

Tetragon enables powerful real-time, eBPF-based Security Observability and
Runtime Enforcement. Tetragon detects and is able to react to
security-significant events, such as: process execution, system call activity,
and I/O activity including network & file access.

When used in a Kubernetes environment, Tetragon is Kubernetes-aware - that is,
it understands Kubernetes identities such as namespaces, pods and so on - so
that security event detection can be configured in relation to individual
workloads.

## Installation

Follow instructions in the [quick Kubernetes install](https://tetragon.io/docs/getting-started/install-k8s/)
guide.

> NOTE: Tetragon’s correct operation depends on access to the host /proc
> filesystem. Therefore it is necessary to configure kind and Tetragon
> accordingly when using a Linux system.

## Architecture

Each cluster node comes with its Tetragon daemon, so in order to gather event
traces of a specific pod we need to attach to the Tetragon daemon running on
the same node. This is a no-brainer when using a single-node cluster, but can
lead to a lot of confusion with multi-node setups.

FYI, Tetragon follows child processes attaching a kprobe to the
wake_up_new_task hook, which runs just a few lines after the
trace_sched_process_fork hook.

## Tracing

There are two ways to gather trace events:

- read logs of a tetragon pod:

  ```shell
  kubectl logs -n kube-system ds/tetragon -c export-stdout -f
  ```

- observe the events of a tetragon pod in human-readable format with:

  ```shell
  kubectl exec -ti -n kube-system ds/tetragon -c tetragon -- tetra getevents -o compact
  ```

> NOTE: By default Tetragon traces exec and exit events on the entire host,
> moreover when we trace syscalls associated to a single pod, we also get read
> and write events. Attempts to override this behavior setting
> tetragon.exportAllowList have failed with type mismatch errors
> in tetragon/templates/tetragon_configmap.yaml:23:39.

### Tracing policy

See [documentation](https://tetragon.io/docs/concepts/tracing-policy/) for the
TracingPolicy custom resource.

But more importantly look into the set of tracing policies available in the
[Tetragon repository](https://github.com/cilium/tetragon/tree/main/examples/tracingpolicy).
Here, among other policies, there are two that gather syscall events:

- list-syscalls-generated.yaml: it uses kprobes to trace syscall events
  belonging to the `generated_syscalls` list

  > NOTE: This list do NOT seem to include all the syscalls of the system. For
  > example, it does not include the getpid syscall, which is key for our
  > micro-benchmark.

- list-syscalls-tracepoint.yaml: it uses tracepoint to trace syscall enter
  events, and does NOT suffer of the same limitation of the tracing policy
  above

  > NOTE: The syscall identifier of the syscall event is associated with the
  > jsonpath `.process_tracepoint.args[].size_arg`

## Enforcement

See the [documentation](https://tetragon.io/docs/concepts/enforcement/) for
Tetragon enforcement system.

There are two ways that Tetragon performs enforcement:

- [overriding the return value of a function](https://tetragon.io/docs/concepts/tracing-policy/selectors/#override-action):
  the function will never be executed and, instead, a value (typically an
  error) will be returned to the caller. Generally speaking, only system calls
  and security check functions allow to change their return value in this
  manner.

  > NOTE: Override uses the kernel error injection framework and is only
  > available on kernels compiled with CONFIG_BPF_KPROBE_OVERRIDE configuration
  > option.

  > ADDITIONAL NOTE: Ubuntu 22.04 LTS already releases with a kernel having
  > the CONFIG_BPF_KPROBE_OVERRIDE option enabled (at least now that it uses
  > Linux kernel v6.5).
  >
  > You can check the availability on your distro by running
  > `cat /boot/config-$(uname -r) | grep CONFIG_BPF_KPROBE_OVERRIDE`
  
- [sending a signal to the process](https://tetragon.io/docs/concepts/tracing-policy/selectors/#signal-action)
  (e.g., SIGKILL): In contrast with overriding the return value, sending a
  SIGKILL signal does not always stop the operation being performed by the
  process that triggered the operation. However, it does ensure that the
  process is terminated synchronously (and any threads will be stopped). In
  some cases it may be sufficient to ensure the process is stopped and the
  process does not handle the return of the call.

## Limitations

- both methods follow a deny-list approach

  This can prove suboptimal since the introduction of a new syscall in the
  kernel would require the update of the policy to keep up with the kernel
  change. Indeed, currently Tetragon does not provide a way to follow an
  allow-list approach.

- tetra generates an inclomplete list of 329 syscalls where the sys_getpid,
  among others, is missing

  This is a big problem if we want to enforce a complete deny-list with the
  use of kprobes instead of tracepoint on sys_enter, because we are leaving
  some holes in the seccomp profile.

  The missing syscalls are: sys__sysctl, sys_afs_syscall, sys_create_module,
  sys_epoll_ctl_old, sys_epoll_wait_old, sys_get_kernel_syms, sys_getegid,
  sys_geteuid, sys_getgid, sys_getpgrp, sys_getpid, sys_getpmsg, sys_getppid,
  sys_gettid, sys_getuid, sys_nfsservctl, sys_pause, sys_putpmsg,
  sys_query_module, sys_restart_syscall, sys_rt_sigreturn, sys_sched_yield,
  sys_security, sys_setsid, sys_sync, sys_tuxcall, sys_umount2, sys_vfork,
  sys_vhangup, sys_vserver.

  But there are also some that are not generated by Minijail itself:
  sys_close_range, sys_epoll_pwait2, sys_landlock_add_rule,
  sys_landlock_create_ruleset, sys_landlock_restrict_self, sys_memfd_secret,
  sys_openat2, sys_process_madvise, sys_process_mrelease, sys_quotactl_fd.

  Anyway even using the set of syscall generated with the `tetra` CLI the
  actual attachment of the tracing policy fails to trace the syscalls without
  throwing any errors.

- both enforcement methods follow a deny-list approach

  This can prove suboptimal since the introduction of a new syscall in the
  kernel would require the update of the policy to keep up with the kernel
  change. Indeed, currently Tetragon does not provide a way to follow an
  allow-list approach.
