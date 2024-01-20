# Minijail

Minijail is a sandboxing and containment tool used in ChromeOS and Android. It
provides an executable that can be used to launch and sandbox other programs,
and a library that can be used by code to sandbox itself.

## Sandboxing

At this stage of the project we use the Minijail sandbox with the sole purpose
of enforcing seccomp filters on host binaries.

```shell
minijail0 -n --seccomp-bpf-binary=<FILTER> <PROGRAM>
```

## Tools

See the [documentation](https://github.com/google/minijail/tree/main/tools#readme)
for information about the tools Minijail provides.

### Generate architecture specific constants

This generates the `constants.json` file from LLVM IR assembly files. This
includes an accurate list of all the syscalls of the current system and their
encodings.

> NOTE: The list of all the syscalls produced by Minijail does not seem to be
> as accurate as initially thought. Indeed, by looking at the BTF entries
> Tetragon detects some syscalls that Minijail misses (although missing a
> pletora of other ones).

### Synthetize human-readable seccomp policies

This script lets you build a Minijail seccomp-bpf filter from strace output.
This is very useful if the process that is traced has a fairly tight working
domain, and it can be traced in a few scenarios that will exercise all of the
needed syscalls.

### Compile seccomp policies to binary format

This generates highly-optimized BPF binaries that can be provided to
`minijail0`'s `--seccomp-bpf-binary`. This requires the existence of an
architecture-specific `constants.json` file that contains the mapping of
syscall names to numbers.

```shell
./tools/compile_seccomp_policy.py test/seccomp.policy test/seccomp.bpf
```
