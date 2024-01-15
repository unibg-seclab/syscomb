# Minijail

Minijail is a sandboxing and containment tool used in ChromeOS and Android. It
provides an executable that can be used to launch and sandbox other programs,
and a library that can be used by code to sandbox itself.

However, in this project we do not use Minijail for its sandboxing, but for the
tools it provides for the generation of the seccomp filters.

## Tools

See the [documentation](https://github.com/google/minijail/tree/main/tools#readme)
for information about the tools it provides.

> NOTE: In case you are worndering how to generate the constants.json file
> encoding an accurate list of all the syscalls of the current system, one of the
> Minijail tools is the answer.

> ADDITIONAL NOTE: The list of all the syscalls produced by Minijail does not
> seem to be as accurate as initially thought. Indeed, by looking at the BTF
> entries Tetragon detects some syscalls that Minijail misses (although missing
> a pletora of other ones).
