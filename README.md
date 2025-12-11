# SysComb

Powerful real-time, syscall observability and runtime enforcement.

## Getting started

### Prerequisites

Install `gperf` and Linux headers for your kernel version.

### Build

1. Clone the repository

    ```shell
    git clone https://github.com/unibg-seclab/syscalls.git
    ```

2. Go inside the repository directory

    ```shell
    cd syscalls
    ```

3. Download third-party libraries

    ```shell
    git submodule update --init --recursive
    ```

4. Build it

    ```shell
    make
    ```

## Usage

```
Usage: syscomb [OPTION...] SUBCOMMAND [OPTION...]

syscomb allow for the transparent generation and enforcement of
syscall filters.

  -?, --help                 Give this help list
      --usage                Give a short usage message
  -V, --version              Print program version

Subcommands:
  trace    Trace syscall events to generate system call filters
  enforce  Enforce system call filters
```

### Trace

```
Usage: syscomb trace [OPTION...] [--] [COMMAND...]

Options:

  -d, --duration=DURATION    Duration to trace
  -k, --keep-root-perm       Keep root permissions
  -m, --mode=MODE            Mode: seccomp (default), phasing, stacking
  -o, --output=FILE          Write syscall filters and flows to file
  -p, --pid=PID              Process ID to trace
  -r, --reduce               Minimize the number of states
  -s, --sym=SYM              Symbol triggering state transition
  -t, --tid=TID              Thread ID to trace
  -u, --uid=UID              User ID to trace
  -v, --verbose              Verbose debug output
  -?, --help                 Give this help list
      --usage                Give a short usage message
  -V, --version              Print program version

Mandatory or optional arguments to long options are also mandatory or optional
for any corresponding short options.

Examples:

trace                                 # trace all syscalls
trace -s /path/to/bin:address         # trace all syscalls and generate policy
                                      # for addresses
trace -s /path/to/bin:func[+offset]   # trace all syscalls and generate policy
                                      # for symbols
trace -d 10                           # trace for 10 seconds only
trace -o /path/to/output.json         # write syscall filters to file
trace -p 181                          # trace process 181
trace -t 123                          # trace thread 123
trace -u 1000                         # trace user 1000
trace -- ls -l                        # trace current command
```

### Enforce

```
Usage: syscomb enforce [OPTION...] PROFILES_PATH [--] [COMMAND...]

Options:

  -a, --action=ACTION        Action: log, kill-process, kill-thread, errno
                             (default)
  -e, --error=ERROR          Error code to return (default: EPERM)
  -k, --keep-root-perm       Keep root permissions
  -p, --pid=PID              Process ID to trace
  -t, --tid=TID              Thread ID to trace
  -u, --uid=UID              User ID to trace
  -v, --verbose              Verbose debug output
  -?, --help                 Give this help list
      --usage                Give a short usage message
  -V, --version              Print program version

Mandatory or optional arguments to long options are also mandatory or optional
for any corresponding short options.

Examples:

enforce profiles.json              # enforce all processes
enforce -p 181 profiles.json       # enforce process 181
enforce -t 123 profiles.json       # enforce thread 123
enforce -u 1000 profiles.json      # enforce user 1000
enforce profiles.json -- ls -l     # enforce current command
```