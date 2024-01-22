# zpoline

zpoline is a novel system call hook mechanism that offers the following
advantages:

- 100 times faster than ptrace
- 100% coverage, namely, it can exhaustively hook system calls
- no need for the source code of user-space programs
- no need for the change to the OS kernel and no kernel module is necessary

zpoline is categorized into binary rewriting, but you do not need to worry that
your program binary files are overwritten. The setup procedure of zpoline
rewrites the code binary loaded on the memory, just before the user-space
program starts its main function. Therefore, it does not overwrite your program
binary files.

## Build

See build instructions in the [zpoline](https://github.com/yasukata/zpoline?tab=readme-ov-file#build)
documentation.

## Tracing

See usage instructions in the [zpoline](https://github.com/yasukata/zpoline?tab=readme-ov-file#how-to-use)
documentation.

## Limitations

- zpoline assumes Linux on x86-64 architecture, but syscall rewriting on the
  arm architecture, according to the paper, seems to be naive
- to use zpoline it is required to set `/proc/sys/vm/mmap_min_addr` to 0,
  however according the [mmap_mid_addr documentation](https://wiki.debian.org/mmap_min_addr)
  of Debian 'Allowing processes to map low values increases the security
  implications of a class of defects known as "kernel NULL pointer dereference"
  defects', despite the autors address the issue (one of the security checks
  countermeasures had to be disabled in order to run the code on a reasonably
  recent AMD Ryzen 5 5600X)
