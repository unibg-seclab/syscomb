# syscall intercept

The system call intercepting library provides a low-level interface for hooking
Linux system calls in user space. This is achieved by hotpatching the machine
code of the standard C library in the memory of a process.

All syscalls issued by libc are intercepted. Syscalls made by code outside libc
are not intercepted.

## Build

Based on the instruction in the [how to build](https://github.com/pmem/syscall_intercept?tab=readme-ov-file#how-to-build)
documentation, we suggest to do the following:

```shell
mkdir build
cd build
cmake .. -DCMAKE_INSTALL_PREFIX=/usr -DCMAKE_BUILD_TYPE=Release -DCMAKE_C_COMPILER=clang
make
sudo make install
```

> NOTE: In order to build the simplified version of the syscall intercept
> library used for the tests remove code not strictly needed from the
> intercept_routine function of the src/intercept.c file.

## Tracing

See instructions in the [synopsis](https://github.com/pmem/syscall_intercept?tab=readme-ov-file#synopsis)
of the official repository.

## Limitations

- syscalls made by code outside libc are not intercepted
- assumes Linux on x86-64 architecture
- tested only with glibc (although it may also work with some other libc
  implementations)
- there are known issues with syscalls: [clone](https://github.com/pmem/syscall_intercept/blob/master/src/asm_wrapper.md#the-attack-of-the-clones)
  and rt_sigreturn