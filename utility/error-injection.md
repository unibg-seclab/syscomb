# Error Injection Study

## Functions

Find the complete list of error injection functions at
/sys/kernel/debug/error_injection/list

### Missing error injection functions

The only "missing" error injection functions refer to not implemented syscalls.

### Unnecessary error injection function

Error injection functions `sys_gethostname`, `sys_recv`, `sys_send` are present
in the kernel, but they are not associated with any system call by the Linux
headers and ausyscall.

#### x86

All syscall apparently not covered by error injection functions are actually not
implemented (according to `syscalls_32.h`).

#### x86_64

Error injection functions associated with syscalls `get_thread_area`,
`set_thread_area`, and `uselib` are marked as without syscall because these
syscall are actually not implemented (according to `syscalls_64.h`).

All syscall apparently not covered by error injection functions are actually not
implemented (according to `syscalls_64.h`).

## Syscalls

Find the complete list of syscalls at:
- /usr/src/linux-headers-$(uname -r)/arch/x86/include/generated/asm/syscalls_32.h
- /usr/src/linux-headers-$(uname -r)/arch/x86/include/generated/asm/syscalls_64.h
- /usr/src/linux-headers-$(uname -r)/arch/x86/include/generated/asm/unistd_32_ia32.h
- /usr/src/linux-headers-$(uname -r)/arch/x86/include/generated/asm/unistd_64_x32.h

## x86

94.3% coverage, but the missing syscalls are not implemented (i.e., they
reference sys_ni_syscalls)

> NOTE: sys_ni_syscall and compat_sys_fcntl64 are reachable from multiple syscall
> numbers

### ausyscall

#### Weird translations

| From       | To                |
| ---------- | ----------------- |
| llseek     | _llseek           |
| kexec_load | sys_kexec_load    |
| semtimedop | semtimedop_time64 |

#### Missing syscalls

Some error injection functions suggest the existence of syscalls `accept`,
`gethostname`, `kexec_file_load`, `recv`, `semop`, `send`, but ausyscall does
not know about it and neither do the Linux headers (i.e., not found in
`syscalls_32.h`). Of this list of syscalls `accept`, `kexec_file_load`, `semop`
are used by the x86_64 architectures.

ausyscall does not know syscalls `set_mempolicy_home_node`, `cachestat`,
`fchmodat2`, `map_shadow_stack`, `futex_wake`, `futex_requeue`, `statmount`,
`listmount`, `lsm_get_self_attr`, `lsm_set_self_attr`, `lsm_list_modules`,
because they have been introduced by the latest Linux kernel versions.

### x86_64

96.4% coverage, but the missing syscalls are not implemented (i.e., they
reference sys_ni_syscalls)

> NOTE: sys_ni_syscall is reachable from multiple syscall numbers

### ausyscall

#### Missing syscalls

Some error injection functions suggest the existence of syscalls `gethostname`,
`nice`, `readdir`, `recv`, `send`, `sgetmask`, `signal`, `socketcall`,
`ssetmask`, `stime`, `waitpid`, but ausyscall does not know about it and neither
do the Linux headers (i.e., not found in `syscalls_64.h`). Of this list of
syscalls: `nice`, `readdir`, `sgetmask`, `signal`, `socketcall`, `ssetmask`,
`stime`, `waitpid` are used by x86 architectures.

ausyscall does not know syscalls `set_mempolicy_home_node`, `cachestat`,
`fchmodat2`, `map_shadow_stack`, `futex_wake`, `futex_requeue`, `statmount`,
`listmount`, `lsm_get_self_attr`, `lsm_set_self_attr`, `lsm_list_modules`,
because they have been introduced by the latest Linux kernel versions.
