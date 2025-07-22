#!/usr/bin/env python

import platform
import sys
from collections import defaultdict

ARCH = "x86_64"
ERROR_INJECTION_PATH = "/sys/kernel/debug/error_injection/list"
VERSION = platform.release()
SYSCALLS_PATH = f"/usr/src/linux-headers-{VERSION}/arch/x86/include/generated/asm"
SYSCALLS_X86 = { "restart_syscall", "exit", "fork", "read", "write", "open", "close", "waitpid", "creat", "link", "unlink", "execve", "chdir", "time", "mknod", "chmod", "lchown", "break", "oldstat", "lseek", "getpid", "mount", "umount", "setuid", "getuid", "stime", "ptrace", "alarm", "oldfstat", "pause", "utime", "stty", "gtty", "access", "nice", "ftime", "sync", "kill", "rename", "mkdir", "rmdir", "dup", "pipe", "times", "prof", "brk", "setgid", "getgid", "signal", "geteuid", "getegid", "acct", "umount2", "lock", "ioctl", "fcntl", "mpx", "setpgid", "ulimit", "oldolduname", "umask", "chroot", "ustat", "dup2", "getppid", "getpgrp", "setsid", "sigaction", "sgetmask", "ssetmask", "setreuid", "setregid", "sigsuspend", "sigpending", "sethostname", "setrlimit", "getrlimit", "getrusage", "gettimeofday", "settimeofday", "getgroups", "setgroups", "select", "symlink", "oldlstat", "readlink", "uselib", "swapon", "reboot", "readdir", "mmap", "munmap", "truncate", "ftruncate", "fchmod", "fchown", "getpriority", "setpriority", "profil", "statfs", "fstatfs", "ioperm", "socketcall", "syslog", "setitimer", "getitimer", "stat", "lstat", "fstat", "olduname", "iopl", "vhangup", "idle", "vm86old", "wait4", "swapoff", "sysinfo", "ipc", "fsync", "sigreturn", "clone", "setdomainname", "uname", "modify_ldt", "adjtimex", "mprotect", "sigprocmask", "create_module", "init_module", "delete_module", "get_kernel_syms", "quotactl", "getpgid", "fchdir", "bdflush", "sysfs", "personality", "afs_syscall", "setfsuid", "setfsgid", "_llseek", "getdents", "_newselect", "flock", "msync", "readv", "writev", "getsid", "fdatasync", "_sysctl", "mlock", "munlock", "mlockall", "munlockall", "sched_setparam", "sched_getparam", "sched_setscheduler", "sched_getscheduler", "sched_yield", "sched_get_priority_max", "sched_get_priority_min", "sched_rr_get_interval", "nanosleep", "mremap", "setresuid", "getresuid", "vm86", "query_module", "poll", "nfsservctl", "setresgid", "getresgid", "prctl", "rt_sigreturn", "rt_sigaction", "rt_sigprocmask", "rt_sigpending", "rt_sigtimedwait", "rt_sigqueueinfo", "rt_sigsuspend", "pread64", "pwrite64", "chown", "getcwd", "capget", "capset", "sigaltstack", "sendfile", "getpmsg", "putpmsg", "vfork", "ugetrlimit", "mmap2", "truncate64", "ftruncate64", "stat64", "lstat64", "fstat64", "lchown32", "getuid32", "getgid32", "geteuid32", "getegid32", "setreuid32", "setregid32", "getgroups32", "setgroups32", "fchown32", "setresuid32", "getresuid32", "setresgid32", "getresgid32", "chown32", "setuid32", "setgid32", "setfsuid32", "setfsgid32", "pivot_root", "mincore", "madvise", "getdents64", "fcntl64", "gettid", "readahead", "setxattr", "lsetxattr", "fsetxattr", "getxattr", "lgetxattr", "fgetxattr", "listxattr", "llistxattr", "flistxattr", "removexattr", "lremovexattr", "fremovexattr", "tkill", "sendfile64", "futex", "sched_setaffinity", "sched_getaffinity", "set_thread_area", "get_thread_area", "io_setup", "io_destroy", "io_getevents", "io_submit", "io_cancel", "fadvise64", "exit_group", "lookup_dcookie", "epoll_create", "epoll_ctl", "epoll_wait", "remap_file_pages", "set_tid_address", "timer_create", "timer_settime", "timer_gettime", "timer_getoverrun", "timer_delete", "clock_settime", "clock_gettime", "clock_getres", "clock_nanosleep", "statfs64", "fstatfs64", "tgkill", "utimes", "fadvise64_64", "vserver", "mbind", "get_mempolicy", "set_mempolicy", "mq_open", "mq_unlink", "mq_timedsend", "mq_timedreceive", "mq_notify", "mq_getsetattr", "sys_kexec_load", "waitid", "add_key", "request_key", "keyctl", "ioprio_set", "ioprio_get", "inotify_init", "inotify_add_watch", "inotify_rm_watch", "migrate_pages", "openat", "mkdirat", "mknodat", "fchownat", "futimesat", "fstatat64", "unlinkat", "renameat", "linkat", "symlinkat", "readlinkat", "fchmodat", "faccessat", "pselect6", "ppoll", "unshare", "set_robust_list", "get_robust_list", "splice", "sync_file_range", "tee", "vmsplice", "move_pages", "getcpu", "epoll_pwait", "utimensat", "signalfd", "timerfd_create", "eventfd", "fallocate", "timerfd_settime", "timerfd_gettime", "signalfd4", "eventfd2", "epoll_create1", "dup3", "pipe2", "inotify_init1", "preadv", "pwritev", "rt_tgsigqueueinfo", "perf_event_open", "recvmmsg", "fanotify_init", "fanotify_mark", "prlimit64", "name_to_handle_at", "open_by_handle_at", "clock_adjtime", "syncfs", "sendmmsg", "setns", "process_vm_readv", "process_vm_writev", "kcmp", "finit_module", "sched_setattr", "sched_getattr", "renameat2", "seccomp", "getrandom", "memfd_create", "bpf", "execveat", "socket", "socketpair", "bind", "connect", "listen", "accept4", "getsockopt", "setsockopt", "getsockname", "getpeername", "sendto", "sendmsg", "recvfrom", "recvmsg", "shutdown", "userfaultfd", "membarrier", "mlock2", "copy_file_range", "preadv2", "pwritev2", "pkey_mprotect", "pkey_alloc", "pkey_free", "statx", "arch_prctl", "io_pgetevents", "rseq", "semget", "semctl", "shmget", "shmctl", "shmat", "shmdt", "msgget", "msgsnd", "msgrcv", "msgctl", "clock_gettime64", "clock_settime64", "clock_adjtime64", "clock_getres_time64", "clock_nanosleep_time64", "timer_gettime64", "timer_settime64", "timerfd_gettime64", "timerfd_settime64", "utimensat_time64", "pselect6_time64", "ppoll_time64", "io_pgetevents_time64", "recvmmsg_time64", "mq_timedsend_time64", "mq_timedreceive_time64", "semtimedop_time64", "rt_sigtimedwait_time64", "futex_time64", "sched_rr_get_interval64", "pidfd_send_signal", "io_uring_setup", "io_uring_enter", "io_uring_register", "open_tree", "move_mount", "fsopen", "fsconfig", "fsmount", "fspick", "pidfd_open", "clone3", "close_range", "openat2", "pidfd_getfd", "faccessat2", "process_madvise", "epoll_pwait2", "mount_setattr", "quotactl_fd", "landlock_create_ruleset", "landlock_add_rule", "landlock_restrict_self", "memfd_secret", "process_mrelease", "futex_waitv" }
SYSCALLS_X86_64 = { "read", "write", "open", "close", "stat", "fstat", "lstat", "poll", "lseek", "mmap", "mprotect", "munmap", "brk", "rt_sigaction", "rt_sigprocmask", "rt_sigreturn", "ioctl", "pread", "pwrite", "readv", "writev", "access", "pipe", "select", "sched_yield", "mremap", "msync", "mincore", "madvise", "shmget", "shmat", "shmctl", "dup", "dup2", "pause", "nanosleep", "getitimer", "alarm", "setitimer", "getpid", "sendfile", "socket", "connect", "accept", "sendto", "recvfrom", "sendmsg", "recvmsg", "shutdown", "bind", "listen", "getsockname", "getpeername", "socketpair", "setsockopt", "getsockopt", "clone", "fork", "vfork", "execve", "exit", "wait4", "kill", "uname", "semget", "semop", "semctl", "shmdt", "msgget", "msgsnd", "msgrcv", "msgctl", "fcntl", "flock", "fsync", "fdatasync", "truncate", "ftruncate", "getdents", "getcwd", "chdir", "fchdir", "rename", "mkdir", "rmdir", "creat", "link", "unlink", "symlink", "readlink", "chmod", "fchmod", "chown", "fchown", "lchown", "umask", "gettimeofday", "getrlimit", "getrusage", "sysinfo", "times", "ptrace", "getuid", "syslog", "getgid", "setuid", "setgid", "geteuid", "getegid", "setpgid", "getppid", "getpgrp", "setsid", "setreuid", "setregid", "getgroups", "setgroups", "setresuid", "getresuid", "setresgid", "getresgid", "getpgid", "setfsuid", "setfsgid", "getsid", "capget", "capset", "rt_sigpending", "rt_sigtimedwait", "rt_sigqueueinfo", "rt_sigsuspend", "sigaltstack", "utime", "mknod", "uselib", "personality", "ustat", "statfs", "fstatfs", "sysfs", "getpriority", "setpriority", "sched_setparam", "sched_getparam", "sched_setscheduler", "sched_getscheduler", "sched_get_priority_max", "sched_get_priority_min", "sched_rr_get_interval", "mlock", "munlock", "mlockall", "munlockall", "vhangup", "modify_ldt", "pivot_root", "_sysctl", "prctl", "arch_prctl", "adjtimex", "setrlimit", "chroot", "sync", "acct", "settimeofday", "mount", "umount2", "swapon", "swapoff", "reboot", "sethostname", "setdomainname", "iopl", "ioperm", "create_module", "init_module", "delete_module", "get_kernel_syms", "query_module", "quotactl", "nfsservctl", "getpmsg", "putpmsg", "afs_syscall", "tuxcall", "security", "gettid", "readahead", "setxattr", "lsetxattr", "fsetxattr", "getxattr", "lgetxattr", "fgetxattr", "listxattr", "llistxattr", "flistxattr", "removexattr", "lremovexattr", "fremovexattr", "tkill", "time", "futex", "sched_setaffinity", "sched_getaffinity", "set_thread_area", "io_setup", "io_destroy", "io_getevents", "io_submit", "io_cancel", "get_thread_area", "lookup_dcookie", "epoll_create", "epoll_ctl_old", "epoll_wait_old", "remap_file_pages", "getdents64", "set_tid_address", "restart_syscall", "semtimedop", "fadvise64", "timer_create", "timer_settime", "timer_gettime", "timer_getoverrun", "timer_delete", "clock_settime", "clock_gettime", "clock_getres", "clock_nanosleep", "exit_group", "epoll_wait", "epoll_ctl", "tgkill", "utimes", "vserver", "mbind", "set_mempolicy", "get_mempolicy", "mq_open", "mq_unlink", "mq_timedsend", "mq_timedreceive", "mq_notify", "mq_getsetattr", "kexec_load", "waitid", "add_key", "request_key", "keyctl", "ioprio_set", "ioprio_get", "inotify_init", "inotify_add_watch", "inotify_rm_watch", "migrate_pages", "openat", "mkdirat", "mknodat", "fchownat", "futimesat", "newfstatat", "unlinkat", "renameat", "linkat", "symlinkat", "readlinkat", "fchmodat", "faccessat", "pselect6", "ppoll", "unshare", "set_robust_list", "get_robust_list", "splice", "tee", "sync_file_range", "vmsplice", "move_pages", "utimensat", "epoll_pwait", "signalfd", "timerfd_create", "eventfd", "fallocate", "timerfd_settime", "timerfd_gettime", "accept4", "signalfd4", "eventfd2", "epoll_create1", "dup3", "pipe2", "inotify_init1", "preadv", "pwritev", "rt_tgsigqueueinfo", "perf_event_open", "recvmmsg", "fanotify_init", "fanotify_mark", "prlimit64", "name_to_handle_at", "open_by_handle_at", "clock_adjtime", "syncfs", "sendmmsg", "setns", "getcpu", "process_vm_readv", "process_vm_writev", "kcmp", "finit_module", "sched_setattr", "sched_getattr", "renameat2", "seccomp", "getrandom", "memfd_create", "kexec_file_load", "bpf", "execveat", "userfaultfd", "membarrier", "mlock2", "copy_file_range", "preadv2", "pwritev2", "pkey_mprotect", "pkey_alloc", "pkey_free", "statx", "io_pgetevents", "rseq", "pidfd_send_signal", "io_uring_setup", "io_uring_enter", "io_uring_register", "open_tree", "move_mount", "fsopen", "fsconfig", "fsmount", "fspick", "pidfd_open", "clone3", "close_range", "openat2", "pidfd_getfd", "faccessat2", "process_madvise", "epoll_pwait2", "mount_setattr", "quotactl_fd", "landlock_create_ruleset", "landlock_add_rule", "landlock_restrict_self", "memfd_secret", "process_mrelease", "futex_waitv" }

def get_syscalls(arch, path):
    syscalls = defaultdict(list)

    with open(path, encoding="utf-8") as lines:
        for line in lines:
            _prefix, *funcs = line.split()

            syscall = funcs[0][4:-1]

            if arch == "x86":
                # Ad hoc syscall rewriting
                if syscall == "getrlimit":
                    syscall = "ugetrlimit"
                elif syscall == "fstat":
                    syscall = "oldfstat"
                # elif syscall == "llseek":
                #     syscall = "_llseek"
                elif syscall == "lstat":
                    syscall = "oldlstat"
                elif syscall == "mmap_pgoff":
                    syscall = "mmap2"
                elif syscall == "newfstatat":
                    syscall = "fstatat64"
                elif syscall == "ni_syscall":
                    syscall = "_sysctl"
                elif syscall == "sched_rr_get_interval":
                    syscall = "sched_rr_get_interval64"
                elif syscall == "select":
                    syscall = "newselect"
                elif syscall == "stat":
                    syscall = "oldstat"
                elif syscall == "oldumount":
                    syscall = "umount"
                # elif syscall == "semtimedop":
                #     syscall = "semtimedop_time64"
                elif syscall == "umount":
                    syscall = "umount2"
                elif syscall == "olduname":
                    syscall = "oldolduname"
                elif syscall == "uname":
                    syscall = "olduname"

                # Remove prefix
                if syscall.startswith("ia32_"):
                    syscall = syscall[5:]
                elif syscall.startswith("old_"):
                    syscall = syscall[4:]
                elif syscall.startswith("new") and syscall != "newselect":
                    syscall = syscall[3:]

                if syscall in syscalls:
                    # Add suffix
                    if syscalls[syscall][0] == "sys_" + syscall + "_time32":
                        syscall += "_time64"
                    elif syscall.startswith(("get", "set")) and \
                            syscall.endswith(("gid", "uid", "groups")) and \
                            syscall not in {"getpgid", "setpgid"} or \
                            syscall in {"chown", "fchown", "lchown"}:
                        syscall += "32"
                    elif syscall.endswith("time") and len(syscall) > 5:
                        syscall += "64"
                else:
                    # Remove suffix
                    if syscall.endswith("_time32"):
                        syscall = syscall[:-7]
                    elif syscall.endswith("16") or syscall.endswith("time32"):
                        syscall = syscall[:-2]

            elif arch == "x86_64":
                # Ad hoc syscall rewriting
                if syscall == "ni_syscall":
                    syscall = "_sysctl"
                elif syscall == "umount":
                    syscall = "umount2"
                # Remove prefix
                if syscall.startswith("new") and syscall != "newfstatat":
                    syscall = syscall[3:]
                # Remove suffix
                if syscall in {"pread64", "pwrite64", "sendfile64"}:
                    syscall = syscall[:-2]

            for func in funcs:
                syscalls[syscall].append(func[:-1])

    return syscalls

def group_func_by_syscall_32(path):
    funcs = defaultdict(list)

    with open(path, encoding="utf-8") as lines:
        for line in lines:
            func, *_ = line.split()

            if func.find("_sys_") == -1 or \
                    (func.find("__do_") == -1 and func.find("__ia32") == -1):
                # Skip: no syscalls and syscall with different arch
                continue

            syscall = func[func.find("sys_") + 4:]

            # Ad hoc syscall rewriting
            if syscall == "accept":
                syscall = "accept4"
            elif syscall == "getrlimit":
                syscall = "ugetrlimit"
            elif syscall == "fstat":
                syscall = "oldfstat"
            elif syscall in {"fstatat", "newfstatat"}:
                syscall = "fstatat64"
            # elif syscall == "llseek":
            #     syscall = "_llseek"
            elif syscall == "lstat":
                syscall = "oldlstat"
            elif syscall == "mmap_pgoff":
                syscall = "mmap2"
            elif syscall == "ni_syscall":
                syscall = "_sysctl"
            elif syscall == "sched_rr_get_interval":
                syscall = "sched_rr_get_interval64"
            elif syscall == "select":
                syscall = "newselect"
            elif syscall == "stat":
                syscall = "oldstat"
            elif syscall == "oldumount":
                syscall = "umount"
            elif syscall == "umount":
                syscall = "umount2"
            elif syscall == "olduname":
                syscall = "oldolduname"
            elif syscall == "uname":
                syscall = "olduname"
            elif syscall in { "semtimedop", "semtimedop_time32"}:
                syscall = "semtimedop" # "semtimedop_time64"

            # Remove prefix
            if syscall.startswith("ia32_"):
                syscall = syscall[5:]
            elif syscall.startswith("old_"):
                syscall = syscall[4:]
            elif syscall.startswith("new") and syscall != "newselect":
                syscall = syscall[3:]

            # Add suffix
            if syscall.startswith(("get", "set")) and \
                    syscall.endswith(("gid", "uid", "groups")) and \
                    syscall not in {"getpgid", "setpgid"} or \
                    syscall in {"chown", "fchown", "lchown"}:
                syscall += "32"

            if syscall in funcs:
                # Add suffix
                if func != "__ia32_compat_sys_io_pgetevents" and \
                        syscall in {"clock_getres", "clock_nanosleep",
                                    "utimensat", "pselect6", "ppoll",
                                    "io_pgetevents", "recvmmsg", "mq_timedsend",
                                    "mq_timedreceive", "rt_sigtimedwait",
                                    "futex"}:
                    syscall += "_time64"
                elif syscall.endswith("time") and len(syscall) > 5:
                    syscall += "64"
            else:
                # Remove suffix
                if syscall.endswith("_time32"):
                    syscall = syscall[:-7]
                elif syscall.endswith("64v2"):
                    syscall = syscall[:-4] + "2"
                elif syscall.endswith("16") or syscall.endswith("v64") \
                        or syscall.endswith("time32"):
                    syscall = syscall[:-2]
                elif syscall == "sync_file_range2":
                    syscall = syscall[:-1]

            funcs[syscall].append(func)

    return funcs

def group_func_by_syscall_64(path):
    funcs = defaultdict(list)

    with open(path, encoding="utf-8") as lines:
        for line in lines:
            func, *_ = line.split()

            if func.find("_sys_") == -1 or \
                    (func.find("__do_") == -1 and func.find("__x64") == -1):
                # Skip: no syscalls and syscall with different arch
                continue

            syscall = func[func.find("sys_") + 4:]

            # Ad hoc syscall rewriting
            if syscall == "ni_syscall":
                syscall = "_sysctl"
            elif syscall.startswith("sig") and \
                    syscall not in ["sigaltstack", "signalfd", "signalfd4"]:
                syscall = "rt_" + syscall
            elif syscall in {"oldumount", "umount"}:
                syscall = "umount2"

            # Remove prefix
            if syscall.startswith("ia32_"):
                syscall = syscall[5:]
            elif syscall.startswith("old_"):
                syscall = syscall[4:]
            elif (syscall.startswith("new") and syscall != "newfstatat") or \
                    syscall.startswith("old"):
                syscall = syscall[3:]
            elif syscall == "llseek":
                syscall = syscall[1:]

            # Remove suffix
            if syscall.endswith("_time32"):
                syscall = syscall[:-7]
            elif syscall.endswith("_pgoff"):
                syscall = syscall[:-6]
            elif func.endswith("_64"):
                syscall = syscall[:-3]
            elif func.endswith("16") or func.endswith("32") or \
                    func.endswith("64") and \
                    syscall not in {"fadvise64", "getdents64", "prlimit64"}:
                syscall = syscall[:-2]
            elif syscall == "sync_file_range2":
                syscall = syscall[:-1]

            funcs[syscall].append(func)

    return funcs

def print_funcs(funcs):
    for key, values in funcs.items():
        # print(f"{key}")
        print(f"{key}:", ",".join(values))

def main():
    if ARCH == "x86":
        syscalls = get_syscalls(ARCH, f"{SYSCALLS_PATH}/syscalls_32.h")
        funcs = group_func_by_syscall_32(ERROR_INJECTION_PATH)
    elif ARCH == "x86_64":
        syscalls = get_syscalls(ARCH, f"{SYSCALLS_PATH}/syscalls_64.h")
        funcs = group_func_by_syscall_64(ERROR_INJECTION_PATH)
    else:
        sys.exit()

    # print_funcs(syscalls)
    # print_funcs(funcs)

    print("[*] Error injection functions w/o syscall")
    print_funcs({k:v for k, v in funcs.items() if k not in syscalls})

    missing = {k:v for k, v in syscalls.items() if k not in funcs}
    print("\n[*] Syscalls")

    print("\n[+] From Linux headers")
    print(f"COVERAGE: {(1 - len(missing) / len(syscalls)) * 100:.1f}%")
    if missing:
        print("\nSyscalls w/o error injection function:")
        print_funcs(missing)

    print("\n[+] From the syscall table of ausyscall")
    syscalls = SYSCALLS_X86_64 if ARCH == "x86_64" else SYSCALLS_X86
    missing = {sys for sys in syscalls if sys not in funcs}
    print(f"COVERAGE: {(1 - len(missing) / len(syscalls)) * 100:.1f}%")
    if missing:
        print("\nSyscalls w/o error injection function:", missing)

if __name__ == "__main__":
    main()
