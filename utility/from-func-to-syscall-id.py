#!/usr/bin/env python

import platform
import sys

ARCH = "x86_64"
ERROR_INJECTION_PATH = "/sys/kernel/debug/error_injection/list"
VERSION = platform.release()
SYSCALLS_PATH = f"/usr/src/linux-headers-{VERSION}/arch/x86/include/generated/asm"

def get_syscall_map(path):
    to_syscall = {}

    with open(path, encoding="utf-8") as lines:
        for line in lines:
            start = line.find("(") + 1
            num, *funcs = line[start:].split()

            num = int(num[:-1])
            for func in funcs:
                to_syscall[func[:-1]] = num

    return to_syscall

def get_func_to_syscall_map(arch, path, to_syscall):
    mapping = {}

    if arch == "x86":
        target = "__ia32_"
    elif arch == "x86_64":
        target = "__x64_"
    else:
        sys.exit()

    # TODO: Some compat functions may point to the wrong syscall (see
    # io_pgetevents)

    with open(path, encoding="utf-8") as lines:
        for line in lines:
            func, *_ = line.split()

            if func.find("_sys_") == -1 or \
                    (func.find("__do_") == -1 and func.find(target) == -1):
                # Skip: no syscalls and syscall with different arch
                continue

            start = len(target) if func.startswith(target) else 5
            key = func[start:]

            if key not in to_syscall:
                if arch == "x86":
                    # Ad hoc syscall rewriting
                    if key == "sys_accept":
                        key = "sys_accept4"
                    elif key == "sys_mmap":
                        key = "sys_mmap_pgoff"
                    elif key in {"compat_sys_newfstatat", "sys_newfstatat"}:
                        key = "sys_fstatat64"
                    elif key in {"sys_fadvise64", "sys_fadvise64_64",
                                "sys_fallocate", "sys_pread64", "sys_pwrite64",
                                "sys_readahead"}:
                        key = "sys_ia32_" + key[4:]
                    elif key in {"compat_sys_preadv64v2", "compat_sys_pwritev64v2"}:
                        key = "sys_" + key[len("compat_sys_"):-4] + "2"
                    elif key == "sys_semtimedop_time32":
                        key = "sys_semtimedop"
                    elif key in {"sys_sync_file_range", "sys_sync_file_range2"}:
                        key = "sys_ia32_sync_file_range"

                    # Remove prefix
                    if key.startswith("compat_sys_old_"):
                        key = "sys_" + key[len("compat_sys_old_"):]
                    elif key.startswith("compat_sys_"):
                        key = "sys_" + key[len("compat_sys_"):]

                    # Add suffix
                    if key in {"sys_adjtimex", "sys_futimesat", "sys_io_getevents",
                            "sys_nanosleep", "sys_utimes"}:
                        key += "_time32"
                    elif key.endswith("time"):
                        key += "32"

                    # Remove suffix
                    if key in {"sys_preadv64", "sys_pwritev64"}:
                        key = key[:-2]
                elif arch == "x86_64":
                    # Ad hoc syscall rewriting
                    if key == "sys_llseek":
                        key = "sys_lseek"
                    elif key == "sys_mmap_pgoff":
                        key = "sys_mmap"
                    elif key == "sys_oldumount":
                        key = "sys_umount"
                    elif key == "sys_sendfile":
                        key = "sys_sendfile64"
                    elif key == "sys_sync_file_range2":
                        key = "sys_sync_file_range"
                    elif key in {"sys_olduname", "sys_uname"}:
                        key = "sys_newuname"

                    # Remove prefix
                    if key.startswith("compat_sys_"):
                        key = "sys_" + key[len("compat_sys_"):]
                    elif key.startswith("sys_ia32_"):
                        key = "sys_" + key[len("sys_ia32_"):]
                    elif key.startswith("sys_old_"):
                        key = "sys_" + key[len("sys_old_"):]

                    # Add prefix
                    if key in {"sys_fstat", "sys_lstat", "sys_stat"}:
                        key = "sys_new" + key[len("sys_"):]
                    elif key in {"sys_sigpending", "sys_sigprocmask",
                                 "sys_sigreturn", "sys_sigsuspend"}:
                        key = "sys_rt_" + key[len("sys_"):]

                    # Remove suffix
                    if key != "sys_time32" and key.endswith("_time32"):
                        key = key[:-7]
                    elif key.endswith("_64"):
                        key = key[:-3]
                    elif key.endswith("16") or key.endswith("32") or \
                            key in {"sys_fstatfs64", "sys_ftruncate64",
                                    "sys_statfs64", "sys_truncate64"}:
                        key = key[:-2]

            if key not in to_syscall:
                print("Error: unknown function", key[key.find("sys_") + 4:], key, func)
                continue

            num = to_syscall[key]
            mapping[func] = num

    return mapping

def main():
    if ARCH == "x86":
        to_syscall = get_syscall_map(f"{SYSCALLS_PATH}/syscalls_32.h")
        mapping = get_func_to_syscall_map(ARCH, ERROR_INJECTION_PATH, to_syscall)
    elif ARCH == "x86_64":
        to_syscall = get_syscall_map(f"{SYSCALLS_PATH}/syscalls_64.h")
        # WARNING: Some valid syscalls are not listed in syscalls_64.h (e.g., get_thread_area, set_thread_area)
        mapping = get_func_to_syscall_map(ARCH, ERROR_INJECTION_PATH, to_syscall)
    else:
        sys.exit()

    for func, syscall_num in mapping.items():
        print(f"{func}\t-> {syscall_num}")

if __name__ == "__main__":
    main()
