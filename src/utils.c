/*
 * Copyright 2025 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#define _GNU_SOURCE

#include "utils.h"

#include "config.h"
#include <ctype.h>
#include <elf.h>
#include <errno.h>
#include <grp.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

const char *TO_RESTORE[] = { "LOGNAME", "USER" };
const char *TO_REMOVE[] = {
    "MAIL", "SUDO_COMMAND", "SUDO_GID", "SUDO_USER", "SUDO_UID"
};

/*
 * Suffix check
 * (from
 * https://github.com/libbpf/libbpf/blob/master/src/libbpf_internal.h#L123)
 */
static inline bool str_has_sfx(const char *str, const char *sfx) {
    size_t str_len = strlen(str);
    size_t sfx_len = strlen(sfx);

    if (sfx_len > str_len)
        return false;
    return strcmp(str + str_len - sfx_len, sfx) == 0;
}

/*
 * Get architecture specific library paths
 * (from https://github.com/libbpf/libbpf/blob/master/src/libbpf.c#L12010)
 */
static const char *arch_specific_lib_paths(void) {
    /*
     * Based on https://packages.debian.org/sid/libc6.
     *
     * Assume that the traced program is built for the same architecture
     * as libbpf, which should cover the vast majority of cases.
     */
#if defined(__x86_64__)
    return "/lib/x86_64-linux-gnu";
#elif defined(__i386__)
    return "/lib/i386-linux-gnu";
#elif defined(__s390x__)
    return "/lib/s390x-linux-gnu";
#elif defined(__s390__)
    return "/lib/s390-linux-gnu";
#elif defined(__arm__) && defined(__SOFTFP__)
    return "/lib/arm-linux-gnueabi";
#elif defined(__arm__) && !defined(__SOFTFP__)
    return "/lib/arm-linux-gnueabihf";
#elif defined(__aarch64__)
    return "/lib/aarch64-linux-gnu";
#elif defined(__mips__) && defined(__MIPSEL__) && _MIPS_SZLONG == 64
    return "/lib/mips64el-linux-gnuabi64";
#elif defined(__mips__) && defined(__MIPSEL__) && _MIPS_SZLONG == 32
    return "/lib/mipsel-linux-gnu";
#elif defined(__powerpc64__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__
    return "/lib/powerpc64le-linux-gnu";
#elif defined(__sparc__) && defined(__arch64__)
    return "/lib/sparc64-linux-gnu";
#elif defined(__riscv) && __riscv_xlen == 64
    return "/lib/riscv64-linux-gnu";
#else
    return NULL;
#endif
}

/*
 * Get full path to program/shared library
 * (from https://github.com/libbpf/libbpf/blob/master/src/libbpf.c#L12048)
 */
static char *resolve_full_path(const char *file) {
    const char *search_paths[3] = {};
    int i, perm;
    char *result;
    size_t result_sz;

    if (str_has_sfx(file, ".so") || strstr(file, ".so.")) {
        search_paths[0] = getenv("LD_LIBRARY_PATH");
        search_paths[1] = "/usr/lib64:/usr/lib";
        search_paths[2] = arch_specific_lib_paths();
        perm = R_OK;
    } else {
        search_paths[0] = getenv("PATH");
        search_paths[1] = "/usr/bin:/usr/sbin";
        perm = R_OK | X_OK;
    }

    for (i = 0; i < ARRAY_SIZE(search_paths); i++) {
        const char *s;

        if (!search_paths[i])
            continue;
        for (s = search_paths[i]; s != NULL; s = strchr(s, ':')) {
            char *next_path;
            int seg_len;

            if (s[0] == ':')
                s++;
            next_path = strchr(s, ':');
            seg_len = next_path ? next_path - s : strlen(s);
            if (!seg_len)
                continue;

            // Prepare memory buffer to host the result
            result_sz = seg_len + strlen(file) + 2 /* '/', '\0' */;
            result = malloc(result_sz);
            if (!result)
                continue;

            snprintf(result, result_sz, "%.*s/%s", seg_len, s, file);
            /* ensure it has required permissions */
            if (access(result, perm) < 0) {
                free(result);
                continue;
            }

            return result;
        }
    }
    return NULL;
}

char *get_absolute_binary_path(char *bin) {
    char *fullpath;

    if (strchr(bin, '/')) {
        // Resolve binary absolute/relative path
        fullpath = realpath(bin, NULL);
    } else {
        // Resolve program/shared library
        fullpath = resolve_full_path(bin);
    }

    return fullpath;
}

int replace_with_absolute_binary_path(char **path) {
    if (!path || !*path)
        return EINVAL;

    char *absolute_path = get_absolute_binary_path(*path);
    if (!absolute_path) {
        fprintf(stderr, "Cannot resolve binary path %s: %s\n", *path,
                strerror(errno));
        return errno;
    }

    free(*path);
    *path = absolute_path;

    return 0;
}

bool is_hex_string(char *str) {
    if (!str)
        return false;

    if (strlen(str) >= 3 && str[0] == '0' && (str[1] == 'x' || str[1] == 'X')) {
        // Skip "0x" or "0X" prefix
        str += 2;
    }

    while (*str) {
        if (!isxdigit(*str))
            return false;
        str++;
    }

    return true;
}

int parse_offset(const char *str, size_t *result) {
    char *endptr;

    errno = 0;
    *result = strtol(str, &endptr, 16);

    if (errno || endptr == str || *endptr != '\0') {
        return EINVAL;
    }

    return 0;
}

int get_path_sym_and_offset(char *attachment_point, char **path, char **sym,
                            size_t *offset) {
    char *saveptr, *sym_str, *offset_str;
    int err;

    // Resolve binary path to an absolute path
    // NOTE: Not strictly necessary, but avoids inefficiencies when
    // referencing the same binary with different paths
    *path = get_absolute_binary_path(strtok_r(attachment_point, ":", &saveptr));
    if (!(*path)) {
        err = errno;
        fprintf(stderr, "Cannot resolve path %s: %s\n", attachment_point,
                strerror(err));
        return err;
    }

    sym_str = strtok_r(NULL, "", &saveptr);
    if (!sym_str) {
        fprintf(stderr, "Invalid empty symbol\n");
        return EINVAL;
    }

    if (is_hex_string(sym_str)) {
        // address
        *sym = NULL;
        if (parse_offset(sym_str, offset)) {
            fprintf(stderr, "Invalid address %s\n", sym_str);
            return EINVAL;
        }
    } else if ((offset_str = strchr(sym_str, '+'))) {
        // func+offset
        *sym = strndup(sym_str, offset_str - sym_str);
        if (parse_offset(offset_str + 1, offset)) {
            fprintf(stderr, "Invalid address %s\n", offset_str + 1);
            return EINVAL;
        }
    } else {
        // func
        *sym = strdup(sym_str);
        *offset = 0;
    }

    // Rollback strtok update to the attachment point
    attachment_point[strlen(attachment_point)] = ':';

    return 0;
}

uid_t get_id_from_env_var(const char *env) {
    char *str;
    long id;

    str = getenv(env);
    if (!str) {
        return INVALID_UID;
    }

    errno = 0;
    id = strtol(str, NULL, 10);
    if (errno || id < 0 || id >= INVALID_UID) {
        return INVALID_UID;
    }

    return id;
}

uid_t get_original_uid() {
    uid_t uid = get_id_from_env_var("SUDO_UID");
    if (uid == INVALID_UID) {
        uid = getuid();
    }
    return uid;
}

gid_t get_original_gid() {
    gid_t gid = get_id_from_env_var("SUDO_GID");
    if (gid == INVALID_GID) {
        gid = getgid();
    }
    return gid;
}

int resume_env_variables() {
    uid_t uid;
    struct passwd *pw = NULL;
    int err, i;

    uid = getuid();

    pw = getpwuid(uid);
    if (!pw) {
        fprintf(stderr, "failed to retrieve home directory: %s\n",
                strerror(errno));
        return errno;
    }

    // Resume home directory
    err = setenv("HOME", pw->pw_dir, true);
    if (err) {
        fprintf(stderr, "failed to resume home directory: %s\n",
                strerror(errno));
        return errno;
    }

    // Resume logname and user environment variables
    for (i = 0; i < ARRAY_SIZE(TO_RESTORE); i++) {
        err = setenv(TO_RESTORE[i], pw->pw_name, true);
        if (err) {
            fprintf(stderr, "failed to resume %s env variable: %s\n",
                    TO_RESTORE[i], strerror(errno));
            return errno;
        }
    }

    // Remove sudo environment variables
    for (i = 0; i < ARRAY_SIZE(TO_REMOVE); i++) {
        err = unsetenv(TO_REMOVE[i]);
        if (err) {
            fprintf(stderr, "failed to unset %s env variable: %s\n",
                    TO_REMOVE[i], strerror(errno));
            return errno;
        }
    }

    return 0;
}

int is_elf(FILE *fp) {
    rewind(fp);
    uint8_t elfmag[sizeof(ELFMAG)];
    if (!fread(elfmag, sizeof(ELFMAG) - 1, 1, fp))
        return -1;

    return strncmp((char *)elfmag, ELFMAG, sizeof(ELFMAG) - 1) == 0;
}

int get_elf_ei_class(FILE *fp, uint8_t *ei_class) {
    if (fseek(fp, sizeof(ELFMAG) - 1, SEEK_SET))
        return 1;
    if (fread(ei_class, sizeof(*ei_class), 1, fp) != 1)
        return 1;
    return 0;
}

int get_elf_entry_point(char *path, uint64_t *ep) {
    FILE *file = NULL;
    int err = 0;

    Elf64_Ehdr ehdr64;
    Elf64_Phdr phdr64;

    Elf32_Ehdr ehdr32;
    Elf32_Phdr phdr32;

    file = fopen(path, "r");
    if (!file) {
        err = errno;
        fprintf(stderr, "failed to open %s: %s\n", path, strerror(err));
        goto cleanup;
    }

    // Step 1: Check if it is a valid ELF and get the architecture

    int res = is_elf(file);
    if (res == -1) {
        err = errno;
        fprintf(stderr, "failed to read ELF file from %s: %s\n", path, strerror(err));
        goto cleanup;
    }
    if (res == 0) {
        fprintf(stderr, "%s is not a valid ELF file\n", path);
        err = EINVAL;
        goto cleanup;
    }

    // Step 2: Understand if it's 32-bit or 64-bit and read the header

    uint8_t ei_class;
    if (get_elf_ei_class(file, &ei_class)) {
        err = errno;
        fprintf(stderr, "%s does not specify an architecture\n", path);
        goto cleanup;
    }

    // Reset the pointer: we have to read the exact header size for the arch
    // so that we put the file pointer just right to read the headers
    rewind(file);

    // Getting the ACTUAL entry point is a bit complicated, due to a possible
    // difference between what it is written in the ELF's header and what
    // actually gets mapped to memory at runtime.
    // See the following for an explanation and the formula we used:
    // https://stackoverflow.com/questions/71366471/calculate-the-entry-point-of-an-elf-file-as-a-physical-address-offset-from-0#71367851

    switch (ei_class) {
    case ELFCLASS32 /* 32-bit arch */:
        // Step 3: Read all the Ehdr and get the e_entry
        if (!fread(&ehdr32, sizeof(ehdr32), 1, file)) {
            err = errno;
            fprintf(stderr, "could not read %s's ELF header", path);
            goto cleanup;
        }

        // Step 4: Find the Program Header that "contains" the e_entry
        for (unsigned short i = 0; i < ehdr32.e_phnum; i++) {
            if (!fread(&phdr32, sizeof(phdr32), 1, file)) {
                err = errno;
                fprintf(stderr, "could not read %s's program header", path);
                goto cleanup;
            }

            if (ehdr32.e_entry >= phdr32.p_offset &&
                ehdr32.e_entry < phdr32.p_offset + phdr32.p_filesz) {
                *ep = ehdr32.e_entry - phdr32.p_vaddr + phdr32.p_offset;
                break;
            }
        }

        break;
    case ELFCLASS64 /* 64-bit arch */:
        // Step 3: Read all the Ehdr and get the e_entry
        if (!fread(&ehdr64, sizeof(ehdr64), 1, file)) {
            err = errno;
            fprintf(stderr, "could not read %s's ELF header", path);
            goto cleanup;
        }

        // Step 4: Find the Program Header that "contains" the e_entry
        for (unsigned short i = 0; i < ehdr64.e_phnum; i++) {
            if (!fread(&phdr64, sizeof(phdr64), 1, file)) {
                err = errno;
                fprintf(stderr, "could not read %s's program header", path);
                goto cleanup;
            }

            if (ehdr64.e_entry >= phdr64.p_offset &&
                ehdr64.e_entry < phdr64.p_offset + phdr64.p_filesz) {
                *ep = ehdr64.e_entry - phdr64.p_vaddr + phdr64.p_offset;
                break;
            }
        }

        break;
    default:
        fprintf(stderr, "failed to get ELF entry point: unknown arch\n");
        err = EINVAL;
        goto cleanup;
    }

cleanup:
    if (file)
        fclose(file);
    return err;
}

int get_elf_section(char *path, const char *section_name, char **section_content) {
    int err = 0;
    FILE *file = fopen(path, "r");

    char *elfdata = NULL;

    if (file == NULL) {
        err = 1;
        fprintf(stderr, "failed to get ELF section: no such file %s\n", path);
        goto cleanup;
    }

    int res = is_elf(file);
    if (res == -1) {
        err = 1;
        fprintf(stderr, "failed to get ELF section: could not read file %s\n", path);
        goto cleanup;
    }

    uint8_t ei_class;
    if (get_elf_ei_class(file, &ei_class)) {
        err = 1;
        fprintf(stderr, "failed to get ELF section: could not get ELF class for %s\n", path);
        goto cleanup;
    }

    // Allocate the necessary data

    fseek(file, 0, SEEK_END);
    size_t size = ftell(file);
    elfdata = malloc(size);
    if (elfdata == NULL) {
        err = 1;
        perror("failed to get ELF section");
        goto cleanup;
    }

    // Read the entire file

    rewind(file);
    if (fread(elfdata, size, 1, file) != 1) {
        err = 1;
        fprintf(stderr, "failed to get ELF section: could not read file %s\n", path);
        goto cleanup;
    }

    // The steps at a high level
    // 1. Get the ELF header which contains the offset of the list of section headers
    // 2. Get a pointer to the Section Header String Table, which is a list of
    //    null-terminated strings of section names
    // 3. Loop all sections until we find the one we are searching, i.e., `section_name`
    //    NOTE: sh_name is a byte-offset into the Section Header String Table
    // 4. Through the obtained offset, copy all the data into `section_content`

    Elf64_Ehdr *ehdr64;
    Elf32_Ehdr *ehdr32;

    switch (ei_class) {
    case ELFCLASS32:
        ehdr32 = (Elf32_Ehdr *)elfdata;
        Elf32_Shdr *shdr32 = (Elf32_Shdr *)(elfdata + ehdr32->e_shoff);

        Elf32_Shdr *sh_strtbl32 = (Elf32_Shdr *)(elfdata + ehdr32->e_shoff + ehdr32->e_shstrndx * ehdr32->e_shentsize);
        char *sh_names32 = elfdata + sh_strtbl32->sh_offset;

        Elf32_Shdr *wanted_hdr32 = NULL;
        for (int i = 0; i < ehdr32->e_shnum; i++) {
            char *name = sh_names32 + shdr32[i].sh_name;
            if (strcmp(name, section_name) == 0) {
                wanted_hdr32 = &shdr32[i];
                break;
            }
        }

        if (wanted_hdr32 == NULL) {
            err = 1;
            fprintf(stderr, "ELF file does not contain %s section\n", section_name);
            goto cleanup;
        }

        *section_content = malloc(wanted_hdr32->sh_size);
        if (section_content == NULL) {
            err = 1;
            perror("failed to get ELF section");
            goto cleanup;
        }
        strncpy(*section_content, elfdata + wanted_hdr32->sh_offset, wanted_hdr32->sh_size);

        break;

    case ELFCLASS64:
        ehdr64 = (Elf64_Ehdr *)elfdata;
        Elf64_Shdr *shdr64 = (Elf64_Shdr *)(elfdata + ehdr64->e_shoff);

        Elf64_Shdr *sh_strtbl64 = (Elf64_Shdr *)(elfdata + ehdr64->e_shoff + ehdr64->e_shstrndx * ehdr64->e_shentsize);
        char *sh_names64 = elfdata + sh_strtbl64->sh_offset;

        Elf64_Shdr *wanted_hdr64 = NULL;
        for (int i = 0; i < ehdr64->e_shnum; i++) {
            char *name = sh_names64 + shdr64[i].sh_name;
            if (strcmp(name, section_name) == 0) {
                wanted_hdr64 = &shdr64[i];
                break;
            }
        }

        if (wanted_hdr64 == NULL) {
            err = 1;
            fprintf(stderr, "ELF file does not contain %s section\n", section_name);
            goto cleanup;
        }

        *section_content = malloc(wanted_hdr64->sh_size);
        if (section_content == NULL) {
            err = 1;
            perror("failed to get ELF section");
            goto cleanup;
        }
        strncpy(*section_content, elfdata + wanted_hdr64->sh_offset, wanted_hdr64->sh_size);

        break;

    default:
        err = 1;
        fprintf(stderr, "failed to get ELF section: unknown arch\n");
        goto cleanup;
    }

cleanup:
    if (file)
        fclose(file);
    if (err)
        free(*section_content);
    return err;
}

// TODO: Implement get_elf_info (class, entry point, machine)

int setup_command_runner(char **command_and_args, uid_t uid, gid_t gid, pid_t *pid) {
    sigset_t mask;
    struct passwd *pw = NULL;
    int err, sig;

    if (!command_and_args || !command_and_args[0] || !pid) {
        return EINVAL;
    }

    sigemptyset(&mask);
    sigaddset(&mask, SIGUSR1);

    // Block signal before the fork to avoid race conditions where the parent
    // signals before the child is ready to receive it
    sigprocmask(SIG_BLOCK, &mask, NULL);

    *pid = fork();
    if (*pid == -1) {
        perror("failed to fork current process");
        return errno;
    }

    if (*pid == 0 /* child process */) {
        // Set desired UNIX permissions before the execution of the command

        // Set the process’s supplementary groups to the default group set for
        // the user
        if (uid != INVALID_UID && uid != getuid()) {
            pw = getpwuid(uid);
            if (!pw) {
                fprintf(stderr, "failed to retrieve user information for user "
                        "id %d: %s\n", uid, strerror(errno));
                return errno;
            }
            err = initgroups(pw->pw_name, gid != INVALID_GID ? gid : pw->pw_gid);
            if (err) {
                fprintf(stderr, "failed to initialize groups for user id %d: "
                        "%s\n", uid, strerror(errno));
                return errno;
            }
        }

        // Set group id when either the user specified it or we were able to
        // retrieve the previous one
        if (gid != INVALID_GID) {
            err = setgid(gid);
            if (err) {
                fprintf(stderr, "failed to set group id %d: %s\n", gid,
                        strerror(errno));
                return errno;
            }
        }

        // Set user id when either the user specified it or we were able to
        // retrieve the previous one
        if (uid != INVALID_UID) {
            err = setuid(uid);
            if (err) {
                fprintf(stderr, "failed to set user id %d: %s\n", uid,
                        strerror(errno));
                return errno;
            }
        }

        sigwait(&mask, &sig);

        // Unblock signals before executing the command
        sigprocmask(SIG_UNBLOCK, &mask, NULL);

        // Run command with empty environment
        err = execvpe(command_and_args[0], command_and_args, NULL);
        if (err) {
            fprintf(stderr, "failed to execute command %s: %s\n",
                    command_and_args[0], strerror(errno));
            return errno;
        }
    }

    // Parent process

    // Unblock signals in the parent process
    sigprocmask(SIG_UNBLOCK, &mask, NULL);

    return 0;
}

int kill_and_wait_process(pid_t pid) {
    // Forward signal to the process
    int err = kill(pid, SIGTERM);
    if (err) {
        err = errno;
        fprintf(stderr, "failed to terminate process: %s\n",
                strerror(err));
        return err;
    }

    int pidfd = syscall(SYS_pidfd_open, pid, 0);
    if (pidfd < 0) {
        err = errno;
        fprintf(stderr, "failed to open pidfd for process %d: %s\n",
                pid, strerror(err));
        goto cleanup;
    }

    // Wait for the process to exit to ensure no loss of syscall events (as long
    // as the process terminates within the timeout)
    struct pollfd pfd = { .fd = pidfd, .events = POLLIN };
    int nevents = poll(&pfd, 1, COMMAND_TERM_TIMEOUT);
    if (nevents < 0) {
        err = errno;
        fprintf(stderr, "failed to poll pidfd for process %d: %s\n",
                pid, strerror(err));
        goto cleanup;
    } else if (nevents == 0) {
        err = ETIMEDOUT;
        fprintf(stderr, "timeout expired while waiting for process %d "
                        "termination\n",
                pid);
        goto cleanup;
    } else if (nevents == 1 && !(pfd.revents & POLLIN)) {
        err = EINVAL;
        fprintf(stderr, "Unexpected poll event: %d\n", pfd.revents);
        goto cleanup;
    }

cleanup:
    close(pidfd);
    return err;
}

int kill_and_wait_child_process(pid_t pid) {
    // Forward signal to the child process
    int err = kill(pid, SIGTERM);
    if (err) {
        err = errno;
        fprintf(stderr, "failed to terminate child process: %s\n",
                strerror(err));
        return err;
    }

    // Wait for the child process to exit to ensure no loss of syscall
    // events
    err = waitpid(pid, NULL, 0);
    if (err < 0) {
        err = errno;
        fprintf(stderr, "failed to wait for child process termination: %s\n",
                strerror(err));
        return err;
    }

    return 0;
}

int read_process_status(int pid, char *buf, size_t bufsiz) {
    char path[32]; // Holds /proc/4294967296/status\0
    sprintf(path, "/proc/%d/status", pid);

    FILE *fp = fopen(path, "r");
    if (!fp) {
        perror("Error opening process status");
        return -1;
    }

    size_t ret = fread(buf, sizeof(char), bufsiz - 1, fp);
    if (!ret) {
        perror("Error reading process status");
        fclose(fp);
        return -1;
    }

    buf[ret++] = '\0';
    fclose(fp);

    return 0;
}

#define MAXBUF (BUFSIZ * 2)

int get_process_status_field(int pid, const char *field, uint32_t *id) {
    char buf[MAXBUF];

    if (read_process_status(pid, buf, sizeof(buf)) < 0) {
        return INVALID_UID;
    }

    char *field_loc = strstr(buf, field);
    if (!field_loc) {
        fprintf(stderr, "Error field not found\n");
        return -1;
    }

    char pattern[strlen(field) + 4]; // field + '\t' + '%' + 'd' + '\0'
    snprintf(pattern, sizeof(pattern), "%s\t%%d", field);
    int ret = sscanf(field_loc, pattern, id);
    if (!ret || ret == EOF) {
        perror("Error parsing process field");
        return -1;
    }

    return 0;
}

uid_t pgetuid(int pid) {
    uid_t ruid;
    if (get_process_status_field(pid, "\nUid:", &ruid) < 0) {
        return INVALID_UID;
    }

    return ruid;
}

pid_t pgetppid(int pid) {
    pid_t ppid;
    if (get_process_status_field(pid, "\nPPid:", (uint32_t *)&ppid) < 0) {
        return 0;
    }

    return ppid;
}

bool has_file_permissions(uid_t uid, gid_t gid, char *path, int perm) {
    int err;
    struct stat st;

    err = stat(path, &st);
    if (err) {
        fprintf(stderr, "Could not stat path %s: %s\n", path, strerror(errno));
        return false;
    }

    if (uid == 0 /* root user */) {
        // Root user has all permissions except execute permission on
        // non-executable files
        if (perm & X_OK && !(st.st_mode & (S_IXUSR | S_IXGRP | S_IXOTH)))
            return false;
        return true;
    }

    // Check user permissions
    if (uid == st.st_uid) {
        if ((perm & R_OK) && !(st.st_mode & S_IRUSR))
            return false;
        if ((perm & W_OK) && !(st.st_mode & S_IWUSR))
            return false;
        if ((perm & X_OK) && !(st.st_mode & S_IXUSR))
            return false;
        return true;
    }

    // Check group permissions
    if (gid == st.st_gid) {
        if ((perm & R_OK) && !(st.st_mode & S_IRGRP))
            return false;
        if ((perm & W_OK) && !(st.st_mode & S_IWGRP))
            return false;
        if ((perm & X_OK) && !(st.st_mode & S_IXGRP))
            return false;
        return true;
    }

    // Check other permissions
    if ((perm & R_OK) && !(st.st_mode & S_IROTH))
        return false;
    if ((perm & W_OK) && !(st.st_mode & S_IWOTH))
        return false;
    if ((perm & X_OK) && !(st.st_mode & S_IXOTH))
        return false;

    return true;
}

bool is_digit_string(char *str) {
    if (!str || *str == '\0')
        return false;

    while (*str) {
        if (!isdigit(*str))
            return false;
        str++;
    }

    return true;
}
