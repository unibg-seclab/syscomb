/*
 * Copyright 2025 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#include <ctype.h>
#include <elf.h>
#include <errno.h>
#include <pwd.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include "config.h"
#include "utils.h"

#define BUFFER_SIZE sizeof(Elf64_Ehdr)

const char *TO_RESTORE[] = {"LOGNAME", "USER"};
const char *TO_REMOVE[] = {
    "MAIL", "SUDO_COMMAND", "SUDO_GID", "SUDO_USER", "SUDO_UID"
};

/*
 * Suffix check
 * (from https://github.com/libbpf/libbpf/blob/master/src/libbpf_internal.h#L123)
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
static const char *arch_specific_lib_paths(void)
{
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

    for (i = 0; i < sizeof(search_paths)/sizeof(*search_paths); i++) {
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

bool is_hex_string(char *str) {
    if (!str) return false;

    if (strlen(str) >= 3 && str[0] == '0' && (str[1] == 'x' || str[1] == 'X')) {
        // Skip "0x" or "0X" prefix
        str += 2;
    }

    while (*str) {
        if (!isxdigit(*str)) return false;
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

int get_paths_syms_and_offsets(char **attachment_points, size_t cnt,
                               char **paths, char **syms, size_t *offsets) {
    char *saveptr, *sym, *offset;
    int err;

    // Split binary paths and symbols
    for (int i = 0; i < cnt; i++) {
        // Resolve binary path to an absolute path
        // NOTE: Not strictly necessary, but avoids inefficiencies when
        // referencing the same binary with different paths
        paths[i] = get_absolute_binary_path(
            strtok_r(attachment_points[i], ":", &saveptr)
        );
        if (!paths[i]) {
            err = errno;
            fprintf(stderr, "Cannot resolve path %s: %s\n",
                    attachment_points[i], strerror(err));
            return err;
        }

        sym = strtok_r(NULL, "", &saveptr);
        if (!sym) {
            fprintf(stderr, "Invalid empty symbol\n");
            return EINVAL;
        }

        if (is_hex_string(sym)) {
            // address
            syms[i] = NULL;
            if (parse_offset(sym, &offsets[i])) {
                fprintf(stderr, "Invalid address %s\n", sym);
                return EINVAL;
            }
        } else if ((offset = strchr(sym, '+'))) {
            // func+offset
            syms[i] = strndup(sym, offset - sym);
            if (parse_offset(offset + 1, &offsets[i])) {
                fprintf(stderr, "Invalid address %s\n", offset + 1);
                return EINVAL;
            }
        } else {
            // func
            syms[i] = strdup(sym);
            offsets[i] = 0;
        }

        // Rollback strtok update to the attachment point
        attachment_points[i][strlen(attachment_points[i])] = ':';
    }

    return 0;
}

uid_t get_original_id(const char *env) {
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
    return get_original_id("SUDO_UID");
}

uid_t get_original_gid() {
    return get_original_id("SUDO_GID");
}

int resume_unix_permissions(uid_t uid, uid_t gid) {
    int err;

    if (uid != INVALID_UID || gid != INVALID_UID) {
        // Resume group id
        err = setgid(gid);
        if (err) {
            fprintf(stderr, "failed to resume original group id %d: %s\n",
                    gid, strerror(errno));
            return errno;
        }

        // Resume user id
        err = setuid(uid);
        if (err) {
            fprintf(stderr, "failed to resume original user id %d: %s\n",
                    uid, strerror(errno));
            return errno;
        }
    }

    return 0;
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
    for (i = 0; i < sizeof(TO_RESTORE) / sizeof(*TO_RESTORE); i++) {
        err = setenv(TO_RESTORE[i], pw->pw_name, true);
        if (err) {
            fprintf(stderr, "failed to resume %s env variable: %s\n",
                    TO_RESTORE[i], strerror(errno));
            return errno;
        }
    }

    // Remove sudo environment variables
    for (i = 0; i < sizeof(TO_REMOVE) / sizeof(*TO_REMOVE); i++) {
        err = unsetenv(TO_REMOVE[i]);
        if (err) {
            fprintf(stderr, "failed to unset %s env variable: %s\n",
                    TO_REMOVE[i], strerror(errno));
            return errno;
        }
    }

    return 0;
}

int get_elf_entry_point(char *path, uint64_t *ep) {
    FILE* file;
    uint8_t buffer[BUFFER_SIZE];
    size_t n;
    int err = 0;

    file = fopen(path, "r");
    if (!file) {
        err = errno;
        fprintf(stderr, "failed to open %s: %s\n", path, strerror(err));
        return err;
    }

    n = fread(buffer, sizeof(buffer), 1, file);
    if (!n) {
        err = ferror(file);
        fprintf(stderr, "failed to read ELF header from %s: %s\n", path,
                strerror(err));
        return err;
    }

    err = strncmp((char *)buffer, ELFMAG, sizeof(ELFMAG) - 1);
    if (err) {
        fprintf(stderr,
                "failed to get ELF entry point: %s is not a valid ELF file\n",
                path);
        return EINVAL;
    }

    switch (buffer[EI_CLASS]) {
    case 1 /* 32-bit arch */:
        *ep = ((Elf32_Ehdr *)buffer)->e_entry;
        break;
    case 2 /* 64-bit arch */:
        *ep = ((Elf64_Ehdr *)buffer)->e_entry;
        break;
    default:
        fprintf(stderr, "failed to get ELF entry point: unknown arch\n");
        return EINVAL;
    }

    return 0;
}

// TODO: Implement get_elf_info (class, entry point, machine)
