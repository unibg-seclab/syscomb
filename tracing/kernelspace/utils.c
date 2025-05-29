/*
 * Copyright 2025 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#include <errno.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "utils.h"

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

int get_paths_syms_and_offsets(char **attachment_points, size_t cnt,
                               char **paths, char **syms, size_t *offsets) {
    char *saveptr, *sym, *offset;
    int err;
    size_t n;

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
            fprintf(stderr, "Empty symbol\n");
            return EINVAL;
        }

        offset = strchr(sym, '+');
        if (offset) {
            n = offset - sym + 1;
            syms[i] = malloc(n);
            strncpy(syms[i], sym, n - 1 /* '\0' */);
            syms[i][n - 1] = '\0';
            offsets[i] = strtol(offset, NULL, 16);
        } else {
            n = strlen(sym) + 1;
            syms[i] = malloc(n);
            strcpy(syms[i], sym);
            offsets[i] = 0;
        }

        // Rollback strtok update to the attachment point
        attachment_points[i][strlen(attachment_points[i])] = ':';
    }

    return 0;
}
