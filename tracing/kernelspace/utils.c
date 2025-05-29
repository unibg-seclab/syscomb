/*
 * Copyright 2025 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "utils.h"

char *get_absolute_binary_path(char *bin) {
    int err;
    char *env_path, *tmp_env_path = NULL, *saveptr, *path, *fullpath;
    size_t env_path_len, bin_len;

    // Resolve binary absolute/relative path to absolute path
    fullpath = realpath(bin, NULL);
    if (fullpath) {
        // If the binary is an absolute/relative path and the resolution
        // works we exit
        goto cleanup;
    }

    // The binary was not an absolute/relative path, so we should go
    // through the $PATH environment variable

    env_path = getenv("PATH");
    env_path_len = strlen(env_path);
    bin_len = strlen(bin);

    tmp_env_path = malloc(env_path_len + 1 /* '\0' */);
    if (!tmp_env_path) {
        goto cleanup;
    }

    // Copy the PATH environment variable to avoid changing it with strtok_r
    strcpy(tmp_env_path, env_path);

    path = strtok_r(tmp_env_path, ":", &saveptr);

    while (path) {
        // Prepare memory buffer to host the fullpath
        fullpath = malloc(strlen(path) + bin_len + 2 /* '/', '\0' */);
        if (!fullpath) {
            goto cleanup;
        }

        // Concatenate path and binary name
        sprintf(fullpath, "%s/%s", path, bin);

        // Evaluate existance of the binary file
        err = access(fullpath, F_OK);
        if (!err) {
            // If the absolute path we are considering exists we stop looking
            // throught the $PATH environment variable
            goto cleanup;
        }

        free(fullpath);

        // Move to the next path in the $PATH environment variable
        path = strtok_r(NULL, ":", &saveptr);
    }

    fullpath = NULL;

cleanup:
    free(tmp_env_path);
    return fullpath;
}

int get_paths_and_syms(char **attachment_points, size_t cnt, char **paths,
                       char **syms) {
    char *saveptr;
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

        syms[i] = strtok_r(NULL, "", &saveptr);
        if (!syms[i]) {
            fprintf(stderr, "Empty symbol\n");
            return EINVAL;
        }

        // Rollback strtok update to the attachment point
        attachment_points[i][strlen(attachment_points[i])] = ':';
    }

    return 0;
}
