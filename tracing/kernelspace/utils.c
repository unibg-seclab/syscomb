/*
 * Copyright 2025 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "utils.h"

int get_paths_and_syms(char **attachment_points, size_t cnt, char **paths,
                       char **syms) {
    int err;

    // Split binary paths and symbols
    for (int i = 0; i < cnt; i++) {
        // Resolve binary path to an absolute path
        // NOTE: Not strictly necessary, but avoids inefficiencies when
        // referencing the same binary with different paths
        paths[i] = realpath(strtok(attachment_points[i], ":"), NULL);
        if (!paths[i]) {
            err = errno;
            fprintf(stderr, "Cannot resolve path %s: %s\n",
                    attachment_points[i], strerror(err));
            return err;
        }

        syms[i] = strtok(NULL, "");
        if (!syms[i]) {
            fprintf(stderr, "Empty symbol\n");
            return EINVAL;
        }

        // Rollback strtok update to the attachment point
        attachment_points[i][strlen(attachment_points[i])] = ':';
    }

    return 0;
}
