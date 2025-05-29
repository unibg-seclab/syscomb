/*
 * Copyright 2025 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#ifndef __UTILS_H
#define __UTILS_H

#include <stddef.h>

/*
 * Get absolute binary path (it is up to the callee to free the returned
 * pointer)
*/
char *get_absolute_binary_path(char *path);

/*
 * Get binary paths, symbols, and offsets from the attachment points
*/
int get_paths_syms_and_offsets(char **attachment_points, size_t cnt,
                               char **paths, char **syms, size_t *offsets);

#endif /* __UTILS_H */
