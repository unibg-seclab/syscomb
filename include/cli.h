/*
 * Copyright 2025 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#ifndef __CLI_H
#define __CLI_H

#include <argp.h>
#include <bpf/libbpf.h>
#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>

#define INVALID_ID (-1)

extern const char args_doc_global[];
extern char doc_global[];
error_t parse_global(int key, char *arg, struct argp_state *state);

#endif /* __CLI_H */
