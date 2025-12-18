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

#include "policy.h"

#define INVALID_ID (-1)

struct trace_cli_args_t {
    long duration;
    char **syms;
    size_t num_syms;
    char *output;
    enum mode mode;
    bool to_reduce;
};

struct enforce_cli_args_t {
    char *profiles_path;
    enum action action;
    int error_code;
};

enum filter_type_t {
    NONE,
    PID,
    TID,
    UID,
    COMMAND,
};

struct cli_args_t {
    uint32_t id;
    char **command_and_args;
    enum filter_type_t filter_type;
    bool keep_root;
    bool tracing;
    bool verbose;
    struct trace_cli_args_t trace;
    struct enforce_cli_args_t enforce;
};

extern const char args_doc_global[];
extern char doc_global[];
error_t parse_global(int key, char *arg, struct argp_state *state);

#endif /* __CLI_H */
