/*
 * Copyright 2026 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#ifndef __SERVER_CLI_H
#define __SERVER_CLI_H

#include <argp.h>
#include <stdbool.h>

extern const char doc[];
extern const struct argp_option opt[];

struct server_cli_args {
    bool disable_error_injection;
    bool disable_existing_task;
    bool verbose;
};

error_t parse(int key, char *arg, struct argp_state *state);

#endif /* __SERVER_CLI_H */