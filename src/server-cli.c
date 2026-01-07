/*
 * Copyright 2026 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#include "server-cli.h"

const char doc[] =
    "\n"
    "syscomb server application for allowing multiple concurrent\n"
    "tracing/enforcement sessions without performance degradation.\n"
    "\n"
    "Options:";

const struct argp_option opt[] = {
    { "no-error-injection", 'e', NULL, 0,
      "Enforcement only supports the logging action" },
    { NULL, 'h', NULL, OPTION_HIDDEN, "Show the full help" },
    { "no-existing-task", 't', NULL, 0, "Do not support existing tasks" },
    { "verbose", 'v', NULL, 0, "Enable verbose debug output" },
    { 0 }
};

error_t parse(int key, char *arg, struct argp_state *state) {
    struct server_cli_args *args = state->input;

    switch (key) {
    case 'e':
        args->disable_error_injection = true;
        break;
    case 'h':
        argp_usage(state);
        break;
    case 't':
        args->disable_existing_task = true;
        break;
    case 'v':
        args->verbose = true;
        break;
    default:
        return ARGP_ERR_UNKNOWN;
    }
    return 0;
}
