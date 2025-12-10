/*
 * Copyright 2024 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: Apache-2.0
 */

#include <argp.h>
#include <assert.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <bpf/libbpf.h>
#include <sys/types.h>
#include "config.h"
#include "policy.h"
#include "utils.h"

static char filtering_criteria = 0; // no filtering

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

struct cli_args_t {
    pid_t pid;
    pid_t tid;
    uid_t uid;
    char **command_and_args;
    bool keep_root;
    bool tracing;
    bool verbose;
    struct trace_cli_args_t trace;
    struct enforce_cli_args_t enforce;
};

const char *argp_program_version = "syscomb, version 0.0";
const char *argp_program_bug_address = "seclab@unibg.it";
error_t argp_err_exit_status = 1;

static const char args_doc_global[] = "SUBCOMMAND [OPTION...]";

static char doc_global[] =
  "\n"
  "syscomb allow for the transparent generation and enforcement of\n"
  "syscall filters."
  "\v"
  "Subcommands:\n"
  "  trace    Trace syscall events to generate system call filters\n"
  "  enforce  Enforce system call filters"
  ;

static const char args_doc_trace[] = "[--] [COMMAND...]";

static struct argp_option opt_trace[] = {
    { "duration", 'd', "DURATION", 0, "Duration to trace"},
    { "keep-root-perm", 'k', NULL, 0, "Keep root permissions" },
    { NULL, 'h', NULL, OPTION_HIDDEN, "Show the full help" },
    { "mode", 'm', "MODE", 0, "Mode: seccomp (default), phasing, stacking" },
    { "output", 'o', "FILE", 0, "Write syscall filters and flows to file" },
    { "pid", 'p', "PID", 0, "Process ID to trace" },
    { "reduce", 'r', NULL, 0, "Minimize the number of states" },
    { "sym", 's', "SYM", 0, "Symbol triggering state transition" },
    { "tid", 't', "TID", 0, "Thread ID to trace" },
    { "uid", 'u', "UID", 0, "User ID to trace" },
    { "verbose", 'v', NULL, 0, "Verbose debug output" },
    {},
};

static char doc_trace[] =
    "\n"
    "Options:"
    "\v"
    "Examples:\n\n"
    "trace                                 # trace all syscalls\n"
    "trace -s /path/to/bin:address         # trace all syscalls and generate policy\n"
    "                                      # for addresses\n"
    "trace -s /path/to/bin:func[+offset]   # trace all syscalls and generate policy\n"
    "                                      # for symbols\n"
    "trace -d 10                           # trace for 10 seconds only\n"
    "trace -o /path/to/output.json         # write syscall filters to file\n"
    "trace -p 181                          # trace process 181\n"
    "trace -t 123                          # trace thread 123\n"
    "trace -u 1000                         # trace user 1000\n"
    "trace -- ls -l                        # trace current command\n"
    "";

static const char args_doc_enforce[] = "PROFILES_PATH [--] [COMMAND...]";

static struct argp_option opt_enforce[] = {
    { "action", 'a', "ACTION", 0, "Action: log, kill-process, kill-thread, errno (default)" },
    { "error", 'e', "ERROR", 0, "Error code to return (default: EPERM)" },
    { "keep-root-perm", 'k', NULL, 0, "Keep root permissions" },
    { NULL, 'h', NULL, OPTION_HIDDEN, "Show the full help" },
    { "pid", 'p', "PID", 0, "Process ID to trace" },
    { "tid", 't', "TID", 0, "Thread ID to trace" },
    { "uid", 'u', "UID", 0, "User ID to trace" },
    { "verbose", 'v', NULL, 0, "Verbose debug output" },
    {},
};

static const char doc_enforce[] =
    "\n"
    "Options:"
    "\v"
    "Examples:\n\n"
    "enforce profiles.json              # enforce all processes\n"
    "enforce -p 181 profiles.json       # enforce process 181\n"
    "enforce -t 123 profiles.json       # enforce thread 123\n"
    "enforce -u 1000 profiles.json      # enforce user 1000\n"
    "enforce profiles.json -- ls -l     # enforce current command\n"
    "";

static error_t parse_trace(int key, char *arg, struct argp_state *state);
static error_t parse_enforce(int key, char *arg, struct argp_state *state);

static struct argp argp_trace = {
    opt_trace,
    parse_trace,
    args_doc_trace,
    doc_trace
};

static struct argp argp_enforce = {
    opt_enforce,
    parse_enforce,
    args_doc_enforce,
    doc_enforce
};

void subcommand(struct argp_state* state, struct argp* argp, char *name) {
    int argc = state->argc - state->next + 1;
    char **argv = &state->argv[state->next - 1];
    char *argv0 = argv[0];

    // Overwrite argv[0] to include the subcommand
    argv[0] = malloc(strlen(state->name) + strlen(name) + 2 /* space + null */);
    if(!argv[0]) {
        argp_failure(state, 1, ENOMEM, 0);
    }
    sprintf(argv[0], "%s %s", state->name, name);
    argp_parse(argp, argc, argv, ARGP_IN_ORDER, &argc, state->input);
    free(argv[0]);

    // Revert argv[0] back to original value
    argv[0] = argv0;

    state->next += argc - 1;
}

static error_t parse_global(int key, char* arg, struct argp_state* state) {
    switch(key) {
    case ARGP_KEY_ARG:
        // Handle parsing of subcommands
        if (!strcmp(arg, "trace")) {
            subcommand(state, &argp_trace, arg);
        } else if (!strcmp(arg, "enforce")) {
            subcommand(state, &argp_enforce, arg);
        } else {
            argp_error(state, "%s is not a valid command", arg);
        }
        break;
    case ARGP_KEY_END:
        if (state->argc < 2) {
            argp_usage(state);
        }
        break;
    default:
        return ARGP_ERR_UNKNOWN;
    }

    return 0;
}

static struct argp argp = {
    NULL,
    parse_global,
    args_doc_global,
    doc_global,
};

/** Parsing of the trace subcommand **/

bool exists_address(char **attachment_points, size_t cnt) {
    char *addr;

    for (int i = 0; i < cnt; i++) {
        addr = strchr(attachment_points[i], ':') + 1;
        if (is_hex_string(addr)) {
            return true;
        }
    }

    return false;
}

bool exists_offset(char **attachment_points, size_t cnt) {
    char *sym, *offset;

    for (int i = 0; i < cnt; i++) {
        sym = strchr(attachment_points[i], ':') + 1;
        offset = strchr(sym, '+');
        if (offset) {
            return true;
        }
    }

    return false;
}

static error_t parse_trace(int key, char *arg, struct argp_state *state) {
    struct cli_args_t *env = state->input;
    long pid, uid, duration;
    int mode;

    switch (key) {
    case 'd':
        errno = 0;
        duration = strtol(arg, NULL, 10);
        if (errno || duration <= 0) {
            fprintf(stderr, "Invalid duration: %s\n", arg);
            argp_usage(state);
        }
        env->trace.duration = duration;
        break;
    case 'k':
        env->keep_root = true;
        break;
    case 'h':
        argp_usage(state);
        break;
    case 'v':
        env->verbose = true;
        break;
    case 'p':
        errno = 0;
        pid = strtol(arg, NULL, 10);
        if (errno || pid <= 0) {
            fprintf(stderr, "Invalid process ID: %s\n", arg);
            argp_usage(state);
        }
        env->pid = pid;
        filtering_criteria = 'p';
        break;
    case 't':
        errno = 0;
        pid = strtol(arg, NULL, 10);
        if (errno || pid <= 0) {
            fprintf(stderr, "Invalid thread ID: %s\n", arg);
            argp_usage(state);
        }
        env->tid = pid;
        filtering_criteria = 't';
        break;
    case 'u':
        errno = 0;
        uid = strtol(arg, NULL, 10);
        if (errno || uid < 0 || uid >= INVALID_UID) {
            fprintf(stderr, "Invalid UID %s\n", arg);
            argp_usage(state);
        }
        env->uid = uid;
        filtering_criteria = 'u';
        break;
    case 's':
        if (!strstr(arg, ":")) {
            fprintf(stderr, "Invalid format for symbol %s\n", arg);
            argp_usage(state);
        }

        // Support insertion of multiple symbols by implementing a dynamic
        // array of strings

        env->trace.syms = realloc(env->trace.syms, sizeof(char *) * (env->trace.num_syms + 1));
        if (!env->trace.syms) {
            fprintf(stderr, "Out-of-memory error during symbol allocation\n");
            return ENOMEM;
        }

        env->trace.syms[env->trace.num_syms] = arg;
        env->trace.num_syms++;

        if (env->trace.num_syms > MAX_STATES - 1 /* root */) {
            fprintf(stderr, "Too many symbols (max %d symbols)\n",
                    MAX_STATES - 1);
            return E2BIG;
        }

        break;
    case 'm':
        mode = get_mode(arg);
        if (mode < 0) {
            fprintf(stderr, "Invalid mode %s\n", arg);
            argp_usage(state);
        }
        env->trace.mode = (enum mode)mode;
        break;
    case 'o':
        env->trace.output = arg;
        break;
    case 'r':
        env->trace.to_reduce = true;
        break;
    case ARGP_KEY_ARG:
        env->command_and_args = &state->argv[state->next - 1];
        state->next = state->argc; /* force argp to stop parsing here */
        filtering_criteria = 'c';
        break;
    case ARGP_KEY_END:
        if (env->trace.mode == STACKING && (exists_address(env->trace.syms, env->trace.num_syms) ||
                exists_offset(env->trace.syms, env->trace.num_syms))) {
            // argp_failure(state, 1, 0, "the use of address/func+offset in "
            //              "stacking mode is unsupported");
            // return ARGP_ERR_UNKNOWN;
            printf("WARNING: the use of address or func+offset in stacking mode is "
                 "unsupported\n");
            printf("         make sure the address you provided is a function\n");
            printf("         otherwise the program will break\n");
        }
        break;
    default:
        return ARGP_ERR_UNKNOWN;
    }
    return 0;
}

/** Parsing of the enforce subcommand **/

static error_t parse_enforce(int key, char *arg, struct argp_state *state) {
    struct cli_args_t *env = state->input;
    int action;
    int error;
    long pid, uid;

    switch (key) {
    case 'a':
        action = get_action(arg);
        if (action < 0) {
            fprintf(stderr, "Invalid action %s\n", arg);
            argp_usage(state);
        }
        env->enforce.action = (enum action)action;
        break;
    case 'e':
        error = get_errno(arg);
        if (error < 0) {
            fprintf(stderr, "Invalid error code %s\n", arg);
            argp_usage(state);
        }
        env->enforce.error_code = error;
        break;
    case 'k':
        env->keep_root = true;
        break;
    case 'h':
        argp_usage(state);
        break;
    case 'v':
        env->verbose = true;
        break;
    case 'p':
        errno = 0;
        pid = strtol(arg, NULL, 10);
        if (errno || pid <= 0) {
            fprintf(stderr, "Invalid process ID: %s\n", arg);
            argp_usage(state);
        }
        env->pid = pid;
        filtering_criteria = 'p';
        break;
    case 't':
        errno = 0;
        pid = strtol(arg, NULL, 10);
        if (errno || pid <= 0) {
            fprintf(stderr, "Invalid thread ID: %s\n", arg);
            argp_usage(state);
        }
        env->tid = pid;
        filtering_criteria = 't';
        break;
    case 'u':
        errno = 0;
        uid = strtol(arg, NULL, 10);
        if (errno || uid < 0 || uid >= INVALID_UID) {
            fprintf(stderr, "Invalid UID %s\n", arg);
            argp_usage(state);
        }
        env->uid = uid;
        filtering_criteria = 'u';
        break;
    case ARGP_KEY_ARG:
        if (!env->enforce.profiles_path) {
            env->enforce.profiles_path = arg;
        } else {
            env->command_and_args = &state->argv[state->next - 1];
            state->next = state->argc; /* force argp to stop parsing here */
            filtering_criteria = 'c';
        }
        break;
    case ARGP_KEY_END:
        if (env->enforce.profiles_path == NULL) {
            argp_failure(state, 1, 0, "missing required PROFILES_PATH argument");
            return ARGP_ERR_UNKNOWN;
        }
        break;
    default:
        return ARGP_ERR_UNKNOWN;
    }
    return 0;
}

/** Main **/

int main(int argc, char** argv) {
    // Initialize CLI arguments
    struct cli_args_t cli_args = {
        .pid = -1,
        .tid = -1,
        .uid = INVALID_UID,
        .command_and_args = NULL,
        .keep_root = false,
        .tracing = true,
        .verbose = false,
        .trace = {
            .duration = 0,
            .syms = NULL,
            .num_syms = 0,
            .output = NULL,
            .mode = SECCOMP,
            .to_reduce = false,
        },
        .enforce = {
            .profiles_path = NULL,
            .action = ERRNO,
            .error_code = EPERM,
        },
    };

    // Parse global arguments and subcommands
    argp_parse(&argp, argc, argv, ARGP_IN_ORDER, NULL, &cli_args);

    // Print content of the env structure for debugging
    printf("env content:\n");
    printf("pid: %d\n", cli_args.pid);
    printf("tid: %d\n", cli_args.tid);
    printf("uid: %d\n", cli_args.uid);
    printf("command: %s\n", cli_args.command_and_args ? cli_args.command_and_args[0] : "NULL");
    printf("keep_root: %d\n", cli_args.keep_root);
    printf("verbose: %d\n", cli_args.verbose);
    printf("duration: %ld\n", cli_args.trace.duration);
    printf("num_syms: %zu\n", cli_args.trace.num_syms);
    for (size_t i = 0; i < cli_args.trace.num_syms; i++) {
        printf("sym[%zu]: %s\n", i, cli_args.trace.syms[i]);
    }
    printf("output: %s\n", cli_args.trace.output ? cli_args.trace.output : "NULL");
    printf("mode: %d\n", cli_args.trace.mode);
    printf("to_reduce: %d\n", cli_args.trace.to_reduce);
    printf("profiles_path: %s\n", cli_args.enforce.profiles_path ? cli_args.enforce.profiles_path : "NULL");
    printf("action: %d\n", cli_args.enforce.action);
    printf("error_code: %d\n", cli_args.enforce.error_code);

    return 0;
}
