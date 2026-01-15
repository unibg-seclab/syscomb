#include "cli.h"

#include "config.h"
#include "task.h"
#include "utils.h"
#include <grp.h>
#include <pwd.h>
#include <stdlib.h>
#include <string.h>

const char *argp_program_version = "syscomb, version 0.0";
const char *argp_program_bug_address = "seclab@unibg.it";
error_t argp_err_exit_status = 1;

const char args_doc_global[] = "SUBCOMMAND [OPTION...]";

char doc_global[] =
    "\n"
    "syscomb allow for the transparent generation and enforcement of\n"
    "syscall filters."
    "\v"
    "Subcommands:\n"
    "  trace    Trace syscall events to generate system call filters\n"
    "  enforce  Enforce system call filters";

static const char args_doc_trace[] = "[--] [COMMAND...]";

static struct argp_option opt_trace[] = {
    { "binary", 'b', "BINARY", 0, "Binary to trace" },
    { "duration", 'd', "DURATION", 0, "Duration of the tracing" },
    { "group", 'G', "GROUP", 0, "Group/gid executing the command" },
    { NULL, 'h', NULL, OPTION_HIDDEN, "Show the full help" },
    { "mode", 'm', "MODE", 0, "Mode: seccomp (default), phasing, stacking" },
    { "output", 'o', "FILE", 0, "Write syscall filters and flows to file" },
    { "pid", 'p', "PID", 0, "Process ID to trace" },
    { "reduce", 'r', NULL, 0, "Minimize the number of states" },
    { "sym", 's', "SYM", 0, "Symbol triggering state transition" },
    { "tid", 't', "TID", 0, "Thread ID to trace" },
    { "uid", 'u', "UID", 0, "User ID to trace" },
    { "user", 'U', "USER", 0, "User/uid executing the command" },
    { "verbose", 'v', NULL, 0, "Verbose debug output" },
    {},
};

static char doc_trace[] =
    "\n"
    "Options:"
    "\v"
    "Examples:\n\n"
    "trace                                 # trace all syscalls\n"
    "trace -s /path/to/bin:address         # trace all syscalls and generate\n"
    "                                      # policy for addresses\n"
    "trace -s /path/to/bin:func[+offset]   # trace all syscalls and generate\n"
    "                                      # policy for symbols\n"
    "trace -d 10                           # trace for 10 seconds only\n"
    "trace -o /path/to/output.json         # write syscall filters to file\n"
    "trace -b ls                           # trace binary program\n"
    "trace -p 181                          # trace process 181\n"
    "trace -t 123                          # trace thread 123\n"
    "trace -u 1000                         # trace user 1000\n"
    "trace -- ls -l                        # trace child command\n"
    "";

static const char args_doc_enforce[] = "PROFILES_PATH [--] [COMMAND...]";

static struct argp_option opt_enforce[] = {
    { "action", 'a', "ACTION", 0,
      "Action: log, kill-process, kill-thread, errno (default)" },
    { "binary", 'b', "BINARY", 0, "Binary to trace" },
    { "error", 'e', "ERROR", 0, "Error code to return (default: EPERM)" },
    { "group", 'G', "GROUP", 0, "Group/gid executing the command" },
    { NULL, 'h', NULL, OPTION_HIDDEN, "Show the full help" },
    { "pid", 'p', "PID", 0, "Process ID to trace" },
    { "tid", 't', "TID", 0, "Thread ID to trace" },
    { "uid", 'u', "UID", 0, "User ID to trace" },
    { "user", 'U', "USER", 0, "User/uid executing the command" },
    { "verbose", 'v', NULL, 0, "Verbose debug output" },
    {},
};

static const char doc_enforce[] =
    "\n"
    "Options:"
    "\v"
    "Examples:\n\n"
    "enforce profiles.json              # enforce all processes\n"
    "enforce -b ls profiles.json        # enforce binary program\n"
    "enforce -p 181 profiles.json       # enforce process 181\n"
    "enforce -t 123 profiles.json       # enforce thread 123\n"
    "enforce -u 1000 profiles.json      # enforce user 1000\n"
    "enforce profiles.json -- ls -l     # enforce child command\n"
    "";

/** Parsing of the syscomb command **/

void subcommand(struct argp_state *state, struct argp *argp, char *name) {
    int argc = state->argc - state->next + 1;
    char **argv = &state->argv[state->next - 1];
    char *argv0 = argv[0];

    // Overwrite argv[0] to include the subcommand
    argv[0] = malloc(strlen(state->name) + strlen(name) + 2 /* space + null */);
    if (!argv[0]) {
        argp_failure(state, 1, ENOMEM, 0);
    }
    sprintf(argv[0], "%s %s", state->name, name);
    argp_parse(argp, argc, argv, ARGP_IN_ORDER, &argc, state->input);
    free(argv[0]);

    // Revert argv[0] back to original value
    argv[0] = argv0;

    state->next += argc - 1;
}

static error_t parse_trace(int key, char *arg, struct argp_state *state);
static error_t parse_enforce(int key, char *arg, struct argp_state *state);

error_t parse_global(int key, char *arg, struct argp_state *state) {
    struct argp argp;

    switch (key) {
    case ARGP_KEY_ARG:
        // Handle parsing of subcommands
        if (!strcmp(arg, "trace")) {
            argp = (struct argp){
                .options = opt_trace,
                .parser = parse_trace,
                .args_doc = args_doc_trace,
                .doc = doc_trace,
            };
            subcommand(state, &argp, arg);
        } else if (!strcmp(arg, "enforce")) {
            argp = (struct argp){
                .options = opt_enforce,
                .parser = parse_enforce,
                .args_doc = args_doc_enforce,
                .doc = doc_enforce,
            };
            subcommand(state, &argp, arg);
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

/** Shared parsing utilities**/

bool exists_address(struct app_probe *probes, size_t cnt) {
    for (int i = 0; i < cnt; i++) {
        char *addr = strchr(probes[i].str, ':') + 1;
        if (is_hex_string(addr))
            return true;
    }

    return false;
}

bool exists_offset(struct app_probe *probes, size_t cnt) {
    for (int i = 0; i < cnt; i++) {
        char *sym = strchr(probes[i].str, ':') + 1;
        if (strchr(sym, '+'))
            return true;
    }

    return false;
}

int parse_pid(char *arg, long *pid) {
    errno = 0;
    *pid = strtol(arg, NULL, 10);
    if (errno || *pid <= 0) {
        return 1;
    }
    return 0;
}

int parse_uid(char *arg, long *uid) {
    return parse_pid(arg, uid) && *uid >= INVALID_UID;
}

bool parse_filter_type(int key, char *arg, struct argp_state *state) {
    struct task_t *cli_args = state->input;
    long pid, tid, uid;

    switch (key) {
    case 'b':
        if (cli_args->filter_type != TASK_FILTER_NONE) {
            fprintf(stderr, "Only one among BINARY, COMMAND, PID, TID, or UID "
                    "may be set at a time\n");
            argp_usage(state);
        }
        cli_args->command_and_args = calloc(2 /* command and terminator */, sizeof(char *));
        cli_args->command_and_args[0] = strdup(arg);
        cli_args->filter_type = TASK_FILTER_BINARY;
        break;
    case 'p':
        if (parse_pid(arg, &pid)) {
            fprintf(stderr, "Invalid process ID: %s\n", arg);
            argp_usage(state);
        }
        if (cli_args->filter_type != TASK_FILTER_NONE) {
            fprintf(stderr, "Only one among BINARY, COMMAND, PID, TID, or UID "
                    "may be set at a time\n");
            argp_usage(state);
        }
        cli_args->id = pid;
        cli_args->filter_type = TASK_FILTER_PID;
        break;
    case 't':
        if (parse_pid(arg, &tid)) {
            fprintf(stderr, "Invalid thread ID: %s\n", arg);
            argp_usage(state);
        }
        if (cli_args->filter_type != TASK_FILTER_NONE) {
            fprintf(stderr, "Only one among BINARY, COMMAND, PID, TID, or UID "
                    "may be set at a time\n");
            argp_usage(state);
        }
        cli_args->id = tid;
        cli_args->filter_type = TASK_FILTER_TID;
        break;
    case 'u':
        if (parse_uid(arg, &uid)) {
            fprintf(stderr, "Invalid UID %s\n", arg);
            argp_usage(state);
        }
        if (cli_args->filter_type != TASK_FILTER_NONE) {
            fprintf(stderr, "Only one among BINARY, COMMAND, PID, TID, or UID "
                    "may be set at a time\n");
            argp_usage(state);
        }
        cli_args->id = uid;
        cli_args->filter_type = TASK_FILTER_UID;
        break;
    default:
        return 0; // Found nothing, we continue
    }

    return 1; // Something found, stop parsing
}

int parse_user(char *arg, uid_t *uid) {
    errno = 0;

    if (is_digit_string(arg)) {
        // Interpret argument as numeric uid
        *uid = (uid_t)strtol(arg, NULL, 10);
        if (errno || *uid == INVALID_UID) {
            return -1;
        }
    } else {
        // Interpret argument as username
        struct passwd *pw = getpwnam(arg);
        if (!pw) {
            return -1;
        }

        *uid = pw->pw_uid;
    }

    return 0;
}

int parse_group(char *arg, gid_t *gid) {
    errno = 0;

    if (is_digit_string(arg)) {
        // Interpret argument as numeric uid
        *gid = (gid_t)strtol(arg, NULL, 10);
        if (errno || *gid == INVALID_GID) {
            return -1;
        }
    } else {
        struct group *gr = getgrnam(arg);
        if (!gr) {
            return -1;
        }

        *gid = gr->gr_gid;
    }

    return 0;
}

bool parse_permissions(int key, char *arg, struct argp_state *state) {
    struct task_t *cli_args = state->input;

    switch (key) {
    case 'U':
        if (parse_user(arg, &cli_args->uid)) {
            fprintf(stderr, "Invalid user %s\n", arg);
            argp_usage(state);
        }
        break;
    case 'G':
        if (parse_group(arg, &cli_args->gid)) {
            fprintf(stderr, "Invalid group %s\n", arg);
            argp_usage(state);
        }
        break;
    default:
        return false; // Found nothing, we continue
    }

    return true; // Something found, stop parsing
}

int parse_command_and_args(char **in, char ***out) {
    int argc = 0;
    while (in[argc] != NULL) {
        argc++;
    }

    *out = calloc(argc + 1 /* NULL */, sizeof(char *));
    if (!(*out)) {
        return errno;
    }

    for (int i = 0; i < argc; i++) {
        (*out)[i] = strdup(in[i]);
    }

    return 0;
}

/** Parsing of the trace subcommand **/

// We use strdup when assigning strings to the task_t structure, not because
// it's strictly necessary, but to have a uniform ownership model of the strings
// (i.e., the task_t structure always owns its strings and is responsible for
// freeing them)

static error_t parse_trace(int key, char *arg, struct argp_state *state) {
    struct task_t *env = state->input;
    int mode;
    int err;

    env->tracing = true;

    bool stop = parse_filter_type(key, arg, state);
    if (stop)
        return 0;

    stop = parse_permissions(key, arg, state);
    if (stop)
        return 0;

    switch (key) {
    case 'd':
        errno = 0;
        long duration = strtol(arg, NULL, 10);
        if (errno || duration <= 0) {
            fprintf(stderr, "Invalid duration: %s\n", arg);
            argp_usage(state);
        }
        env->trace.duration = duration;
        break;
    case 'G':
        err = parse_group(arg, &env->gid);
        if (err) {
            fprintf(stderr, "Invalid group %s\n", arg);
            argp_usage(state);
        }
        break;
    case 'h':
        argp_usage(state);
        break;
    case 'v':
        env->verbose = true;
        break;
    case 's':
        if (!strstr(arg, ":")) {
            fprintf(stderr, "Invalid format for symbol %s\n", arg);
            argp_usage(state);
        }

        // Support insertion of multiple symbols by implementing a dynamic
        // array of strings

        env->trace.probes = reallocarray(env->trace.probes,
                                         env->trace.num_probes + 1,
                                         sizeof(struct app_probe));
        if (!env->trace.probes) {
            fprintf(stderr, "Out-of-memory error during symbol allocation\n");
            return ENOMEM;
        }

        env->trace.probes[env->trace.num_probes].str = strdup(arg);
        env->trace.probes[env->trace.num_probes].path = NULL;
        env->trace.probes[env->trace.num_probes].symbol = NULL;
        env->trace.num_probes++;

        if (env->trace.num_probes > MAX_STATES - 1 /* root */) {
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
        env->trace.output = strdup(arg);
        break;
    case 'r':
        env->trace.to_reduce = true;
        break;
    case 'U':
        err = parse_user(arg, &env->uid);
        if (err) {
            fprintf(stderr, "Invalid user %s\n", arg);
            argp_usage(state);
        }
        break;
    case ARGP_KEY_ARG:
        err = parse_command_and_args(&state->argv[state->next - 1],
                                     &env->command_and_args);
        if (err) {
            perror("Error allocating command and arguments");
            return err;
        }
        if (env->filter_type != TASK_FILTER_NONE) {
            fprintf(stderr, "Only one among BINARY, COMMAND, PID, TID, or UID "
                    "may be set at a time\n");
            argp_usage(state);
        }
        env->filter_type = TASK_FILTER_CHILD;
        state->next = state->argc; /* force argp to stop parsing here */
        break;
    case ARGP_KEY_END:
        if (env->trace.mode == MODE_STACKING &&
                (exists_address(env->trace.probes, env->trace.num_probes) ||
                 exists_offset(env->trace.probes, env->trace.num_probes))) {
            printf("WARNING: the use of address or func+offset in stacking "
                   "mode is unsupported make sure the address you provided is "
                   "a function otherwise the program will break\n");
        }
        break;
    default:
        return ARGP_ERR_UNKNOWN;
    }
    return 0;
}

/** Parsing of the enforce subcommand **/

// We use strdup when assigning strings to the task_t structure, not because
// it's strictly necessary, but to have a uniform ownership model of the strings
// (i.e., the task_t structure always owns its strings and is responsible for
// freeing them)

static error_t parse_enforce(int key, char *arg, struct argp_state *state) {
    struct task_t *env = state->input;
    int action;
    int error;
    int err;

    env->tracing = false;

    bool stop = parse_filter_type(key, arg, state);
    if (stop)
        return 0;

    stop = parse_permissions(key, arg, state);
    if (stop)
        return 0;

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
    case 'h':
        argp_usage(state);
        break;
    case 'v':
        env->verbose = true;
        break;
    case ARGP_KEY_ARG:
        if (!env->enforce.profiles_path) {
            env->enforce.profiles_path = strdup(arg);
        } else {
            err = parse_command_and_args(&state->argv[state->next - 1],
                                         &env->command_and_args);
            if (err) {
                perror("Error allocating command and arguments");
                return err;
            }
            if (env->filter_type != TASK_FILTER_NONE) {
                fprintf(stderr, "Only one among BINARY, COMMAND, PID, TID, or UID "
                        "may be set at a time\n");
                argp_usage(state);
            }
            env->filter_type = TASK_FILTER_CHILD;
            state->next = state->argc; /* force argp to stop parsing here */
        }
        break;
    case ARGP_KEY_END:
        if (env->enforce.profiles_path == NULL) {
            argp_failure(state, 1, 0,
                         "missing required PROFILES_PATH argument");
            return ARGP_ERR_UNKNOWN;
        }
        break;
    default:
        return ARGP_ERR_UNKNOWN;
    }
    return 0;
}
