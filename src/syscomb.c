/*
 * Copyright 2024 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: Apache-2.0
 */

#include <argp.h>
#include <signal.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
#include <bpf/libbpf.h>
#include <sys/syscall.h>
#include "bss.h"
#include "config.h"
#include "pinning.h"
#include "policy.h"
#include "probes.h"
#include "syscomb.skel.h"
#include "utils.h"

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

// TODO: Take into account a semplification of the exiting procedure
// avoiding extra static variables
static char filtering_criteria = 0; // no filtering
static volatile sig_atomic_t exiting = 0;
static pid_t pid;
static bool verbose = false;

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

/** Parsing of the syscomb command **/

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

static error_t parse_trace(int key, char *arg, struct argp_state *state);
static error_t parse_enforce(int key, char *arg, struct argp_state *state);

static error_t parse_global(int key, char* arg, struct argp_state* state) {
    struct argp argp;
    
    switch(key) {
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

static const struct timespec sleep_duration = {
    .tv_sec = 0,
    .tv_nsec = 100 * 1000000
};

static int libbpf_print_fn(enum libbpf_print_level level, const char *format,
                           va_list args) {
    if (level == LIBBPF_DEBUG && !verbose)
        return 0;
    return vfprintf(stderr, format, args);
}

int attach_trace_uprobes(struct syscomb_bpf* skel, pid_t pid,
                         char **attachment_points, size_t cnt,
                         bool is_stacking) {
    int err = 0;
    char *paths[cnt];
    char *syms[cnt];
    size_t offsets[cnt];

    memset(paths, 0, sizeof(paths));
    memset(syms, 0, sizeof(syms));

    // Split binary paths, symbols, and offsets
    err = get_paths_syms_and_offsets(attachment_points, cnt, paths, syms,
                                     offsets);
    if (err) {
        goto cleanup;
    }

    if (is_stacking) {
        // Attach uprobe implementing stacking state transition of the
        // application
        err = attach_uprobes(skel->progs.trigger_enter_state_transition,
                             skel->progs.trigger_exit_state_transition,
                             pid, paths, syms, offsets, cnt,
                             &skel->links.trigger_enter_state_transition,
                             &skel->links.trigger_exit_state_transition);
        goto cleanup;
    }

    // Attach uprobe implementing seccomp-like state transition of the
    // application
    err = attach_uprobes(skel->progs.trigger_state_transition, NULL, pid, paths,
                         syms, offsets, cnt,
                         &skel->links.trigger_state_transition, NULL);

cleanup:
    for (int i = 0; i < cnt; i++) {
        free(paths[i]); // memory allocated by realpath
        free(syms[i]);
    }

    return err;
}

static void sig_int(int signo) {
    if (filtering_criteria == 'c') {
        // Terminate child process
        kill_and_wait(pid);
    }

    exiting = 1;
}

int main(int argc, char** argv) {
    int err;
    LIBBPF_OPTS(bpf_object_open_opts, open_opts);
    struct syscomb_bpf *skel = NULL;
    time_t time_end;
    uint32_t nof_states;
    struct app_policy *policy = NULL;
    uid_t original_uid, original_gid;
    struct bss bss;
    uint32_t zero = 0;

    // Initialize CLI arguments
    struct cli_args_t args = {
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

    // Initialize argp for the syscomb command
    const struct argp argp = {
        .options = NULL,
        .parser = parse_global,
        .args_doc = args_doc_global,
        .doc = doc_global,
    };

    // Parse syscomb arguments and subcommands
    err = argp_parse(&argp, argc, argv, ARGP_IN_ORDER, NULL, &args);
    if (err)
        goto cleanup;

    // Set global verbose variable
    verbose = args.verbose;

    libbpf_set_print(libbpf_print_fn);

    skel = syscomb_bpf__open_opts(&open_opts);
    if (!skel) {
        err = errno;
        fprintf(stderr, "failed to open BPF object: %s\n", strerror(err));
        goto cleanup;
    }

    // Initialize filtering options
    // NOTE: Here, we convert user space terminology to kernel space terminology
    switch (filtering_criteria) {
    case 'p':
        skel->rodata->targ_tgid = args.pid;
        break;
    case 't':
        skel->rodata->targ_pid = args.tid;
        break;
    case 'u':
        skel->rodata->targ_uid = args.uid;
        break;
    case 'c':
        skel->rodata->is_child_process = args.command_and_args != NULL;
        break;
    }

    // Initialize mode of operation
    skel->rodata->tracing = true;
    skel->rodata->is_stacking = (args.trace.mode == STACKING);

    // Set syscall map size equal to the number of application states
    nof_states = args.trace.num_syms + 1 /* root */;
    err = bpf_map__set_max_entries(skel->maps.state_map, nof_states);
    if (err) {
        err = -err;
        fprintf(stderr, "failed to set syscall map size: %s\n", strerror(err));
        goto cleanup;
    }

    // TODO: Avoid loading unnecessary programs
    err = syscomb_bpf__load(skel);
    if (err) {
        err = -err;
        fprintf(stderr, "failed to load BPF object: %s\n", strerror(err));
        goto cleanup;
    }

    // Initialize bitmap-like arrays encoding syscalls for all application
    // states
    err = init_empty_states(skel->maps.state_map, nof_states);
    if (err) {
        err = -err;
        goto cleanup;
    }

    if (filtering_criteria == 'c') {
        // Attach entry point uprobe
        // TODO: Limit attachment to the child process
        err = attach_entry_point_uprobe(
            skel->progs.enable_child_process_tracing,
            -1 /* all pids */,
            args.command_and_args[0],
            &skel->links.enable_child_process_tracing
        );
        if (err) {
            fprintf(stderr, "failed to attach entry point uprobe\n");
            goto cleanup;
        }
    }

    // Attach state transition uprobes to all processes
    // Unfortunately this is necessary if we want to support state transitions
    // also on child processes of the inital tracee
    err = attach_trace_uprobes(skel, -1 /* all pids */, args.trace.syms,
                               args.trace.num_syms,
                               (args.trace.mode == STACKING));
    if (err) {
        fprintf(stderr, "failed to attach state transition uprobes\n");
        goto cleanup;
    }

    err = syscomb_bpf__attach(skel);
    if (err) {
        err = -err;
        fprintf(stderr, "failed to attach BPF programs: %s\n", strerror(err));
        goto cleanup;
    }

    err = pin_links(skel->skeleton);
    if (err) {
        fprintf(stderr, "failed to pin one of the links\n");
        goto cleanup;
    }

    printf("Tracing...\n");

    if (filtering_criteria == 'c') {
        pid = fork();
        if (pid == -1) {
            err = errno;
            fprintf(stderr, "failed to fork current process: %s\n",
                    strerror(err));
            goto cleanup;
        }
        
        if (pid == 0 /* child process */) {
            if (!args.keep_root) {
                // Drop root permissions and try to revert changes to the
                // environment variables

                // TODO: Check what happens if original_uid or original_gid is
                // INVALID_UID (i.e., dropping root as the root user
                // with/without sudo)
                original_uid = get_original_uid();
                original_gid = get_original_gid();
                if (original_uid != INVALID_UID || original_gid != INVALID_UID) {
                    err = resume_unix_permissions(original_uid, original_gid);
                    if (err) {
                        goto cleanup;
                    }
                    err = resume_env_variables();
                    if (err) {
                        goto cleanup;
                    }
                }
            }

            // Enable tracing by setting the target task identifier
            bss = (struct bss){
                .target_task_id = ((uint64_t)getpid() << 32) + syscall(SYS_gettid),
                .is_attached = false,
                .tracee_task_count = 0
            };
            err = bpf_map__update_elem(skel->maps.secure_bss_map,
                                       &zero, sizeof(zero), &bss, sizeof(bss),
                                       BPF_ANY);
            if (err) {
                err = -err;
                fprintf(stderr, "failed to update global variables map: %s\n",
                        strerror(err));
                goto cleanup;
            }

            // Run command
            err = execvp(args.command_and_args[0], args.command_and_args);
            if (err) {
                err = errno;
                fprintf(stderr, "failed to execute command %s: %s\n",
                        args.command_and_args[0], strerror(err));
                goto cleanup;
            }
        }
    }

    // Parent process

    if (signal(SIGINT, sig_int) == SIG_ERR) {
        err = errno;
        fprintf(stderr, "failed to set signal handler: %s\n", strerror(err));
        goto cleanup;
    }

    if (args.trace.duration) {
        time_end = time(NULL) + args.trace.duration;
    }

    while (!exiting) {
        nanosleep(&sleep_duration, NULL);

        // Lookup global variables
        err = bpf_map__lookup_elem(skel->maps.secure_bss_map,
                                   &zero, sizeof(zero), &bss, sizeof(bss), 0);
        if (err) {
            err = -err;
            fprintf(stderr, "failed to update global variables map: %s\n",
                    strerror(err));
            goto cleanup;
        }

        // Terminate tracing when we attached to the target task and all tracee
        // tasks are terminated
        if (bss.is_attached && !bss.tracee_task_count) {
            goto output;
        }

        // Terminate tracing when we reach the target duration
        if (args.trace.duration && time(NULL) > time_end) {
            if (filtering_criteria == 'c') {
                // Terminate child process
                kill_and_wait(pid);
            }

            goto output;
        }
    }

output:
    policy = get_policy(args.command_and_args ? args.command_and_args[0] : NULL,
                        args.trace.mode, args.trace.syms, skel->maps.state_map,
                        nof_states, args.trace.to_reduce);
    if (!policy) {
        err = errno;
        goto cleanup;
    }

    print_policy(policy);
    if (args.trace.output) {
        export_policy(policy, args.trace.output);
    }

cleanup:
    unpin_links(skel->skeleton);
    free(args.trace.syms);
    free_policy(policy);
    syscomb_bpf__destroy(skel);

    return err;
}
