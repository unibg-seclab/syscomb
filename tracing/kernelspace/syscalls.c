/*
 * Copyright 2024 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: Apache-2.0
 */

#include <argp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <sys/wait.h>
#include "states.h"
#include "syscalls.skel.h"
#include "uprobes.h"
#include "utils.h"
#include "syscalls.h"

const char *argp_program_version = "syscalls 0.1";

static const char argp_args_doc[] = "[--] [COMMAND...]";

static const char argp_help_predoc[] = "\nOptions:";

static const struct argp_option opts[] = {
    { "duration", 'd', "DURATION", 0, "Duration to trace"},
    { "keep-root-perm", 'k', NULL, 0, "Keep root permissions" },
    { NULL, 'h', NULL, OPTION_HIDDEN, "Show the full help" },
    { "mode", 'm', "MODE", 0, "Mode: seccomp (default), seccomp-with-flow, stacking" },
    { "output", 'o', "FILE", 0, "Write syscall filters and flows to file" },
    { "pid", 'p', "PID", 0, "Process ID to trace" },
    { "reduce", 'r', NULL, 0, "Minimize the number of states" },
    { "sym", 's', "SYM", 0, "Symbol triggering state transition" },
    { "tid", 't', "TID", 0, "Thread ID to trace" },
    { "uid", 'u', "UID", 0, "User ID to trace" },
    { "verbose", 'v', NULL, 0, "Verbose debug output" },
    {},
};

static const char argp_help_extra[] =
    "Examples:\n\n"
    "syscalls                                 # trace all syscalls\n"
    "syscalls -s /path/to/bin:func[+offset]   # trace all syscalls and generate\n"
    "                                         # policy for symbols\n"
    "syscalls -d 10                           # trace for 10 seconds only\n"
    "syscalls -o /path/to/output.json         # write syscall filters to file\n"
    "syscalls -p 181                          # trace process 181\n"
    "syscalls -t 123                          # trace thread 123\n"
    "syscalls -u 1000                         # trace user 1000\n"
    "syscalls -- ls -l                        # trace current command\n";

static const struct timespec sleep_duration = {
    .tv_sec = 0,
    .tv_nsec = 100 * 1000000
};

static char filtering_criteria = 0; // no filtering
static volatile sig_atomic_t exiting = 0;
static pid_t pid;

static struct env {
    pid_t pid;
    pid_t tid;
    uid_t uid;
    long duration;
    char **syms;
    size_t num_syms;
    char *output;
    enum mode mode;
    bool to_reduce;
    bool verbose;
    bool keep_root;
    int command_starting_idx;
} env = { .uid = INVALID_UID };

static error_t parse_arg(int key, char *arg, struct argp_state *state) {
    long pid, uid, duration;

    switch (key) {
    case 'd':
        errno = 0;
        duration = strtol(arg, NULL, 10);
        if (errno || duration <= 0) {
            fprintf(stderr, "Invalid duration: %s\n", arg);
            argp_usage(state);
        }
        env.duration = duration;
        break;
    case 'k':
        env.keep_root = true;
        break;
    case 'h':
        argp_usage(state);
        break;
    case 'v':
        env.verbose = true;
        break;
    case 'p':
        errno = 0;
        pid = strtol(arg, NULL, 10);
        if (errno || pid <= 0) {
            fprintf(stderr, "Invalid process ID: %s\n", arg);
            argp_usage(state);
        }
        env.pid = pid;
        filtering_criteria = 'p';
        break;
    case 't':
        errno = 0;
        pid = strtol(arg, NULL, 10);
        if (errno || pid <= 0) {
            fprintf(stderr, "Invalid thread ID: %s\n", arg);
            argp_usage(state);
        }
        env.tid = pid;
        filtering_criteria = 't';
        break;
    case 'u':
        errno = 0;
        uid = strtol(arg, NULL, 10);
        if (errno || uid < 0 || uid >= INVALID_UID) {
            fprintf(stderr, "Invalid UID %s\n", arg);
            argp_usage(state);
        }
        env.uid = uid;
        filtering_criteria = 'u';
        break;
    case 's':
        if (!strstr(arg, ":")) {
            fprintf(stderr, "Invalid format for symbol %s\n", arg);
            argp_usage(state);
        }

        // Support insertion of multiple symbols by implementing a dynamic
        // array of strings
        if (!env.num_syms) {
            env.syms = malloc(sizeof(char *));
        } else {
            env.syms = realloc(env.syms, sizeof(char *) * (env.num_syms + 1));
        }

        if (!env.syms) {
            fprintf(stderr, "Out-of-memory error during symbol allocation\n");
            return ENOMEM;
        }

        env.syms[env.num_syms] = arg;
        env.num_syms++;

        if (env.num_syms > MAX_STATES - 1 /* root */) {
            fprintf(stderr, "Too many symbols (max %d symbols)\n",
                    MAX_STATES - 1);
            return E2BIG;
        }

        break;
    case 'm':
        if (!strncmp(arg, "seccomp", sizeof("seccomp"))) {
            env.mode = SECCOMP;
        } else if (!strncmp(arg, "seccomp-with-flow",
                            sizeof("seccomp-with-flow"))) {
            env.mode = SECCOMP_WITH_FLOW;
        } else if (!strncmp(arg, "stacking", sizeof("stacking"))) {
            env.mode = STACKING;
        } else {
            fprintf(stderr, "Invalid mode %s\n", arg);
            argp_usage(state);
        }
        break;
    case 'o':
        env.output = arg;
        break;
    case 'r':
        env.to_reduce = true;
        break;
    case ARGP_KEY_ARG:
        env.command_starting_idx = state->next - 1;
        state->next = state->argc; /* force argp to stop parsing here */
        filtering_criteria = 'c';
        break;
    default:
        return ARGP_ERR_UNKNOWN;
    }
    return 0;
}

char *help_filter(int key, const char *text, void *input) {
    char *ret;

    switch (key) {
    case ARGP_KEY_HELP_PRE_DOC:
        ret = malloc(sizeof(argp_help_predoc));
        strcpy(ret, argp_help_predoc);
        break;
    case ARGP_KEY_HELP_EXTRA:
        ret = malloc(sizeof(argp_help_extra));
        strcpy(ret, argp_help_extra);
        break;
    default:
        ret = (char *)text;
        break;
    }

    return ret;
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

static int libbpf_print_fn(enum libbpf_print_level level, const char *format,
                           va_list args) {
    if (level == LIBBPF_DEBUG && !env.verbose)
        return 0;
    return vfprintf(stderr, format, args);
}

static void sig_int(int signo) {
    int err;

    if (filtering_criteria == 'c') {
        // Forward signal to the child process
        err = kill(pid, SIGTERM);
        if (err) {
            err = errno;
            fprintf(stderr, "failed to terminate child process: %s\n",
                    strerror(errno));
        }

        // Wait for the child process to exit to ensure no loss of syscall
        // events
        err = waitpid(pid, NULL, 0);
        if (err < 0) {
            err = errno;
            fprintf(stderr, "failed to wait for child process termination: %s\n",
                    strerror(errno));
        }
    }

    exiting = 1;
}

static void sig_chld(int signo) {
    exiting = 1;
}

void __attribute__ ((noinline)) attach_tracer() {}

int main(int argc, char **argv) {
    LIBBPF_OPTS(bpf_object_open_opts, open_opts);
    static const struct argp argp = {
        .options = opts,
        .parser = parse_arg,
        .args_doc = argp_args_doc,
        .help_filter = help_filter,
    };
    struct syscalls_bpf *skel = NULL;
    int err;
    time_t time_end;
    uint32_t nof_states;
    char *bin = NULL;
    struct app_policy *policy = NULL;
    uid_t original_uid, original_gid;

    err = argp_parse(&argp, argc, argv, 0, NULL, NULL);
    if (err)
        goto cleanup;

    if (env.mode == STACKING && exists_offset(env.syms, env.num_syms)) {
        fprintf(stderr, "The use of offset in stacking mode is unsupported\n");
        goto cleanup;
    }

    libbpf_set_print(libbpf_print_fn);

    skel = syscalls_bpf__open_opts(&open_opts);
    if (!skel) {
        fprintf(stderr, "failed to open BPF object\n");
        err = errno;
        goto cleanup;
    }

    // Initialize filtering options
    // NOTE: Here, we convert user space terminology to kernel space terminology
    switch (filtering_criteria) {
    case 'p':
        skel->rodata->targ_tgid = env.pid;
        break;
    case 't':
        skel->rodata->targ_pid = env.tid;
        break;
    case 'u':
        skel->rodata->targ_uid = env.uid;
        break;
    case 'c':
        skel->rodata->wait_comm_init = env.command_starting_idx != 0;
        break;
    }

    // Initialize mode of operation
    skel->rodata->is_stacking = (env.mode == STACKING);

    // Set syscall map size equal to the number of application states
    nof_states = env.num_syms + 1 /* root */;
    err = bpf_map__set_max_entries(skel->maps.state_map, nof_states);
    if (err) {
        fprintf(stderr, "failed to set syscall map size: %s\n", strerror(-err));
        goto cleanup;
    }

    err = syscalls_bpf__load(skel);
    if (err) {
        fprintf(stderr, "failed to load BPF object: %s\n", strerror(-err));
        goto cleanup;
    }

    // Initialize bitmap-like arrays encoding syscalls for all application
    // states
    err = init_states(skel->maps.state_map, nof_states);
    if (err) {
        goto cleanup;
    }

    if (filtering_criteria == 'c') {
        bin = argv[env.command_starting_idx];

        // Attach entry point uprobe
        // TODO: Limit attachment to the child process
        err = attach_entry_point_uprobe(skel, -1 /* all pids */, bin);
        if (err) {
            fprintf(stderr, "failed to attach entry point uprobe\n");
            goto cleanup;
        }
    }

    // Attach state transition uprobes to all processes
    // Unfortunately this is necessary if we want to support state transitions
    // also on child processes of the inital tracee
    err = attach_uprobes(skel, -1 /* all pids */, env.syms, env.num_syms,
                         (env.mode == STACKING));
    if (err) {
        fprintf(stderr, "failed to attach state transition uprobes\n");
        goto cleanup;
    }

    err = syscalls_bpf__attach(skel);
    if (err) {
        fprintf(stderr, "failed to attach BPF programs\n");
        goto cleanup;
    }

    printf("Tracing...\n");

    if (filtering_criteria == 'c') {
        pid = fork();
        if (pid == -1) {
            fprintf(stderr, "failed to fork current process\n");
            goto cleanup;
        }
        
        if (pid == 0 /* child process */) {
            if (!env.keep_root) {
                // Drop root permissions and try to revert changes to the
                // environment variables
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

            // Enable tracing
            attach_tracer();

            // Run command
            err = execvp(argv[env.command_starting_idx],
                         argv + env.command_starting_idx);
            if (err) {
                err = errno;
                fprintf(stderr, "failed to execute command %s: %s\n",
                        argv[env.command_starting_idx], strerror(errno));
                goto cleanup;
            }
        }
    }

    // Parent process

    if (signal(SIGINT, sig_int) == SIG_ERR || (filtering_criteria == 'c' &&
            signal(SIGCHLD, sig_chld) == SIG_ERR)) {
        err = errno;
        fprintf(stderr, "failed to set signal handler: %s\n",
                strerror(errno));
        goto cleanup;
    }

    if (env.duration) {
        time_end = time(NULL) + env.duration;
    }

    while (!exiting) {
        nanosleep(&sleep_duration, NULL);
        if (env.duration && time(NULL) > time_end) {
            if (filtering_criteria == 'c') {
                // Terminate child process
                err = kill(pid, SIGTERM);
                if (err) {
                    err = errno;
                    fprintf(stderr, "failed to terminate child process: %s\n",
                            strerror(errno));
                }
            }

            goto output;
        }
    }

output:
    policy = get_policy(bin, env.mode, env.syms, skel->maps.state_map,
                        nof_states, env.to_reduce);
    if (!policy) {
        goto cleanup;
    }

    print_policy(policy);
    if (env.output) {
        export_policy(policy, env.output);
    }

cleanup:
    free(env.syms);
    free_policy(policy);
    syscalls_bpf__destroy(skel);

    return err;
}
