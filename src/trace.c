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
#include <sys/syscall.h>
#include <sys/wait.h>
#include "bss.h"
#include "config.h"
#include "pinning.h"
#include "policy.h"
#include "probes.h"
#include "trace.skel.h"
#include "utils.h"

const char *argp_program_version = "trace 0.1";

static const char argp_args_doc[] = "[--] [COMMAND...]";

static const char argp_program_doc[] =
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

static const struct argp_option opts[] = {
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

static error_t parse_arg(int key, char *arg, struct argp_state *state) {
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
        mode = get_mode(arg);
        if (mode < 0) {
            fprintf(stderr, "Invalid mode %s\n", arg);
            argp_usage(state);
        }
        env.mode = (enum mode)mode;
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
    case ARGP_KEY_END:
        if (env.mode == STACKING && (exists_address(env.syms, env.num_syms) ||
                exists_offset(env.syms, env.num_syms))) {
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

static int libbpf_print_fn(enum libbpf_print_level level, const char *format,
                           va_list args) {
    if (level == LIBBPF_DEBUG && !env.verbose)
        return 0;
    return vfprintf(stderr, format, args);
}

int attach_trace_uprobes(struct trace_bpf* skel, pid_t pid,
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

/*
 * Send signal to the child process and wait for it to exit.
 * This is necessary to ensure no loss of syscall events.
*/
static void kill_and_wait() {
    // Forward signal to the child process
    int err = kill(pid, SIGTERM);
    if (err) {
        err = errno;
        fprintf(stderr, "failed to terminate child process: %s\n",
                strerror(err));
    }

    // Wait for the child process to exit to ensure no loss of syscall
    // events
    err = waitpid(pid, NULL, 0);
    if (err < 0) {
        err = errno;
        fprintf(stderr, "failed to wait for child process termination: %s\n",
                strerror(err));
    }
}

static void sig_int(int signo) {
    if (filtering_criteria == 'c') {
        // Terminate child process
        kill_and_wait();
    }

    exiting = 1;
}

int main(int argc, char **argv) {
    LIBBPF_OPTS(bpf_object_open_opts, open_opts);
    static const struct argp argp = {
        .options = opts,
        .parser = parse_arg,
        .args_doc = argp_args_doc,
        .doc = argp_program_doc,
    };
    struct trace_bpf *skel = NULL;
    int err;
    time_t time_end;
    uint32_t nof_states;
    char *bin = NULL;
    struct app_policy *policy = NULL;
    uid_t original_uid, original_gid;
    struct bss bss;
    uint32_t zero = 0;

    err = argp_parse(&argp, argc, argv, 0, NULL, NULL);
    if (err)
        goto cleanup;

    libbpf_set_print(libbpf_print_fn);

    skel = trace_bpf__open_opts(&open_opts);
    if (!skel) {
        err = errno;
        fprintf(stderr, "failed to open BPF object: %s\n", strerror(err));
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
        skel->rodata->is_child_process = env.command_starting_idx != 0;
        break;
    }

    // Initialize mode of operation
    skel->rodata->is_stacking = (env.mode == STACKING);

    // Set syscall map size equal to the number of application states
    nof_states = env.num_syms + 1 /* root */;
    err = bpf_map__set_max_entries(skel->maps.state_map, nof_states);
    if (err) {
        err = -err;
        fprintf(stderr, "failed to set syscall map size: %s\n", strerror(err));
        goto cleanup;
    }

    // TODO: Avoid loading unnecessary programs
    err = trace_bpf__load(skel);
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
        bin = argv[env.command_starting_idx];

        // Attach entry point uprobe
        // TODO: Limit attachment to the child process
        err = attach_entry_point_uprobe(
            skel->progs.enable_child_process_tracing,
            -1 /* all pids */,
            bin,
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
    err = attach_trace_uprobes(skel, -1 /* all pids */, env.syms, env.num_syms,
                               (env.mode == STACKING));
    if (err) {
        fprintf(stderr, "failed to attach state transition uprobes\n");
        goto cleanup;
    }

    err = trace_bpf__attach(skel);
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
            err = execvp(argv[env.command_starting_idx],
                         argv + env.command_starting_idx);
            if (err) {
                err = errno;
                fprintf(stderr, "failed to execute command %s: %s\n",
                        argv[env.command_starting_idx], strerror(err));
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

    if (env.duration) {
        time_end = time(NULL) + env.duration;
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
        if (env.duration && time(NULL) > time_end) {
            if (filtering_criteria == 'c') {
                // Terminate child process
                kill_and_wait();
            }

            goto output;
        }
    }

output:
    policy = get_policy(bin, env.mode, env.syms, skel->maps.state_map,
                        nof_states, env.to_reduce);
    if (!policy) {
        err = errno;
        goto cleanup;
    }

    print_policy(policy);
    if (env.output) {
        export_policy(policy, env.output);
    }

cleanup:
    unpin_links(skel->skeleton);
    free(env.syms);
    free_policy(policy);
    trace_bpf__destroy(skel);

    return err;
}
