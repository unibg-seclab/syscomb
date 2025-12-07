/*
 * Copyright 2024 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: Apache-2.0
 */

#include <argp.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "bss.h"
#include "config.h"
#include "enforce.skel.h"
#include "pinning.h"
#include "policy.h"
#include "probes.h"
#include "utils.h"

const char *argp_program_version = "enforce 0.1";

static const char argp_args_doc[] = "PROFILES_PATH [--] [COMMAND...]";

static const char argp_program_doc[] =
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

static const struct argp_option opts[] = {
    // TODO: After ensuring coverage of all syscalls use errno action by default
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
    int command_starting_idx;
    bool keep_root;
    enum action action;
    int error_code;
    char *profiles_path;
    bool verbose;
} env = { .uid = INVALID_UID, .action = ERRNO };

static error_t parse_arg(int key, char *arg, struct argp_state *state) {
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
        env.action = (enum action)action;
        break;
    case 'e':
        error = get_errno(arg);
        if (error < 0) {
            fprintf(stderr, "Invalid error code %s\n", arg);
            argp_usage(state);
        }
        env.error_code = error;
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
    case ARGP_KEY_ARG:
        if (!env.profiles_path) {
            env.profiles_path = arg;
        } else {
            env.command_starting_idx = state->next - 1;
            state->next = state->argc; /* force argp to stop parsing here */
            filtering_criteria = 'c';
        }
        break;
    case ARGP_KEY_END:
        if (env.profiles_path == NULL) {
            argp_failure(state, 1, 0, "missing required PROFILES_PATH argument");
            return ARGP_ERR_UNKNOWN;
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

int attach_enforce_uprobes(struct enforce_bpf* skel, pid_t pid,
                           struct app_policy *policy) {
    int err = 0;

    if (policy->mode == STACKING) {
        // Attach uprobe implementing stacking state transition of the
        // application
        err = attach_uprobes(skel->progs.trigger_enter_state_transition,
                             skel->progs.trigger_exit_state_transition,
                             pid, policy->paths, policy->syms, policy->offsets,
                             policy->nof_states - 1,
                             &skel->links.trigger_enter_state_transition,
                             &skel->links.trigger_exit_state_transition);
    } else {
        // Attach uprobe implementing seccomp-like state transition of the
        // application
        err = attach_uprobes(skel->progs.trigger_state_transition, NULL, pid,
                             policy->paths, policy->syms, policy->offsets,
                             policy->nof_states - 1,
                             &skel->links.trigger_state_transition, NULL);
    }

    return err;
}

static void sig_int(int signo) {
    int err;

    if (filtering_criteria == 'c') {
        // Forward signal to the child process
        err = kill(pid, SIGTERM);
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
    struct enforce_bpf *skel = NULL;
    int err = 0;
    struct app_policy *policy = NULL;
    uid_t original_uid, original_gid;
    struct bss bss;
    uint32_t zero = 0;

    err = argp_parse(&argp, argc, argv, 0, NULL, NULL);
    if (err)
        goto cleanup;

    policy = import_policy(env.profiles_path);
    if (!policy) {
        fprintf(stderr, "Failed to import policy from %s\n", env.profiles_path);
        err = -1;
        goto cleanup;
    }

    libbpf_set_print(libbpf_print_fn);

    skel = enforce_bpf__open_opts(&open_opts);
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

    // Initialize action and mode of operation
    skel->rodata->action = env.action;
    if (env.action == ERRNO) {
        skel->rodata->error_code = env.error_code ? env.error_code : EPERM;
    }
    skel->rodata->mode = policy->mode;

    // Set syscall map size equal to the number of application states
    err = bpf_map__set_max_entries(skel->maps.state_map, policy->nof_states);
    if (err) {
        err = -err;
        fprintf(stderr, "failed to set syscall map size: %s\n", strerror(err));
        goto cleanup;
    }

    // TODO: Avoid loading unnecessary programs
    err = enforce_bpf__load(skel);
    if (err) {
        err = -err;
        fprintf(stderr, "failed to load BPF object: %s\n", strerror(err));
        goto cleanup;
    }

    // Initialize syscalls map
    err = init_states(skel->maps.state_map, policy);
    if (err) {
        err = -err;
        goto cleanup;
    }

    // Attach program handling the inheritance of the syscall filtering
    skel->links.inherit_state_info = bpf_program__attach_trace(
        skel->progs.inherit_state_info
    );
    if (!skel->links.inherit_state_info) {
        err = errno;
        fprintf(stderr, "failed to attach program handling syscall filters "
                "inheritance: %s\n", strerror(err));
        goto cleanup;
    }

    // Attach program handling termination of the tracee task
    skel->links.decrease_tracee_task_count = bpf_program__attach_trace(
        skel->progs.decrease_tracee_task_count
    );
    if (!skel->links.decrease_tracee_task_count) {
        err = errno;
        fprintf(stderr, "failed to attach program handling tracee task "
                "termination: %s\n", strerror(err));
        goto cleanup;
    }

    if (filtering_criteria == 'c') {
        // Attach entry point uprobe
        // TODO: Limit attachment of program to the child process
        err = attach_entry_point_uprobe(
            skel->progs.enable_child_process_tracing,
            -1 /* all pids */,
            argv[env.command_starting_idx],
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
    err = attach_enforce_uprobes(skel, -1 /* all pids */, policy);
    if (err) {
        fprintf(stderr, "failed to attach state transition uprobes\n");
        goto cleanup;
    }

    switch (env.action) {
        case LOG:
            // Attach logging syscall filter program to the sys_enter tracepoint
            // This is significantly more efficient than using kprobes
            skel->links.audit_syscall_filter = bpf_program__attach_trace(
                skel->progs.audit_syscall_filter
            );
            if (!skel->links.audit_syscall_filter) {
                err = errno;
                fprintf(stderr, "failed to attach program enforcing syscall filters: %s\n",
                        strerror(err));
                goto cleanup;
            }
            break;
        case KILL_PROCESS:
        case KILL_THREAD:
        case ERRNO:
            // Attach enforce program to error injection functions with proper
            // cookie settings, ensuring the right mapping between error injection
            // function and syscall number
            err = attach_kprobes(skel->progs.override_syscall_filter,
                                 &skel->links.override_syscall_filter);
            if (err) {
                fprintf(stderr, "failed to attach program enforcing syscall filters\n");
                goto cleanup;
            }
            break;
    }

    err = pin_links(skel->skeleton);
    if (err) {
        fprintf(stderr, "failed to pin one of the links\n");
        goto cleanup;
    }

    printf("Enforcement...\n");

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

            // Enable enforcement by setting the target task identifier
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
            goto cleanup;
        }
    }

cleanup:
    unpin_links(skel->skeleton);
    enforce_bpf__destroy(skel);
    free_policy(policy);

    return err;
}
