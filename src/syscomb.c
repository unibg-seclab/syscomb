/*
 * Copyright 2024 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: Apache-2.0
 */

#include <argp.h>
#include <bpf/libbpf.h>
#include <signal.h>
#include <stdlib.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

#include "cli.h"
#include "config.h"
#include "pinning.h"
#include "policy.h"
#include "probes.h"
#include "session.h"
#include "session_mgmt.h"
#include "syscomb.skel.h"
#include "task.h"
#include "utils.h"

static const struct timespec sleep_duration = {
    .tv_sec = 0,
    .tv_nsec = 100 * 1000000
};

static volatile sig_atomic_t exiting = 0;
static bool verbose = false;

static int libbpf_print_fn(enum libbpf_print_level level, const char *format,
                           va_list args) {
    if (level == LIBBPF_DEBUG && !verbose)
        return 0;
    return vfprintf(stderr, format, args);
}

static void sig_int(int signo) {
    exiting = 1;
}

int main(int argc, char **argv) {
    int err;
    struct app_policy *policy = NULL;
    uint32_t nof_states;
    LIBBPF_OPTS(bpf_object_open_opts, open_opts);
    struct syscomb_bpf *skel = NULL;
    uint32_t session_id = 0;
    pid_t pid;
    uid_t original_uid, original_gid;
    struct session session;
    time_t time_end;

    // Initialize CLI arguments
    struct task_t args;
    task_set_defaults(&args);

    // Initialize argp for the syscomb command
    const struct argp argp = {
        .options = NULL,
        .parser = parse_global,
        .args_doc = args_doc_global,
        .doc = doc_global,
    };

    // Parse syscomb arguments and subcommands
    err = argp_parse(&argp, argc, argv, ARGP_IN_ORDER, NULL, &args);
    if (err) {
        goto cleanup;
    }

    // Set global verbose variable
    verbose = args.verbose;

    if (!args.tracing) {
        policy = args.enforce.policy = import_policy(args.enforce.profiles_path);
        if (!policy) {
            fprintf(stderr, "Failed to import policy from %s\n",
                    args.enforce.profiles_path);
            err = -1;
            goto cleanup;
        }
    }

    nof_states = get_nof_states(&args);

    libbpf_set_print(libbpf_print_fn);

    skel = syscomb_bpf__open_opts(&open_opts);
    if (!skel) {
        err = errno;
        fprintf(stderr, "failed to open BPF object: %s\n", strerror(err));
        goto cleanup;
    }

    // Set the number of concurrent session supported
    err = bpf_map__set_max_entries(skel->maps.state_map, 1);
    if (err) {
        err = -err;
        fprintf(stderr, "failed to set syscall map size: %s\n", strerror(err));
        goto cleanup;
    }

    // Avoid automatic loading of unnecessary programs

    if (args.filter_type != TASK_FILTER_COMMAND) {
        // Disable child process tracing program
        bpf_program__set_autoload(skel->progs.enable_child_process_tracing, false);
    }

    if (nof_states == 1 || (args.tracing && args.trace.mode == MODE_STACKING) ||
        (!args.tracing && policy->mode == MODE_STACKING)) {
        // Disable basic state transition program
        bpf_program__set_autoload(skel->progs.trigger_state_transition, false);
    }

    if (nof_states == 1 || (args.tracing && args.trace.mode != MODE_STACKING) ||
        (!args.tracing && policy->mode != MODE_STACKING)) {
        // Disable stacking state transition programs
        bpf_program__set_autoload(skel->progs.trigger_enter_state_transition, false);
        bpf_program__set_autoload(skel->progs.trigger_exit_state_transition, false);
    }

    if (args.tracing || (!args.tracing && args.enforce.action == ACTION_LOG)) {
        // Disable syscall filter override program
        bpf_program__set_autoload(skel->progs.override_syscall_filter, false);
    } else {
        // Disable syscall monitoring program
        bpf_program__set_autoload(skel->progs.monitor_syscall_event, false);
    }

    err = syscomb_bpf__load(skel);
    if (err) {
        err = -err;
        fprintf(stderr, "failed to load BPF object: %s\n", strerror(err));
        goto cleanup;
    }

    // Initialize mode of operation
    err = add_session_info(skel->maps.session_map, session_id, &args);
    if (err) {
        err = -err;
        fprintf(stderr, "failed to add session info: %s\n", strerror(err));
        goto cleanup;
    }

    // Initialize filtering options
    err = add_filter_info(skel, session_id, &args);
    if (err) {
        err = -err;
        goto cleanup;
    }

    // Initialize syscalls map
    err = add_session_states(skel->maps.state_map, session_id, &args);
    if (err) {
        err = -err;
        goto cleanup;
    }

    // Attach state transition uprobes to all processes
    // Unfortunately this is necessary if we want to support state transitions
    // also on child processes of the inital tracee
    err = attach_transition_uprobes(skel, -1 /* all pids */, &args);
    if (err) {
        err = -err;
        goto cleanup;
    }

    err = syscomb_bpf__attach(skel);
    if (err) {
        err = -err;
        fprintf(stderr, "failed to attach BPF programs: %s\n", strerror(err));
        goto cleanup;
    }

    if (!args.tracing && args.enforce.action != ACTION_LOG) {
        // Attach enforce program to error injection functions with proper
        // cookie settings, ensuring the right mapping between error injection
        // function and syscall number
        err = attach_kprobes(skel->progs.override_syscall_filter,
                             &skel->links.override_syscall_filter);
        if (err) {
            fprintf(stderr, "failed to attach program enforcing syscall filters\n");
            goto cleanup;
        }
    }

    err = pin_links(skel);
    if (err) {
        fprintf(stderr, "failed to pin one of the links\n");
        goto cleanup;
    }

    printf("%s...\n", args.tracing ? "Tracing" : "Enforcement");

    if (args.filter_type == TASK_FILTER_COMMAND) {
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
            err = update_session_info(skel->maps.session_map, session_id,
                                      getpid());
            if (err) {
                err = -err;
                fprintf(stderr, "failed to update filter information: %s\n",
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

    if (args.tracing && args.trace.duration) {
        time_end = time(NULL) + args.trace.duration;
    }

    while (!exiting) {
        nanosleep(&sleep_duration, NULL);

        // Lookup global variables
        err = bpf_map__lookup_elem(skel->maps.session_map,
                                   &session_id, sizeof(session_id),
                                   &session, sizeof(session), 0);
        if (err) {
            err = -err;
            fprintf(stderr, "failed to lookup session information: %s\n",
                    strerror(err));
            goto cleanup;
        }

        // Terminate tracing when:
        // - we attached to the target task and all tracee tasks are terminated
        // - we reach the target duration
        if ((session.is_attached && !session.tracee_task_count) ||
            (args.tracing && args.trace.duration && time(NULL) > time_end)) {
            exiting = 1;
        }
    }

    if (args.filter_type == TASK_FILTER_COMMAND) {
        // Terminate child process
        kill_and_wait(pid);
    }

    if (args.tracing) {
        // Export traced policy
        policy = get_session_policy(skel->maps.state_map, session_id, &args);
        if (!policy) {
            err = errno;
            goto cleanup;
        }

        print_policy(policy);
        if (args.trace.output) {
            export_policy(policy, args.trace.output);
        }
    }

cleanup:
    unpin_links(skel);
    syscomb_bpf__destroy(skel);
    free_policy(policy);
    if (args.trace.syms) {
        free(args.trace.syms);
    }

    return err;
}
