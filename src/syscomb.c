/*
 * Copyright 2024 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: Apache-2.0
 */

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
#include <argp.h>
#include <bpf/libbpf.h>
#include <signal.h>
#include <stdlib.h>
#include <time.h>
#include <unistd.h>

static const struct timespec SLEEP_DURATION = { .tv_sec = 0,
                                                .tv_nsec = CLI_SLEEP_DURATION };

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
    uint32_t nof_states;
    LIBBPF_OPTS(bpf_object_open_opts, open_opts);
    struct syscomb_bpf *skel = NULL;
    struct bpf_link **links = NULL;
    uint32_t session_id = 0;
    pid_t pid;
    uid_t uid;
    gid_t gid;
    int instance;
    time_t time_end;
    struct session session;
    struct app_policy *policy = NULL;

    // Initialize CLI arguments
    struct task_t *args = make_task();
    task_set_defaults(args);

    // Initialize argp for the syscomb command
    const struct argp argp = {
        .options = NULL,
        .parser = parse_global,
        .args_doc = args_doc_global,
        .doc = doc_global,
    };

    // Parse syscomb arguments and subcommands
    err = argp_parse(&argp, argc, argv, ARGP_IN_ORDER, NULL, args);
    if (err) {
        goto cleanup;
    }

    // Set global verbose variable
    verbose = args->verbose;

    // Complete task information (e.g., resolve command and symbol paths)
    err = complete_task_info(args);
    if (err) {
        fprintf(stderr, "failed to complete task information: %s\n",
                strerror(err));
        goto cleanup;
    }

    nof_states = get_nof_states(args);

    libbpf_set_print(libbpf_print_fn);

    skel = syscomb_bpf__open_opts(&open_opts);
    if (!skel) {
        err = errno;
        fprintf(stderr, "failed to open BPF object: %s\n", strerror(err));
        goto cleanup;
    }

    // Set whether tracing/enforcement of existing tasks is disabled
    skel->rodata->disable_existing_task = (args->filter_type == TASK_FILTER_BINARY ||
                                           args->filter_type == TASK_FILTER_CHILD);

    // Set the number of concurrent session supported
    err = bpf_map__set_max_entries(skel->maps.state_map, 1);
    if (err) {
        err = -err;
        fprintf(stderr, "failed to set syscall map size: %s\n", strerror(err));
        goto cleanup;
    }

    // Avoid automatic loading of unnecessary programs

    if (args->filter_type != TASK_FILTER_BINARY &&
        args->filter_type != TASK_FILTER_CHILD) {
        // Do not load child process tracing program
        bpf_program__set_autoload(skel->progs.enable_process_tracing,
                                  false);
    }

    if (args->filter_type != TASK_FILTER_BINARY) {
        // Do not load disable process tracing program
        bpf_program__set_autoload(skel->progs.disable_process_tracing, false);
    }

    if (nof_states == 1 || (args->tracing && args->trace.mode == MODE_STACKING) ||
           (!args->tracing && args->enforce.policy->mode == MODE_STACKING)) {
        // Do not load basic state transition program
        bpf_program__set_autoload(skel->progs.trigger_state_transition, false);
    }

    if (nof_states == 1 || (args->tracing && args->trace.mode != MODE_STACKING) ||
        (!args->tracing && args->enforce.policy->mode != MODE_STACKING)) {
        // Do not load stacking state transition programs
        bpf_program__set_autoload(skel->progs.trigger_enter_state_transition,
                                  false);
        bpf_program__set_autoload(skel->progs.trigger_exit_state_transition,
                                  false);
    }

    if (args->tracing || (!args->tracing && args->enforce.action == ACTION_LOG)) {
        // Do not load syscall filter override program
        bpf_program__set_autoload(skel->progs.handle_syscall_event, false);
    } else {
        // Do not load syscall monitoring program
        bpf_program__set_autoload(skel->progs.monitor_syscall_event, false);
    }

    err = syscomb_bpf__load(skel);
    if (err) {
        err = -err;
        fprintf(stderr, "failed to load BPF object: %s\n", strerror(err));
        goto cleanup;
    }

    links = calloc(UPROBE_NUMBER, sizeof(*links));
    if (!links) {
        err = ENOMEM;
        goto cleanup;
    }

    // Initialize mode of operation
    err = add_session_info(skel->maps.session_map, session_id, args);
    if (err) {
        err = -err;
        fprintf(stderr, "failed to add session info: %s\n", strerror(err));
        goto cleanup;
    }

    // Initialize syscalls map
    err = add_session_states(skel->maps.state_map, session_id, args);
    if (err) {
        err = -err;
        goto cleanup;
    }

    if (args->filter_type == TASK_FILTER_CHILD) {
        // Determine user and group ids for the command runner process
        uid = args->uid != INVALID_UID ? args->uid : get_original_uid();
        gid = args->gid != INVALID_GID ? args->uid : get_original_gid();

        // Spawn a child process, if necessary change its user permissions, and
        // wait for a notification from the parent to start the execution of the
        // command
        pid = setup_command_runner(args->command_and_args, uid, gid);
        if (pid < 0) {
            err = -pid;
            fprintf(stderr, "failed to setup command runner: %s\n",
                    strerror(err));
            goto cleanup;
        }

        // Set filtering id equal to process identifier of the child process
        // This is used by add_filter_info to attach the uprobe only to the
        // child process
        args->id = pid;
    }

    // Initialize filtering options
    err = add_filter_info(skel, session_id, links, args);
    if (err) {
        err = -err;
        goto cleanup;
    }

    // Attach state transition uprobes to all processes
    // Unfortunately this is necessary if we want to support state transitions
    // also on child processes of the inital tracee
    err = attach_transition_uprobes(skel, -1 /* all pids */, session_id, links,
                                    args);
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

    if (!args->tracing && args->enforce.action != ACTION_LOG) {
        // Attach enforce program to error injection functions with proper
        // cookie settings, ensuring the right mapping between error injection
        // function and syscall number
        err = attach_kprobes(skel->progs.handle_syscall_event,
                             &skel->links.handle_syscall_event);
        if (err) {
            err = -err;
            fprintf(stderr,
                    "failed to attach program enforcing syscall filters\n");
            goto cleanup;
        }
    }

    // Pin links saved inside the skeleton
    instance = pin_links(skel);
    if (instance < 0) {
        err = -instance;
        fprintf(stderr, "failed to pin one of the links\n");
        goto cleanup;
    }

    // Pin session-specific links
    err = pin_session_links(skel, instance, session_id, links);
    if (err) {
        err = -err;
        fprintf(stderr, "failed to pin session links\n");
        goto cleanup;
    }

    printf("%s...\n", args->tracing ? "Tracing" : "Enforcement");

    if (args->filter_type == TASK_FILTER_CHILD) {
        // Notify child process to proceed with the execution of the
        // command
        err = kill(pid, SIGUSR1);
        if (err) {
            err = errno;
            fprintf(stderr,
                    "failed to notify command runner process: %s\n",
                    strerror(err));
            goto cleanup;
        }
    }

    if (signal(SIGINT, sig_int) == SIG_ERR) {
        err = errno;
        fprintf(stderr, "failed to set signal handler: %s\n", strerror(err));
        goto cleanup;
    }

    if (args->tracing && args->trace.duration) {
        time_end = time(NULL) + args->trace.duration;
    }

    while (!exiting) {
        nanosleep(&SLEEP_DURATION, NULL);

        // Terminate tracing when we reach the target duration
        if (args->tracing && args->trace.duration && time(NULL) > time_end) {
            exiting = 1;
            continue;
        }

        if (args->filter_type == TASK_FILTER_NONE ||
            args->filter_type == TASK_FILTER_UID ||
            args->filter_type == TASK_FILTER_BINARY) {
            // Skip lookup of the tracee task count for the filtering types not
            // based on specific tasks
            continue;
        }

        // Lookup global variables
        err = bpf_map__lookup_elem(skel->maps.session_map, &session_id,
                                   sizeof(session_id), &session,
                                   sizeof(session), 0);
        if (err) {
            err = -err;
            fprintf(stderr, "failed to lookup session information: %s\n",
                    strerror(err));
            goto cleanup;
        }

        // Terminate tracing when we attached to the target task and all tracee
        // tasks are terminated
        if (session.is_attached && !session.tracee_task_count) {
            exiting = 1;
        }
    }

    if (args->filter_type == TASK_FILTER_CHILD) {
        // Terminate child process
        kill_and_wait_child_process(pid);
    }

    if (args->tracing) {
        // Export traced policy
        policy = get_session_policy(skel->maps.state_map, session_id, args);
        if (!policy) {
            err = errno;
            goto cleanup;
        }

        postprocess_policy(args, policy);
        print_policy(policy);
        if (args->trace.output) {
            export_policy(policy, args->trace.output);
        }
    }

cleanup:
    unpin_session_links(links);
    unpin_links(skel);
    syscomb_bpf__destroy(skel);
    free_policy(policy);
    free(links);
    free_task(args);

    return err;
}
