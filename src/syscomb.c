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
#include "cli.h"
#include "config.h"
#include "pinning.h"
#include "policy.h"
#include "probes.h"
#include "syscomb.skel.h"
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

int attach_enforce_uprobes(struct syscomb_bpf* skel, pid_t pid,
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
    exiting = 1;
}

int main(int argc, char** argv) {
    int err;
    LIBBPF_OPTS(bpf_object_open_opts, open_opts);
    struct syscomb_bpf *skel = NULL;
    uint32_t nof_states;
    pid_t pid;
    uid_t original_uid, original_gid;
    struct bss bss;
    uint32_t zero = 0;
    time_t time_end;
    struct app_policy *policy = NULL;

    // Initialize CLI arguments
    struct cli_args_t args = {
        .pid = -1,
        .tid = -1,
        .uid = INVALID_UID,
        .command_and_args = NULL,
        .filter_type = 0,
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
    if (err) {
        goto cleanup;
    }

    // Set global verbose variable
    verbose = args.verbose;

    if (!args.tracing) {
        policy = import_policy(args.enforce.profiles_path);
        if (!policy) {
            fprintf(stderr, "Failed to import policy from %s\n",
                    args.enforce.profiles_path);
            err = -1;
            goto cleanup;
        }
    }

    libbpf_set_print(libbpf_print_fn);

    skel = syscomb_bpf__open_opts(&open_opts);
    if (!skel) {
        err = errno;
        fprintf(stderr, "failed to open BPF object: %s\n", strerror(err));
        goto cleanup;
    }

    // Initialize filtering options
    // NOTE: Here, we convert user space terminology to kernel space terminology
    switch (args.filter_type) {
    case PID:
        skel->rodata->targ_tgid = args.pid;
        break;
    case TID:
        skel->rodata->targ_pid = args.tid;
        break;
    case UID:
        skel->rodata->targ_uid = args.uid;
        break;
    case COMMAND:
        skel->rodata->is_child_process = args.command_and_args != NULL;

        for (int i = 0; args.command_and_args[i] != NULL; i++) {
            // Just for debugging purposes
            printf("Command and args[%d]: %s\n", i, args.command_and_args[i]);
        }

        break;
    default:
        break;
    }

    // Initialize mode of operation
    skel->rodata->is_tracing = args.tracing;
    if (args.tracing) {
        skel->rodata->is_stacking = (args.trace.mode == STACKING);
    } else {
        skel->rodata->is_stacking = (policy->mode == STACKING);
        skel->rodata->action = args.enforce.action;
        if (args.enforce.action == ERRNO) {
            skel->rodata->error_code = args.enforce.error_code;
        }
    }

    // Set syscall map size equal to the number of application states
    nof_states = args.tracing ? args.trace.num_syms + 1 : policy->nof_states;
    err = bpf_map__set_max_entries(skel->maps.state_map, nof_states);
    if (err) {
        err = -err;
        fprintf(stderr, "failed to set syscall map size: %s\n", strerror(err));
        goto cleanup;
    }

    // Avoid automatic loading of unnecessary programs

    if (args.filter_type != COMMAND) {
        // Disable child process tracing program
        bpf_program__set_autoload(skel->progs.enable_child_process_tracing, false);
    }

    if (nof_states == 1 || (args.tracing && args.trace.mode == STACKING) ||
            (!args.tracing && policy->mode == STACKING)) {
        // Disable basic state transition program
        bpf_program__set_autoload(skel->progs.trigger_state_transition, false);
    }

    if (nof_states == 1 || (args.tracing && args.trace.mode != STACKING) ||
            (!args.tracing && policy->mode != STACKING)) {
        // Disable stacking state transition programs
        bpf_program__set_autoload(skel->progs.trigger_enter_state_transition, false);
        bpf_program__set_autoload(skel->progs.trigger_exit_state_transition, false);
    }

    if (args.tracing || (!args.tracing && args.enforce.action == LOG)) {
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

    // Initialize syscalls map
    if (args.tracing) {
        err = init_empty_states(skel->maps.state_map, nof_states);
    } else {
        err = init_states(skel->maps.state_map, policy);
    }
    if (err) {
        err = -err;
        goto cleanup;
    }

    if (args.filter_type == COMMAND) {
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

    // TODO: Merge attach_trace_uprobes and attach_enforce_uprobes functions

    // Attach state transition uprobes to all processes
    // Unfortunately this is necessary if we want to support state transitions
    // also on child processes of the inital tracee
    if (args.tracing) {
        err = attach_trace_uprobes(skel, -1 /* all pids */, args.trace.syms,
                                   args.trace.num_syms,
                                   (args.trace.mode == STACKING));
    } else {
        err = attach_enforce_uprobes(skel, -1 /* all pids */, policy);
    }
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

    if (!args.tracing && args.enforce.action != LOG) {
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

    if (args.filter_type == COMMAND) {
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

    if (args.tracing && args.trace.duration) {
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

        // Terminate tracing when:
        // - we attached to the target task and all tracee tasks are terminated
        // - we reach the target duration
        if ((bss.is_attached && !bss.tracee_task_count) ||
                (args.tracing && args.trace.duration && time(NULL) > time_end)) {
            exiting = 1;
        }
    }

    if (args.filter_type == COMMAND) {
        // Terminate child process
        kill_and_wait(pid);
    }

    if (args.tracing) {
        // Export traced policy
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
