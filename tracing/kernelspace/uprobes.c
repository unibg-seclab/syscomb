/*
 * Copyright 2025 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#include <unistd.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include "syscalls.skel.h"
#include "uprobes.h"

/*
 * Get binary paths and symbols from the attachment points
*/
int get_paths_and_syms(char **attachment_points, size_t cnt, char **paths,
                       char **syms) {
    int err;

    // Split binary paths and symbols
    for (int i = 0; i < cnt; i++) {
        // Resolve binary path to an absolute path
        // NOTE: Not strictly necessary, but avoids inefficiencies when
        // referencing the same binary with different paths
        paths[i] = realpath(strtok(attachment_points[i], ":"), NULL);
        if (!paths[i]) {
            err = errno;
            fprintf(stderr, "Cannot resolve path %s: %s\n",
                    attachment_points[i], strerror(err));
            return err;
        }
        syms[i] = strtok(NULL, "");
    }

    return 0;
}

/*
 * Attach generic uprobe/uretprobe program to multiple symbols
*/
int attach_generic_uprobes(struct bpf_program *prog, pid_t pid,
                           char **paths, char **syms, size_t cnt,
                           bool is_retprobe, struct bpf_link **link) {
    int err = 0;
    bool done[cnt];
    char **curr_syms;
    uint64_t *cookies;
    size_t curr_cnt;

    memset(done, false, cnt);

    for (int i = 0; i < cnt; i++) {
        // Use uprobe multi

        // NOTE: This is attachment mode speeds up loading of the programs and
        // uses only one file descriptor per binary, but is only available from
        // Kernel version v6.6

        if (done[i]) {
            // Skip if path and symbol pair is marked as already done
            continue;
        }

        // Initialize dynamic arrays
        curr_syms = malloc(sizeof(char *));
        cookies = malloc(sizeof(uint64_t));
        if (!curr_syms || !cookies) {
            fprintf(stderr, "Out-of-memory error during symbol allocation\n");
            return ENOMEM;
        }
        curr_syms[0] = syms[i];
        cookies[0] = 0;
        curr_cnt = 1;

        // Retrieve symbols associated with the current binary path
        for (int j = i + 1; j < cnt; j++) {
            if (strcmp(paths[i], paths[j])) {
                // Skip if paths differ
                continue;
            }

            // Extend dynamic arrays
            curr_syms = realloc(curr_syms, sizeof(char *) * (curr_cnt + 1));
            cookies = realloc(cookies, sizeof(uint64_t) * (curr_cnt + 1));
            if (!curr_syms || !cookies) {
                fprintf(stderr, "Out-of-memory error during symbol allocation\n");
                return ENOMEM;
            }
            curr_syms[curr_cnt] = syms[j];
            cookies[curr_cnt] = j;
            curr_cnt++;

            // Mark current path and symbol pair as to skip
            done[j] = true;
        }

        LIBBPF_OPTS(bpf_uprobe_multi_opts, opts,
            .syms = (const char **)curr_syms,
            .cookies = (const long long unsigned int *)cookies,
            .cnt = curr_cnt,
            .retprobe = is_retprobe,
        );

        *link = bpf_program__attach_uprobe_multi(prog, pid, paths[i], NULL,
                                                 &opts);

        // Free dynamic arrays
        free(curr_syms);
        free(cookies);

        if (!(*link)) {
            err = errno;
            fprintf(stderr, "failed to attach %s to %s: %s\n",
                    (is_retprobe ? "uretprobes": "uprobes"), paths[i],
                    strerror(err));
            return err;
        }

        // TODO: Fallback to classic uprobe attachment if uprobe multi fails
        // with invalid argument (requires reverting changes to paths)

        // // Use standard uprobe
        // LIBBPF_OPTS(bpf_uprobe_opts, opts,
        //     .func_name = syms[i],
        //     .bpf_cookie = i,
        //     .retprobe = is_retprobe,
        // );

        // *link = bpf_program__attach_uprobe_opts(prog, -1, paths[i],
        //                                         0 /* offset for function */,
        //                                         &opts);
        // if (!(*link)) {
        //     err = errno;
        //     fprintf(stderr, "failed to attach uprobe %s:%s: %s\n", paths[i],
        //             syms[i], strerror(err));
        //     return err;
        // }
    }

    return err;
}

/*
 * Attach uprobe implementing seccomp-like state transition of the application
*/
int attach_seccomp_uprobes(struct syscalls_bpf* skel, pid_t pid,
                           char **attachment_points, size_t cnt) {
    char *paths[cnt];
    char *syms[cnt];
    int err = 0;

    // Split binary paths and symbols
    err = get_paths_and_syms(attachment_points, cnt, paths, syms);
    if (err) {
        goto cleanup;
    }

    err = attach_generic_uprobes(skel->progs.trigger_state_transition, pid,
                                 paths, syms, cnt, false,
                                 &skel->links.trigger_state_transition);

cleanup:
    // Free memory allocated by realpath
    for (int i = 0; i < cnt; i++) {
        free(paths[i]);
    }

    return err;
}

/*
 * Attach uprobe implementing stacking state transition of the application
*/
int attach_stacking_uprobes(struct syscalls_bpf* skel, pid_t pid,
                            char **attachment_points, size_t cnt) {
    char *paths[cnt];
    char *syms[cnt];
    int err = 0;

    // Split binary paths and symbols
    err = get_paths_and_syms(attachment_points, cnt, paths, syms);
    if (err) {
        goto cleanup;
    }

    err = attach_generic_uprobes(skel->progs.trigger_enter_state_transition,
                                 pid, paths, syms, cnt, false,
                                 &skel->links.trigger_enter_state_transition);
    if (err) {
        goto cleanup;
    }

    err = attach_generic_uprobes(skel->progs.trigger_exit_state_transition,
                                 pid, paths, syms, cnt, true,
                                 &skel->links.trigger_exit_state_transition);

cleanup:
    // Free memory allocated by realpath
    for (int i = 0; i < cnt; i++) {
        free(paths[i]);
    }

    return err;
}

int attach_uprobes(struct syscalls_bpf* skel, pid_t pid, char **syms,
                   size_t cnt, bool is_stacking) {
    if (is_stacking) {
        return attach_stacking_uprobes(skel, pid, syms, cnt);
    }

    return attach_seccomp_uprobes(skel, pid, syms, cnt);
}