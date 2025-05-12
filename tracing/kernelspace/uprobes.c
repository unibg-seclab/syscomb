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
 * Attach generic uprobe/uretprobe program to multiple symbols
*/
int attach_generic_uprobes(struct bpf_program *prog, pid_t pid, char **syms,
                           size_t cnt, bool is_retprobe,
                           struct bpf_link **link) {
    int err = 0;
    char *paths[cnt];
    char *actual_syms[cnt];
    char **curr_syms;
    uint64_t *cookies;
    size_t curr_cnt;

    // Split binary paths and symbols
    for (int i = 0; i < cnt; i++) {
        // Resolve binary path to an absolute path
        // NOTE: Not strictly necessary, but avoids inefficiencies when
        // referencing the same binary with different paths
        paths[i] = realpath(strtok(syms[i], ":"), NULL);
        if (!paths[i]) {
            err = errno;
            fprintf(stderr, "Cannot resolve path %s: %s\n", syms[i],
                    strerror(err));
            goto cleanup;
        }
        actual_syms[i] = strtok(NULL, "");
    }

    for (int i = 0; i < cnt; i++) {
        // Use uprobe multi

        // NOTE: This is attachment mode speeds up loading of the programs and
        // uses only one file descriptor per binary, but is only available from
        // Kernel version v6.6

        if (!paths[i]) {
            // Skip if path is NULL
            continue;
        }

        // Initialize dynamic arrays
        curr_syms = malloc(sizeof(char *));
        cookies = malloc(sizeof(uint64_t));
        if (!curr_syms || !cookies) {
            fprintf(stderr, "Out-of-memory error during symbol allocation\n");
            return ENOMEM;
        }
        curr_syms[0] = actual_syms[i];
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
            curr_syms[curr_cnt] = actual_syms[j];
            cookies[curr_cnt] = j;
            curr_cnt++;

            // Mark current path and symbol pair as to skip
            free(paths[j]);
            paths[j] = NULL;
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
            fprintf(stderr, "failed to attach uprobes to %s: %s\n", paths[i],
                    strerror(err));
            goto cleanup;
        }

        // TODO: Fallback to classic uprobe attachment if uprobe multi fails
        // with invalid argument (requires reverting changes to paths)

        // // Use standard uprobe
        // LIBBPF_OPTS(bpf_uprobe_opts, opts,
        //     .func_name = actual_syms[i],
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

cleanup:
    // Free memory allocated by realpath
    for (int i = 0; i < cnt; i++) {
        free(paths[i]);
    }

    return err;
}

int attach_uprobes(struct syscalls_bpf* skel, pid_t pid, char **syms,
                   size_t cnt) {
    return attach_generic_uprobes(skel->progs.trigger_state_transition, pid,
                                  syms, cnt, false,
                                  &skel->links.trigger_state_transition);
}