/*
 * Copyright 2025 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#include <unistd.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <blazesym.h>
#include "utils.h"
#include "uprobes.h"

/*
 * Attach generic uprobe/uretprobe program to multiple symbols
*/
int attach_generic_uprobes(struct bpf_program *prog, pid_t pid,
                           char **paths, char **syms, size_t *offsets,
                           size_t cnt, bool is_retprobe,
                           struct bpf_link **link) {
    int err = 0;
    bool done[cnt];
    struct blaze_inspector *inspector = NULL;
    char **curr_syms = NULL;
    uint64_t *cookies = NULL, *curr_offsets = NULL, idx;
    size_t curr_cnt;
    struct blaze_inspect_elf_src src;
    const struct blaze_sym_info *const *syms_info = NULL;

    memset(done, false, cnt * sizeof(bool));

    inspector = blaze_inspector_new();
    if (!inspector) {
        err = blaze_err_last();
        fprintf(stderr, "failed to create inspector: %s\n", blaze_err_str(err));
        goto cleanup;
    }

    for (int i = 0; i < cnt; i++) {
        // Use uprobe multi

        // NOTE: This is attachment mode speeds up loading of the programs and
        // uses only one file descriptor per binary, but is only available from
        // Kernel version v6.6

        if (done[i]) {
            // Skip if path and symbol pair is marked as already done
            continue;
        }

        // Initialize dynamic array
        cookies = malloc(sizeof(uint64_t));
        if (!cookies) {
            fprintf(stderr, "Out-of-memory error during symbol allocation\n");
            err = ENOMEM;
            goto cleanup;
        }
        cookies[0] = i;
        curr_cnt = 1;

        // Mark current path and symbol pair as to skip
        done[i] = true;

        // Retrieve symbols associated with the current binary path
        for (int j = i + 1; j < cnt; j++) {
            if (strcmp(paths[i], paths[j])) {
                // Skip if paths differ
                continue;
            }

            // Extend dynamic arrays
            cookies = realloc(cookies, sizeof(uint64_t) * (curr_cnt + 1));
            if (!cookies) {
                fprintf(stderr, "Out-of-memory error during symbol allocation\n");
                err = ENOMEM;
                goto cleanup;
            }
            cookies[curr_cnt] = j;
            curr_cnt++;

            // Mark current path and symbol pair as to skip
            done[j] = true;
        }

        curr_syms = malloc(curr_cnt * sizeof(char *));
        curr_offsets = malloc(curr_cnt * sizeof(uint64_t));
        if (!curr_syms || !curr_offsets) {
            fprintf(stderr, "Out-of-memory error during symbol allocation\n");
            err = ENOMEM;
            goto cleanup;
        }

        // Initialize ELF source
        src = (struct blaze_inspect_elf_src){
            .type_size = sizeof(src),
            .path = paths[i],
            .debug_syms = true
        };

        for (int j = 0; j < curr_cnt; j++) {
            idx = cookies[j];
            curr_syms[j] = syms[idx];
        }

        // Retrieve symbols with blazesym
        // Blazesym considers both .symtab and .dynsym sections
        // Moreover with debug_syms set it falls back to debug information
        // installed in the /usr/lib/debug and /lib/debug directories
        syms_info = blaze_inspect_syms_elf(inspector, &src,
                                           (const char *const *)curr_syms,
                                           curr_cnt);
        if (!syms_info) {
            err = blaze_err_last();
            fprintf(stderr, "failed inspect symbols: %s\n", blaze_err_str(err));
            goto cleanup;
        }

        for (int j = 0; j < curr_cnt; j++) {
            idx = cookies[j];
            curr_offsets[j] = syms_info[j]->file_offset + offsets[idx];
        }

        LIBBPF_OPTS(bpf_uprobe_multi_opts, opts,
            .offsets = (const uint64_t*)curr_offsets,
            .cookies = (const long long unsigned int *)cookies,
            .cnt = curr_cnt,
            .retprobe = is_retprobe,
        );

        *link = bpf_program__attach_uprobe_multi(prog, pid, paths[i], NULL,
                                                 &opts);
        if (!(*link)) {
            err = errno;
            fprintf(stderr, "failed to attach %s to %s: %s\n",
                    (is_retprobe ? "uretprobes": "uprobes"), paths[i],
                    strerror(err));
            goto cleanup;
        }

        // TODO: Fallback to classic uprobe attachment if uprobe multi fails
        // with invalid argument (requires reverting changes to paths)

        // // Use standard uprobe

        // // Initialize ELF source
        // src = (struct blaze_inspect_elf_src){
        //     .type_size = sizeof(src),
        //     .path = paths[i],
        //     .debug_syms = true
        // };

        // // Retrieve symbols with blazesym
        // // Blazesym considers both .symtab and .dynsym sections
        // // Moreover with debug_syms set it falls back to debug information
        // // installed in the /usr/lib/debug and /lib/debug directories
        // syms_info = blaze_inspect_syms_elf(inspector, &src,
        //                                    (const char *const *)&syms[i], 1);
        // if (!syms_info) {
        //     err = blaze_err_last();
        //     fprintf(stderr, "failed inspect symbols: %s\n", blaze_err_str(err));
        //     goto cleanup;
        // }

        // LIBBPF_OPTS(bpf_uprobe_opts, opts,
        //     .bpf_cookie = i,
        //     .retprobe = is_retprobe,
        // );

        // *link = bpf_program__attach_uprobe_opts(
        //     prog, pid, paths[i], syms_info[i]->file_offset + offsets[i], &opts
        // );
        // if (!(*link)) {
        //     err = errno;
        //     fprintf(stderr, "failed to attach uprobe %s:%s: %s\n", paths[i],
        //             syms[i], strerror(err));
        //     goto cleanup;
        // }

        // Free symbols information
        free(curr_syms);
        free(curr_offsets);
        free(cookies);
        blaze_inspect_syms_free(syms_info);

        // Avoid double free issues
        curr_syms = NULL;
        curr_offsets = cookies = NULL;
        syms_info = NULL;
    }

cleanup:
    free(curr_syms);
    free(curr_offsets);
    free(cookies);
    blaze_inspect_syms_free(syms_info);
    blaze_inspector_free(inspector);

    return err;
}

/*
 * Attach uprobe implementing seccomp-like state transition of the application
*/
int attach_seccomp_uprobes(struct syscalls_bpf* skel, pid_t pid,
                           char **paths, char **syms, size_t *offsets,
                           size_t cnt) {
    return attach_generic_uprobes(skel->progs.trigger_state_transition, pid,
                                  paths, syms, offsets, cnt, false,
                                  &skel->links.trigger_state_transition);
}

/*
 * Attach uprobe implementing stacking state transition of the application
*/
int attach_stacking_uprobes(struct syscalls_bpf* skel, pid_t pid,
                            char **paths, char **syms, size_t *offsets,
                            size_t cnt) {
    int err = 0;

    err = attach_generic_uprobes(skel->progs.trigger_enter_state_transition,
                                 pid, paths, syms, offsets, cnt, false,
                                 &skel->links.trigger_enter_state_transition);
    if (err) {
        return err;
    }

    err = attach_generic_uprobes(skel->progs.trigger_exit_state_transition,
                                 pid, paths, syms, offsets, cnt, true,
                                 &skel->links.trigger_exit_state_transition);

    return err;
}

int attach_uprobes(struct syscalls_bpf* skel, pid_t pid,
                   char **attachment_points, size_t cnt, bool is_stacking) {
    int err = 0;
    char *paths[cnt];
    char *syms[cnt];
    size_t offsets[cnt];

    for (int i = 0; i < cnt; i++) {
        paths[i] = NULL;
    }

    // Split binary paths, symbols, and offsets
    err = get_paths_syms_and_offsets(attachment_points, cnt, paths, syms,
                                     offsets);
    if (err) {
        goto cleanup;
    }

    if (is_stacking) {
        err = attach_stacking_uprobes(skel, pid, paths, syms, offsets, cnt);
        goto cleanup;
    }

    err = attach_seccomp_uprobes(skel, pid, paths, syms, offsets, cnt);

cleanup:
    for (int i = 0; i < cnt; i++) {
        free(paths[i]); // memory allocated by realpath
        free(syms[i]);
    }

    return err;
}

int attach_entry_point_uprobe(struct syscalls_bpf* skel, pid_t pid, char *bin) {
    char *path;
    int err = 0;
    size_t ep;

    path = get_absolute_binary_path(bin);
    if (!path) {
        err = errno;
        fprintf(stderr, "Cannot resolve path %s: %s\n", path, strerror(err));
        goto cleanup;
    }

    err = get_elf_entry_point(path, &ep);
    if (err) {
        fprintf(stderr, "failed to retrieve ELF entry point\n");
        goto cleanup;
    }

    printf("Entry point: 0x%lx\n", ep);

    skel->links.enable_child_process_tracing = bpf_program__attach_uprobe(
        skel->progs.enable_child_process_tracing, false, pid, path, ep
    );
    if (!skel->links.enable_child_process_tracing) {
        err = errno;
        fprintf(stderr, "failed to attach uprobe to %s: %s\n", path,
                strerror(err));
        goto cleanup;
    }

cleanup:
    free(path);

    return err;
}
