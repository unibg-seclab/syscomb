/*
 * Copyright 2025 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#include <errno.h>
#include <unistd.h>
#include <bpf/libbpf.h>
#include <bpf/bpf.h>
#include <blazesym.h>
#include "config.h"
#include "hashmap.h"
#include "probes.h"
#include "utils.h"

const char *ERROR_INJECTION_PATH = "/sys/kernel/debug/error_injection/list";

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

int attach_uprobes(struct bpf_program *prog_entry,
                   struct bpf_program *prog_exit, pid_t pid, char **paths,
                   char **syms, size_t *offsets, size_t cnt,
                   struct bpf_link **link_entry, struct bpf_link **link_exit) {
    int err = 0;

    if (prog_entry) {
        err = attach_generic_uprobes(prog_entry, pid, paths, syms, offsets, cnt,
                                     false, link_entry);
        if (err) {
            return err;
        }
    }

    if (prog_exit) {
        err = attach_generic_uprobes(prog_exit, pid, paths, syms, offsets, cnt,
                                     true, link_exit);
    }

    return err;
}

int attach_entry_point_uprobe(struct bpf_program *prog, pid_t pid, char *bin,
                              struct bpf_link **link) {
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

    *link = bpf_program__attach_uprobe(prog, false, pid, path, ep);
    if (!(*link)) {
        err = errno;
        fprintf(stderr, "failed to attach uprobe to %s: %s\n", path,
                strerror(err));
        goto cleanup;
    }

cleanup:
    free(path);

    return err;
}

/*
 * List of kernel symbols supporting error injection primitives
*/
struct Symbols {
    char **syms;
    int n;
};

void free_error_injection_syms(struct Symbols *error_injection_syms) {
    if (error_injection_syms) {
        if (error_injection_syms->syms) {
            for (int i = 0; i < error_injection_syms->n; i++) {
                free(error_injection_syms->syms[i]);
            }
        }

        free(error_injection_syms->syms);
    }

    free(error_injection_syms);
}

/*
 * Get list of kernel symbols supporing error injection primitives
*/
struct Symbols *get_error_injection_syms() {
    FILE *file;
    int err;
    struct HashMap *unique_symbols = NULL;
    char *line = NULL;
    size_t line_len = 0;
    ssize_t read;
    char *symbol_end, *symbol;
    struct Symbols *res = NULL;

    file = fopen(ERROR_INJECTION_PATH, "r");
    if (!file) {
        err = errno;
        fprintf(stderr, "failed to open error injection list from %s: %s\n",
                ERROR_INJECTION_PATH, strerror(err));
        return NULL;
    }

    unique_symbols = hashmap_create();
    if (!unique_symbols) {
        fprintf(stderr, "failed to create hash map for unique symbols\n");
        goto cleanup;
    }

    // Read error injection symbols
    while ((read = getline(&line, &line_len, file)) != -1) {
        if (line[read - 1] == '\n') {
            line[read - 1] = '\0';
        }

        symbol_end = strchr(line, '\t');
        if (!symbol_end || symbol_end == line) {
            fprintf(stderr, "invalid line format: %s\n", line);
            continue;
        }
        *symbol_end = '\0';

        // Ignore non syscall symbols
        if (!strstr(line, "_sys_")) {
            continue;
        }

        hashmap_put(unique_symbols, line, NULL);
    }

    // This symbol does not implement a syscall, moreover we cannot attach
    // kprobes to it
    hashmap_remove(unique_symbols, "__do_sys_ni_syscall");

    // Prepare result structure

    res = malloc(sizeof(*res));
    if (!res) {
        fprintf(stderr, "failed to allocate memory for symbols struct\n");
        goto cleanup;
    }

    res->n = 0;
    res->syms = calloc(unique_symbols->size, sizeof(char*));
    if (!res->syms) {
        fprintf(stderr, "failed to allocate memory for symbols array\n");
        free(res);
        res = NULL;
        goto cleanup;
    }

    // Copy unique symbols to the result array
    for (size_t i = 0; i < unique_symbols->capacity; i++) {
        Node *current = unique_symbols->buckets[i];
        while (current) {
            // Allocate memory for the symbol and copy it
            symbol = strdup(current->key);
            if (!symbol) {
                fprintf(stderr, "failed to allocate memory for symbol %s\n",
                        current->key);
                free_error_injection_syms(res);
                res = NULL;
                goto cleanup;
            }

            // Store the symbol in the result array
            res->syms[res->n++] = symbol;
            current = current->next;
        }
    }

cleanup:
    free(line);
    hashmap_free(unique_symbols);
    fclose(file);
    
    return res;
}

/*
 * Get syscall number from the kernel error injection function symbol name
*/
uint64_t get_syscall_number(const char *symbol) {
    // TODO: Implement mapping from symbol name to syscall number
    return 0;
}

int attach_kprobes(struct bpf_program *prog_enforce,
                   struct bpf_link **link_enforce) {
    struct Symbols *error_injection_syms = NULL;
    uint64_t *cookies = NULL;
    int err = 0;

    error_injection_syms = get_error_injection_syms();
    if (!error_injection_syms) {
        return -1;
    }

    cookies = malloc(sizeof(*cookies) * error_injection_syms->n);
    if (!cookies) {
        fprintf(stderr, "failed to allocate memory for cookies\n");
        err = ENOMEM;
        goto cleanup;
    }

    for (int i = 0; i < error_injection_syms->n; i++) {
        // Map error injection function to syscall number
        cookies[i] = get_syscall_number(error_injection_syms->syms[i]);
        if (cookies[i] == INVALID_SYSCALL) {
            fprintf(stderr, "warning: cannot retrieve syscall number for %s\n",
                    error_injection_syms->syms[i]);
        }

        printf("%s: %ld\n", error_injection_syms->syms[i], cookies[i]);
    }

    // Attach enforce program to error injection functions with proper cookie
    // settings, ensuring the right mapping between error injection function and
    // syscall number

    LIBBPF_OPTS(bpf_kprobe_multi_opts, opts,
        .syms = (const char**)error_injection_syms->syms,
        .cookies = (const long long unsigned int *)cookies,
        .cnt = error_injection_syms->n,
    );

    *link_enforce = bpf_program__attach_kprobe_multi_opts(prog_enforce, NULL, &opts);
    if (!(*link_enforce)) {
        err = errno;
        fprintf(stderr, "failed to attach kprobes: %s\n", strerror(err));
        goto cleanup;
    }

cleanup:
    free_error_injection_syms(error_injection_syms);
    free(cookies);
    return err;
}
