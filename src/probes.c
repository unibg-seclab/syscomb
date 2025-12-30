/*
 * Copyright 2025 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#include "probes.h"

#include <blazesym.h>
#include <errno.h>
#include <stdio.h>
#include <sys/utsname.h>
#include <unistd.h>

#include "config.h"
#include "hashmap.h"
#include "utils.h"

// Path to the Linux kernel error injection functions
const char *ERROR_INJECTION_PATH = "/sys/kernel/debug/error_injection/list";

// Path to the Linux kernel syscalls headers.
// There MSUT be two %s in the fstring:
// - The first is for the kernel release (e.g., 6.18.2-arch2-1)
// - The second is for the syscall filename (e.g., syscalls_64.h)
const char *HEADERS_FSTRINGS[] = {
    "/usr/lib/modules/%s/build/arch/x86/include/generated/asm/%s", // Arch Linux
    "/usr/src/linux-headers-%s/arch/x86/include/generated/asm/%s", // Ubuntu
};

/*
 * Attach generic uprobe/uretprobe program to multiple symbols
 */
int attach_generic_uprobes(struct bpf_program *prog, pid_t pid,
                           uint32_t session_id, char **paths, char **syms,
                           size_t *offsets, size_t cnt, bool is_retprobe,
                           struct bpf_link **link) {
    int err = 0;
    bool done[cnt];
    struct blaze_inspector *inspector = NULL;
    char **curr_syms = NULL;
    uint64_t *indexes = NULL, *curr_offsets = NULL, *cookies = NULL, idx;
    size_t curr_cnt, func_cnt;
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
        indexes = malloc(sizeof(uint64_t));
        if (!indexes) {
            fprintf(stderr, "Out-of-memory error during symbol allocation\n");
            err = ENOMEM;
            goto cleanup;
        }
        indexes[0] = i;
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
            indexes = realloc(indexes, sizeof(uint64_t) * (curr_cnt + 1));
            if (!indexes) {
                fprintf(stderr,
                        "Out-of-memory error during symbol allocation\n");
                err = ENOMEM;
                goto cleanup;
            }
            indexes[curr_cnt] = j;
            curr_cnt++;

            // Mark current path and symbol pair as to skip
            done[j] = true;
        }

        curr_syms = malloc(curr_cnt * sizeof(char *));
        curr_offsets = malloc(curr_cnt * sizeof(uint64_t));
        cookies = malloc(curr_cnt * sizeof(uint64_t));
        if (!curr_syms || !curr_offsets || !cookies) {
            fprintf(stderr, "Out-of-memory error during symbol allocation\n");
            err = ENOMEM;
            goto cleanup;
        }

        func_cnt = 0;
        for (int j = 0; j < curr_cnt; j++) {
            idx = indexes[j];
            if (!syms[idx] && offsets[idx]) {
                // Skip address
                continue;
            }

            curr_syms[func_cnt] = syms[idx];
            func_cnt++;
        }

        if (func_cnt) {
            // Initialize ELF source
            src = (struct blaze_inspect_elf_src){
                .type_size = sizeof(src),
                .path = paths[i],
                .debug_syms = true
            };

            // Retrieve symbols with blazesym
            // Blazesym considers both .symtab and .dynsym sections
            // Moreover with debug_syms set it falls back to debug information
            // installed in the /usr/lib/debug and /lib/debug directories
            syms_info = blaze_inspect_syms_elf(inspector, &src,
                                               (const char *const *)curr_syms,
                                               func_cnt);
            if (!syms_info) {
                err = blaze_err_last();
                fprintf(stderr, "failed inspect symbols: %s\n",
                        blaze_err_str(err));
                goto cleanup;
            }
        }

        func_cnt = 0;
        for (int j = 0; j < curr_cnt; j++) {
            idx = indexes[j];

            // Encode both session id and index in the cookie
            cookies[j] = (uint64_t)session_id << 32 | (idx + 1 /* root */);

            if (!syms[idx] && offsets[idx]) {
                // Handle address
                curr_offsets[j] = offsets[idx];
            } else {
                // Handle func[+offset]
                if (!syms_info[func_cnt]->file_offset) {
                    fprintf(stderr, "unknown symbol %s:%s+0x%lx\n", paths[i],
                            curr_syms[func_cnt], offsets[idx]);
                    err = EINVAL;
                    goto cleanup;
                }

                curr_offsets[j] = syms_info[func_cnt]->file_offset +
                                  offsets[idx];
                func_cnt++;
            }
        }

        LIBBPF_OPTS(bpf_uprobe_multi_opts, opts,
            .offsets = (const uint64_t *)curr_offsets,
            .cookies = (const long long unsigned int *)cookies,
            .cnt = curr_cnt,
            .retprobe = is_retprobe,
        );

        *link = bpf_program__attach_uprobe_multi(prog, pid, paths[i], NULL,
                                                 &opts);
        if (!(*link)) {
            err = errno;
            fprintf(stderr, "failed to attach %s to %s: %s\n",
                    (is_retprobe ? "uretprobes" : "uprobes"), paths[i],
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
        //     fprintf(stderr, "failed inspect symbols: %s\n",
        //             blaze_err_str(err));
        //     goto cleanup;
        // }

        // LIBBPF_OPTS(bpf_uprobe_opts, opts,
        //     .bpf_cookie = i,
        //     .retprobe = is_retprobe,
        // );

        // *link = bpf_program__attach_uprobe_opts(
        //     prog, pid, paths[i], syms_info[i]->file_offset + offsets[i],
        //     &opts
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
        free(indexes);
        blaze_inspect_syms_free(syms_info);

        // Avoid double free issues
        curr_syms = NULL;
        curr_offsets = NULL;
        cookies = NULL;
        indexes = NULL;
        syms_info = NULL;
    }

cleanup:
    free(curr_syms);
    free(curr_offsets);
    free(cookies);
    free(indexes);
    blaze_inspect_syms_free(syms_info);
    blaze_inspector_free(inspector);

    return err;
}

int attach_uprobes(struct bpf_program *prog_entry,
                   struct bpf_program *prog_exit, pid_t pid,
                   uint32_t session_id, char **paths, char **syms,
                   size_t *offsets, size_t cnt, struct bpf_link **link_entry,
                   struct bpf_link **link_exit) {
    int err = 0;

    if (prog_entry) {
        err = attach_generic_uprobes(prog_entry, pid, session_id, paths, syms,
                                     offsets, cnt, false, link_entry);
        if (err) {
            return err;
        }
    }

    if (prog_exit) {
        err = attach_generic_uprobes(prog_exit, pid, session_id, paths, syms,
                                     offsets, cnt, true, link_exit);
    }

    return err;
}

int attach_transition_uprobes(struct syscomb_bpf *skel, pid_t pid,
                              uint32_t session_id, struct task_t *task) {
    size_t cnt;
    char **paths = NULL, **syms = NULL;
    size_t *offsets = NULL;
    struct bpf_program *entry, *exit;
    struct bpf_link **link_entry, **link_exit;
    int err = 0;

    // Setup paths, symbols, and offsets
    if (task->tracing) {
        cnt = task->trace.num_syms;

        paths = calloc(cnt, sizeof(char *));
        syms = calloc(cnt, sizeof(char *));
        offsets = calloc(cnt, sizeof(size_t));
        if (!paths || !syms || !offsets) {
            err = -errno;
            perror("Error allocating paths, symbols, and offsets");
            goto cleanup;
        }

        // Split binary paths, symbols, and offsets
        err = get_paths_syms_and_offsets(task->trace.syms, cnt, paths, syms,
                                         offsets);
        if (err) {
            err = -err;
            goto cleanup;
        }
    } else if (task->enforce.policy) {
        cnt = task->enforce.policy->nof_states - 1;
        paths = task->enforce.policy->paths;
        syms = task->enforce.policy->syms;
        offsets = task->enforce.policy->offsets;
    } else {
        err = -EINVAL;
        fprintf(stderr, "No policy found for enforcement mode\n");
        goto cleanup;
    }

    // Setup uprobe programs based on the mode of operation
    if (!is_stacking(task)) {
        entry = skel->progs.trigger_state_transition;
        link_entry = &skel->links.trigger_state_transition;
        exit = NULL;
        link_exit = NULL;
    } else {
        entry = skel->progs.trigger_enter_state_transition;
        link_entry = &skel->links.trigger_enter_state_transition;
        exit = skel->progs.trigger_exit_state_transition;
        link_exit = &skel->links.trigger_exit_state_transition;
    }

    err = attach_uprobes(entry, exit, -1 /* all pids */, session_id, paths,
                         syms, offsets, cnt, link_entry, link_exit);
    if (err) {
        fprintf(stderr, "failed to attach transition uprobes: %s\n",
                strerror(err));
        goto cleanup;
    }

cleanup:
    if (task->tracing) {
        for (int i = 0; i < cnt; i++) {
            free(paths[i]); // memory allocated by realpath
            free(syms[i]);
        }

        free(paths);
        free(syms);
        free(offsets);
    }

    return err;
}

int detach_transition_uprobes(struct syscomb_bpf *skel) {
    int err;
    struct bpf_link *link;
    struct bpf_link *links_to_detach[] = {
        skel->links.trigger_state_transition,
        skel->links.trigger_enter_state_transition,
        skel->links.trigger_exit_state_transition,
    };

    for (int i = 0; i < ARRAY_SIZE(links_to_detach); i++) {
        link = links_to_detach[i];
        if (!link) {
            // Skip programs not attached
            continue;
        }

        // Here, we use bpf_link__destroy, since bpf_link__detach is not
        // supported
        err = bpf_link__destroy(link);
        if (err) {
            fprintf(stderr, "failed to destroy transition uprobe: %s\n",
                    strerror(-err));
            return err;
        }
    }

    return 0;
}

int attach_entry_point_uprobe(struct bpf_program *prog, pid_t pid,
                              uint32_t session_id, char *bin,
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

    LIBBPF_OPTS(bpf_uprobe_opts, opts,
        .bpf_cookie = session_id,
        .retprobe = false,
    );

    *link = bpf_program__attach_uprobe_opts(prog, pid, path, ep, &opts);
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
    res->syms = calloc(unique_symbols->size, sizeof(char *));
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
 * Parse a syscalls header file and populate a HashMap with function
 * name -> syscall number.
 * Returns 0 on success, -1 on error
 */
int parse_syscalls_header(const char *arch, const char *path,
                          struct HashMap *map) {
    const char *prefix;
    FILE *file = NULL;
    char *line = NULL;
    size_t line_len = 0;
    ssize_t read;
    char *open_paren, *close_paren, *token, *endptr;
    size_t len;
    uint64_t syscall_nr, *value;

    if (!map) {
        fprintf(stderr, "invalid hashmap\n");
        return -1;
    }

    if (strcmp(arch, "i386") == 0) {
        prefix = "__ia32_";
    } else if (strcmp(arch, "x86_64") == 0) {
        prefix = "__x64_";
    } else {
        fprintf(stderr, "unsupported architecture: %s\n", arch);
        return -1;
    }

    file = fopen(path, "r");
    if (!file) {
        fprintf(stderr, "failed to open syscalls header: %s\n", path);
        return -1;
    }

    // Parse syscall headers line in the form: __SYSCALL(<num>, <name>, ...)
    while ((read = getline(&line, &line_len, file)) != -1) {
        if (line[read - 1] == '\n') {
            line[read - 1] = '\0';
        }

        // Parse line to extract syscall number and function name
        // __SYSCALL(<num>, <name>, ...)

        open_paren = strchr(line, '(');
        if (!open_paren)
            continue;
        close_paren = strchr(open_paren, ')');
        if (!close_paren)
            continue;
        *close_paren = '\0';

        // Parse syscall number
        token = strtok(open_paren + 1 /* skip open parenthesis */, ", ");
        if (!token)
            continue;
        errno = 0;
        syscall_nr = strtol(token, &endptr, 10);
        if (endptr == token || *endptr != '\0' || errno)
            continue;

        // Parse function names
        while ((token = strtok(NULL, ", ")) != NULL) {
            // Add both __do_ and prefix functions
            const char *prefixes[] = { "__do_", prefix };
            for (int i = 0; i < 2; i++) {
                len = strlen(prefixes[i]) + strlen(token) + 1;
                char func[len];
                snprintf(func, len, "%s%s", prefixes[i], token);

                value = hashmap_get(map, func);
                if (!value) {
                    // Add new key value pair to the map
                    value = malloc(sizeof(uint64_t));
                    if (!value) {
                        fprintf(stderr, "cannot allocate syscall numbers\n");
                        fclose(file);
                        return -1;
                    }

                    hashmap_put(map, func, value);
                }

                // Update syscall number
                *value = syscall_nr;
            }
        }
    }
    fclose(file);
    return 0;
}

/*
 * Get syscall number from the kernel error injection function symbol name
 */
uint64_t get_syscall_number(HashMap *map, const char *symbol) {
    uint64_t *value = hashmap_get(map, symbol);
    return value ? *value : INVALID_SYSCALL;
}

int attach_kprobes(struct bpf_program *prog_enforce,
                   struct bpf_link **link_enforce) {
    struct HashMap *func_to_syscall = NULL;
    struct utsname kernel;
    struct Symbols *error_injection_syms = NULL;
    uint64_t *cookies = NULL;
    int err = 0;

    // NOTE: At the moment we only support the tracing and enforcement of
    // syscall filters on the x86_64 architecture
    const char *arch[] = { /* "i386", */ "x86_64" };
    const char *filenames[] = { /* "syscalls_32.h", */ "syscalls_64.h" };

    func_to_syscall = hashmap_create();
    if (!func_to_syscall) {
        fprintf(stderr, "failed to create hashmap for syscall numbers\n");
        return -1;
    }

    // Get kernel version
    if (uname(&kernel)) {
        err = -errno;
        perror("failed to get kernel version");
        goto cleanup;
    }

    bool found = false;

    char *header = NULL;

    // Parse syscalls headers for the x86_64 architecture
    for (int i = 0; i < ARRAY_SIZE(HEADERS_FSTRINGS); i++) {
        const char *fstring = HEADERS_FSTRINGS[i];

        for (int j = 0; j < ARRAY_SIZE(arch); j++) {
            size_t len = strlen(fstring) - 4 /* two %s in fstring*/
                         + strlen(kernel.release) + strlen(filenames[j]) +
                         1 /* null terminator */;

            header = realloc(header, len);
            snprintf(header, len, fstring, kernel.release, filenames[j]);

            if (access(header, F_OK))
                continue; // File not found, check the next

            found = true;
            err = parse_syscalls_header(arch[j], header, func_to_syscall);
            if (err) {
                fprintf(stderr, "failed to parse system call header %s",
                        header);
                free(header);
                goto cleanup;
            }

            break;
        }
    }

    free(header);
    if (!found) {
        err = -1;
        fprintf(stderr, "failed to find a syscall header\n");
        goto cleanup;
    }

    error_injection_syms = get_error_injection_syms();
    if (!error_injection_syms) {
        err = -1;
        goto cleanup;
    }

    cookies = malloc(sizeof(*cookies) * error_injection_syms->n);
    if (!cookies) {
        err = -errno;
        perror("failed to allocate memory for cookies");
        goto cleanup;
    }

    for (int i = 0; i < error_injection_syms->n; i++) {
        // Map error injection function to syscall number
        cookies[i] = get_syscall_number(func_to_syscall,
                                        error_injection_syms->syms[i]);
        // if (cookies[i] == INVALID_SYSCALL) {
        //     fprintf(stderr, "warning: cannot retrieve syscall number for "
        //             "%s\n", error_injection_syms->syms[i]);
        // }
    }

    // Attach enforce program to error injection functions with proper cookie
    // settings, ensuring the right mapping between error injection function and
    // syscall number

    LIBBPF_OPTS(bpf_kprobe_multi_opts, opts,
                .syms = (const char **)error_injection_syms->syms,
                .cookies = (const long long unsigned int *)cookies,
                .cnt = error_injection_syms->n, );

    *link_enforce = bpf_program__attach_kprobe_multi_opts(prog_enforce, NULL,
                                                          &opts);
    if (!(*link_enforce)) {
        err = -errno;
        perror("failed to attach kprobes");
        goto cleanup;
    }

cleanup:
    hashmap_free(func_to_syscall);
    free_error_injection_syms(error_injection_syms);
    free(cookies);
    return err;
}
