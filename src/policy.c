/*
 * Copyright 2025 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#include <bpf/bpf.h>
#include <cJSON/cJSON.h>
#include <elf.h>
#include <errno.h>
#include <seccomp.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#include "policy.h"
#include "task.h"
#include "utils.h"

const char *SYSCOMB_ELF_SECTION_NAME = ".syscomb";

const char *ACTION_NAMES[] = {
    "log", "kill-process", "kill-thread", "errno", NULL
};

/*
 * Linux kernel error codes supported for the errno action
 * From include/uapi/asm-generic/errno-base.h and
 * include/uapi/asm-generic/errno.h
 */
const char *ERROR_NAMES[] = {
    "EPERM", "ENOENT", "ESRCH", "EINTR", "EIO", "ENXIO", "E2BIG", "ENOEXEC",
    "EBADF", "ECHILD", "EAGAIN", "ENOMEM", "EACCES", "EFAULT", "ENOTBLK",
    "EBUSY", "EEXIST", "EXDEV", "ENODEV", "ENOTDIR", "EISDIR", "EINVAL",
    "ENFILE", "EMFILE", "ENOTTY", "ETXTBSY", "EFBIG", "ENOSPC", "ESPIPE",
    "EROFS", "EMLINK", "EPIPE", "EDOM", "ERANGE", "EDEADLK", "ENAMETOOLONG",
    "ENOLCK", "ENOSYS", "ENOTEMPTY", "ELOOP", "EWOULDBLOCK", "ENOMSG", "EIDRM",
    "ECHRNG", "EL2NSYNC", "EL3HLT", "EL3RST", "ELNRNG", "EUNATCH", "ENOCSI",
    "EL2HLT", "EBADE", "EBADR", "EXFULL", "ENOANO", "EBADRQC", "EBADSLT",
    "EDEADLOCK", "EBFONT", "ENOSTR", "ENODATA", "ETIME", "ENOSR", "ENONET",
    "ENOPKG", "EREMOTE", "ENOLINK", "EADV", "ESRMNT", "ECOMM", "EPROTO",
    "EMULTIHOP", "EDOTDOT", "EBADMSG", "EOVERFLOW", "ENOTUNIQ", "EBADFD",
    "EREMCHG", "ELIBACC", "ELIBBAD", "ELIBSCN", "ELIBMAX", "ELIBEXEC", "EILSEQ",
    "ERESTART", "ESTRPIPE", "EUSERS", "ENOTSOCK", "EDESTADDRREQ", "EMSGSIZE",
    "EPROTOTYPE", "ENOPROTOOPT", "EPROTONOSUPPORT", "ESOCKTNOSUPPORT",
    "EOPNOTSUPP", "EPFNOSUPPORT", "EAFNOSUPPORT", "EADDRINUSE", "EADDRNOTAVAIL",
    "ENETDOWN", "ENETUNREACH", "ENETRESET", "ECONNABORTED", "ECONNRESET",
    "ENOBUFS", "EISCONN", "ENOTCONN", "ESHUTDOWN", "ETOOMANYREFS", "ETIMEDOUT",
    "ECONNREFUSED", "EHOSTDOWN", "EHOSTUNREACH", "EALREADY", "EINPROGRESS",
    "ESTALE", "EUCLEAN", "ENOTNAM", "ENAVAIL", "EISNAM", "EREMOTEIO", "EDQUOT",
    "ENOMEDIUM", "EMEDIUMTYPE", "ECANCELED", "ENOKEY", "EKEYEXPIRED",
    "EKEYREVOKED", "EKEYREJECTED", "EOWNERDEAD", "ENOTRECOVERABLE", "ERFKILL",
    "EHWPOISON", NULL
};

const char *MODE_NAMES[] = { "seccomp", "phasing", "stacking", NULL };

int find(const char *strs[], char *str) {
    int i = 0;

    while (strs[i]) {
        if (!strncasecmp(str, strs[i], strlen(strs[i]) + 1)) {
            return i;
        }

        i++;
    }

    return -1;
}

int get_action(char *str) {
    return find(ACTION_NAMES, str);
}

int get_errno(char *str) {
    size_t index;
    index = find(ERROR_NAMES, str);
    return index != -1 ? index + 1 : -1;
}

int get_mode(char *str) {
    return find(MODE_NAMES, str);
}

int init_empty_states(int inner_state_map_fd, uint32_t num) {
    struct app_state empty_state;
    uint32_t state_id;
    int err;

    memset(&empty_state, 0, sizeof(empty_state));

    for (state_id = 0; state_id < num; state_id++) {
        err = bpf_map_update_elem(inner_state_map_fd, &state_id, &empty_state,
                                  0);
        if (err) {
            fprintf(stderr, "failed to initialize syscalls map: %s\n",
                    strerror(-err));
            return err;
        }
    }

    return 0;
}

int init_states(int inner_state_map_fd, struct app_policy *policy) {
    struct app_state *curr_state;
    uint32_t state_id;
    int err;

    if (!policy) {
        err = EINVAL;
        fprintf(stderr, "cannot initialize states with null policy: %s\n",
                strerror(err));
        return -err;
    }

    for (state_id = 0; state_id < policy->nof_states; state_id++) {
        curr_state = &policy->states[state_id];
        err = bpf_map_update_elem(inner_state_map_fd, &state_id, curr_state, 0);
        if (err) {
            fprintf(stderr, "failed to initialize syscalls map: %s\n",
                    strerror(-err));
            return err;
        }
    }

    return 0;
}

int get_states(int inner_map_fd, struct app_state *states, uint32_t num) {
    uint32_t state_id;
    int err;

    for (state_id = 0; state_id < num; state_id++) {
        err = bpf_map_lookup_elem(inner_map_fd, &state_id, &states[state_id]);
        if (err) {
            fprintf(stderr, "failed to lookup element with key = %d: %s\n",
                    state_id, strerror(-err));
            return -err;
        }
    }

    return 0;
}

/*
 * Retrieve reachable states within the state graph
 */
void get_unreachable_states(struct app_state *states, uint32_t nof_states,
                            bool *unreachable_states) {
    uint32_t queue[nof_states], n;
    uint32_t curr_state, next_state;

    memset(unreachable_states, true, nof_states * sizeof(*unreachable_states));
    queue[0] = 0;
    n = 1;

    while (n) {
        curr_state = queue[--n];
        unreachable_states[curr_state] = false;
        for (next_state = 0; next_state < nof_states; next_state++) {
            if (states[curr_state].next[next_state] &&
                unreachable_states[next_state]) {
                queue[n++] = next_state;
            }
        }
    }
}

/*
 * Retrieve unnecessary states i.e., policy having all predecessors
 * with their same syscall profile
 */
void get_unnecessary_states(struct app_state *states, uint32_t nof_states,
                            bool *unnecessary_states) {
    uint32_t curr_state_id, prev_state_id;
    uint8_t *curr_syscalls, *prev_syscalls;

    memset(unnecessary_states, true, nof_states * sizeof(*unnecessary_states));

    // The root state is always necessary
    unnecessary_states[0] = false;

    for (curr_state_id = 0; curr_state_id < nof_states; curr_state_id++) {
        curr_syscalls = states[curr_state_id].syscalls;
        for (prev_state_id = 0; prev_state_id < nof_states; prev_state_id++) {
            prev_syscalls = states[prev_state_id].syscalls;
            if (states[prev_state_id].next[curr_state_id] &&
                memcmp(prev_syscalls, curr_syscalls, NOF_SYSCALLS)) {
                unnecessary_states[curr_state_id] = false;
                break;
            }
        }
    }
}

/*
 * Update outgoing edges of all previous states of an
 * unnecessary state:
 * - remove edge to unnecessary state
 * - backpropagate outgoing edges of the unncessary state to the
 *   previous states
 */
void update_outgoing_edges(struct app_policy *policy, uint32_t curr) {
    uint32_t nof_states = policy->nof_states;

    for (uint32_t prev = 0; prev < nof_states; prev++) {
        if (policy->states[prev].next[curr]) {
            // Remove edge from j to i
            policy->states[prev].next[curr] = false;

            // Backpropagate outgoing edges of i to outgoing edges of j
            for (uint32_t k = 0; k < nof_states; k++) {
                policy->states[prev].next[k] |= policy->states[curr].next[k];
            }
        }
    }
}

/*
 * Prune states preserving the consistency of the policy
 */
void prune_states(struct app_policy *policy,
                  void (*get_states_to_prune)(struct app_state *, uint32_t,
                                              bool *),
                  const char *msg,
                  void (*update_outgoing_edges)(struct app_policy *, uint32_t),
                  bool to_reduce) {
    uint32_t nof_states = policy->nof_states, skip, i, j;
    bool to_prune[nof_states];
    struct app_probe *probe;

    get_states_to_prune(policy->states, policy->nof_states, to_prune);

    skip = 0;
    for (i = 1 /* skip root state */; i < policy->nof_states; i++) {
        if (to_prune[i]) {
            probe = &policy->probes[i - 1];
            fprintf(stderr, msg, probe->path, probe->symbol, probe->offset);

            if (to_reduce) {
                if (update_outgoing_edges) {
                    update_outgoing_edges(policy, i);
                }

                free(probe->path);
                free(probe->symbol);
            }

            skip++;
        } else if (to_reduce && skip) {
            // Shift current state information
            policy->probes[i - skip - 1] = policy->probes[i - 1];
            policy->states[i - skip] = policy->states[i];
            // Update next state information according to the new identifier
            for (j = 0; j < policy->nof_states; j++) {
                policy->states[j].next[i - skip] = policy->states[j].next[i];
            }
        }
    }

    if (to_reduce && skip) {
        policy->probes = reallocarray(policy->probes,
                                      policy->nof_states - skip - 1,
                                      sizeof(*policy->probes));
        policy->nof_states -= skip;
    }
}

/*
 * Step propagating the set of necessary syscall from the current syscall
 * profile to the previous one
 */
void backpropagation(uint8_t *prev, uint8_t *curr) {
    for (int i = 0; i < NOF_SYSCALLS; i++) {
        prev[i] |= curr[i];
    }
}

/*
 * Depth-first search (DFS) algorithm to traverse the state graph
 * and collect the states in reverse topological order
 */
void dfs(uint32_t v, uint32_t n, bool adj[n][n], bool *visited,
         uint32_t *output, uint32_t *output_size) {
    visited[v] = true;
    for (uint32_t i = 0; i < n; i++)
        if (adj[v][i] && !visited[i])
            dfs(i, n, adj, visited, output, output_size);
    output[(*output_size)++] = v;
}

/*
 * Flow-based backpropagation of syscall profiles
 */
void flow_based_backpropagation(struct app_state *states, uint32_t num) {
    uint32_t state_id, next_state_id, tmp;
    bool adj[num][num], visited[num];
    uint32_t stack[num], stack_size = 0, component[num], component_size;
    uint32_t roots[num];
    uint8_t syscalls[NOF_SYSCALLS];

    // Initialize the reversed adjacency list of the state graph
    for (state_id = 0; state_id < num; state_id++)
        for (next_state_id = 0; next_state_id < num; next_state_id++)
            adj[next_state_id][state_id] = states[state_id].next[next_state_id];

    // Find strongly connected components using Kosaraju's algorithm

    // First series of depth first searches
    memset(visited, false, sizeof(visited));
    for (state_id = 0; state_id < num; state_id++)
        if (!visited[state_id])
            dfs(state_id, num, adj, visited, stack, &stack_size);

    // Initialize the adjacency list of the state graph
    for (state_id = 0; state_id < num; state_id++)
        for (next_state_id = 0; next_state_id < state_id; next_state_id++) {
            tmp = adj[state_id][next_state_id];
            adj[state_id][next_state_id] = adj[next_state_id][state_id];
            adj[next_state_id][state_id] = tmp;
        }

    // Second series of depth first searches on the reversed graph thus
    // producing the strongly connected components in reverse topological order
    memset(visited, false, sizeof(visited));
    memset(roots, 0, sizeof(visited));
    while (stack_size > 0) {
        state_id = stack[--stack_size];
        if (!visited[state_id]) {
            component_size = 0;
            dfs(state_id, num, adj, visited, component, &component_size);

            // Identify states belonging to the same strongly connected
            // component
            for (uint32_t i = 0; i < component_size; i++)
                roots[component[i]] = component[0];

            // Merge syscall profiles of states belonging to the same
            // connected component
            memset(syscalls, 0, sizeof(syscalls));
            for (uint32_t i = 0; i < component_size; i++)
                backpropagation(syscalls, states[component[i]].syscalls);

            // Set syscall profiles of states belonging to the same connected
            // component to the merged syscall profile
            for (uint32_t i = 0; i < component_size; i++)
                memcpy(states[component[i]].syscalls, syscalls, NOF_SYSCALLS);

            // Backpropagate the merged syscall profile to all previous states
            for (uint32_t i = 0; i < component_size; i++)
                for (state_id = 0; state_id < num; state_id++)
                    if (adj[state_id][component[i]] &&
                        roots[state_id] != component[0])
                        backpropagation(states[state_id].syscalls, syscalls);
        }
    }
}

struct app_policy *get_policy(struct task_t *task, int inner_map_fd) {
    struct app_policy *policy;
    uint32_t nof_states = get_nof_states(task);
    uint32_t nof_syms = nof_states - 1 /* root */;
    int err;

    policy = malloc(sizeof(*policy));
    if (!policy) {
        fprintf(stderr, "Out-of-memory error during policy allocation\n");
        return NULL;
    }

    policy->bin = task->command_and_args ? strdup(task->command_and_args[0]) : NULL;
    policy->mode = task->trace.mode;
    policy->nof_states = nof_states;

    policy->probes = calloc(nof_syms, sizeof(*policy->probes));
    policy->states = malloc(sizeof(*policy->states) * nof_states);
    if (!policy->probes || !policy->states) {
        fprintf(stderr, "Out-of-memory error during policy allocation\n");
        free_policy(policy);
        return NULL;
    }

    // Set attachment probes information
    for (uint32_t i = 0; i < nof_syms; i++) {
        policy->probes[i].path = strdup(task->trace.probes[i].path);
        policy->probes[i].symbol = strdup(task->trace.probes[i].symbol);
        policy->probes[i].offset = task->trace.probes[i].offset;
    }

    // Retrieve syscall profiles and control-flow information
    err = get_states(inner_map_fd, policy->states, nof_states);
    if (err) {
        free_policy(policy);
        return NULL;
    }

    return policy;
}

void postprocess_policy(struct task_t *task, struct app_policy *policy) {
    // Warn about the existance of unreachable states and, if required,
    // prune them
    prune_states(policy, get_unreachable_states,
                 "WARNING: %s:%s+0x%lx has never been reached\n", NULL,
                 task->trace.to_reduce);

    // Update syscall profiles with the use of backpropagation
    if (task->trace.mode == MODE_SECCOMP) {
        flow_based_backpropagation(policy->states, policy->nof_states);
    }

    // Warn about the existance of unnecessary states and, if required,
    // prune them
    prune_states(policy, get_unnecessary_states,
                 "INFO: %s:%s+0x%lx is not necessary\n", update_outgoing_edges,
                 task->trace.to_reduce);
}

void print_policy(struct app_policy *policy) {
    struct app_state *states;
    uint32_t num;
    uint32_t arch, state_id, syscall_num, next_state_id;
    struct app_probe *probe;
    char *syscall_name;

    // Handle null policy
    if (!policy) {
        printf("(null)\n");
        return;
    }

    states = policy->states;
    num = policy->nof_states;

    // Retrieve current architecture token
    arch = seccomp_arch_native();

    printf("Binary: %s\n", policy->bin);
    printf("Mode: %s\n", MODE_NAMES[policy->mode]);

    // Print syscall profiles
    printf("Syscall profiles:\n");
    for (state_id = 0; state_id < num; state_id++) {
        // Print state identifier and attachment point information when
        // available
        if (!state_id) {
            printf("%d: ", state_id);
        } else {
            probe = &policy->probes[state_id - 1];
            printf("%d (%s:", state_id, probe->path);
            if (probe->symbol) {
                printf("%s", probe->symbol);
            }
            if (probe->symbol && probe->offset) {
                printf("+");
            }
            if (probe->offset) {
                printf("0x%lx", probe->offset);
            }
            printf("): ");
        }

        // Print allowed syscalls
        for (syscall_num = 0; syscall_num < NOF_SYSCALLS; syscall_num++) {
            if (states[state_id].syscalls[syscall_num]) {
                syscall_name = seccomp_syscall_resolve_num_arch(arch,
                                                                syscall_num);
                if (!syscall_name) {
                    // Fallback to the use of the syscall number
                    printf("%d ", syscall_num);
                } else {
                    printf("%s ", syscall_name);
                }
                free(syscall_name);
            }
        }

        printf("\n");
    }

    // Print control-flow integrity information when necessary for integrity
    // check during enforcement
    printf("Flows:\n");
    for (state_id = 0; state_id < num; state_id++) {
        printf("%d: ", state_id);
        for (next_state_id = 0; next_state_id < num; next_state_id++) {
            if (states[state_id].next[next_state_id]) {
                printf("%d ", next_state_id);
            }
        }
        printf("\n");
    }
}

struct app_policy *parse_policy(char *json, bool verbose) {
    if (json == NULL) {
        errno = EINVAL;
        perror("Cannot parse NULL json string");
        return NULL;
    }

    int mode;
    cJSON *policy = NULL, *binary, *mode_node, *states, *state, *id, *probe;
    cJSON *path, *addr, *symbol, *offset, *syscalls, *syscall, *nexts, *next;
    uint32_t nof_states, syscall_num;
    bool *ids = NULL;
    struct app_policy *app_policy = NULL, *ret = NULL;
    struct app_probe *app_probe = NULL;
    struct app_state *app_state = NULL;

    policy = cJSON_Parse(json);
    if (!policy) {
        fprintf(stderr, "failed to parse JSON profiles\n");
        goto cleanup;
    }

    // Init app policy struct
    app_policy = calloc(1, sizeof(*app_policy));

    binary = cJSON_GetObjectItemCaseSensitive(policy, "binary");
    if (binary /* optional */) {
        if (!cJSON_IsString(binary)) {
            fprintf(stderr, "invalid binary\n");
            goto cleanup;
        }

        app_policy->bin = strdup(binary->valuestring);
    }

    mode_node = cJSON_GetObjectItemCaseSensitive(policy, "mode");
    if (!cJSON_IsString(mode_node)) {
        fprintf(stderr, "missing/invalid mode\n");
        goto cleanup;
    }
    mode = get_mode(mode_node->valuestring);
    if (mode < 0) {
        fprintf(stderr, "invalid mode: %s\n", mode_node->valuestring);
        goto cleanup;
    }
    app_policy->mode = (enum mode)mode;

    states = cJSON_GetObjectItemCaseSensitive(policy, "states");
    if (!states) {
        fprintf(stderr, "missing states\n");
        goto cleanup;
    }

    nof_states = cJSON_GetArraySize(states);
    if (!nof_states) {
        fprintf(stderr, "empty list of states\n");
        goto cleanup;
    }
    app_policy->nof_states = nof_states;

    // Init bitmap-like array to keep track of available state ids
    ids = calloc(nof_states, sizeof(*ids));

    // Init app policy struct fields
    app_policy->probes = calloc(nof_states - 1, sizeof(*app_policy->probes));
    app_policy->states = calloc(nof_states, sizeof(*app_policy->states));

    cJSON_ArrayForEach(state, states) {
        id = cJSON_GetObjectItemCaseSensitive(state, "id");
        if (!cJSON_IsNumber(id) || id->valueint < 0 ||
            id->valueint > nof_states - 1) {
            fprintf(stderr, "missing/invalid state id value\n");
            goto cleanup;
        }

        if (ids[id->valueint]) {
            fprintf(stderr, "multiple entry for state id %d\n", id->valueint);
            goto cleanup;
        }

        // Mark presence of the given state id
        ids[id->valueint] = true;

        probe = cJSON_GetObjectItemCaseSensitive(state, "probe");
        if (!id->valueint) {
            // Warn about ignored probe in root state
            if (probe) {
                fprintf(stderr, "ignored probe in state %d\n", id->valueint);
            }
        } else {
            // Error out due to missing mandatory probe
            if (!probe) {
                fprintf(stderr, "missing probe in state %d\n", id->valueint);
                goto cleanup;
            }

            app_probe = &app_policy->probes[id->valueint - 1];

            path = cJSON_GetObjectItemCaseSensitive(probe, "path");
            if (!cJSON_IsString(path)) {
                fprintf(stderr, "missing path in probe of state %d\n",
                        id->valueint);
                goto cleanup;
            }
            app_probe->path = strdup(path->valuestring);

            if ((addr = cJSON_GetObjectItemCaseSensitive(probe, "address"))) {
                // Handle address probes
                if (!cJSON_IsString(addr)) {
                    fprintf(stderr, "invalid address in probe of state %d\n",
                            id->valueint);
                    goto cleanup;
                }

                if (verbose && mode == MODE_STACKING) {
                    fprintf(stderr, "WARNING: the use of address in stacking "
                                    "mode is unsupported make sure the address you "
                                    "provided is a function otherwise the program will "
                                    "break\n");
                }

                if (parse_offset(addr->valuestring, &app_probe->offset)) {
                    fprintf(stderr, "invalid address %s\n", addr->valuestring);
                    goto cleanup;
                }
            } else {
                // Handle func[+offset] probes
                symbol = cJSON_GetObjectItemCaseSensitive(probe, "symbol");
                if (!cJSON_IsString(symbol)) {
                    fprintf(stderr, "invalid symbol in probe of state %d\n",
                            id->valueint);
                    goto cleanup;
                }
                app_probe->symbol = strdup(symbol->valuestring);

                offset = cJSON_GetObjectItemCaseSensitive(probe, "offset");
                if (offset /* optional */) {
                    if (!cJSON_IsString(offset)) {
                        fprintf(stderr, "invalid offset in probe of state %d\n",
                                id->valueint);
                        goto cleanup;
                    }

                    if (parse_offset(offset->valuestring, &app_probe->offset)) {
                        fprintf(stderr, "invalid offset %s\n",
                                offset->valuestring);
                        goto cleanup;
                    }

                    if (verbose && mode == MODE_STACKING && app_probe->offset) {
                        fprintf(stderr, "WARNING: the use of offset in "
                                        "stacking mode is unsupported make sure the "
                                        "address you provided is a function otherwise "
                                        "the program will break\n");
                    }
                }
            }
        }

        syscalls = cJSON_GetObjectItemCaseSensitive(state, "syscalls");
        if (!syscalls) {
            fprintf(stderr, "missing syscalls in state %d\n", id->valueint);
            goto cleanup;
        }

        app_state = &app_policy->states[id->valueint];

        cJSON_ArrayForEach(syscall, syscalls) {
            if (cJSON_IsNumber(syscall)) {
                if (syscall->valueint < 0 || syscall->valueint > NOF_SYSCALLS) {
                    fprintf(stderr, "unknown syscall %d in state %d\n",
                            syscall->valueint, id->valueint);
                    goto cleanup;
                }

                app_state->syscalls[syscall->valueint] = true;
            } else if (cJSON_IsString(syscall)) {
                syscall_num = seccomp_syscall_resolve_name(
                    syscall->valuestring);
                if (syscall_num < 0) {
                    fprintf(stderr, "unknown syscall %s in state %d\n",
                            syscall->valuestring, id->valueint);
                    goto cleanup;
                }

                app_state->syscalls[syscall_num] = true;
            } else {
                fprintf(stderr, "invalid item in state %d\n", id->valueint);
                goto cleanup;
            }
        }

        nexts = cJSON_GetObjectItemCaseSensitive(state, "next" /* optional */);
        cJSON_ArrayForEach(next, nexts) {
            if (!cJSON_IsNumber(next) || next->valueint < 0 ||
                next->valueint > nof_states - 1) {
                fprintf(stderr, "invalid next id in state %d\n", id->valueint);
                goto cleanup;
            }

            app_state->next[next->valueint] = true;
        }
    }

    ret = app_policy;

cleanup:
    cJSON_Delete(policy);
    // If ret is NULL, it means we jumped to cleanup without finishing
    // So, we clean the partial and dirty app_policy
    if (!ret) {
        free_policy(app_policy);
    }
    free(ids);

    return ret;
}

struct app_policy *import_policy(char *filepath) {
    if (filepath == NULL) {
        errno = EINVAL;
        perror("Policy filepath is null");
        return NULL;
    }

    int err;
    char *json = NULL;
    struct app_policy *app_policy = NULL;

    FILE *fp = fopen(filepath, "r");
    if (!fp) {
        goto cleanup;
    }

    // Retrieve size of the file
    err = fseek(fp, 0, SEEK_END);
    if (err) {
        perror("failed to move file position indicator");
        goto cleanup;
    }
    uint64_t fsize = ftell(fp);
    if (fsize < 0) {
        perror("failed to retrieve file size");
        goto cleanup;
    }
    rewind(fp);

    json = malloc(fsize + 1);
    size_t n = fread(json, fsize, 1, fp);
    if (!n) {
        fprintf(stderr, "failed to read profiles from %s: %s\n", filepath,
                strerror(errno));
        goto cleanup;
    }
    json[fsize] = '\0';

    fclose(fp);

    app_policy = parse_policy(json, true);

cleanup:
    free(json);
    return app_policy;
}

cJSON *json_serialize_probe(cJSON *json_probe, struct app_probe *probe) {
    if (!json_probe)
        return NULL;

    if (!cJSON_AddStringToObject(json_probe, "path", probe->path))
        return NULL;

    char hex[23];
    if (probe->offset)
        snprintf(hex, sizeof(hex), "0x%lx", probe->offset);

    if (probe->symbol) {
        // We have a symbol, so we encode `hex` as the offset
        if (!cJSON_AddStringToObject(json_probe, "symbol", probe->symbol))
            return NULL;

        if (probe->offset && !cJSON_AddStringToObject(json_probe, "offset", hex))
            return NULL;
    } else {
        // No symbol, `hex` is the entire address
        if (!cJSON_AddStringToObject(json_probe, "address", hex))
            return NULL;
    }

    return json_probe;
}

cJSON *json_serialize_syscalls(cJSON *json_syscalls_array, struct app_state *state) {
    if (!json_syscalls_array)
        return NULL;

    for (uint32_t syscall_num = 0; syscall_num < NOF_SYSCALLS; syscall_num++) {
        if (!state->syscalls[syscall_num])
            continue;

        uint32_t arch = seccomp_arch_native();
        char *syscall_name = seccomp_syscall_resolve_num_arch(arch, syscall_num);
        cJSON *json_syscall = syscall_name == NULL
                                  ? cJSON_CreateNumber(syscall_num)
                                  : cJSON_CreateString(syscall_name);
        free(syscall_name);

        if (!json_syscall)
            return NULL;

        cJSON_AddItemToArray(json_syscalls_array, json_syscall);
    }

    return json_syscalls_array;
}

cJSON *json_serialize_cfi_next(cJSON *json_next, struct app_state *state, uint32_t nof_states) {
    if (!json_next)
        return NULL;

    for (uint32_t next_id = 0; next_id < nof_states; next_id++) {
        if (!state->next[next_id])
            continue;

        cJSON *next_state = cJSON_CreateNumber(next_id);
        if (!next_state)
            return NULL;

        cJSON_AddItemToArray(json_next, next_state);
    }

    return json_next;
}

char *serialize_policy(struct app_policy *policy) {
    if (policy == NULL) {
        errno = EINVAL;
        perror("Cannot serialize NULL policy");
        return NULL;
    }

    char *json_str = NULL;

    cJSON *json_policy = cJSON_CreateObject();
    if (!json_policy)
        goto cleanup;

    if (policy->bin && !cJSON_AddStringToObject(json_policy, "binary", policy->bin))
        goto cleanup;

    if (!cJSON_AddStringToObject(json_policy, "mode", MODE_NAMES[policy->mode]))
        goto cleanup;

    cJSON *json_states_array = cJSON_AddArrayToObject(json_policy, "states");
    if (!json_states_array)
        goto cleanup;

    for (uint32_t id = 0; id < policy->nof_states; id++) {
        cJSON *json_state = cJSON_CreateObject();
        if (!json_state)
            goto cleanup;

        cJSON_AddItemToArray(json_states_array, json_state);

        if (!cJSON_AddNumberToObject(json_state, "id", id))
            goto cleanup;

        if (id > 0) {
            cJSON *json_probe = cJSON_AddObjectToObject(json_state, "probe");
            if (!json_serialize_probe(json_probe, &policy->probes[id - 1]))
                goto cleanup;
        }

        cJSON *json_syscalls_array = cJSON_AddArrayToObject(json_state, "syscalls");
        if (!json_serialize_syscalls(json_syscalls_array, &policy->states[id]))
            goto cleanup;

        // Export control-flow integrity information when necessary for
        // integrity check during enforcement
        cJSON *json_next = cJSON_AddArrayToObject(json_state, "next");
        if (!json_serialize_cfi_next(json_next, &policy->states[id], policy->nof_states))
            goto cleanup;
    }

    json_str = cJSON_PrintUnformatted(json_policy);
    if (!json_str) {
        fprintf(stderr, "Failed to export syscall filters and flows.\n");
        goto cleanup;
    }

cleanup:
    cJSON_Delete(json_policy);
    return json_str;
}

int export_policy(struct app_policy *app_policy, char *filepath) {
    if (app_policy == NULL) {
        errno = EINVAL;
        perror("Cannot export NULL policy");
        return 1;
    }
    if (filepath == NULL) {
        errno = EINVAL;
        perror("Cannot export policy to NULL file");
        return 1;
    }

    FILE *fp = fopen(filepath, "w");
    if (!fp) {
        fprintf(stderr, "Could not open %s for writing\n", filepath);
        return 1;
    }

    char *json = serialize_policy(app_policy);
    fputs(json, fp);
    fclose(fp);

    free(json);
    return 0;
}

void free_policy(struct app_policy *policy) {
    uint32_t nof_syms;

    if (policy) {
        nof_syms = policy->nof_states - 1 /* root */;
        for (int i = 0; i < nof_syms; i++) {
            free(policy->probes[i].str); // always null in the policy
            free(policy->probes[i].path);
            free(policy->probes[i].symbol);
        }

        free(policy->bin);
        free(policy->probes);
        free(policy->states);
    }

    free(policy);
}

struct app_policy *extract_policy_from_elf(char *elfdata) {
    // Get the header info, which contains...
    Elf64_Ehdr *ehdr = (Elf64_Ehdr *)elfdata;
    // ... the list of SECTION HEADERS.
    Elf64_Shdr *sections = (Elf64_Shdr *)(elfdata + ehdr->e_shoff);

    // Among these, we should search for `.syscomb`, which is the section we
    // add to embed the policy in the binary.

    // First, keep aside the SECTION HEADER STRING TABLE, where we can find
    // the name of the sections. We'll use this to check the `.syscomb` string
    // name.
    Elf64_Shdr *sh_str_table = (Elf64_Shdr *)(elfdata + ehdr->e_shoff + ehdr->e_shstrndx * ehdr->e_shentsize);
    // Then, we can get the actual data, a list of zero-terminated strings that
    // represent the section header names.
    char *shdr_names = elfdata + sh_str_table->sh_offset;

    Elf64_Shdr *syscomb_hdr = NULL;
    for (int i = 0; i < ehdr->e_shnum; i++) {
        // Note: sh_name is a byte offset into the `shdr_names` array.
        char *name = shdr_names + sections[i].sh_name;

        if (strcmp(name, SYSCOMB_ELF_SECTION_NAME) == 0) {
            syscomb_hdr = &sections[i];
            break;
        }
    }

    if (syscomb_hdr == NULL) {
        fprintf(stderr, "ELF file does not contain .syscomb section\n");
        return NULL;
    }

    // Once we have the section header, we have the offset into the file, and
    // we know where to read.

    char *encoded_policy = malloc(syscomb_hdr->sh_size);
    if (encoded_policy == NULL) {
        perror("Cannot allocate buffer for parsing ELF-embedded section");
        return NULL;
    }
    strncpy(encoded_policy, elfdata + syscomb_hdr->sh_offset, syscomb_hdr->sh_size);

    struct app_policy *policy = parse_policy(encoded_policy, false);

    free(encoded_policy);
    return policy;
}
