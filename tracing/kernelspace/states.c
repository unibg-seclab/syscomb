/*
 * Copyright 2025 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <cJSON/cJSON.h>
#include <seccomp.h>
#include "syscalls.h"
#include "utils.h"
#include "states.h"

const char *MODE_NAMES[] = { "seccomp", "seccomp-with-flow", "stacking" };

int init_states(struct bpf_map *state_map, uint32_t num) {
    struct app_state empty_state;
    uint32_t state_id;
    int err;

    memset(empty_state.syscalls, 0, NOF_SYSCALLS);
    memset(empty_state.next, 0, MAX_STATES);

    for (state_id = 0; state_id < num; state_id++) {
        err = bpf_map__update_elem(state_map, &state_id, sizeof(state_id),
                                   &empty_state, sizeof(empty_state), 0);
        if (err) {
            fprintf(stderr, "failed to initialize syscalls map: %s\n",
                    strerror(-err));
            return err;
        }
    }

    return 0;
}

int get_states(struct bpf_map *state_map, struct app_state *states,
               uint32_t num) {
    uint32_t state_id;
    int err;

    for (state_id = 0; state_id < num; state_id++) {
        err = bpf_map__lookup_elem(state_map, &state_id, sizeof(state_id),
                                   &states[state_id], sizeof(states[state_id]), 0);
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
void get_reachable_states(struct app_state *states, uint32_t nof_states,
                          bool *reachable_states) {
    uint32_t queue[nof_states], n;
    uint32_t curr_state, next_state;

    memset(reachable_states, false, nof_states * sizeof(*reachable_states));
    queue[0] = 0;
    n = 1;

    while (n) {
        curr_state = queue[--n];
        reachable_states[curr_state] = true;
        for (next_state = 0; next_state < nof_states; next_state++) {
            if (states[curr_state].next[next_state] &&
                    !reachable_states[next_state]) {
                queue[n++] = next_state;
            }
        }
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
 * Naive backpropagation of syscall profiles
*/
void naive_backpropagation(struct app_state *states, uint32_t num) {
    for (uint32_t state_id = num - 1; state_id > 0; state_id--) {
        backpropagation(states[state_id - 1].syscalls,
                        states[state_id].syscalls);
    }
}

/*
 * Flow-based backpropagation of syscall profiles
*/
void flow_based_backpropagation(struct app_state *states, uint32_t num) {
    uint32_t state_id, prev_state_id;

    // Flow-based backpropagation of syscall profiles
    for (state_id = num - 1; state_id > 0; state_id--) {
        for (prev_state_id = 0; prev_state_id < num; prev_state_id++) {
            if (states[prev_state_id].next[state_id]) {
                backpropagation(states[prev_state_id].syscalls,
                                states[state_id].syscalls);
            }
        }
    }

    // Ensure the root state inherits all syscalls
    // Indeed, if we are tracing an existing task we might not start
    // from the root state
    for (state_id = num - 1; state_id > 0; state_id--) {
        backpropagation(states[0].syscalls, states[state_id].syscalls);
    }
}

/*
 * Retrieve unnecessary states i.e., states having the same syscall profiles
 * of all their predecessors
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

struct app_policy *get_policy(char *bin, enum mode mode,
                              char **attachment_points,
                              struct bpf_map *state_map, uint32_t nof_states,
                              bool to_reduce) {
    struct app_policy *policy = malloc(sizeof(*policy));
    uint32_t nof_syms = nof_states - 1 /* root */, i, skip, j, k;
    int err;
    bool reachable_states[nof_states];
    bool unnecessary_states[nof_states];

    policy->bin = bin;
    policy->mode = mode;
    policy->nof_states = nof_states;
    policy->paths = malloc(sizeof(*policy->paths) * nof_syms);
    policy->syms = malloc(sizeof(*policy->syms) * nof_syms);
    policy->offsets = malloc(sizeof(*policy->offsets) * nof_syms);
    policy->states = malloc(sizeof(*policy->states) * nof_states);

    if (policy->paths) {
        for (i = 0; i < nof_syms; i++) {
            policy->paths[i] = NULL;
        }
    }

    if (policy->syms) {
        for (i = 0; i < nof_syms; i++) {
            policy->syms[i] = NULL;
        }
    }

    if (!policy || !policy->paths || !policy->syms || !policy->offsets ||
            !policy->states) {
        fprintf(stderr, "Out-of-memory error during policy allocation\n");
        free_policy(policy);
        return NULL;
    }

    if (bin) {
        policy->bin = get_absolute_binary_path(bin);
        if (!policy->bin) {
            fprintf(stderr, "Cannot resolve path %s\n", bin);
            free_policy(policy);
            return NULL;
        }
    }

    err = get_paths_syms_and_offsets(attachment_points, nof_syms, policy->paths,
                                     policy->syms, policy->offsets);
    if (err) {
        free_policy(policy);
        return NULL;
    }

    err = get_states(state_map, policy->states, nof_states);
    if (err) {
        free_policy(policy);
        return NULL;
    }

    get_reachable_states(policy->states, policy->nof_states, reachable_states);

    // Warning and pruning of unreachable states
    skip = 0;
    for (i = 1 /* skip root state */; i < nof_states; i++) {
        if (!reachable_states[i]) {
            fprintf(stderr, "WARNING: %s:%s+0x%lx has never been reached\n",
                    policy->paths[i - 1], policy->syms[i - 1],
                    policy->offsets[i - 1]);

            if (to_reduce) {
                free(policy->paths[i - 1]);
                free(policy->syms[i - 1]);
            }

            skip++;
        } else if (to_reduce && skip) {
            // Shift current state information
            policy->paths[i - skip - 1] = policy->paths[i - 1];
            policy->syms[i - skip - 1] = policy->syms[i - 1];
            policy->offsets[i - skip - 1] = policy->offsets[i - 1];
            policy->states[i - skip] = policy->states[i];
            // Update next state information according to the new identifier
            for (j = 0; j < nof_states; j++) {
                policy->states[j].next[i - skip] = policy->states[j].next[i];
            }
        }
    }

    if (to_reduce && skip) {
        policy->nof_states -= skip;
        nof_states = policy->nof_states;
        nof_syms = policy->nof_states - 1 /* root */;
    }

    // Update syscall profiles with the use of backpropagation
    if (mode == SECCOMP || mode == SECCOMP_WITH_FLOW) {
        if (mode == SECCOMP) {
            naive_backpropagation(policy->states, nof_states);
        } else {
            flow_based_backpropagation(policy->states, nof_states);
        }
    }

    get_unnecessary_states(policy->states, nof_states, unnecessary_states);

    // Let the user know some of the attachment points are not necessary
    // and then prune them
    skip = 0;
    for (i = 1 /* skip root state */; i < nof_states; i++) {
        if (unnecessary_states[i]) {
            fprintf(stderr, "INFO: %s:%s+0x%lx is not necessary\n",
                    policy->paths[i - 1], policy->syms[i - 1],
                    policy->offsets[i - 1]);

            if (to_reduce) {
                // Update outgoing edges of all previous states of an
                // unnecessary state
                for (j = 0; j < nof_states; j++) {
                    if (policy->states[j].next[i]) {
                        // Remove edge from j to i
                        policy->states[j].next[i] = false;

                        // Propagate outgoing edges of i to outgoing edges of j
                        for (k = 0; k < nof_states; k++) {
                            policy->states[j].next[k] |= policy->states[i].next[k];
                        }
                    }
                }

                free(policy->paths[i - 1]);
                free(policy->syms[i - 1]);
            }

            skip++;
        } else if (to_reduce && skip) {
            // Shift current state information
            policy->paths[i - skip - 1] = policy->paths[i - 1];
            policy->syms[i - skip - 1] = policy->syms[i - 1];
            policy->offsets[i - skip - 1] = policy->offsets[i - 1];
            policy->states[i - skip] = policy->states[i];
            // Update next state information according to the new identifier
            for (j = 0; j < nof_states; j++) {
                policy->states[j].next[i - skip] = policy->states[j].next[i];
            }
        }
    }

    if (to_reduce && skip) {
        policy->nof_states -= skip;
        nof_states = policy->nof_states;
        nof_syms = policy->nof_states - 1 /* root */;
    }

    return policy;
}

void print_policy(struct app_policy *policy) {
    enum mode mode = policy->mode;
    struct app_state *states = policy->states;
    uint32_t num = policy->nof_states;
    uint32_t arch, state_id, syscall_num, next_state_id;
    char *syscall_name;

    // Retrieve current architecture token
    arch = seccomp_arch_native();

    printf("Binary: %s\n", policy->bin);
    printf("Mode: %s\n", MODE_NAMES[policy->mode]);

    // Print syscall profiles
    printf("Syscall profiles:\n");
    for (state_id = 0; state_id < num; state_id++) {
        printf("%d: ", state_id);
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

    if (mode == SECCOMP_WITH_FLOW || mode == STACKING) {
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
}

void export_policy(struct app_policy *app_policy, char *filepath) {
    enum mode mode = app_policy->mode;
    char **paths = app_policy->paths;
    char **syms = app_policy->syms;
    size_t *offsets = app_policy->offsets;
    struct app_state *app_states = app_policy->states;
    uint32_t nof_states = app_policy->nof_states;
    char *syscall_name, *json = NULL;
    cJSON *policy = NULL, *states, *state, *probe, *syscalls, *syscall;
    cJSON *next, *next_state;
    uint32_t arch, state_id, next_state_id, syscall_num;

    // Retrieve current architecture token
    arch = seccomp_arch_native();

    policy = cJSON_CreateObject();
    if (!policy) {
        goto cleanup;
    }

    if (app_policy->bin &&
            !cJSON_AddStringToObject(policy, "binary", app_policy->bin)) {
        goto cleanup;
    }

    if (!cJSON_AddStringToObject(policy, "mode", MODE_NAMES[mode])) {
        goto cleanup;
    }

    states = cJSON_AddArrayToObject(policy, "states");
    if (!states) {
        goto cleanup;
    }

    for (state_id = 0; state_id < nof_states; state_id++) {
        state = cJSON_CreateObject();
        if (!state) {
            goto cleanup;
        }

        cJSON_AddItemToArray(states, state);

        if (!cJSON_AddNumberToObject(state, "id", state_id)) {
            goto cleanup;
        }

        if (state_id) {
            probe = cJSON_AddObjectToObject(state, "probe");
            if (!probe) {
                goto cleanup;
            }

            if (!cJSON_AddStringToObject(probe, "path", paths[state_id - 1])) {
                goto cleanup;
            }

            if (!cJSON_AddStringToObject(probe, "symbol", syms[state_id - 1])) {
                goto cleanup;
            }

            if (!cJSON_AddNumberToObject(probe, "offset",
                                         offsets[state_id - 1])) {
                goto cleanup;
            }
        }

        // Export syscall profiles
        syscalls = cJSON_AddArrayToObject(state, "syscalls");
        if (!syscalls) {
            goto cleanup;
        }

        for (syscall_num = 0; syscall_num < NOF_SYSCALLS; syscall_num++) {
            if (app_states[state_id].syscalls[syscall_num]) {
                syscall_name = seccomp_syscall_resolve_num_arch(arch,
                                                                syscall_num);
                if (!syscall_name) {
                    // Fallback to the use of the syscall number
                    syscall = cJSON_CreateNumber(syscall_num);
                } else {
                    syscall = cJSON_CreateString(syscall_name);
                }
                free(syscall_name);

                if (!syscall) {
                    goto cleanup;
                }

                cJSON_AddItemToArray(syscalls, syscall);
            }
        }

        if (mode == SECCOMP_WITH_FLOW || mode == STACKING) {
            // Export control-flow integrity information when necessary for
            // integrity check during enforcement
            next = cJSON_AddArrayToObject(state, "next");
            if (!next) {
                goto cleanup;
            }

            for (next_state_id = 0; next_state_id < nof_states; next_state_id++) {
                if (app_states[state_id].next[next_state_id]) {
                    next_state = cJSON_CreateNumber(next_state_id);
                    if (!next_state) {
                        goto cleanup;
                    }

                    cJSON_AddItemToArray(next, next_state);
                }
            }
        }
    }

    json = cJSON_PrintUnformatted(policy);
    if (!json) {
        fprintf(stderr, "Failed to export syscall filters and flows.\n");
        goto cleanup;
    }

    FILE *fp = fopen(filepath, "w");
    if(!fp) {
        goto cleanup;
    }
    fputs(json, fp);
    fclose(fp);

cleanup:
    cJSON_Delete(policy);
    free(json);
}

void free_policy(struct app_policy *policy) {
    uint32_t nof_syms;

    if (policy) {
        nof_syms = policy->nof_states - 1 /* root */;

        if (policy->paths) {
            for (int i = 0; i < nof_syms; i++) {
                free(policy->paths[i]); // memory allocated by realpath
            }
        }

        if (policy->syms) {
            for (int i = 0; i < nof_syms; i++) {
                free(policy->syms[i]);
            }
        }

        free(policy->bin);
        free(policy->paths);
        free(policy->syms);
        free(policy->offsets);
        free(policy->states);
    }

    free(policy);
}
