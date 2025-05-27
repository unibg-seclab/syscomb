/*
 * Copyright 2025 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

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

const char *MODE_NAMES[] = { "seccomp", "seccomp-with-flow", "stacking"};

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

/*
 * Step propagating the set of necessary syscall from the current syscall
 * profile to the previous one
*/
void backpropagation(uint8_t *prev, uint8_t *curr) {
    for (int i = 0; i < NOF_SYSCALLS; i++) {
        prev[i] |= curr[i];
    }
}

int get_states(struct bpf_map *state_map, struct app_state *states,
               uint32_t num, int mode) {
    uint32_t state_id, prev_state_id;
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

    if (mode == SECCOMP || mode == SECCOMP_WITH_FLOW) {
        if (mode == SECCOMP) {
            // Naive backpropagation of syscall profiles
            for (state_id = num - 1; state_id > 0; state_id--) {
                backpropagation(states[state_id - 1].syscalls,
                                states[state_id].syscalls);
            }
        } else {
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
    }
    
    return 0;
}

void export_states(struct app_state *app_states, uint32_t nof_states, char *bin,
                   int mode, char **attachment_points, char *filepath) {
    char *paths[nof_states - 1];
    char *syms[nof_states - 1];
    char *syscall_name, *json = NULL;
    cJSON *policy = NULL, *states, *state, *probe, *syscalls, *syscall;
    cJSON *next, *next_state_id;
    uint32_t arch, state_id, i;
    int err;

    for (int i = 0; i < nof_states - 1; i++) {
        paths[i] = NULL;
    }

    // Split binary paths and symbols
    err = get_paths_and_syms(attachment_points, nof_states - 1, paths, syms);
    if (err) {
        goto cleanup;
    }

    // Retrieve current architecture token
    arch = seccomp_arch_native();

    policy = cJSON_CreateObject();
    if (!policy) {
        goto cleanup;
    }

    if (bin && !cJSON_AddStringToObject(policy, "binary", bin)) {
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
        }

        // Export syscall profiles
        syscalls = cJSON_AddArrayToObject(state, "syscalls");
        if (!syscalls) {
            goto cleanup;
        }

        for (i = 0; i < NOF_SYSCALLS; i++) {
            if (app_states[state_id].syscalls[i]) {
                syscall_name = seccomp_syscall_resolve_num_arch(arch, i);
                if (!syscall_name) {
                    // Fallback to the use of the syscall number
                    syscall = cJSON_CreateNumber(i);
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

            for (i = 0; i < MAX_STATES; i++) {
                if (app_states[state_id].next[i]) {
                    next_state_id = cJSON_CreateNumber(i);
                    if (!next_state_id) {
                        goto cleanup;
                    }

                    cJSON_AddItemToArray(next, next_state_id);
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
    for (int i = 0; i < nof_states - 1; i++) {
        free(paths[i]); // memory allocated by realpath
    }
    cJSON_Delete(policy);
    free(json);
}

void print_states(struct app_state *states, uint32_t num, int mode) {
    uint32_t arch, state_id, next_state_id, i;
    char *syscall_name;

    // Retrieve current architecture token
    arch = seccomp_arch_native();

    // Print syscall profiles
    printf("Syscall profiles:\n");
    for (state_id = 0; state_id < num; state_id++) {
        printf("%d: ", state_id);
        for (i = 0; i < NOF_SYSCALLS; i++) {
            if (states[state_id].syscalls[i]) {
                syscall_name = seccomp_syscall_resolve_num_arch(arch, i);
                if (!syscall_name) {
                    // Fallback to the use of the syscall number
                    printf("%d ", i);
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
