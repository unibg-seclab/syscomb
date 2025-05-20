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
#include "syscalls.h"

int init_app_states(struct bpf_map *state_map, uint32_t num) {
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

uint8_t **allocate_syscall_profiles(uint32_t num) {
    uint8_t **syscall_profiles = malloc(sizeof(*syscall_profiles) * num);

    for (uint32_t state_id = 0; state_id < num; state_id ++) {
        syscall_profiles[state_id] = malloc(NOF_SYSCALLS);
    }

    return syscall_profiles;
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

int get_syscall_profiles(struct bpf_map *state_map,
                         uint8_t** syscall_profiles, uint32_t num,
                         bool is_stacking, bool is_flow_based) {
    uint32_t state_id, prev_state_id;
    struct app_state state;
    int err;
    uint8_t next[num][num];

    for (state_id = 0; state_id < num; state_id++) {
        err = bpf_map__lookup_elem(state_map, &state_id, sizeof(state_id),
                                   &state, sizeof(state), 0);
        if (err) {
            fprintf(stderr, "failed to lookup element with key = %d: %s\n",
                    state_id, strerror(-err));
            return -err;
        }

        memcpy(syscall_profiles[state_id], state.syscalls, NOF_SYSCALLS);
        memcpy(next[state_id], state.next, num);
    }

    if (!is_stacking) {
        if (!is_flow_based) {
            // Naive backpropagation of syscall profiles
            for (state_id = num - 1; state_id > 0; state_id--) {
                backpropagation(syscall_profiles[state_id - 1],
                                syscall_profiles[state_id]);
            }
        } else {
            // Flow-based backpropagation of syscall profiles
            for (state_id = num - 1; state_id > 0; state_id--) {
                for (prev_state_id = 0; prev_state_id < num; prev_state_id++) {
                    if (next[prev_state_id][state_id]) {
                        backpropagation(syscall_profiles[prev_state_id],
                                        syscall_profiles[state_id]);
                    }
                }
            }

            // Ensure the root state inherits all syscalls
            // Indeed, if we are tracing an existing task we might not start
            // from the root state
            for (state_id = num - 1; state_id > 0; state_id--) {
                backpropagation(syscall_profiles[0],
                                syscall_profiles[state_id]);
            }
        }
    }
    
    return 0;
}

void print_syscall_profiles(uint8_t** syscall_profiles, uint32_t num) {
    uint32_t state_id, i;
    uint8_t* syscalls;

    printf("Syscall profiles:\n");

    for (state_id = 0; state_id < num; state_id++) {
        syscalls = syscall_profiles[state_id];

        printf("%d: ", state_id);
        for (i = 0; i < NOF_SYSCALLS; i++) {
            if (syscalls[i]) {
                printf("%d ", i);
            }
        }
        printf("\n");
    }
}

void free_syscall_profiles(uint8_t** syscall_profiles, uint32_t num) {
    for (uint32_t state_id = 0; state_id < num; state_id ++) {
        free(syscall_profiles[state_id]);
    }
    free(syscall_profiles);
}

uint8_t **allocate_flows(uint32_t nof_profiles) {
    uint8_t **flows = malloc(sizeof(*flows) * nof_profiles);

    for (uint32_t state_id = 0; state_id < nof_profiles; state_id ++) {
        flows[state_id] = malloc(nof_profiles);
    }

    return flows;
}

int get_flows(struct bpf_map *state_map, uint8_t** flows, uint32_t num) {
    uint32_t state_id;
    struct app_state state;
    int err;

    for (state_id = 0; state_id < num; state_id++) {
        err = bpf_map__lookup_elem(state_map, &state_id, sizeof(state_id),
                                   &state, sizeof(state), 0);
        if (err) {
            fprintf(stderr, "failed to lookup element with key = %d: %s\n",
                    state_id, strerror(-err));
            return -err;
        }

        memcpy(flows[state_id], state.next, num);
    }

    return 0;
}

void print_flows(uint8_t** flows, uint32_t num) {
    uint32_t state_id, next_state_id;

    printf("Flows:\n");

    for (state_id = 0; state_id < num; state_id++) {
        printf("%d: ", state_id);
        for (next_state_id = 0; next_state_id < num; next_state_id++) {
            if (flows[state_id][next_state_id]) {
                printf("%d ", next_state_id);
            }
        }
        printf("\n");
    }
}

void free_flows(uint8_t** flows, uint32_t num) {
    for (uint32_t state_id = 0; state_id < num; state_id ++) {
        free(flows[state_id]);
    }
    free(flows);
}
