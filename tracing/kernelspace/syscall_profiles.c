/*
 * Copyright 2025 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include "syscalls.h"

int init_syscall_profiles(struct bpf_map *state_map, uint32_t nof_profiles) {
    struct app_state empty_state;
    uint32_t state_id;
    int err;

    memset(empty_state.syscalls, 0, NOF_SYSCALLS);
    memset(empty_state.prev, 0, MAX_STATES);

    for (state_id = 0; state_id < nof_profiles; state_id++) {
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

int get_syscall_profiles(struct bpf_map *state_map,
                         uint8_t** syscall_profiles, uint32_t num,
                         bool is_stacking, bool is_flow_based) {
    uint32_t state_id, prev_state_id;
    struct app_state state;
    int err;
    uint8_t prev[num][num];

    for (state_id = 0; state_id < num; state_id++) {
        err = bpf_map__lookup_elem(state_map, &state_id, sizeof(state_id),
                                   &state, sizeof(state), 0);
        if (err) {
            fprintf(stderr, "failed to lookup element with key = %d: %s\n",
                    state_id, strerror(-err));
            return -err;
        }

        memcpy(syscall_profiles[state_id], state.syscalls, NOF_SYSCALLS);
        memcpy(prev[state_id], state.prev, num);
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
                    if (prev[state_id][prev_state_id]) {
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
    fflush(stdout);
}
