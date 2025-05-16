/*
 * Copyright 2025 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#include <stdint.h>
#include <stdio.h>
#include "syscalls.h"

int init_syscall_profiles(struct bpf_map *syscalls_map, uint32_t nof_profiles) {
    uint8_t empty_bitmap[NOF_SYSCALLS];
    uint32_t state_id;
    int err;

    memset(empty_bitmap, 0, NOF_SYSCALLS);
    for (state_id = 0; state_id < nof_profiles; state_id++) {
        err = bpf_map__update_elem(syscalls_map, &state_id, sizeof(state_id),
                                   empty_bitmap, NOF_SYSCALLS, 0);
        if (err) {
            fprintf(stderr, "failed to initialize syscalls map: %s\n",
                    strerror(-err));
            return err;
        }
    }

    return 0;
}

// TODO: Update syscall filter generation accoding to the tracing mode
int get_syscall_profiles(struct bpf_map *syscalls_map,
                         uint8_t** syscall_profiles, uint32_t num) {
    uint32_t state_id;
    int err;

    for (state_id = 0; state_id < num; state_id++) {
        err = bpf_map__lookup_elem(syscalls_map, &state_id, sizeof(state_id),
                                   syscall_profiles[state_id], NOF_SYSCALLS, 0);
        if (err) {
            fprintf(stderr, "failed to lookup element with key = %d: %s\n",
                    state_id, strerror(-err));
            return -err;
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
