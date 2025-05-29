/*
 * Copyright 2025 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#ifndef __SYSCALL_PROFILES_H
#define __SYSCALL_PROFILES_H

#include "syscalls.h"

struct app_policy {
    char *bin;
    enum mode mode;
    uint32_t *ids;
    char **paths;
    char **syms;
    size_t *offsets;
    struct app_state *states;
    uint32_t nof_states;
};

int init_states(struct bpf_map *state_map, uint32_t num);

/*
 * Read eBPF map to construct the syscall profiles and recover the control-flow
 * information necessary for integrity check during enforcement
*/
struct app_policy *get_policy(char *bin, enum mode mode, char **attachment_points,
                              struct bpf_map *state_map, uint32_t nof_states,
                              bool to_reduce);

/*
 * Export syscall profiles and control-flow information to JSON file
*/
void export_policy(struct app_policy *policy, char *filepath);

/*
 * Print syscall profiles and control-flow information
*/
void print_policy(struct app_policy *policy);

void free_policy(struct app_policy *policy);

#endif /* __SYSCALL_PROFILES_H */
 