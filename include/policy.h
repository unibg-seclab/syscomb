/*
 * Copyright 2025 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#ifndef __POLICY_H
#define __POLICY_H

#include "config.h"

/*
 * Modes of operation supported by the tracer:
 * - seccomp: syscall filters follow a sequential order such that by moving
 *   foreward we can never reach a state with more permissions that the previous
 *   one
 * - seccomp-with-flow: generalization of the seccomp mode supporting any
 *   topological order of states (requires enforcing control-flow to
 *   ensure we can never reach a state with more permissions that the previous
 *   one)
 * - stacking: each syscall filter has its own set of syscalls and the
 *   transition between states is regulated by control-flow information (there
 *   is no ordering between syscall filters)
*/
enum mode { SECCOMP, SECCOMP_WITH_FLOW, STACKING };

/*
 * Bitmap-like arrays encoding the syscall profile and the next possible
 * states
*/
struct app_state {
    uint8_t syscalls[NOF_SYSCALLS];
    uint8_t next[MAX_STATES];
};

struct app_policy {
    char *bin;
    enum mode mode;
    char **paths;
    char **syms;
    size_t *offsets;
    struct app_state *states;
    uint32_t nof_states;
};

int get_mode(char *str);

int init_empty_states(struct bpf_map *state_map, uint32_t num);

int init_states(struct bpf_map *state_map, struct app_policy *policy);

/*
 * Read eBPF map to construct the syscall profiles and recover the control-flow
 * information necessary for integrity check during enforcement
*/
struct app_policy *get_policy(char *bin, enum mode mode, char **attachment_points,
                              struct bpf_map *state_map, uint32_t nof_states,
                              bool to_reduce);

/*
 * Import syscall profiles and control-flow information from JSON file
*/
struct app_policy *import_policy(char *filepath);

/*
 * Export syscall profiles and control-flow information to JSON file
*/
void export_policy(struct app_policy *policy, char *filepath);

/*
 * Print syscall profiles and control-flow information
*/
void print_policy(struct app_policy *policy);

void free_policy(struct app_policy *policy);

#endif /* __POLICY_H */
 