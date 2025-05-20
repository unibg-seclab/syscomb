/*
 * Copyright 2025 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#ifndef __SYSCALL_PROFILES_H
#define __SYSCALL_PROFILES_H

#include "syscalls.h"

int init_states(struct bpf_map *state_map, uint32_t num);

/*
 * Read eBPF map to construct the syscall profiles and recover the control-flow
 * information necessary for integrity check during enforcement
*/
int get_states(struct bpf_map *state_map, struct app_state *states,
               uint32_t num, bool is_stacking, bool is_flow_based);

/*
 * Export syscall profiles and control-flow information to JSON file
*/
void export_states(struct app_state *states, char **syms, uint32_t nof_states,
                   char *filepath);

/*
 * Print syscall profiles and control-flow information
*/
void print_states(struct app_state *states, uint32_t num, bool is_stacking,
                  bool is_flow_based);

#endif /* __SYSCALL_PROFILES_H */
 