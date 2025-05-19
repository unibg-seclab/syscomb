/*
 * Copyright 2025 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#ifndef __SYSCALL_PROFILES_H
#define __SYSCALL_PROFILES_H

int init_syscall_profiles(struct bpf_map *syscalls_map, uint32_t nof_profiles);

int get_syscall_profiles(struct bpf_map *syscalls_map,
                         uint8_t** syscall_profiles, uint32_t num,
                         bool is_stacking, bool is_flow_based);

void print_syscall_profiles(uint8_t** syscall_profiles, uint32_t num);
 
#endif /* __SYSCALL_PROFILES_H */
 