/*
 * Copyright 2025 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#ifndef __BPF_H
#define __BPF_H

#include <stdint.h>
#include "policy.h"
#include "syscomb.skel.h"
#include "task.h"

/*
 * Init session information according to the task settings and insert it into
 * the session map (at index equal to the session id)
 * Returns 0 on success, a negative value on error
 */
int add_session_info(struct bpf_map *session_map, uint32_t session_id,
                     struct task_t *task);

/*
 * Init session-dedicated state map according to the task settings and insert it
 * into the global state map (at index equal to the session id)
 * Returns 0 on success, a negative value on error
 */
int add_session_states(struct bpf_map *state_map, uint32_t session_id,
                       struct task_t *task);

/*
 * Init session filtering according to the task settings
 * Returns 0 on success, a negative value on error
 */
int add_filter_info(struct syscomb_bpf *skel, uint32_t session_id,
                    struct task_t *task);

/*
 * Update session filtering id
 * Returns 0 on success, a negative value on error
 */
int update_session_info(struct bpf_map *session_map, uint32_t session_id,
                        uint32_t new_filter_id);

/*
 * Get policy associated with the given session id
 * Returns a pointer to the policy on success, NULL on error
 */
struct app_policy *get_session_policy(struct bpf_map *state_map,
                                      uint32_t session_id, struct task_t *task);

#endif /* __BPF_H */
