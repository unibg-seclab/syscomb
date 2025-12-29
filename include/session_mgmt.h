/*
 * Copyright 2025 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#ifndef __BPF_H
#define __BPF_H

#include <pthread.h>
#include <stdint.h>
#include "policy.h"
#include "syscomb.skel.h"
#include "task.h"

struct shared_session_id {
    pthread_mutex_t mutex; // Mutex to protect access to the session id
    uint32_t id;           // Next available session id
};

/*
 * Retrieve a new session identifier
 * Returns the session identifier on success, a negative value on error
 */
uint32_t retrieve_session_id(struct bpf_map *session_map,
                             struct shared_session_id *shared_session_id);

/*
 * Init session information according to the task settings and insert it into
 * the session map (at index equal to the session id)
 * Returns 0 on success, a negative value on error
 */
int add_session_info(struct bpf_map *session_map, uint32_t session_id,
                     struct task_t *task);

/*
 * Overwrite the session information in the session map to deactivate it
 * Returns 0 on success, a negative value on error
 */
int del_session_info(struct bpf_map *session_map, uint32_t session_id);

/*
 * Init session-dedicated state map according to the task settings and insert it
 * into the global state map (at index equal to the session id)
 * Returns 0 on success, a negative value on error
 */
int add_session_states(struct bpf_map *state_map, uint32_t session_id,
                       struct task_t *task);

/*
 * Init session filtering according to the task settings

 * Specifically, it activates one of the following filtering modes:
 * 1) no filters by updating the no filter hash map
 * 2) filtering by PID, TID, and UID updating the reverse index hash map
 * 3) filtering by the specific command execution by attaching an entry-point
 *    uprobe
 *
 * In client-server mode the BPF programs that use the filtering information for
 * 1) and 2) are already attached, so this update may potentially introduce
 * concurrency issues. However, according to the BPF manual page
 * (https://www.man7.org/linux/man-pages/man2/bpf.2.html), updates on hash maps
 * are atomic, so no additional synchronization mechanism is needed.
 *
 * Returns 0 on success, a negative value on error
 */
int add_filter_info(struct syscomb_bpf *skel, uint32_t session_id,
                    struct task_t *task);

/*
 * Remove session filtering information according to the task settings
 * Returns 0 on success, a negative value on error
 */
int del_filter_info(struct syscomb_bpf *skel, struct task_t *task);

/*
 * Update session filtering id
 *
 * To avoid concurrency issues, this function must only be used when the session
 * is not yet active (i.e., before launching the tracee process).
 *
 * Returns 0 on success, a negative value on error
 */
int update_session_info(struct bpf_map *session_map, uint32_t session_id,
                        uint32_t new_filter_id);

/*
 * Run command with the fork-exec pattern

 * After the fork, i.e., during the pre-exec stage, the child process drops user
 * permissions and updates the session map to set the filtering id to the
 * child's pid
 *
 * Returns 0 on success, a negative value on error
 */
int run_session_command(char **command_and_args, uid_t uid, uid_t gid,
                        struct bpf_map *session_map, uint32_t session_id);

/*
 * Get policy associated with the given session id
 * Returns a pointer to the policy on success, NULL on error
 */
struct app_policy *get_session_policy(struct bpf_map *state_map,
                                      uint32_t session_id, struct task_t *task);

#endif /* __BPF_H */
