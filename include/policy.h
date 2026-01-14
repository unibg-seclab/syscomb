/*
 * Copyright 2025 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#ifndef __POLICY_H
#define __POLICY_H

#include "config.h"
#ifndef __VMLINUX_H__
#include <bpf/libbpf.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#endif /* __VMLINUX_H__ */

/*
 * Actions supported by the enforcer on violation of the syscall filters:
 * - log: log the event
 * - kill-process: terminate the process (i.e., all threads in the thread group)
 * - kill-thread: terminate the thread that made the system call
 * - errno: override the return value without executing the system call
 */
enum action {
    ACTION_LOG,
    ACTION_KILL_PROCESS,
    ACTION_KILL_THREAD,
    ACTION_ERRNO,
};

/*
 * Filtering types supported by the tracer:
 * - none: no filtering, trace all threads in the system
 * - pid: filter by process ID, trace all threads in the process
 * - tid: filter by thread ID
 * - uid: filter by user ID, trace all threads belonging to the user
 * - child: filter by command and the process ID of the child process
 * - binary: filter by binary name
 */
enum task_filter_t {
    TASK_FILTER_NONE,
    TASK_FILTER_PID,
    TASK_FILTER_TID,
    TASK_FILTER_UID,
    TASK_FILTER_CHILD,
    TASK_FILTER_BINARY,
};

/*
 * Modes of operation supported by the tracer:
 * - seccomp: syscall filters follow a control-flow graph such that by moving
 *   from one state to another we can never reach a state with more permissions
 *   than the previous one
 * - phasing: each syscall filter has its own set of syscalls and the transition
 *   between states is regulated by control-flow information
 * - stacking: syscall filters are activated upon function entry and deactivated
 *   upon function exit, and the transition between states is regulated by
 *   control-flow information
 */
enum mode {
    MODE_SECCOMP,
    MODE_PHASING,
    MODE_STACKING,
};

/*
 * Forward declaration of task structure to avoid circular dependencies
 */
struct task_t;

/*
 * Bitmap-like arrays encoding the syscall profile and the next possible
 * states
 */
struct app_state {
    uint8_t syscalls[NOF_SYSCALLS];
    uint8_t next[MAX_STATES];
};

struct app_probe {
    char *str;
    char *path;
    char *symbol;
    size_t offset;
};

struct app_policy {
    char *bin;
    enum mode mode;
    struct app_probe *probes;
    struct app_state *states;
    uint32_t nof_states;
};

int get_action(char *str);

int get_errno(char *str);

int get_mode(char *str);

/*
 * Initialize empty policy inside the session-dedicated state map
 * Returns 0 on success, a negative value on error
 */
int init_empty_states(int inner_state_map_fd, uint32_t num);

/*
 * Encode policy information inside the session-dedicated state map
 * Returns 0 on success, a negative value on error
 */
int init_states(int inner_state_map_fd, struct app_policy *policy);

// Read eBPF map to construct the syscall profiles and recover the control-flow
// information necessary for integrity check during enforcement
struct app_policy *get_policy(struct task_t *task, int inner_map_fd);

/*
 * Post-process the retrieved policy:
 * - prune unreachable and unnecessary states
 * - update syscall profiles with the use of backpropagation
 */
void postprocess_policy(struct task_t *task, struct app_policy *policy);

// Parse syscall profiles and control-flow information from JSON
struct app_policy *parse_policy(char *json_str, bool verbose);

// Encode syscall profiles and control-flow information to JSON
char *serialize_policy(struct app_policy *policy);

// Print syscall profiles and control-flow information
void print_policy(struct app_policy *policy);

// Import syscall profiles and control-flow information from JSON file
struct app_policy *import_policy(char *filepath);
// Export syscall profiles and control-flow information to JSON file
int export_policy(struct app_policy *policy, char *filepath);

// Extracts a policy from some ELF data, specifically from a `.syscomb` ELF
// section. Returns `NULL` if missing.
struct app_policy *extract_policy_from_elf(uint8_t *elfdata);

void free_policy(struct app_policy *policy);

#endif /* __POLICY_H */
