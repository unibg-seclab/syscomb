/*
 * Copyright 2024 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#ifndef __SYSCALLS_H
#define __SYSCALLS_H

#include <stdint.h>

#define INVALID_UID ((uid_t)-1)
#define MAX_STATES 16
#define MAX_STACK_DEPTH 64
#define NOF_SYSCALLS 512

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
 * Bitmap-like arrays encoding the syscall profile and the previous possible
 * states
*/
struct app_state {
    uint8_t syscalls[NOF_SYSCALLS];
    uint8_t next[MAX_STATES];
};

#endif /* __SYSCALLS_H */
