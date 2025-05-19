/*
 * Copyright 2024 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#ifndef __SYSCALLS_H
#define __SYSCALLS_H

#define INVALID_UID ((uid_t)-1)
#define MAX_STATES 16
#define MAX_STACK_DEPTH 64
#define NOF_SYSCALLS 512

/*
 * Bitmap-like arrays encoding the syscall profile and the previous possible
 * states
*/
struct app_state {
    uint8_t syscalls[NOF_SYSCALLS];
    uint8_t prev[MAX_STATES];
};

#endif /* __SYSCALLS_H */
