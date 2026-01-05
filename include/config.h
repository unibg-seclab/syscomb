/*
 * Copyright 2024 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#ifndef __CONFIG_H
#define __CONFIG_H

#define INVALID_SESSION_ID ((uint32_t)-1)
#define INVALID_SYSCALL ((uint64_t)-1)
#define INVALID_UID ((uid_t)-1)
#define INVALID_GID ((gid_t)-1)

#define MAX_STATES 16
#define MAX_STACK_DEPTH 64
#define NOF_SYSCALLS 512
#define MAX_SESSIONS 4096

#define CLI_SLEEP_DURATION 100000000 // 100 ms
#define COMMAND_TERM_TIMEOUT 1000    // 1 second
#define SERVER_LOOP_TIMEOUT 100      // 100 ms
#define SERVER_REQUEST_TIMEOUT 5000  // 5 seconds

#endif /* __CONFIG_H */
