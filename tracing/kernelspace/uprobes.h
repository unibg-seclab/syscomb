/*
 * Copyright 2025 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#ifndef __UPROBES_H
#define __UPROBES_H

#include "syscalls.skel.h"

/*
 * Attach uprobe implementing state transition of the application
*/
int attach_uprobes(struct syscalls_bpf* skel, pid_t pid,
                   char **attachment_points, size_t cnt, bool is_stacking);

/*
 * Attach uprobe to the entry point of the child process
*/
int attach_entry_point_uprobe(struct syscalls_bpf* skel, pid_t pid, char *bin);

#endif /* __UPROBES_H */
