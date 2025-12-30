/*
 * Copyright 2025 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#ifndef __PROBES_H
#define __PROBES_H

#include "syscomb.skel.h"
#include "task.h"
#include <bpf/libbpf.h>

/*
 * Attach uprobes implementing state transition of the application
 */
int attach_transition_uprobes(struct syscomb_bpf *skel, pid_t pid,
                              uint32_t session_id, struct task_t *task);

/*
 * Detach uprobes implementing state transition of the application
 */
int detach_transition_uprobes(struct syscomb_bpf *skel);

/*
 * Attach uprobe to the entry point of the child process
 */
int attach_entry_point_uprobe(struct bpf_program *prog, pid_t pid,
                              uint32_t session_id, char *bin,
                              struct bpf_link **link);

/*
 * Attach kprobes implementing enforcement action
 */
int attach_kprobes(struct bpf_program *prog_enforce,
                   struct bpf_link **link_enforce);

#endif /* __PROBES_H */
