/*
 * Copyright 2025 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#ifndef __PROBES_H
#define __PROBES_H

#include <bpf/libbpf.h>

/*
 * Attach uprobes implementing state transition of the application
*/
int attach_uprobes(struct bpf_program *prog_entry,
                   struct bpf_program *prog_exit, pid_t pid, char **paths,
                   char **syms, size_t *offsets, size_t cnt,
                   struct bpf_link **link_entry, struct bpf_link **link_exit);

/*
 * Attach uprobe to the entry point of the child process
*/
int attach_entry_point_uprobe(struct bpf_program *prog, pid_t pid, char *bin,
                              struct bpf_link **link);

/*
 * Attach kprobes implementing enforcement action
*/
int attach_kprobes(struct bpf_program *prog_enforce,
                   struct bpf_link **link_enforce);

#endif /* __PROBES_H */
