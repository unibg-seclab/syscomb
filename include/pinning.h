/*
 * Copyright 2025 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#ifndef __PINNING_H
#define __PINNING_H

#include "syscomb.skel.h"

/*
 * Pin eBPF links of the given BPF skeleton by avoiding
 * conflict with potential existing pinned programs
 */
int pin_links(struct syscomb_bpf *skel);

/*
 * Unpin eBPF links of the given BPF skeleton
 */
void unpin_links(struct syscomb_bpf *skel);

/*
 * Pin eBPF links of the current session by avoiding conflict with existing
 * pinned programs
 */
int pin_session_links(struct syscomb_bpf *skel, uint32_t instance,
                      uint32_t session_id, struct bpf_link **session_links);

/*
 * Unpin eBPF links of the current session
 */
void unpin_session_links(struct bpf_link **session_links);

#endif /*__PINNING_H */
