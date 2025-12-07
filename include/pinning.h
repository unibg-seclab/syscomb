/*
 * Copyright 2025 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#ifndef __PINNING_H
#define __PINNING_H

/*
 * Pin eBPF links of the given BPF object skeleton by avoiding
 * conflict with potential existing pinned programs
 */
int pin_links(struct bpf_object_skeleton *obj);

/*
 * Unpin eBPF links of the given BPF object skeleton
 */
void unpin_links(struct bpf_object_skeleton *obj);

#endif /*__PINNING_H */
