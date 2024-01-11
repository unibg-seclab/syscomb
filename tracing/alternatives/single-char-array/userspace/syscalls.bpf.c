/*
 * Copyright 2024 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include "syscalls.h"

// char syscalls[NOF_SYSCALLS];	// initialized to zero by default

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, NOF_SYSCALLS);
	__type(key, u32);
	__type(value, char);
} syscalls_map SEC(".maps");

SEC("tracepoint/raw_syscalls/sys_enter")
int tracepoint__raw_syscalls__sys_enter(struct trace_event_raw_sys_enter *ctx)
{
	long id = ctx->id;
	if (id >= 0 && id < NOF_SYSCALLS) {
		// syscalls[id] = 1;
		char value = 1;
		bpf_map_update_elem(&syscalls_map, &id, &value, BPF_ANY);
	}
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
