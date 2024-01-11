/*
 * Copyright 2024 Unibg Seclab (https://seclab.unibg.it)
 * SPDX-License-Identifier: (GPL-2.0-only OR BSD-2-Clause)
 */

#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include "syscalls.h"

bool syscalls[NOF_SYSCALLS];	// false by default

SEC("tracepoint/raw_syscalls/sys_enter")
int tracepoint__raw_syscalls__sys_enter(struct trace_event_raw_sys_enter *ctx)
{
	long id = ctx->id;
	if (id >= 0 && id < NOF_SYSCALLS) {
		syscalls[id] = true;
	}
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
