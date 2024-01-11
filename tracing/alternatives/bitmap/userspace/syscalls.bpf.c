// SPDX-License-Identifier: GPL-2.0
// Copyright (c) 2024 Matthew Rossi
#include <vmlinux.h>
#include <bpf/bpf_helpers.h>
#include "syscalls.h"

unsigned long long syscalls[NOF_SYSCALLS >> 6];	// initialized to zero by default

SEC("tracepoint/raw_syscalls/sys_enter")
int tracepoint__raw_syscalls__sys_enter(struct trace_event_raw_sys_enter *ctx)
{
	long id = ctx->id;
	if (id >= 0 && id < NOF_SYSCALLS) {
		long base = id >> 6;				// id / 64
		long offset = id & 0x3f;			// id % 64
		syscalls[base] |= 1ULL << offset;	// set bit of the syscall
	}
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
